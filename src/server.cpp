#include "rc/server.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <optional>
#include <utility>

namespace rc {
namespace {

// The epoch is the one the peer presents: work bound to an old epoch is refused by the
// governor, never lifted to the current one.
[[nodiscard]] AuthorityContext context_of(const Envelope& request) {
  AuthorityContext context;
  context.epoch = request.epoch;
  context.publisher = request.publisher;
  context.worker_boot = request.worker_boot;
  context.attempt = request.attempt;
  return context;
}

[[nodiscard]] Envelope error_response(const Envelope& request, CoordinatorEpoch epoch,
                                      ConditionCode code, Outcome outcome, std::string detail) {
  Envelope response;
  response.message = WireMessageId::ERROR;
  response.sequence = request.sequence;
  response.epoch = epoch;
  response.publisher = request.publisher;
  response.worker_boot = request.worker_boot;
  response.attempt = request.attempt;
  ErrorBody body;
  body.code = code;
  body.outcome = outcome;
  body.detail = std::move(detail);
  response.payload = encode_payload(body);
  return response;
}

// Requests that change nothing, so there is nothing to save before the answer.
[[nodiscard]] bool only_reads(WireMessageId message) noexcept {
  switch (message) {
    case WireMessageId::HELLO:
    case WireMessageId::LIST_POLICIES:
    case WireMessageId::QUERY_PLAN:
    case WireMessageId::LIST_PLANS:
    case WireMessageId::STEP_READY:
    case WireMessageId::SNAPSHOT_REQUEST:
    case WireMessageId::DIFF_REQUEST:
    case WireMessageId::EXPLAIN_REQUEST:
      return true;
    default:
      return false;
  }
}

}  // namespace

struct CoordinatorServer::Impl {
  using Registration = std::pair<PublisherId, WorkerBootId>;

  // One accepted connection.
  struct Session {
    explicit Session(TcpConnection accepted) : connection(std::move(accepted)) {}
    TcpConnection connection;
    // Answers and fence notices come from different threads.
    std::mutex write_mutex;
    // Every boot registered here; only the thread of the session uses it.
    std::vector<Registration> registrations;
  };
  using SessionPtr = std::shared_ptr<Session>;

  ConvergenceGovernor& governor;
  CoordinatorServerOptions options;
  TcpListener listener;
  std::atomic<bool> stopping{false};
  std::atomic<std::uint32_t> sessions{0};
  std::atomic<std::uint64_t> handled{0};
  // One change and its save at a time, registrations and fences included.  Taken
  // before `mutex`.
  std::mutex change_mutex;
  // The store lacks something; guarded by change_mutex.  True at first: what the
  // governor holds when the service starts has not been saved by it.
  bool unsaved = true;
  std::mutex mutex;
  struct SessionThread {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> done;
  };
  std::vector<SessionThread> workers;
  // The connection that registered each boot last.
  std::map<Registration, SessionPtr> owners;

  Impl(ConvergenceGovernor& governor_reference, CoordinatorServerOptions server_options)
      : governor(governor_reference), options(std::move(server_options)) {}

  [[nodiscard]] bool durable() const { return options.autosave && !options.store_path.empty(); }

  // Bounds what a peer can hold up besides a read; never unlimited.
  [[nodiscard]] std::uint32_t peer_budget_ms() const {
    constexpr std::uint32_t kLongestMs = 5000;
    return options.receive_deadline_ms == 0 ? kLongestMs
                                            : (std::min)(options.receive_deadline_ms, kLongestMs);
  }

  [[nodiscard]] bool send(Session& session, const Envelope& envelope) {
    std::string error;
    const std::lock_guard<std::mutex> lock(session.write_mutex);
    return write_frame(session.connection, envelope, options.limits, error);
  }

  void send_fence_notice(Session& session, const WorkerBootId& boot) {
    Envelope notice;
    notice.message = WireMessageId::FENCE_NOTICE;
    notice.epoch = governor.epoch();
    notice.worker_boot = boot;
    (void)send(session, notice);
  }

  // Takes a fenced boot away from the connections that registered it and returns those
  // that have to be told.  The connection whose request is being answered is not one of
  // them: its answer says it.
  [[nodiscard]] std::vector<SessionPtr> disown(const WorkerBootId& boot,
                                               const SessionPtr& requester) {
    std::vector<SessionPtr> told;
    const std::lock_guard<std::mutex> lock(mutex);
    for (auto entry = owners.begin(); entry != owners.end();) {
      if (!(entry->first.second == boot)) {
        ++entry;
        continue;
      }
      if (entry->second != requester &&
          std::find(told.begin(), told.end(), entry->second) == told.end()) {
        told.push_back(entry->second);
      }
      entry = owners.erase(entry);
    }
    return told;
  }

  void own(const Registration& registration, const SessionPtr& session) {
    if (std::find(session->registrations.begin(), session->registrations.end(), registration) ==
        session->registrations.end()) {
      session->registrations.push_back(registration);
    }
    const std::lock_guard<std::mutex> lock(mutex);
    owners[registration] = session;
  }

  [[nodiscard]] bool owns_a_worker(const SessionPtr& session) {
    const std::lock_guard<std::mutex> lock(mutex);
    return std::any_of(session->registrations.begin(), session->registrations.end(),
                       [&](const Registration& registration) {
                         const auto entry = owners.find(registration);
                         return entry != owners.end() && entry->second == session;
                       });
  }

  // `fenced` receives the boot that the request has fenced, if any.
  [[nodiscard]] Envelope dispatch(const Envelope& request, const SessionPtr& session,
                                  WorkerBootId& fenced);
  [[nodiscard]] Envelope answer(const Envelope& request, const SessionPtr& session);
  [[nodiscard]] bool await_request(const SessionPtr& session);
  void serve_connection(const SessionPtr& session);
  void end_session(const SessionPtr& session);

  // Joins only sessions that already finished, so the accept loop never blocks
  // on a live connection.
  void reap_finished() {
    const std::lock_guard<std::mutex> lock(mutex);
    std::vector<SessionThread> keep;
    keep.reserve(workers.size());
    for (SessionThread& session : workers) {
      if (session.done->load()) {
        if (session.thread.joinable()) {
          session.thread.join();
        }
      } else {
        keep.push_back(std::move(session));
      }
    }
    workers = std::move(keep);
  }
};

Envelope CoordinatorServer::Impl::dispatch(const Envelope& request, const SessionPtr& session,
                                           WorkerBootId& fenced) {
  Envelope response;
  const CoordinatorEpoch epoch = governor.epoch();
  response.sequence = request.sequence;
  response.epoch = epoch;
  response.publisher = request.publisher;
  response.worker_boot = request.worker_boot;
  response.attempt = request.attempt;
  const AuthorityContext context = context_of(request);
  const auto malformed = [&request, epoch](std::string detail) {
    return error_response(request, epoch, ConditionCode::MALFORMED_PAYLOAD,
                          Outcome::MALFORMED_REQUEST, std::move(detail));
  };

  switch (request.message) {
    case WireMessageId::HELLO: {
      HelloResponseBody body;
      body.wire_version = kWireVersion;
      body.epoch = epoch;
      body.product = std::string(kProductName);
      body.version = std::string(kVersionString);
      body.convergence_generation = governor.convergence_generation();
      response.message = WireMessageId::HELLO_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::REGISTER_WORKER: {
      PublisherRegistration registration;
      if (!decode_payload(request.payload, options.limits, registration)) {
        return malformed("register worker payload");
      }
      WorkerBootId previous;
      for (const PublisherRegistration& entry : governor.list_workers()) {
        if (entry.publisher == registration.publisher &&
            !(entry.worker_boot == registration.worker_boot)) {
          previous = entry.worker_boot;
        }
      }
      const PlanMutationResult result = governor.register_worker(registration, context);
      response.message = WireMessageId::REGISTER_WORKER_RESPONSE;
      response.payload = encode_payload(result);
      if (result.accepted()) {
        fenced = previous;
        own(Registration{registration.publisher, registration.worker_boot}, session);
      }
      return response;
    }
    case WireMessageId::FENCE_WORKER: {
      WorkerBootId boot;
      if (!decode_payload(request.payload, options.limits, boot)) {
        return malformed("fence worker payload");
      }
      const PlanMutationResult result = governor.fence_worker(boot, context);
      response.message = WireMessageId::FENCE_WORKER_RESPONSE;
      response.payload = encode_payload(result);
      if (result.accepted()) {
        fenced = boot;
      }
      return response;
    }
    case WireMessageId::DEFINE_POLICY: {
      ConvergencePolicy policy;
      if (!decode_payload(request.payload, options.limits, policy)) {
        return malformed("policy payload");
      }
      const PlanMutationResult result = governor.define_policy(policy, context);
      response.message = WireMessageId::DEFINE_POLICY_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::LIST_POLICIES: {
      PolicyListBody body;
      body.policies = governor.list_policies();
      response.message = WireMessageId::LIST_POLICIES_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::CREATE_PLAN: {
      PlanRequest plan_request;
      if (!decode_payload(request.payload, options.limits, plan_request)) {
        return malformed("plan request payload");
      }
      const PlanMutationResult result = governor.create_plan(plan_request, context);
      response.message = WireMessageId::CREATE_PLAN_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::QUERY_PLAN: {
      ConvergencePlanId plan;
      PlanQueryBody body;
      if (!decode_payload(request.payload, options.limits, plan)) {
        return malformed("plan identity payload");
      }
      const std::optional<PlanSummary> summary = governor.query_plan(plan);
      body.found = summary.has_value();
      if (summary.has_value()) {
        body.summary = *summary;
      }
      response.message = WireMessageId::QUERY_PLAN_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::LIST_PLANS: {
      response.message = WireMessageId::LIST_PLANS_RESPONSE;
      response.payload = encode_payload(governor.list_plans());
      return response;
    }
    case WireMessageId::STEP_READY: {
      StepReadyRequest ready_request;
      if (!decode_payload(request.payload, options.limits, ready_request)) {
        return malformed("ready-step payload");
      }
      // Work is offered only inside a registered authority scope.  An
      // unregistered session is refused rather than answered with an empty list,
      // because an empty answer and a denied answer are different facts.
      const std::optional<PublisherRegistration> registration =
          governor.worker_registration(request.publisher);
      if (!registration.has_value()) {
        return error_response(request, epoch, ConditionCode::PUBLISHER_UNKNOWN,
                              Outcome::UNAUTHORIZED, "ready-step query requires a registration");
      }
      if (!governor.is_worker_live(request.publisher, request.worker_boot)) {
        return error_response(request, epoch, ConditionCode::WORKER_FENCED, Outcome::UNAUTHORIZED,
                              "ready-step query requires the live boot of its publisher");
      }
      response.message = WireMessageId::STEP_READY_RESPONSE;
      response.payload = encode_payload(
          governor.ready_steps_for(ready_request.max_steps, registration->scope));
      return response;
    }
    case WireMessageId::DISPATCH_STEP: {
      DispatchStepRequest dispatch_request;
      if (!decode_payload(request.payload, options.limits, dispatch_request)) {
        return malformed("dispatch step payload");
      }
      const StepDispatch body =
          governor.dispatch_step(dispatch_request.plan, dispatch_request.step, context);
      response.message = WireMessageId::DISPATCH_STEP_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::COMPLETE_STEP: {
      CompletionEvidence evidence;
      if (!decode_payload(request.payload, options.limits, evidence)) {
        return malformed("completion evidence payload");
      }
      const PlanMutationResult result = governor.complete_step(evidence, context);
      response.message = WireMessageId::COMPLETE_STEP_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::FAIL_STEP: {
      FailStepRequest fail_request;
      if (!decode_payload(request.payload, options.limits, fail_request)) {
        return malformed("fail step payload");
      }
      // The report names the dispatch that failed; zero names none.
      AuthorityContext failing = context;
      if (!fail_request.step_generation.is_zero()) {
        failing.expected_step_generation = fail_request.step_generation;
      }
      const PlanMutationResult result =
          governor.fail_step(fail_request.plan, fail_request.step, fail_request.outcome,
                             fail_request.detail, failing);
      response.message = WireMessageId::FAIL_STEP_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::RECONCILE_STEP: {
      ReconcileStepRequest reconcile_request;
      if (!decode_payload(request.payload, options.limits, reconcile_request)) {
        return malformed("reconcile payload");
      }
      const PlanMutationResult result = governor.reconcile_step(
          reconcile_request.plan, reconcile_request.step, reconcile_request.applied,
          reconcile_request.detail, context);
      response.message = WireMessageId::RECONCILE_STEP_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::REVALIDATE_PLAN:
    case WireMessageId::BEGIN_ROLLBACK:
    case WireMessageId::RETIRE_PLAN:
    case WireMessageId::REVOKE_PLAN: {
      ConvergencePlanId plan;
      if (!decode_payload(request.payload, options.limits, plan)) {
        return malformed("plan identity payload");
      }
      PlanMutationResult result;
      switch (request.message) {
        case WireMessageId::REVALIDATE_PLAN:
          result = governor.revalidate_plan(plan, context);
          response.message = WireMessageId::REVALIDATE_PLAN_RESPONSE;
          break;
        case WireMessageId::BEGIN_ROLLBACK:
          result = governor.begin_rollback(plan, context);
          response.message = WireMessageId::BEGIN_ROLLBACK_RESPONSE;
          break;
        case WireMessageId::RETIRE_PLAN:
          result = governor.retire_plan(plan, context);
          response.message = WireMessageId::RETIRE_PLAN_RESPONSE;
          break;
        default:
          result = governor.revoke_plan(plan, context);
          response.message = WireMessageId::REVOKE_PLAN_RESPONSE;
          break;
      }
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::PAUSE_PLAN: {
      PausePlanRequest pause_request;
      if (!decode_payload(request.payload, options.limits, pause_request)) {
        return malformed("pause payload");
      }
      const PlanMutationResult result =
          governor.pause_plan(pause_request.plan, pause_request.cause, context);
      response.message = WireMessageId::PAUSE_PLAN_RESPONSE;
      response.payload = encode_payload(result);
      return response;
    }
    case WireMessageId::SNAPSHOT_REQUEST: {
      ConvergencePlanId plan;
      SnapshotBody body;
      if (!decode_payload(request.payload, options.limits, plan)) {
        return malformed("plan identity payload");
      }
      const std::optional<ConvergenceSnapshot> snapshot = governor.snapshot(plan);
      body.found = snapshot.has_value();
      if (snapshot.has_value()) {
        body.snapshot = *snapshot;
      }
      response.message = WireMessageId::SNAPSHOT_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::DIFF_REQUEST: {
      DiffRequestBody diff_request;
      DiffBody body;
      if (!decode_payload(request.payload, options.limits, diff_request)) {
        return malformed("diff payload");
      }
      const std::optional<ConvergenceDiff> diff =
          governor.diff(diff_request.plan, diff_request.from);
      body.found = diff.has_value();
      if (diff.has_value()) {
        body.diff = *diff;
      }
      response.message = WireMessageId::DIFF_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::EXPLAIN_REQUEST: {
      ExplainRequest explain_request;
      if (!decode_payload(request.payload, options.limits, explain_request)) {
        return malformed("explain payload");
      }
      const ExplainResponse body = governor.explain(explain_request);
      response.message = WireMessageId::EXPLAIN_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::ROUTE_CHANGE: {
      RouteChangeNotice notice;
      NoticeResult body;
      if (!decode_payload(request.payload, options.limits, notice)) {
        body.outcome = Outcome::MALFORMED_REQUEST;
        body.conditions.add(
            make_condition(ConditionCode::MALFORMED_PAYLOAD, "route change payload"));
      } else if (options.synthetic_upstream == nullptr) {
        body.outcome = Outcome::UNSUPPORTED;
        body.conditions.add(
            make_condition(ConditionCode::BACKEND_UNSUPPORTED, "no upstream feed attached"));
      } else {
        // The governor re-observes, so the observation changes first, but only for a peer
        // that may change it.
        if (notice.is_well_formed() &&
            governor.may_publish_upstream(notice.binding.route, context)) {
          options.synthetic_upstream->set_route(notice.binding);
        }
        body = governor.note_route_change(notice, context);
      }
      response.message = WireMessageId::ROUTE_CHANGE_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::PATH_CHANGE: {
      PathChangeNotice notice;
      NoticeResult body;
      if (!decode_payload(request.payload, options.limits, notice)) {
        body.outcome = Outcome::MALFORMED_REQUEST;
        body.conditions.add(
            make_condition(ConditionCode::MALFORMED_PAYLOAD, "path change payload"));
      } else if (options.synthetic_upstream == nullptr) {
        body.outcome = Outcome::UNSUPPORTED;
        body.conditions.add(
            make_condition(ConditionCode::BACKEND_UNSUPPORTED, "no upstream feed attached"));
      } else {
        if (notice.is_well_formed() && governor.may_publish_upstream(RouteId{}, context)) {
          options.synthetic_upstream->set_path(notice.legality);
        }
        body = governor.note_path_change(notice, context);
      }
      response.message = WireMessageId::PATH_CHANGE_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    case WireMessageId::EPOCH_CHANGE: {
      EpochChangeNotice notice;
      NoticeResult body;
      if (!decode_payload(request.payload, options.limits, notice)) {
        body.outcome = Outcome::MALFORMED_REQUEST;
        body.conditions.add(
            make_condition(ConditionCode::MALFORMED_PAYLOAD, "epoch change payload"));
      } else if (options.synthetic_upstream == nullptr) {
        body.outcome = Outcome::UNSUPPORTED;
        body.conditions.add(
            make_condition(ConditionCode::BACKEND_UNSUPPORTED, "no upstream feed attached"));
      } else {
        // An epoch only moves forward.
        if (notice.is_well_formed() && governor.may_publish_upstream(RouteId{}, context) &&
            notice.current > options.synthetic_upstream->current_epoch()) {
          options.synthetic_upstream->set_epoch(notice.current);
        }
        body = governor.note_epoch_change(notice, context);
      }
      response.message = WireMessageId::EPOCH_CHANGE_RESPONSE;
      response.payload = encode_payload(body);
      return response;
    }
    default:
      return error_response(request, epoch, ConditionCode::WIRE_UNKNOWN_MESSAGE,
                            Outcome::WIRE_REJECTED, "unsupported request");
  }
}

// An acknowledgement is sent only after the mutation is durable, so a coordinator that is
// killed immediately after replying loses nothing that it already told a client it had
// accepted.  When the store refuses, its refusal is the answer: the same attempt repeated
// later is saved before it is confirmed.
Envelope CoordinatorServer::Impl::answer(const Envelope& request, const SessionPtr& session) {
  WorkerBootId fenced;
  std::vector<SessionPtr> told;
  Envelope response;
  {
    const bool changes = !only_reads(request.message);
    std::unique_lock<std::mutex> changing(change_mutex, std::defer_lock);
    if (changes || durable()) {
      changing.lock();
    }
    response = dispatch(request, session, fenced);
    if (!fenced.is_nil()) {
      told = disown(fenced, session);
    }
    if (changes) {
      unsaved = true;
    }
    if (durable() && unsaved) {
      const PlanMutationResult saved = governor.save(options.store_path);
      unsaved = !saved.accepted();
      if (unsaved) {
        response = error_response(request, governor.epoch(),
                                  saved.conditions.empty()
                                      ? ConditionCode::STORE_IO
                                      : saved.conditions.entries().front().code,
                                  Outcome::STORE_ERROR, "durable store could not be written");
      }
    }
  }
  for (const SessionPtr& other : told) {
    send_fence_notice(*other, fenced);
  }
  // Said explicitly: ending the session instead would fence its worker.
  if (response.payload.empty() || response.payload.size() > options.limits.max_frame_bytes) {
    response = error_response(request, governor.epoch(), ConditionCode::FRAME_LIMIT,
                              Outcome::RESOURCE_LIMIT,
                              "answer exceeds max_frame_bytes=" +
                                  std::to_string(options.limits.max_frame_bytes));
  }
  return response;
}

// Waits for the next request in slices, so that stop() is honoured promptly.  A worker
// that is registered here may be silent for as long as it lives; any other peer has the
// read budget of one frame.
bool CoordinatorServer::Impl::await_request(const SessionPtr& session) {
  auto since = std::chrono::steady_clock::now();
  while (!stopping.load()) {
    std::string error;
    const ReceiveStatus status = session->connection.wait_for_data(50, error);
    if (status != ReceiveStatus::TIMEOUT) {
      return status == ReceiveStatus::OK;
    }
    const auto now = std::chrono::steady_clock::now();
    if (owns_a_worker(session)) {
      since = now;
    } else if (now - since >= std::chrono::milliseconds(options.receive_deadline_ms)) {
      return false;
    }
  }
  return false;
}

void CoordinatorServer::Impl::serve_connection(const SessionPtr& session) {
  session->connection.set_send_budget(peer_budget_ms());
  while (await_request(session)) {
    Envelope request;
    std::string error;
    const WireDefect defect = read_frame(session->connection, options.limits,
                                         options.receive_deadline_ms, request, error);
    if (defect == WireDefect::PEER_CLOSED || defect == WireDefect::PEER_TIMEOUT) {
      break;
    }
    if (defect != WireDefect::NONE) {
      (void)send(*session, error_response(Envelope{}, governor.epoch(), condition_for(defect),
                                          Outcome::WIRE_REJECTED,
                                          std::string(to_string(defect))));
      session->connection.finish(peer_budget_ms());
      break;
    }
    if (governor.is_worker_fenced(request.worker_boot)) {
      send_fence_notice(*session, request.worker_boot);
      session->connection.finish(peer_budget_ms());
      break;
    }
    const Envelope response = answer(request, session);
    const std::uint64_t handled_now = handled.fetch_add(1) + 1;
    const bool sent = send(*session, response);
    if (options.max_requests != 0 && handled_now >= options.max_requests) {
      stopping.store(true);
      break;
    }
    if (!sent) {
      break;
    }
  }
  end_session(session);
}

// A session that ends fences every boot it registered: connected is not authorized, and
// a disconnected worker cannot complete in-flight work.  A boot that was registered again
// on another connection lives on there.
void CoordinatorServer::Impl::end_session(const SessionPtr& session) {
  if (!session->registrations.empty()) {
    const std::lock_guard<std::mutex> changing(change_mutex);
    for (const Registration& registration : session->registrations) {
      {
        const std::lock_guard<std::mutex> lock(mutex);
        const auto entry = owners.find(registration);
        if (entry == owners.end() || entry->second != session) {
          continue;
        }
        owners.erase(entry);
      }
      (void)governor.fence_session_loss(registration.first, registration.second);
      unsaved = true;
    }
  }
  {
    const std::lock_guard<std::mutex> lock(session->write_mutex);
    session->connection.close();
  }
  sessions.fetch_sub(1);
}

CoordinatorServer::CoordinatorServer(ConvergenceGovernor& governor,
                                     CoordinatorServerOptions options)
    : impl_(std::make_unique<Impl>(governor, std::move(options))) {}

CoordinatorServer::~CoordinatorServer() {
  stop();
  // The accept loop joins every session it started; a server that was never
  // served has no sessions to join.
}

bool CoordinatorServer::start(std::string& error) {
  if (impl_->options.host != "127.0.0.1" && impl_->options.host != "localhost") {
    error = "only the loopback interface is supported";
    return false;
  }
  std::optional<TcpListener> listener = TcpListener::bind_loopback(impl_->options.port, error);
  if (!listener.has_value()) {
    return false;
  }
  impl_->listener = std::move(*listener);
  return true;
}

std::uint16_t CoordinatorServer::port() const { return impl_->listener.port(); }

void CoordinatorServer::serve() {
  if (!impl_->listener.valid()) {
    return;
  }
  // The listening socket is polled with a bounded wait so that stop() is
  // honoured promptly without ever terminating a socket another thread is using.
  while (!impl_->stopping.load()) {
    std::string error;
    std::optional<TcpConnection> connection = impl_->listener.accept(error, 50);
    if (!connection.has_value()) {
      impl_->reap_finished();
      continue;
    }
    if (impl_->sessions.load() >= impl_->options.limits.max_sessions) {
      connection->shutdown();
      connection->close();
      continue;
    }
    impl_->sessions.fetch_add(1);
    const auto shared = std::make_shared<Impl::Session>(std::move(*connection));
    auto done = std::make_shared<std::atomic<bool>>(false);
    Impl::SessionThread session;
    session.done = done;
    session.thread = std::thread([this, shared, done]() {
      impl_->serve_connection(shared);
      done->store(true);
    });
    {
      const std::lock_guard<std::mutex> lock(impl_->mutex);
      impl_->workers.push_back(std::move(session));
    }
    impl_->reap_finished();
  }
  // Joined without the lock: a session needs it to give up the boots it registered.
  std::vector<Impl::SessionThread> ending;
  {
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    ending.swap(impl_->workers);
  }
  for (Impl::SessionThread& session : ending) {
    if (session.thread.joinable()) {
      session.thread.join();
    }
  }
  impl_->listener.close();
}

void CoordinatorServer::stop() {
  if (impl_ == nullptr) {
    return;
  }
  impl_->stopping.store(true);
  impl_->listener.close();
}

std::uint32_t CoordinatorServer::active_sessions() const { return impl_->sessions.load(); }

std::uint64_t CoordinatorServer::handled_requests() const { return impl_->handled.load(); }

}  // namespace rc
