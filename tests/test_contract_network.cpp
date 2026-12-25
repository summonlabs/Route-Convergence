// Promises of the network runtime and of the service programs.  A service of this file
// runs inside the test process; the programs run as real processes.  Every port is
// ephemeral and on the loopback interface.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "rc/client.hpp"
#include "rc/net.hpp"
#include "rc/process.hpp"
#include "rc/protocol.hpp"
#include "rc/rc.hpp"
#include "rc/server.hpp"
#include "test_framework.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
// After the rc headers: <windows.h> defines ERROR, which is also a WireMessageId.
#include <windows.h>
#undef ERROR

namespace {

using namespace rc;
using rc::test::Fixture;
using rc::test::has_condition;
using rc::test::kAllCapabilities;

constexpr std::uint32_t kNoDeadlineSoon = 600000;

[[nodiscard]] std::uint32_t bit(Capability capability) {
  return static_cast<std::uint32_t>(capability);
}

// The identity rc_coordinator gives itself and rc_worker registers under.
[[nodiscard]] FabricId service_fabric() { return derive_id<FabricId>("rc.fixture.fabric", 1); }

[[nodiscard]] MutationAttemptId fresh_attempt() {
  static std::atomic<std::uint64_t> counter{0};
  return derive_id<MutationAttemptId>("rc.test.network.attempt", ++counter);
}

// One coordinator service inside the test process.
struct Service {
  SyntheticUpstream upstream{CoordinatorEpoch::from_value(1)};
  ConvergenceGovernor governor;
  CoordinatorServer server;
  std::thread accepting;
  bool started = false;

  explicit Service(CoordinatorServerOptions options = {})
      : governor(upstream, upstream, upstream, governor_options(options.limits)),
        server(governor, attach(std::move(options), upstream)) {
    std::string error;
    started = server.start(error);
    if (started) {
      accepting = std::thread([this]() { server.serve(); });
    }
  }
  ~Service() { stop(); }
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;

  void stop() {
    server.stop();
    if (accepting.joinable()) {
      accepting.join();
    }
  }

  [[nodiscard]] static GovernorOptions governor_options(const ConvergenceLimits& limits = {}) {
    GovernorOptions options;
    options.limits = limits;
    options.fabric = service_fabric();
    return options;
  }
  [[nodiscard]] static CoordinatorServerOptions attach(CoordinatorServerOptions options,
                                                       SyntheticUpstream& upstream) {
    options.synthetic_upstream = &upstream;
    return options;
  }
};

// Bounded wait: running out of it fails the case.
[[nodiscard]] bool eventually(const std::function<bool()>& condition) {
  for (int attempt = 0; attempt < 6000; ++attempt) {
    if (condition()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

[[nodiscard]] PublisherRegistration registration_of(std::uint64_t publisher, std::uint64_t boot,
                                                    std::uint32_t capabilities) {
  PublisherRegistration registration;
  registration.publisher = derive_publisher_id(publisher);
  registration.worker_boot = derive_worker_boot_id(boot);
  registration.scope = AuthorityScope::for_fabric(service_fabric());
  registration.capabilities = capabilities;
  registration.provenance = derive_provenance_id(boot);
  return registration;
}

[[nodiscard]] RcClient connected(std::uint16_t port, std::uint32_t deadline_ms = 30000) {
  std::string error;
  std::optional<RcClient> client = RcClient::connect("127.0.0.1", port, deadline_ms, error);
  RC_REQUIRE(client.has_value());
  HelloResponseBody hello;
  const bool greeted = client->hello(hello, error);
  RC_REQUIRE(greeted);
  return std::move(*client);
}

// Connects with the limits of the coordinator, where a client can be given any.
template <class Client>
[[nodiscard]] std::optional<Client> connect_with(std::uint16_t port,
                                                 const ConvergenceLimits& limits,
                                                 std::string& error) {
  (void)limits;
  if constexpr (requires { Client::connect("127.0.0.1", port, 30000, error, limits); }) {
    return Client::connect("127.0.0.1", port, 30000, error, limits);
  } else {
    return Client::connect("127.0.0.1", port, 30000, error);
  }
}

[[nodiscard]] Outcome enroll(RcClient& client, std::uint64_t publisher, std::uint64_t boot,
                             std::uint32_t capabilities = kAllCapabilities) {
  const PublisherRegistration registration = registration_of(publisher, boot, capabilities);
  client.set_publisher(registration.publisher);
  client.set_worker_boot(registration.worker_boot);
  client.set_attempt(fresh_attempt());
  PlanMutationResult result;
  std::string error;
  if (!client.register_worker(registration, result, error)) {
    return Outcome::INTERNAL_ERROR;
  }
  return result.outcome;
}

[[nodiscard]] bool live(const Service& service, std::uint64_t publisher, std::uint64_t boot) {
  return service.governor.is_worker_live(derive_publisher_id(publisher),
                                         derive_worker_boot_id(boot));
}

[[nodiscard]] Envelope request_of(WireMessageId message, const PublisherRegistration& identity,
                                  std::vector<std::uint8_t> payload) {
  Envelope request;
  request.message = message;
  request.sequence = 1;
  request.epoch = CoordinatorEpoch::from_value(1);
  request.publisher = identity.publisher;
  request.worker_boot = identity.worker_boot;
  request.attempt = fresh_attempt();
  request.payload = std::move(payload);
  return request;
}

// One frame exchange without the client library.
[[nodiscard]] bool exchange(TcpConnection& connection, const Envelope& request, Envelope& answer) {
  std::string error;
  return write_frame(connection, request, ConvergenceLimits{}, error) &&
         read_frame(connection, ConvergenceLimits{}, 30000, answer, error) == WireDefect::NONE;
}

[[nodiscard]] TcpConnection raw_connection(std::uint16_t port) {
  std::string error;
  std::optional<TcpConnection> connection = connect_loopback(port, error);
  RC_REQUIRE(connection.has_value());
  return std::move(*connection);
}

// Registers a publisher of this process, without a connection.
AuthorityContext register_here(Service& service, std::uint64_t publisher, std::uint64_t boot) {
  const PublisherRegistration registration = registration_of(publisher, boot, kAllCapabilities);
  AuthorityContext authority;
  authority.epoch = service.governor.epoch();
  authority.publisher = registration.publisher;
  authority.worker_boot = registration.worker_boot;
  authority.attempt = fresh_attempt();
  RC_CHECK(service.governor.register_worker(registration, authority).accepted());
  return authority;
}

// Creates one plan with its first step ready, as a publisher of this process.
[[nodiscard]] ConvergencePlanId create_plan(Service& service, std::uint64_t route = 1) {
  AuthorityContext authority = register_here(service, 900, 900);
  if (route == 1) {
    authority.attempt = fresh_attempt();
    RC_CHECK(service.governor.define_policy(Fixture::policy(1), authority).accepted());
  }
  PlanRequest request;
  request.source = Fixture::binding(route, 1, 1, 1);
  request.target = Fixture::binding(route, 2, 2, 1);
  for (const RouteBinding& binding : {request.source, request.target}) {
    service.upstream.set_route(binding);
    PathLegality legality;
    legality.path = binding.path;
    legality.generation = binding.path_authority_generation;
    legality.legal = true;
    service.upstream.set_path(legality);
  }
  request.mode = PlanMode::GENERATED;
  request.policy = Fixture::policy(1);
  request.epoch = service.governor.epoch();
  request.provenance = derive_provenance_id(1);
  request.accept_historical_source = true;
  authority.attempt = fresh_attempt();
  const PlanMutationResult created = service.governor.create_plan(request, authority);
  RC_CHECK(created.outcome == Outcome::PLAN_CREATED);
  return created.plan;
}

struct Scratch {
  std::filesystem::path directory;

  explicit Scratch(const std::string& name)
      : directory(std::filesystem::temp_directory_path() /
                  ("rc-contract-network-" + std::to_string(::GetCurrentProcessId()) + "-" + name)) {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directories(directory, error);
  }
  ~Scratch() {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;
};

// A child never outlives this program, however the program ends.
void hold_child(HANDLE process) {
  static const HANDLE job = []() {
    const HANDLE created = ::CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    (void)::SetInformationJobObject(created, JobObjectExtendedLimitInformation, &limits,
                                    sizeof(limits));
    return created;
  }();
  (void)::AssignProcessToJobObject(job, process);
}

[[nodiscard]] LocalProcess start_child(const std::string& executable,
                                       std::vector<std::string> arguments) {
  LocalProcess::Options options;
  options.executable = executable;
  options.arguments = std::move(arguments);
  std::string error;
  std::optional<LocalProcess> child = LocalProcess::spawn(options, error);
  RC_REQUIRE(child.has_value());
  const HANDLE process = ::OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE,
                                       static_cast<DWORD>(child->pid()));
  if (process != nullptr) {
    hold_child(process);
    (void)::CloseHandle(process);
  }
  return std::move(*child);
}

struct Finished {
  int code = 0;
  std::string output;
};

[[nodiscard]] Finished run_child(const std::string& executable,
                                 std::vector<std::string> arguments) {
  LocalProcess child = start_child(executable, std::move(arguments));
  Finished finished;
  finished.output = child.read_until_exit();
  finished.code = child.wait_for_exit();
  return finished;
}

[[nodiscard]] bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

// This program answers an unknown case name by repeating it.
[[nodiscard]] std::string own_path() {
  char path[MAX_PATH] = {};
  const DWORD length = ::GetModuleFileNameA(nullptr, path, MAX_PATH);
  return std::string(path, length);
}

[[nodiscard]] std::uint64_t stored_epoch(const std::filesystem::path& store) {
  std::vector<std::uint8_t> bytes;
  std::vector<std::uint8_t> payload;
  std::string error;
  StoreFileInfo info;
  if (read_store_file(store, bytes, error) != StoreDefect::NONE ||
      decode_store_file(bytes, ConvergenceLimits{}, info, payload) != StoreDefect::NONE) {
    return 0;
  }
  return info.coordinator_epoch;
}

[[nodiscard]] std::string first_line(LocalProcess& child) {
  std::string line;
  (void)child.read_line(line);
  return line;
}

[[nodiscard]] std::uint16_t port_of(const std::string& ready_line) {
  return static_cast<std::uint16_t>(std::stoul(ready_line.substr(ready_line.find("port=") + 5)));
}

}  // namespace

// --- authority ---------------------------------------------------------------

RC_TEST(contract_network_presented_epoch_is_enforced) {
  Service service;
  RC_REQUIRE(service.started);
  RcClient client = connected(service.server.port());
  RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
  service.upstream.set_epoch(CoordinatorEpoch::from_value(2));
  RC_REQUIRE(service.governor.sync_epoch().outcome == Outcome::EPOCH_ADVANCED);
  std::string error;
  PlanMutationResult result;
  client.set_attempt(fresh_attempt());
  RC_REQUIRE(client.define_policy(Fixture::policy(1), result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  RC_CHECK(has_condition(result.conditions, ConditionCode::AUTHORITY_EPOCH_STALE));
  RC_CHECK(service.governor.list_policies().empty());
  HelloResponseBody hello;
  RC_REQUIRE(client.hello(hello, error));
  client.set_attempt(fresh_attempt());
  RC_REQUIRE(client.define_policy(Fixture::policy(1), result, error));
  RC_CHECK(result.outcome == Outcome::POLICY_DEFINED);
}

RC_TEST(contract_network_refused_notice_changes_no_observation) {
  Service service;
  RC_REQUIRE(service.started);
  RcClient client = connected(service.server.port());
  RC_REQUIRE(enroll(client, 1, 1, bit(Capability::DISPATCH_STEP)) == Outcome::WORKER_REGISTERED);
  RouteChangeNotice route;
  route.binding = Fixture::binding(1, 2, 2, 1);
  route.provenance = derive_provenance_id(1);
  PathChangeNotice path;
  path.legality.path = Fixture::path_for(2);
  path.legality.generation = PathAuthorityGeneration::from_value(1);
  path.legality.legal = true;
  path.provenance = derive_provenance_id(1);
  EpochChangeNotice epoch;
  epoch.previous = CoordinatorEpoch::from_value(1);
  epoch.current = CoordinatorEpoch::from_value(7);
  epoch.provenance = derive_provenance_id(1);
  std::string error;
  NoticeResult result;
  RC_REQUIRE(client.publish_route_change(route, result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  RC_REQUIRE(client.publish_path_change(path, result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  RC_REQUIRE(client.publish_epoch_change(epoch, result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  RC_CHECK(!service.upstream.route(Fixture::route_for(1)).has_value());
  RC_CHECK(!service.upstream.path(Fixture::path_for(2)).has_value());
  RC_CHECK_EQ(service.upstream.current_epoch().value(), std::uint64_t{1});

  RC_REQUIRE(enroll(client, 2, 2, bit(Capability::PUBLISH_UPSTREAM)) ==
             Outcome::WORKER_REGISTERED);
  RC_REQUIRE(client.publish_route_change(route, result, error));
  RC_CHECK(result.accepted());
  RC_REQUIRE(client.publish_path_change(path, result, error));
  RC_CHECK(result.accepted());
  RC_REQUIRE(client.publish_epoch_change(epoch, result, error));
  RC_CHECK(result.outcome == Outcome::EPOCH_ADVANCED);
  RC_CHECK(service.upstream.route(Fixture::route_for(1)).has_value());
  RC_CHECK(service.upstream.path(Fixture::path_for(2)).has_value());
  RC_CHECK_EQ(service.upstream.current_epoch().value(), std::uint64_t{7});
}

RC_TEST(contract_network_work_is_offered_to_the_live_boot_only) {
  Service service;
  RC_REQUIRE(service.started);
  (void)create_plan(service);
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  std::string error;
  ReadyStepList ready;
  RC_REQUIRE(worker.ready_steps(4, ready, error));
  RC_CHECK_EQ(ready.steps.size(), std::size_t{1});
  RcClient other = connected(service.server.port());
  other.set_publisher(derive_publisher_id(1));
  other.set_worker_boot(derive_worker_boot_id(2));
  ReadyStepList refused;
  RC_CHECK(!other.ready_steps(4, refused, error));
  RC_CHECK_EQ(error, std::string("WORKER_FENCED"));
}

RC_TEST(contract_network_failure_report_names_its_dispatch) {
  Service service;
  RC_REQUIRE(service.started);
  const ConvergencePlanId plan = create_plan(service);
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  std::string error;
  ReadyStepList ready;
  RC_REQUIRE(worker.ready_steps(1, ready, error));
  RC_REQUIRE(ready.steps.size() == 1);
  StepDispatch dispatch;
  worker.set_attempt(fresh_attempt());
  RC_REQUIRE(worker.dispatch_step(DispatchStepRequest{plan, ready.steps.front().step}, dispatch,
                                  error));
  RC_REQUIRE(dispatch.outcome == Outcome::STEP_DISPATCHED);
  FailStepRequest report;
  report.plan = plan;
  report.step = dispatch.step;
  report.step_generation =
      TransitionStepGeneration::from_value(dispatch.step_generation.value() - 1);
  report.outcome = BackendOutcome::PERMANENT_FAILURE;
  PlanMutationResult result;
  worker.set_attempt(fresh_attempt());
  RC_REQUIRE(worker.fail_step(report, result, error));
  RC_CHECK(result.outcome == Outcome::STALE_STEP);
  RC_CHECK(has_condition(result.conditions, ConditionCode::STEP_GENERATION_MISMATCH));
  report.step_generation = dispatch.step_generation;
  worker.set_attempt(fresh_attempt());
  RC_REQUIRE(worker.fail_step(report, result, error));
  RC_CHECK(result.outcome != Outcome::STALE_STEP);
}

// --- who owns a boot ----------------------------------------------------------

RC_TEST(contract_network_refused_fence_does_not_reach_the_worker) {
  Service service;
  RC_REQUIRE(service.started);
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  RcClient other = connected(service.server.port());
  RC_REQUIRE(enroll(other, 2, 2, bit(Capability::DISPATCH_STEP)) == Outcome::WORKER_REGISTERED);
  std::string error;
  PlanMutationResult result;
  other.set_attempt(fresh_attempt());
  RC_REQUIRE(other.fence_worker(derive_worker_boot_id(1), result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  HelloResponseBody hello;
  RC_CHECK(worker.hello(hello, error));
  RC_CHECK(live(service, 1, 1));
}

RC_TEST(contract_network_fresh_boot_on_the_same_connection_is_answered) {
  Service service;
  RC_REQUIRE(service.started);
  RcClient client = connected(service.server.port());
  RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
  RC_CHECK(enroll(client, 1, 2) == Outcome::WORKER_REGISTERED);
  RC_CHECK(live(service, 1, 2));
  std::string error;
  PlanMutationResult result;
  client.set_attempt(fresh_attempt());
  RC_CHECK(client.fence_worker(derive_worker_boot_id(2), result, error));
  RC_CHECK(result.outcome == Outcome::WORKER_FENCED);
  client.close();
  RC_CHECK(eventually([&service]() { return service.server.active_sessions() == 0; }));
}

RC_TEST(contract_network_every_registration_of_a_connection_is_fenced) {
  Service service;
  RC_REQUIRE(service.started);
  {
    RcClient client = connected(service.server.port());
    RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
    RC_REQUIRE(enroll(client, 2, 2) == Outcome::WORKER_REGISTERED);
  }
  RC_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  RC_CHECK(!live(service, 1, 1));
  RC_CHECK(!live(service, 2, 2));
}

RC_TEST(contract_network_refused_registration_ends_nobody) {
  Service service;
  RC_REQUIRE(service.started);
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  {
    RcClient other = connected(service.server.port());
    RC_REQUIRE(enroll(other, 1, 1, bit(Capability::ADMIN)) == Outcome::ATTEMPT_CONFLICT);
  }
  RC_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 1; }));
  RC_CHECK(live(service, 1, 1));
}

RC_TEST(contract_network_boot_lives_on_its_newer_connection) {
  Service service;
  RC_REQUIRE(service.started);
  std::optional<RcClient> older = connected(service.server.port());
  RcClient newer = connected(service.server.port());
  RC_REQUIRE(enroll(*older, 1, 1) == Outcome::WORKER_REGISTERED);
  RC_REQUIRE(enroll(newer, 1, 1) == Outcome::IDEMPOTENT);
  older.reset();
  RC_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 1; }));
  RC_CHECK(live(service, 1, 1));
  newer.close();
  RC_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  RC_CHECK(!live(service, 1, 1));
}

RC_TEST(contract_network_fence_notice_reaches_the_connection_that_registered) {
  Service service;
  RC_REQUIRE(service.started);
  // Other sessions are busy all the time and must never see the notices.
  std::atomic<bool> done{false};
  std::atomic<int> disturbed{0};
  std::atomic<int> running{0};
  std::vector<std::thread> busy;
  for (int index = 0; index < 6; ++index) {
    busy.emplace_back([&service, &done, &disturbed, &running]() {
      std::string error;
      std::optional<RcClient> client =
          RcClient::connect("127.0.0.1", service.server.port(), 30000, error);
      ++running;
      HelloResponseBody hello;
      while (!done.load()) {
        if (!client.has_value() || !client->hello(hello, error)) {
          ++disturbed;
          return;
        }
      }
    });
  }
  bool ok = eventually([&running]() { return running.load() == 6; });
  std::string error;
  std::optional<TcpConnection> connections[2] = {connect_loopback(service.server.port(), error),
                                                 connect_loopback(service.server.port(), error)};
  ok = ok && connections[0].has_value() && connections[1].has_value();
  for (std::uint64_t round = 1; ok && round <= 1500; ++round) {
    // One publisher comes back again and again, each time on the other connection.
    const PublisherRegistration identity = registration_of(1, round, kAllCapabilities);
    Envelope answer;
    ok = exchange(*connections[round % 2],
                  request_of(WireMessageId::REGISTER_WORKER, identity, encode_payload(identity)),
                  answer) &&
         answer.message == WireMessageId::REGISTER_WORKER_RESPONSE;
    if (ok && round > 1) {
      Envelope notice;
      ok = read_frame(*connections[(round + 1) % 2], ConvergenceLimits{}, 5000, notice, error) ==
               WireDefect::NONE &&
           notice.message == WireMessageId::FENCE_NOTICE;
    }
  }
  done.store(true);
  for (std::thread& thread : busy) {
    thread.join();
  }
  RC_CHECK(ok);
  RC_CHECK_EQ(disturbed.load(), 0);
}

// --- time bounds and stopping -------------------------------------------------

RC_TEST(contract_network_silent_worker_keeps_its_authority) {
  CoordinatorServerOptions options;
  options.receive_deadline_ms = 100;
  Service service(options);
  RC_REQUIRE(service.started);
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  RC_CHECK(live(service, 1, 1));
  HelloResponseBody hello;
  std::string error;
  RC_CHECK(worker.hello(hello, error));
}

RC_TEST(contract_network_one_budget_covers_the_whole_frame) {
  std::string error;
  std::optional<TcpListener> listener = TcpListener::bind_loopback(0, error);
  RC_REQUIRE(listener.has_value());
  TcpConnection sender = raw_connection(listener->port());
  std::optional<TcpConnection> receiver = listener->accept(error);
  RC_REQUIRE(receiver.has_value());
  Envelope greeting;
  greeting.message = WireMessageId::HELLO;
  const std::vector<std::uint8_t> frame = encode_frame(greeting, ConvergenceLimits{});
  std::thread writer([&sender, &frame]() {
    std::string ignored;
    const std::span<const std::uint8_t> bytes(frame);
    std::this_thread::sleep_for(std::chrono::milliseconds(1700));
    (void)sender.send_all(bytes.first(kWireHeaderBytes), ignored);
    std::this_thread::sleep_for(std::chrono::milliseconds(1700));
    (void)sender.send_all(bytes.subspan(kWireHeaderBytes), ignored);
  });
  Envelope received;
  const WireDefect defect = read_frame(*receiver, ConvergenceLimits{}, 2000, received, error);
  writer.join();
  RC_CHECK(defect == WireDefect::PEER_TIMEOUT);
}

RC_TEST(contract_network_stop_ends_silent_connections) {
  CoordinatorServerOptions options;
  options.receive_deadline_ms = kNoDeadlineSoon;
  Service service(options);
  RC_REQUIRE(service.started);
  RcClient stranger = connected(service.server.port());
  RcClient worker = connected(service.server.port());
  RC_REQUIRE(enroll(worker, 1, 1) == Outcome::WORKER_REGISTERED);
  service.stop();
  RC_CHECK_EQ(service.server.active_sessions(), std::uint32_t{0});
}

RC_TEST(contract_network_peer_that_never_reads_does_not_hold_the_service) {
  CoordinatorServerOptions options;
  options.receive_deadline_ms = 1000;
  Service service(options);
  RC_REQUIRE(service.started);
  AuthorityContext admin = register_here(service, 1, 1);
  std::string error;
  for (std::uint64_t policy = 1; policy <= 200; ++policy) {
    admin.attempt = fresh_attempt();
    RC_REQUIRE(service.governor.define_policy(Fixture::policy(policy), admin).accepted());
  }
  TcpConnection deaf = raw_connection(service.server.port());
  const Envelope question = request_of(WireMessageId::LIST_POLICIES, PublisherRegistration{}, {});
  for (int count = 0; count < 4000; ++count) {
    if (!write_frame(deaf, question, ConvergenceLimits{}, error)) {
      break;
    }
  }
  RC_CHECK(eventually([&service]() { return service.server.active_sessions() == 0; }));
  service.stop();
}

RC_TEST(contract_network_shutdown_ends_a_waiting_read) {
  std::string error;
  std::optional<TcpListener> listener = TcpListener::bind_loopback(0, error);
  RC_REQUIRE(listener.has_value());
  TcpConnection waiting = raw_connection(listener->port());
  std::optional<TcpConnection> silent = listener->accept(error);
  RC_REQUIRE(silent.has_value());
  std::promise<void> entered;
  std::thread reader([&waiting, &entered]() {
    std::vector<std::uint8_t> bytes(1, 0);
    std::string ignored;
    entered.set_value();
    (void)waiting.receive_exactly(bytes, kNoDeadlineSoon, ignored);
  });
  entered.get_future().wait();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  waiting.shutdown();
  reader.join();
  RC_CHECK(waiting.valid());
}

// --- answers -------------------------------------------------------------------

RC_TEST(contract_network_late_answer_is_not_given_to_the_next_request) {
  std::string error;
  std::optional<TcpListener> listener = TcpListener::bind_loopback(0, error);
  RC_REQUIRE(listener.has_value());
  std::promise<void> given_up;
  std::promise<void> answered_late;
  std::promise<void> finished;
  std::thread slow([&]() {
    std::string ignored;
    std::optional<TcpConnection> connection = listener->accept(ignored);
    Envelope request;
    if (connection.has_value()) {
      (void)read_frame(*connection, ConvergenceLimits{}, 30000, request, ignored);
    }
    given_up.get_future().wait();
    if (connection.has_value()) {
      PlanMutationResult result;
      result.outcome = Outcome::PLAN_REVOKED;
      Envelope answer;
      answer.message = WireMessageId::REVOKE_PLAN_RESPONSE;
      answer.sequence = request.sequence;
      answer.payload = encode_payload(result);
      (void)write_frame(*connection, answer, ConvergenceLimits{}, ignored);
    }
    answered_late.set_value();
    finished.get_future().wait();
  });
  std::optional<RcClient> client =
      RcClient::connect("127.0.0.1", listener->port(), 100, error);
  PlanMutationResult first;
  const bool first_answered =
      client.has_value() &&
      client->revoke_plan(derive_id<ConvergencePlanId>("rc.test.plan", 1), first, error);
  given_up.set_value();
  answered_late.get_future().wait();
  PlanMutationResult second;
  const bool second_answered =
      client.has_value() &&
      client->revoke_plan(derive_id<ConvergencePlanId>("rc.test.plan", 2), second, error);
  finished.set_value();
  slow.join();
  RC_CHECK(client.has_value());
  RC_CHECK(!first_answered);
  RC_CHECK(!second_answered);
  RC_CHECK(!second.accepted());
}

RC_TEST(contract_network_failed_save_is_the_answer_and_the_session_goes_on) {
  const Scratch scratch("failed-save");
  const std::filesystem::path folder = scratch.directory / "store";
  CoordinatorServerOptions options;
  options.store_path = folder / "governor.store";
  Service service(options);
  RC_REQUIRE(service.started);
  RcClient client = connected(service.server.port());
  RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
  // An ordinary file takes the place of the folder: nothing can be saved there.
  std::filesystem::remove_all(folder);
  { std::ofstream(folder) << "in the way"; }
  std::string error;
  PlanMutationResult result;
  client.set_attempt(fresh_attempt());
  RC_CHECK(!client.define_policy(Fixture::policy(1), result, error));
  RC_CHECK_EQ(error, std::string("STORE_IO"));
  // Once the store works again, the same attempt is saved before it is confirmed.
  std::filesystem::remove(folder);
  RC_CHECK(client.define_policy(Fixture::policy(1), result, error));
  RC_CHECK(result.outcome == Outcome::IDEMPOTENT);
  RC_CHECK(live(service, 1, 1));
  SyntheticUpstream upstream(CoordinatorEpoch::from_value(1));
  ConvergenceGovernor reader(upstream, upstream, upstream, Service::governor_options());
  RC_CHECK(reader.load(options.store_path).accepted());
  RC_CHECK_EQ(reader.list_policies().size(), std::size_t{1});
}

RC_TEST(contract_network_oversized_answer_is_refused_and_the_session_goes_on) {
  CoordinatorServerOptions options;
  options.limits.max_frame_bytes = 1024;
  Service service(options);
  RC_REQUIRE(service.started);
  RcClient client = connected(service.server.port());
  RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
  std::string error;
  for (std::uint64_t policy = 1; policy <= 60; ++policy) {
    PlanMutationResult result;
    client.set_attempt(fresh_attempt());
    RC_REQUIRE(client.define_policy(Fixture::policy(policy), result, error));
    RC_REQUIRE(result.accepted());
  }
  PolicyListBody policies;
  RC_CHECK(!client.list_policies(policies, error));
  RC_CHECK_EQ(error, std::string("FRAME_LIMIT"));
  HelloResponseBody hello;
  RC_CHECK(client.hello(hello, error));
  RC_CHECK(live(service, 1, 1));
}

RC_TEST(contract_network_client_reads_with_the_limits_it_is_given) {
  CoordinatorServerOptions options;
  options.limits.max_batch_size = 300;
  Service service(options);
  RC_REQUIRE(service.started);
  for (std::uint64_t route = 1; route <= 300; ++route) {
    (void)create_plan(service, route);
  }
  std::string error;
  std::optional<RcClient> client =
      connect_with<RcClient>(service.server.port(), options.limits, error);
  RC_REQUIRE(client.has_value());
  PlanList plans;
  RC_CHECK(client->list_plans(plans, error));
  RC_CHECK_EQ(plans.plans.size(), std::size_t{300});
}

RC_TEST(contract_network_undecodable_query_is_an_error) {
  Service service;
  RC_REQUIRE(service.started);
  (void)register_here(service, 1, 1);
  TcpConnection connection = raw_connection(service.server.port());
  for (const WireMessageId message :
       {WireMessageId::QUERY_PLAN, WireMessageId::SNAPSHOT_REQUEST, WireMessageId::DIFF_REQUEST,
        WireMessageId::EXPLAIN_REQUEST, WireMessageId::STEP_READY}) {
    Envelope answer;
    RC_REQUIRE(exchange(connection,
                        request_of(message, registration_of(1, 1, kAllCapabilities), {1, 2, 3}),
                        answer));
    RC_CHECK(answer.message == WireMessageId::ERROR);
    ErrorBody body;
    RC_CHECK(decode_payload(answer.payload, ConvergenceLimits{}, body));
    RC_CHECK(body.code == ConditionCode::MALFORMED_PAYLOAD);
  }
}

RC_TEST(contract_network_bad_header_is_refused_without_its_payload) {
  Service service;
  RC_REQUIRE(service.started);
  TcpConnection connection = raw_connection(service.server.port());
  Envelope greeting;
  greeting.message = WireMessageId::HELLO;
  greeting.payload = std::vector<std::uint8_t>(10, 0);
  std::vector<std::uint8_t> frame = encode_frame(greeting, ConvergenceLimits{});
  frame[4] = static_cast<std::uint8_t>(frame[4] + 1);  // the wire version
  frame.resize(kWireHeaderBytes);
  std::string error;
  RC_REQUIRE(connection.send_all(frame, error));
  Envelope answer;
  RC_REQUIRE(read_frame(connection, ConvergenceLimits{}, 30000, answer, error) ==
             WireDefect::NONE);
  ErrorBody body;
  RC_REQUIRE(decode_payload(answer.payload, ConvergenceLimits{}, body));
  RC_CHECK(body.code == ConditionCode::WIRE_VERSION_MISMATCH);
}

RC_TEST(contract_network_refusal_reaches_a_peer_that_sent_too_much) {
  CoordinatorServerOptions options;
  options.limits.max_frame_bytes = 1024;
  Service service(options);
  RC_REQUIRE(service.started);
  TcpConnection connection = raw_connection(service.server.port());
  Envelope greeting;
  greeting.message = WireMessageId::HELLO;
  greeting.payload = std::vector<std::uint8_t>(20000, 0);
  std::string error;
  RC_REQUIRE(write_frame(connection, greeting, ConvergenceLimits{}, error));
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Envelope answer;
  RC_REQUIRE(read_frame(connection, ConvergenceLimits{}, 30000, answer, error) ==
             WireDefect::NONE);
  ErrorBody body;
  RC_REQUIRE(decode_payload(answer.payload, ConvergenceLimits{}, body));
  RC_CHECK(body.code == ConditionCode::FRAME_LIMIT);
}

RC_TEST(contract_network_only_loopback_hosts_are_accepted) {
  Service service;
  RC_REQUIRE(service.started);
  std::string error;
  // Reserved for documentation: it must not quietly become the local coordinator.
  RC_CHECK(!RcClient::connect("192.0.2.1", service.server.port(), 5000, error).has_value());
  CoordinatorServerOptions options;
  options.host = "192.0.2.1";
  const Service elsewhere(options);
  RC_CHECK(!elsewhere.started);
}

// --- child processes ------------------------------------------------------------

RC_TEST(contract_network_child_arguments_arrive_unchanged) {
  for (const std::string& argument :
       {std::string("C:\\some folder\\"), std::string("a\\\"b"), std::string("\\\\server\\x y")}) {
    const Finished finished = run_child(own_path(), {argument, "next"});
    RC_CHECK_EQ(finished.output, "no such test: " + argument);
  }
}

RC_TEST(contract_network_child_inherits_only_its_own_streams) {
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;
  HANDLE reading = nullptr;
  HANDLE writing = nullptr;
  RC_REQUIRE(::CreatePipe(&reading, &writing, &attributes, 0) != FALSE);
  LocalProcess child = start_child(RC_COORDINATOR_EXECUTABLE, {});
  RC_CHECK(contains(first_line(child), "RC_COORDINATOR_READY"));
  (void)::CloseHandle(writing);
  // Nobody can write any more, unless the child holds the pipe as well.
  DWORD available = 0;
  const bool open = ::PeekNamedPipe(reading, nullptr, 0, nullptr, &available, nullptr) != FALSE;
  (void)::CloseHandle(reading);
  RC_CHECK(!open);
  RC_CHECK(child.terminate());
}

RC_TEST(contract_network_waiting_takes_in_a_long_output) {
  const std::string argument(20000, 'x');
  LocalProcess child = start_child(own_path(), {argument});
  RC_CHECK_EQ(child.wait_for_exit(), 2);
  RC_CHECK_EQ(child.read_until_exit(), "no such test: " + argument);
  RC_CHECK_EQ(child.wait_for_exit(), 2);
}

// --- service programs -----------------------------------------------------------

RC_TEST(contract_network_coordinator_refuses_malformed_arguments) {
  const std::vector<std::vector<std::string>> malformed{{"--port", "1x"},
                                                        {"--port", "70000"},
                                                        {"--port", "-1"},
                                                        {"--port"},
                                                        {"--port="},
                                                        {"--epoch", "1x"},
                                                        {"--epoch", "0"},
                                                        {"--max-requests=5x"},
                                                        {"--no-stor"},
                                                        {"--store"},
                                                        {"--fabric", "xyz"},
                                                        {"--recover"},
                                                        {"--synthetic", "--no-synthetic"},
                                                        {"unexpected"},
                                                        {"--port", "0", "--port", "0"}};
  for (const std::vector<std::string>& arguments : malformed) {
    LocalProcess child = start_child(RC_COORDINATOR_EXECUTABLE, arguments);
    if (contains(first_line(child), "RC_COORDINATOR_READY")) {
      ::rc::test::report_failure(__FILE__, __LINE__, "started with " + arguments.front());
      (void)child.terminate();
      continue;
    }
    RC_CHECK_EQ(child.wait_for_exit(), 2);
  }
}

RC_TEST(contract_network_coordinator_honours_its_options) {
  const Scratch scratch("options");
  const std::string store = (scratch.directory / "governor.store").string();
  const FabricId fabric = derive_id<FabricId>("rc.test.network.fabric", 1);
  LocalProcess child = start_child(
      RC_COORDINATOR_EXECUTABLE, {"--store", store, "--no-store", "--fabric", fabric.to_text()});
  const std::string line = first_line(child);
  RC_REQUIRE(contains(line, "RC_COORDINATOR_READY"));
  RcClient client = connected(port_of(line));
  // This registration is for another fabric than the one the coordinator was given.
  RC_REQUIRE(enroll(client, 1, 1) == Outcome::WORKER_REGISTERED);
  std::string error;
  PlanMutationResult result;
  client.set_attempt(fresh_attempt());
  RC_REQUIRE(client.define_policy(Fixture::policy(1), result, error));
  RC_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  RC_CHECK(!std::filesystem::exists(store));
  RC_CHECK(child.terminate());
}

RC_TEST(contract_network_announced_epoch_is_saved) {
  const Scratch scratch("announced");
  const std::filesystem::path store = scratch.directory / "governor.store";
  LocalProcess child =
      start_child(RC_COORDINATOR_EXECUTABLE, {"--store", store.string(), "--epoch", "5"});
  RC_CHECK(contains(first_line(child), "epoch=5"));
  RC_CHECK(child.terminate());
  RC_CHECK_EQ(stored_epoch(store), std::uint64_t{5});
}

RC_TEST(contract_network_existing_store_is_not_replaced) {
  const Scratch scratch("existing");
  const std::filesystem::path store = scratch.directory / "governor.store";
  {
    SyntheticUpstream upstream(CoordinatorEpoch::from_value(5));
    GovernorOptions options = Service::governor_options();
    options.initial_epoch = CoordinatorEpoch::from_value(5);
    ConvergenceGovernor governor(upstream, upstream, upstream, options);
    RC_REQUIRE(governor.save(store).accepted());
  }
  LocalProcess child =
      start_child(RC_COORDINATOR_EXECUTABLE, {"--store", store.string(), "--max-requests", "1"});
  const std::string line = first_line(child);
  RC_CHECK(contains(line, "RC_COORDINATOR_ERROR"));
  if (contains(line, "RC_COORDINATOR_READY")) {
    (void)connected(port_of(line));
  }
  RC_CHECK_EQ(child.wait_for_exit(), 3);
  RC_CHECK_EQ(stored_epoch(store), std::uint64_t{5});
}

RC_TEST(contract_network_unreadable_store_is_not_taken_for_missing) {
  const Scratch scratch("unreadable");
  // A file that is marked for deletion while somebody still has it open is there, but
  // nobody can examine it.
  const std::filesystem::path store = scratch.directory / "governor.store";
  const HANDLE holder = ::CreateFileW(store.c_str(), GENERIC_WRITE | DELETE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  RC_REQUIRE(holder != INVALID_HANDLE_VALUE);
  FILE_DISPOSITION_INFO marked{TRUE};
  const BOOL pending =
      ::SetFileInformationByHandle(holder, FileDispositionInfo, &marked, sizeof(marked));
  std::error_code problem;
  const bool seen = std::filesystem::exists(store, problem);
  LocalProcess child =
      start_child(RC_COORDINATOR_EXECUTABLE, {"--store", store.string(), "--recover"});
  const std::string line = first_line(child);
  const bool ready = contains(line, "RC_COORDINATOR_READY");
  if (ready) {
    (void)child.terminate();
  }
  const int code = child.wait_for_exit();
  (void)::CloseHandle(holder);
  RC_REQUIRE(pending != 0 && !seen && problem);
  RC_CHECK(!ready);
  RC_CHECK(contains(line, "code=STORE_IO"));
  RC_CHECK_EQ(code, 3);
}

RC_TEST(contract_network_coordinator_stops_on_a_signal) {
  const Scratch scratch("signal");
  const std::filesystem::path output = scratch.directory / "output.txt";
  const std::filesystem::path store = scratch.directory / "governor.store";
  if (::GetConsoleCP() == 0) {
    (void)::AllocConsole();
  }
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;
  const HANDLE file = ::CreateFileW(output.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &attributes,
                                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  RC_REQUIRE(file != INVALID_HANDLE_VALUE);
  STARTUPINFOA startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = file;
  startup.hStdError = file;
  PROCESS_INFORMATION process{};
  std::string command = "\"" RC_COORDINATOR_EXECUTABLE "\" --store \"" + store.string() + "\"";
  // A group of its own, so that the signal goes to this child alone.
  const BOOL created =
      ::CreateProcessA(nullptr, command.data(), nullptr, nullptr, TRUE, CREATE_NEW_PROCESS_GROUP,
                       nullptr, nullptr, &startup, &process);
  (void)::CloseHandle(file);
  RC_REQUIRE(created != FALSE);
  hold_child(process.hProcess);
  const auto written = [&output]() {
    std::ifstream stream(output, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
  };
  const bool ready =
      eventually([&written]() { return contains(written(), "RC_COORDINATOR_READY"); });
  const BOOL signalled = ::GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, process.dwProcessId);
  if (!ready || signalled == FALSE) {
    (void)::TerminateProcess(process.hProcess, 99);
  }
  (void)::WaitForSingleObject(process.hProcess, INFINITE);
  DWORD code = 0;
  (void)::GetExitCodeProcess(process.hProcess, &code);
  (void)::CloseHandle(process.hThread);
  (void)::CloseHandle(process.hProcess);
  RC_CHECK(ready);
  RC_CHECK(signalled != FALSE);
  RC_CHECK_EQ(code, DWORD{0});
  RC_CHECK(contains(written(), "RC_COORDINATOR_EXIT"));
}

RC_TEST(contract_network_worker_refuses_malformed_arguments) {
  Service service;
  RC_REQUIRE(service.started);
  const std::string port = std::to_string(service.server.port());
  const std::vector<std::vector<std::string>> malformed{
      {"--capabilities", "dispach"},   {"--capabilities", "dispatch,"},
      {"--boot-seed", "1x"},           {"--max-steps", "-1"},
      {"--outcome-step", "xyz"},       {"--outcome", "applied", "--outcome-step", "xyz"},
      {"--exit-when-idle", "perhaps"}, {"--wait-fense"},
      {"--port", port}};
  for (const std::vector<std::string>& extra : malformed) {
    std::vector<std::string> arguments{"--port", port};
    arguments.insert(arguments.end(), extra.begin(), extra.end());
    RC_CHECK_EQ(run_child(RC_WORKER_EXECUTABLE, arguments).code, 2);
  }
  RC_CHECK_EQ(service.governor.worker_count(), std::size_t{0});
}

RC_TEST(contract_network_worker_comes_back_with_its_boot) {
  Service service;
  RC_REQUIRE(service.started);
  (void)create_plan(service);
  const std::vector<std::string> arguments{
      "--port",      std::to_string(service.server.port()), "--publisher-seed", "5",
      "--boot-seed", "5",                                   "--max-steps",      "1"};
  for (int run = 0; run < 3; ++run) {
    const Finished finished = run_child(RC_WORKER_EXECUTABLE, arguments);
    RC_CHECK_EQ(finished.code, 0);
    RC_CHECK(contains(finished.output, "outcome=STEP_COMPLETED"));
    RC_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  }
}

RC_TEST(contract_network_worker_process_is_a_fresh_boot) {
  Service service;
  RC_REQUIRE(service.started);
  std::vector<std::string> boots;
  for (int run = 0; run < 2; ++run) {
    const Finished finished = run_child(
        RC_WORKER_EXECUTABLE,
        {"--port", std::to_string(service.server.port()), "--publisher-seed", "5"});
    const std::size_t at = finished.output.find("boot=");
    RC_REQUIRE(at != std::string::npos);
    boots.push_back(finished.output.substr(at, 37));
  }
  RC_CHECK(boots[0] != boots[1]);
}

RC_TEST(contract_network_idle_worker_waits_when_it_is_told_to) {
  Service service;
  RC_REQUIRE(service.started);
  LocalProcess worker =
      start_child(RC_WORKER_EXECUTABLE,
                  {"--port", std::to_string(service.server.port()), "--publisher-seed", "5",
                   "--boot-seed", "5", "--max-steps", "1", "--exit-when-idle", "0"});
  std::string line;
  while (!contains(line, "RC_WORKER_READY") && worker.read_line(line)) {
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  (void)create_plan(service);
  RC_CHECK(contains(worker.read_until_exit(), "completed=1"));
  RC_CHECK_EQ(worker.wait_for_exit(), 0);
}
