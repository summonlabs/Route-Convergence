// Contract proofs for the durable store, the wire codecs and the operator tool.
//
// What was accepted must load again and must be readable by the peer that asked,
// and a command line must do what it says or name what is wrong with it.

#include <process.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include "fixture.hpp"
#include "rc/process.hpp"
#include "rc/server.hpp"
#include "test_framework.hpp"

using namespace rc;  // NOLINT(google-build-using-namespace): a test translation unit.

namespace {

using Bytes = std::vector<std::uint8_t>;
using rc::test::Fixture;
using rc::test::has_condition;

// A scratch directory of this process and this case.
class Scratch {
 public:
  explicit Scratch(const std::string& name)
      : path_(std::filesystem::temp_directory_path() /
              ("rc-contract-storage-" + std::to_string(::_getpid()) + "-" + name)) {
    std::error_code code;
    std::filesystem::create_directories(path_, code);
  }
  ~Scratch() {
    std::error_code code;
    std::filesystem::remove_all(path_, code);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;

  [[nodiscard]] std::filesystem::path file(const std::string& name) const { return path_ / name; }

 private:
  std::filesystem::path path_;
};

// A plan of route `route` from generation 1 on path `route` to generation 2 on
// path `route + 100`.
[[nodiscard]] PlanMutationResult make_plan(Fixture& fixture, std::uint64_t route,
                                           std::uint64_t attempt) {
  const RouteBinding source = Fixture::binding(route, 1, route, 1);
  const RouteBinding target = Fixture::binding(route, 2, route + 100, 1);
  fixture.publish_pair(source, target);
  return fixture.create(source, target, 1, attempt);
}

[[nodiscard]] Bytes payload_of_one_plan() {
  Fixture source;
  RC_REQUIRE(source.define_policy(1).accepted());
  RC_REQUIRE(make_plan(source, 1, 500).accepted());
  return source.governor().encode_state();
}

template <class T>
[[nodiscard]] std::optional<T> through_the_wire(const T& value,
                                                const ConvergenceLimits& limits = {}) {
  T out;
  if (!decode_payload(encode_payload(value), limits, out)) {
    return std::nullopt;
  }
  return out;
}

}  // namespace

// --- the durable store ------------------------------------------------------

// A coordinator is restarted more than once.  Whatever the first restart saved,
// the second one loads.
RC_TEST(contract_storage_loads_after_every_restart) {
  const Scratch scratch("restarts");
  const std::filesystem::path path = scratch.file("rc.store");
  Fixture first;
  RC_REQUIRE(first.define_policy(1).accepted());
  const PlanMutationResult done = make_plan(first, 1, 500);
  RC_REQUIRE(done.accepted());
  RC_REQUIRE(first.drain(done.plan).outcome == Outcome::PLAN_COMPLETED);
  const PlanMutationResult open = make_plan(first, 2, 501);
  RC_REQUIRE(open.accepted());
  const std::optional<PlanSummary> before = first.governor().query_plan(done.plan);
  RC_REQUIRE(before.has_value());
  RC_REQUIRE(first.governor().save(path).accepted());

  for (std::uint64_t restart = 2; restart <= 4; ++restart) {
    Fixture next(restart);
    const PlanMutationResult loaded = next.governor().load(path);
    RC_CHECK_EQ(loaded.conditions.render(), std::string("code=RECOVERED_CONSERVATIVE "
                                                        "subject=recovery observed=2 expected=1"));
    RC_REQUIRE(loaded.accepted());
    const std::optional<PlanSummary> after = next.governor().query_plan(done.plan);
    RC_REQUIRE(after.has_value());
    RC_CHECK_EQ(after->digest, before->digest);
    RC_CHECK(after->lifecycle == PlanLifecycle::COMPLETED);
    RC_REQUIRE(next.governor().query_plan(open.plan).has_value());
    RC_REQUIRE(next.governor().save(path).accepted());
  }
}

// A refused rollback and a reconciled step are ordinary governance.  Neither may
// leave a store behind that can never be loaded again.
RC_TEST(contract_storage_loads_after_a_refused_rollback) {
  Fixture source;
  RC_REQUIRE(source.define_policy(1).accepted());
  const PlanMutationResult plan = make_plan(source, 1, 500);
  RC_REQUIRE(plan.accepted());
  PathLegality revoked;
  revoked.path = Fixture::path_for(1);
  revoked.generation = PathAuthorityGeneration::from_value(1);
  revoked.legal = false;
  source.upstream().set_path(revoked);
  RC_REQUIRE(source.governor().begin_rollback(plan.plan, source.authority(501)).outcome ==
             Outcome::UNSAFE_ROLLBACK);
  Fixture restored(2);
  RC_CHECK(restored.governor().decode_state(source.governor().encode_state()).accepted());
}

RC_TEST(contract_storage_loads_after_a_reconciliation) {
  Fixture source;
  RC_REQUIRE(source.define_policy(1).accepted());
  const PlanMutationResult plan = make_plan(source, 1, 500);
  RC_REQUIRE(plan.accepted());
  const ReadyStepList ready = source.governor().ready_steps(1);
  RC_REQUIRE(!ready.steps.empty());
  const TransitionStepId step = ready.steps.front().step;
  RC_REQUIRE(source.governor().dispatch_step(plan.plan, step, source.authority(501)).accepted());
  RC_REQUIRE(source.governor()
                 .fail_step(plan.plan, step, BackendOutcome::AMBIGUOUS, "lost",
                            source.authority(502))
                 .outcome == Outcome::AMBIGUOUS_SIDE_EFFECT);
  RC_REQUIRE(source.governor()
                 .reconcile_step(plan.plan, step, true, "seen", source.authority(503))
                 .accepted());
  Fixture restored(2);
  RC_CHECK(restored.governor().decode_state(source.governor().encode_state()).accepted());
}

// A permanent fence holds for the life of the store, not of the process.
RC_TEST(contract_storage_keeps_permanent_fences) {
  const Scratch scratch("fences");
  const std::filesystem::path path = scratch.file("rc.store");
  Fixture source;
  RC_REQUIRE(source.define_policy(1).accepted());
  RC_REQUIRE(source.governor().fence_worker(Fixture::boot_for(77), source.authority(500)).accepted());
  RC_REQUIRE(source.governor().save(path).accepted());
  Bytes payload = source.governor().encode_state();

  Fixture restored(2);
  RC_REQUIRE(restored.governor().load(path).accepted());
  RC_CHECK(restored.governor().is_worker_fenced(Fixture::boot_for(77)));
  const PlanMutationResult returning =
      restored.register_worker(77, 77, rc::test::kAllCapabilities);
  RC_CHECK(!returning.accepted());
  RC_CHECK(has_condition(returning.conditions, ConditionCode::WORKER_FENCED));
  RC_CHECK_EQ(restored.governor().worker_count(), std::size_t{0});

  payload.push_back(0);
  Fixture strict(3);
  RC_CHECK(has_condition(strict.governor().decode_state(payload).conditions,
                         ConditionCode::STORE_TRAILING_BYTES));
}

// The policy registry has no limit, so no count of policies may make the store or
// the policy listing unreadable.
RC_TEST(contract_storage_holds_every_defined_policy) {
  constexpr std::size_t kPolicies = 4097;
  Fixture source;
  for (std::uint64_t seed = 1; seed <= kPolicies; ++seed) {
    RC_REQUIRE(source.define_policy(seed).accepted());
  }
  Fixture restored(2);
  RC_CHECK(restored.governor().decode_state(source.governor().encode_state()).accepted());
  RC_CHECK_EQ(restored.governor().list_policies().size(), kPolicies);

  PolicyListBody listing;
  listing.policies = source.governor().list_policies();
  const std::optional<PolicyListBody> read = through_the_wire(listing);
  RC_REQUIRE(read.has_value());
  RC_CHECK_EQ(read->policies.size(), kPolicies);
}

// An exact replay of a plan request is idempotent, also after a restart and also
// when an older plan of the same key is still in the store.
RC_TEST(contract_storage_recognises_a_replay_after_a_restart) {
  constexpr std::uint64_t kRoutes = 12;
  Fixture source;
  RC_REQUIRE(source.define_policy(1).accepted());
  Fixture restored(2);
  std::vector<ConvergencePlanId> current;
  for (std::uint64_t route = 1; route <= kRoutes; ++route) {
    RC_REQUIRE(make_plan(source, route, 500 + route).accepted());
    const RouteBinding from = Fixture::binding(route, 1, route, 1);
    const RouteBinding to = Fixture::binding(route, 2, route + 100, 2);
    source.publish_pair(from, to);
    const PlanMutationResult replaced = source.create(from, to, 1, 600 + route);
    RC_REQUIRE(replaced.outcome == Outcome::PLAN_CREATED);
    current.push_back(replaced.plan);
    restored.publish_pair(from, to);
  }
  RC_REQUIRE(restored.governor().decode_state(source.governor().encode_state()).accepted());
  // A load keeps no registration, so the operator registers again.
  RC_REQUIRE(restored.register_worker(3, 3, rc::test::kAllCapabilities).accepted());
  for (std::uint64_t route = 1; route <= kRoutes; ++route) {
    const PlanMutationResult replay =
        restored.create(Fixture::binding(route, 1, route, 1),
                        Fixture::binding(route, 2, route + 100, 2), 1, 700 + route);
    RC_CHECK(replay.outcome == Outcome::IDEMPOTENT);
    RC_CHECK_EQ(replay.plan, current[static_cast<std::size_t>(route - 1)]);
  }
}

// A history entry that names a condition that does not exist is not a history.
RC_TEST(contract_storage_refuses_an_undefined_condition) {
  // The payload ends with the last history entry: reason, two generations,
  // condition, step, step state, observed, expected.
  constexpr std::size_t kEntryBytes = 4 + 8 + 8 + 4 + 16 + 4 + 8 + 8;
  constexpr std::size_t kConditionOffset = 4 + 8 + 8;
  Bytes payload = payload_of_one_plan();
  RC_REQUIRE(payload.size() > kEntryBytes);
  payload[payload.size() - kEntryBytes + kConditionOffset] =
      static_cast<std::uint8_t>(static_cast<std::uint32_t>(ConditionCode::GRAPH_INVALID) + 1u);
  Fixture restored(2);
  const PlanMutationResult loaded = restored.governor().decode_state(payload);
  RC_CHECK(!loaded.accepted());
  RC_CHECK(has_condition(loaded.conditions, ConditionCode::STORE_STRUCTURE));
}

// A governor that was built from incoherent limits rejects every mutation, and a
// load is one.
RC_TEST(contract_storage_incoherent_governor_loads_nothing) {
  ConvergenceLimits limits;
  limits.max_explanation_entries = 0;
  Fixture broken(2, CoordinatorEpoch::from_value(1), limits, false);
  const PlanMutationResult loaded = broken.governor().decode_state(payload_of_one_plan());
  RC_CHECK(!loaded.accepted());
  RC_CHECK(has_condition(loaded.conditions, ConditionCode::INTERNAL_INVARIANT));
  RC_CHECK_EQ(broken.governor().plan_count(), std::size_t{0});
}

// --- the wire codecs --------------------------------------------------------

// Every refusal the governor can give reaches the client with its reason.
RC_TEST(contract_storage_refusals_can_be_read) {
  PlanMutationResult invalid;
  invalid.outcome = Outcome::UNSAFE_ROLLBACK;
  invalid.conditions.add(make_condition(ConditionCode::GRAPH_INVALID, "rollback graph"));
  const std::optional<PlanMutationResult> read = through_the_wire(invalid);
  RC_REQUIRE(read.has_value());
  RC_CHECK(has_condition(read->conditions, ConditionCode::GRAPH_INVALID));
}

RC_TEST(contract_storage_a_long_reason_can_be_read) {
  Fixture fixture;
  RC_REQUIRE(fixture.define_policy(1).accepted());
  RC_REQUIRE(fixture
                 .register_worker(5, 5, rc::test::kAllCapabilities,
                                  AuthorityScope::for_route(Fixture::route_for(9),
                                                            Fixture::namespace_for(1),
                                                            Fixture::fabric_for(1)))
                 .accepted());
  const PlanMutationResult refused = make_plan(fixture, 1, 500);
  RC_REQUIRE(has_condition(refused.conditions, ConditionCode::SCOPE_DENIED));
  const std::optional<PlanMutationResult> read = through_the_wire(refused);
  RC_REQUIRE(read.has_value());
  RC_CHECK(has_condition(read->conditions, ConditionCode::SCOPE_DENIED));
  // What is printed is the same on both sides.
  RC_CHECK_EQ(read->conditions.render(), refused.conditions.render());
}

// A caller can always tell that a list was cut.
RC_TEST(contract_storage_a_cut_list_stays_marked) {
  ExplainResponse answer;
  answer.found = true;
  answer.explanation = Explanation("plan", 2);
  PlanMutationResult result;
  result.outcome = Outcome::REVALIDATION_REQUIRED;
  result.conditions = ConditionList(2);
  for (int count = 0; count < 3; ++count) {
    answer.explanation.add(make_condition(ConditionCode::REVALIDATION_REQUIRED, "cause"));
    result.conditions.add(make_condition(ConditionCode::REVALIDATION_REQUIRED, "cause"));
  }
  RC_REQUIRE(answer.explanation.truncated() && result.conditions.truncated());
  const std::optional<ExplainResponse> answer_read = through_the_wire(answer);
  const std::optional<PlanMutationResult> result_read = through_the_wire(result);
  RC_REQUIRE(answer_read.has_value() && result_read.has_value());
  RC_CHECK_EQ(answer_read->explanation.render(), answer.explanation.render());
  RC_CHECK_EQ(result_read->conditions.render(), result.conditions.render());
}

// Reading an answer into an object that held an earlier one leaves nothing of it.
RC_TEST(contract_storage_an_answer_replaces_the_earlier_one) {
  const ConvergenceLimits limits;
  Fixture fixture;
  RC_REQUIRE(fixture.define_policy(1).accepted());
  const PlanMutationResult plan = make_plan(fixture, 1, 500);
  RC_REQUIRE(plan.accepted());
  const Bytes listing = encode_payload(fixture.governor().list_plans());
  PlanList plans;
  RC_REQUIRE(decode_payload(listing, limits, plans));
  RC_REQUIRE(decode_payload(listing, limits, plans));
  RC_CHECK_EQ(plans.plans.size(), std::size_t{1});

  const ReadyStepList ready = fixture.governor().ready_steps(1);
  RC_REQUIRE(!ready.steps.empty());
  const StepDispatch given = fixture.governor().dispatch_step(
      plan.plan, ready.steps.front().step, fixture.authority(501));
  RC_REQUIRE(given.accepted());
  const StepDispatch refused = fixture.governor().dispatch_step(
      plan.plan, ready.steps.front().step, fixture.authority(502));
  RC_REQUIRE(!refused.accepted());
  StepDispatch dispatch;
  RC_REQUIRE(decode_payload(encode_payload(given), limits, dispatch));
  RC_REQUIRE(decode_payload(encode_payload(refused), limits, dispatch));
  RC_CHECK(!dispatch.accepted());
  RC_CHECK(dispatch.spec.subject.empty());
}

// A diff is bounded by the plan history, not by the length of an explanation.
RC_TEST(contract_storage_a_full_diff_can_be_read) {
  ConvergenceLimits limits;
  limits.max_explanation_entries = 2;
  Fixture fixture(1, CoordinatorEpoch::from_value(1), limits);
  RC_REQUIRE(fixture.define_policy(1).accepted());
  const PlanMutationResult plan = make_plan(fixture, 1, 500);
  RC_REQUIRE(plan.accepted());
  RC_REQUIRE(fixture.drain(plan.plan).outcome == Outcome::PLAN_COMPLETED);
  DiffBody body;
  body.found = true;
  body.diff = *fixture.governor().diff(plan.plan, ConvergencePlanGeneration{});
  RC_REQUIRE(body.diff.entries.size() > 2);
  const std::optional<DiffBody> read = through_the_wire(body, limits);
  RC_REQUIRE(read.has_value());
  RC_CHECK_EQ(read->diff.render(), body.diff.render());
}

// Numbers that name no outcome and no condition are refused by every decoder.
RC_TEST(contract_storage_undefined_codes_are_refused) {
  for (std::uint32_t raw = 24; raw <= 29; ++raw) {
    PlanMutationResult result;
    result.outcome = static_cast<Outcome>(raw);
    RC_CHECK(!through_the_wire(result).has_value());
  }
  PlanChange change;
  change.condition =
      static_cast<ConditionCode>(static_cast<std::uint32_t>(ConditionCode::GRAPH_INVALID) + 1u);
  Encoder encoder;
  encode_value(encoder, change);
  Decoder decoder(encoder.bytes());
  PlanChange read;
  RC_CHECK(!decode_value(decoder, read));
}

// --- the operator tool ------------------------------------------------------

#if defined(RC_CLI_EXECUTABLE) && defined(RC_WORKER_EXECUTABLE)

namespace {

struct ToolRun {
  int code = -1;
  std::string output;

  [[nodiscard]] bool says(std::string_view text) const {
    return output.find(text) != std::string::npos;
  }
};

[[nodiscard]] ToolRun run_program(const std::string& executable,
                                  const std::vector<std::string>& arguments) {
  LocalProcess::Options options;
  options.executable = executable;
  options.arguments = arguments;
  std::string error;
  std::optional<LocalProcess> process = LocalProcess::spawn(options, error);
  RC_REQUIRE(process.has_value());
  ToolRun run;
  run.output = process->read_until_exit();
  run.code = process->wait_for_exit();
  return run;
}

[[nodiscard]] ToolRun run_tool(const std::vector<std::string>& arguments) {
  return run_program(RC_CLI_EXECUTABLE, arguments);
}

// A coordinator in this process, on a free loopback port, for the real tool.
class ToolHost {
 public:
  ToolHost()
      : upstream_(CoordinatorEpoch::from_value(1)),
        governor_(upstream_, upstream_, upstream_, GovernorOptions{}),
        server_(governor_, server_options(upstream_)) {
    std::string error;
    RC_REQUIRE(server_.start(error));
    thread_ = std::thread([this]() { server_.serve(); });
  }
  ~ToolHost() {
    server_.stop();
    thread_.join();
  }
  ToolHost(const ToolHost&) = delete;
  ToolHost& operator=(const ToolHost&) = delete;

  [[nodiscard]] ConvergenceGovernor& governor() { return governor_; }

  // Runs one command as the operator of this host.
  [[nodiscard]] ToolRun operate(std::vector<std::string> arguments) const {
    arguments.insert(arguments.end(), {"--port", std::to_string(server_.port()), "--publisher",
                                       Fixture::publisher_for(9).to_text()});
    return run_tool(arguments);
  }

  // Runs one command that needs no identity.
  [[nodiscard]] ToolRun ask(std::vector<std::string> arguments) const {
    arguments.insert(arguments.end(), {"--port", std::to_string(server_.port())});
    return run_tool(arguments);
  }

  void define_policy(const std::vector<std::string>& more = {}) const {
    std::vector<std::string> arguments = {"policy", "define", "--policy",
                                          Fixture::policy_for(1).to_text()};
    arguments.insert(arguments.end(), more.begin(), more.end());
    RC_REQUIRE(operate(arguments).code == 0);
  }

  [[nodiscard]] ToolRun create_plan(const std::vector<std::string>& more = {}) const {
    const std::string route = Fixture::route_for(1).to_text();
    const std::string old_path = Fixture::path_for(1).to_text();
    const std::string new_path = Fixture::path_for(2).to_text();
    RC_REQUIRE(operate({"notice", "path", "--path", old_path}).code == 0);
    RC_REQUIRE(operate({"notice", "path", "--path", new_path}).code == 0);
    RC_REQUIRE(operate({"notice", "route", "--route", route, "--path", new_path, "--generation",
                        "2"})
                   .code == 0);
    std::vector<std::string> arguments = {
        "plan",          "create",   "--policy",      Fixture::policy_for(1).to_text(),
        "--source-route", route,     "--source-path", old_path,
        "--source-generation", "1",  "--target-route", route,
        "--target-path", new_path,   "--target-generation", "2"};
    arguments.insert(arguments.end(), more.begin(), more.end());
    return operate(arguments);
  }

  [[nodiscard]] ToolRun run_next_step(const std::vector<std::string>& more = {}) {
    const ReadyStepList ready = governor_.ready_steps(1);
    RC_REQUIRE(!ready.steps.empty());
    std::vector<std::string> arguments = {"step", "run", "--plan",
                                          ready.steps.front().plan.to_text(), "--step",
                                          ready.steps.front().step.to_text()};
    arguments.insert(arguments.end(), more.begin(), more.end());
    return operate(arguments);
  }

 private:
  [[nodiscard]] static CoordinatorServerOptions server_options(SyntheticUpstream& upstream) {
    CoordinatorServerOptions options;
    options.synthetic_upstream = &upstream;
    return options;
  }

  SyntheticUpstream upstream_;
  ConvergenceGovernor governor_;
  CoordinatorServer server_;
  std::thread thread_;
};

}  // namespace

// A mistyped command line is named as such, before anything is sent.
RC_TEST(contract_storage_tool_names_a_wrong_command_line) {
  struct Wrong {
    std::vector<std::string> arguments;
    std::string named;
  };
  const std::vector<Wrong> wrong = {
      {{"nope"}, "nope"},
      {{"version", "extra"}, "version extra"},
      {{"store", "delete", "--store", "x"}, "store delete"},
      {{"plan", "list"}, "--port"},
      {{"plan", "list", "--port", "1x"}, "--port"},
      {{"plan", "list", "--port", "-1"}, "--port"},
      {{"plan", "list", "--port", "70000"}, "--port"},
      {{"plan", "list", "--port", "1", "--port", "2"}, "--port"},
      {{"plan", "list", "--port", "1", "--verbose"}, "--verbose"},
      {{"plan", "show", "--port", "1", "--plan"}, "--plan"},
      {{"policy", "define", "--port", "1", "--allow-bbm", "maybe"}, "--allow-bbm"},
      {{"policy", "define", "--port", "1", "--parallel", "4294967297"}, "--parallel"},
  };
  for (const Wrong& entry : wrong) {
    const ToolRun run = run_tool(entry.arguments);
    RC_CHECK_EQ(run.code, 2);
    RC_CHECK(run.says("RC_CLI_ERROR code=MALFORMED_PAYLOAD"));
    RC_CHECK(run.says(entry.named));
  }
  RC_CHECK_EQ(run_tool({"version"}).code, 0);
}

// The worker reads its numbers through the same helper.
RC_TEST(contract_storage_worker_names_a_malformed_number) {
  const ToolRun run = run_program(RC_WORKER_EXECUTABLE, {"--port", "1x"});
  RC_CHECK_EQ(run.code, 2);
  RC_CHECK(run.says("RC_WORKER_ERROR code=MALFORMED_PAYLOAD"));
  RC_CHECK(run.says("port"));
}

// `step run` executes one step after the other, as the README shows it.
RC_TEST(contract_storage_tool_runs_a_plan_step_by_step) {
  ToolHost host;
  host.define_policy();
  RC_REQUIRE(host.create_plan().code == 0);
  for (int step = 0; step < 3; ++step) {
    const ToolRun run = host.run_next_step();
    RC_CHECK_EQ(run.code, 0);
    RC_CHECK(run.says("RC_CLI_STEP_RUN outcome=STEP_COMPLETED"));
  }
}

// `worker fence --boot` fences the named worker.
RC_TEST(contract_storage_tool_fences_the_named_worker) {
  ToolHost host;
  PublisherRegistration worker;
  worker.publisher = Fixture::publisher_for(5);
  worker.worker_boot = Fixture::boot_for(5);
  worker.scope = AuthorityScope::for_fabric(Fixture::fabric_for(1));
  worker.capabilities = static_cast<std::uint32_t>(Capability::DISPATCH_STEP);
  AuthorityContext context;
  context.epoch = host.governor().epoch();
  context.publisher = worker.publisher;
  context.worker_boot = worker.worker_boot;
  context.attempt = Fixture::attempt_for(1);
  RC_REQUIRE(host.governor().register_worker(worker, context).accepted());
  const ToolRun run = host.operate({"worker", "fence", "--boot", worker.worker_boot.to_text()});
  RC_CHECK_EQ(run.code, 0);
  RC_CHECK(host.governor().is_worker_fenced(worker.worker_boot));
}

// Every rejection carries RC_CLI_ERROR and the condition it was refused for.
RC_TEST(contract_storage_tool_reports_every_rejection) {
  ToolHost host;
  const ToolRun plan = host.create_plan();
  RC_CHECK_EQ(plan.code, 1);
  RC_CHECK(plan.says("RC_CLI_ERROR code=POLICY_UNKNOWN"));
  const ToolRun ready = host.ask({"step", "ready"});
  RC_CHECK_EQ(ready.code, 1);
  RC_CHECK(ready.says("RC_CLI_ERROR code=PUBLISHER_UNKNOWN"));

  const Scratch scratch("inspect");
  const std::filesystem::path path = scratch.file("rc.store");
  Bytes image = encode_store_file(1, 1, Bytes(8, 0));
  image.back() = static_cast<std::uint8_t>(image.back() ^ 1u);
  std::string error;
  RC_REQUIRE(write_store_file_atomic(path, image, error) == StoreDefect::NONE);
  const ToolRun inspect = run_tool({"store", "inspect", "--store", path.string()});
  RC_CHECK_EQ(inspect.code, 1);
  RC_CHECK(inspect.says("RC_CLI_ERROR code=STORE_INTEGRITY"));
}

// A policy the tool defines is a policy the tool can plan with.
RC_TEST(contract_storage_tool_plans_with_every_policy_it_defines) {
  ToolHost host;
  host.define_policy({"--verify", "0", "--require-rollback"});
  const ToolRun run = host.create_plan({"--verify", "0", "--require-rollback"});
  RC_CHECK_EQ(run.code, 0);
  RC_CHECK(run.says("outcome=PLAN_CREATED"));
}

// Whether ambiguous work was applied is stated by the operator, never assumed.
RC_TEST(contract_storage_tool_never_assumes_a_reconciliation) {
  ToolHost host;
  host.define_policy();
  RC_REQUIRE(host.create_plan().code == 0);
  const ReadyStep step = host.governor().ready_steps(1).steps.at(0);
  RC_REQUIRE(host.run_next_step({"--outcome", "ambiguous"}).says("AMBIGUOUS_SIDE_EFFECT"));
  const ToolRun run = host.operate(
      {"step", "reconcile", "--plan", step.plan.to_text(), "--step", step.step.to_text()});
  RC_CHECK(run.code != 0);
  RC_CHECK(run.says("applied"));
  const std::optional<ConvergenceSnapshot> snapshot = host.governor().snapshot(step.plan);
  RC_REQUIRE(snapshot.has_value());
  bool open = false;
  for (const StepSnapshot& entry : snapshot->steps) {
    open = open || entry.state == StepLifecycle::RECONCILIATION_REQUIRED;
  }
  RC_CHECK(open);
}

#endif
