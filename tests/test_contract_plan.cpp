// Contracts of plans, their dependency graph, the generator and the queries.
//
// Every observation here comes from the SYNTHETIC upstream fixture.

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "fixture.hpp"
#include "test_framework.hpp"

namespace {

using namespace rc;
using rc::test::Fixture;
using rc::test::has_condition;

[[nodiscard]] StepSpec step_of(StepKind kind, const std::string& subject,
                               const std::vector<StepKey>& depends_on = {}) {
  StepSpec step;
  step.kind = kind;
  const std::optional<SubjectToken> token = SubjectToken::make(subject);
  RC_REQUIRE(token.has_value());
  step.subject = *token;
  step.depends_on = depends_on;
  return step;
}

// FINALIZE after every step that is already in the list.
void finalise(std::vector<StepSpec>& steps, const std::string& subject = "plan") {
  std::vector<StepKey> all;
  for (const StepSpec& step : steps) {
    all.push_back(step.key());
  }
  steps.push_back(step_of(StepKind::FINALIZE, subject, all));
}

[[nodiscard]] bool conforms(std::vector<StepSpec> steps, const ConvergencePolicy& policy) {
  const bool forward = validate_policy_conformance(steps, policy, ConvergenceLimits{}).ok;
  std::reverse(steps.begin(), steps.end());
  const bool backward = validate_policy_conformance(steps, policy, ConvergenceLimits{}).ok;
  RC_CHECK_EQ(forward, backward);  // The verdict never depends on insertion order.
  return forward && backward;
}

[[nodiscard]] PlanMutationResult create_explicit(Fixture& fixture, const RouteBinding& source,
                                                 const RouteBinding& target,
                                                 const ConvergencePolicy& policy,
                                                 const std::vector<StepSpec>& steps,
                                                 std::uint64_t seed) {
  PlanRequest request;
  request.mode = PlanMode::EXPLICIT;
  request.source = source;
  request.target = target;
  request.policy = policy;
  request.epoch = fixture.governor().epoch();
  request.provenance = Fixture::provenance_for(seed);
  request.explicit_steps = steps;
  return fixture.governor().create_plan(request, fixture.authority(seed));
}

// One route moving from path 1 to path 2, with its generated plan.
struct Transition {
  Fixture fixture{1};
  RouteBinding source = Fixture::binding(1, 1, 1, 1);
  RouteBinding target = Fixture::binding(1, 2, 2, 1);
  ConvergencePlanId plan;
  std::uint64_t attempt = 5000;

  Transition() {
    RC_REQUIRE(fixture.define_policy(1).accepted());
    fixture.publish_pair(source, target);
    const PlanMutationResult created = fixture.create(source, target, 1, 11);
    RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
    plan = created.plan;
  }

  [[nodiscard]] ConvergenceGovernor& governor() { return fixture.governor(); }
  [[nodiscard]] AuthorityContext authority() { return fixture.authority(attempt++); }

  [[nodiscard]] TransitionStepId step(const ConvergencePlanId& id, StepKind kind) {
    const std::optional<ConvergenceSnapshot> snapshot = governor().snapshot(id);
    RC_REQUIRE(snapshot.has_value());
    for (const StepSnapshot& candidate : snapshot->steps) {
      if (candidate.key.kind == kind) {
        return candidate.id;
      }
    }
    RC_REQUIRE(false);
    return TransitionStepId{};
  }

  [[nodiscard]] PlanMutationResult complete(const StepDispatch& dispatch,
                                            const MutationAttemptId& execution) {
    CompletionEvidence evidence;
    evidence.plan = dispatch.plan;
    evidence.step = dispatch.step;
    evidence.step_generation = dispatch.step_generation;
    evidence.attempt = execution;
    evidence.epoch = dispatch.epoch;
    evidence.publisher = fixture.publisher();
    evidence.worker_boot = fixture.boot();
    evidence.dispatch_watermark = dispatch.watermark;
    evidence.applied_route_generation = dispatch.spec.route_generation;
    evidence.observed_path_authority_generation = dispatch.spec.path_authority_generation;
    evidence.id = derive_evidence_id(evidence);
    return governor().complete_step(evidence, authority());
  }

  // Runs ready steps of one plan, at most `limit` of them.
  void run(const ConvergencePlanId& id, std::size_t limit = 64) {
    for (std::size_t round = 0; round < limit; ++round) {
      const ReadyStepList ready = governor().ready_steps(16);
      const auto next = std::find_if(ready.steps.begin(), ready.steps.end(),
                                     [&id](const ReadyStep& item) { return item.plan == id; });
      if (next == ready.steps.end()) {
        return;
      }
      const AuthorityContext context = authority();
      const StepDispatch dispatch = governor().dispatch_step(id, next->step, context);
      RC_REQUIRE(dispatch.outcome == Outcome::STEP_DISPATCHED);
      RC_REQUIRE(complete(dispatch, context.attempt).accepted());
    }
  }

  // Loses the boot that holds one step in flight; another worker takes over.
  void lose_worker_in_flight() {
    const WorkerBootId lost = fixture.boot();
    RC_REQUIRE(governor()
                   .dispatch_step(plan, step(plan, StepKind::VALIDATE_TARGET), authority())
                   .accepted());
    RC_REQUIRE(fixture.register_worker(2, 2, rc::test::kAllCapabilities).accepted());
    RC_REQUIRE(governor().fence_worker(lost, authority()).outcome == Outcome::WORKER_FENCED);
  }

  [[nodiscard]] PlanLifecycle lifecycle(const ConvergencePlanId& id) {
    const std::optional<PlanSummary> summary = governor().query_plan(id);
    RC_REQUIRE(summary.has_value());
    return summary->lifecycle;
  }

  [[nodiscard]] bool history_has(const ConvergencePlanId& id, DiffKind kind) {
    const std::optional<ConvergenceDiff> diff =
        governor().diff(id, ConvergencePlanGeneration::from_value(0));
    RC_REQUIRE(diff.has_value());
    return std::any_of(diff->entries.begin(), diff->entries.end(),
                       [kind](const DiffEntry& entry) { return entry.kind == kind; });
  }

  [[nodiscard]] std::string explain(ExplainKind kind) {
    ExplainRequest request;
    request.plan = plan;
    request.kind = kind;
    const ExplainResponse response = governor().explain(request);
    RC_REQUIRE(response.found);
    return response.render();
  }
};

[[nodiscard]] bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

[[nodiscard]] bool loads_again(ConvergenceGovernor& governor) {
  Fixture restored(77);
  return restored.governor().decode_state(governor.encode_state()).accepted();
}

}  // namespace

RC_TEST(contract_plan_old_state_waits_for_every_new_step) {
  const StepSpec validate = step_of(StepKind::VALIDATE_TARGET, "target");
  const StepSpec install = step_of(StepKind::INSTALL_NEW_ROUTE, "route", {validate.key()});
  const StepSpec activate = step_of(StepKind::ACTIVATE_NEW_PATH, "new", {install.key()});
  const StepSpec verify = step_of(StepKind::VERIFY_NEW_STATE, "new", {activate.key()});
  const StepSpec withdraw = step_of(StepKind::WITHDRAW_OLD_ROUTE, "route", {verify.key()});
  const ConvergencePolicy policy = Fixture::policy(1);

  std::vector<StepSpec> legal = {validate, install, activate, verify, withdraw};
  finalise(legal);
  RC_CHECK(conforms(legal, policy));

  // The verification runs first and the old route waits for nothing else: it is
  // gone before the new path carries.
  StepSpec early_verify = verify;
  early_verify.depends_on = {validate.key()};
  std::vector<StepSpec> gap = {validate, install, activate, early_verify, withdraw};
  finalise(gap);
  RC_CHECK(!conforms(gap, policy));

  // The old route waits for the activation, but for a verification that ran
  // before it.
  StepSpec late_withdraw = withdraw;
  late_withdraw.depends_on = {early_verify.key(), activate.key()};
  std::vector<StepSpec> unverified = {validate, install, activate, early_verify, late_withdraw};
  finalise(unverified);
  RC_CHECK(!conforms(unverified, policy));

  // A policy that requires verification gets no plan that removes without it.
  StepSpec blind_withdraw = withdraw;
  blind_withdraw.depends_on = {activate.key()};
  std::vector<StepSpec> blind = {validate, install, activate, blind_withdraw};
  finalise(blind);
  RC_CHECK(!conforms(blind, policy));
  ConvergencePolicy without_verification = policy;
  without_verification.verification = VerificationMode::NONE;
  RC_CHECK(conforms(blind, without_verification));

  // The governor refuses the gap and creates nothing.
  Fixture fixture(1);
  RC_REQUIRE(fixture.define_policy(1).accepted());
  const RouteBinding source = Fixture::binding(1, 1, 1, 1);
  const RouteBinding target = Fixture::binding(1, 2, 2, 1);
  fixture.publish(target);
  const PlanMutationResult refused = create_explicit(fixture, source, target, policy, gap, 21);
  RC_CHECK_EQ(refused.outcome, Outcome::GRAPH_INVALID);
  RC_CHECK(has_condition(refused.conditions, ConditionCode::BREAK_BEFORE_MAKE_NOT_PERMITTED));
  RC_CHECK_EQ(fixture.governor().plan_count(), std::size_t{0});
}

RC_TEST(contract_plan_new_state_waits_for_every_removal) {
  const ConvergencePolicy policy = Fixture::policy(1, OrderingMode::BREAK_BEFORE_MAKE, true);
  const StepSpec validate = step_of(StepKind::VALIDATE_TARGET, "target");
  const StepSpec deactivate = step_of(StepKind::DEACTIVATE_OLD_PATH, "old", {validate.key()});
  StepSpec withdraw = step_of(StepKind::WITHDRAW_OLD_ROUTE, "route", {deactivate.key()});
  StepSpec removal = step_of(StepKind::VERIFY_REMOVAL, "route", {withdraw.key()});
  const StepSpec install = step_of(StepKind::INSTALL_NEW_ROUTE, "route", {removal.key()});

  std::vector<StepSpec> legal = {validate, deactivate, withdraw, removal, install};
  finalise(legal);
  RC_CHECK(conforms(legal, policy));

  removal.depends_on = {deactivate.key()};
  withdraw.depends_on = {validate.key()};
  std::vector<StepSpec> overlap = {validate, deactivate, withdraw, removal, install};
  finalise(overlap);
  RC_CHECK(!conforms(overlap, policy));
}

RC_TEST(contract_plan_every_finalize_waits_for_the_plan) {
  std::vector<StepSpec> steps = {step_of(StepKind::VALIDATE_TARGET, "target")};
  steps.push_back(step_of(StepKind::PREPARE_NEW_STATE, "new", {steps[0].key()}));
  finalise(steps, "first");
  RC_CHECK(conforms(steps, Fixture::policy(1)));
  steps.push_back(step_of(StepKind::FINALIZE, "second", {steps[0].key()}));
  RC_CHECK(!conforms(steps, Fixture::policy(1)));
}

RC_TEST(contract_plan_removal_names_the_generation_it_removes) {
  const RouteBinding source = Fixture::binding(1, 4, 1, 7);
  const RouteBinding target = Fixture::binding(1, 5, 2, 9);
  for (const OrderingMode ordering :
       {OrderingMode::MAKE_BEFORE_BREAK, OrderingMode::BREAK_BEFORE_MAKE}) {
    const ConvergencePolicy policy =
        Fixture::policy(1, ordering, ordering == OrderingMode::BREAK_BEFORE_MAKE);
    std::string reason;
    const std::optional<std::vector<StepSpec>> steps =
        generate_steps(source, target, policy, ConvergenceLimits{}, reason);
    RC_REQUIRE(steps.has_value());
    std::size_t removals = 0;
    for (const StepSpec& step : *steps) {
      const bool old_side = is_break_step(step.kind) || step.kind == StepKind::VERIFY_REMOVAL;
      removals += old_side ? 1u : 0u;
      RC_CHECK_EQ(step.route_generation, old_side ? source.generation : target.generation);
    }
    RC_CHECK_EQ(removals, std::size_t{3});
  }
}

RC_TEST(contract_plan_undefined_values_are_refused) {
  const ConvergencePolicy policy = Fixture::policy(1);
  std::vector<StepSpec> steps = {step_of(StepKind::VALIDATE_TARGET, "target")};
  finalise(steps);
  RC_CHECK(conforms(steps, policy));
  std::vector<StepSpec> reversibility = steps;
  reversibility[0].reversibility = static_cast<Reversibility>(9);
  RC_CHECK(!conforms(reversibility, policy));
  std::vector<StepSpec> kind = steps;
  kind.insert(kind.begin(), step_of(static_cast<StepKind>(42), "other"));
  kind.back().depends_on.push_back(kind.front().key());
  RC_CHECK(!conforms(kind, policy));

  std::string reason;
  ConvergencePolicy ordering = Fixture::policy(1, OrderingMode::BREAK_BEFORE_MAKE, true);
  RC_CHECK(ordering.is_coherent(reason));
  ordering.ordering = static_cast<OrderingMode>(7);
  RC_CHECK(!ordering.is_coherent(reason));
  ConvergencePolicy verification = policy;
  verification.verification = static_cast<VerificationMode>(0);
  RC_CHECK(!verification.is_coherent(reason));
}

RC_TEST(contract_plan_scripted_success_is_journaled) {
  JournalBackend journal;
  StepExecutionRequest request;
  request.plan = derive_id<ConvergencePlanId>("rc.contract.plan", 1);
  request.step = derive_id<TransitionStepId>("rc.contract.step", 1);
  std::string detail;
  journal.script_outcome(request.step, BackendOutcome::AMBIGUOUS);
  RC_CHECK_EQ(journal.apply(request, detail), BackendOutcome::AMBIGUOUS);
  RC_CHECK(!journal.observes_applied(request));
  journal.script_outcome(request.step, BackendOutcome::APPLIED);
  RC_CHECK_EQ(journal.apply(request, detail), BackendOutcome::APPLIED);
  RC_CHECK(journal.observes_applied(request));
  RC_CHECK_EQ(journal.apply(request, detail), BackendOutcome::IDEMPOTENT);
  RC_CHECK_EQ(journal.applied_count(), std::size_t{1});
}

RC_TEST(contract_plan_fence_after_retirement_keeps_the_state_loadable) {
  Transition transition;
  const WorkerBootId lost = transition.fixture.boot();
  RC_REQUIRE(transition.governor()
                 .dispatch_step(transition.plan,
                                transition.step(transition.plan, StepKind::VALIDATE_TARGET),
                                transition.authority())
                 .accepted());
  RC_REQUIRE(transition.governor()
                 .pause_plan(transition.plan, ConditionCode::NONE, transition.authority())
                 .accepted());
  RC_REQUIRE(
      transition.governor().retire_plan(transition.plan, transition.authority()).accepted());
  RC_REQUIRE(transition.fixture.register_worker(2, 2, rc::test::kAllCapabilities).accepted());
  RC_REQUIRE(transition.governor().fence_worker(lost, transition.authority()).accepted());
  RC_CHECK_EQ(transition.lifecycle(transition.plan), PlanLifecycle::RETIRED);
  RC_CHECK(loads_again(transition.governor()));
}

RC_TEST(contract_plan_refused_dispatch_keeps_the_state_loadable) {
  Transition transition;
  transition.lose_worker_in_flight();
  RC_CHECK(loads_again(transition.governor()));
  const StepDispatch refused = transition.governor().dispatch_step(
      transition.plan, transition.step(transition.plan, StepKind::VALIDATE_TARGET),
      transition.authority());
  RC_CHECK(!refused.accepted());
  RC_CHECK(loads_again(transition.governor()));
}

RC_TEST(contract_plan_waiting_for_revalidation_is_not_current) {
  Transition transition;
  transition.lose_worker_in_flight();
  RC_REQUIRE(transition.lifecycle(transition.plan) == PlanLifecycle::REVALIDATION_REQUIRED);

  // An unrelated confirmation of the path does not replace the revalidation.
  PathChangeNotice notice;
  notice.legality.path = transition.target.path;
  notice.legality.generation = transition.target.path_authority_generation;
  notice.legality.legal = true;
  notice.provenance = Fixture::provenance_for(3);
  RC_REQUIRE(
      transition.governor().note_path_change(notice, transition.authority()).accepted());
  RC_CHECK_EQ(transition.lifecycle(transition.plan), PlanLifecycle::REVALIDATION_REQUIRED);
  std::optional<PlanSummary> summary = transition.governor().query_plan(transition.plan);
  RC_REQUIRE(summary.has_value());
  RC_CHECK(!summary->currentness.is_current());
  RC_CHECK(contains(transition.explain(ExplainKind::STALENESS), "REVALIDATION_REQUIRED"));

  RC_REQUIRE(transition.governor()
                 .revalidate_plan(transition.plan, transition.authority())
                 .outcome == Outcome::PLAN_REVALIDATED);
  summary = transition.governor().query_plan(transition.plan);
  RC_REQUIRE(summary.has_value());
  RC_CHECK(summary->currentness.is_current());
  transition.run(transition.plan);
  RC_CHECK_EQ(transition.lifecycle(transition.plan), PlanLifecycle::COMPLETED);
}

RC_TEST(contract_plan_history_names_the_moved_path) {
  Transition transition;
  PathChangeNotice notice;
  notice.legality.path = transition.target.path;
  notice.legality.generation = PathAuthorityGeneration::from_value(6);
  notice.legality.legal = true;
  notice.provenance = Fixture::provenance_for(3);
  transition.fixture.upstream().set_path(notice.legality);
  RC_REQUIRE(transition.governor()
                 .note_path_change(notice, transition.authority())
                 .plans_invalidated == 1);
  RC_CHECK(transition.history_has(transition.plan, DiffKind::PATH_DEPENDENCY_STALE));
  RC_CHECK(contains(transition.explain(ExplainKind::STALENESS), "observed=6 expected=1"));
}

RC_TEST(contract_plan_history_keeps_the_completion) {
  Transition transition;
  transition.run(transition.plan);
  RC_REQUIRE(transition.lifecycle(transition.plan) == PlanLifecycle::COMPLETED);
  RC_CHECK(transition.history_has(transition.plan, DiffKind::CONVERGENCE_COMPLETED));

  // The next transition of the route names this plan as its predecessor.
  const RouteBinding next = Fixture::binding(1, 3, 3, 1);
  transition.fixture.publish(next);
  RC_REQUIRE(transition.fixture.create(transition.target, next, 1, 12).accepted());
  RC_CHECK(transition.history_has(transition.plan, DiffKind::LINEAGE_CHANGED));
  RC_CHECK(!transition.history_has(transition.plan, DiffKind::TARGET_SUPERSEDED));
  RC_CHECK(transition.history_has(transition.plan, DiffKind::CONVERGENCE_COMPLETED));
}

RC_TEST(contract_plan_rolled_back_plan_did_not_converge) {
  Transition transition;
  transition.run(transition.plan, 5);
  const PlanMutationResult rollback =
      transition.governor().begin_rollback(transition.plan, transition.authority());
  RC_REQUIRE(rollback.outcome == Outcome::ROLLBACK_PLAN_CREATED);
  transition.run(rollback.plan);
  RC_REQUIRE(transition.lifecycle(rollback.plan) == PlanLifecycle::COMPLETED);
  RC_REQUIRE(transition.lifecycle(transition.plan) == PlanLifecycle::SUPERSEDED);
  RC_CHECK(transition.history_has(rollback.plan, DiffKind::CONVERGENCE_COMPLETED));
  RC_CHECK(!transition.history_has(transition.plan, DiffKind::CONVERGENCE_COMPLETED));
}

RC_TEST(contract_plan_explanations_match_the_state) {
  Transition transition;
  RC_CHECK(contains(transition.explain(ExplainKind::AUTHORITY),
                    transition.fixture.publisher().to_text()));
  const TransitionStepId validate = transition.step(transition.plan, StepKind::VALIDATE_TARGET);
  RC_REQUIRE(transition.governor()
                 .dispatch_step(transition.plan, validate, transition.authority())
                 .accepted());
  RC_REQUIRE(transition.governor()
                 .fail_step(transition.plan, validate, BackendOutcome::PERMANENT_FAILURE, "broken",
                            transition.authority())
                 .outcome == Outcome::PERMANENT_FAILURE);
  const std::string readiness = transition.explain(ExplainKind::READINESS);
  RC_CHECK(contains(readiness, "code=STEP_NOT_READY subject=VALIDATE_TARGET/target"));
  RC_CHECK(contains(readiness, "code=LIFECYCLE_DENIED"));
  RC_CHECK(contains(transition.explain(ExplainKind::PLAN), "VALIDATE_TARGET/target"));
  const std::optional<ConvergenceSnapshot> failed =
      transition.governor().snapshot(transition.plan);
  RC_REQUIRE(failed.has_value());
  RC_CHECK_EQ(failed->steps.front().last_outcome, BackendOutcome::PERMANENT_FAILURE);

  Transition paused;
  RC_REQUIRE(paused.governor()
                 .pause_plan(paused.plan, ConditionCode::BACKEND_UNSUPPORTED, paused.authority())
                 .accepted());
  const std::optional<ConvergenceSnapshot> snapshot = paused.governor().snapshot(paused.plan);
  RC_REQUIRE(snapshot.has_value());
  for (const StepSnapshot& step : snapshot->steps) {
    RC_CHECK(!step.executable);
  }
  RC_CHECK(contains(paused.explain(ExplainKind::PLAN), "code=BACKEND_UNSUPPORTED subject=PAUSE"));

  Transition fenced;
  fenced.lose_worker_in_flight();
  RC_CHECK(contains(fenced.explain(ExplainKind::PLAN), "subject=stale_steps observed=1"));
}

RC_TEST(contract_plan_repeated_fence_changes_nothing) {
  Transition transition;
  transition.lose_worker_in_flight();
  const ConvergenceGeneration before = transition.governor().convergence_generation();
  const std::uint64_t fences = transition.governor().stats().worker_fences;
  RC_CHECK_EQ(transition.governor()
                  .fence_worker(Fixture::boot_for(1), transition.authority())
                  .outcome,
              Outcome::IDEMPOTENT);
  RC_CHECK_EQ(transition.governor().convergence_generation(), before);
  RC_CHECK_EQ(transition.governor().stats().worker_fences, fences);
}

RC_TEST(contract_plan_parallel_budget_counts_steps_in_flight) {
  Transition transition;
  const RouteBinding source = Fixture::binding(8, 1, 1, 1);
  const RouteBinding target = Fixture::binding(8, 2, 2, 1);
  transition.fixture.publish(target);
  RC_REQUIRE(transition.fixture.define_policy(5, OrderingMode::MAKE_BEFORE_BREAK, false, 2)
                 .accepted());
  // Layers of at most two steps, but three of them can be ready to run at once.
  const StepSpec validate = step_of(StepKind::VALIDATE_TARGET, "target");
  const StepSpec prepare = step_of(StepKind::PREPARE_NEW_STATE, "new", {validate.key()});
  const StepSpec group = step_of(StepKind::INSTALL_NEW_GROUP, "group", {validate.key()});
  const StepSpec install = step_of(StepKind::INSTALL_NEW_ROUTE, "route", {prepare.key()});
  const StepSpec activate = step_of(StepKind::ACTIVATE_NEW_PATH, "path", {prepare.key()});
  std::vector<StepSpec> steps = {validate, prepare, group, install, activate};
  finalise(steps);
  const PlanMutationResult created =
      create_explicit(transition.fixture, source, target,
                      Fixture::policy(5, OrderingMode::MAKE_BEFORE_BREAK, false, 2), steps, 31);
  RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
  transition.run(created.plan, 1);

  const auto dispatch = [&](StepKind kind, AuthorityContext context) {
    return transition.governor().dispatch_step(created.plan, transition.step(created.plan, kind),
                                               context);
  };
  const AuthorityContext prepare_context = transition.authority();
  const StepDispatch first = dispatch(StepKind::PREPARE_NEW_STATE, prepare_context);
  RC_REQUIRE(first.accepted());
  const AuthorityContext group_context = transition.authority();
  const StepDispatch second = dispatch(StepKind::INSTALL_NEW_GROUP, group_context);
  RC_REQUIRE(second.accepted());
  RC_REQUIRE(transition.complete(first, prepare_context.attempt).accepted());
  RC_REQUIRE(dispatch(StepKind::INSTALL_NEW_ROUTE, transition.authority()).accepted());

  const StepDispatch third = dispatch(StepKind::ACTIVATE_NEW_PATH, transition.authority());
  RC_CHECK_EQ(third.outcome, Outcome::RESOURCE_LIMIT);
  RC_CHECK(has_condition(third.conditions, ConditionCode::PARALLELISM_LIMIT));
  const ReadyStepList ready = transition.governor().ready_steps(16);
  RC_CHECK(std::none_of(ready.steps.begin(), ready.steps.end(), [&](const ReadyStep& item) {
    return item.plan == created.plan;
  }));
  RC_REQUIRE(transition.complete(second, group_context.attempt).accepted());
  RC_CHECK(dispatch(StepKind::ACTIVATE_NEW_PATH, transition.authority()).accepted());
}

RC_TEST(contract_plan_target_path_is_the_published_one) {
  Transition transition;
  // The same generation, now published over another path that is legal as well.
  transition.fixture.publish(Fixture::binding(1, 2, 3, 1));
  const StepDispatch refused = transition.governor().dispatch_step(
      transition.plan, transition.step(transition.plan, StepKind::VALIDATE_TARGET),
      transition.authority());
  RC_CHECK_EQ(refused.outcome, Outcome::REVALIDATION_REQUIRED);
  RC_CHECK(has_condition(refused.conditions, ConditionCode::TARGET_ROUTE_STALE));
}
