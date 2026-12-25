// Contract tests of the governor's mutations: pausing and resuming, revalidation,
// rollback, supersession, completion evidence, attempts and notices.
//
// The upstream observation source is the SYNTHETIC control-plane fixture.

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_framework.hpp"

using namespace rc;
using rc::test::Fixture;
using rc::test::has_condition;

namespace {

[[nodiscard]] std::optional<StepSnapshot> step_of(const ConvergenceGovernor& governor,
                                                  const ConvergencePlanId& plan, StepKind kind) {
  const std::optional<ConvergenceSnapshot> snapshot = governor.snapshot(plan);
  if (snapshot.has_value()) {
    for (const StepSnapshot& step : snapshot->steps) {
      if (step.key.kind == kind) {
        return step;
      }
    }
  }
  return std::nullopt;
}

[[nodiscard]] StepLifecycle state_of(const ConvergenceGovernor& governor,
                                     const ConvergencePlanId& plan, StepKind kind) {
  const std::optional<StepSnapshot> step = step_of(governor, plan, kind);
  RC_REQUIRE(step.has_value());
  return step->state;
}

[[nodiscard]] PlanSummary summary_of(const ConvergenceGovernor& governor,
                                     const ConvergencePlanId& plan) {
  const std::optional<PlanSummary> summary = governor.query_plan(plan);
  RC_REQUIRE(summary.has_value());
  return *summary;
}

[[nodiscard]] PlanLifecycle lifecycle_of(const ConvergenceGovernor& governor,
                                         const ConvergencePlanId& plan) {
  return summary_of(governor, plan).lifecycle;
}

// The value one explanation reports for a subject.
[[nodiscard]] std::uint64_t explained(const ConvergenceGovernor& governor,
                                      const ConvergencePlanId& plan, ExplainKind kind,
                                      const std::string& subject) {
  ExplainRequest request;
  request.plan = plan;
  request.kind = kind;
  const ExplainResponse response = governor.explain(request);
  for (const Condition& condition : response.explanation.conditions().entries()) {
    if (condition.subject == subject) {
      return condition.observed;
    }
  }
  throw rc::test::TestFailure("the explanation does not mention " + subject);
}

[[nodiscard]] bool state_loads(const ConvergenceGovernor& governor) {
  Fixture fresh(90);
  return fresh.governor().decode_state(governor.encode_state()).accepted();
}

struct Ticket {
  CompletionEvidence evidence;
  StepDispatch dispatch;
};

// One route that moves from generation 1 on path 1 to generation 2 on path 2.
struct Transition {
  explicit Transition(ConvergenceLimits limits = ConvergenceLimits())
      : fixture(1, CoordinatorEpoch::from_value(1), limits) {
    RC_REQUIRE(fixture.define_policy(1).accepted());
    fixture.publish_pair(source, target);
  }

  void create() {
    const PlanMutationResult created = fixture.create(source, target, 1, next());
    RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
    plan = created.plan;
  }

  [[nodiscard]] std::uint64_t next() { return ++attempt; }
  [[nodiscard]] AuthorityContext authority() { return fixture.authority(next()); }
  [[nodiscard]] ConvergenceGovernor& governor() { return fixture.governor(); }

  [[nodiscard]] Ticket dispatch(const ConvergencePlanId& id, StepKind kind) {
    const std::optional<StepSnapshot> step = step_of(governor(), id, kind);
    RC_REQUIRE(step.has_value());
    const AuthorityContext context = authority();
    Ticket ticket;
    ticket.dispatch = governor().dispatch_step(id, step->id, context);
    RC_REQUIRE(ticket.dispatch.outcome == Outcome::STEP_DISPATCHED);
    ticket.evidence.plan = id;
    ticket.evidence.step = step->id;
    ticket.evidence.step_generation = ticket.dispatch.step_generation;
    ticket.evidence.attempt = context.attempt;
    ticket.evidence.epoch = ticket.dispatch.epoch;
    ticket.evidence.publisher = context.publisher;
    ticket.evidence.worker_boot = context.worker_boot;
    ticket.evidence.dispatch_watermark = ticket.dispatch.watermark;
    return ticket;
  }
  [[nodiscard]] Ticket dispatch(StepKind kind) { return dispatch(plan, kind); }

  PlanMutationResult complete(Ticket ticket, BackendOutcome outcome = BackendOutcome::APPLIED) {
    ticket.evidence.outcome = outcome;
    ticket.evidence.id = derive_evidence_id(ticket.evidence);
    return governor().complete_step(ticket.evidence, authority());
  }

  // Completes every step up to and including `last`, one after the other.
  void run_through(StepKind last) {
    for (std::uint32_t value = 1; value <= static_cast<std::uint32_t>(last); ++value) {
      const StepKind kind = static_cast<StepKind>(value);
      if (step_of(governor(), plan, kind).has_value()) {
        RC_REQUIRE(complete(dispatch(kind)).accepted());
      }
    }
  }

  void path_legality(const RouteBinding& binding, bool legal) {
    PathLegality legality;
    legality.path = binding.path;
    legality.generation = binding.path_authority_generation;
    legality.legal = legal;
    fixture.upstream().set_path(legality);
  }

  // The same route generation on the same path under the next path authority.
  [[nodiscard]] RouteBinding reauthorized() const {
    RouteBinding binding = target;
    binding.path_authority_generation = PathAuthorityGeneration::from_value(2);
    return binding;
  }

  [[nodiscard]] PlanMutationResult pause() {
    return governor().pause_plan(plan, ConditionCode::NONE, authority());
  }
  [[nodiscard]] PlanMutationResult revalidate() {
    return governor().revalidate_plan(plan, authority());
  }

  std::uint64_t attempt = 1000;
  RouteBinding source = Fixture::binding(1, 1, 1, 1);
  RouteBinding target = Fixture::binding(1, 2, 2, 1);
  Fixture fixture;
  ConvergencePlanId plan;
};

[[nodiscard]] StepSpec spec_of(StepKind kind, const char* subject) {
  StepSpec spec;
  spec.kind = kind;
  spec.subject = *SubjectToken::make(subject);
  return spec;
}

// VALIDATE_TARGET -> PREPARE_NEW_STATE -> FINALIZE, listed by the caller.
[[nodiscard]] std::vector<StepSpec> short_plan() {
  std::vector<StepSpec> steps = {spec_of(StepKind::VALIDATE_TARGET, "target"),
                                 spec_of(StepKind::PREPARE_NEW_STATE, "path"),
                                 spec_of(StepKind::FINALIZE, "plan")};
  steps[1].depends_on = {steps[0].key()};
  steps[2].depends_on = {steps[0].key(), steps[1].key()};
  return steps;
}

[[nodiscard]] PlanMutationResult create_explicit(Transition& transition,
                                                 const std::vector<StepSpec>& steps,
                                                 std::uint64_t attempt_seed) {
  PlanRequest request;
  request.mode = PlanMode::EXPLICIT;
  request.source = transition.source;
  request.target = transition.target;
  request.policy = Fixture::policy(1);
  request.epoch = transition.governor().epoch();
  request.provenance = Fixture::provenance_for(7);
  request.explicit_steps = steps;
  return transition.governor().create_plan(request, transition.fixture.authority(attempt_seed));
}

}  // namespace

// --- pause, resume and completion --------------------------------------------

RC_TEST(contract_governor_last_step_finished_while_paused) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::VERIFY_REMOVAL);
  const Ticket last = transition.dispatch(StepKind::FINALIZE);
  RC_REQUIRE(transition.pause().accepted());
  RC_CHECK_EQ(transition.complete(last).outcome, Outcome::STEP_COMPLETED);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::PAUSED);
  RC_CHECK_EQ(transition.revalidate().outcome, Outcome::PLAN_COMPLETED);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::COMPLETED);
}

RC_TEST(contract_governor_last_step_finished_after_a_resume) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::VERIFY_REMOVAL);
  const Ticket last = transition.dispatch(StepKind::FINALIZE);
  RC_REQUIRE(transition.pause().accepted());
  RC_CHECK_EQ(transition.revalidate().outcome, Outcome::PLAN_REVALIDATED);
  RC_CHECK_EQ(transition.complete(last).outcome, Outcome::PLAN_COMPLETED);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::COMPLETED);
}

RC_TEST(contract_governor_last_step_reconciled_completes_the_plan) {
  for (const bool resume_first : {false, true}) {
    Transition transition;
    transition.create();
    transition.run_through(StepKind::VERIFY_REMOVAL);
    const Ticket last = transition.dispatch(StepKind::FINALIZE);
    RC_REQUIRE(transition.complete(last, BackendOutcome::AMBIGUOUS).outcome ==
               Outcome::AMBIGUOUS_SIDE_EFFECT);
    if (resume_first) {
      (void)transition.revalidate();
      RC_CHECK(lifecycle_of(transition.governor(), transition.plan) != PlanLifecycle::COMPLETED);
    }
    RC_CHECK_EQ(transition.governor()
                    .reconcile_step(transition.plan, last.evidence.step, true, "observed",
                                    transition.authority())
                    .outcome,
                Outcome::STEP_RECONCILED);
    if (!resume_first) {
      (void)transition.revalidate();
    }
    RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::COMPLETED);
  }
}

RC_TEST(contract_governor_resumed_plan_pauses_on_ambiguity) {
  Transition transition;
  transition.create();
  const Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_REQUIRE(transition.pause().accepted());
  RC_REQUIRE(transition.revalidate().accepted());
  RC_REQUIRE(transition.complete(ticket, BackendOutcome::AMBIGUOUS).outcome ==
             Outcome::AMBIGUOUS_SIDE_EFFECT);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::PAUSED);
}

RC_TEST(contract_governor_failure_while_paused_requires_rollback) {
  Transition transition;
  transition.create();
  const Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_REQUIRE(transition.pause().accepted());
  RC_REQUIRE(transition.complete(ticket, BackendOutcome::PERMANENT_FAILURE).outcome ==
             Outcome::PERMANENT_FAILURE);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan),
              PlanLifecycle::ROLLBACK_REQUIRED);
}

RC_TEST(contract_governor_optional_finalize_is_not_skipped) {
  Transition transition;
  std::vector<StepSpec> steps = short_plan();
  steps[2].mandatory = false;
  const PlanMutationResult created = create_explicit(transition, steps, 5);
  RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
  transition.plan = created.plan;
  transition.run_through(StepKind::PREPARE_NEW_STATE);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::EXECUTING);
  RC_CHECK_EQ(transition.complete(transition.dispatch(StepKind::FINALIZE)).outcome,
              Outcome::PLAN_COMPLETED);
}

// --- revalidation ------------------------------------------------------------

RC_TEST(contract_governor_failed_revalidation_keeps_the_step) {
  Transition transition;
  transition.create();
  (void)transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_REQUIRE(transition.pause().accepted());
  transition.path_legality(transition.target, false);
  RC_REQUIRE(transition.revalidate().outcome == Outcome::REVALIDATION_REQUIRED);
  // Only what is stale is reported: the epoch did not move.
  RC_CHECK(!summary_of(transition.governor(), transition.plan)
                .currentness.has(CurrentnessCause::STALE_EPOCH));
  transition.path_legality(transition.target, true);
  RC_REQUIRE(transition.revalidate().outcome == Outcome::PLAN_REVALIDATED);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::READY);
}

RC_TEST(contract_governor_ended_plan_is_not_revalidated) {
  {
    Transition transition;
    transition.create();
    transition.run_through(StepKind::FINALIZE);
    transition.fixture.upstream().set_epoch(CoordinatorEpoch::from_value(2));
    RC_REQUIRE(transition.governor().sync_epoch().outcome == Outcome::EPOCH_ADVANCED);
    RC_CHECK_EQ(transition.revalidate().outcome, Outcome::LIFECYCLE_VIOLATION);
    RC_CHECK_EQ(explained(transition.governor(), transition.plan, ExplainKind::AUTHORITY,
                          "bound_epoch"),
                std::uint64_t{1});
    RC_CHECK(state_loads(transition.governor()));
  }
  {
    Transition transition;
    transition.create();
    RC_REQUIRE(transition.governor().revoke_plan(transition.plan, transition.authority()).accepted());
    const PlanSummary before = summary_of(transition.governor(), transition.plan);
    transition.path_legality(transition.target, false);
    RC_CHECK(!transition.revalidate().accepted());
    const PlanSummary after = summary_of(transition.governor(), transition.plan);
    RC_CHECK_EQ(after.generation.value(), before.generation.value());
    RC_CHECK_EQ(after.currentness.bits(), before.currentness.bits());
  }
}

RC_TEST(contract_governor_running_plan_loses_authority_on_revalidation) {
  Transition transition;
  transition.create();
  (void)transition.dispatch(StepKind::VALIDATE_TARGET);
  transition.path_legality(transition.target, false);
  RC_REQUIRE(transition.revalidate().outcome == Outcome::REVALIDATION_REQUIRED);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan),
              PlanLifecycle::REVALIDATION_REQUIRED);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::STALE);
}

// --- rollback ----------------------------------------------------------------

RC_TEST(contract_governor_rollback_covers_unanswered_steps) {
  {
    // The old route is being withdrawn when the rollback starts: it may be gone.
    Transition transition;
    transition.create();
    transition.run_through(StepKind::DEACTIVATE_OLD_PATH);
    (void)transition.dispatch(StepKind::WITHDRAW_OLD_ROUTE);
    const PlanMutationResult rollback =
        transition.governor().begin_rollback(transition.plan, transition.authority());
    RC_REQUIRE(rollback.outcome == Outcome::ROLLBACK_PLAN_CREATED);
    RC_CHECK(step_of(transition.governor(), rollback.plan, StepKind::INSTALL_NEW_ROUTE).has_value());
  }
  {
    // The same after the worker was lost and the plan was revalidated.
    Transition transition;
    transition.create();
    transition.run_through(StepKind::DEACTIVATE_OLD_PATH);
    (void)transition.dispatch(StepKind::WITHDRAW_OLD_ROUTE);
    RC_REQUIRE(transition.governor()
                   .fence_session_loss(transition.fixture.publisher(), transition.fixture.boot())
                   .accepted());
    RC_REQUIRE(transition.fixture.register_worker(1, 2, rc::test::kAllCapabilities).accepted());
    RC_REQUIRE(transition.revalidate().outcome == Outcome::PLAN_REVALIDATED);
    const PlanMutationResult rollback =
        transition.governor().begin_rollback(transition.plan, transition.authority());
    RC_REQUIRE(rollback.outcome == Outcome::ROLLBACK_PLAN_CREATED);
    RC_CHECK(step_of(transition.governor(), rollback.plan, StepKind::INSTALL_NEW_ROUTE).has_value());
  }
}

RC_TEST(contract_governor_refused_rollback_changes_nothing) {
  {
    // The compensating plan of an activation does not fit the limits of this
    // coordinator.
    std::vector<StepSpec> steps = {spec_of(StepKind::VALIDATE_TARGET, "target"),
                                   spec_of(StepKind::ACTIVATE_NEW_PATH, "path"),
                                   spec_of(StepKind::FINALIZE, "plan")};
    steps[1].depends_on = {steps[0].key()};
    steps[2].depends_on = {steps[0].key(), steps[1].key()};
    for (const bool steps_limited : {false, true}) {
      ConvergenceLimits limits;
      limits.max_parallel_steps = 1;
      if (steps_limited) {
        limits.max_steps_per_plan = 4;
      } else {
        limits.max_dependencies_per_step = 2;
        limits.max_total_dependencies = 8;
      }
      Transition transition(limits);
      const PlanMutationResult created = create_explicit(transition, steps, 5);
      RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
      transition.plan = created.plan;
      transition.run_through(StepKind::VALIDATE_TARGET);
      (void)transition.dispatch(StepKind::ACTIVATE_NEW_PATH);
      RC_CHECK(!transition.governor()
                    .begin_rollback(transition.plan, transition.authority())
                    .accepted());
      RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::EXECUTING);
      RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::ACTIVATE_NEW_PATH),
                  StepLifecycle::DISPATCHED);
      RC_CHECK(state_loads(transition.governor()));
    }
  }
  {
    Transition transition;
    transition.create();
    transition.run_through(StepKind::INSTALL_NEW_ROUTE);
    transition.path_legality(transition.source, false);
    RC_REQUIRE(transition.governor().begin_rollback(transition.plan, transition.authority()).outcome ==
               Outcome::UNSAFE_ROLLBACK);
    RC_CHECK_EQ(explained(transition.governor(), transition.plan, ExplainKind::ROLLBACK,
                          "rollback_required"),
                std::uint64_t{0});
    RC_CHECK(state_loads(transition.governor()));
  }
}

RC_TEST(contract_governor_rollback_needs_the_bound_policy) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::INSTALL_NEW_ROUTE);
  ConvergencePolicy next = Fixture::policy(1);
  next.generation = ConvergencePolicyGeneration::from_value(2);
  RC_REQUIRE(transition.governor().define_policy(next, transition.authority()).accepted());
  const PlanMutationResult refused =
      transition.governor().begin_rollback(transition.plan, transition.authority());
  RC_CHECK_EQ(refused.outcome, Outcome::UNSAFE_ROLLBACK);
  RC_CHECK(has_condition(refused.conditions, ConditionCode::POLICY_GENERATION_STALE));
  RC_CHECK_EQ(transition.governor().plan_count(), std::size_t{1});
  RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::EXECUTING);
}

RC_TEST(contract_governor_rollback_is_not_done_while_steps_are_applied) {
  {
    Transition transition;
    transition.create();
    transition.run_through(StepKind::ACTIVATE_NEW_PATH);
    transition.fixture.upstream().set_route(transition.source);
    const PlanMutationResult refused =
        transition.governor().begin_rollback(transition.plan, transition.authority());
    RC_CHECK_EQ(refused.outcome, Outcome::UNSAFE_ROLLBACK);
    RC_CHECK_EQ(lifecycle_of(transition.governor(), transition.plan), PlanLifecycle::EXECUTING);
  }
  {
    // Control: nothing was applied, so the rollback is complete at once, and its
    // replay is a replay.
    Transition transition;
    transition.create();
    transition.run_through(StepKind::VALIDATE_TARGET);
    transition.fixture.upstream().set_route(transition.source);
    const AuthorityContext authority = transition.authority();
    RC_CHECK_EQ(transition.governor().begin_rollback(transition.plan, authority).outcome,
                Outcome::ROLLBACK_COMPLETED);
    RC_CHECK_EQ(transition.governor().begin_rollback(transition.plan, authority).outcome,
                Outcome::IDEMPOTENT);
  }
}

RC_TEST(contract_governor_rollback_survives_a_repeated_notice) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::INSTALL_NEW_ROUTE);
  const PlanMutationResult rollback =
      transition.governor().begin_rollback(transition.plan, transition.authority());
  RC_REQUIRE(rollback.outcome == Outcome::ROLLBACK_PLAN_CREATED);
  RouteChangeNotice notice;
  notice.binding = transition.target;
  notice.provenance = Fixture::provenance_for(3);
  const NoticeResult noticed =
      transition.governor().note_route_change(notice, transition.authority());
  RC_CHECK_EQ(noticed.plans_superseded, std::uint32_t{0});
  RC_CHECK_EQ(lifecycle_of(transition.governor(), rollback.plan), PlanLifecycle::READY);
}

RC_TEST(contract_governor_replaced_plan_ends_its_compensation) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::INSTALL_NEW_ROUTE);
  const PlanMutationResult rollback =
      transition.governor().begin_rollback(transition.plan, transition.authority());
  RC_REQUIRE(rollback.outcome == Outcome::ROLLBACK_PLAN_CREATED);
  transition.fixture.publish(transition.reauthorized());
  RC_REQUIRE(transition.fixture
                 .create(transition.source, transition.reauthorized(), 1, transition.next())
                 .outcome == Outcome::PLAN_CREATED);
  RC_CHECK_EQ(lifecycle_of(transition.governor(), rollback.plan), PlanLifecycle::SUPERSEDED);
}

// --- plan creation and lineage -----------------------------------------------

RC_TEST(contract_governor_replacing_a_completed_plan_records_the_lineage) {
  Transition transition;
  transition.create();
  transition.run_through(StepKind::FINALIZE);
  const PlanSummary before = summary_of(transition.governor(), transition.plan);
  transition.fixture.publish(transition.reauthorized());
  const PlanMutationResult replacing = transition.fixture.create(
      transition.source, transition.reauthorized(), 1, transition.next());
  RC_REQUIRE(replacing.outcome == Outcome::PLAN_CREATED);
  const std::optional<ConvergenceSnapshot> replaced =
      transition.governor().snapshot(transition.plan);
  RC_REQUIRE(replaced.has_value());
  RC_CHECK_EQ(replaced->successor, replacing.plan);
  RC_CHECK(replaced->plan_generation.value() > before.generation.value());
  RC_CHECK(state_loads(transition.governor()));
}

RC_TEST(contract_governor_earlier_content_is_answered_as_it_is) {
  Transition transition;
  transition.create();
  transition.fixture.publish(transition.reauthorized());
  const PlanMutationResult second = transition.fixture.create(
      transition.source, transition.reauthorized(), 1, transition.next());
  RC_REQUIRE(second.outcome == Outcome::PLAN_CREATED);
  transition.fixture.publish(transition.target);
  const PlanMutationResult again =
      transition.fixture.create(transition.source, transition.target, 1, transition.next());
  RC_CHECK_EQ(again.outcome, Outcome::IDEMPOTENT);
  RC_CHECK_EQ(again.plan, transition.plan);
  RC_CHECK(lifecycle_of(transition.governor(), second.plan) != PlanLifecycle::SUPERSEDED);
}

RC_TEST(contract_governor_successor_follows_the_newest_plan) {
  // Plan identities are digests, so several routes cover both orders of age.
  for (std::uint64_t route = 1; route <= 8; ++route) {
    Fixture fixture(1);
    RC_REQUIRE(fixture.define_policy(1).accepted());
    std::vector<ConvergencePlanId> plans;
    for (std::uint64_t generation = 2; generation <= 4; ++generation) {
      const RouteBinding source =
          Fixture::binding(route, generation - 1, (route * 10) + generation - 1, 1);
      const RouteBinding target = Fixture::binding(route, generation, (route * 10) + generation, 1);
      fixture.publish_pair(source, target);
      const PlanMutationResult created = fixture.create(source, target, 1, 100 + generation);
      RC_REQUIRE(created.outcome == Outcome::PLAN_CREATED);
      const std::optional<ConvergenceSnapshot> snapshot = fixture.governor().snapshot(created.plan);
      RC_REQUIRE(snapshot.has_value());
      if (!plans.empty()) {
        RC_CHECK_EQ(snapshot->predecessor, plans.back());
      }
      plans.push_back(created.plan);
    }
  }
}

RC_TEST(contract_governor_full_table_answers_a_replay) {
  ConvergenceLimits limits;
  limits.max_plans = 1;
  Transition transition(limits);
  transition.create();
  const PlanMutationResult replay =
      transition.fixture.create(transition.source, transition.target, 1, transition.next());
  RC_CHECK_EQ(replay.outcome, Outcome::IDEMPOTENT);
  RC_CHECK_EQ(replay.plan, transition.plan);
}

RC_TEST(contract_governor_plan_binds_the_published_target) {
  const auto refused = [](const RouteBinding& published, const RouteBinding& requested,
                          Outcome outcome) {
    Transition transition;
    transition.path_legality(requested, true);
    transition.fixture.upstream().set_route(published);
    RC_CHECK_EQ(
        transition.fixture.create(transition.source, requested, 1, transition.next()).outcome,
        outcome);
    RC_CHECK_EQ(transition.governor().plan_count(), std::size_t{0});
  };
  RouteBinding published = Fixture::binding(1, 2, 2, 1);
  refused(published, Fixture::binding(1, 2, 3, 1), Outcome::STALE_ROUTE);
  published.ecmp_group = Fixture::group_for(1);
  published.ecmp_generation = ECMPGroupGeneration::from_value(1);
  published.assignment_generation = AssignmentGeneration::from_value(1);
  RouteBinding other = published;
  other.ecmp_group = Fixture::group_for(2);
  refused(published, other, Outcome::STALE_DEPENDENCY);

  // A request that was written for another epoch is refused as such.
  Transition transition;
  PlanRequest request;
  request.source = transition.source;
  request.target = transition.target;
  request.policy = Fixture::policy(1);
  request.epoch = CoordinatorEpoch::from_value(9);
  request.provenance = Fixture::provenance_for(1);
  RC_CHECK_EQ(transition.governor().create_plan(request, transition.authority()).outcome,
              Outcome::STALE_EPOCH);
}

RC_TEST(contract_governor_attempt_covers_every_step_field) {
  Transition transition;
  RC_REQUIRE(create_explicit(transition, short_plan(), 5).outcome == Outcome::PLAN_CREATED);
  RC_CHECK_EQ(create_explicit(transition, short_plan(), 5).outcome, Outcome::IDEMPOTENT);
  std::vector<StepSpec> other = short_plan();
  other[1].idempotent = false;
  RC_CHECK_EQ(create_explicit(transition, other, 5).outcome, Outcome::ATTEMPT_CONFLICT);
}

RC_TEST(contract_governor_listed_step_order_is_not_state) {
  Transition first;
  Transition second;
  std::vector<StepSpec> reversed = short_plan();
  std::swap(reversed.front(), reversed.back());
  const PlanMutationResult listed = create_explicit(first, short_plan(), 5);
  const PlanMutationResult swapped = create_explicit(second, reversed, 5);
  RC_REQUIRE(listed.outcome == Outcome::PLAN_CREATED);
  RC_REQUIRE(swapped.outcome == Outcome::PLAN_CREATED);
  RC_CHECK_EQ(swapped.plan, listed.plan);
  RC_CHECK_EQ(swapped.digest, listed.digest);
}

// --- completion evidence and attempts ----------------------------------------

RC_TEST(contract_governor_completion_belongs_to_its_worker) {
  Transition transition;
  transition.create();
  Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  ticket.evidence.id = derive_evidence_id(ticket.evidence);
  RC_REQUIRE(transition.fixture.register_worker(2, 2, rc::test::kAllCapabilities).accepted());
  // The second worker presents what the first one would have presented.
  RC_CHECK_EQ(transition.governor().complete_step(ticket.evidence, transition.authority()).outcome,
              Outcome::STALE_WORKER);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::DISPATCHED);
}

RC_TEST(contract_governor_completion_states_what_it_saw) {
  Transition transition;
  transition.create();
  const Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  Ticket wrong = ticket;
  wrong.evidence.applied_route_generation = RouteGeneration::from_value(7);
  RC_CHECK_EQ(transition.complete(wrong).outcome, Outcome::STALE_ROUTE);
  wrong = ticket;
  wrong.evidence.observed_path_authority_generation = PathAuthorityGeneration::from_value(7);
  RC_CHECK_EQ(transition.complete(wrong).outcome, Outcome::STALE_PATH_AUTHORITY);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::DISPATCHED);
  wrong = ticket;
  wrong.evidence.applied_route_generation = ticket.dispatch.spec.route_generation;
  wrong.evidence.observed_path_authority_generation =
      ticket.dispatch.spec.path_authority_generation;
  RC_CHECK_EQ(transition.complete(wrong).outcome, Outcome::STEP_COMPLETED);
}

RC_TEST(contract_governor_evidence_identity_is_its_content) {
  Transition transition;
  transition.create();
  const Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_CHECK_EQ(transition.governor().complete_step(ticket.evidence, transition.authority()).outcome,
              Outcome::MALFORMED_REQUEST);
  // A success without evidence is no failure report.
  RC_CHECK_EQ(transition.governor()
                  .fail_step(transition.plan, ticket.evidence.step, BackendOutcome::APPLIED, "",
                             transition.authority())
                  .outcome,
              Outcome::MALFORMED_REQUEST);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::DISPATCHED);
}

RC_TEST(contract_governor_late_failure_report_is_a_replay) {
  Transition transition;
  transition.create();
  const Ticket first = transition.dispatch(StepKind::VALIDATE_TARGET);
  AuthorityContext report = transition.authority();
  const auto fail = [&transition, &first](const AuthorityContext& authority) {
    return transition.governor()
        .fail_step(transition.plan, first.evidence.step, BackendOutcome::RETRYABLE_FAILURE,
                   "transient", authority)
        .outcome;
  };
  RC_REQUIRE(fail(report) == Outcome::RETRYABLE_FAILURE);
  (void)transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_CHECK_EQ(fail(report), Outcome::IDEMPOTENT);
  // A new report that names the earlier dispatch does not fail the current one.
  report = transition.authority();
  report.expected_step_generation = first.dispatch.step_generation;
  RC_CHECK_EQ(fail(report), Outcome::STALE_STEP);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::DISPATCHED);
}

RC_TEST(contract_governor_dispatch_replay_repeats_the_grant) {
  Transition transition;
  transition.create();
  const std::optional<StepSnapshot> step =
      step_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET);
  RC_REQUIRE(step.has_value());
  const AuthorityContext authority = transition.authority();
  const StepDispatch granted =
      transition.governor().dispatch_step(transition.plan, step->id, authority);
  RC_REQUIRE(granted.outcome == Outcome::STEP_DISPATCHED);
  const StepDispatch replay =
      transition.governor().dispatch_step(transition.plan, step->id, authority);
  RC_CHECK_EQ(replay.outcome, Outcome::IDEMPOTENT);
  RC_CHECK_EQ(replay.step_generation.value(), granted.step_generation.value());
  RC_CHECK_EQ(replay.epoch.value(), granted.epoch.value());
  RC_CHECK(replay.spec.path == granted.spec.path);
}

RC_TEST(contract_governor_reconciliation_is_an_attempt) {
  Transition transition;
  transition.create();
  const Ticket ticket = transition.dispatch(StepKind::VALIDATE_TARGET);
  RC_REQUIRE(transition.complete(ticket, BackendOutcome::AMBIGUOUS).outcome ==
             Outcome::AMBIGUOUS_SIDE_EFFECT);
  const AuthorityContext decision = transition.authority();
  const auto decide = [&transition, &ticket](bool applied, const AuthorityContext& authority) {
    return transition.governor()
        .reconcile_step(transition.plan, ticket.evidence.step, applied, "observed", authority)
        .outcome;
  };
  RC_REQUIRE(decide(false, decision) == Outcome::STEP_RECONCILED);
  RC_REQUIRE(transition.revalidate().accepted());
  RC_REQUIRE(transition.complete(transition.dispatch(StepKind::VALIDATE_TARGET),
                                 BackendOutcome::AMBIGUOUS)
                 .outcome == Outcome::AMBIGUOUS_SIDE_EFFECT);
  // The late repetition of the first decision does not decide the second question.
  RC_CHECK_EQ(decide(false, decision), Outcome::IDEMPOTENT);
  RC_CHECK_EQ(decide(true, decision), Outcome::ATTEMPT_CONFLICT);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::RECONCILIATION_REQUIRED);
  // Nothing is committed to a plan that has ended.
  RC_REQUIRE(transition.governor().revoke_plan(transition.plan, transition.authority()).accepted());
  RC_CHECK_EQ(decide(true, transition.authority()), Outcome::STALE_PLAN);
  RC_CHECK_EQ(state_of(transition.governor(), transition.plan, StepKind::VALIDATE_TARGET),
              StepLifecycle::RECONCILIATION_REQUIRED);
}

RC_TEST(contract_governor_reconciled_step_has_evidence) {
  Transition origin;
  origin.create();
  const Ticket ticket = origin.dispatch(StepKind::VALIDATE_TARGET);
  Fixture restored(1);
  RC_REQUIRE(restored.governor().decode_state(origin.governor().encode_state()).accepted());
  restored.publish_pair(origin.source, origin.target);
  RC_REQUIRE(restored.register_worker(1, 2, rc::test::kAllCapabilities).accepted());
  RC_REQUIRE(restored.governor()
                 .reconcile_step(origin.plan, ticket.evidence.step, true, "observed",
                                 restored.authority(50))
                 .outcome == Outcome::STEP_RECONCILED);
  const std::optional<StepSnapshot> step =
      step_of(restored.governor(), origin.plan, StepKind::VALIDATE_TARGET);
  RC_REQUIRE(step.has_value());
  RC_CHECK_EQ(step->state, StepLifecycle::COMPLETED);
  RC_CHECK(!step->last_evidence.is_nil());
  RC_CHECK_EQ(state_of(restored.governor(), origin.plan, StepKind::PREPARE_NEW_STATE),
              StepLifecycle::READY);
  RC_CHECK(state_loads(restored.governor()));
}

RC_TEST(contract_governor_expected_plan_generation_is_compared) {
  Transition transition;
  transition.create();
  AuthorityContext authority = transition.authority();
  authority.expected_plan_generation = ConvergencePlanGeneration::from_value(99);
  ConvergenceGovernor& governor = transition.governor();
  RC_CHECK_EQ(governor.pause_plan(transition.plan, ConditionCode::NONE, authority).outcome,
              Outcome::STALE_PLAN);
  RC_CHECK_EQ(governor.begin_rollback(transition.plan, authority).outcome, Outcome::STALE_PLAN);
  RC_CHECK_EQ(governor.revoke_plan(transition.plan, authority).outcome, Outcome::STALE_PLAN);
  RC_CHECK_EQ(lifecycle_of(governor, transition.plan), PlanLifecycle::READY);
}

// --- retirement, workers and notices -----------------------------------------

RC_TEST(contract_governor_retired_plan_has_no_open_step) {
  Transition transition;
  transition.create();
  RC_REQUIRE(transition.pause().accepted());
  RC_REQUIRE(transition.governor().retire_plan(transition.plan, transition.authority()).accepted());
  const std::optional<ConvergenceSnapshot> snapshot =
      transition.governor().snapshot(transition.plan);
  RC_REQUIRE(snapshot.has_value());
  for (const StepSnapshot& step : snapshot->steps) {
    RC_CHECK_EQ(step.state, StepLifecycle::RETIRED);
  }
  RC_CHECK_EQ(summary_of(transition.governor(), transition.plan).ready_steps, std::uint32_t{0});
}

RC_TEST(contract_governor_lost_worker_frees_its_place) {
  ConvergenceLimits limits;
  limits.max_workers = 2;
  Fixture fixture(1, CoordinatorEpoch::from_value(1), limits);
  RC_REQUIRE(fixture.register_worker(2, 2, rc::test::kAllCapabilities).accepted());
  RC_CHECK_EQ(fixture.register_worker(3, 3, rc::test::kAllCapabilities).outcome,
              Outcome::RESOURCE_LIMIT);
  RC_REQUIRE(fixture.governor()
                 .fence_session_loss(Fixture::publisher_for(2), Fixture::boot_for(2))
                 .accepted());
  RC_CHECK_EQ(fixture.register_worker(3, 3, rc::test::kAllCapabilities).outcome,
              Outcome::WORKER_REGISTERED);
  RC_CHECK_EQ(fixture.governor().worker_count(), std::size_t{2});
}

RC_TEST(contract_governor_repeated_registration_revives_the_worker) {
  Fixture fixture(1);
  RC_REQUIRE(
      fixture.governor().fence_session_loss(fixture.publisher(), fixture.boot()).accepted());
  // The fixture repeats the attempt of the first registration.
  RC_REQUIRE(fixture.register_worker(1, 1, rc::test::kAllCapabilities).accepted());
  RC_CHECK(fixture.governor().is_worker_live(fixture.publisher(), fixture.boot()));
}

RC_TEST(contract_governor_repeated_notice_moves_nothing) {
  Transition transition;
  transition.create();
  (void)transition.dispatch(StepKind::VALIDATE_TARGET);
  transition.path_legality(transition.target, false);
  PathChangeNotice notice;
  notice.legality.path = transition.target.path;
  notice.legality.generation = transition.target.path_authority_generation;
  notice.provenance = Fixture::provenance_for(3);
  const NoticeResult first =
      transition.governor().note_path_change(notice, transition.authority());
  RC_CHECK_EQ(first.plans_invalidated, std::uint32_t{1});
  RC_CHECK_EQ(first.steps_staled, std::uint32_t{1});
  const PlanSummary before = summary_of(transition.governor(), transition.plan);
  const NoticeResult again =
      transition.governor().note_path_change(notice, transition.authority());
  RC_CHECK_EQ(again.convergence_generation.value(), first.convergence_generation.value());
  RC_CHECK_EQ(summary_of(transition.governor(), transition.plan).generation.value(),
              before.generation.value());
}

RC_TEST(contract_governor_epoch_notice_is_not_an_observation) {
  Transition transition;
  transition.create();
  EpochChangeNotice notice;
  notice.previous = CoordinatorEpoch::from_value(1);
  notice.current = CoordinatorEpoch::from_value(9);
  notice.provenance = Fixture::provenance_for(3);
  RC_CHECK_EQ(transition.governor().note_epoch_change(notice, transition.authority()).outcome,
              Outcome::NO_CHANGE);
  RC_CHECK_EQ(transition.governor().epoch().value(), std::uint64_t{1});
  transition.fixture.upstream().set_epoch(CoordinatorEpoch::from_value(4));
  const NoticeResult applied =
      transition.governor().note_epoch_change(notice, transition.authority());
  RC_CHECK_EQ(applied.outcome, Outcome::EPOCH_ADVANCED);
  RC_CHECK_EQ(transition.governor().epoch().value(), std::uint64_t{4});
  RC_CHECK_EQ(applied.plans_invalidated, std::uint32_t{1});
}
