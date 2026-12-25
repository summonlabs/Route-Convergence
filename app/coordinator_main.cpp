// Route Convergence coordinator service.
//
// Serves exactly one authoritative convergence governor over loopback.  It is not
// a consensus participant: one coordinator owns the durable store at a time and
// stale epochs are fenced by epoch comparison.

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <system_error>
#include <thread>

#include "rc/rc.hpp"
#include "rc/server.hpp"
#include "support.hpp"

namespace {

std::atomic<bool> g_stop{false};

void on_signal(int) { g_stop.store(true); }

// Ends the service when a signal asks for it.
class StopWatch {
 public:
  explicit StopWatch(rc::CoordinatorServer& server)
      : thread_([this, &server]() {
          while (!done_.load()) {
            if (g_stop.load()) {
              server.stop();
              return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
          }
        }) {}
  ~StopWatch() {
    done_.store(true);
    thread_.join();
  }
  StopWatch(const StopWatch&) = delete;
  StopWatch& operator=(const StopWatch&) = delete;

 private:
  std::atomic<bool> done_{false};
  std::thread thread_;
};

}  // namespace

int main(int argc, char** argv) {
  using namespace rc;
  using namespace rc::app;

  const CommandLine line = CommandLine::parse(argc, argv);
  if (line.has("help")) {
    print_line("usage: rc_coordinator [--port N] [--store PATH] [--epoch N]");
    print_line("                      [--synthetic | --no-synthetic] [--max-requests N]");
    print_line("                      [--recover] [--no-store] [--receive-deadline-ms N]");
    print_line("                      [--fabric HEX] [--namespace HEX]");
    return 0;
  }

  constexpr std::uint64_t kAnyDeadline = 0xFFFFFFFFull;
  std::string problem = line.option_defect(
      {"store", "fabric", "namespace"}, {"port", "epoch", "max-requests", "receive-deadline-ms"},
      {"synthetic", "no-synthetic", "recover", "no-store"});
  const std::uint64_t port = problem.empty() ? line.u64("port", 0, 65535) : 0;
  const std::uint64_t epoch_value = problem.empty() ? line.u64("epoch", 1) : 1;
  const std::uint64_t deadline_ms =
      problem.empty() ? line.u64("receive-deadline-ms", 5000, kAnyDeadline) : 5000;
  const bool use_synthetic = !line.switched("no-synthetic");
  const bool recover = line.switched("recover");
  const std::string store =
      line.switched("no-store") ? std::string{} : line.value_or("store", std::string{});
  const std::optional<FabricId> fabric =
      line.has("fabric") ? parse_id<FabricId>(line.value_or("fabric", std::string{}))
                         : fabric_for(1);
  const std::optional<RoutingNamespaceId> routing_namespace =
      line.has("namespace")
          ? parse_id<RoutingNamespaceId>(line.value_or("namespace", std::string{}))
          : namespace_for(1);
  if (problem.empty()) {
    if (!line.positional().empty()) {
      problem = "unexpected argument " + line.positional().front();
    } else if (epoch_value == 0) {
      problem = "--epoch starts at 1";
    } else if (deadline_ms == 0) {
      problem = "--receive-deadline-ms starts at 1";
    } else if (line.switched("synthetic") && !use_synthetic) {
      problem = "--synthetic contradicts --no-synthetic";
    } else if (recover && store.empty()) {
      problem = "--recover needs a store";
    } else if (!fabric.has_value()) {
      problem = "--fabric needs an identity";
    } else if (!routing_namespace.has_value()) {
      problem = "--namespace needs an identity";
    }
  }
  if (!problem.empty()) {
    print_line("RC_COORDINATOR_ERROR code=MALFORMED_PAYLOAD detail=" + problem);
    return 2;
  }

  SyntheticUpstream synthetic(CoordinatorEpoch::from_value(epoch_value));

  GovernorOptions options;
  options.initial_epoch = CoordinatorEpoch::from_value(epoch_value);
  options.store_path = store;
  options.autosave = !store.empty();
  options.fabric = *fabric;
  options.routing_namespace = *routing_namespace;

  std::string reason;
  if (!ConvergenceGovernor::validate_options(options, reason)) {
    print_line("RC_COORDINATOR_ERROR code=INTERNAL_INVARIANT detail=" + reason);
    return 2;
  }

  ConvergenceGovernor governor(synthetic, synthetic, synthetic, options);

  bool recovered = false;
  std::error_code status_code;
  const std::filesystem::file_status status =
      store.empty() ? std::filesystem::file_status(std::filesystem::file_type::not_found)
                    : std::filesystem::status(store, status_code);
  if (status.type() == std::filesystem::file_type::none) {
    // Not known to be missing: starting empty would overwrite it.
    print_line("RC_COORDINATOR_ERROR code=STORE_IO detail=store cannot be examined: " +
               status_code.message());
    return 3;
  }
  const bool store_exists = std::filesystem::exists(status);
  if (store_exists && !recover) {
    // Serving without it would replace the stored plans and take the epoch back.
    print_line("RC_COORDINATOR_ERROR code=STORE_IO detail=store exists, --recover is required");
    return 3;
  }
  if (store_exists) {
    const PlanMutationResult loaded = governor.load(store);
    recovered = loaded.accepted();
    if (!recovered) {
      std::string detail;
      for (const Condition& condition : loaded.conditions.entries()) {
        if (!detail.empty()) {
          detail += " | ";
        }
        detail += condition.render();
      }
      print_line(std::string("RC_COORDINATOR_ERROR code=STORE_STRUCTURE detail=") + detail);
      return 3;
    }
  }

  CoordinatorServerOptions server_options;
  server_options.port = static_cast<std::uint16_t>(port);
  server_options.store_path = store;
  server_options.autosave = !store.empty();
  server_options.synthetic_upstream = use_synthetic ? &synthetic : nullptr;
  server_options.max_requests = line.u64("max-requests", 0);
  server_options.receive_deadline_ms = static_cast<std::uint32_t>(deadline_ms);
  server_options.limits = options.limits;

  CoordinatorServer server(governor, server_options);
  std::string error;
  if (!server.start(error)) {
    print_line("RC_COORDINATOR_ERROR code=TRANSPORT_FAILURE detail=" + error);
    return 4;
  }
  // The epoch and the recovered state are durable before they are announced, and only
  // once the port is bound: a start that fails leaves the store as it was.
  if (!store.empty() && !governor.save(store).accepted()) {
    print_line("RC_COORDINATOR_ERROR code=STORE_IO detail=store could not be written");
    return 5;
  }
  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);
#ifdef SIGBREAK
  std::signal(SIGBREAK, on_signal);
#endif

  print_line("RC_COORDINATOR_READY port=" + std::to_string(server.port()) +
             " epoch=" + std::to_string(governor.epoch().value()) +
             " recovered=" + std::to_string(recovered ? 1 : 0) +
             " synthetic=" + std::to_string(use_synthetic ? 1 : 0));

  {
    const StopWatch watch(server);
    server.serve();
  }
  server.stop();

  if (!store.empty()) {
    const PlanMutationResult saved = governor.save(store);
    if (!saved.accepted()) {
      print_line("RC_COORDINATOR_ERROR code=STORE_IO detail=final save failed");
      return 5;
    }
  }
  print_line("RC_COORDINATOR_EXIT handled=" + std::to_string(server.handled_requests()) +
             " epoch=" + std::to_string(governor.epoch().value()));
  return 0;
}
