#include <harnessfs/control/control.hpp>

#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs::control;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

class FakeControl final : public ControlPlane {
 public:
  Result<ClusterStatus> status() override {
    ClusterStatus value;
    value.cluster_id = "cluster-identity";
    value.node_id = "node-identity";
    value.name = "harness";
    value.phase = ClusterPhase::serving;
    value.topology_epoch = 9;
    value.healthy_nodes = 4;
    value.total_nodes = 4;
    value.healthy_voters = 3;
    value.total_voters = 3;
    value.writable = true;
    value.self_healing = false;
    value.self_healing_reason = "no spare host";
    value.device = {"/dev/explicit", "wwn-exact", 1000, {}};
    return Result<ClusterStatus>::success(std::move(value));
  }

  Result<Plan> plan_initialize(const InitRequest& request) override {
    Plan plan;
    plan.action = PlanAction::initialize;
    plan.intent = "test initialization";
    plan.destructive = true;
    plan.cluster_id = "new-cluster";
    plan.device = {request.disk, "serial-123", 1234, {}};
    plan.parameters = {{"advertise", request.advertise},
                       {"allow_existing_signatures", "no"},
                       {"name", request.name}};
    plan.hash = hash_plan(plan);
    return Result<Plan>::success(std::move(plan));
  }

  Result<Plan> plan_scrub() override { return maintenance(PlanAction::scrub); }
  Result<Plan> plan_fsck_repair() override {
    return maintenance(PlanAction::fsck_repair);
  }
  Result<Receipt> apply(const Plan& plan) override {
    ++applies;
    return Result<Receipt>::success(
        {std::string(to_string(plan.action)), plan.hash, applies == 1,
         "accepted"});
  }
  Result<Receipt> mount(std::string_view mountpoint) override {
    return Result<Receipt>::success(
        {"mount", std::string(mountpoint), true, "mounted"});
  }
  Result<Receipt> unmount() override {
    return Result<Receipt>::success(
        {"unmount", "/hfs", true, "unmounted"});
  }
  Result<Receipt> fsck_check() override {
    return Result<Receipt>::success(
        {"fsck", "cluster-identity", false, "filesystem clean"});
  }

  int applies{};

 private:
  Result<Plan> maintenance(PlanAction action) {
    Plan plan;
    plan.action = action;
    plan.intent = "test maintenance";
    plan.destructive = action == PlanAction::fsck_repair;
    plan.cluster_id = "cluster-identity";
    plan.topology_epoch = 9;
    plan.device = {"/dev/explicit", "wwn-exact", 1000, {}};
    plan.hash = hash_plan(plan);
    return Result<Plan>::success(std::move(plan));
  }
};

void install_probe(CommandRegistry& registry, ControlPlane&) {
  (void)registry.add("probe", "item-local registration probe",
                     [](Arguments, std::ostream& output, std::ostream&) {
                       output << "probe-called\n";
                       return 0;
                     });
}

const ExtensionRegistration probe_extension{"test.item-local-probe.v1",
                                             install_probe};

int run(const CommandRegistry& registry,
        std::initializer_list<std::string_view> arguments,
        std::string& output, std::string& error) {
  const std::vector<std::string_view> values(arguments);
  std::ostringstream stdout_stream;
  std::ostringstream stderr_stream;
  const int result =
      registry.dispatch(values, stdout_stream, stderr_stream);
  output = stdout_stream.str();
  error = stderr_stream.str();
  return result;
}

}  // namespace

int main() {
  FakeControl control;
  CommandRegistry registry;
  std::string registration_error;
  CHECK(install_registered_extensions(registry, control, &registration_error));
  CHECK(registration_error.empty());
  const auto help = registry.help();
  for (const auto command : {"init", "mount", "unmount", "status", "scrub",
                             "fsck", "probe"}) {
    CHECK(help.find(command) != std::string::npos);
  }
  CHECK(!registry.add("status", "duplicate", [](Arguments, std::ostream&,
                                                 std::ostream&) { return 0; }));

  std::string output;
  std::string error;
  CHECK(run(registry, {"probe"}, output, error) == 0);
  CHECK(output == "probe-called\n");
  CHECK(run(registry, {"status"}, output, error) == 0);
  CHECK(output.find("HEALTH OK  NODES 4/4  EDITION Community  VALIDATED 2-4") !=
        std::string::npos);
  CHECK(run(registry, {"mount", "/hfs"}, output, error) == 0);
  CHECK(output.find("identity=/hfs changed=yes") != std::string::npos);
  CHECK(run(registry, {"unmount"}, output, error) == 0);
  CHECK(output.find("UNMOUNT identity=/hfs changed=yes") != std::string::npos);
  CHECK(run(registry, {"fsck"}, output, error) == 0);
  CHECK(output.find("FSCK CLEAN") != std::string::npos);

  CHECK(run(registry,
            {"init", "--name", "harness", "--advertise", "10.42.0.11",
             "--disk", "/dev/explicit"},
            output, error) == 0);
  CHECK(output.find("destructive=yes") != std::string::npos);
  CHECK(output.find("stable_id=\"serial-123\"") != std::string::npos);
  CHECK(output.find("NO_CHANGES_APPLIED") != std::string::npos);

  auto scrub = control.plan_scrub();
  CHECK(scrub);
  if (scrub) {
    CHECK(run(registry, {"scrub", "--apply", scrub.value().hash}, output,
              error) == 0);
    CHECK(output.find("APPLIED action=scrub") != std::string::npos);
  }
  CHECK(run(registry, {"fsck", "--repair"}, output, error) == 0);
  CHECK(output.find("action=fsck-repair destructive=yes") != std::string::npos);
  CHECK(run(registry,
            {"scrub", "--apply",
             "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
            output, error) == 3);
  CHECK(error.find("stale_plan") != std::string::npos);
  CHECK(run(registry, {"unknown"}, output, error) == 2);
  CHECK(error.find("unknown command") != std::string::npos);
  return failures == 0 ? 0 : 1;
}
