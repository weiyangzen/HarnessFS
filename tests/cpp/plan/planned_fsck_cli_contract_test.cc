#include <harnessfs/control/control.hpp>

#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#include <unistd.h>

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
    ClusterStatus status;
    status.cluster_id = "cluster-cli";
    status.node_id = "node-cli";
    status.topology_epoch = 17;
    status.device = {"/dev/not-authoritative", "wwn-cli", 9'000'000, {}};
    return Result<ClusterStatus>::success(std::move(status));
  }

  Result<Plan> plan_fsck_repair() override {
    Plan plan;
    plan.action = PlanAction::fsck_repair;
    plan.intent = "verified repair";
    plan.destructive = true;
    plan.cluster_id = "cluster-cli";
    plan.topology_epoch = 17;
    plan.device = {"/dev/not-authoritative", "wwn-cli", 9'000'000, {}};
    plan.hash = hash_plan(plan);
    return Result<Plan>::success(std::move(plan));
  }

  Result<Receipt> apply(const Plan&) override {
    ++applies;
    return Result<Receipt>::success(
        {"fsck-repair", "cluster-cli", true, "repair committed"});
  }

  Result<Plan> plan_initialize(const InitRequest&) override {
    return Result<Plan>::failure(Errc::invalid_argument);
  }
  Result<Plan> plan_scrub() override {
    return Result<Plan>::failure(Errc::invalid_argument);
  }
  Result<Receipt> mount(std::string_view) override {
    return Result<Receipt>::failure(Errc::invalid_argument);
  }
  Result<Receipt> fsck_check() override {
    return Result<Receipt>::failure(Errc::invalid_argument);
  }

  int applies{};
};

int run(const CommandRegistry& registry,
        std::initializer_list<std::string_view> arguments,
        std::string& output, std::string& errors) {
  const std::vector<std::string_view> values(arguments);
  std::ostringstream output_stream;
  std::ostringstream error_stream;
  const int status = registry.dispatch(values, output_stream, error_stream);
  output = output_stream.str();
  errors = error_stream.str();
  return status;
}

std::string field(std::string_view output, std::string_view name) {
  const auto start = output.find(name);
  if (start == std::string_view::npos) return {};
  const auto value_start = start + name.size();
  const auto end = output.find_first_of(" \n", value_start);
  return std::string(output.substr(value_start, end - value_start));
}

}  // namespace

int main() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-planned-fsck-cli-" + std::to_string(::getpid()));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  CHECK(::setenv("HFS_STATE_DIRECTORY", root.c_str(), 1) == 0);

  FakeControl control;
  CommandRegistry registry;
  std::string registration_error;
  CHECK(install_registered_extensions(registry, control, &registration_error));
  CHECK(registry.help().find("plan-fsck") != std::string::npos);

  std::string output;
  std::string errors;
  CHECK(run(registry,
            {"plan-fsck", "--plan", "--issued-at", "1000000000",
             "--expires-at", "4000000000"},
            output, errors) == 0);
  CHECK(errors.empty());
  CHECK(output.find("NO_CHANGES_APPLIED") != std::string::npos);
  CHECK(output.find("\"cluster_id\":\"cluster-cli\"") !=
        std::string::npos);
  CHECK(output.find("\"stable_id\":\"wwn-cli\"") != std::string::npos);
  const auto plan_id = field(output, "id=");
  const auto issued_at = field(output, "issued_at=");
  const auto expires_at = field(output, "expires_at=");
  CHECK(!plan_id.empty() && issued_at == "1000000000" &&
        expires_at == "4000000000");
  CHECK(control.applies == 0);

  CHECK(run(registry,
            {"plan-fsck", "--apply", plan_id, "--issued-at",
             "1000000001", "--expires-at", "4000000000"},
            output, errors) == 3);
  CHECK(errors.find("unplanned") != std::string::npos);
  CHECK(control.applies == 0);

  CHECK(run(registry,
            {"plan-fsck", "--apply",
             "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "--issued-at", "1000000000", "--expires-at", "4000000000"},
            output, errors) == 3);
  CHECK(errors.find("unplanned") != std::string::npos);
  CHECK(control.applies == 0);

  CHECK(run(registry,
            {"plan-fsck", "--apply", plan_id, "--issued-at",
             issued_at, "--expires-at", expires_at},
            output, errors) == 0);
  CHECK(output.find("APPLIED plan=") != std::string::npos);
  CHECK(control.applies == 1);

  CHECK(run(registry,
            {"plan-fsck", "--apply", plan_id, "--issued-at",
             issued_at, "--expires-at", expires_at},
            output, errors) == 3);
  CHECK(errors.find("replayed") != std::string::npos);
  CHECK(control.applies == 1);

  CHECK(run(registry,
            {"plan-fsck", "--apply", plan_id, "--issued-at", "1",
             "--expires-at", "2"},
            output, errors) == 3);
  CHECK(control.applies == 1);

  ::unsetenv("HFS_STATE_DIRECTORY");
  std::filesystem::remove_all(root, ignored);
  return failures == 0 ? 0 : 1;
}
