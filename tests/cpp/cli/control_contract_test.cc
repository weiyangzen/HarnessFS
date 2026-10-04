#include <harnessfs/control/control.hpp>
#include <harnessfs/one_host/assembly.hpp>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

std::filesystem::path make_root(std::string_view name) {
  auto root = std::filesystem::temp_directory_path() /
              ("hfs-control-" + std::string(name) + "-" +
               std::to_string(::getpid()));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  std::filesystem::create_directories(root);
  return root;
}

void make_device(const std::filesystem::path& path, bool signature = false) {
  const int descriptor = ::open(path.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
  CHECK(descriptor >= 0);
  if (descriptor < 0) return;
  CHECK(::ftruncate(descriptor, 1LL << 40) == 0);
  if (signature) {
    const char byte = 'X';
    CHECK(::pwrite(descriptor, &byte, 1, 0) == 1);
  }
  CHECK(::close(descriptor) == 0);
}

void test_plan_apply_identity_and_idempotency() {
  const auto root = make_root("lifecycle");
  const auto disk = root / "disk";
  make_device(disk);
  auto control = make_local_control_plane(root / "state");
  const InitRequest request{"harness", "10.42.0.11", disk.string(), false};

  const auto absent = control->status();
  CHECK(!absent);
  CHECK(absent.error().code == Errc::not_initialized);

  const auto first = control->plan_initialize(request);
  const auto second = control->plan_initialize(request);
  CHECK(first);
  CHECK(second);
  if (!first || !second) return;
  CHECK(first.value() == second.value());
  CHECK(first.value().destructive);
  CHECK(first.value().topology_epoch == 0);
  CHECK(first.value().device.path == std::filesystem::canonical(disk));
  CHECK(first.value().device.signatures.empty());
  CHECK(valid_plan_hash(first.value().hash));
  CHECK(hash_plan(first.value()) == first.value().hash);
  CHECK(format_plan(first.value()).find("NO_CHANGES_APPLIED") !=
        std::string::npos);
  CHECK(format_plan(first.value()).find(first.value().device.stable_id) !=
        std::string::npos);

  auto tampered = first.value();
  tampered.intent += " changed";
  const auto rejected = control->apply(tampered);
  CHECK(!rejected);
  CHECK(rejected.error().code == Errc::stale_plan);
  CHECK(!control->status());
  tampered.hash = hash_plan(tampered);
  const auto forged = control->apply(tampered);
  CHECK(!forged);
  CHECK(forged.error().code == Errc::stale_plan);
  CHECK(!control->status());

  const auto applied = control->apply(first.value());
  CHECK(applied);
  if (!applied) return;
  CHECK(applied.value().changed);
  const auto status = control->status();
  CHECK(status);
  if (!status) return;
  CHECK(status.value().cluster_id == first.value().cluster_id);
  CHECK(status.value().phase == ClusterPhase::serving);
  CHECK(status.value().writable);
  CHECK(status.value().healthy_nodes == 1);
  CHECK(status.value().topology_epoch == 1);
  struct stat state_metadata {};
  CHECK(::stat((root / "state" / "control.state").c_str(),
               &state_metadata) == 0);
  CHECK((state_metadata.st_mode & 0777) == 0644);
  const auto rendered = format_status(status.value());
  CHECK(rendered.find("EDITION Community  VALIDATED 2-4") !=
        std::string::npos);
  CHECK(rendered.find("WRITE yes") != std::string::npos);
  CHECK(std::count(rendered.begin(), rendered.end(), '\n') == 2);

  const auto retry_plan = control->plan_initialize(request);
  CHECK(retry_plan);
  if (retry_plan) CHECK(retry_plan.value().hash == first.value().hash);
  const auto retried = control->apply(first.value());
  CHECK(retried);
  if (retried) CHECK(!retried.value().changed);

  const auto conflicting = control->plan_initialize(
      {"other", "10.42.0.11", disk.string(), false});
  CHECK(!conflicting);
  CHECK(conflicting.error().code == Errc::already_initialized);
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

void test_hash_contract_and_competing_initialization() {
  CHECK(hash_plan(Plan{}) ==
        "sha256:429ce05c4a34aabf1d6a012af79e475e72321633ed7bfdcf38291db4742c081f");
  const auto root = make_root("concurrent-init");
  const auto disk = root / "disk";
  make_device(disk);
  auto planner = make_local_control_plane(root / "state");
  const auto first = planner->plan_initialize(
      {"first", "10.0.0.1", disk.string(), false});
  const auto second = planner->plan_initialize(
      {"second", "10.0.0.2", disk.string(), false});
  CHECK(first);
  CHECK(second);
  if (!first || !second) return;

  const pid_t child = ::fork();
  CHECK(child >= 0);
  if (child == 0) {
    auto control = make_local_control_plane(root / "state");
    const auto result = control->apply(first.value());
    ::_exit(result ? 0 : result.error().code == Errc::already_initialized ? 10
                                                                         : 20);
  }
  if (child > 0) {
    auto control = make_local_control_plane(root / "state");
    const auto result = control->apply(second.value());
    int child_status = 0;
    CHECK(::waitpid(child, &child_status, 0) == child);
    CHECK(WIFEXITED(child_status));
    const int child_code =
        WIFEXITED(child_status) ? WEXITSTATUS(child_status) : 20;
    const int parent_code =
        result ? 0 : result.error().code == Errc::already_initialized ? 10 : 20;
    CHECK((child_code == 0 && parent_code == 10) ||
          (child_code == 10 && parent_code == 0));
    const auto status = control->status();
    CHECK(status);
    if (status) {
      CHECK(status.value().name == "first" || status.value().name == "second");
    }
  }
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

void test_scrub_fsck_and_stale_device_guard() {
  const auto root = make_root("maintenance");
  const auto disk = root / "disk";
  make_device(disk);
  auto control = make_local_control_plane(root / "state");
  const auto initialization = control->plan_initialize(
      {"harness", "host.example:7443", disk.string(), false});
  CHECK(initialization);
  if (!initialization || !control->apply(initialization.value())) return;

  const auto check_result = control->fsck_check();
  CHECK(check_result);
  if (check_result) CHECK(!check_result.value().changed);

  const auto scrub = control->plan_scrub();
  CHECK(scrub);
  if (scrub) {
    CHECK(!scrub.value().destructive);
    CHECK(control->apply(scrub.value()).value().changed);
    CHECK(!control->apply(scrub.value()).value().changed);
  }
  const auto repair = control->plan_fsck_repair();
  CHECK(repair);
  if (repair) {
    CHECK(repair.value().destructive);
    CHECK(format_plan(repair.value()).find("action=fsck-repair") !=
          std::string::npos);
    CHECK(control->apply(repair.value()).value().changed);
    CHECK(!control->apply(repair.value()).value().changed);
  }

  const auto stale = control->plan_scrub();
  CHECK(stale);
  std::filesystem::resize_file(disk, 512ULL * 1024ULL * 1024ULL * 1024ULL);
  if (stale) {
    const auto result = control->apply(stale.value());
    CHECK(!result);
    CHECK(result.error().code == Errc::identity_changed);
  }
  CHECK(!control->fsck_check());

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

void test_existing_signature_requires_explicit_intent() {
  const auto root = make_root("signatures");
  const auto disk = root / "disk";
  make_device(disk, true);
  auto control = make_local_control_plane(root / "state");
  const auto guarded = control->plan_initialize(
      {"harness", "10.0.0.1", disk.string(), false});
  CHECK(guarded);
  if (!guarded) return;
  CHECK(guarded.value().device.signatures.size() == 1);
  CHECK(format_plan(guarded.value()).find("nonzero-leading-4KiB") !=
        std::string::npos);
  const auto refused = control->apply(guarded.value());
  CHECK(!refused);
  CHECK(refused.error().code == Errc::signatures_present);
  CHECK(!control->status());

  const auto explicit_plan = control->plan_initialize(
      {"harness", "10.0.0.1", disk.string(), true});
  CHECK(explicit_plan);
  if (explicit_plan) CHECK(control->apply(explicit_plan.value()));

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

void test_joined_member_projection_is_durable_and_monotonic() {
  const auto root = make_root("joined-member");
  const auto disk = root / "disk";
  make_device(disk);
  constexpr std::string_view cluster = "cluster-community-test";
  CHECK(harnessfs::one_host::initialize(disk, cluster));
  CHECK(harnessfs::one_host::promote_serving(disk, cluster));

  const auto state = root / "state";
  auto first = persist_joined_member_status(
      state, cluster, "node-storage-2", "storage-2", "joined-via:test",
      disk.string(), 2, 2, 2);
  CHECK(first.code == Errc::none);
  auto control = make_local_control_plane(state);
  auto status = control->status();
  CHECK(status);
  if (status) {
    CHECK(status.value().cluster_id == cluster);
    CHECK(status.value().node_id == "node-storage-2");
    CHECK(status.value().phase == ClusterPhase::serving);
    CHECK(status.value().topology_epoch == 2);
    CHECK(status.value().healthy_nodes == 2);
    CHECK(status.value().total_nodes == 2);
  }
  auto retry = persist_joined_member_status(
      state, cluster, "node-storage-2", "storage-2", "joined-via:test",
      disk.string(), 2, 2, 2);
  CHECK(retry.code == Errc::none);
  auto stale = persist_joined_member_status(
      state, cluster, "node-storage-2", "storage-2", "joined-via:test",
      disk.string(), 1, 1, 2);
  CHECK(stale.code == Errc::stale_plan);
  auto wrong_identity = persist_joined_member_status(
      state, cluster, "node-other", "storage-2", "joined-via:test",
      disk.string(), 3, 2, 2);
  CHECK(wrong_identity.code == Errc::already_initialized);

  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

}  // namespace

int main() {
  CHECK(::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1) == 0);
  test_plan_apply_identity_and_idempotency();
  test_hash_contract_and_competing_initialization();
  test_scrub_fsck_and_stale_device_guard();
  test_existing_signature_requires_explicit_intent();
  test_joined_member_projection_is_durable_and_monotonic();
  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
  return failures == 0 ? 0 : 1;
}
