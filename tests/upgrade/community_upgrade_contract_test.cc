#include "compatibility/community_upgrade.hpp"
#include "tests/upgrade/test_support.hpp"

#include <harnessfs/format/formats.hpp>
#include <harnessfs/upgrade/feature_gate.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

using namespace harnessfs::upgrade;
using namespace harnessfs::upgrade::test;

constexpr harnessfs::format::Byte kPersistentV10[] = {
#include "../fixtures/formats/persistent_v1.inc"
};
constexpr harnessfs::format::Byte kWireV10[] = {
#include "../fixtures/formats/wire_v1_0.inc"
};
constexpr harnessfs::format::Byte kWireV11[] = {
#include "../fixtures/formats/wire_v1_1.inc"
};

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) check(static_cast<bool>(expression), #expression, __LINE__)

void test_declared_compatibility_matrix() {
  CHECK(to_string(kPreviousMinor) == "1.0");
  CHECK(to_string(kCurrentMinor) == "1.1");
  CHECK(supported_source({1, 0}));
  CHECK(!supported_source({0, 9}));
  CHECK(supported_source({1, 1}));
  CHECK(supported_source({2, 0}));
  CHECK(!supported_source({2, 1}));
  CHECK(!supported_source({2, 2}));
  CHECK(supported_target({1, 1}));
  CHECK(supported_target({2, 0}));
  CHECK(!supported_target({2, 1}));
  CHECK(supported_target({2, 2}));
  CHECK(understood_format_features(kPreviousMinor) == 0);
  CHECK(understood_format_features(kCurrentMinor) == kCurrentFormatFeature);
  CHECK(understood_format_features(kCommunityV2Version) ==
        kCommunityV2FeatureMask);
  CHECK(understood_format_features(kWave6V22Version) == kWave6V22FullMask);

  const auto root = std::filesystem::path(__FILE__).parent_path()
                        .parent_path()
                        .parent_path();
  std::ifstream input(root / "compatibility/community-upgrade-v1.json");
  const std::string manifest(std::istreambuf_iterator<char>(input), {});
  CHECK(input.good() || input.eof());
  CHECK(manifest.find("\"current_minor\": \"1.1\"") != std::string::npos);
  CHECK(manifest.find("\"supported_prior_minors\": [\"1.0\"]") !=
        std::string::npos);
  CHECK(manifest.find("\"automatic_format_activation\": false") !=
        std::string::npos);
}

void test_real_wire_and_persistent_codecs_span_the_skew() {
  namespace format = harnessfs::format;
  CHECK((format::kPersistentVersion == format::SchemaVersion{1, 0}));
  CHECK((format::kWireVersion == format::SchemaVersion{1, 1}));
  const auto negotiated =
      negotiate_peer_wire(kCurrentMinor, kCurrentFormatFeature, kPreviousMinor, 0);
  CHECK(negotiated.compatible);
  CHECK((negotiated.selected == format::SchemaVersion{1, 0}));
  CHECK(negotiated.mutually_supported_features == 0);

  const auto persistent = format::decode_persistent(kPersistentV10);
  CHECK(persistent);
  CHECK(format::encode_persistent(persistent.value()).value() ==
        format::Bytes(std::begin(kPersistentV10), std::end(kPersistentV10)));
  const auto old_wire = format::decode_wire(kWireV10);
  CHECK(old_wire);
  CHECK((old_wire.value().version == format::SchemaVersion{1, 0}));
  const auto current_wire =
      format::decode_wire(kWireV11, kCurrentFormatFeature | 2U | 4U);
  CHECK(current_wire);
  CHECK((current_wire.value().version == format::SchemaVersion{1, 1}));
}

void test_availability_is_separate_from_writability() {
  for (std::size_t storage = 2; storage <= 4; ++storage) {
    auto view = community_topology(storage);
    for (const auto& node : view.nodes) {
      const auto status = assess_availability(view, node.identity);
      CHECK(status.metadata_quorum);
      CHECK(status.every_layout_readable);
      CHECK(status.reads_available);
      if (node.storage) CHECK(!status.every_layout_writable);
    }
  }
}

void test_plan_is_canary_first_and_stale_safe() {
  auto view = community_topology(4);
  auto plan = make_plan(view);
  CHECK(plan);
  CHECK(plan.value().node_order.front() == "node-2");
  CHECK(plan.value().node_order.size() == view.nodes.size());
  CHECK(plan.value().initial_format_features == 0);
  CHECK(plan.value().id.starts_with("community-upgrade-v1:"));

  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  const auto stale = coordinator.start(plan.value(), "wrong-confirmation");
  CHECK(!stale);
  CHECK(stale.error().code == Errc::stale_plan);
  auto changed = plan.value();
  changed.topology_epoch++;
  const auto changed_start = coordinator.start(changed, changed.id);
  CHECK(!changed_start);
  CHECK(changed_start.error().code == Errc::stale_plan);

  const auto started = coordinator.start(plan.value(), plan.value().id);
  CHECK(started);
  CHECK(started.value().phase == Phase::preflight);
}

void test_full_upgrade_and_explicit_feature_gate() {
  auto view = community_topology(3);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  auto plan = make_plan(view);
  CHECK(plan);
  CHECK(coordinator.start(plan.value(), plan.value().id));
  const auto complete = finish(coordinator);
  CHECK(complete);
  CHECK(complete.value().phase == Phase::complete);
  CHECK(port.view.active_format_features == 0);
  CHECK(port.installs == port.view.nodes.size());
  CHECK(std::all_of(port.view.nodes.begin(), port.view.nodes.end(),
                    [](const NodeState& node) {
                      return node.version == kCurrentMinor && node.online &&
                             !node.queues_drained && node.self_test_passed &&
                             node.data_clean;
                    }));

  const auto wrong_confirmation = coordinator.commit_format_features(
      kCurrentFormatFeature, "wrong");
  CHECK(!wrong_confirmation);
  CHECK(wrong_confirmation.error().code == Errc::feature_gate_rejected);
  const auto activated = coordinator.commit_format_features(
      kCurrentFormatFeature, plan.value().id);
  CHECK(activated);
  CHECK(!activated.value().rollback_window_open);
  CHECK(port.view.active_format_features == kCurrentFormatFeature);
  const auto rollback = coordinator.begin_rollback();
  CHECK(!rollback);
  CHECK(rollback.error().code == Errc::rollback_blocked);
}

void test_preflight_rejects_unsafe_inputs() {
  auto unsupported = community_topology(3);
  for (auto& node : unsupported.nodes) node.version = {0, 9};
  auto plan = make_plan(unsupported);
  CHECK(!plan);
  CHECK(plan.error().code == Errc::unsupported_source);

  auto snapshot_missing = community_topology(3);
  snapshot_missing.evidence.snapshot_read_probe = false;
  plan = make_plan(snapshot_missing);
  CHECK(!plan);
  CHECK(plan.error().code == Errc::preflight_rejected);

  auto unsafe_gc = community_topology(3);
  unsafe_gc.evidence.gc_delete_in_progress = true;
  plan = make_plan(unsafe_gc);
  CHECK(!plan);
  CHECK(plan.error().code == Errc::preflight_rejected);

  auto two_without_witness = community_topology(2);
  two_without_witness.nodes.pop_back();
  plan = make_plan(two_without_witness);
  CHECK(!plan);
  CHECK(plan.error().code == Errc::preflight_rejected);

  auto active_new_format = community_topology(3);
  active_new_format.active_format_features = kCurrentFormatFeature;
  plan = make_plan(active_new_format);
  CHECK(!plan);
  CHECK(plan.error().code == Errc::rollback_blocked);
}

void test_gc_proof_allows_only_fully_authorized_delete() {
  auto view = community_topology(3);
  view.evidence.gc_delete_in_progress = true;
  view.evidence.gc_reachability_proven = true;
  view.evidence.gc_quorum_authorized = true;
  view.evidence.gc_reader_grace_drained = true;
  CHECK(view.evidence.gc_safe());
  CHECK(view.evidence.complete());
  CHECK(make_plan(view));
  view.evidence.gc_reader_grace_drained = false;
  CHECK(!view.evidence.gc_safe());
  CHECK(!make_plan(view));
}

}  // namespace

int main() {
  test_declared_compatibility_matrix();
  test_real_wire_and_persistent_codecs_span_the_skew();
  test_availability_is_separate_from_writability();
  test_plan_is_canary_first_and_stale_safe();
  test_full_upgrade_and_explicit_feature_gate();
  test_preflight_rejects_unsafe_inputs();
  test_gc_proof_allows_only_fully_authorized_delete();
  return failures == 0 ? 0 : 1;
}
