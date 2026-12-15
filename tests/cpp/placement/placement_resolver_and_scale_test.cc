#include <harnessfs/format/formats.hpp>
#include <harnessfs/placement/planner.hpp>
#include <harnessfs/placement/resolver.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
namespace ports = harnessfs::platform::ports;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

constexpr bool is_optimized_non_sanitizer() noexcept {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  return false;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  return false;
#elif defined(__OPTIMIZE__)
  return true;
#else
  return false;
#endif
#elif defined(__OPTIMIZE__)
  return true;
#else
  return false;
#endif
}

ports::Digest256 make_digest(std::uint8_t seed) {
  ports::Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) {
    d[i] = static_cast<ports::Byte>((seed + i) & 0xffU);
  }
  return d;
}

format::Uuid make_uuid(std::uint8_t a, std::uint8_t b) {
  format::Uuid u{};
  u[0] = a;
  u[1] = b;
  u[15] = static_cast<format::Byte>(a ^ b ^ 0x5aU);
  return u;
}

std::string pad3(std::size_t n) {
  std::ostringstream os;
  os << std::setw(3) << std::setfill('0') << n;
  return os.str();
}

void test_resolver_port_contract_and_signed_map() {
  placement::PlacementResolver resolver;
  ports::PlacementResolverPort& port = resolver;

  const auto id1 = make_digest(11);
  const auto obj = make_digest(42);
  CHECK(port.lookup_pg(0, 1, id1).error().code == ports::PortErrc::not_found);
  CHECK(port.resolve_object_targets(obj, 1).error().code ==
        ports::PortErrc::not_found);
  CHECK(port.resolve_object_targets(ports::Digest256{}, 1).error().code ==
        ports::PortErrc::invalid_argument);

  placement::CompileRequest req;
  req.policy = placement::Policy::raid5;
  req.nodes = {
      {"n0", {{"d0", 100'000}}},
      {"n1", {{"d1", 100'000}}},
      {"n2", {{"d2", 100'000}}},
      {"n3", {{"d3", 100'000}}},
  };
  const auto compiled = placement::compile(req);
  CHECK(compiled);
  CHECK(resolver.install_compiled(compiled.table, 10, id1).ok());
  CHECK(resolver.active_generation() == 10);

  const auto pg0 = port.lookup_pg(0, 10, id1);
  CHECK(pg0.has_value() && pg0.value().found && pg0.value().targets.size() == 4);
  CHECK(port.lookup_pg(0, 9, id1).error().code == ports::PortErrc::stale_epoch);
  CHECK(port.lookup_pg(999, 10, id1).error().code ==
        ports::PortErrc::not_found);

  const auto routed = port.resolve_object_targets(obj, 10);
  CHECK(routed.has_value() && routed.value().size() == 4);
  CHECK(port.resolve_object_targets(obj, 11).error().code ==
        ports::PortErrc::stale_epoch);
  CHECK(port.verify_domain_isolation({routed.value(), 1}).ok());

  auto bad_dom = routed.value();
  bad_dom[1].domain_path_digest = bad_dom[0].domain_path_digest;
  CHECK(port.verify_domain_isolation({bad_dom, 1}).error().code ==
        ports::PortErrc::conflict);

  auto spec_res = placement::PlacementResolver::to_table_spec(compiled.table, 11, id1);
  CHECK(spec_res.has_value());
  auto bad_spec = spec_res.value();
  bad_spec.required_format_features |= format::kRetiredV21FeatureBits;
  CHECK(port.validate_table(bad_spec).error().code ==
        ports::PortErrc::unsupported_feature);

  auto bad_row_spec = spec_res.value();
  bad_row_spec.rows[0].targets[1].node_identity =
      bad_row_spec.rows[0].targets[0].node_identity;
  CHECK(port.validate_table(bad_row_spec).error().code ==
        ports::PortErrc::conflict);

  auto rogue_dev_spec = spec_res.value();
  rogue_dev_spec.rows[0].targets[0].device_identity = "rogue-d0";
  CHECK(port.validate_table(rogue_dev_spec).error().code ==
        ports::PortErrc::invalid_argument);

  auto wrong_node_dev_spec = spec_res.value();
  wrong_node_dev_spec.rows[0].targets[0].device_identity =
      wrong_node_dev_spec.rows[0].targets[1].device_identity;
  CHECK(port.validate_table(wrong_node_dev_spec).error().code ==
        ports::PortErrc::invalid_argument);

  auto cap_mismatch_spec = spec_res.value();
  cap_mismatch_spec.rows[0].shard_capacity_bytes += 1;
  CHECK(port.validate_table(cap_mismatch_spec).error().code ==
        ports::PortErrc::invalid_argument);

  // Ephemeral Ed25519 keypair + signed format::PlacementMap installation
  const auto kp = platform::crypto::ed25519_generate();
  CHECK(kp.has_value());
  format::PlacementMap map;
  map.cluster_uuid = make_uuid(1, 1);
  map.placement_epoch = 20;
  map.committed_raft_index = 100;
  map.required_format_features = format::kCommunityV2FullMask;
  map.signer_uuid = make_uuid(9, 9);
  for (std::uint8_t i = 0; i != 4; ++i) {
    map.entries.push_back({make_uuid(2, i + 1), make_uuid(3, i + 1),
                           make_uuid(4, i + 1), 10'000'000ULL, 10'000'000ULL,
                           100U, format::PlacementState::eligible});
  }
  // Add an unavailable node that must be filtered out
  map.entries.push_back({make_uuid(2, 99), make_uuid(3, 99), make_uuid(4, 99),
                         10'000'000ULL, 10'000'000ULL, 100U,
                         format::PlacementState::unavailable});
  const auto signed_map =
      format::sign_placement_map(map, kp.value().seed.view());
  CHECK(signed_map.has_value());

  auto tampered = signed_map.value();
  tampered.entries[0].capacity_bytes += 1;
  CHECK(resolver.install_verified_placement_map(tampered, kp.value().public_key)
            .error()
            .code == ports::PortErrc::unauthenticated);

  CHECK(resolver
            .install_verified_placement_map(signed_map.value(),
                                            kp.value().public_key)
            .ok());
  CHECK(resolver.active_generation() == 20);
  CHECK(resolver
            .install_verified_placement_map(signed_map.value(),
                                            kp.value().public_key)
            .error()
            .code == ports::PortErrc::stale_epoch);
  const auto routed20 = port.resolve_object_targets(obj, 20);
  CHECK(routed20.has_value() && routed20.value().size() == 4);
}

void test_1024_device_compile_validate_slo() {
  placement::CompileRequest req;
  req.policy = placement::Policy::raid5;
  req.nodes.reserve(64);
  for (std::size_t n = 0; n != 64; ++n) {
    placement::NodeCapacity node;
    node.id = "node-" + pad3(n);
    node.devices.reserve(16);
    for (std::size_t d = 0; d != 16; ++d) {
      const std::uint64_t cap =
          1'000'000'000ULL + ((n * 17 + d * 31) % 7) * 100'000'000ULL;
      node.devices.push_back({"dev-" + pad3(n) + "-" + pad3(d), cap});
    }
    req.nodes.push_back(std::move(node));
  }

  // Warm-up run
  const auto warm = placement::compile(req);
  CHECK(warm);

  const auto start = std::chrono::steady_clock::now();
  const auto compiled = placement::compile(req);
  const bool valid = compiled && placement::validate(compiled.table);
  const auto elapsed_us =
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - start)
          .count();
  CHECK(valid);
  CHECK(compiled.table.nodes.size() == 64);
  CHECK(compiled.table.devices.size() == 1024);

  auto spec = placement::PlacementResolver::to_table_spec(
      compiled.table, 1, make_digest(77));
  CHECK(spec.has_value());
  placement::PlacementResolver resolver;
  const auto val_start = std::chrono::steady_clock::now();
  CHECK(resolver.validate_table(spec.value()).ok());
  const auto val_us =
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - val_start)
          .count();
  std::cout << "1024-device compile+validate elapsed_us=" << elapsed_us
            << " resolver_validate_us=" << val_us << '\n';
  if (is_optimized_non_sanitizer()) {
    CHECK(elapsed_us < 20'000);
    CHECK(val_us < 20'000);
  }
}

void test_concurrent_resolver_readers_and_writers() {
  placement::PlacementResolver resolver;
  placement::CompileRequest req;
  req.policy = placement::Policy::raid5;
  req.nodes = {{"n0", {{"d0", 1000}}},
               {"n1", {{"d1", 1000}}},
               {"n2", {{"d2", 1000}}},
               {"n3", {{"d3", 1000}}}};
  const auto compiled = placement::compile(req);
  CHECK(compiled);
  const auto id = make_digest(5);
  CHECK(resolver.install_compiled(compiled.table, 1, id).ok());

  std::atomic<bool> stop{false};
  std::atomic<bool> ok{true};
  std::vector<std::thread> readers;
  for (int t = 0; t != 4; ++t) {
    readers.emplace_back([&, t] {
      const auto obj = make_digest(static_cast<std::uint8_t>(10 + t));
      while (!stop.load(std::memory_order_relaxed)) {
        const auto res = resolver.resolve_object_targets(obj, 0);
        if (!res.has_value() || res.value().size() != 4) {
          ok.store(false, std::memory_order_relaxed);
        }
      }
    });
  }
  for (std::uint64_t gen = 2; gen <= 20; ++gen) {
    if (!resolver.install_compiled(compiled.table, gen, make_digest(gen))
             .ok()) {
      ok.store(false, std::memory_order_relaxed);
    }
  }
  stop.store(true, std::memory_order_relaxed);
  for (auto& r : readers) {
    r.join();
  }
  CHECK(ok.load());
  CHECK(resolver.active_generation() == 20);
}

}  // namespace

int main() {
  test_resolver_port_contract_and_signed_map();
  test_1024_device_compile_validate_slo();
  test_concurrent_resolver_readers_and_writers();
  if (failures != 0) {
    std::cerr << failures << " placement resolver/scale checks failed\n";
    return 1;
  }
  std::cout << "placement resolver & scale test passed\n";
  return 0;
}
