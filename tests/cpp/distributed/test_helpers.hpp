#pragma once
#include <harnessfs/capability/authorization/authorization.hpp>
#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/placement/resolver.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/store/target/storage_target.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace hfs_dist_test {
namespace format = harnessfs::format; namespace ports = harnessfs::platform::ports; namespace crypto = harnessfs::platform::crypto;
inline std::atomic<int> failures{0};
inline void check(bool c, std::string_view expr, int line) { if (!c) { std::cerr << "line " << line << ": check failed: " << expr << '\n'; ++failures; } }
#define CHECK(expr) ::hfs_dist_test::check(static_cast<bool>(expr), #expr, __LINE__)
struct TempDir {
  std::filesystem::path p;
  explicit TempDir(const char* pfx) { std::array<char, 64> pat{}; std::snprintf(pat.data(), pat.size(), "/tmp/%s-%ld-XXXXXX", pfx, static_cast<long>(::getpid())); if (char* r = ::mkdtemp(pat.data()); r) p = r; }
  ~TempDir() { std::error_code ec; if (!p.empty()) std::filesystem::remove_all(p, ec); }
};
inline format::Uuid uuid(std::uint8_t v) { format::Uuid r{}; r.back() = v; return r; }
inline format::Digest256 digest(std::uint8_t v) { format::Digest256 r{}; r.fill(v); return r; }
inline format::Bytes bytes(std::string_view v) { return {v.begin(), v.end()}; }
inline crypto::Ed25519KeyPair make_kp(std::uint8_t b) { std::array<ports::Byte, 32> s{}; s.fill(b); return crypto::ed25519_from_seed(s).value(); }
inline format::PlacementMap signed_map(std::size_t nodes, const crypto::Ed25519KeyPair& kp, std::uint64_t epoch = 7, std::uint64_t feat = format::kCommunityV2FullMask) {
  format::PlacementMap map{}; map.cluster_uuid = uuid(1); map.placement_epoch = epoch; map.committed_raft_index = epoch * 10; map.required_format_features = feat; map.signer_uuid = uuid(2);
  for (std::size_t i = 0; i != nodes; ++i) map.entries.push_back({uuid(static_cast<std::uint8_t>(10 + i)), uuid(static_cast<std::uint8_t>(40 + i)), uuid(static_cast<std::uint8_t>(80 + i)), 1'000'000, 900'000, 1, format::PlacementState::eligible});
  return format::sign_placement_map(std::move(map), kp.seed.view()).value();
}
inline std::unique_ptr<harnessfs::store::target::LocalStorageTarget> open_target(const std::filesystem::path& base, std::size_t idx, const crypto::Ed25519KeyPair& kp, ports::CapabilityAuthPort* auth, std::size_t max_staged = 64) {
  harnessfs::store::target::LocalStorageTargetConfig tc; tc.segment_directory = base / ("seg" + std::to_string(idx)); tc.index_state_directory = base / ("idx" + std::to_string(idx));
  tc.locator_state_directory = base / ("loc" + std::to_string(idx)); tc.max_staged_shards = max_staged; tc.local_public_key = kp.public_key; tc.auth = auth;
  std::copy_n(kp.seed.view().begin(), 32, tc.local_signing_seed.emplace().begin());
  auto t = harnessfs::store::target::LocalStorageTarget::open(tc); CHECK(t); return std::move(t).value();
}
inline void corrupt_segs(const std::filesystem::path& base, std::size_t n) {
  for (std::size_t i = 0; i != n; ++i) for (const auto& e : std::filesystem::directory_iterator(base / ("seg" + std::to_string(i)))) if (e.path().extension() == ".hfsseg") {
    ::chmod(e.path().c_str(), 0644); std::fstream fs(e.path(), std::ios::in | std::ios::out | std::ios::binary); fs.seekg(0, std::ios::end);
    if (static_cast<std::streamoff>(fs.tellg()) > 280) { char c{}; fs.seekg(270); fs.get(c); c ^= 0x55; fs.seekp(270); fs.put(c); }
  }
}
struct TestQuotaPort final : public ports::QuotaReservePort {
  std::uint64_t total{1000}, reserve{200}, next_hold{1}; int fail_commit_after{-1}; std::map<ports::Uuid, std::uint64_t> committed; std::map<std::uint64_t, ports::QuotaDeviceCharge> holds;
  ports::Status check_reserve(const ports::QuotaDeviceCharge& c) const override {
    std::uint64_t used = committed.contains(c.device_uuid) ? committed.at(c.device_uuid) : 0; for (const auto& [id, h] : holds) { static_cast<void>(id); if (h.device_uuid == c.device_uuid) used += h.bytes; }
    const std::uint64_t floor = c.charge_class == ports::QuotaChargeClass::foreground ? reserve : 0;
    if (used + c.bytes + floor > total) return ports::Status::failure(c.charge_class == ports::QuotaChargeClass::foreground && used + c.bytes <= total ? ports::PortErrc::repair_reserve_protected : ports::PortErrc::no_space);
    return ports::Status::success();
  }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge& c) override { if (auto st = check_reserve(c); !st.ok()) return ports::Result<std::uint64_t>::failure(st.error()); const auto id = next_hold++; holds.emplace(id, c); return ports::Result<std::uint64_t>::success(id); }
  ports::Status commit_hold(std::uint64_t id) override {
    if (fail_commit_after == 0) return ports::Status::failure(ports::PortErrc::no_space); if (fail_commit_after > 0) --fail_commit_after;
    auto it = holds.find(id); if (it == holds.end()) return ports::Status::failure(ports::PortErrc::not_found); committed[it->second.device_uuid] += it->second.bytes; holds.erase(it); return ports::Status::success();
  }
  ports::Status release_hold(std::uint64_t id) override { holds.erase(id); return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge& c) override { auto& v = committed[c.device_uuid]; v = v >= c.bytes ? v - c.bytes : 0; return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid& d) const override { std::uint64_t h = 0; for (const auto& [id, x] : holds) { static_cast<void>(id); if (x.device_uuid == d) h += x.bytes; } return ports::Result<ports::QuotaStatus>::success({total, committed.contains(d) ? committed.at(d) : 0, h, reserve, false}); }
};
struct TestManifest final : public ports::ManifestReader {
  bool referenced{false};
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found); } ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override { return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found); }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); } ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { return ports::Result<bool>::success(referenced); }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
};
struct FaultPublishTarget final : public ports::StorageTargetPort {
  ports::StorageTargetPort* inner; bool fail_publish{false}; explicit FaultPublishTarget(ports::StorageTargetPort* p) : inner(p) {}
  ports::Status stage_shard(const ports::StageShardRequest& r) override { return inner->stage_shard(r); } ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& r) override { return inner->seal_shard(r); }
  ports::Result<ports::ReadShardResult> read_shard(const ports::ReadShardRequest& r) const override { return inner->read_shard(r); } ports::Status verify_receipt(const format::DurableReceiptV2& r) const override { return inner->verify_receipt(r); }
  ports::Status publish_locator(const ports::LocatorRecord& r) override { return fail_publish ? ports::Status::failure(ports::PortErrc::unavailable) : inner->publish_locator(r); } ports::Result<ports::LocatorRecord> lookup_locator(const ports::StorageObjectKey& k) const override { return inner->lookup_locator(k); }
  ports::Status erase(const ports::EraseProofRequest& r) override { return inner->erase(r); } ports::Status forget_segment(std::uint64_t id) override { return inner->forget_segment(id); }
};
}  // namespace hfs_dist_test
