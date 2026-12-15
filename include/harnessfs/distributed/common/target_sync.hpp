#pragma once
#include <harnessfs/platform/ports/ports.hpp>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::distributed::common {
inline std::mutex& storage_target_mutex(const platform::ports::StorageTargetPort* t) noexcept { static std::array<std::mutex, 64> s; return s[(reinterpret_cast<std::uintptr_t>(t) >> 4U) % s.size()]; }
template <class Fn> auto with_target(platform::ports::StorageTargetPort* t, Fn&& fn) -> decltype(fn()) { std::lock_guard tg(storage_target_mutex(t)); return std::forward<Fn>(fn)(); }
inline std::string uuid_hex(const format::Uuid& id) {
  static constexpr char kHex[] = "0123456789abcdef"; std::string out(id.size() * 2, '\0');
  for (std::size_t i = 0; i != id.size(); ++i) { out[i * 2] = kHex[id[i] >> 4U]; out[i * 2 + 1] = kHex[id[i] & 0x0fU]; } return out;
}
inline std::uint64_t unix_now_ns() noexcept { const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); return ns > 0 ? static_cast<std::uint64_t>(ns) : 1ULL; }
struct RpcSink final : public platform::ports::RpcCompletionSink {
  std::mutex mu; std::map<std::uint64_t, platform::ports::PortErrc> done;
  void on_rpc_completion(platform::ports::RpcCompletion c) noexcept override { std::lock_guard lk(mu); done[c.identity.sequence] = c.status; }
  std::optional<platform::ports::PortErrc> take(std::uint64_t seq) { std::lock_guard lk(mu); auto it = done.find(seq); if (it == done.end()) return std::nullopt; auto st = it->second; done.erase(it); return st; }
};
struct QuotaHoldGuard {
  platform::ports::QuotaReservePort* quota{nullptr}; std::vector<std::uint64_t> holds; ~QuotaHoldGuard() { release_all(); }
  void release_all() noexcept { if (quota) for (const auto id : holds) static_cast<void>(quota->release_hold(id)); holds.clear(); }
  std::vector<std::uint64_t> release_ownership() noexcept { auto o = std::move(holds); holds.clear(); return o; }
};
struct MemoryGuard {
  platform::ports::MemoryBudgetPort* budget{nullptr}; std::size_t bytes{0}; ~MemoryGuard() { release(); }
  void release() noexcept { if (budget && bytes) { budget->release_bytes(bytes); bytes = 0; } } std::size_t release_ownership() noexcept { const auto o = bytes; bytes = 0; return o; }
};
inline platform::ports::PortErrc send_remote_chunks(
    platform::ports::RpcTransportPort* rpc, RpcSink& sink, std::vector<platform::ports::RpcRequestIdentity>& pending,
    const format::Uuid& node_id, const format::Uuid& client_id, std::uint64_t& seq_gen, std::uint64_t feat, std::span<const format::Byte> payload) {
  if (!rpc->is_peer_connected(node_id)) return platform::ports::PortErrc::unavailable;
  for (std::size_t off = 0; off < payload.size(); off += 1024U * 1024U) {
    const auto now = unix_now_ns(); const auto seq = seq_gen++;
    const platform::ports::RpcRequestView rv{{node_id, client_id, seq}, platform::ports::RpcLane::data, static_cast<std::uint16_t>(format::WireMessageType::storage_write), feat, now + 5'000'000'000ULL, payload.subspan(off, std::min<std::size_t>(1024U * 1024U, payload.size() - off))};
    if (auto rst = rpc->submit(rv, &sink); !rst.ok()) return rst.error().code;
    pending.push_back(rv.identity); static_cast<void>(rpc->pump(now, 8));
    if (auto c = sink.take(seq); c.has_value()) { std::erase(pending, rv.identity); if (*c != platform::ports::PortErrc::none) return *c; }
  }
  return platform::ports::PortErrc::none;
}
inline int preflight_locators(std::span<platform::ports::StorageTargetPort* const> targets, const std::set<platform::ports::StorageTargetPort*>& pub, const platform::ports::LocatorRecord& loc, std::uint64_t& bad_epoch) {
  for (auto* st : targets) {
    if (pub.contains(st)) continue;
    for (const auto& s : loc.sealed_shards) if (!with_target(st, [&] { return st->verify_receipt(s.receipt_v2).ok(); })) return 1;
    auto lk = with_target(st, [&] { return st->lookup_locator(loc.key); }); if (!lk && lk.error().code != platform::ports::PortErrc::not_found) return 1;
    if (lk && lk.value().layout_epoch > loc.layout_epoch) { bad_epoch = lk.value().layout_epoch; return 2; }
  }
  return 0;
}
inline platform::ports::PortErrc commit_or_reacquire_quota(platform::ports::QuotaReservePort& q, std::vector<std::uint64_t>& holds, std::span<const platform::ports::QuotaDeviceCharge> charges) {
  if (holds.empty()) { QuotaHoldGuard g{&q, {}}; for (const auto& c : charges) { auto hr = q.hold_reserve(c); if (!hr) return hr.error().code; g.holds.push_back(hr.value()); } holds = g.release_ownership(); }
  for (std::size_t i = 0; i != holds.size(); ++i) if (auto cst = q.commit_hold(holds[i]); !cst.ok()) {
    for (std::size_t j = 0; j != i; ++j) static_cast<void>(q.reclaim_committed(charges[j]));
    for (std::size_t j = i; j != holds.size(); ++j) static_cast<void>(q.release_hold(holds[j]));
    holds.clear(); return cst.error().code;
  }
  holds.clear(); return platform::ports::PortErrc::none;
}
inline bool publish_locators(std::span<platform::ports::StorageTargetPort* const> targets, std::set<platform::ports::StorageTargetPort*>& pub, const platform::ports::LocatorRecord& loc) {
  for (auto* st : targets) { if (pub.contains(st)) continue; if (!with_target(st, [&] { return st->publish_locator(loc).ok(); })) return false; pub.insert(st); } return true;
}
inline void discard_shard_on_target(platform::ports::StorageTargetPort* st, const std::optional<platform::ports::SealedShardInfo>& sealed, const platform::ports::StageShardRequest& req) {
  if (!st) return; with_target(st, [&] { if (sealed.has_value()) { if (sealed->segment_id != 0) static_cast<void>(st->forget_segment(sealed->segment_id)); } else if (auto s = st->seal_shard(req); s && s.value().segment_id != 0) static_cast<void>(st->forget_segment(s.value().segment_id)); });
}
}  // namespace harnessfs::distributed::common
