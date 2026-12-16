#include <harnessfs/gc/proof/w6/repo_quota_ledger_v22.hpp>

#include <harnessfs/format/codec.hpp>

#include <cerrno>
#include <map>
#include <set>
#include <tuple>

namespace harnessfs::quota::w6 {
namespace {

using CfId = namespace_core::CfId;
using KvBytes = namespace_core::KvBytes;
using PE = platform::ports::PortErrc;
using PS = platform::ports::Status;
template <class T>
using PR = platform::ports::Result<T>;

// Exact key tag matching VER-009 `W6RepoQuotaUsageV22` inside `cf_quota_ledger`.
inline constexpr std::uint8_t kW6TagRepoQuotaUsage = 0x40U;
// Distinct key tag inside `cf_quota_ledger` for per-repo deduplicated object refs.
inline constexpr std::uint8_t kW6TagRepoDedupRef = 0x42U;

[[nodiscard]] KvBytes to_kv(std::span<const format::Byte> b) {
  KvBytes out(b.size());
  for (std::size_t i = 0; i != b.size(); ++i) out[i] = static_cast<std::byte>(b[i]);
  return out;
}

[[nodiscard]] std::span<const format::Byte> as_u8(std::span<const std::byte> s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

[[nodiscard]] KvBytes repo_usage_key(const Uuid& repo_id) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagRepoQuotaUsage);
  namespace_core::kv_codec::append_u8(k, 16U);
  namespace_core::kv_codec::append_raw(k, repo_id);
  return k;
}

[[nodiscard]] KvBytes repo_dedup_ref_key(
    const Uuid& repo_id, W6QuotaObjectClass cls, const ObjectGeneration& obj) {
  KvBytes k;
  namespace_core::kv_codec::append_u8(k, kW6TagRepoDedupRef);
  namespace_core::kv_codec::append_raw(k, repo_id);
  namespace_core::kv_codec::append_u8(k, static_cast<std::uint8_t>(cls));
  namespace_core::kv_codec::append_raw(k, obj.content_id);
  namespace_core::kv_codec::append_be64(k, obj.generation);
  return k;
}

[[nodiscard]] KvBytes encode_usage(const namespace_core::w6::W6RepoQuotaUsageV22& u) {
  format::Writer w(48);
  w.fixed(u.repository_id);
  w.u64(u.quota_limit_bytes);
  w.u64(u.repo_dedup_raw_bytes);
  w.u64(u.artifact_dedup_raw_bytes);
  w.u64(u.logical_bytes);
  return to_kv(w.bytes());
}

[[nodiscard]] PR<namespace_core::w6::W6RepoQuotaUsageV22> decode_usage(std::span<const std::byte> in) {
  format::detail::Reader r(as_u8(in));
  namespace_core::w6::W6RepoQuotaUsageV22 u{};
  if (!r.fixed(u.repository_id) || !r.u64(u.quota_limit_bytes) || !r.u64(u.repo_dedup_raw_bytes) ||
      !r.u64(u.artifact_dedup_raw_bytes) || !r.u64(u.logical_bytes) || r.remaining() != 0U) {
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::corrupt_data, "corrupt w6 repo quota");
  }
  return PR<namespace_core::w6::W6RepoQuotaUsageV22>::success(u);
}

[[nodiscard]] bool checked_add(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (UINT64_MAX - a < b) return false;
  out = a + b;
  return true;
}

[[nodiscard]] bool is_nonzero(const Digest256& d) noexcept {
  return !format::detail::all_zero(d);
}
[[nodiscard]] bool is_nonzero(const Uuid& u) noexcept {
  return !format::detail::all_zero(u);
}

}  // namespace

W6RepoQuotaLedgerV22::W6RepoQuotaLedgerV22(W6RepoQuotaLedgerConfig config) : cfg_(std::move(config)) {}

PR<std::shared_ptr<W6RepoQuotaLedgerV22>> W6RepoQuotaLedgerV22::open(W6RepoQuotaLedgerConfig config) {
  if (!config.kv) {
    return PR<std::shared_ptr<W6RepoQuotaLedgerV22>>::failure(PE::invalid_argument, "null kv engine");
  }
  return PR<std::shared_ptr<W6RepoQuotaLedgerV22>>::success(
      std::shared_ptr<W6RepoQuotaLedgerV22>(new W6RepoQuotaLedgerV22(std::move(config))));
}

PR<namespace_core::w6::W6RepoQuotaUsageV22> W6RepoQuotaLedgerV22::load_usage_locked(const Uuid& repo_id) const {
  auto raw = cfg_.kv->get(CfId::cf_quota_ledger, repo_usage_key(repo_id));
  if (!raw) return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(raw.error());
  if (!raw.value().has_value()) {
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::not_found, "repo quota not configured");
  }
  return decode_usage(*raw.value());
}

PR<std::optional<W6RepoQuotaLedgerV22::DedupRefRecord>> W6RepoQuotaLedgerV22::load_ref_locked(
    const Uuid& repo_id, W6QuotaObjectClass cls, const ObjectGeneration& obj) const {
  auto raw = cfg_.kv->get(CfId::cf_quota_ledger, repo_dedup_ref_key(repo_id, cls, obj));
  if (!raw) return PR<std::optional<DedupRefRecord>>::failure(raw.error());
  if (!raw.value().has_value()) return PR<std::optional<DedupRefRecord>>::success(std::nullopt);
  format::detail::Reader r(as_u8(*raw.value()));
  DedupRefRecord rec{};
  format::Byte pend = 0;
  if (!r.u64(rec.raw_bytes) || !r.u64(rec.logical_bytes) || !r.u64(rec.ref_count) ||
      !r.fixed(rec.device_uuid) || !r.u8(pend) || pend > 1U || r.remaining() != 0U) {
    return PR<std::optional<DedupRefRecord>>::failure(PE::corrupt_data, "corrupt w6 dedup ref");
  }
  rec.pending_gc_reclaim = (pend == 1U);
  return PR<std::optional<DedupRefRecord>>::success(rec);
}

std::uint64_t W6RepoQuotaLedgerV22::in_flight_held_raw_locked(const Uuid& repo_id) const noexcept {
  std::uint64_t sum = 0;
  for (const auto& [hid, h] : active_holds_) {
    (void)hid;
    if (h.repo_id == repo_id) {
      const std::uint64_t tot = h.unique_repo_raw_bytes + h.unique_artifact_raw_bytes;
      sum = (UINT64_MAX - sum < tot) ? UINT64_MAX : (sum + tot);
    }
  }
  return sum;
}

void W6RepoQuotaLedgerV22::release_reserve_holds_locked(const std::vector<std::uint64_t>& hold_ids) {
  if (cfg_.reserve_port == nullptr) return;
  for (const auto rid : hold_ids) (void)cfg_.reserve_port->release_hold(rid);
}

PS W6RepoQuotaLedgerV22::configure_repository_quota(const Uuid& repo_id, std::uint64_t quota_limit_bytes) {
  if (!is_nonzero(repo_id)) return PS::failure(PE::invalid_argument, "zero repo_id");
  std::lock_guard lk(mu_);
  namespace_core::w6::W6RepoQuotaUsageV22 u{};
  auto ex = load_usage_locked(repo_id);
  if (ex) {
    u = ex.value();
    u.quota_limit_bytes = quota_limit_bytes;
  } else if (ex.error().code == PE::not_found) {
    u.repository_id = repo_id;
    u.quota_limit_bytes = quota_limit_bytes;
  } else {
    return PS::failure(ex.error());
  }
  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, repo_usage_key(repo_id), encode_usage(u));
  return cfg_.kv->write_batch(batch, false);
}

PS W6RepoQuotaLedgerV22::replace_repository_quota_limit(const Uuid& repo_id, std::uint64_t new_quota_limit_bytes) {
  if (!is_nonzero(repo_id)) return PS::failure(PE::invalid_argument, "zero repo_id");
  std::lock_guard lk(mu_);
  auto ex = load_usage_locked(repo_id);
  if (!ex) return PS::failure(ex.error());
  auto u = ex.value();
  u.quota_limit_bytes = new_quota_limit_bytes;
  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, repo_usage_key(repo_id), encode_usage(u));
  return cfg_.kv->write_batch(batch, false);
}

PR<namespace_core::w6::W6RepoQuotaUsageV22> W6RepoQuotaLedgerV22::get_usage(const Uuid& repo_id) const {
  std::lock_guard lk(mu_);
  return load_usage_locked(repo_id);
}

PR<W6QuotaHoldToken> W6RepoQuotaLedgerV22::begin_dedup_charge(
    const Uuid& repo_id, std::span<const W6QuotaObjectCharge> objects) {
  if (!is_nonzero(repo_id)) {
    return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "zero repo_id");
  }
  std::lock_guard lk(mu_);
  auto ures = load_usage_locked(repo_id);
  if (!ures) return PR<W6QuotaHoldToken>::failure(ures.error());
  const auto usage = ures.value();

  struct ObjKey {
    W6QuotaObjectClass cls;
    Digest256 cid;
    std::uint64_t gen;
    auto operator<=>(const ObjKey&) const = default;
  };
  std::set<ObjKey> seen_in_batch;
  std::map<Uuid, std::uint64_t> device_new_raw;
  std::uint64_t new_repo_raw = 0, new_art_raw = 0, total_logical = 0;

  for (const auto& item : objects) {
    if ((item.object_class != W6QuotaObjectClass::repo_object &&
         item.object_class != W6QuotaObjectClass::ci_artifact) ||
        !is_nonzero(item.object.content_id) || item.object.generation == 0ULL) {
      return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "invalid quota object charge");
    }
    if (!checked_add(total_logical, item.logical_bytes, total_logical)) {
      return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "logical bytes overflow");
    }
    const ObjKey okey{item.object_class, item.object.content_id, item.object.generation};
    if (!seen_in_batch.insert(okey).second) continue;  // deduplicate within same batch!

    auto existing = load_ref_locked(repo_id, item.object_class, item.object);
    if (!existing) return PR<W6QuotaHoldToken>::failure(existing.error());
    if (existing.value().has_value()) continue;  // already charged in this repository!

    if (item.object_class == W6QuotaObjectClass::repo_object) {
      if (!checked_add(new_repo_raw, item.raw_bytes, new_repo_raw)) {
        return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "repo raw overflow");
      }
    } else {
      if (!checked_add(new_art_raw, item.raw_bytes, new_art_raw)) {
        return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "artifact raw overflow");
      }
    }
    if (is_nonzero(item.target_device_uuid) && item.raw_bytes > 0ULL) {
      auto& acc = device_new_raw[item.target_device_uuid];
      if (!checked_add(acc, item.raw_bytes, acc)) {
        return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "device raw overflow");
      }
    }
  }

  std::uint64_t new_total_raw = 0;
  if (!checked_add(new_repo_raw, new_art_raw, new_total_raw)) {
    return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "total raw overflow");
  }
  const std::uint64_t held_existing = in_flight_held_raw_locked(repo_id);
  std::uint64_t projected = 0;
  if (!checked_add(usage.total_raw_bytes(), held_existing, projected) ||
      !checked_add(projected, new_total_raw, projected)) {
    return PR<W6QuotaHoldToken>::failure(PE::invalid_argument, "projected quota overflow");
  }
  if (usage.quota_limit_bytes > 0ULL && projected > usage.quota_limit_bytes) {
    return PR<W6QuotaHoldToken>::failure(PE::no_space, "repository quota limit exceeded");
  }

  // Reserve foreground capacity on every target device, strictly preserving 90% ceiling & repair reserve!
  std::vector<std::uint64_t> reserve_holds;
  if (cfg_.reserve_port != nullptr) {
    for (const auto& [dev_uuid, bytes] : device_new_raw) {
      platform::ports::QuotaDeviceCharge qdc{};
      qdc.device_uuid = dev_uuid;
      qdc.bytes = bytes;
      qdc.charge_class = platform::ports::QuotaChargeClass::foreground;
      auto hres = cfg_.reserve_port->hold_reserve(qdc);
      if (!hres) {
        release_reserve_holds_locked(reserve_holds);
        return PR<W6QuotaHoldToken>::failure(hres.error());
      }
      reserve_holds.push_back(hres.value());
    }
  }

  const std::uint64_t hid = next_hold_id_++;
  ActiveHold hold{};
  hold.hold_id = hid;
  hold.repo_id = repo_id;
  hold.items.assign(objects.begin(), objects.end());
  hold.reserve_hold_ids = std::move(reserve_holds);
  hold.unique_repo_raw_bytes = new_repo_raw;
  hold.unique_artifact_raw_bytes = new_art_raw;
  hold.total_logical_bytes = total_logical;
  active_holds_.emplace(hid, std::move(hold));

  return PR<W6QuotaHoldToken>::success({hid, repo_id, new_total_raw, total_logical});
}

PR<namespace_core::w6::W6RepoQuotaUsageV22> W6RepoQuotaLedgerV22::commit_dedup_charge(std::uint64_t hold_id) {
  std::lock_guard lk(mu_);
  auto hit = active_holds_.find(hold_id);
  if (hit == active_holds_.end()) {
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::not_found, "quota hold not found");
  }
  ActiveHold hold = std::move(hit->second);
  active_holds_.erase(hit);

  auto ures = load_usage_locked(hold.repo_id);
  if (!ures) {
    release_reserve_holds_locked(hold.reserve_hold_ids);
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(ures.error());
  }
  auto usage = ures.value();

  struct ObjKey {
    W6QuotaObjectClass cls;
    Digest256 cid;
    std::uint64_t gen;
    auto operator<=>(const ObjKey&) const = default;
  };
  std::map<ObjKey, DedupRefRecord> staged_refs;
  std::uint64_t delta_repo_raw = 0, delta_art_raw = 0, delta_logical = 0;

  for (const auto& item : hold.items) {
    if (!checked_add(delta_logical, item.logical_bytes, delta_logical)) {
      release_reserve_holds_locked(hold.reserve_hold_ids);
      return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::invalid_argument, "logical overflow");
    }
    const ObjKey okey{item.object_class, item.object.content_id, item.object.generation};
    auto sit = staged_refs.find(okey);
    if (sit == staged_refs.end()) {
      auto existing = load_ref_locked(hold.repo_id, item.object_class, item.object);
      if (!existing) {
        release_reserve_holds_locked(hold.reserve_hold_ids);
        return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(existing.error());
      }
      if (existing.value().has_value()) {
        auto rec = *existing.value();
        rec.ref_count += 1ULL;
        rec.pending_gc_reclaim = false;
        staged_refs.emplace(okey, rec);
      } else {
        DedupRefRecord rec{item.raw_bytes, item.logical_bytes, 1ULL, item.target_device_uuid, false};
        staged_refs.emplace(okey, rec);
        if (item.object_class == W6QuotaObjectClass::repo_object) {
          delta_repo_raw += item.raw_bytes;
        } else {
          delta_art_raw += item.raw_bytes;
        }
      }
    } else {
      sit->second.ref_count += 1ULL;
    }
  }

  // Re-check quota limit at commit time so mid-flight `replace_repository_quota_limit` cannot be breached!
  std::uint64_t new_repo_total = 0, new_art_total = 0, new_combined = 0;
  if (!checked_add(usage.repo_dedup_raw_bytes, delta_repo_raw, new_repo_total) ||
      !checked_add(usage.artifact_dedup_raw_bytes, delta_art_raw, new_art_total) ||
      !checked_add(new_repo_total, new_art_total, new_combined) ||
      !checked_add(usage.logical_bytes, delta_logical, usage.logical_bytes)) {
    release_reserve_holds_locked(hold.reserve_hold_ids);
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::invalid_argument, "usage overflow");
  }
  if (usage.quota_limit_bytes > 0ULL && new_combined > usage.quota_limit_bytes) {
    release_reserve_holds_locked(hold.reserve_hold_ids);
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(PE::no_space, "commit rejected: lowered repository quota limit would be exceeded");
  }
  usage.repo_dedup_raw_bytes = new_repo_total;
  usage.artifact_dedup_raw_bytes = new_art_total;

  namespace_core::KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, repo_usage_key(hold.repo_id), encode_usage(usage));
  for (const auto& [okey, rec] : staged_refs) {
    format::Writer rw(41);
    rw.u64(rec.raw_bytes);
    rw.u64(rec.logical_bytes);
    rw.u64(rec.ref_count);
    rw.fixed(rec.device_uuid);
    rw.u8(rec.pending_gc_reclaim ? 1U : 0U);
    batch.put(
        CfId::cf_quota_ledger,
        repo_dedup_ref_key(hold.repo_id, okey.cls, ObjectGeneration{okey.cid, okey.gen}),
        to_kv(rw.bytes()));
  }
  if (auto st = cfg_.kv->write_batch(batch, false); !st) {
    release_reserve_holds_locked(hold.reserve_hold_ids);
    return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(st.error());
  }
  if (cfg_.reserve_port != nullptr) {
    for (const auto rid : hold.reserve_hold_ids) {
      if (auto cst = cfg_.reserve_port->commit_hold(rid); !cst) {
        return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(cst.error());
      }
    }
  }
  return PR<namespace_core::w6::W6RepoQuotaUsageV22>::success(usage);
}

PS W6RepoQuotaLedgerV22::abort_dedup_charge(std::uint64_t hold_id) {
  std::lock_guard lk(mu_);
  auto hit = active_holds_.find(hold_id);
  if (hit == active_holds_.end()) return PS::failure(PE::not_found, "quota hold not found");
  release_reserve_holds_locked(hit->second.reserve_hold_ids);
  active_holds_.erase(hit);
  return PS::success();
}

PR<namespace_core::w6::W6RepoQuotaUsageV22> W6RepoQuotaLedgerV22::charge_dedup_objects(
    const Uuid& repo_id, std::span<const W6QuotaObjectCharge> objects) {
  auto h = begin_dedup_charge(repo_id, objects);
  if (!h) return PR<namespace_core::w6::W6RepoQuotaUsageV22>::failure(h.error());
  return commit_dedup_charge(h.value().hold_id);
}

PR<W6QuotaReclaimResult> W6RepoQuotaLedgerV22::release_dedup_object(
    const Uuid& repo_id, W6QuotaObjectClass object_class, const ObjectGeneration& object,
    bool gc_erase_confirmed) {
  if (!is_nonzero(repo_id) || !is_nonzero(object.content_id) || object.generation == 0ULL) {
    return PR<W6QuotaReclaimResult>::failure(PE::invalid_argument, "invalid release args");
  }
  std::lock_guard lk(mu_);
  auto ures = load_usage_locked(repo_id);
  if (!ures) return PR<W6QuotaReclaimResult>::failure(ures.error());
  auto usage = ures.value();

  auto rres = load_ref_locked(repo_id, object_class, object);
  if (!rres) return PR<W6QuotaReclaimResult>::failure(rres.error());
  if (!rres.value().has_value()) {
    return PR<W6QuotaReclaimResult>::failure(PE::not_found, "dedup object not charged");
  }
  auto rec = *rres.value();

  namespace_core::KvWriteBatch batch;
  const KvBytes rkey = repo_dedup_ref_key(repo_id, object_class, object);
  W6QuotaReclaimResult out{};

  if (rec.ref_count > 0ULL) {
    rec.ref_count -= 1ULL;
    const std::uint64_t dec_log = std::min(usage.logical_bytes, rec.logical_bytes);
    usage.logical_bytes -= dec_log;
    out.reclaimed_logical_bytes = dec_log;
  }
  out.remaining_refs = rec.ref_count;

  if (rec.ref_count == 0ULL && gc_erase_confirmed) {
    if (object_class == W6QuotaObjectClass::repo_object) {
      out.reclaimed_raw_bytes = std::min(usage.repo_dedup_raw_bytes, rec.raw_bytes);
      usage.repo_dedup_raw_bytes -= out.reclaimed_raw_bytes;
    } else {
      out.reclaimed_raw_bytes = std::min(usage.artifact_dedup_raw_bytes, rec.raw_bytes);
      usage.artifact_dedup_raw_bytes -= out.reclaimed_raw_bytes;
    }
    batch.del(CfId::cf_quota_ledger, rkey);
    batch.put(CfId::cf_quota_ledger, repo_usage_key(repo_id), encode_usage(usage));
    if (auto st = cfg_.kv->write_batch(batch, false); !st) return PR<W6QuotaReclaimResult>::failure(st.error());
    if (cfg_.reserve_port != nullptr && is_nonzero(rec.device_uuid) && out.reclaimed_raw_bytes > 0ULL) {
      platform::ports::QuotaDeviceCharge qdc{};
      qdc.device_uuid = rec.device_uuid;
      qdc.bytes = out.reclaimed_raw_bytes;
      qdc.charge_class = platform::ports::QuotaChargeClass::foreground;
      if (auto rst = cfg_.reserve_port->reclaim_committed(qdc); !rst) {
        return PR<W6QuotaReclaimResult>::failure(rst.error());
      }
    }
    return PR<W6QuotaReclaimResult>::success(out);
  }

  // Still referenced OR awaiting confirmed GC erase -> retain raw bytes in ledger & device reserve!
  rec.pending_gc_reclaim = (rec.ref_count == 0ULL);
  format::Writer rw(41);
  rw.u64(rec.raw_bytes);
  rw.u64(rec.logical_bytes);
  rw.u64(rec.ref_count);
  rw.fixed(rec.device_uuid);
  rw.u8(rec.pending_gc_reclaim ? 1U : 0U);
  batch.put(CfId::cf_quota_ledger, rkey, to_kv(rw.bytes()));
  batch.put(CfId::cf_quota_ledger, repo_usage_key(repo_id), encode_usage(usage));
  if (auto st = cfg_.kv->write_batch(batch, false); !st) return PR<W6QuotaReclaimResult>::failure(st.error());
  return PR<W6QuotaReclaimResult>::success(out);
}

std::uint64_t W6RepoQuotaLedgerV22::held_raw_bytes_for_repo(const Uuid& repo_id) const noexcept {
  std::lock_guard lk(mu_);
  return in_flight_held_raw_locked(repo_id);
}

}  // namespace harnessfs::quota::w6
