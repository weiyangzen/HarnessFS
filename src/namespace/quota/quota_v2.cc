#include <harnessfs/namespace/quota/quota_v2.hpp>

#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <limits>
#include <map>
#include <set>
#include <utility>

namespace harnessfs::namespace_quota {
namespace {

using namespace_core::CfId;
using namespace_core::KvBytes;
using namespace_core::KvReader;
using namespace_core::KvWriteBatch;
using namespace namespace_core::kv_codec;
using platform::ports::Digest256;
using platform::ports::InodeId;
using platform::ports::PortErrc;
using platform::ports::QuotaChargeClass;
using platform::ports::QuotaDeviceCharge;
using platform::ports::Result;
using platform::ports::Status;

constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint8_t kTagQuotaAccount = 0x01, kTagQuotaInode = 0x02, kTagQuotaExtentRef = 0x03,
                       kTagQuotaVersionRec = 0x04, kTagQuotaAutoFifo = 0x05;

bool add_overflows(std::uint64_t a, std::uint64_t b) noexcept { return b > kMaxU64 - a; }

KvBytes account_key(InodeId dir_ino) { KvBytes k; append_u8(k, kTagQuotaAccount); append_be64(k, dir_ino); return k; }
KvBytes inode_entry_key(InodeId ino) { KvBytes k; append_u8(k, kTagQuotaInode); append_be64(k, ino); return k; }
KvBytes extent_ref_key(InodeId dir_ino, const Digest256& cid, std::uint64_t gen) {
  KvBytes k; append_u8(k, kTagQuotaExtentRef); append_be64(k, dir_ino); append_raw(k, cid); append_be64(k, gen); return k;
}
KvBytes version_entry_key(InodeId ino, const Digest256& vid) {
  KvBytes k; append_u8(k, kTagQuotaVersionRec); append_be64(k, ino); append_raw(k, vid); return k;
}
KvBytes auto_fifo_key(std::uint64_t created_seq, InodeId ino, const Digest256& vid) {
  KvBytes k; append_u8(k, kTagQuotaAutoFifo); append_be64(k, created_seq); append_be64(k, ino); append_raw(k, vid); return k;
}

void append_crc32c(KvBytes& buf) {
  append_le32(buf, platform::crypto::crc32c(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(buf.data()), buf.size())));
}

bool verify_and_strip_crc32c(std::span<const std::byte>& in) noexcept {
  if (in.size() < 4) return false;
  std::size_t off = in.size() - 4;
  std::uint32_t stored = 0;
  if (!read_le32(in, off, stored)) return false;
  in = in.first(in.size() - 4);
  return stored == platform::crypto::crc32c(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(in.data()), in.size()));
}

bool read_digest(std::span<const std::byte> in, std::size_t& off, Digest256& out) noexcept {
  if (in.size() - off < out.size()) return false;
  for (auto& b : out) b = std::to_integer<std::uint8_t>(in[off++]);
  return true;
}

KvBytes encode_account(const QuotaAccountRecordV2& a) {
  KvBytes b;
  append_le64(b, a.quota_dir_ino); append_le64(b, a.generation);
  append_u8(b, a.limits.logical_bytes.has_value() ? 1U : 0U);
  if (a.limits.logical_bytes) append_le64(b, *a.limits.logical_bytes);
  append_u8(b, a.limits.raw_bytes.has_value() ? 1U : 0U);
  if (a.limits.raw_bytes) append_le64(b, *a.limits.raw_bytes);
  append_le64(b, a.live_logical_bytes); append_le64(b, a.live_raw_bytes);
  append_le64(b, a.version_retained_raw_bytes); append_crc32c(b);
  return b;
}

Result<QuotaAccountRecordV2> decode_account(std::span<const std::byte> raw) {
  if (!verify_and_strip_crc32c(raw))
    return Result<QuotaAccountRecordV2>::failure(PortErrc::checksum_mismatch, "quota account crc mismatch");
  std::size_t off = 0;
  QuotaAccountRecordV2 a;
  std::uint8_t has_log{}, has_raw{};
  if (!read_le64(raw, off, a.quota_dir_ino) || !read_le64(raw, off, a.generation) ||
      !read_u8(raw, off, has_log) || has_log > 1U)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::corrupt_data, "bad quota account header");
  if (has_log == 1U) {
    std::uint64_t v{};
    if (!read_le64(raw, off, v)) return Result<QuotaAccountRecordV2>::failure(PortErrc::corrupt_data, "bad logical limit");
    a.limits.logical_bytes = v;
  }
  if (!read_u8(raw, off, has_raw) || has_raw > 1U)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::corrupt_data, "bad raw limit flag");
  if (has_raw == 1U) {
    std::uint64_t v{};
    if (!read_le64(raw, off, v)) return Result<QuotaAccountRecordV2>::failure(PortErrc::corrupt_data, "bad raw limit");
    a.limits.raw_bytes = v;
  }
  if (!read_le64(raw, off, a.live_logical_bytes) || !read_le64(raw, off, a.live_raw_bytes) ||
      !read_le64(raw, off, a.version_retained_raw_bytes) || off != raw.size())
    return Result<QuotaAccountRecordV2>::failure(PortErrc::corrupt_data, "bad quota account usage");
  return Result<QuotaAccountRecordV2>::success(a);
}

struct ExtKey {
  Digest256 cid{}; std::uint64_t gen{};
  friend auto operator<=>(const ExtKey&, const ExtKey&) = default;
};

std::vector<QuotaExtentDescriptorV2> deduplicate_extents(std::span<const QuotaExtentDescriptorV2> extents) {
  std::map<ExtKey, QuotaExtentDescriptorV2> uniq;
  for (const auto& e : extents)
    if (!platform::cluster::is_all_zero(e.content_id) && e.raw_bytes != 0)
      uniq.try_emplace(ExtKey{e.content_id, e.object_generation}, e);
  std::vector<QuotaExtentDescriptorV2> out; out.reserve(uniq.size());
  for (auto& [_, e] : uniq) out.push_back(e);
  return out;
}

bool prefix_has_any(const KvReader& reader, CfId cf, std::span<const std::byte> pfx) {
  bool found = false;
  (void)reader.scan_prefix(cf, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) {
    found = true; return false;
  });
  return found;
}

Status check_quota_limits_v2(const QuotaAccountRecordV2& a) {
  if (add_overflows(a.live_raw_bytes, a.version_retained_raw_bytes))
    return Status::failure(PortErrc::invalid_argument, "raw bytes overflow");
  if (a.limits.logical_bytes && a.live_logical_bytes > *a.limits.logical_bytes)
    return Status::failure(platform::ports::PortError{PortErrc::no_space, EDQUOT, 0, "directory logical quota exceeded"});
  if (a.limits.raw_bytes && a.total_raw_bytes() > *a.limits.raw_bytes)
    return Status::failure(platform::ports::PortError{PortErrc::no_space, EDQUOT, 0, "directory raw quota exceeded"});
  return Status::success();
}

KvBytes encode_inode_entry(std::uint64_t ino, std::uint64_t dir_ino, std::uint64_t logical,
                           std::uint64_t links, std::uint64_t pins, bool live_charged,
                           std::span<const QuotaExtentDescriptorV2> exts) {
  KvBytes b;
  append_le64(b, ino); append_le64(b, dir_ino); append_le64(b, logical);
  append_le64(b, links); append_le64(b, pins); append_u8(b, live_charged ? 1U : 0U);
  append_le32(b, static_cast<std::uint32_t>(exts.size()));
  for (const auto& e : exts) { append_raw(b, e.content_id); append_le64(b, e.object_generation); append_le64(b, e.raw_bytes); }
  append_crc32c(b);
  return b;
}

KvBytes encode_extent_ref(std::uint64_t raw_bytes, std::uint64_t live_refs, std::uint64_t ver_refs) {
  KvBytes b; append_le64(b, raw_bytes); append_le64(b, live_refs); append_le64(b, ver_refs); append_crc32c(b); return b;
}

KvBytes encode_version_entry(InodeId ino, const Digest256& vid, InodeId dir_ino, bool is_auto,
                             std::uint64_t seq, std::span<const QuotaExtentDescriptorV2> exts) {
  KvBytes b;
  append_le64(b, ino); append_raw(b, vid); append_le64(b, dir_ino);
  append_u8(b, is_auto ? 1U : 0U); append_le64(b, seq);
  append_le32(b, static_cast<std::uint32_t>(exts.size()));
  for (const auto& e : exts) { append_raw(b, e.content_id); append_le64(b, e.object_generation); append_le64(b, e.raw_bytes); }
  append_crc32c(b);
  return b;
}

}  // namespace

RocksDbQuotaLedgerV2::RocksDbQuotaLedgerV2(RocksDbQuotaLedgerV2Config config) : cfg_(std::move(config)) {}

Result<std::shared_ptr<RocksDbQuotaLedgerV2>> RocksDbQuotaLedgerV2::open(RocksDbQuotaLedgerV2Config config) {
  if (!config.kv || config.root_dir_ino == 0)
    return Result<std::shared_ptr<RocksDbQuotaLedgerV2>>::failure(
        PortErrc::invalid_argument, "kv engine and root_dir_ino are required");
  auto ledger = std::shared_ptr<RocksDbQuotaLedgerV2>(new RocksDbQuotaLedgerV2(std::move(config)));
  {
    std::lock_guard lock(ledger->mu_);
    auto existing = ledger->cfg_.kv->get(CfId::cf_quota_ledger, account_key(ledger->cfg_.root_dir_ino));
    if (!existing) return Result<std::shared_ptr<RocksDbQuotaLedgerV2>>::failure(existing.error());
    if (!existing.value().has_value()) {
      QuotaAccountRecordV2 root_acct{ledger->cfg_.root_dir_ino, 1, {}, 0, 0, 0};
      KvWriteBatch batch;
      batch.put(CfId::cf_quota_ledger, account_key(root_acct.quota_dir_ino), encode_account(root_acct));
      if (auto st = ledger->cfg_.kv->write_batch(batch, false); !st)
        return Result<std::shared_ptr<RocksDbQuotaLedgerV2>>::failure(st.error());
    } else if (auto dec = decode_account(*existing.value()); !dec) {
      return Result<std::shared_ptr<RocksDbQuotaLedgerV2>>::failure(dec.error());
    }
  }
  std::weak_ptr<RocksDbQuotaLedgerV2> weak = ledger;
  if (ledger->cfg_.device_reserve != nullptr) {
    ledger->cfg_.device_reserve->set_auto_version_shed_callback(
        [weak](const platform::ports::Uuid&, std::uint64_t needed) -> std::uint64_t {
          auto sp = weak.lock(); return sp ? sp->shed_oldest_unpinned_auto_versions(needed) : 0ULL;
        });
  }
  if (ledger->cfg_.admission_coordinator != nullptr) {
    ledger->cfg_.admission_coordinator->set_auto_shed_versions_fn(
        [weak](std::string_view, std::uint64_t needed) -> std::uint64_t {
          auto sp = weak.lock(); return sp ? sp->shed_oldest_unpinned_auto_versions(needed) : 0ULL;
        });
  }
  return Result<std::shared_ptr<RocksDbQuotaLedgerV2>>::success(std::move(ledger));
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::load_account_locked(InodeId dir_ino) const {
  auto got = cfg_.kv->get(CfId::cf_quota_ledger, account_key(dir_ino));
  if (!got) return Result<QuotaAccountRecordV2>::failure(got.error());
  if (!got.value().has_value()) return Result<QuotaAccountRecordV2>::success(QuotaAccountRecordV2{dir_ino, 1, {}, 0, 0, 0});
  return decode_account(*got.value());
}

Result<std::optional<RocksDbQuotaLedgerV2::InodeLedgerEntry>>
RocksDbQuotaLedgerV2::load_inode_entry_locked(InodeId ino) const {
  auto got = cfg_.kv->get(CfId::cf_quota_ledger, inode_entry_key(ino));
  if (!got) return Result<std::optional<InodeLedgerEntry>>::failure(got.error());
  if (!got.value().has_value()) return Result<std::optional<InodeLedgerEntry>>::success(std::nullopt);
  std::span<const std::byte> raw(*got.value());
  if (!verify_and_strip_crc32c(raw))
    return Result<std::optional<InodeLedgerEntry>>::failure(PortErrc::checksum_mismatch, "inode ledger crc mismatch");
  std::size_t off = 0; InodeLedgerEntry e; std::uint8_t live_u8{}; std::uint32_t ext_cnt{};
  if (!read_le64(raw, off, e.ino) || !read_le64(raw, off, e.quota_dir_ino) ||
      !read_le64(raw, off, e.logical_bytes) || !read_le64(raw, off, e.link_count) ||
      !read_le64(raw, off, e.open_pins) || !read_u8(raw, off, live_u8) ||
      live_u8 > 1U || !read_le32(raw, off, ext_cnt) || ext_cnt > (1U << 20U))
    return Result<std::optional<InodeLedgerEntry>>::failure(PortErrc::corrupt_data, "bad inode ledger record");
  e.live_charged = (live_u8 == 1U);
  e.live_extents.reserve(ext_cnt);
  for (std::uint32_t i = 0; i < ext_cnt; ++i) {
    QuotaExtentDescriptorV2 ex;
    if (!read_digest(raw, off, ex.content_id) || !read_le64(raw, off, ex.object_generation) ||
        !read_le64(raw, off, ex.raw_bytes))
      return Result<std::optional<InodeLedgerEntry>>::failure(PortErrc::corrupt_data, "bad inode extent entry");
    e.live_extents.push_back(ex);
  }
  if (off != raw.size())
    return Result<std::optional<InodeLedgerEntry>>::failure(PortErrc::corrupt_data, "trailing inode ledger bytes");
  return Result<std::optional<InodeLedgerEntry>>::success(std::move(e));
}

Result<std::optional<RocksDbQuotaLedgerV2::ExtentRefEntry>>
RocksDbQuotaLedgerV2::load_extent_ref_locked(InodeId dir_ino, const Digest256& cid, std::uint64_t gen) const {
  auto got = cfg_.kv->get(CfId::cf_quota_ledger, extent_ref_key(dir_ino, cid, gen));
  if (!got) return Result<std::optional<ExtentRefEntry>>::failure(got.error());
  if (!got.value().has_value()) return Result<std::optional<ExtentRefEntry>>::success(std::nullopt);
  std::span<const std::byte> raw(*got.value());
  if (!verify_and_strip_crc32c(raw))
    return Result<std::optional<ExtentRefEntry>>::failure(PortErrc::checksum_mismatch, "extent ref crc mismatch");
  std::size_t off = 0; ExtentRefEntry e;
  if (!read_le64(raw, off, e.raw_bytes) || !read_le64(raw, off, e.live_refs) ||
      !read_le64(raw, off, e.version_refs) || off != raw.size())
    return Result<std::optional<ExtentRefEntry>>::failure(PortErrc::corrupt_data, "bad extent ref entry");
  return Result<std::optional<ExtentRefEntry>>::success(e);
}

Result<std::optional<RocksDbQuotaLedgerV2::VersionLedgerEntry>>
RocksDbQuotaLedgerV2::load_version_entry_locked(InodeId ino, const Digest256& vid) const {
  auto got = cfg_.kv->get(CfId::cf_quota_ledger, version_entry_key(ino, vid));
  if (!got) return Result<std::optional<VersionLedgerEntry>>::failure(got.error());
  if (!got.value().has_value()) return Result<std::optional<VersionLedgerEntry>>::success(std::nullopt);
  std::span<const std::byte> raw(*got.value());
  if (!verify_and_strip_crc32c(raw))
    return Result<std::optional<VersionLedgerEntry>>::failure(PortErrc::checksum_mismatch, "version ledger crc mismatch");
  std::size_t off = 0; VersionLedgerEntry v; std::uint8_t auto_u8{}; std::uint32_t cnt{};
  if (!read_le64(raw, off, v.ino) || !read_digest(raw, off, v.version_id) ||
      !read_le64(raw, off, v.quota_dir_ino) || !read_u8(raw, off, auto_u8) ||
      auto_u8 > 1U || !read_le64(raw, off, v.created_seq) || !read_le32(raw, off, cnt) || cnt > (1U << 20U))
    return Result<std::optional<VersionLedgerEntry>>::failure(PortErrc::corrupt_data, "bad version ledger header");
  v.is_auto_version = (auto_u8 == 1U);
  v.extents.reserve(cnt);
  for (std::uint32_t i = 0; i < cnt; ++i) {
    QuotaExtentDescriptorV2 ex;
    if (!read_digest(raw, off, ex.content_id) || !read_le64(raw, off, ex.object_generation) ||
        !read_le64(raw, off, ex.raw_bytes))
      return Result<std::optional<VersionLedgerEntry>>::failure(PortErrc::corrupt_data, "bad version extent entry");
    v.extents.push_back(ex);
  }
  if (off != raw.size())
    return Result<std::optional<VersionLedgerEntry>>::failure(PortErrc::corrupt_data, "trailing version ledger bytes");
  return Result<std::optional<VersionLedgerEntry>>::success(std::move(v));
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::set_quota_limits(
    InodeId quota_dir_ino, QuotaLimits limits, bool allow_below_current_usage) {
  if (quota_dir_ino == 0)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "quota_dir_ino must be != 0");
  std::lock_guard lock(mu_);
  auto acct_res = load_account_locked(quota_dir_ino);
  if (!acct_res) return acct_res;
  auto acct = acct_res.value();
  if (acct.generation == kMaxU64)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "quota generation overflow");
  acct.limits = limits; ++acct.generation;
  if (!allow_below_current_usage)
    if (auto st = check_quota_limits_v2(acct); !st) return Result<QuotaAccountRecordV2>::failure(st.error());
  KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, account_key(quota_dir_ino), encode_account(acct));
  if (auto st = cfg_.kv->write_batch(batch, false); !st) return Result<QuotaAccountRecordV2>::failure(st.error());
  return Result<QuotaAccountRecordV2>::success(acct);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::get_quota_account(InodeId quota_dir_ino) const {
  std::lock_guard lock(mu_);
  return load_account_locked(quota_dir_ino);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::charge_inode_extents(
    InodeId quota_dir_ino, InodeId ino, std::uint64_t logical_bytes,
    std::span<const QuotaExtentDescriptorV2> extents) {
  if (quota_dir_ino == 0 || ino == 0)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "invalid inode or quota dir");
  std::lock_guard lock(mu_);
  auto acct_res = load_account_locked(quota_dir_ino);
  if (!acct_res) return acct_res;
  auto prev_res = load_inode_entry_locked(ino);
  if (!prev_res) return Result<QuotaAccountRecordV2>::failure(prev_res.error());

  const auto next_exts = deduplicate_extents(extents);
  std::map<ExtKey, QuotaExtentDescriptorV2> prev_map, next_map;
  std::uint64_t prev_logical = 0, links = 1, pins = 0;
  bool was_live = false;
  if (prev_res.value().has_value()) {
    const auto& p = *prev_res.value();
    if (p.quota_dir_ino != quota_dir_ino)
      return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "inode belongs to different quota dir");
    prev_logical = p.logical_bytes; links = p.link_count; pins = p.open_pins; was_live = p.live_charged;
    if (was_live) for (const auto& e : p.live_extents) prev_map.emplace(ExtKey{e.content_id, e.object_generation}, e);
  }
  for (const auto& e : next_exts) next_map.emplace(ExtKey{e.content_id, e.object_generation}, e);

  const bool now_live = (links > 0 || pins > 0);
  std::set<ExtKey> touched;
  for (const auto& [k, _] : prev_map) touched.insert(k);
  if (now_live) for (const auto& [k, _] : next_map) touched.insert(k);

  QuotaAccountRecordV2 acct{};
  KvWriteBatch batch;
  std::uint64_t dev_new_live = 0, dev_reclaim_live = 0, dev_live_to_ret = 0, dev_ret_to_live = 0;

  const auto compute_transition = [&](const QuotaAccountRecordV2& base_acct) -> Status {
    acct = base_acct;
    batch.clear();
    dev_new_live = dev_reclaim_live = dev_live_to_ret = dev_ret_to_live = 0;
    if (was_live) {
      if (prev_logical > acct.live_logical_bytes)
        return Status::failure(PortErrc::internal_error, "logical bytes underflow");
      acct.live_logical_bytes -= prev_logical;
    }
    if (now_live) {
      if (add_overflows(acct.live_logical_bytes, logical_bytes))
        return Status::failure(PortErrc::invalid_argument, "logical bytes overflow");
      acct.live_logical_bytes += logical_bytes;
    }
    for (const auto& k : touched) {
      const bool in_prev = prev_map.contains(k), in_next = now_live && next_map.contains(k);
      if (in_prev == in_next) continue;
      auto ref_res = load_extent_ref_locked(quota_dir_ino, k.cid, k.gen);
      if (!ref_res) return Status::failure(ref_res.error());
      ExtentRefEntry ref = ref_res.value().value_or(
          ExtentRefEntry{in_next ? next_map.at(k).raw_bytes : prev_map.at(k).raw_bytes, 0, 0});
      if (in_next && !in_prev) {
        if (ref.live_refs == 0 && ref.version_refs == 0) {
          if (add_overflows(acct.live_raw_bytes, ref.raw_bytes))
            return Status::failure(PortErrc::invalid_argument, "live_raw_bytes overflow");
          acct.live_raw_bytes += ref.raw_bytes; dev_new_live += ref.raw_bytes;
        } else if (ref.live_refs == 0 && ref.version_refs > 0) {
          if (ref.raw_bytes > acct.version_retained_raw_bytes)
            return Status::failure(PortErrc::internal_error, "retained->live underflow");
          acct.version_retained_raw_bytes -= ref.raw_bytes;
          acct.live_raw_bytes += ref.raw_bytes; dev_ret_to_live += ref.raw_bytes;
        }
        ++ref.live_refs;
      } else if (in_prev && !in_next) {
        if (ref.live_refs == 0) return Status::failure(PortErrc::internal_error, "extent live_refs 0");
        --ref.live_refs;
        if (ref.live_refs == 0) {
          if (ref.raw_bytes > acct.live_raw_bytes)
            return Status::failure(PortErrc::internal_error, "live_raw_bytes underflow");
          acct.live_raw_bytes -= ref.raw_bytes;
          if (ref.version_refs > 0) { acct.version_retained_raw_bytes += ref.raw_bytes; dev_live_to_ret += ref.raw_bytes; }
          else dev_reclaim_live += ref.raw_bytes;
        }
      }
      const auto ek = extent_ref_key(quota_dir_ino, k.cid, k.gen);
      if (ref.live_refs == 0 && ref.version_refs == 0) batch.del(CfId::cf_quota_ledger, ek);
      else batch.put(CfId::cf_quota_ledger, ek, encode_extent_ref(ref.raw_bytes, ref.live_refs, ref.version_refs));
    }
    return check_quota_limits_v2(acct);
  };

  if (auto st = compute_transition(acct_res.value()); !st)
    return Result<QuotaAccountRecordV2>::failure(st.error());

  std::optional<std::uint64_t> dev_hold_id;
  if (cfg_.device_reserve != nullptr && !platform::cluster::is_all_zero(cfg_.primary_device_uuid) &&
      dev_new_live > dev_reclaim_live) {
    const std::uint64_t pre_shed_retained = acct_res.value().version_retained_raw_bytes;
    auto hr = cfg_.device_reserve->hold_reserve(QuotaDeviceCharge{
        cfg_.primary_device_uuid, dev_new_live - dev_reclaim_live, QuotaChargeClass::foreground, 0});
    if (!hr) return Result<QuotaAccountRecordV2>::failure(hr.error());
    dev_hold_id = hr.value();
    auto post_acct = load_account_locked(quota_dir_ino);
    if (!post_acct) { (void)cfg_.device_reserve->release_hold(*dev_hold_id); return post_acct; }
    if (post_acct.value().version_retained_raw_bytes != pre_shed_retained) {
      if (auto st = compute_transition(post_acct.value()); !st) {
        (void)cfg_.device_reserve->release_hold(*dev_hold_id);
        return Result<QuotaAccountRecordV2>::failure(st.error());
      }
    }
  }

  batch.put(CfId::cf_quota_ledger, inode_entry_key(ino),
            encode_inode_entry(ino, quota_dir_ino, logical_bytes, links, pins, now_live, next_exts));
  batch.put(CfId::cf_quota_ledger, account_key(quota_dir_ino), encode_account(acct));
  if (auto wst = cfg_.kv->write_batch(batch, false); !wst) {
    if (dev_hold_id && cfg_.device_reserve != nullptr) (void)cfg_.device_reserve->release_hold(*dev_hold_id);
    return Result<QuotaAccountRecordV2>::failure(wst.error());
  }
  if (cfg_.device_reserve != nullptr && !platform::cluster::is_all_zero(cfg_.primary_device_uuid)) {
    if (dev_hold_id) (void)cfg_.device_reserve->commit_hold(*dev_hold_id);
    else if (dev_reclaim_live > dev_new_live)
      (void)cfg_.device_reserve->reclaim_committed(QuotaDeviceCharge{
          cfg_.primary_device_uuid, dev_reclaim_live - dev_new_live, QuotaChargeClass::foreground, 0});
    if (dev_live_to_ret > dev_ret_to_live)
      (void)cfg_.device_reserve->convert_live_to_version_retained(
          cfg_.primary_device_uuid, dev_live_to_ret - dev_ret_to_live);
  }
  return Result<QuotaAccountRecordV2>::success(acct);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::link_inode(InodeId quota_dir_ino, InodeId ino) {
  std::lock_guard lock(mu_);
  auto ino_res = load_inode_entry_locked(ino);
  if (!ino_res) return Result<QuotaAccountRecordV2>::failure(ino_res.error());
  if (!ino_res.value().has_value()) return Result<QuotaAccountRecordV2>::failure(PortErrc::not_found, "inode not in quota ledger");
  auto entry = *ino_res.value();
  if (entry.quota_dir_ino != quota_dir_ino || entry.link_count == kMaxU64)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "invalid link_inode domain or count");
  ++entry.link_count;
  KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, inode_entry_key(ino),
            encode_inode_entry(entry.ino, entry.quota_dir_ino, entry.logical_bytes, entry.link_count, entry.open_pins, entry.live_charged, entry.live_extents));
  if (auto st = cfg_.kv->write_batch(batch, false); !st) return Result<QuotaAccountRecordV2>::failure(st.error());
  return load_account_locked(quota_dir_ino);
}

Status RocksDbQuotaLedgerV2::acquire_open_pin(InodeId ino) {
  std::lock_guard lock(mu_);
  auto ino_res = load_inode_entry_locked(ino);
  if (!ino_res) return Status::failure(ino_res.error());
  if (!ino_res.value().has_value()) return Status::failure(PortErrc::not_found, "inode not in quota ledger");
  auto entry = *ino_res.value();
  if (entry.open_pins == kMaxU64) return Status::failure(PortErrc::invalid_argument, "open_pins overflow");
  ++entry.open_pins;
  KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, inode_entry_key(ino),
            encode_inode_entry(entry.ino, entry.quota_dir_ino, entry.logical_bytes, entry.link_count, entry.open_pins, entry.live_charged, entry.live_extents));
  return cfg_.kv->write_batch(batch, false);
}

Status RocksDbQuotaLedgerV2::release_open_pin(InodeId ino) {
  std::lock_guard lock(mu_);
  auto ino_res = load_inode_entry_locked(ino);
  if (!ino_res) return Status::failure(ino_res.error());
  if (!ino_res.value().has_value()) return Status::failure(PortErrc::not_found, "inode not in quota ledger");
  auto entry = *ino_res.value();
  if (entry.open_pins == 0) return Status::failure(PortErrc::invalid_argument, "open_pins already 0");
  --entry.open_pins;
  KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, inode_entry_key(ino),
            encode_inode_entry(entry.ino, entry.quota_dir_ino, entry.logical_bytes, entry.link_count, entry.open_pins, entry.live_charged, entry.live_extents));
  if (auto st = cfg_.kv->write_batch(batch, false); !st) return st;
  if (entry.link_count == 0 && entry.open_pins == 0 && entry.live_charged) {
    if (auto d = charge_inode_extents(entry.quota_dir_ino, ino, entry.logical_bytes, entry.live_extents); !d) return Status::failure(d.error());
    (void)reclaim_unlinked(ino);
  }
  return Status::success();
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::unlink_inode_link(InodeId quota_dir_ino, InodeId ino) {
  std::lock_guard lock(mu_);
  auto ino_res = load_inode_entry_locked(ino);
  if (!ino_res) return Result<QuotaAccountRecordV2>::failure(ino_res.error());
  if (!ino_res.value().has_value()) return Result<QuotaAccountRecordV2>::failure(PortErrc::not_found, "inode not in quota ledger");
  auto entry = *ino_res.value();
  if (entry.quota_dir_ino != quota_dir_ino || entry.link_count == 0)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "inode has no link in quota_dir_ino");
  --entry.link_count;
  KvWriteBatch batch;
  batch.put(CfId::cf_quota_ledger, inode_entry_key(ino),
            encode_inode_entry(entry.ino, entry.quota_dir_ino, entry.logical_bytes, entry.link_count, entry.open_pins, entry.live_charged, entry.live_extents));
  if (auto st = cfg_.kv->write_batch(batch, false); !st) return Result<QuotaAccountRecordV2>::failure(st.error());
  if (entry.link_count == 0 && entry.open_pins == 0 && entry.live_charged) {
    auto res = charge_inode_extents(quota_dir_ino, ino, entry.logical_bytes, entry.live_extents);
    if (res) (void)reclaim_unlinked(ino);
    return res;
  }
  return load_account_locked(quota_dir_ino);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::charge_cow_file_fork(
    InodeId quota_dir_ino, InodeId src_ino, InodeId dst_ino,
    std::span<const QuotaExtentDescriptorV2> new_delta_extents,
    std::optional<std::uint64_t> new_logical_bytes) {
  if (src_ino == 0 || dst_ino == 0 || src_ino == dst_ino)
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "invalid cow_fork_file inode ids");
  std::lock_guard lock(mu_);
  auto src_res = load_inode_entry_locked(src_ino);
  if (!src_res) return Result<QuotaAccountRecordV2>::failure(src_res.error());
  if (!src_res.value().has_value())
    return Result<QuotaAccountRecordV2>::failure(PortErrc::not_found, "source inode not tracked");
  const auto& src = *src_res.value();
  std::vector<QuotaExtentDescriptorV2> combined = src.live_extents;
  combined.insert(combined.end(), new_delta_extents.begin(), new_delta_extents.end());
  return charge_inode_extents(quota_dir_ino, dst_ino, new_logical_bytes.value_or(src.logical_bytes), combined);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::charge_cow_workspace_fork(
    InodeId quota_dir_ino, InodeId overlay_root_ino,
    std::span<const QuotaExtentDescriptorV2> delta_meta_extents) {
  return charge_inode_extents(quota_dir_ino, overlay_root_ino, 0ULL, delta_meta_extents);
}

Result<QuotaAccountRecordV2> RocksDbQuotaLedgerV2::retain_version_extents(
    InodeId quota_dir_ino, InodeId ino, const Digest256& version_id,
    bool is_auto_version, std::uint64_t created_seq,
    std::span<const QuotaExtentDescriptorV2> extents) {
  if (quota_dir_ino == 0 || ino == 0 || platform::cluster::is_all_zero(version_id))
    return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "invalid retain_version_extents args");
  std::lock_guard lock(mu_);
  auto existing_ver = load_version_entry_locked(ino, version_id);
  if (!existing_ver) return Result<QuotaAccountRecordV2>::failure(existing_ver.error());
  if (existing_ver.value().has_value()) return load_account_locked(quota_dir_ino);

  auto acct_res = load_account_locked(quota_dir_ino);
  if (!acct_res) return acct_res;
  auto acct = acct_res.value();
  const auto dedup = deduplicate_extents(extents);
  KvWriteBatch batch;
  std::uint64_t new_retained_raw = 0;

  for (const auto& ex : dedup) {
    auto ref_res = load_extent_ref_locked(quota_dir_ino, ex.content_id, ex.object_generation);
    if (!ref_res) return Result<QuotaAccountRecordV2>::failure(ref_res.error());
    ExtentRefEntry ref = ref_res.value().value_or(ExtentRefEntry{ex.raw_bytes, 0, 0});
    if (ref.live_refs == 0 && ref.version_refs == 0) {
      if (add_overflows(acct.version_retained_raw_bytes, ref.raw_bytes))
        return Result<QuotaAccountRecordV2>::failure(PortErrc::invalid_argument, "version_retained_raw_bytes overflow");
      acct.version_retained_raw_bytes += ref.raw_bytes; new_retained_raw += ref.raw_bytes;
    }
    ++ref.version_refs;
    batch.put(CfId::cf_quota_ledger, extent_ref_key(quota_dir_ino, ex.content_id, ex.object_generation),
              encode_extent_ref(ref.raw_bytes, ref.live_refs, ref.version_refs));
  }
  if (auto qst = check_quota_limits_v2(acct); !qst) return Result<QuotaAccountRecordV2>::failure(qst.error());

  if (new_retained_raw > 0 && cfg_.device_reserve != nullptr && !platform::cluster::is_all_zero(cfg_.primary_device_uuid)) {
    if (auto rst = cfg_.device_reserve->retain_version_bytes(cfg_.primary_device_uuid, new_retained_raw, true); !rst)
      return Result<QuotaAccountRecordV2>::failure(rst.error());
    if (auto refreshed = load_account_locked(quota_dir_ino); refreshed)
      acct.version_retained_raw_bytes = refreshed.value().version_retained_raw_bytes + new_retained_raw;
  }

  batch.put(CfId::cf_quota_ledger, version_entry_key(ino, version_id),
            encode_version_entry(ino, version_id, quota_dir_ino, is_auto_version, created_seq, dedup));
  if (is_auto_version) {
    const std::array<std::byte, 1> marker{std::byte{1}};
    batch.put(CfId::cf_quota_ledger, auto_fifo_key(created_seq, ino, version_id), marker);
  }
  batch.put(CfId::cf_quota_ledger, account_key(quota_dir_ino), encode_account(acct));
  if (auto wst = cfg_.kv->write_batch(batch, false); !wst) {
    if (new_retained_raw > 0 && cfg_.device_reserve != nullptr && !platform::cluster::is_all_zero(cfg_.primary_device_uuid))
      (void)cfg_.device_reserve->reclaim_version_retained(cfg_.primary_device_uuid, new_retained_raw);
    return Result<QuotaAccountRecordV2>::failure(wst.error());
  }
  return Result<QuotaAccountRecordV2>::success(acct);
}

bool RocksDbQuotaLedgerV2::is_version_pinned_external_locked(InodeId ino, const Digest256& vid) const {
  if (cfg_.version_catalog != nullptr)
    if (auto prot = cfg_.version_catalog->is_version_protected(*cfg_.kv, ino, vid); prot && prot.value()) return true;
  KvBytes open_pfx; append_u8(open_pfx, 0x06U); append_be64(open_pfx, ino); append_raw(open_pfx, vid);
  if (prefix_has_any(*cfg_.kv, CfId::cf_open_pins, open_pfx)) return true;
  KvBytes pin_k; append_u8(pin_k, 0x05U); append_be64(pin_k, ino); append_raw(pin_k, vid);
  if (auto pc = cfg_.kv->get(CfId::cf_version_refs, pin_k); pc && pc.value().has_value()) {
    std::size_t off = 0; std::uint64_t count = 0;
    if (read_le64(*pc.value(), off, count) && count > 0) return true;
  }
  return false;
}

Result<std::uint64_t> RocksDbQuotaLedgerV2::prune_version_unlocked_no_shed(InodeId ino, const Digest256& vid) {
  auto ver_res = load_version_entry_locked(ino, vid);
  if (!ver_res) return Result<std::uint64_t>::failure(ver_res.error());
  if (!ver_res.value().has_value()) return Result<std::uint64_t>::success(0ULL);
  if (is_version_pinned_external_locked(ino, vid))
    return Result<std::uint64_t>::failure(PortErrc::conflict, "cannot prune pinned/protected version");
  const auto& v = *ver_res.value();
  auto acct_res = load_account_locked(v.quota_dir_ino);
  if (!acct_res) return Result<std::uint64_t>::failure(acct_res.error());
  auto acct = acct_res.value();

  KvWriteBatch batch;
  std::uint64_t freed_raw = 0;
  for (const auto& ex : v.extents) {
    auto ref_res = load_extent_ref_locked(v.quota_dir_ino, ex.content_id, ex.object_generation);
    if (!ref_res) return Result<std::uint64_t>::failure(ref_res.error());
    if (!ref_res.value().has_value()) continue;
    auto ref = *ref_res.value();
    if (ref.version_refs > 0) --ref.version_refs;
    const auto ek = extent_ref_key(v.quota_dir_ino, ex.content_id, ex.object_generation);
    if (ref.live_refs == 0 && ref.version_refs == 0) {
      if (ref.raw_bytes <= acct.version_retained_raw_bytes) {
        acct.version_retained_raw_bytes -= ref.raw_bytes; freed_raw += ref.raw_bytes;
      }
      batch.del(CfId::cf_quota_ledger, ek);
    } else {
      batch.put(CfId::cf_quota_ledger, ek, encode_extent_ref(ref.raw_bytes, ref.live_refs, ref.version_refs));
    }
  }
  batch.del(CfId::cf_quota_ledger, version_entry_key(ino, vid));
  if (v.is_auto_version) batch.del(CfId::cf_quota_ledger, auto_fifo_key(v.created_seq, ino, vid));
  batch.put(CfId::cf_quota_ledger, account_key(v.quota_dir_ino), encode_account(acct));
  if (auto wst = cfg_.kv->write_batch(batch, false); !wst) return Result<std::uint64_t>::failure(wst.error());
  return Result<std::uint64_t>::success(freed_raw);
}

Result<std::uint64_t> RocksDbQuotaLedgerV2::prune_retained_version(InodeId ino, const Digest256& version_id) {
  std::lock_guard lock(mu_);
  auto res = prune_version_unlocked_no_shed(ino, version_id);
  if (res && res.value() > 0 && cfg_.device_reserve != nullptr && !platform::cluster::is_all_zero(cfg_.primary_device_uuid))
    (void)cfg_.device_reserve->reclaim_version_retained(cfg_.primary_device_uuid, res.value());
  return res;
}

std::uint64_t RocksDbQuotaLedgerV2::shed_oldest_unpinned_auto_versions(std::uint64_t bytes_needed) {
  if (bytes_needed == 0) return 0ULL;
  std::lock_guard lock(mu_);
  struct Candidate { std::uint64_t seq{}; InodeId ino{}; Digest256 vid{}; };
  std::vector<Candidate> candidates;
  KvBytes pfx; append_u8(pfx, kTagQuotaAutoFifo);
  (void)cfg_.kv->scan_prefix(CfId::cf_quota_ledger, pfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
    if (key.size() == 49) {
      std::size_t off = 1; Candidate c;
      if (read_be64(key, off, c.seq) && read_be64(key, off, c.ino) && read_digest(key, off, c.vid)) candidates.push_back(c);
    }
    return true;
  });
  std::uint64_t total_freed = 0;
  for (const auto& c : candidates) {
    if (total_freed >= bytes_needed) break;
    if (is_version_pinned_external_locked(c.ino, c.vid)) continue;
    if (auto pr = prune_version_unlocked_no_shed(c.ino, c.vid); pr && pr.value() > 0) total_freed += pr.value();
  }
  return total_freed;
}

ReclaimBlockerReportV2 RocksDbQuotaLedgerV2::inspect_reclaim_blockers(
    InodeId ino, const KvReader* reader_override) const {
  std::lock_guard lock(mu_);
  const KvReader& reader = reader_override ? *reader_override : *cfg_.kv;
  ReclaimBlockerReportV2 rep{};
  if (auto ir = load_inode_entry_locked(ino); ir && ir.value().has_value()) {
    if (ir.value()->link_count > 0) rep.has_live_links = true;
    if (ir.value()->open_pins > 0) rep.has_open_fd_pin = true;
  }
  if (auto raw_ino = reader.get(CfId::cf_inodes, namespace_core::UnifiedMetadataStateMachine::inode_key(ino));
      raw_ino && raw_ino.value().has_value()) {
    if (auto dec = namespace_core::UnifiedMetadataStateMachine::decode_inode(*raw_ino.value()); dec) {
      if (dec.value().nlink > 0) rep.has_live_links = true;
      if (dec.value().retained_version_count > 0 || !platform::cluster::is_all_zero(dec.value().head_version_id) ||
          !platform::cluster::is_all_zero(dec.value().history_chain_root)) rep.has_retained_version = true;
    }
  }
  const auto has_tag_ino = [&](CfId cf, std::uint8_t tag) {
    KvBytes p; append_u8(p, tag); append_be64(p, ino); return prefix_has_any(reader, cf, p);
  };
  if (has_tag_ino(CfId::cf_open_pins, 0x02U)) rep.has_open_fd_pin = true;
  if (has_tag_ino(CfId::cf_open_pins, 0x06U)) rep.has_open_version_pin = true;
  if (has_tag_ino(CfId::cf_quota_ledger, kTagQuotaVersionRec) || has_tag_ino(CfId::cf_versions_hot, 0x01U) ||
      has_tag_ino(CfId::cf_versions_hot, 0x02U) || has_tag_ino(CfId::cf_version_refs, 0x01U) ||
      has_tag_ino(CfId::cf_version_refs, 0x02U) || has_tag_ino(CfId::cf_version_refs, 0x05U)) rep.has_retained_version = true;
  { KvBytes ak; append_u8(ak, 0x07U); append_be64(ak, ino);
    if (auto ar = reader.get(CfId::cf_version_refs, ak); ar && ar.value().has_value()) rep.has_unlink_archive = true; }
  if (auto br = reader.get(CfId::cf_overlays, namespace_core::OverlayDirManager::backref_key(ino)); br && br.value().has_value())
    rep.has_overlay_hold = true;
  { KvBytes ov; append_u8(ov, 0x01U);
    (void)reader.scan_prefix(CfId::cf_overlays, ov, [&](std::span<const std::byte>, std::span<const std::byte> val) {
      if (auto d = namespace_core::OverlayDirManager::decode_descriptor(val); d && d.value().state != namespace_core::OverlayState::retired) {
        rep.has_overlay_hold = true; return false;
      }
      return true;
    }); }
  if (cfg_.snapshot_catalog != nullptr) {
    if (auto snaps = cfg_.snapshot_catalog->list_snapshots(reader, true); snaps && !snaps.value().empty()) rep.has_snapshot_hold = true;
  } else {
    KvBytes sp; append_u8(sp, 0x01U);
    if (prefix_has_any(reader, CfId::cf_snapshots, sp)) rep.has_snapshot_hold = true;
  }
  return rep;
}

Status RocksDbQuotaLedgerV2::reclaim_unlinked(InodeId ino) {
  std::lock_guard lock(mu_);
  if (inspect_reclaim_blockers(ino).blocked())
    return Status::failure(platform::ports::PortError{PortErrc::conflict, EBUSY, 0, "reclaim_unlinked blocked by active hold"});
  auto entry_res = load_inode_entry_locked(ino);
  if (!entry_res) return Status::failure(entry_res.error());
  if (!entry_res.value().has_value()) return Status::success();
  if (entry_res.value()->live_charged) {
    auto dropped = charge_inode_extents(entry_res.value()->quota_dir_ino, ino, 0ULL, {});
    if (!dropped) return Status::failure(dropped.error());
  }
  KvWriteBatch batch;
  batch.del(CfId::cf_quota_ledger, inode_entry_key(ino));
  return cfg_.kv->write_batch(batch, false);
}

quota::admission::QuotaAccount RocksDbQuotaLedgerV2::to_admission_account(
    namespace_handles::ClusterId cluster_id, InodeId quota_dir_ino, std::uint64_t dir_generation) const {
  std::lock_guard lock(mu_);
  const auto res = load_account_locked(quota_dir_ino);
  const QuotaAccountRecordV2 acct = res ? res.value() : QuotaAccountRecordV2{quota_dir_ino, 1, {}, 0, 0, 0};
  return quota::admission::QuotaAccount{
      namespace_handles::FileHandle{cluster_id, quota_dir_ino, dir_generation},
      acct.generation,
      {acct.live_logical_bytes, acct.total_raw_bytes()},
      {acct.limits.logical_bytes, acct.limits.raw_bytes}};
}

Status RocksDbQuotaLedgerV2::on_before_write_or_truncate(
    InodeId ino, std::uint64_t expected_data_gen, namespace_core::ScopedKvAccessor& kv, std::uint64_t seq) {
  return cfg_.version_catalog ? cfg_.version_catalog->on_before_write_or_truncate(ino, expected_data_gen, kv, seq)
                              : Status::success();
}

Status RocksDbQuotaLedgerV2::on_unlink_nlink_zero(
    InodeId ino, InodeId last_parent, std::string_view name, std::uint64_t seq,
    const namespace_core::InodeRecordV2& inode, namespace_core::ScopedKvAccessor& kv) {
  return cfg_.version_catalog ? cfg_.version_catalog->on_unlink_nlink_zero(ino, last_parent, name, seq, inode, kv)
                              : Status::success();
}

bool RocksDbQuotaLedgerV2::can_reclaim_inode(InodeId ino, const KvReader& reader) const {
  if (cfg_.version_catalog != nullptr && !cfg_.version_catalog->can_reclaim_inode(ino, reader)) return false;
  return !inspect_reclaim_blockers(ino, &reader).blocked();
}

}  // namespace harnessfs::namespace_quota
