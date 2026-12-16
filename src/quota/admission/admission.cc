#include <harnessfs/quota/admission/admission.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::quota::admission {
namespace {

constexpr std::uint64_t kMaximum =
    std::numeric_limits<std::uint64_t>::max();
constexpr std::uint32_t kWalRecAdmit = 1, kWalRecBeginStaging = 2, kWalRecResolve = 3,
                        kWalRecReclaim = 4, kWalRecReplaceQuota = 5, kWalRecVersionRetained = 6,
                        kWalRecCheckpoint = 7;

bool all_zero(const OperationId& operation) {
  for (const auto byte : operation) {
    if (byte != 0) return false;
  }
  return true;
}

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > kMaximum - left;
}

Errc map_reserve_error(reserve::Errc error) {
  switch (error) {
    case reserve::Errc::none: return Errc::none;
    case reserve::Errc::no_space: return Errc::no_space;
    case reserve::Errc::critical_watermark:
      return Errc::critical_watermark;
    case reserve::Errc::repair_reserve: return Errc::repair_reserve;
    case reserve::Errc::cluster_reserve_frozen:
      return Errc::cluster_reserve_frozen;
    case reserve::Errc::capacity_overflow: return Errc::capacity_overflow;
    case reserve::Errc::accounting_underflow:
      return Errc::accounting_underflow;
    case reserve::Errc::invalid_configuration:
    case reserve::Errc::invalid_charge:
    case reserve::Errc::duplicate_device:
    case reserve::Errc::unknown_device: return Errc::invalid_request;
  }
  return Errc::invalid_request;
}

Decision rejected(Errc error, reserve::Status capacity = {}) {
  Decision result;
  result.error = error;
  result.capacity = std::move(capacity);
  return result;
}

struct QuotaState {
  QuotaAccount account;
  Amounts held;
};

struct Record {
  WriteRequest request;
  Lifecycle lifecycle{Lifecycle::held};
  std::uint64_t admit_order{};
  Errc revoked_error{Errc::none};
};

struct ReclaimRecord {
  ReclaimRequest request;
};

Decision reply(const Record& record, bool replayed) {
  const auto retained = record.lifecycle != Lifecycle::released;
  return {Errc::none,
          record.lifecycle,
          replayed,
          record.lifecycle == Lifecycle::held ||
              record.lifecycle == Lifecycle::staging,
          retained,
          record.request.charge,
          {}};
}

Errc validate_raw_sum(std::uint64_t expected,
                      const std::vector<reserve::DeviceCharge>& charges) {
  if (expected == 0 || charges.empty()) return Errc::invalid_request;
  std::uint64_t sum = 0;
  std::set<std::string> devices;
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.bytes == 0 ||
        !devices.insert(charge.device_id).second ||
        add_overflows(sum, charge.bytes)) {
      return Errc::invalid_request;
    }
    sum += charge.bytes;
  }
  return sum == expected ? Errc::none : Errc::invalid_request;
}

std::uint64_t used(const QuotaState& quota, bool logical) {
  const auto committed = logical ? quota.account.committed.logical_bytes
                                 : quota.account.committed.raw_bytes;
  const auto held = logical ? quota.held.logical_bytes : quota.held.raw_bytes;
  return committed + held;
}

Errc check_quota(const QuotaState& quota, Amounts charge) {
  if (add_overflows(quota.account.committed.logical_bytes,
                    quota.held.logical_bytes) ||
      add_overflows(quota.account.committed.raw_bytes,
                    quota.held.raw_bytes)) {
    return Errc::capacity_overflow;
  }
  const auto logical_used = used(quota, true);
  const auto raw_used = used(quota, false);
  if (add_overflows(logical_used, charge.logical_bytes) ||
      add_overflows(raw_used, charge.raw_bytes)) {
    return Errc::capacity_overflow;
  }
  if (quota.account.limits.logical_bytes &&
      (logical_used > *quota.account.limits.logical_bytes ||
       charge.logical_bytes >
           *quota.account.limits.logical_bytes - logical_used)) {
    return Errc::logical_quota;
  }
  if (quota.account.limits.raw_bytes &&
      (raw_used > *quota.account.limits.raw_bytes ||
       charge.raw_bytes > *quota.account.limits.raw_bytes - raw_used)) {
    return Errc::raw_quota;
  }
  return Errc::none;
}

Errc check_account_plus_held(const QuotaAccount& account, Amounts held) noexcept {
  if (add_overflows(account.committed.logical_bytes, held.logical_bytes) ||
      add_overflows(account.committed.raw_bytes, held.raw_bytes)) return Errc::capacity_overflow;
  if (account.limits.logical_bytes && account.committed.logical_bytes + held.logical_bytes > *account.limits.logical_bytes)
    return Errc::logical_quota;
  if (account.limits.raw_bytes && account.committed.raw_bytes + held.raw_bytes > *account.limits.raw_bytes)
    return Errc::raw_quota;
  return Errc::none;
}

class WalCodecWriter {
 public:
  void u8(std::uint8_t v) { buf_.push_back(static_cast<std::byte>(v)); }
  void u16(std::uint16_t v) { u8(static_cast<std::uint8_t>(v & 0xffU)); u8(static_cast<std::uint8_t>((v >> 8U) & 0xffU)); }
  void u32(std::uint32_t v) { for (int sh = 0; sh < 32; sh += 8) u8(static_cast<std::uint8_t>((v >> sh) & 0xffU)); }
  void u64(std::uint64_t v) { for (int sh = 0; sh < 64; sh += 8) u8(static_cast<std::uint8_t>((v >> sh) & 0xffULL)); }
  void opt_u64(const std::optional<std::uint64_t>& v) { u8(v.has_value() ? 1U : 0U); if (v) u64(*v); }
  void op_id(const OperationId& op) { for (auto b : op) u8(b); }
  void dir_id(const DirectoryId& d) { for (auto b : d.cluster.bytes) u8(b); u64(d.inode); u64(d.generation); }
  void str(std::string_view s) { u16(static_cast<std::uint16_t>(s.size())); for (char c : s) u8(static_cast<std::uint8_t>(c)); }
  void charges(const std::vector<reserve::DeviceCharge>& cs) {
    u32(static_cast<std::uint32_t>(cs.size()));
    for (const auto& c : cs) { str(c.device_id); u64(c.bytes); }
  }
  void quota_account(const QuotaAccount& q) {
    dir_id(q.directory); u64(q.generation); u64(q.committed.logical_bytes); u64(q.committed.raw_bytes);
    opt_u64(q.limits.logical_bytes); opt_u64(q.limits.raw_bytes);
  }
  [[nodiscard]] std::span<const std::byte> span() const noexcept { return buf_; }

 private:
  std::vector<std::byte> buf_;
};

class WalCodecReader {
 public:
  explicit WalCodecReader(std::span<const std::byte> in) : in_(in) {}
  bool u8(std::uint8_t& out) noexcept {
    if (pos_ >= in_.size()) return false;
    out = std::to_integer<std::uint8_t>(in_[pos_++]); return true;
  }
  bool u16(std::uint16_t& out) noexcept {
    if (in_.size() - pos_ < 2) return false;
    std::uint8_t lo{}, hi{}; (void)u8(lo); (void)u8(hi);
    out = static_cast<std::uint16_t>(lo | (static_cast<std::uint16_t>(hi) << 8U)); return true;
  }
  bool u32(std::uint32_t& out) noexcept {
    if (in_.size() - pos_ < 4) return false;
    out = 0; for (int sh = 0; sh < 32; sh += 8) { std::uint8_t b{}; (void)u8(b); out |= static_cast<std::uint32_t>(b) << sh; }
    return true;
  }
  bool u64(std::uint64_t& out) noexcept {
    if (in_.size() - pos_ < 8) return false;
    out = 0; for (int sh = 0; sh < 64; sh += 8) { std::uint8_t b{}; (void)u8(b); out |= static_cast<std::uint64_t>(b) << sh; }
    return true;
  }
  bool opt_u64(std::optional<std::uint64_t>& out) noexcept {
    std::uint8_t p{}; if (!u8(p) || p > 1U) return false;
    if (p == 0U) { out.reset(); return true; }
    std::uint64_t v{}; if (!u64(v)) return false;
    out = v; return true;
  }
  bool op_id(OperationId& out) noexcept {
    if (in_.size() - pos_ < out.size()) return false;
    for (auto& b : out) (void)u8(b);
    return true;
  }
  bool dir_id(DirectoryId& d) noexcept {
    if (in_.size() - pos_ < d.cluster.bytes.size()) return false;
    for (auto& b : d.cluster.bytes) (void)u8(b);
    return u64(d.inode) && u64(d.generation);
  }
  bool str(std::string& out) {
    std::uint16_t len{}; if (!u16(len) || in_.size() - pos_ < len) return false;
    out.assign(len, '\0');
    for (std::uint16_t i = 0; i < len; ++i) { std::uint8_t b{}; (void)u8(b); out[i] = static_cast<char>(b); }
    return true;
  }
  bool charges(std::vector<reserve::DeviceCharge>& out) {
    std::uint32_t n{}; if (!u32(n) || n > 4096U) return false;
    out.clear(); out.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) {
      reserve::DeviceCharge c; if (!str(c.device_id) || !u64(c.bytes)) return false;
      out.push_back(std::move(c));
    }
    return true;
  }
  bool quota_account(QuotaAccount& q) noexcept {
    return dir_id(q.directory) && u64(q.generation) && u64(q.committed.logical_bytes) &&
           u64(q.committed.raw_bytes) && opt_u64(q.limits.logical_bytes) && opt_u64(q.limits.raw_bytes);
  }
  [[nodiscard]] bool done() const noexcept { return pos_ == in_.size(); }

 private:
  std::span<const std::byte> in_;
  std::size_t pos_{0};
};

}  // namespace

struct Coordinator::Impl {
  mutable std::mutex mutex;
  std::map<DirectoryId, QuotaState> quotas;
  std::shared_ptr<reserve::Ledger> capacity;
  std::map<OperationId, Record> writes;
  std::map<OperationId, ReclaimRecord> reclaims;
  std::deque<OperationId> terminal_write_order, reclaim_order;
  std::map<std::string, std::uint64_t> version_retained_by_device;
  std::uint64_t next_admit_order{1};
  std::size_t max_completed_operations{kDefaultMaxCompletedOperations};
  AutoVersionShedFn auto_shed_versions_fn{};
  std::unique_ptr<platform::wal::WalLog> wal;

  bool append_wal_locked(std::uint32_t type, std::span<const std::byte> payload) {
    return !wal || static_cast<bool>(wal->append(type, payload));
  }

  std::size_t prune_locked(std::size_t limit) {
    std::size_t evicted = 0;
    while (terminal_write_order.size() > limit) {
      const OperationId old_op = terminal_write_order.front(); terminal_write_order.pop_front();
      if (auto it = writes.find(old_op);
          it != writes.end() && (it->second.lifecycle == Lifecycle::committed || it->second.lifecycle == Lifecycle::released)) {
        writes.erase(it); ++evicted;
      }
    }
    while (reclaim_order.size() > limit) {
      const OperationId old_op = reclaim_order.front(); reclaim_order.pop_front();
      if (reclaims.erase(old_op) > 0) ++evicted;
    }
    return evicted;
  }

  void mark_write_terminal_locked(const OperationId& op) { terminal_write_order.push_back(op); (void)prune_locked(max_completed_operations); }
  void mark_reclaim_locked(const OperationId& op) { reclaim_order.push_back(op); (void)prune_locked(max_completed_operations); }

  platform::wal::Status apply_wal_record(const platform::wal::WalRecordView& rec) {
    using platform::wal::Status; using platform::wal::WalErrc;
    WalCodecReader r(rec.payload);
    switch (rec.record_type) {
      case kWalRecAdmit: {
        WriteRequest req;
        if (!r.op_id(req.operation) || !r.dir_id(req.directory) || !r.u64(req.expected_quota_generation) ||
            !r.u64(req.charge.logical_bytes) || !r.u64(req.charge.raw_bytes) || !r.charges(req.physical_charges) || !r.done())
          return Status::failure(WalErrc::corrupt_wal, 0, "bad admit wal frame");
        auto qit = quotas.find(req.directory);
        if (qit == quotas.end()) return Status::failure(WalErrc::corrupt_wal, 0, "unknown wal dir");
        if (!writes.contains(req.operation)) {
          if (!capacity->hold(reserve::ChargeClass::foreground, req.physical_charges))
            return Status::failure(WalErrc::corrupt_wal, 0, "replay hold failed");
          qit->second.held.logical_bytes += req.charge.logical_bytes;
          qit->second.held.raw_bytes += req.charge.raw_bytes;
          writes.emplace(req.operation, Record{req, Lifecycle::held, next_admit_order++, Errc::none});
        }
        return Status::success();
      }
      case kWalRecBeginStaging: {
        OperationId op{};
        if (!r.op_id(op) || !r.done()) return Status::failure(WalErrc::corrupt_wal, 0, "bad staging wal frame");
        if (auto it = writes.find(op); it != writes.end() && it->second.lifecycle == Lifecycle::held)
          it->second.lifecycle = Lifecycle::staging;
        return Status::success();
      }
      case kWalRecResolve: {
        OperationId op{}; std::uint8_t outcome_u8{}, rev_u8{};
        if (!r.op_id(op) || !r.u8(outcome_u8) || !r.u8(rev_u8) || !r.done())
          return Status::failure(WalErrc::corrupt_wal, 0, "bad resolve wal frame");
        auto it = writes.find(op);
        if (it == writes.end() || it->second.lifecycle == Lifecycle::committed || it->second.lifecycle == Lifecycle::released)
          return Status::success();
        auto& q = quotas.at(it->second.request.directory);
        if (static_cast<Outcome>(outcome_u8) == Outcome::committed) {
          if (!capacity->commit_hold(reserve::ChargeClass::foreground, it->second.request.physical_charges))
            return Status::failure(WalErrc::corrupt_wal, 0, "replay commit_hold failed");
          q.held.logical_bytes -= it->second.request.charge.logical_bytes;
          q.held.raw_bytes -= it->second.request.charge.raw_bytes;
          q.account.committed.logical_bytes += it->second.request.charge.logical_bytes;
          q.account.committed.raw_bytes += it->second.request.charge.raw_bytes;
          it->second.lifecycle = Lifecycle::committed;
        } else {
          if (!capacity->release_hold(reserve::ChargeClass::foreground, it->second.request.physical_charges))
            return Status::failure(WalErrc::corrupt_wal, 0, "replay release_hold failed");
          q.held.logical_bytes -= it->second.request.charge.logical_bytes;
          q.held.raw_bytes -= it->second.request.charge.raw_bytes;
          it->second.lifecycle = Lifecycle::released;
          it->second.revoked_error = static_cast<Errc>(rev_u8);
        }
        mark_write_terminal_locked(op);
        return Status::success();
      }
      case kWalRecReclaim: {
        ReclaimRequest req;
        if (!r.op_id(req.operation) || !r.dir_id(req.directory) || !r.u64(req.expected_quota_generation) ||
            !r.u64(req.release.logical_bytes) || !r.u64(req.release.raw_bytes) || !r.charges(req.physical_charges) || !r.done())
          return Status::failure(WalErrc::corrupt_wal, 0, "bad reclaim wal frame");
        if (!reclaims.contains(req.operation)) {
          auto& q = quotas.at(req.directory);
          if (!capacity->reclaim_committed(req.physical_charges))
            return Status::failure(WalErrc::corrupt_wal, 0, "replay reclaim failed");
          q.account.committed.logical_bytes -= req.release.logical_bytes;
          q.account.committed.raw_bytes -= req.release.raw_bytes;
          reclaims.emplace(req.operation, ReclaimRecord{req});
          mark_reclaim_locked(req.operation);
        }
        return Status::success();
      }
      case kWalRecReplaceQuota: {
        QuotaAccount auth;
        if (!r.quota_account(auth) || !r.done()) return Status::failure(WalErrc::corrupt_wal, 0, "bad replace_quota wal frame");
        if (auto it = quotas.find(auth.directory); it != quotas.end()) it->second.account = std::move(auth);
        return Status::success();
      }
      case kWalRecVersionRetained: {
        std::uint8_t is_reclaim{}; std::string dev; std::uint64_t bytes{};
        if (!r.u8(is_reclaim) || !r.str(dev) || !r.u64(bytes) || !r.done())
          return Status::failure(WalErrc::corrupt_wal, 0, "bad version_retained wal frame");
        const std::vector ch{reserve::DeviceCharge{dev, bytes}};
        if (is_reclaim == 0U) {
          if (!capacity->hold(reserve::ChargeClass::foreground, ch) || !capacity->commit_hold(reserve::ChargeClass::foreground, ch))
            return Status::failure(WalErrc::corrupt_wal, 0, "replay version retain failed");
          version_retained_by_device[dev] += bytes;
        } else {
          if (!capacity->reclaim_committed(ch) || version_retained_by_device[dev] < bytes)
            return Status::failure(WalErrc::corrupt_wal, 0, "replay version reclaim failed");
          version_retained_by_device[dev] -= bytes;
        }
        return Status::success();
      }
      case kWalRecCheckpoint: {
        std::uint32_t qcount{}, dcount{}, wcount{};
        if (!r.u32(qcount) || qcount > 65536U) return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt qcount");
        for (const auto& [_, rec_entry] : writes)
          if (rec_entry.lifecycle == Lifecycle::held || rec_entry.lifecycle == Lifecycle::staging)
            (void)capacity->release_hold(reserve::ChargeClass::foreground, rec_entry.request.physical_charges);
        writes.clear(); reclaims.clear(); terminal_write_order.clear(); reclaim_order.clear();
        for (std::uint32_t i = 0; i < qcount; ++i) {
          QuotaAccount acct;
          if (!r.quota_account(acct)) return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt quota");
          quotas[acct.directory] = QuotaState{std::move(acct), {}};
        }
        if (!r.u32(dcount) || dcount > 65536U) return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt dcount");
        version_retained_by_device.clear();
        for (std::uint32_t i = 0; i < dcount; ++i) {
          std::string dev; std::uint64_t comm{}, vret{};
          if (!r.str(dev) || !r.u64(comm) || !r.u64(vret)) return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt dev");
          for (const auto& snap : capacity->snapshot()) {
            if (snap.config.device_id == dev) {
              if (comm > snap.config.committed_bytes) {
                const std::vector d{reserve::DeviceCharge{dev, comm - snap.config.committed_bytes}};
                (void)capacity->hold(reserve::ChargeClass::urgent_repair, d);
                (void)capacity->commit_hold(reserve::ChargeClass::urgent_repair, d);
              } else if (comm < snap.config.committed_bytes) {
                (void)capacity->reclaim_committed({reserve::DeviceCharge{dev, snap.config.committed_bytes - comm}});
              }
            }
          }
          version_retained_by_device[dev] = vret;
        }
        if (!r.u32(wcount) || wcount > 65536U) return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt wcount");
        for (std::uint32_t i = 0; i < wcount; ++i) {
          WriteRequest req; std::uint8_t lc{};
          if (!r.op_id(req.operation) || !r.dir_id(req.directory) || !r.u64(req.expected_quota_generation) ||
              !r.u64(req.charge.logical_bytes) || !r.u64(req.charge.raw_bytes) || !r.charges(req.physical_charges) || !r.u8(lc))
            return Status::failure(WalErrc::corrupt_wal, 0, "bad ckpt write");
          if (!capacity->hold(reserve::ChargeClass::foreground, req.physical_charges))
            return Status::failure(WalErrc::corrupt_wal, 0, "ckpt hold restore failed");
          auto& q = quotas.at(req.directory);
          q.held.logical_bytes += req.charge.logical_bytes; q.held.raw_bytes += req.charge.raw_bytes;
          writes.emplace(req.operation, Record{req, static_cast<Lifecycle>(lc), next_admit_order++, Errc::none});
        }
        return r.done() ? Status::success() : Status::failure(WalErrc::corrupt_wal, 0, "trailing ckpt bytes");
      }
      default:
        return Status::failure(WalErrc::corrupt_wal, 0, "unknown admission wal record type");
    }
  }
};

Coordinator::Coordinator(std::unique_ptr<Impl> implementation) : impl_(std::move(implementation)) {}
Coordinator::~Coordinator() = default;

OpenResult Coordinator::open(std::vector<QuotaAccount> quotas, std::vector<reserve::DeviceConfig> devices,
                             CoordinatorOptions options) {
  if (quotas.empty()) return {{}, Errc::invalid_configuration};
  auto opened_capacity = reserve::Ledger::open(std::move(devices));
  if (!opened_capacity) return {{}, Errc::invalid_configuration};
  auto implementation = std::make_unique<Impl>();
  implementation->capacity = std::move(opened_capacity.ledger);
  implementation->max_completed_operations = options.max_completed_operations;
  implementation->auto_shed_versions_fn = std::move(options.auto_shed_versions_fn);
  for (auto& quota : quotas) {
    if (!namespace_handles::structurally_valid(quota.directory) || quota.generation == 0 ||
        !implementation->quotas.emplace(quota.directory, QuotaState{std::move(quota), {}}).second)
      return {{}, Errc::invalid_configuration};
  }
  if (!options.wal_dir.empty()) {
    auto wal_res = platform::wal::WalLog::open(
        options.wal_dir, options.wal_options,
        [raw = implementation.get()](const platform::wal::WalRecordView& rec) { return raw->apply_wal_record(rec); });
    if (!wal_res) return {{}, Errc::wal_io_error};
    implementation->wal = std::move(wal_res).value();
  }
  return {std::shared_ptr<Coordinator>(new Coordinator(std::move(implementation))), Errc::none};
}

OpenResult Coordinator::open_durable(const std::filesystem::path& wal_dir, std::vector<QuotaAccount> quotas,
                                     std::vector<reserve::DeviceConfig> devices, CoordinatorOptions options) {
  if (wal_dir.empty()) return {{}, Errc::invalid_configuration};
  options.wal_dir = wal_dir;
  return open(std::move(quotas), std::move(devices), std::move(options));
}

OpenResult Coordinator::open(DirectoryId directory, const platform::cluster::CapacitySnapshot& capacity,
                             CoordinatorOptions options) {
  std::vector<reserve::DeviceConfig> devices;
  devices.reserve(capacity.topology.devices.size());
  for (const auto& device : capacity.topology.devices) {
    if (device.eligible && device.critical_watermark_percent == reserve::kCriticalPercent)
      devices.push_back({device.device_id, device.total_bytes, device.used_bytes, device.repair_reserved_bytes});
    else if (device.eligible) return {{}, Errc::invalid_configuration};
  }
  QuotaAccount quota{directory, capacity.quota.generation,
                     {capacity.quota.logical_used_bytes, capacity.quota.raw_used_bytes},
                     {capacity.quota.logical_limit_bytes, capacity.quota.raw_limit_bytes}};
  return open({std::move(quota)}, std::move(devices), std::move(options));
}

QuotaAccount from_namespace_quota(const namespace_quota::QuotaStatus& status, std::uint64_t quota_generation) {
  return {status.directory, quota_generation,
          {status.usage.logical_bytes, status.usage.raw_bytes},
          {status.limits.logical_bytes, status.limits.raw_bytes}};
}

Decision Coordinator::admit(const WriteRequest& request) {
  AutoVersionShedFn shed_fn; std::string shed_dev; std::uint64_t shed_deficit = 0, prev_retained = 0;
  {
    std::lock_guard lock(impl_->mutex);
    if (all_zero(request.operation) || !namespace_handles::structurally_valid(request.directory) ||
        request.expected_quota_generation == 0 ||
        validate_raw_sum(request.charge.raw_bytes, request.physical_charges) != Errc::none)
      return rejected(Errc::invalid_request);
    if (impl_->reclaims.contains(request.operation)) return rejected(Errc::operation_conflict);
    if (const auto existing = impl_->writes.find(request.operation); existing != impl_->writes.end())
      return existing->second.request == request ? reply(existing->second, true) : rejected(Errc::operation_conflict);
    const auto found = impl_->quotas.find(request.directory);
    if (found == impl_->quotas.end()) return rejected(Errc::unknown_directory);
    if (request.expected_quota_generation != found->second.account.generation) return rejected(Errc::stale_quota);
    if (const auto qerr = check_quota(found->second, request.charge); qerr != Errc::none) return rejected(qerr);
    auto probe = impl_->capacity->check(reserve::ChargeClass::foreground, request.physical_charges);
    if (!probe && impl_->auto_shed_versions_fn &&
        (probe.error == reserve::Errc::critical_watermark || probe.error == reserve::Errc::repair_reserve)) {
      const auto rit = impl_->version_retained_by_device.find(probe.device_id);
      if (rit != impl_->version_retained_by_device.end() && rit->second > 0 &&
          probe.requested_bytes > probe.available_bytes) {
        shed_fn = impl_->auto_shed_versions_fn; shed_dev = probe.device_id;
        shed_deficit = probe.requested_bytes - probe.available_bytes; prev_retained = rit->second;
      }
    }
  }
  if (shed_fn && shed_deficit > 0) {
    const std::uint64_t freed = shed_fn(shed_dev, shed_deficit);
    if (freed > 0) {
      std::lock_guard lock(impl_->mutex);
      auto& cur_ret = impl_->version_retained_by_device[shed_dev];
      const std::uint64_t already = prev_retained >= cur_ret ? (prev_retained - cur_ret) : 0ULL;
      if (freed > already) {
        const std::uint64_t to_reclaim = std::min(cur_ret, freed - already);
        if (to_reclaim > 0 && impl_->capacity->reclaim_committed({reserve::DeviceCharge{shed_dev, to_reclaim}})) {
          cur_ret -= to_reclaim;
          WalCodecWriter w; w.u8(1U); w.str(shed_dev); w.u64(to_reclaim);
          (void)impl_->append_wal_locked(kWalRecVersionRetained, w.span());
        }
      }
    }
  }

  std::lock_guard lock(impl_->mutex);
  if (impl_->reclaims.contains(request.operation)) return rejected(Errc::operation_conflict);
  if (const auto existing = impl_->writes.find(request.operation); existing != impl_->writes.end())
    return existing->second.request == request ? reply(existing->second, true) : rejected(Errc::operation_conflict);
  const auto found = impl_->quotas.find(request.directory);
  if (found == impl_->quotas.end()) return rejected(Errc::unknown_directory);
  auto& quota = found->second;
  if (request.expected_quota_generation != quota.account.generation) return rejected(Errc::stale_quota);
  if (const auto quota_error = check_quota(quota, request.charge); quota_error != Errc::none) return rejected(quota_error);

  auto capacity = impl_->capacity->hold(reserve::ChargeClass::foreground, request.physical_charges);
  if (!capacity) return rejected(map_reserve_error(capacity.error), capacity);

  WalCodecWriter w;
  w.op_id(request.operation); w.dir_id(request.directory); w.u64(request.expected_quota_generation);
  w.u64(request.charge.logical_bytes); w.u64(request.charge.raw_bytes); w.charges(request.physical_charges);
  if (!impl_->append_wal_locked(kWalRecAdmit, w.span())) {
    (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground, request.physical_charges);
    return rejected(Errc::wal_io_error);
  }
  quota.held.logical_bytes += request.charge.logical_bytes;
  quota.held.raw_bytes += request.charge.raw_bytes;
  const auto [inserted, unique] = impl_->writes.emplace(
      request.operation, Record{request, Lifecycle::held, impl_->next_admit_order++, Errc::none});
  if (!unique) {
    (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground, request.physical_charges);
    quota.held.logical_bytes -= request.charge.logical_bytes;
    quota.held.raw_bytes -= request.charge.raw_bytes;
    return rejected(Errc::operation_conflict);
  }
  return reply(inserted->second, false);
}

Decision Coordinator::begin_staging(OperationId operation) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  if (found == impl_->writes.end()) return rejected(Errc::unknown_operation);
  auto& record = found->second;
  if (record.revoked_error != Errc::none) return rejected(record.revoked_error);
  if (record.lifecycle == Lifecycle::held) {
    WalCodecWriter w; w.op_id(operation);
    if (!impl_->append_wal_locked(kWalRecBeginStaging, w.span())) return rejected(Errc::wal_io_error);
    record.lifecycle = Lifecycle::staging;
    return reply(record, false);
  }
  return record.lifecycle == Lifecycle::staging ? reply(record, true) : rejected(Errc::terminal_operation);
}

Decision Coordinator::resolve(OperationId operation, Outcome outcome) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  if (found == impl_->writes.end()) return rejected(Errc::unknown_operation);
  auto& record = found->second;
  if (outcome == Outcome::unknown)
    return record.revoked_error != Errc::none ? rejected(record.revoked_error) : reply(record, false);
  if (record.lifecycle == Lifecycle::committed)
    return outcome == Outcome::committed ? reply(record, true) : rejected(Errc::operation_conflict);
  if (record.lifecycle == Lifecycle::released) {
    if (outcome == Outcome::definitive_failure) return reply(record, true);
    return record.revoked_error != Errc::none ? rejected(record.revoked_error) : rejected(Errc::operation_conflict);
  }
  if (outcome == Outcome::committed && record.lifecycle != Lifecycle::staging)
    return rejected(Errc::terminal_operation);

  auto& quota = impl_->quotas.at(record.request.directory);
  if (outcome == Outcome::committed) {
    if (const auto post_err = check_account_plus_held(quota.account, record.request.charge); post_err != Errc::none) {
      WalCodecWriter w; w.op_id(operation);
      w.u8(static_cast<std::uint8_t>(Outcome::definitive_failure)); w.u8(static_cast<std::uint8_t>(post_err));
      if (!impl_->append_wal_locked(kWalRecResolve, w.span())) return rejected(Errc::wal_io_error);
      (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground, record.request.physical_charges);
      quota.held.logical_bytes -= record.request.charge.logical_bytes;
      quota.held.raw_bytes -= record.request.charge.raw_bytes;
      record.lifecycle = Lifecycle::released; record.revoked_error = post_err;
      impl_->mark_write_terminal_locked(operation);
      return rejected(post_err);
    }
    WalCodecWriter w; w.op_id(operation); w.u8(static_cast<std::uint8_t>(Outcome::committed)); w.u8(0U);
    if (!impl_->append_wal_locked(kWalRecResolve, w.span())) return rejected(Errc::wal_io_error);
    auto settled = impl_->capacity->commit_hold(reserve::ChargeClass::foreground, record.request.physical_charges);
    if (!settled) return rejected(map_reserve_error(settled.error), settled);
    quota.held.logical_bytes -= record.request.charge.logical_bytes;
    quota.held.raw_bytes -= record.request.charge.raw_bytes;
    quota.account.committed.logical_bytes += record.request.charge.logical_bytes;
    quota.account.committed.raw_bytes += record.request.charge.raw_bytes;
    record.lifecycle = Lifecycle::committed;
  } else {
    WalCodecWriter w; w.op_id(operation); w.u8(static_cast<std::uint8_t>(Outcome::definitive_failure)); w.u8(0U);
    if (!impl_->append_wal_locked(kWalRecResolve, w.span())) return rejected(Errc::wal_io_error);
    auto released = impl_->capacity->release_hold(reserve::ChargeClass::foreground, record.request.physical_charges);
    if (!released) return rejected(map_reserve_error(released.error), released);
    quota.held.logical_bytes -= record.request.charge.logical_bytes;
    quota.held.raw_bytes -= record.request.charge.raw_bytes;
    record.lifecycle = Lifecycle::released;
  }
  const Decision resp = reply(record, false);
  impl_->mark_write_terminal_locked(operation);
  return resp;
}

ReclaimDecision Coordinator::reclaim(const ReclaimRequest& request) {
  std::lock_guard lock(impl_->mutex);
  if (all_zero(request.operation) || !namespace_handles::structurally_valid(request.directory) ||
      request.expected_quota_generation == 0 ||
      validate_raw_sum(request.release.raw_bytes, request.physical_charges) != Errc::none)
    return {Errc::invalid_request, false};
  if (impl_->writes.contains(request.operation)) return {Errc::operation_conflict, false};
  if (const auto replay = impl_->reclaims.find(request.operation); replay != impl_->reclaims.end())
    return {replay->second.request == request ? Errc::none : Errc::operation_conflict, replay->second.request == request};
  const auto found = impl_->quotas.find(request.directory);
  if (found == impl_->quotas.end()) return {Errc::unknown_directory, false};
  auto& quota = found->second;
  if (request.expected_quota_generation != quota.account.generation) return {Errc::stale_quota, false};
  if (request.release.logical_bytes > quota.account.committed.logical_bytes ||
      request.release.raw_bytes > quota.account.committed.raw_bytes) return {Errc::accounting_underflow, false};

  WalCodecWriter w;
  w.op_id(request.operation); w.dir_id(request.directory); w.u64(request.expected_quota_generation);
  w.u64(request.release.logical_bytes); w.u64(request.release.raw_bytes); w.charges(request.physical_charges);
  if (!impl_->append_wal_locked(kWalRecReclaim, w.span())) return {Errc::wal_io_error, false};

  auto reclaimed = impl_->capacity->reclaim_committed(request.physical_charges);
  if (!reclaimed) return {map_reserve_error(reclaimed.error), false};
  quota.account.committed.logical_bytes -= request.release.logical_bytes;
  quota.account.committed.raw_bytes -= request.release.raw_bytes;
  impl_->reclaims.emplace(request.operation, ReclaimRecord{request});
  impl_->mark_reclaim_locked(request.operation);
  return {Errc::none, false};
}

Errc Coordinator::replace_quota(QuotaAccount authoritative) {
  std::lock_guard lock(impl_->mutex);
  if (!namespace_handles::structurally_valid(authoritative.directory) || authoritative.generation == 0)
    return Errc::invalid_request;
  const auto found = impl_->quotas.find(authoritative.directory);
  if (found == impl_->quotas.end()) return Errc::unknown_directory;
  if (authoritative.generation <= found->second.account.generation) return Errc::stale_quota;

  Amounts reconciled{};
  std::vector<OperationId> held_ops, staging_ops;
  for (const auto& [op, rec] : impl_->writes) {
    if (rec.request.directory != authoritative.directory) continue;
    if (rec.lifecycle == Lifecycle::held || rec.lifecycle == Lifecycle::staging) {
      if (add_overflows(reconciled.logical_bytes, rec.request.charge.logical_bytes) ||
          add_overflows(reconciled.raw_bytes, rec.request.charge.raw_bytes)) return Errc::capacity_overflow;
      reconciled.logical_bytes += rec.request.charge.logical_bytes;
      reconciled.raw_bytes += rec.request.charge.raw_bytes;
      (rec.lifecycle == Lifecycle::held ? held_ops : staging_ops).push_back(op);
    }
  }
  const auto by_newest = [&](const OperationId& a, const OperationId& b) {
    return impl_->writes.at(a).admit_order > impl_->writes.at(b).admit_order;
  };
  std::sort(held_ops.begin(), held_ops.end(), by_newest);
  std::sort(staging_ops.begin(), staging_ops.end(), by_newest);

  std::vector<OperationId> candidates;
  candidates.reserve(held_ops.size() + staging_ops.size());
  candidates.insert(candidates.end(), held_ops.begin(), held_ops.end());
  candidates.insert(candidates.end(), staging_ops.begin(), staging_ops.end());

  std::vector<OperationId> newly_terminal;
  for (const auto& op : candidates) {
    const Errc limit_err = check_account_plus_held(authoritative, reconciled);
    if (limit_err == Errc::none) break;
    if (limit_err == Errc::capacity_overflow) return Errc::capacity_overflow;
    auto& rec = impl_->writes.at(op);
    WalCodecWriter rw; rw.op_id(op);
    rw.u8(static_cast<std::uint8_t>(Outcome::definitive_failure)); rw.u8(static_cast<std::uint8_t>(limit_err));
    if (!impl_->append_wal_locked(kWalRecResolve, rw.span())) return Errc::wal_io_error;
    (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground, rec.request.physical_charges);
    reconciled.logical_bytes -= rec.request.charge.logical_bytes;
    reconciled.raw_bytes -= rec.request.charge.raw_bytes;
    rec.lifecycle = Lifecycle::released; rec.revoked_error = limit_err;
    newly_terminal.push_back(op);
  }

  WalCodecWriter qw; qw.quota_account(authoritative);
  if (!impl_->append_wal_locked(kWalRecReplaceQuota, qw.span())) return Errc::wal_io_error;
  found->second.account = std::move(authoritative);
  found->second.held = reconciled;
  for (const auto& op : newly_terminal) impl_->mark_write_terminal_locked(op);
  return Errc::none;
}

reserve::Status Coordinator::retain_device_version_bytes(
    std::string_view device_id, std::uint64_t bytes, bool allow_auto_shed) {
  if (device_id.empty() || bytes == 0) return {reserve::Errc::invalid_charge, std::string(device_id), bytes, 0};
  const std::string dev_str(device_id);
  const std::vector ch{reserve::DeviceCharge{dev_str, bytes}};

  AutoVersionShedFn shed_fn; std::uint64_t deficit = 0, prev_retained = 0;
  if (allow_auto_shed) {
    std::lock_guard lock(impl_->mutex);
    auto probe = impl_->capacity->check(reserve::ChargeClass::foreground, ch);
    if (!probe && impl_->auto_shed_versions_fn &&
        (probe.error == reserve::Errc::critical_watermark || probe.error == reserve::Errc::repair_reserve)) {
      const auto rit = impl_->version_retained_by_device.find(dev_str);
      if (rit != impl_->version_retained_by_device.end() && rit->second > 0 &&
          probe.requested_bytes > probe.available_bytes) {
        shed_fn = impl_->auto_shed_versions_fn;
        deficit = probe.requested_bytes - probe.available_bytes;
        prev_retained = rit->second;
      }
    }
  }
  if (shed_fn && deficit > 0) {
    const std::uint64_t freed = shed_fn(dev_str, deficit);
    if (freed > 0) {
      std::lock_guard lock(impl_->mutex);
      auto& cur = impl_->version_retained_by_device[dev_str];
      const std::uint64_t already = prev_retained >= cur ? (prev_retained - cur) : 0ULL;
      if (freed > already) {
        const std::uint64_t to_rec = std::min(cur, freed - already);
        if (to_rec > 0 && impl_->capacity->reclaim_committed({reserve::DeviceCharge{dev_str, to_rec}})) {
          cur -= to_rec;
          WalCodecWriter w; w.u8(1U); w.str(dev_str); w.u64(to_rec);
          (void)impl_->append_wal_locked(kWalRecVersionRetained, w.span());
        }
      }
    }
  }

  std::lock_guard lock(impl_->mutex);
  auto held = impl_->capacity->hold(reserve::ChargeClass::foreground, ch);
  if (!held) return held;
  WalCodecWriter w; w.u8(0U); w.str(dev_str); w.u64(bytes);
  if (!impl_->append_wal_locked(kWalRecVersionRetained, w.span())) {
    (void)impl_->capacity->release_hold(reserve::ChargeClass::foreground, ch);
    return {reserve::Errc::invalid_configuration, dev_str, bytes, 0};
  }
  auto comm = impl_->capacity->commit_hold(reserve::ChargeClass::foreground, ch);
  if (!comm) return comm;
  impl_->version_retained_by_device[dev_str] += bytes;
  return reserve::Status::success();
}

reserve::Status Coordinator::reclaim_device_version_bytes(std::string_view device_id, std::uint64_t bytes) {
  if (device_id.empty() || bytes == 0) return {reserve::Errc::invalid_charge, std::string(device_id), bytes, 0};
  const std::string dev_str(device_id);
  std::lock_guard lock(impl_->mutex);
  const auto it = impl_->version_retained_by_device.find(dev_str);
  if (it == impl_->version_retained_by_device.end() || it->second < bytes)
    return {reserve::Errc::accounting_underflow, dev_str, bytes,
            it == impl_->version_retained_by_device.end() ? 0 : it->second};
  WalCodecWriter w; w.u8(1U); w.str(dev_str); w.u64(bytes);
  if (!impl_->append_wal_locked(kWalRecVersionRetained, w.span()))
    return {reserve::Errc::invalid_configuration, dev_str, bytes, 0};
  auto st = impl_->capacity->reclaim_committed({reserve::DeviceCharge{dev_str, bytes}});
  if (!st) return st;
  it->second -= bytes;
  return reserve::Status::success();
}

std::uint64_t Coordinator::device_version_retained_bytes(std::string_view device_id) const {
  std::lock_guard lock(impl_->mutex);
  const auto it = impl_->version_retained_by_device.find(std::string(device_id));
  return it == impl_->version_retained_by_device.end() ? 0ULL : it->second;
}

void Coordinator::set_auto_shed_versions_fn(AutoVersionShedFn fn) {
  std::lock_guard lock(impl_->mutex);
  impl_->auto_shed_versions_fn = std::move(fn);
}

std::size_t Coordinator::prune_completed(std::size_t keep_at_most) {
  std::lock_guard lock(impl_->mutex);
  return impl_->prune_locked(keep_at_most);
}

Errc Coordinator::checkpoint_wal() {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->wal) return Errc::none;
  std::vector<const Record*> active;
  for (const auto& [_, rec] : impl_->writes)
    if (rec.lifecycle == Lifecycle::held || rec.lifecycle == Lifecycle::staging) active.push_back(&rec);
  const auto snaps = impl_->capacity->snapshot();
  WalCodecWriter w;
  w.u32(static_cast<std::uint32_t>(impl_->quotas.size()));
  for (const auto& [_, qs] : impl_->quotas) w.quota_account(qs.account);
  w.u32(static_cast<std::uint32_t>(snaps.size()));
  for (const auto& s : snaps) {
    w.str(s.config.device_id); w.u64(s.config.committed_bytes);
    const auto vit = impl_->version_retained_by_device.find(s.config.device_id);
    w.u64(vit == impl_->version_retained_by_device.end() ? 0ULL : vit->second);
  }
  w.u32(static_cast<std::uint32_t>(active.size()));
  for (const Record* r : active) {
    w.op_id(r->request.operation); w.dir_id(r->request.directory);
    w.u64(r->request.expected_quota_generation);
    w.u64(r->request.charge.logical_bytes); w.u64(r->request.charge.raw_bytes);
    w.charges(r->request.physical_charges); w.u8(static_cast<std::uint8_t>(r->lifecycle));
  }
  const std::uint64_t next_base = impl_->wal->last_lsn();
  if (!impl_->wal->reset_for_checkpoint(next_base)) return Errc::wal_io_error;
  return impl_->append_wal_locked(kWalRecCheckpoint, w.span()) ? Errc::none : Errc::wal_io_error;
}

std::size_t Coordinator::active_write_count() const {
  std::lock_guard lock(impl_->mutex);
  std::size_t n = 0;
  for (const auto& [_, r] : impl_->writes)
    if (r.lifecycle == Lifecycle::held || r.lifecycle == Lifecycle::staging) ++n;
  return n;
}
std::size_t Coordinator::tracked_write_count() const { std::lock_guard lock(impl_->mutex); return impl_->writes.size(); }
std::size_t Coordinator::tracked_reclaim_count() const { std::lock_guard lock(impl_->mutex); return impl_->reclaims.size(); }

std::optional<QuotaSnapshot> Coordinator::quota(DirectoryId directory) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->quotas.find(directory);
  return found == impl_->quotas.end() ? std::nullopt : std::optional{QuotaSnapshot{found->second.account, found->second.held}};
}

std::optional<Lifecycle> Coordinator::operation(OperationId operation) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->writes.find(operation);
  return found == impl_->writes.end() ? std::nullopt : std::optional{found->second.lifecycle};
}

std::vector<reserve::DeviceSnapshot> Coordinator::devices() const { return impl_->capacity->snapshot(); }
reserve::Status Coordinator::hold_urgent_repair(const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->hold(reserve::ChargeClass::urgent_repair, charges);
}
reserve::Status Coordinator::commit_urgent_repair(const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->commit_hold(reserve::ChargeClass::urgent_repair, charges);
}
reserve::Status Coordinator::release_urgent_repair(const std::vector<reserve::DeviceCharge>& charges) {
  return impl_->capacity->release_hold(reserve::ChargeClass::urgent_repair, charges);
}

int to_errno(Errc error) noexcept {
  switch (error) {
    case Errc::none: return 0;
    case Errc::logical_quota:
    case Errc::raw_quota: return EDQUOT;
    case Errc::no_space:
    case Errc::critical_watermark:
    case Errc::repair_reserve:
    case Errc::cluster_reserve_frozen: return ENOSPC;
    case Errc::stale_quota: return ESTALE;
    case Errc::operation_conflict: return EALREADY;
    case Errc::unknown_operation: return ENOENT;
    case Errc::capacity_overflow: return EOVERFLOW;
    case Errc::terminal_operation: return ECANCELED;
    case Errc::wal_io_error: return EIO;
    case Errc::invalid_configuration:
    case Errc::invalid_request:
    case Errc::unknown_directory:
    case Errc::accounting_underflow: return EINVAL;
  }
  return EINVAL;
}

}  // namespace harnessfs::quota::admission
