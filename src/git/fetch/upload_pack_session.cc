#include <harnessfs/git/fetch/upload_pack_session.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>
#include <limits>
#include <utility>

namespace harnessfs::git::fetch {
namespace {

template <std::size_t N>
[[nodiscard]] bool is_all_zero_arr(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

[[nodiscard]] std::uint64_t default_steady_clock_ns() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

[[nodiscard]] std::optional<std::uint32_t> parse_strict_u32(
    std::string_view sv) noexcept {
  if (sv.empty()) return std::nullopt;
  std::uint32_t val = 0U;
  const auto [ptr, ec] =
      std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size()) return std::nullopt;
  return val;
}

[[nodiscard]] std::optional<std::int64_t> parse_strict_i64(
    std::string_view sv) noexcept {
  if (sv.empty()) return std::nullopt;
  std::int64_t val = 0;
  const auto [ptr, ec] =
      std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size()) return std::nullopt;
  return val;
}

[[nodiscard]] bool ref_order_less(const pack::AuthorizedRefTip& a,
                                  const pack::AuthorizedRefTip& b) noexcept {
  if (a.ref_name == "HEAD" && b.ref_name != "HEAD") return true;
  if (b.ref_name == "HEAD" && a.ref_name != "HEAD") return false;
  return a.ref_name < b.ref_name;
}

}  // namespace

bool is_valid_downward_fetch_limits(const GitLimitsV21& c) noexcept {
  const GitLimitsV21 f{};
  if (c.max_wants == 0U || c.max_haves == 0U || c.max_pkt_lines == 0U ||
      c.max_neg_rounds == 0U || c.max_visited_commits == 0U ||
      c.max_deepen == 0U || c.max_pack_compressed == 0ULL ||
      c.max_pack_inflated == 0ULL || c.max_pack_reconstructed == 0ULL ||
      c.max_delta_depth == 0U || c.max_delta_work_units == 0ULL ||
      c.max_objects_per_push == 0U || c.max_concurrent_ingest == 0U ||
      c.global_quarantine_disk_cap == 0ULL ||
      c.per_principal_neg_deadline_ns == 0ULL) {
    return false;
  }
  return c.max_wants <= f.max_wants && c.max_haves <= f.max_haves &&
         c.max_pkt_lines <= f.max_pkt_lines &&
         c.max_neg_rounds <= f.max_neg_rounds &&
         c.max_visited_commits <= f.max_visited_commits &&
         c.max_deepen <= f.max_deepen &&
         c.max_pack_compressed <= f.max_pack_compressed &&
         c.max_pack_inflated <= f.max_pack_inflated &&
         c.max_pack_reconstructed <= f.max_pack_reconstructed &&
         c.max_delta_depth <= f.max_delta_depth &&
         c.max_delta_work_units <= f.max_delta_work_units &&
         c.max_objects_per_push <= f.max_objects_per_push &&
         c.max_concurrent_ingest <= f.max_concurrent_ingest &&
         c.global_quarantine_disk_cap <= f.global_quarantine_disk_cap &&
         c.per_principal_neg_deadline_ns <= f.per_principal_neg_deadline_ns;
}

// --- OpenPinLeaseHandle & InMemoryOpenPinGcCoordinator ---

OpenPinLeaseHandle::OpenPinLeaseHandle(OpenPinLeaseHandle&& other) noexcept
    : port_(std::exchange(other.port_, nullptr)),
      lease_id_(std::exchange(other.lease_id_, 0ULL)) {}

OpenPinLeaseHandle& OpenPinLeaseHandle::operator=(
    OpenPinLeaseHandle&& other) noexcept {
  if (this != &other) {
    release();
    port_ = std::exchange(other.port_, nullptr);
    lease_id_ = std::exchange(other.lease_id_, 0ULL);
  }
  return *this;
}

void OpenPinLeaseHandle::release() noexcept {
  if (port_ != nullptr && lease_id_ != 0ULL) {
    port_->release_open_pin_lease(lease_id_);
    port_ = nullptr;
    lease_id_ = 0ULL;
  }
}

std::optional<OpenPinLeaseHandle>
InMemoryOpenPinGcCoordinator::acquire_open_pin_lease(
    const Uuid& repository_id,
    const Digest256& principal_id,
    std::span<const Digest256> pinned_native_ids) {
  if (is_all_zero_arr(repository_id) || is_all_zero_arr(principal_id)) {
    return std::nullopt;
  }
  std::lock_guard<std::mutex> lock(mu_);
  const std::uint64_t id = next_lease_id_++;
  LeaseRecord rec;
  rec.repository_id = repository_id;
  rec.principal_id = principal_id;
  rec.pinned_ids.assign(pinned_native_ids.begin(), pinned_native_ids.end());
  for (const auto& obj_id : rec.pinned_ids) {
    ++pin_refcounts_[obj_id];
  }
  active_leases_.emplace(id, std::move(rec));
  return OpenPinLeaseHandle(this, id);
}

void InMemoryOpenPinGcCoordinator::release_open_pin_lease(
    std::uint64_t lease_id) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = active_leases_.find(lease_id);
  if (it == active_leases_.end()) return;
  for (const auto& obj_id : it->second.pinned_ids) {
    if (const auto pit = pin_refcounts_.find(obj_id);
        pit != pin_refcounts_.end()) {
      if (--pit->second == 0U) pin_refcounts_.erase(pit);
    }
  }
  active_leases_.erase(it);
}

std::size_t InMemoryOpenPinGcCoordinator::active_lease_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return active_leases_.size();
}

bool InMemoryOpenPinGcCoordinator::is_native_object_pinned(
    const Digest256& native_id) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = pin_refcounts_.find(native_id);
  return it != pin_refcounts_.end() && it->second > 0U;
}

std::size_t InMemoryOpenPinGcCoordinator::run_concurrent_gc_prune(
    pack::NativeRepositoryPackSource& source,
    std::span<const Digest256> candidate_reclaim_blobs,
    std::span<const Digest256> live_root_blobs) {
  std::unordered_set<Digest256, tree::Digest256Hash> live_set(
      live_root_blobs.begin(), live_root_blobs.end());
  std::vector<Digest256> to_wipe;

  {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& cid : candidate_reclaim_blobs) {
      if (live_set.find(cid) != live_set.end()) continue;
      const auto pit = pin_refcounts_.find(cid);
      if (pit != pin_refcounts_.end() && pit->second > 0U) {
        // Protected by active D_1 open_pins lease! Must NOT reclaim!
        continue;
      }
      to_wipe.push_back(cid);
    }
  }

  std::size_t reclaimed = 0U;
  for (const auto& cid : to_wipe) {
    if (auto existing = source.read_blob(cid);
        existing.has_value() && !existing->empty()) {
      // Overwrite unpinned blob extent to simulate physical GC erasure; if a
      // concurrent stream lacked open_pins protection, its pack bytes would
      // fail stock git index-pack --strict OID verification!
      source.put_blob(cid, Bytes{});
      ++reclaimed;
    }
  }
  return reclaimed;
}

// --- FetchRepositoryCatalog ---

std::size_t FetchRepositoryCatalog::RepoPrincipalHash::operator()(
    const RepoPrincipalKey& k) const noexcept {
  std::size_t h1 = 0U;
  std::size_t h2 = 0U;
  std::memcpy(&h1, k.repo.data(), sizeof(h1));
  std::memcpy(&h2, k.principal.data(), sizeof(h2));
  return h1 ^ (h2 << 1U);
}

std::size_t FetchRepositoryCatalog::UuidHash::operator()(
    const Uuid& u) const noexcept {
  std::size_t h = 0U;
  std::memcpy(&h, u.data(), sizeof(h));
  return h;
}

void FetchRepositoryCatalog::grant_repository_read(
    const Uuid& repository_id,
    const platform::ports::AuthorityScope& scope,
    const Digest256& principal_id) {
  std::lock_guard<std::mutex> lock(mu_);
  readers_[{repository_id, principal_id}] = scope;
}

void FetchRepositoryCatalog::upsert_ref(const Uuid& repository_id,
                                        RepositoryRefRecord ref) {
  std::lock_guard<std::mutex> lock(mu_);
  auto& vec = refs_by_repo_[repository_id];
  for (auto& existing : vec) {
    if (existing.ref_name == ref.ref_name) {
      existing = std::move(ref);
      return;
    }
  }
  vec.push_back(std::move(ref));
}

void FetchRepositoryCatalog::delete_ref(const Uuid& repository_id,
                                        std::string_view ref_name) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = refs_by_repo_.find(repository_id);
  if (it == refs_by_repo_.end()) return;
  auto& vec = it->second;
  vec.erase(std::remove_if(vec.begin(), vec.end(),
                           [&](const RepositoryRefRecord& r) {
                             return r.ref_name == ref_name;
                           }),
            vec.end());
}

bool FetchRepositoryCatalog::is_authorized_reader(
    const Uuid& repository_id,
    const platform::ports::AuthorityScope& scope,
    const Digest256& principal_id) const {
  if (is_all_zero_arr(repository_id) || is_all_zero_arr(principal_id) ||
      is_all_zero_arr(scope.authority_scope_id) ||
      scope.authority_epoch == 0ULL) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = readers_.find({repository_id, principal_id});
  if (it == readers_.end()) return false;
  return it->second.authority_scope_id == scope.authority_scope_id &&
         it->second.authority_epoch == scope.authority_epoch;
}

std::vector<pack::AuthorizedRefTip>
FetchRepositoryCatalog::visible_refs_for_principal(
    const Uuid& repository_id, const Digest256& principal_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<pack::AuthorizedRefTip> out;
  const auto it = refs_by_repo_.find(repository_id);
  if (it == refs_by_repo_.end()) return out;

  for (const auto& r : it->second) {
    if (r.restricted &&
        r.allowed_principals.find(principal_id) == r.allowed_principals.end()) {
      continue;
    }
    out.push_back({r.ref_name, r.target_oid, r.target_kind, r.peeled_oid,
                   r.symref_target});
  }
  std::sort(out.begin(), out.end(), ref_order_less);
  return out;
}

// --- UploadPackNegotiationSession ---

UploadPackNegotiationSession::UploadPackNegotiationSession(
    const Uuid& repository_id,
    const platform::ports::AuthorityScope& authority_scope,
    const Digest256& principal_id,
    format::w6::GitOidAlg oid_alg,
    pack::NativeRepositoryPackSource& pack_source,
    const FetchRepositoryCatalog& catalog,
    OpenPinLeasePort& pin_port,
    pack::SecurityPartitionedBitmapRegistry* bitmap_registry,
    pack::SecurityPartitionedPackCache* pack_cache,
    platform::ports::MetricsAndBudgetPort* budget_port,
    GitLimitsV21 limits,
    MonotonicClockFn clock_fn)
    : repository_id_(repository_id),
      authority_scope_(authority_scope),
      principal_id_(principal_id),
      oid_alg_(oid_alg),
      pack_source_(pack_source),
      catalog_(catalog),
      pin_port_(pin_port),
      bitmap_registry_(bitmap_registry),
      pack_cache_(pack_cache),
      budget_port_(budget_port),
      limits_(limits),
      limits_valid_(is_valid_downward_fetch_limits(limits)),
      clock_fn_(clock_fn ? std::move(clock_fn) : default_steady_clock_ns) {}

FetchErrc UploadPackNegotiationSession::check_deadline() noexcept {
  const std::uint64_t now = clock_fn_();
  if (!first_activity_ns_.has_value()) {
    first_activity_ns_ = now;
    last_elapsed_ns_ = 0ULL;
    return FetchErrc::none;
  }
  last_elapsed_ns_ = (now >= *first_activity_ns_) ? (now - *first_activity_ns_) : 0ULL;
  if (last_elapsed_ns_ > limits_.per_principal_neg_deadline_ns) {
    return FetchErrc::principal_deadline_exceeded;
  }
  return FetchErrc::none;
}

FetchErrc UploadPackNegotiationSession::ensure_snapshot_and_open_pins() {
  if (!limits_valid_) return FetchErrc::invalid_limits_configuration;
  if (const auto derr = check_deadline(); derr != FetchErrc::none) return derr;

  if (!catalog_.is_authorized_reader(repository_id_, authority_scope_,
                                     principal_id_)) {
    return FetchErrc::unauthorized_repository;
  }
  if (snapshot_ && active_pin_lease_.valid()) return FetchErrc::none;

  frozen_visible_refs_ =
      catalog_.visible_refs_for_principal(repository_id_, principal_id_);

  pack::SecurityPartitionContext ctx;
  ctx.repository_id = repository_id_;
  ctx.authority_scope = authority_scope_;
  ctx.principal_id = principal_id_;
  ctx.policy_epoch = authority_scope_.authority_epoch;
  ctx.authorized_ref_names.reserve(frozen_visible_refs_.size());
  for (const auto& r : frozen_visible_refs_) {
    ctx.authorized_ref_names.push_back(r.ref_name);
  }
  partition_key_ = pack::make_security_partition_key(ctx, oid_alg_);

  if (bitmap_registry_ != nullptr) {
    snapshot_ = bitmap_registry_->find_snapshot(partition_key_);
  }
  if (!snapshot_) {
    auto built = pack::CommitGenerationBitmapSnapshot::build(
        partition_key_, pack_source_, frozen_visible_refs_);
    if (!built) return FetchErrc::pack_stream_failed;
    snapshot_ = std::move(built.value());
    if (bitmap_registry_ != nullptr) {
      bitmap_registry_->put_snapshot(snapshot_);
    }
  }

  // Acquire open_pins lease across the entire authorized reachable/promisor
  // closure so concurrent GC cannot reclaim any negotiated object mid-fetch!
  pack::BitmapSelectionRequest pin_req;
  pin_req.max_visited_commits = limits_.max_visited_commits;
  for (const auto& tip : frozen_visible_refs_) {
    pin_req.wants.push_back(tip.target_oid);
  }
  std::vector<Digest256> pinned_ids;
  if (!pin_req.wants.empty()) {
    auto all_objs = snapshot_->select_objects(partition_key_, pin_req);
    if (!all_objs) {
      return all_objs.error() == pack::GitPackErrc::visited_commit_cap_exceeded
                 ? FetchErrc::visited_commits_exceeded
                 : FetchErrc::pack_stream_failed;
    }
    pinned_ids.reserve(all_objs.value().objects.size());
    for (const auto& o : all_objs.value().objects) {
      pinned_ids.push_back(o.native_id);
    }
  }

  auto lease = pin_port_.acquire_open_pin_lease(repository_id_, principal_id_,
                                                pinned_ids);
  if (!lease.has_value()) return FetchErrc::gc_pin_lease_failed;
  active_pin_lease_ = std::move(*lease);
  return FetchErrc::none;
}

FetchResult<Bytes> UploadPackNegotiationSession::advertise_refs_v0_v1(
    bool emit_v1_banner) {
  if (const auto err = ensure_snapshot_and_open_pins(); err != FetchErrc::none) {
    return FetchResult<Bytes>::failure(err);
  }

  Bytes out;
  PktLineWriter writer([&](std::span<const Byte> chunk) {
    out.insert(out.end(), chunk.begin(), chunk.end());
    return true;
  });

  if (emit_v1_banner && !writer.write_text("version 1\n")) {
    return FetchResult<Bytes>::failure(FetchErrc::sink_write_failed);
  }

  const std::string fmt_cap = (oid_alg_ == format::w6::GitOidAlg::sha1)
                                  ? "object-format=sha1"
                                  : "object-format=sha256";
  const std::string caps =
      "multi_ack_detailed no-done side-band-64k thin-pack ofs-delta shallow "
      "deepen-since deepen-not filter allow-tip-sha1-in-want "
      "allow-reachable-sha1-in-want agent=harnessfs/2.1 " +
      fmt_cap;

  if (frozen_visible_refs_.empty()) {
    const std::string zero_hex(
        oid_alg_ == format::w6::GitOidAlg::sha1 ? 40U : 64U, '0');
    std::string line = zero_hex + " capabilities^{}";
    line.push_back('\0');
    line.append(caps).push_back('\n');
    if (!writer.write_text(line) || !writer.write_flush()) {
      return FetchResult<Bytes>::failure(FetchErrc::sink_write_failed);
    }
    return FetchResult<Bytes>::success(std::move(out));
  }

  for (std::size_t i = 0; i != frozen_visible_refs_.size(); ++i) {
    const auto& r = frozen_visible_refs_[i];
    std::string line = oid::format_git_oid_hex(r.target_oid) + " " + r.ref_name;
    if (i == 0U) {
      line.push_back('\0');
      line.append(caps);
    }
    line.push_back('\n');
    if (!writer.write_text(line)) {
      return FetchResult<Bytes>::failure(FetchErrc::sink_write_failed);
    }
    if (r.peeled_oid.has_value()) {
      const std::string peeled_ln =
          oid::format_git_oid_hex(*r.peeled_oid) + " " + r.ref_name + "^{}\n";
      if (!writer.write_text(peeled_ln)) {
        return FetchResult<Bytes>::failure(FetchErrc::sink_write_failed);
      }
    }
  }
  if (!writer.write_flush()) {
    return FetchResult<Bytes>::failure(FetchErrc::sink_write_failed);
  }
  return FetchResult<Bytes>::success(std::move(out));
}

Bytes UploadPackNegotiationSession::advertise_capabilities_v2(
    format::w6::GitOidAlg oid_alg) {
  Bytes out;
  PktLineWriter writer([&](std::span<const Byte> chunk) {
    out.insert(out.end(), chunk.begin(), chunk.end());
    return true;
  });
  (void)writer.write_text("version 2\n");
  (void)writer.write_text("agent=harnessfs/2.1\n");
  (void)writer.write_text("ls-refs=unborn\n");
  (void)writer.write_text("fetch=shallow wait-for-done filter\n");
  (void)writer.write_text("server-option\n");
  (void)writer.write_text(oid_alg == format::w6::GitOidAlg::sha1
                              ? "object-format=sha1\n"
                              : "object-format=sha256\n");
  (void)writer.write_flush();
  return out;
}

FetchResult<FetchNegotiationOutcome>
UploadPackNegotiationSession::handle_v0_v1_round(
    std::span<const Byte> request_wire, const WireOutputSink& response_sink) {
  if (!response_sink) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::invalid_argument);
  }
  if (const auto err = ensure_snapshot_and_open_pins(); err != FetchErrc::none) {
    return FetchResult<FetchNegotiationOutcome>::failure(err);
  }
  if (negotiation_rounds_ >= limits_.max_neg_rounds) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::negotiation_rounds_exceeded);
  }
  ++negotiation_rounds_;

  PktLineReader reader(request_wire, limits_.max_pkt_lines,
                       cumulative_pkt_lines_);
  PktLineWriter writer(response_sink);

  std::optional<std::uint32_t> deepen_depth;
  std::optional<std::int64_t> deepen_since;
  std::vector<format::w6::GitOidV21> deepen_not_oids;
  bool saw_want_section_flush = !session_wants_.empty();
  bool requested_shallow_update = false;
  bool saw_done = false;
  std::vector<format::w6::GitOidV21> round_haves;

  while (!reader.eof()) {
    if (const auto derr = check_deadline(); derr != FetchErrc::none) {
      cumulative_pkt_lines_ = reader.pkt_lines_read();
      (void)writer.write_err_line("upload-pack: negotiation deadline exceeded");
      return FetchResult<FetchNegotiationOutcome>::failure(derr);
    }

    auto pkt_res = reader.next();
    cumulative_pkt_lines_ = reader.pkt_lines_read();
    if (!pkt_res) {
      if (pkt_res.error() == PktLineErrc::pkt_line_count_exceeded) {
        (void)writer.write_err_line("upload-pack: pkt-line cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::pkt_line_cap_exceeded);
      }
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }

    const auto& pkt = pkt_res.value();
    if (pkt.kind == PktKind::flush) {
      if (!saw_want_section_flush) {
        saw_want_section_flush = true;
        continue;
      }
      break;
    }
    if (pkt.kind != PktKind::data) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }

    const std::string_view line = pkt.text_trimmed_lf();
    if (line.starts_with("want ")) {
      if (session_wants_.size() >= limits_.max_wants) {
        (void)writer.write_err_line("upload-pack: want cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::want_cap_exceeded);
      }
      std::string_view rest = line.substr(5U);
      const std::size_t sp = rest.find(' ');
      const std::string_view oid_hex =
          (sp == std::string_view::npos) ? rest : rest.substr(0U, sp);
      auto parsed_oid = oid::parse_git_oid_hex(oid_hex);
      if (!parsed_oid || parsed_oid.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      if (!snapshot_->contains_authorized_closure_oid(parsed_oid.value())) {
        // Fail closed uniformly without distinguishing hidden vs missing OID!
        (void)writer.write_err_line("upload-pack: not our ref " +
                                    std::string(oid_hex));
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::unauthorized_want);
      }
      if (sp != std::string_view::npos && session_wants_.empty()) {
        std::string_view caps = rest.substr(sp + 1U);
        session_sideband_64k_ =
            caps.find("side-band-64k") != std::string_view::npos;
        session_no_done_ = caps.find("no-done") != std::string_view::npos;
        session_multi_ack_detailed_ =
            caps.find("multi_ack_detailed") != std::string_view::npos;
        session_ofs_delta_ = caps.find("ofs-delta") != std::string_view::npos;
      }
      session_wants_.push_back(std::move(parsed_oid.value()));
      saw_want_section_flush = false;
    } else if (line.starts_with("shallow ")) {
      auto o = oid::parse_git_oid_hex(line.substr(8U));
      if (!o || o.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      session_client_shallows_.push_back(std::move(o.value()));
      requested_shallow_update = true;
    } else if (line.starts_with("deepen ")) {
      auto d = parse_strict_u32(line.substr(7U));
      if (!d.has_value() || *d == 0U || *d > limits_.max_deepen) {
        (void)writer.write_err_line("upload-pack: deepen limit exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            d.has_value() && *d > limits_.max_deepen
                ? FetchErrc::deepen_cap_exceeded
                : FetchErrc::malformed_protocol);
      }
      deepen_depth = *d;
      requested_shallow_update = true;
    } else if (line.starts_with("deepen-since ")) {
      auto ts = parse_strict_i64(line.substr(13U));
      if (!ts.has_value()) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      deepen_since = *ts;
      requested_shallow_update = true;
    } else if (line.starts_with("deepen-not ")) {
      const std::string_view rev = line.substr(11U);
      for (const auto& vr : frozen_visible_refs_) {
        if (vr.ref_name == rev ||
            vr.ref_name == "refs/heads/" + std::string(rev) ||
            vr.ref_name == "refs/tags/" + std::string(rev)) {
          deepen_not_oids.push_back(vr.target_oid);
        }
      }
      requested_shallow_update = true;
    } else if (line.starts_with("filter ")) {
      auto flt = pack::PartialCloneFilterSpec::parse(line.substr(7U));
      if (!flt) {
        (void)writer.write_err_line("upload-pack: invalid filter-spec");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::invalid_filter_spec);
      }
      session_filter_ = flt.value();
    } else if (line.starts_with("have ")) {
      if (session_haves_.size() >= limits_.max_haves) {
        (void)writer.write_err_line("upload-pack: have cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::have_cap_exceeded);
      }
      auto o = oid::parse_git_oid_hex(line.substr(5U));
      if (!o || o.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      session_haves_.push_back(o.value());
      round_haves.push_back(std::move(o.value()));
    } else if (line == "done") {
      saw_done = true;
      break;
    } else {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }
  }

  if (session_wants_.empty()) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::malformed_protocol);
  }

  if (requested_shallow_update) {
    if (cumulative_visited_commits_ >= limits_.max_visited_commits) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::visited_commits_exceeded);
    }
    std::uint32_t vis = 0U;
    auto bounds = snapshot_->compute_deepen_shallow_boundaries(
        session_wants_, deepen_depth.value_or(0U), deepen_since,
        deepen_not_oids,
        limits_.max_visited_commits - cumulative_visited_commits_, &vis);
    cumulative_visited_commits_ += vis;
    if (!bounds) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          bounds.error() == pack::GitPackErrc::visited_commit_cap_exceeded
              ? FetchErrc::visited_commits_exceeded
              : FetchErrc::unauthorized_want);
    }
    session_computed_shallows_ = std::move(bounds.value());
    for (const auto& s : session_computed_shallows_) {
      if (!writer.write_text("shallow " + oid::format_git_oid_hex(s) + "\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    }
    for (const auto& prev_s : session_client_shallows_) {
      if (std::find(session_computed_shallows_.begin(),
                    session_computed_shallows_.end(),
                    prev_s) == session_computed_shallows_.end() &&
          snapshot_->contains_authorized_closure_oid(prev_s)) {
        if (!writer.write_text("unshallow " + oid::format_git_oid_hex(prev_s) +
                               "\n")) {
          return FetchResult<FetchNegotiationOutcome>::failure(
              FetchErrc::sink_write_failed);
        }
      }
    }
    if (!writer.write_flush()) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
  }

  std::optional<format::w6::GitOidV21> common_have;
  for (const auto& h : round_haves) {
    if (snapshot_->contains_authorized_closure_oid(h)) {
      common_have = h;
      if (session_multi_ack_detailed_) {
        if (!writer.write_text("ACK " + oid::format_git_oid_hex(h) +
                               " common\n")) {
          return FetchResult<FetchNegotiationOutcome>::failure(
              FetchErrc::sink_write_failed);
        }
      }
    }
  }

  const bool ready_via_no_done = session_no_done_ && common_have.has_value();
  if (!saw_done && !ready_via_no_done) {
    if (common_have.has_value()) {
      if (!writer.write_text("ACK " + oid::format_git_oid_hex(*common_have) +
                             " continue\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    } else if (!writer.write_text("NAK\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    (void)check_deadline();
    FetchNegotiationOutcome partial;
    partial.packfile_emitted = false;
    partial.negotiation_ready = common_have.has_value();
    partial.negotiation_rounds_used = negotiation_rounds_;
    partial.pkt_lines_processed = cumulative_pkt_lines_;
    partial.wants_count = static_cast<std::uint32_t>(session_wants_.size());
    partial.haves_count = static_cast<std::uint32_t>(session_haves_.size());
    partial.visited_commits = cumulative_visited_commits_;
    partial.principal_cpu_elapsed_ns = last_elapsed_ns_;
    return FetchResult<FetchNegotiationOutcome>::success(partial);
  }

  if (common_have.has_value()) {
    if (ready_via_no_done && session_multi_ack_detailed_) {
      if (!writer.write_text("ACK " + oid::format_git_oid_hex(*common_have) +
                             " ready\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    }
    if (!writer.write_text("ACK " + oid::format_git_oid_hex(*common_have) +
                           "\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
  } else {
    if (!writer.write_text("NAK\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
  }

  if (cumulative_visited_commits_ >= limits_.max_visited_commits) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::visited_commits_exceeded);
  }

  pack::BitmapSelectionRequest sel_req;
  sel_req.wants = session_wants_;
  sel_req.haves = session_haves_;
  sel_req.shallow_boundary_commits = session_computed_shallows_.empty()
                                         ? session_client_shallows_
                                         : session_computed_shallows_;
  sel_req.filter = session_filter_;
  sel_req.max_visited_commits =
      limits_.max_visited_commits - cumulative_visited_commits_;

  auto sel_res = snapshot_->select_objects(partition_key_, sel_req);
  if (!sel_res) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        sel_res.error() == pack::GitPackErrc::visited_commit_cap_exceeded
            ? FetchErrc::visited_commits_exceeded
            : FetchErrc::unauthorized_want);
  }
  cumulative_visited_commits_ += sel_res.value().visited_commits;

  pack::StreamingPackConfig pcfg;
  pcfg.oid_alg = oid_alg_;
  pcfg.max_delta_depth =
      session_ofs_delta_ ? limits_.max_delta_depth : 0U;
  pcfg.delta_window_size = session_ofs_delta_ ? 10U : 0U;

  pack::StreamingPackGenerator gen(budget_port_, pack_cache_);
  FetchErrc stream_deadline_err = FetchErrc::none;
  const pack::PackChunkSink chunk_sink =
      [&](std::span<const Byte> chunk) -> bool {
    if (const auto derr = check_deadline(); derr != FetchErrc::none) {
      stream_deadline_err = derr;
      return false;
    }
    if (session_sideband_64k_) {
      return writer.write_sideband_64k(1U, chunk);
    }
    return response_sink(chunk);
  };

  auto pst = gen.stream_pack_for_selection(partition_key_, *snapshot_,
                                           pack_source_, sel_req, pcfg,
                                           chunk_sink);
  if (!pst) {
    if (stream_deadline_err != FetchErrc::none) {
      return FetchResult<FetchNegotiationOutcome>::failure(stream_deadline_err);
    }
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::pack_stream_failed);
  }

  if (session_sideband_64k_ && !writer.write_flush()) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::sink_write_failed);
  }

  // Packfile delivery complete: release open_pins GC lease!
  active_pin_lease_.release();
  (void)check_deadline();

  FetchNegotiationOutcome outcome;
  outcome.packfile_emitted = true;
  outcome.negotiation_ready = true;
  outcome.negotiation_rounds_used = negotiation_rounds_;
  outcome.pkt_lines_processed = cumulative_pkt_lines_;
  outcome.wants_count = static_cast<std::uint32_t>(session_wants_.size());
  outcome.haves_count = static_cast<std::uint32_t>(session_haves_.size());
  outcome.visited_commits = cumulative_visited_commits_;
  outcome.principal_cpu_elapsed_ns = last_elapsed_ns_;
  outcome.pack_stats = std::move(pst.value());
  return FetchResult<FetchNegotiationOutcome>::success(std::move(outcome));
}

FetchResult<FetchNegotiationOutcome>
UploadPackNegotiationSession::handle_v2_command(
    std::span<const Byte> request_wire, const WireOutputSink& response_sink) {
  if (!response_sink) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::invalid_argument);
  }
  if (const auto err = ensure_snapshot_and_open_pins(); err != FetchErrc::none) {
    return FetchResult<FetchNegotiationOutcome>::failure(err);
  }

  PktLineReader reader(request_wire, limits_.max_pkt_lines,
                       cumulative_pkt_lines_);
  PktLineWriter writer(response_sink);

  std::string command;
  bool in_args = false;
  std::vector<std::string> args;

  while (!reader.eof()) {
    if (const auto derr = check_deadline(); derr != FetchErrc::none) {
      cumulative_pkt_lines_ = reader.pkt_lines_read();
      (void)writer.write_err_line("upload-pack: negotiation deadline exceeded");
      return FetchResult<FetchNegotiationOutcome>::failure(derr);
    }

    auto pkt_res = reader.next();
    cumulative_pkt_lines_ = reader.pkt_lines_read();
    if (!pkt_res) {
      if (pkt_res.error() == PktLineErrc::pkt_line_count_exceeded) {
        (void)writer.write_err_line("upload-pack: pkt-line cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::pkt_line_cap_exceeded);
      }
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }

    const auto& pkt = pkt_res.value();
    if (pkt.kind == PktKind::flush) break;
    if (pkt.kind == PktKind::delim) {
      if (in_args) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      in_args = true;
      continue;
    }
    if (pkt.kind != PktKind::data) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }

    const std::string_view line = pkt.text_trimmed_lf();
    if (!in_args) {
      if (line.starts_with("command=")) {
        command = std::string(line.substr(8U));
      } else if (line.starts_with("object-format=")) {
        const std::string_view fmt = line.substr(14U);
        const bool ok_fmt =
            (fmt == "sha1" && oid_alg_ == format::w6::GitOidAlg::sha1) ||
            (fmt == "sha256" && oid_alg_ == format::w6::GitOidAlg::sha256);
        if (!ok_fmt) {
          return FetchResult<FetchNegotiationOutcome>::failure(
              FetchErrc::malformed_protocol);
        }
      }
    } else {
      args.emplace_back(line);
    }
  }

  if (command == "ls-refs") {
    bool peel = false;
    bool symrefs = false;
    std::vector<std::string> prefixes;
    for (const auto& a : args) {
      if (a == "peel") {
        peel = true;
      } else if (a == "symrefs") {
        symrefs = true;
      } else if (a == "unborn") {
        continue;
      } else if (a.starts_with("ref-prefix ")) {
        prefixes.push_back(a.substr(11U));
      } else {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
    }

    for (const auto& r : frozen_visible_refs_) {
      if (!prefixes.empty()) {
        const bool match = std::any_of(
            prefixes.begin(), prefixes.end(), [&](const std::string& pfx) {
              return r.ref_name.starts_with(pfx);
            });
        if (!match) continue;
      }
      std::string ln = oid::format_git_oid_hex(r.target_oid) + " " + r.ref_name;
      if (symrefs && r.symref_target.has_value()) {
        ln.append(" symref-target:").append(*r.symref_target);
      }
      if (peel && r.peeled_oid.has_value()) {
        ln.append(" peeled:").append(oid::format_git_oid_hex(*r.peeled_oid));
      }
      ln.push_back('\n');
      if (!writer.write_text(ln)) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    }
    if (!writer.write_flush()) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    (void)check_deadline();
    FetchNegotiationOutcome out;
    out.pkt_lines_processed = cumulative_pkt_lines_;
    out.principal_cpu_elapsed_ns = last_elapsed_ns_;
    return FetchResult<FetchNegotiationOutcome>::success(out);
  }

  if (command != "fetch") {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::unsupported_command);
  }

  if (negotiation_rounds_ >= limits_.max_neg_rounds) {
    (void)writer.write_err_line("upload-pack: max negotiation rounds exceeded");
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::negotiation_rounds_exceeded);
  }
  ++negotiation_rounds_;

  std::vector<format::w6::GitOidV21> wants;
  std::vector<format::w6::GitOidV21> round_haves;
  std::vector<format::w6::GitOidV21> client_shallows;
  std::optional<std::uint32_t> deepen_depth;
  std::optional<std::int64_t> deepen_since;
  std::vector<format::w6::GitOidV21> deepen_not_oids;
  pack::PartialCloneFilterSpec filter;
  bool saw_done = false;
  bool wait_for_done = false;
  bool ofs_delta = true;

  for (const auto& a : args) {
    const std::string_view sv(a);
    if (sv == "thin-pack" || sv == "no-progress" || sv == "include-tag" ||
        sv == "sideband-all") {
      continue;
    } else if (sv == "ofs-delta") {
      ofs_delta = true;
    } else if (sv == "wait-for-done") {
      wait_for_done = true;
    } else if (sv == "done") {
      saw_done = true;
    } else if (sv.starts_with("want ")) {
      if (wants.size() >= limits_.max_wants) {
        (void)writer.write_err_line("upload-pack: want cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::want_cap_exceeded);
      }
      const std::string_view oid_hex = sv.substr(5U);
      auto o = oid::parse_git_oid_hex(oid_hex);
      if (!o || o.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      if (!snapshot_->contains_authorized_closure_oid(o.value())) {
        (void)writer.write_err_line("upload-pack: not our ref " +
                                    std::string(oid_hex));
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::unauthorized_want);
      }
      wants.push_back(std::move(o.value()));
    } else if (sv.starts_with("have ")) {
      if (session_haves_.size() >= limits_.max_haves) {
        (void)writer.write_err_line("upload-pack: have cap exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::have_cap_exceeded);
      }
      auto o = oid::parse_git_oid_hex(sv.substr(5U));
      if (!o || o.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      session_haves_.push_back(o.value());
      round_haves.push_back(std::move(o.value()));
    } else if (sv.starts_with("shallow ")) {
      auto o = oid::parse_git_oid_hex(sv.substr(8U));
      if (!o || o.value().alg != oid_alg_) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      client_shallows.push_back(std::move(o.value()));
    } else if (sv.starts_with("deepen ")) {
      auto d = parse_strict_u32(sv.substr(7U));
      if (!d.has_value() || *d == 0U || *d > limits_.max_deepen) {
        (void)writer.write_err_line("upload-pack: deepen limit exceeded");
        return FetchResult<FetchNegotiationOutcome>::failure(
            d.has_value() && *d > limits_.max_deepen
                ? FetchErrc::deepen_cap_exceeded
                : FetchErrc::malformed_protocol);
      }
      deepen_depth = *d;
    } else if (sv.starts_with("deepen-since ")) {
      auto ts = parse_strict_i64(sv.substr(13U));
      if (!ts.has_value()) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::malformed_protocol);
      }
      deepen_since = *ts;
    } else if (sv.starts_with("deepen-not ")) {
      const std::string_view rev = sv.substr(11U);
      for (const auto& vr : frozen_visible_refs_) {
        if (vr.ref_name == rev ||
            vr.ref_name == "refs/heads/" + std::string(rev) ||
            vr.ref_name == "refs/tags/" + std::string(rev)) {
          deepen_not_oids.push_back(vr.target_oid);
        }
      }
    } else if (sv.starts_with("filter ")) {
      auto flt = pack::PartialCloneFilterSpec::parse(sv.substr(7U));
      if (!flt) {
        (void)writer.write_err_line("upload-pack: invalid filter-spec");
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::invalid_filter_spec);
      }
      filter = flt.value();
    } else {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::malformed_protocol);
    }
  }

  if (wants.empty()) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::malformed_protocol);
  }

  std::vector<format::w6::GitOidV21> common_haves;
  for (const auto& h : round_haves) {
    if (snapshot_->contains_authorized_closure_oid(h)) {
      common_haves.push_back(h);
    }
  }
  const bool ready_now =
      saw_done || (!wait_for_done && (round_haves.empty() || !common_haves.empty()));

  if (!ready_now) {
    if (!writer.write_text("acknowledgments\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    if (common_haves.empty()) {
      if (!writer.write_text("NAK\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    } else {
      for (const auto& ch : common_haves) {
        if (!writer.write_text("ACK " + oid::format_git_oid_hex(ch) + "\n")) {
          return FetchResult<FetchNegotiationOutcome>::failure(
              FetchErrc::sink_write_failed);
        }
      }
    }
    if (!writer.write_flush()) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    (void)check_deadline();
    FetchNegotiationOutcome partial;
    partial.packfile_emitted = false;
    partial.negotiation_ready = !common_haves.empty();
    partial.negotiation_rounds_used = negotiation_rounds_;
    partial.pkt_lines_processed = cumulative_pkt_lines_;
    partial.wants_count = static_cast<std::uint32_t>(wants.size());
    partial.haves_count = static_cast<std::uint32_t>(session_haves_.size());
    partial.visited_commits = cumulative_visited_commits_;
    partial.principal_cpu_elapsed_ns = last_elapsed_ns_;
    return FetchResult<FetchNegotiationOutcome>::success(partial);
  }

  if (!round_haves.empty() && !saw_done) {
    if (!writer.write_text("acknowledgments\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    for (const auto& ch : common_haves) {
      if (!writer.write_text("ACK " + oid::format_git_oid_hex(ch) + "\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    }
    if (!writer.write_text("ready\n") || !writer.write_delim()) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
  }

  std::vector<format::w6::GitOidV21> active_shallows = client_shallows;
  const bool has_deepen_req = deepen_depth.has_value() ||
                              deepen_since.has_value() ||
                              !deepen_not_oids.empty();
  if (has_deepen_req) {
    if (cumulative_visited_commits_ >= limits_.max_visited_commits) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::visited_commits_exceeded);
    }
    std::uint32_t vis = 0U;
    auto bounds = snapshot_->compute_deepen_shallow_boundaries(
        wants, deepen_depth.value_or(0U), deepen_since, deepen_not_oids,
        limits_.max_visited_commits - cumulative_visited_commits_, &vis);
    cumulative_visited_commits_ += vis;
    if (!bounds) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          bounds.error() == pack::GitPackErrc::visited_commit_cap_exceeded
              ? FetchErrc::visited_commits_exceeded
              : FetchErrc::unauthorized_want);
    }
    active_shallows = std::move(bounds.value());

    if (!writer.write_text("shallow-info\n")) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
    for (const auto& s : active_shallows) {
      if (!writer.write_text("shallow " + oid::format_git_oid_hex(s) + "\n")) {
        return FetchResult<FetchNegotiationOutcome>::failure(
            FetchErrc::sink_write_failed);
      }
    }
    for (const auto& prev_s : client_shallows) {
      if (std::find(active_shallows.begin(), active_shallows.end(), prev_s) ==
              active_shallows.end() &&
          snapshot_->contains_authorized_closure_oid(prev_s)) {
        if (!writer.write_text("unshallow " + oid::format_git_oid_hex(prev_s) +
                               "\n")) {
          return FetchResult<FetchNegotiationOutcome>::failure(
              FetchErrc::sink_write_failed);
        }
      }
    }
    if (!writer.write_delim()) {
      return FetchResult<FetchNegotiationOutcome>::failure(
          FetchErrc::sink_write_failed);
    }
  }

  if (cumulative_visited_commits_ >= limits_.max_visited_commits) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::visited_commits_exceeded);
  }

  pack::BitmapSelectionRequest sel_req;
  sel_req.wants = wants;
  sel_req.haves = session_haves_;
  sel_req.shallow_boundary_commits = std::move(active_shallows);
  sel_req.filter = filter;
  sel_req.max_visited_commits =
      limits_.max_visited_commits - cumulative_visited_commits_;

  auto sel_res = snapshot_->select_objects(partition_key_, sel_req);
  if (!sel_res) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        sel_res.error() == pack::GitPackErrc::visited_commit_cap_exceeded
            ? FetchErrc::visited_commits_exceeded
            : FetchErrc::unauthorized_want);
  }
  cumulative_visited_commits_ += sel_res.value().visited_commits;

  if (!writer.write_text("packfile\n")) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::sink_write_failed);
  }

  pack::StreamingPackConfig pcfg;
  pcfg.oid_alg = oid_alg_;
  pcfg.max_delta_depth = ofs_delta ? limits_.max_delta_depth : 0U;
  pcfg.delta_window_size = ofs_delta ? 10U : 0U;

  pack::StreamingPackGenerator gen(budget_port_, pack_cache_);
  FetchErrc stream_deadline_err = FetchErrc::none;
  const pack::PackChunkSink chunk_sink =
      [&](std::span<const Byte> chunk) -> bool {
    if (const auto derr = check_deadline(); derr != FetchErrc::none) {
      stream_deadline_err = derr;
      return false;
    }
    return writer.write_sideband_64k(1U, chunk);
  };

  auto pst = gen.stream_pack_for_selection(partition_key_, *snapshot_,
                                           pack_source_, sel_req, pcfg,
                                           chunk_sink);
  if (!pst) {
    if (stream_deadline_err != FetchErrc::none) {
      return FetchResult<FetchNegotiationOutcome>::failure(stream_deadline_err);
    }
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::pack_stream_failed);
  }

  if (!writer.write_flush()) {
    return FetchResult<FetchNegotiationOutcome>::failure(
        FetchErrc::sink_write_failed);
  }

  active_pin_lease_.release();
  (void)check_deadline();

  FetchNegotiationOutcome outcome;
  outcome.packfile_emitted = true;
  outcome.negotiation_ready = true;
  outcome.negotiation_rounds_used = negotiation_rounds_;
  outcome.pkt_lines_processed = cumulative_pkt_lines_;
  outcome.wants_count = static_cast<std::uint32_t>(wants.size());
  outcome.haves_count = static_cast<std::uint32_t>(session_haves_.size());
  outcome.visited_commits = cumulative_visited_commits_;
  outcome.principal_cpu_elapsed_ns = last_elapsed_ns_;
  outcome.pack_stats = std::move(pst.value());
  return FetchResult<FetchNegotiationOutcome>::success(std::move(outcome));
}

}  // namespace harnessfs::git::fetch
