#include <harnessfs/git/oid/object_binding.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <utility>

namespace harnessfs::git::oid {
namespace {

inline constexpr std::size_t kZeroBlockBytes = 65536U;
inline constexpr std::array<Byte, kZeroBlockBytes> kZeroBlock{};

[[nodiscard]] constexpr int hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

[[nodiscard]] constexpr bool add_overflows(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return true;
  out = a + b;
  return false;
}

template <std::size_t N>
[[nodiscard]] bool is_all_zero(const std::array<Byte, N>& arr) noexcept {
  return std::all_of(arr.begin(), arr.end(), [](Byte b) { return b == 0U; });
}

}  // namespace

OidResult<format::w6::GitOidV21> parse_git_oid_hex(std::string_view hex) noexcept {
  format::w6::GitOidV21 out;
  if (hex.size() == 40U) {
    out.alg = format::w6::GitOidAlg::sha1;
  } else if (hex.size() == 64U) {
    out.alg = format::w6::GitOidAlg::sha256;
  } else {
    return OidResult<format::w6::GitOidV21>::failure(GitOidErrc::invalid_argument);
  }
  out.raw.resize(hex.size() / 2U);
  for (std::size_t i = 0; i != out.raw.size(); ++i) {
    const int hi = hex_nibble(hex[i * 2U]);
    const int lo = hex_nibble(hex[i * 2U + 1U]);
    if (hi < 0 || lo < 0) return OidResult<format::w6::GitOidV21>::failure(GitOidErrc::invalid_argument);
    out.raw[i] = static_cast<Byte>((hi << 4) | lo);
  }
  if (!format::w6::is_valid_git_oid(out)) {
    return OidResult<format::w6::GitOidV21>::failure(GitOidErrc::invalid_argument);
  }
  return OidResult<format::w6::GitOidV21>::success(std::move(out));
}

std::string format_git_oid_hex(const format::w6::GitOidV21& oid) noexcept {
  if (oid.alg == format::w6::GitOidAlg::sha1 && oid.raw.size() == 20U) {
    return sha1_to_hex(std::span<const Byte, 20>(oid.raw.data(), 20U));
  }
  if (oid.alg == format::w6::GitOidAlg::sha256 && oid.raw.size() == 32U) {
    return sha256_to_hex(std::span<const Byte, 32>(oid.raw.data(), 32U));
  }
  return {};
}

format::w6::GitOidV21 make_sha1_git_oid(const Sha1Digest& sha1) noexcept {
  return {format::w6::GitOidAlg::sha1, Bytes(sha1.begin(), sha1.end())};
}

format::w6::GitOidV21 make_sha256_git_oid(const Digest256& sha256) noexcept {
  return {format::w6::GitOidAlg::sha256, Bytes(sha256.begin(), sha256.end())};
}

OidResult<DualHashBlobStreamer> DualHashBlobStreamer::create(std::uint64_t expected_logical_bytes,
    std::optional<Digest256> preverified_aligned_blob_cid, std::optional<Digest256> hfmb_manifest_root,
    std::uint64_t object_generation) noexcept {
  if (object_generation == 0U || (preverified_aligned_blob_cid.has_value() &&
       is_all_zero(*preverified_aligned_blob_cid)) ||
      (hfmb_manifest_root.has_value() && is_all_zero(*hfmb_manifest_root))) {
    return OidResult<DualHashBlobStreamer>::failure(GitOidErrc::invalid_argument);
  }
  auto sha256_res = platform::crypto::Sha256Hasher::create();
  if (!sha256_res) return OidResult<DualHashBlobStreamer>::failure(GitOidErrc::crypto_error);

  DualHashBlobStreamer s;
  s.expected_logical_bytes_ = expected_logical_bytes;
  s.preverified_blob_cid_ = preverified_aligned_blob_cid;
  s.hfmb_manifest_root_ = hfmb_manifest_root;
  s.object_generation_ = object_generation;
  if (!preverified_aligned_blob_cid.has_value()) {
    s.blake3_streamer_.emplace(expected_logical_bytes);
  }
  s.git_wire_sha256_ = std::move(sha256_res.value());

  std::string hdr = "blob " + std::to_string(expected_logical_bytes);
  hdr.push_back('\0');
  s.git_wire_sha1_.update(hdr);
  if (!s.git_wire_sha256_.update(std::string_view(hdr))) {
    return OidResult<DualHashBlobStreamer>::failure(GitOidErrc::crypto_error);
  }
  return OidResult<DualHashBlobStreamer>::success(std::move(s));
}

GitOidError DualHashBlobStreamer::append_bytes(std::span<const Byte> chunk) noexcept {
  std::uint64_t next_total = 0;
  if (add_overflows(consumed_logical_bytes_, chunk.size(), next_total) || next_total > expected_logical_bytes_) {
    return {GitOidErrc::format_error, {}, {format::FormatErrc::size_limit}};
  }
  if (chunk.empty()) return {};
  if (blake3_streamer_.has_value()) {
    if (const auto err = blake3_streamer_->append_bytes(chunk);
        err.code != format::FormatErrc::none) {
      return {GitOidErrc::format_error, {}, err};
    }
  }
  git_wire_sha1_.update(chunk);
  payload_aligned_sha1_.update(chunk);
  if (!git_wire_sha256_.update(chunk)) {
    return {GitOidErrc::crypto_error};
  }
  consumed_logical_bytes_ = next_total;
  return {};
}

GitOidError DualHashBlobStreamer::append_zeros(std::uint64_t zero_length) noexcept {
  std::uint64_t next_total = 0;
  if (add_overflows(consumed_logical_bytes_, zero_length, next_total) || next_total > expected_logical_bytes_) {
    return {GitOidErrc::format_error, {}, {format::FormatErrc::size_limit}};
  }
  std::uint64_t rem = zero_length;
  while (rem != 0ULL) {
    const auto step = static_cast<std::size_t>(std::min<std::uint64_t>(rem, kZeroBlock.size()));
    const std::span<const Byte> zspan(kZeroBlock.data(), step);
    if (blake3_streamer_.has_value()) {
      if (const auto err = blake3_streamer_->append_bytes(zspan);
          err.code != format::FormatErrc::none) {
        return {GitOidErrc::format_error, {}, err};
      }
    }
    git_wire_sha1_.update(zspan);
    payload_aligned_sha1_.update(zspan);
    if (!git_wire_sha256_.update(zspan)) {
      return {GitOidErrc::crypto_error};
    }
    rem -= step;
  }
  consumed_logical_bytes_ = next_total;
  return {};
}

OidResult<GitObjectBindingV2> DualHashBlobStreamer::finalize() noexcept {
  if (consumed_logical_bytes_ != expected_logical_bytes_) {
    return OidResult<GitObjectBindingV2>::failure(
        GitOidErrc::format_error, {}, {format::FormatErrc::length_mismatch});
  }

  const auto wire_sha1 = git_wire_sha1_.finalize();
  if (wire_sha1.detection.collision_detected) {
    return OidResult<GitObjectBindingV2>::failure(GitOidErrc::sha1_collision_detected, wire_sha1.detection);
  }
  const auto payload_sha1 = payload_aligned_sha1_.finalize();
  if (payload_sha1.detection.collision_detected) {
    return OidResult<GitObjectBindingV2>::failure(GitOidErrc::sha1_collision_detected, payload_sha1.detection);
  }

  auto wire_sha256 = git_wire_sha256_.finalize();
  if (!wire_sha256) return OidResult<GitObjectBindingV2>::failure(GitOidErrc::crypto_error);

  Digest256 blob_cid{};
  if (preverified_blob_cid_.has_value()) {
    blob_cid = *preverified_blob_cid_;
  } else {
    auto b3_res = blake3_streamer_->finalize();
    if (!b3_res) {
      return OidResult<GitObjectBindingV2>::failure(GitOidErrc::format_error, {}, b3_res.error());
    }
    blob_cid = b3_res.value();
  }

  GitObjectBindingV2 out;
  out.object_kind = GitObjectKind::blob;
  out.native_id = blob_cid;
  out.exact_payload_digest = blob_cid;
  out.logical_bytes = expected_logical_bytes_;
  out.sha1_oid = wire_sha1.standard_sha1;
  out.sha256_oid = wire_sha256.value();
  out.hfmb_manifest_root = hfmb_manifest_root_;
  out.object_generation = object_generation_;
  out.disclosed_git_warming_bytes = expected_logical_bytes_;
  out.reused_aligned_blake3_subtree = preverified_blob_cid_.has_value();
  return OidResult<GitObjectBindingV2>::success(out);
}

OidResult<GitObjectBindingV2> stream_dual_hash_blob_extents(std::uint64_t logical_bytes,
    std::span<const tree::LogicalExtentSlice> extents, const tree::AlignedBlake3SubtreeState* aligned_subtree,
    std::optional<Digest256> hfmb_manifest_root, std::uint64_t object_generation) {
  if (const auto err = tree::validate_logical_extent_layout(logical_bytes, extents);
      err.code != format::FormatErrc::none) {
    return OidResult<GitObjectBindingV2>::failure(GitOidErrc::format_error, {}, err);
  }

  std::optional<Digest256> preverified_cid;
  if (aligned_subtree != nullptr) {
    if (aligned_subtree->logical_bytes != logical_bytes || is_all_zero(aligned_subtree->blob_cid)) {
      return OidResult<GitObjectBindingV2>::failure(GitOidErrc::invalid_argument);
    }
    preverified_cid = aligned_subtree->blob_cid;
  }

  auto streamer_res = DualHashBlobStreamer::create(
      logical_bytes, preverified_cid, hfmb_manifest_root, object_generation);
  if (!streamer_res) return OidResult<GitObjectBindingV2>::failure(streamer_res.error().code);
  auto& streamer = streamer_res.value();

  for (const auto& ext : extents) {
    if (streamer.consumed_logical_bytes() < ext.logical_offset) {
      if (const auto err = streamer.append_zeros(ext.logical_offset - streamer.consumed_logical_bytes());
          err.code != GitOidErrc::none) {
        return OidResult<GitObjectBindingV2>::failure(err.code, err.collision_info, err.format_error);
      }
    }
    if (ext.kind == tree::LogicalExtentKind::data) {
      if (const auto err = streamer.append_bytes(ext.bytes);
          err.code != GitOidErrc::none) {
        return OidResult<GitObjectBindingV2>::failure(err.code, err.collision_info, err.format_error);
      }
    } else {
      if (const auto err = streamer.append_zeros(ext.logical_length);
          err.code != GitOidErrc::none) {
        return OidResult<GitObjectBindingV2>::failure(err.code, err.collision_info, err.format_error);
      }
    }
  }
  if (streamer.consumed_logical_bytes() < logical_bytes) {
    if (const auto err = streamer.append_zeros(logical_bytes - streamer.consumed_logical_bytes());
        err.code != GitOidErrc::none) {
      return OidResult<GitObjectBindingV2>::failure(err.code, err.collision_info, err.format_error);
    }
  }
  return streamer.finalize();
}

std::size_t GitObjectBindingTable::NativeKeyHash::operator()(const NativeKey& k) const noexcept {
  std::size_t h = 0;
  std::memcpy(&h, k.id.data(), sizeof(h));
  return h ^ (static_cast<std::size_t>(k.kind) << 1U);
}

std::size_t GitObjectBindingTable::Sha1Hash::operator()(const Sha1Digest& d) const noexcept {
  std::size_t h = 0;
  std::memcpy(&h, d.data(), sizeof(h));
  return h;
}

std::size_t GitObjectBindingTable::size() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return by_native_.size();
}

OidResult<GitObjectBindingV2> GitObjectBindingTable::register_binding(const GitObjectBindingV2& binding) {
  if (is_all_zero(binding.native_id) || is_all_zero(binding.exact_payload_digest) ||
      is_all_zero(binding.sha1_oid) || is_all_zero(binding.sha256_oid) || binding.object_generation == 0U ||
      (binding.hfmb_manifest_root.has_value() && is_all_zero(*binding.hfmb_manifest_root))) {
    return OidResult<GitObjectBindingV2>::failure(GitOidErrc::invalid_argument);
  }

  const auto same_identity = [](const GitObjectBindingV2& a, const GitObjectBindingV2& b) noexcept {
    return a.object_kind == b.object_kind && a.native_id == b.native_id &&
           a.exact_payload_digest == b.exact_payload_digest &&
           a.logical_bytes == b.logical_bytes && a.sha1_oid == b.sha1_oid && a.sha256_oid == b.sha256_oid;
  };

  std::lock_guard<std::mutex> lock(mu_);
  if (const auto it1 = by_sha1_.find(binding.sha1_oid); it1 != by_sha1_.end()) {
    if (!same_identity(it1->second, binding)) {
      return OidResult<GitObjectBindingV2>::failure(GitOidErrc::cas_oid_payload_collision);
    }
    return OidResult<GitObjectBindingV2>::success(it1->second);
  }
  if (const auto it2 = by_sha256_.find(binding.sha256_oid);
      it2 != by_sha256_.end()) {
    if (!same_identity(it2->second, binding)) {
      return OidResult<GitObjectBindingV2>::failure(GitOidErrc::cas_oid_payload_collision);
    }
  }
  const NativeKey nkey{binding.object_kind, binding.native_id};
  if (const auto itn = by_native_.find(nkey); itn != by_native_.end()) {
    if (!same_identity(itn->second, binding)) {
      return OidResult<GitObjectBindingV2>::failure(GitOidErrc::cas_oid_payload_collision);
    }
  }

  by_native_.emplace(nkey, binding);
  by_sha1_.emplace(binding.sha1_oid, binding);
  by_sha256_.emplace(binding.sha256_oid, binding);
  return OidResult<GitObjectBindingV2>::success(binding);
}

OidResult<GitObjectBindingV2> GitObjectBindingTable::stream_and_bind_blob(std::uint64_t logical_bytes,
    std::span<const tree::LogicalExtentSlice> extents, const tree::AlignedBlake3SubtreeState* aligned_subtree,
    std::optional<Digest256> hfmb_manifest_root, std::uint64_t object_generation) {
  auto binding_res = stream_dual_hash_blob_extents(logical_bytes, extents, aligned_subtree, hfmb_manifest_root,
      object_generation);
  if (!binding_res) return binding_res;
  return register_binding(binding_res.value());
}

std::optional<GitObjectBindingV2> GitObjectBindingTable::find_by_native(
    GitObjectKind kind, const Digest256& native_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_native_.find({kind, native_id});
  return it == by_native_.end() ? std::nullopt : std::make_optional(it->second);
}

std::optional<GitObjectBindingV2> GitObjectBindingTable::find_by_sha1(const Sha1Digest& sha1_oid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_sha1_.find(sha1_oid);
  return it == by_sha1_.end() ? std::nullopt : std::make_optional(it->second);
}

std::optional<GitObjectBindingV2> GitObjectBindingTable::find_by_sha256(const Digest256& sha256_oid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_sha256_.find(sha256_oid);
  return it == by_sha256_.end() ? std::nullopt : std::make_optional(it->second);
}

std::optional<GitObjectBindingV2> GitObjectBindingTable::find_by_git_oid(const format::w6::GitOidV21& oid) const {
  if (!format::w6::is_valid_git_oid(oid)) return std::nullopt;
  if (oid.alg == format::w6::GitOidAlg::sha1) {
    Sha1Digest d{};
    std::copy_n(oid.raw.begin(), 20U, d.begin());
    return find_by_sha1(d);
  }
  Digest256 d{};
  std::copy_n(oid.raw.begin(), 32U, d.begin());
  return find_by_sha256(d);
}

void LazyOidWarmer::enqueue_cold_blob(const Digest256& blob_cid, std::uint64_t logical_bytes,
    std::optional<Digest256> hfmb_manifest_root, std::uint64_t object_generation, ExtentProvider provider) {
  if (table_.find_by_native(GitObjectKind::blob, blob_cid).has_value()) {
    std::lock_guard<std::mutex> lock(mu_);
    states_[blob_cid] = OidWarmingStatus::warmed;
    return;
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = states_.find(blob_cid);
  if (it != states_.end() && (it->second == OidWarmingStatus::queued || it->second == OidWarmingStatus::warmed)) {
    return;
  }
  states_[blob_cid] = OidWarmingStatus::queued;
  failures_.erase(blob_cid);
  queue_.push_back({blob_cid, logical_bytes, hfmb_manifest_root, object_generation, std::move(provider)});
}

OidWarmingStatus LazyOidWarmer::status(const Digest256& blob_cid) const {
  if (table_.find_by_native(GitObjectKind::blob, blob_cid).has_value()) return OidWarmingStatus::warmed;
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = states_.find(blob_cid);
  return it == states_.end() ? OidWarmingStatus::cold : it->second;
}

std::size_t LazyOidWarmer::queued_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return queue_.size();
}

std::uint64_t LazyOidWarmer::total_disclosed_warming_bytes() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return total_disclosed_warming_bytes_;
}

OidResult<GitObjectBindingV2> LazyOidWarmer::execute_job(const QueuedBlobJob& job) {
  if (!job.provider) return OidResult<GitObjectBindingV2>::failure(GitOidErrc::invalid_argument);
  auto data_res = job.provider();
  if (!data_res) return OidResult<GitObjectBindingV2>::failure(data_res.error().code);
  if (data_res.value().size() != job.logical_bytes) {
    return OidResult<GitObjectBindingV2>::failure(
        GitOidErrc::format_error, {}, {format::FormatErrc::length_mismatch});
  }
  std::vector<tree::LogicalExtentSlice> slices;
  if (!data_res.value().empty()) {
    slices.push_back({0ULL, job.logical_bytes, tree::LogicalExtentKind::data, data_res.value()});
  }
  auto computed = stream_dual_hash_blob_extents(job.logical_bytes, slices, nullptr, job.hfmb_manifest_root,
      job.object_generation);
  if (!computed) return computed;
  if (computed.value().native_id != job.blob_cid) {
    return OidResult<GitObjectBindingV2>::failure(GitOidErrc::cas_oid_payload_collision);
  }
  return table_.register_binding(computed.value());
}

LazyWarmBatchReport LazyOidWarmer::warm_next_batch(std::size_t max_items, std::uint64_t max_bytes_budget) {
  LazyWarmBatchReport report;
  std::uint64_t used_bytes = 0;

  while (report.blobs_warmed + report.blobs_failed < max_items) {
    QueuedBlobJob job;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (queue_.empty()) break;
      if ((report.blobs_warmed + report.blobs_failed) > 0U &&
          used_bytes + queue_.front().logical_bytes > max_bytes_budget) {
        break;
      }
      job = std::move(queue_.front());
      queue_.pop_front();
    }

    auto res = execute_job(job);
    used_bytes += job.logical_bytes;
    {
      std::lock_guard<std::mutex> lock(mu_);
      total_disclosed_warming_bytes_ += job.logical_bytes;
      if (res) {
        states_[job.blob_cid] = OidWarmingStatus::warmed;
        ++report.blobs_warmed;
      } else {
        states_[job.blob_cid] = OidWarmingStatus::failed_collision;
        failures_[job.blob_cid] = res.error();
        ++report.blobs_failed;
      }
    }
    report.logical_bytes_processed = used_bytes;
  }

  std::lock_guard<std::mutex> lock(mu_);
  report.remaining_queue_depth = queue_.size();
  return report;
}

OidResult<GitObjectBindingV2> LazyOidWarmer::ensure_warmed(const Digest256& blob_cid) {
  if (auto existing = table_.find_by_native(GitObjectKind::blob, blob_cid);
      existing.has_value()) {
    return OidResult<GitObjectBindingV2>::success(*existing);
  }

  QueuedBlobJob found_job;
  bool has_job = false;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (const auto fit = failures_.find(blob_cid); fit != failures_.end()) {
      return OidResult<GitObjectBindingV2>::failure(fit->second.code, fit->second.collision_info,
          fit->second.format_error);
    }
    for (auto it = queue_.begin(); it != queue_.end(); ++it) {
      if (it->blob_cid == blob_cid) {
        found_job = std::move(*it);
        queue_.erase(it);
        has_job = true;
        break;
      }
    }
  }
  if (!has_job) return OidResult<GitObjectBindingV2>::failure(GitOidErrc::missing_object_binding);

  auto res = execute_job(found_job);
  std::lock_guard<std::mutex> lock(mu_);
  total_disclosed_warming_bytes_ += found_job.logical_bytes;
  if (res) {
    states_[blob_cid] = OidWarmingStatus::warmed;
  } else {
    states_[blob_cid] = OidWarmingStatus::failed_collision;
    failures_[blob_cid] = res.error();
  }
  return res;
}

}  // namespace harnessfs::git::oid
