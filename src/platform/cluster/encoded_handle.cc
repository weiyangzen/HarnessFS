#include "harnessfs/platform/cluster/encoded_handle.hpp"

#include "harnessfs/platform/crypto/hkdf.hpp"
#include "harnessfs/platform/crypto/hmac.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <utility>

namespace harnessfs::platform::cluster {
namespace {

constexpr std::size_t kClusterIdOffset = 0U;
constexpr std::size_t kKeyEpochOffset = 16U;
constexpr std::size_t kExposedInoOffset = 24U;
constexpr std::size_t kExposedGenOffset = 32U;
constexpr std::size_t kHmacOffset = 40U;
constexpr std::size_t kDirAuthBytes = 56U;

void write_le64(std::uint64_t value, std::span<Byte> dst) noexcept {
  for (std::size_t i = 0; i < 8U; ++i) {
    dst[i] = static_cast<Byte>((value >> (i * 8U)) & 0xffU);
  }
}

[[nodiscard]] std::uint64_t read_le64(std::span<const Byte> src) noexcept {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8U; ++i) {
    value |= static_cast<std::uint64_t>(src[i]) << (i * 8U);
  }
  return value;
}

struct ScopedDigestCleanse {
  Digest256& digest;
  ~ScopedDigestCleanse() noexcept {
    crypto::cleanse_memory(digest.data(), digest.size());
  }
};

[[nodiscard]] std::array<Byte, kHandleSaltBytes> build_epoch_salt(
    const ClusterId& cluster_id, KeyEpoch epoch) noexcept {
  std::array<Byte, kHandleSaltBytes> salt{};
  std::copy(cluster_id.begin(), cluster_id.end(), salt.begin());
  write_le64(epoch, std::span<Byte>(salt).subspan(16U, 8U));
  return salt;
}

[[nodiscard]] std::array<Byte, kDirAuthBytes> serialize_dir_auth(
    const DirectoryAuthInput& in) noexcept {
  std::array<Byte, kDirAuthBytes> buf{};
  auto out = std::span<Byte>(buf);
  std::copy(in.cluster_id.begin(), in.cluster_id.end(), buf.begin());
  write_le64(in.key_epoch, out.subspan(16U, 8U));
  write_le64(in.dir_ino, out.subspan(24U, 8U));
  write_le64(in.sequence, out.subspan(32U, 8U));
  write_le64(in.generation, out.subspan(40U, 8U));
  write_le64(in.position, out.subspan(48U, 8U));
  return buf;
}

[[nodiscard]] Result<Digest256> compute_handle_tag(
    const crypto::FixedSecret<32>& key,
    std::span<const Byte, kEncodedHandleAuthPrefixBytes> prefix,
    HandleDomain domain,
    std::optional<Digest256> authority_scope_id) noexcept {
  crypto::HmacSha256 hmac;
  const auto init_status = hmac.init(key.span());
  if (!init_status) {
    return Result<Digest256>::failure(ClusterErrc::crypto_error,
                                      "HMAC initialization failed");
  }
  const auto prefix_status = hmac.update(std::span<const Byte>(prefix));
  if (!prefix_status) {
    return Result<Digest256>::failure(ClusterErrc::crypto_error,
                                      "HMAC prefix update failed");
  }
  if (domain == HandleDomain::scoped_file_handle_v22) {
    if (!authority_scope_id.has_value()) {
      return Result<Digest256>::failure(ClusterErrc::invalid_argument,
                                        "missing authority_scope_id");
    }
    const auto scope_status =
        hmac.update(std::span<const Byte>(*authority_scope_id));
    if (!scope_status) {
      return Result<Digest256>::failure(ClusterErrc::crypto_error,
                                        "HMAC scope update failed");
    }
  }
  const auto finalized = hmac.finalize();
  if (!finalized) {
    return Result<Digest256>::failure(ClusterErrc::crypto_error,
                                      "HMAC finalization failed");
  }
  return Result<Digest256>::success(finalized.value());
}

}  // namespace

ClusterId EncodedHandle::cluster_id() const noexcept {
  ClusterId out{};
  std::copy_n(bytes.begin() + kClusterIdOffset, out.size(), out.begin());
  return out;
}

KeyEpoch EncodedHandle::key_epoch() const noexcept {
  return read_le64(std::span<const Byte>(bytes).subspan(kKeyEpochOffset, 8U));
}

InodeId EncodedHandle::exposed_ino() const noexcept {
  return read_le64(std::span<const Byte>(bytes).subspan(kExposedInoOffset, 8U));
}

std::uint64_t EncodedHandle::exposed_generation() const noexcept {
  return read_le64(std::span<const Byte>(bytes).subspan(kExposedGenOffset, 8U));
}

Digest256 EncodedHandle::hmac_sha256() const noexcept {
  Digest256 out{};
  std::copy_n(bytes.begin() + kHmacOffset, out.size(), out.begin());
  return out;
}

FileHandleClaims EncodedHandle::claims() const noexcept {
  return FileHandleClaims{
      .cluster_id = cluster_id(),
      .key_epoch = key_epoch(),
      .exposed_ino = exposed_ino(),
      .exposed_generation = exposed_generation(),
  };
}

void EncodedHandle::encode_prefix(
    const FileHandleClaims& claims,
    std::span<Byte, kEncodedHandleBytes> out) noexcept {
  std::copy(claims.cluster_id.begin(), claims.cluster_id.end(),
            out.begin() + kClusterIdOffset);
  write_le64(claims.key_epoch, out.subspan(kKeyEpochOffset, 8U));
  write_le64(claims.exposed_ino, out.subspan(kExposedInoOffset, 8U));
  write_le64(claims.exposed_generation, out.subspan(kExposedGenOffset, 8U));
}

HandleKeyRing::~HandleKeyRing() { clear(); }

void HandleKeyRing::EpochSlot::reset() noexcept {
  epoch = 0;
  fh_v2_key.reset();
  dc_v2_key.reset();
  dr_v2_key.reset();
  fh_v22_key.reset();
}

Result<HandleKeyRing::EpochSlot> HandleKeyRing::derive_epoch_slot(
    const ClusterId& cluster_id, KeyEpoch epoch,
    std::span<const Byte> master_key) noexcept {
  const auto salt = build_epoch_salt(cluster_id, epoch);
  auto prk_res = crypto::hkdf_sha256_extract(salt, master_key);
  if (!prk_res) {
    return Result<EpochSlot>::failure(ClusterErrc::crypto_error,
                                      "HKDF-SHA-256 extract failed");
  }
  Digest256& prk = prk_res.value();
  ScopedDigestCleanse cleanse_prk{prk};

  EpochSlot slot;
  slot.epoch = epoch;

  const auto s1 = crypto::hkdf_sha256_expand_into(
      prk, domain_info(HandleDomain::file_handle_v2),
      slot.fh_v2_key.mutable_view());
  const auto s2 = crypto::hkdf_sha256_expand_into(
      prk, domain_info(HandleDomain::directory_cookie_v2),
      slot.dc_v2_key.mutable_view());
  const auto s3 = crypto::hkdf_sha256_expand_into(
      prk, domain_info(HandleDomain::directory_receipt_v2),
      slot.dr_v2_key.mutable_view());
  const auto s4 = crypto::hkdf_sha256_expand_into(
      prk, domain_info(HandleDomain::scoped_file_handle_v22),
      slot.fh_v22_key.mutable_view());
  if (!s1 || !s2 || !s3 || !s4) {
    slot.reset();
    return Result<EpochSlot>::failure(ClusterErrc::crypto_error,
                                      "HKDF-SHA-256 expand failed");
  }
  return Result<EpochSlot>::success(std::move(slot));
}

const HandleKeyRing::EpochSlot* HandleKeyRing::find_slot_locked(
    KeyEpoch epoch) const noexcept {
  if (epoch == 0) {
    return nullptr;
  }
  if (current_.has_value() && current_->epoch == epoch) {
    return &(*current_);
  }
  if (previous_.has_value() && previous_->epoch == epoch) {
    return &(*previous_);
  }
  return nullptr;
}

const crypto::FixedSecret<32>* HandleKeyRing::select_subkey(
    const EpochSlot& slot, HandleDomain domain) noexcept {
  switch (domain) {
    case HandleDomain::file_handle_v2:
      return &slot.fh_v2_key;
    case HandleDomain::directory_cookie_v2:
      return &slot.dc_v2_key;
    case HandleDomain::directory_receipt_v2:
      return &slot.dr_v2_key;
    case HandleDomain::scoped_file_handle_v22:
      return &slot.fh_v22_key;
  }
  return nullptr;
}

Status HandleKeyRing::set_initial_key(
    const ClusterId& cluster_id, KeyEpoch key_epoch,
    std::span<const Byte> master_key) noexcept {
  if (is_all_zero(cluster_id)) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "cluster_id must be non-zero");
  }
  if (key_epoch == 0) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "key_epoch must be non-zero");
  }
  if (master_key.size() < kMasterKeyBytes || is_all_zero(master_key)) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "master_key must be >= 32 non-zero bytes");
  }

  std::unique_lock lock(mutex_);
  if (current_.has_value()) {
    return Status::failure(ClusterErrc::conflict,
                           "keyring already initialized; use rotate_key");
  }

  auto slot_res = derive_epoch_slot(cluster_id, key_epoch, master_key);
  if (!slot_res) {
    return Status::failure(slot_res.error());
  }

  cluster_id_ = cluster_id;
  current_.emplace(std::move(slot_res.value()));
  previous_.reset();
  return Status::success();
}

Status HandleKeyRing::rotate_key(KeyEpoch new_key_epoch,
                                 std::span<const Byte> new_master_key) noexcept {
  if (new_key_epoch == 0) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "new_key_epoch must be non-zero");
  }
  if (new_master_key.size() < kMasterKeyBytes || is_all_zero(new_master_key)) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "new_master_key must be >= 32 non-zero bytes");
  }

  std::unique_lock lock(mutex_);
  if (!current_.has_value()) {
    return Status::failure(ClusterErrc::unavailable,
                           "keyring has no active key epoch");
  }
  if (new_key_epoch <= current_->epoch) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "new_key_epoch must strictly increase");
  }

  auto next_slot_res =
      derive_epoch_slot(cluster_id_, new_key_epoch, new_master_key);
  if (!next_slot_res) {
    return Status::failure(next_slot_res.error());
  }

  if (previous_.has_value()) {
    previous_->reset();
    previous_.reset();
  }
  previous_.emplace(std::move(*current_));
  current_.emplace(std::move(next_slot_res.value()));
  return Status::success();
}

Status HandleKeyRing::retire_previous_key() noexcept {
  std::unique_lock lock(mutex_);
  if (previous_.has_value()) {
    previous_->reset();
    previous_.reset();
  }
  return Status::success();
}

void HandleKeyRing::clear() noexcept {
  std::unique_lock lock(mutex_);
  if (current_.has_value()) {
    current_->reset();
    current_.reset();
  }
  if (previous_.has_value()) {
    previous_->reset();
    previous_.reset();
  }
  cluster_id_.fill(0);
}

bool HandleKeyRing::has_active_epoch() const noexcept {
  std::shared_lock lock(mutex_);
  return current_.has_value();
}

bool HandleKeyRing::has_previous_epoch() const noexcept {
  std::shared_lock lock(mutex_);
  return previous_.has_value();
}

std::optional<KeyEpoch> HandleKeyRing::current_epoch() const noexcept {
  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return std::nullopt;
  }
  return current_->epoch;
}

std::optional<KeyEpoch> HandleKeyRing::previous_epoch() const noexcept {
  std::shared_lock lock(mutex_);
  if (!previous_.has_value()) {
    return std::nullopt;
  }
  return previous_->epoch;
}

ClusterId HandleKeyRing::cluster_id() const noexcept {
  std::shared_lock lock(mutex_);
  return cluster_id_;
}

Result<EncodedHandle> HandleKeyRing::mint(
    InodeId exposed_ino, std::uint64_t exposed_generation, HandleDomain domain,
    std::optional<Digest256> authority_scope_id) const noexcept {
  if (exposed_ino == 0 || exposed_generation == 0) {
    return Result<EncodedHandle>::failure(
        ClusterErrc::invalid_argument,
        "exposed_ino and exposed_generation must be non-zero");
  }
  if (domain != HandleDomain::file_handle_v2 &&
      domain != HandleDomain::scoped_file_handle_v22) {
    return Result<EncodedHandle>::failure(
        ClusterErrc::invalid_argument,
        "EncodedHandle mint only accepts file-handle domains");
  }
  if (domain == HandleDomain::scoped_file_handle_v22) {
    if (!authority_scope_id.has_value() || is_all_zero(*authority_scope_id)) {
      return Result<EncodedHandle>::failure(
          ClusterErrc::invalid_argument,
          "scoped handle requires non-zero authority_scope_id");
    }
  }

  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Result<EncodedHandle>::failure(ClusterErrc::unavailable,
                                          "keyring has no active key epoch");
  }
  const auto* subkey = select_subkey(*current_, domain);
  if (subkey == nullptr) {
    return Result<EncodedHandle>::failure(ClusterErrc::invalid_argument,
                                          "invalid handle domain");
  }

  EncodedHandle handle;
  const FileHandleClaims claims{
      .cluster_id = cluster_id_,
      .key_epoch = current_->epoch,
      .exposed_ino = exposed_ino,
      .exposed_generation = exposed_generation,
  };
  EncodedHandle::encode_prefix(claims, handle.bytes);

  const auto tag_res =
      compute_handle_tag(*subkey, handle.auth_prefix(), domain,
                         authority_scope_id);
  if (!tag_res) {
    return Result<EncodedHandle>::failure(tag_res.error());
  }
  std::copy(tag_res.value().begin(), tag_res.value().end(),
            handle.bytes.begin() + kHmacOffset);
  return Result<EncodedHandle>::success(handle);
}

Result<FileHandleClaims> HandleKeyRing::verify(
    const EncodedHandle& handle, HandleDomain domain,
    std::optional<Digest256> authority_scope_id) const noexcept {
  if (domain != HandleDomain::file_handle_v2 &&
      domain != HandleDomain::scoped_file_handle_v22) {
    return Result<FileHandleClaims>::failure(
        ClusterErrc::invalid_argument,
        "EncodedHandle verify only accepts file-handle domains");
  }
  if (domain == HandleDomain::scoped_file_handle_v22) {
    if (!authority_scope_id.has_value() || is_all_zero(*authority_scope_id)) {
      return Result<FileHandleClaims>::failure(
          ClusterErrc::invalid_argument,
          "scoped handle verify requires non-zero authority_scope_id");
    }
  }

  const FileHandleClaims claims = handle.claims();
  if (claims.exposed_ino == 0 || claims.exposed_generation == 0) {
    return Result<FileHandleClaims>::failure(
        ClusterErrc::invalid_argument,
        "handle inode and generation must be non-zero");
  }
  if (is_all_zero(claims.cluster_id)) {
    return Result<FileHandleClaims>::failure(ClusterErrc::stale_handle,
                                             "zero cluster_id");
  }

  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Result<FileHandleClaims>::failure(ClusterErrc::stale_epoch,
                                             "keyring has no active key epoch");
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(claims.cluster_id),
                                   std::span<const Byte>(cluster_id_))) {
    return Result<FileHandleClaims>::failure(ClusterErrc::stale_handle,
                                             "cluster_id mismatch");
  }
  const EpochSlot* slot = find_slot_locked(claims.key_epoch);
  if (slot == nullptr) {
    return Result<FileHandleClaims>::failure(ClusterErrc::stale_epoch,
                                             "unknown or retired key_epoch");
  }
  const auto* subkey = select_subkey(*slot, domain);
  if (subkey == nullptr) {
    return Result<FileHandleClaims>::failure(ClusterErrc::invalid_argument,
                                             "invalid handle domain");
  }

  const auto expected =
      compute_handle_tag(*subkey, handle.auth_prefix(), domain,
                         authority_scope_id);
  if (!expected) {
    return Result<FileHandleClaims>::failure(expected.error());
  }
  const Digest256 presented = handle.hmac_sha256();
  if (!crypto::constant_time_equal(std::span<const Byte>(expected.value()),
                                   std::span<const Byte>(presented))) {
    return Result<FileHandleClaims>::failure(ClusterErrc::unauthenticated,
                                             "handle HMAC mismatch");
  }
  return Result<FileHandleClaims>::success(claims);
}

Result<Digest256> HandleKeyRing::sign_directory_cookie(
    const DirectoryAuthInput& input) const noexcept {
  if (input.dir_ino == 0 || input.generation == 0) {
    return Result<Digest256>::failure(
        ClusterErrc::invalid_argument,
        "directory inode and generation must be non-zero");
  }
  const auto msg = serialize_dir_auth(input);
  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Result<Digest256>::failure(ClusterErrc::unavailable,
                                      "keyring has no active key epoch");
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(input.cluster_id),
                                   std::span<const Byte>(cluster_id_))) {
    return Result<Digest256>::failure(ClusterErrc::stale_handle,
                                      "cluster_id mismatch");
  }
  return compute_domain_hmac_locked(
      input.key_epoch, HandleDomain::directory_cookie_v2, msg);
}

Status HandleKeyRing::verify_directory_cookie(
    const DirectoryAuthInput& input, std::span<const Byte> tag) const noexcept {
  if (input.dir_ino == 0 || input.generation == 0) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "directory inode and generation must be non-zero");
  }
  const auto msg = serialize_dir_auth(input);
  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Status::failure(ClusterErrc::stale_epoch,
                           "keyring has no active key epoch");
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(input.cluster_id),
                                   std::span<const Byte>(cluster_id_))) {
    return Status::failure(ClusterErrc::stale_handle, "cluster_id mismatch");
  }
  return verify_domain_hmac_locked(
      input.key_epoch, HandleDomain::directory_cookie_v2, msg, tag);
}

Result<Digest256> HandleKeyRing::sign_directory_receipt(
    const DirectoryAuthInput& input) const noexcept {
  if (input.dir_ino == 0 || input.generation == 0) {
    return Result<Digest256>::failure(
        ClusterErrc::invalid_argument,
        "directory inode and generation must be non-zero");
  }
  const auto msg = serialize_dir_auth(input);
  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Result<Digest256>::failure(ClusterErrc::unavailable,
                                      "keyring has no active key epoch");
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(input.cluster_id),
                                   std::span<const Byte>(cluster_id_))) {
    return Result<Digest256>::failure(ClusterErrc::stale_handle,
                                      "cluster_id mismatch");
  }
  return compute_domain_hmac_locked(
      input.key_epoch, HandleDomain::directory_receipt_v2, msg);
}

Status HandleKeyRing::verify_directory_receipt(
    const DirectoryAuthInput& input, std::span<const Byte> tag) const noexcept {
  if (input.dir_ino == 0 || input.generation == 0) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "directory inode and generation must be non-zero");
  }
  const auto msg = serialize_dir_auth(input);
  std::shared_lock lock(mutex_);
  if (!current_.has_value()) {
    return Status::failure(ClusterErrc::stale_epoch,
                           "keyring has no active key epoch");
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(input.cluster_id),
                                   std::span<const Byte>(cluster_id_))) {
    return Status::failure(ClusterErrc::stale_handle, "cluster_id mismatch");
  }
  return verify_domain_hmac_locked(
      input.key_epoch, HandleDomain::directory_receipt_v2, msg, tag);
}

Result<Digest256> HandleKeyRing::compute_domain_hmac_locked(
    KeyEpoch key_epoch, HandleDomain domain,
    std::span<const Byte> message) const noexcept {
  if (!current_.has_value()) {
    return Result<Digest256>::failure(ClusterErrc::unavailable,
                                      "keyring has no active key epoch");
  }
  const EpochSlot* slot = find_slot_locked(key_epoch);
  if (slot == nullptr) {
    return Result<Digest256>::failure(ClusterErrc::stale_epoch,
                                      "unknown or retired key_epoch");
  }
  const auto* subkey = select_subkey(*slot, domain);
  if (subkey == nullptr) {
    return Result<Digest256>::failure(ClusterErrc::invalid_argument,
                                      "invalid handle domain");
  }
  const auto mac = crypto::hmac_sha256(subkey->span(), message);
  if (!mac) {
    return Result<Digest256>::failure(ClusterErrc::crypto_error,
                                      "HMAC-SHA-256 failed");
  }
  return Result<Digest256>::success(mac.value());
}

Status HandleKeyRing::verify_domain_hmac_locked(
    KeyEpoch key_epoch, HandleDomain domain, std::span<const Byte> message,
    std::span<const Byte> expected_tag) const noexcept {
  if (expected_tag.size() != 32U) {
    return Status::failure(ClusterErrc::unauthenticated,
                           "expected 32-byte HMAC tag");
  }
  const auto mac = compute_domain_hmac_locked(key_epoch, domain, message);
  if (!mac) {
    return Status::failure(mac.error());
  }
  if (!crypto::constant_time_equal(std::span<const Byte>(mac.value()),
                                   expected_tag)) {
    return Status::failure(ClusterErrc::unauthenticated,
                           "domain HMAC mismatch");
  }
  return Status::success();
}

Result<Digest256> HandleKeyRing::compute_domain_hmac(
    KeyEpoch key_epoch, HandleDomain domain,
    std::span<const Byte> message) const noexcept {
  std::shared_lock lock(mutex_);
  return compute_domain_hmac_locked(key_epoch, domain, message);
}

Status HandleKeyRing::verify_domain_hmac(
    KeyEpoch key_epoch, HandleDomain domain, std::span<const Byte> message,
    std::span<const Byte> expected_tag) const noexcept {
  if (expected_tag.size() != 32U) {
    return Status::failure(ClusterErrc::unauthenticated,
                           "expected 32-byte HMAC tag");
  }
  std::shared_lock lock(mutex_);
  return verify_domain_hmac_locked(key_epoch, domain, message, expected_tag);
}

}  // namespace harnessfs::platform::cluster
