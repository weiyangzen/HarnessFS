#pragma once

#include "harnessfs/platform/cluster/types.hpp"
#include "harnessfs/platform/crypto/secret_buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string_view>

namespace harnessfs::platform::cluster {

inline constexpr std::size_t kEncodedHandleBytes = 72U;
inline constexpr std::size_t kEncodedHandleAuthPrefixBytes = 40U;
inline constexpr std::size_t kMasterKeyBytes = 32U;
inline constexpr std::size_t kHandleSaltBytes = 24U;

enum class HandleDomain : std::uint8_t {
  file_handle_v2 = 1,
  directory_cookie_v2 = 2,
  directory_receipt_v2 = 3,
  scoped_file_handle_v22 = 4,
};

[[nodiscard]] constexpr std::string_view domain_info(
    HandleDomain domain) noexcept {
  switch (domain) {
    case HandleDomain::file_handle_v2:
      return "HFS-FH-v2";
    case HandleDomain::directory_cookie_v2:
      return "HFS-DC-v2";
    case HandleDomain::directory_receipt_v2:
      return "HFS-DR-v2";
    case HandleDomain::scoped_file_handle_v22:
      return "HFS-FH-v2.2";
  }
  return "";
}

struct FileHandleClaims {
  ClusterId cluster_id{};
  KeyEpoch key_epoch{};
  InodeId exposed_ino{};
  std::uint64_t exposed_generation{};

  friend bool operator==(const FileHandleClaims&,
                         const FileHandleClaims&) = default;
};

struct EncodedHandle {
  std::array<Byte, kEncodedHandleBytes> bytes{};

  [[nodiscard]] ClusterId cluster_id() const noexcept;
  [[nodiscard]] KeyEpoch key_epoch() const noexcept;
  [[nodiscard]] InodeId exposed_ino() const noexcept;
  [[nodiscard]] std::uint64_t exposed_generation() const noexcept;
  [[nodiscard]] Digest256 hmac_sha256() const noexcept;
  [[nodiscard]] FileHandleClaims claims() const noexcept;

  [[nodiscard]] std::span<const Byte, kEncodedHandleBytes> span()
      const noexcept {
    return bytes;
  }
  [[nodiscard]] std::span<const Byte, kEncodedHandleAuthPrefixBytes>
  auth_prefix() const noexcept {
    return std::span<const Byte, kEncodedHandleBytes>(bytes)
        .template first<kEncodedHandleAuthPrefixBytes>();
  }

  static void encode_prefix(const FileHandleClaims& claims,
                            std::span<Byte, kEncodedHandleBytes> out) noexcept;

  friend bool operator==(const EncodedHandle&,
                         const EncodedHandle&) = default;
};

static_assert(sizeof(EncodedHandle) == kEncodedHandleBytes);

struct MonotonicExposureGen {
  [[nodiscard]] static Result<std::uint64_t> next(
      std::uint64_t current) noexcept {
    if (current == std::numeric_limits<std::uint64_t>::max()) {
      return Result<std::uint64_t>::failure(
          ClusterErrc::overflow,
          "exposed_generation reached UINT64_MAX ceiling");
    }
    return Result<std::uint64_t>::success(current + 1ULL);
  }
};

struct DirectoryAuthInput {
  ClusterId cluster_id{};
  KeyEpoch key_epoch{};
  InodeId dir_ino{};
  std::uint64_t sequence{};
  std::uint64_t generation{};
  std::uint64_t position{};

  friend bool operator==(const DirectoryAuthInput&,
                         const DirectoryAuthInput&) = default;
};

class HandleKeyRing final {
 public:
  HandleKeyRing() = default;
  ~HandleKeyRing();

  HandleKeyRing(const HandleKeyRing&) = delete;
  HandleKeyRing& operator=(const HandleKeyRing&) = delete;
  HandleKeyRing(HandleKeyRing&&) = delete;
  HandleKeyRing& operator=(HandleKeyRing&&) = delete;

  [[nodiscard]] Status set_initial_key(
      const ClusterId& cluster_id, KeyEpoch key_epoch,
      std::span<const Byte> master_key) noexcept;

  [[nodiscard]] Status rotate_key(
      KeyEpoch new_key_epoch, std::span<const Byte> new_master_key) noexcept;

  [[nodiscard]] Status retire_previous_key() noexcept;

  void clear() noexcept;

  [[nodiscard]] bool has_active_epoch() const noexcept;
  [[nodiscard]] bool has_previous_epoch() const noexcept;
  [[nodiscard]] std::optional<KeyEpoch> current_epoch() const noexcept;
  [[nodiscard]] std::optional<KeyEpoch> previous_epoch() const noexcept;
  [[nodiscard]] ClusterId cluster_id() const noexcept;

  [[nodiscard]] Result<EncodedHandle> mint(
      InodeId exposed_ino, std::uint64_t exposed_generation,
      HandleDomain domain = HandleDomain::file_handle_v2,
      std::optional<Digest256> authority_scope_id = std::nullopt) const noexcept;

  [[nodiscard]] Result<FileHandleClaims> verify(
      const EncodedHandle& handle,
      HandleDomain domain = HandleDomain::file_handle_v2,
      std::optional<Digest256> authority_scope_id = std::nullopt) const noexcept;

  [[nodiscard]] Result<Digest256> sign_directory_cookie(
      const DirectoryAuthInput& input) const noexcept;
  [[nodiscard]] Status verify_directory_cookie(
      const DirectoryAuthInput& input,
      std::span<const Byte> tag) const noexcept;

  [[nodiscard]] Result<Digest256> sign_directory_receipt(
      const DirectoryAuthInput& input) const noexcept;
  [[nodiscard]] Status verify_directory_receipt(
      const DirectoryAuthInput& input,
      std::span<const Byte> tag) const noexcept;

  [[nodiscard]] Result<Digest256> compute_domain_hmac(
      KeyEpoch key_epoch, HandleDomain domain,
      std::span<const Byte> message) const noexcept;
  [[nodiscard]] Status verify_domain_hmac(
      KeyEpoch key_epoch, HandleDomain domain, std::span<const Byte> message,
      std::span<const Byte> expected_tag) const noexcept;

 private:
  struct EpochSlot {
    KeyEpoch epoch{0};
    crypto::FixedSecret<32> fh_v2_key;
    crypto::FixedSecret<32> dc_v2_key;
    crypto::FixedSecret<32> dr_v2_key;
    crypto::FixedSecret<32> fh_v22_key;

    void reset() noexcept;
  };

  [[nodiscard]] static Result<EpochSlot> derive_epoch_slot(
      const ClusterId& cluster_id, KeyEpoch epoch,
      std::span<const Byte> master_key) noexcept;

  [[nodiscard]] const EpochSlot* find_slot_locked(
      KeyEpoch epoch) const noexcept;

  [[nodiscard]] static const crypto::FixedSecret<32>* select_subkey(
      const EpochSlot& slot, HandleDomain domain) noexcept;

  [[nodiscard]] Result<Digest256> compute_domain_hmac_locked(
      KeyEpoch key_epoch, HandleDomain domain,
      std::span<const Byte> message) const noexcept;
  [[nodiscard]] Status verify_domain_hmac_locked(
      KeyEpoch key_epoch, HandleDomain domain, std::span<const Byte> message,
      std::span<const Byte> expected_tag) const noexcept;

  mutable std::shared_mutex mutex_;
  ClusterId cluster_id_{};
  std::optional<EpochSlot> current_;
  std::optional<EpochSlot> previous_;
};

}  // namespace harnessfs::platform::cluster
