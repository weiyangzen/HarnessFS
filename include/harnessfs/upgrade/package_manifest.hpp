#pragma once

#include "../../../compatibility/community_upgrade.hpp"

#include <harnessfs/format/codec.hpp>
#include <harnessfs/platform/crypto/types.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace harnessfs::upgrade {

inline constexpr Version kWave6V22Version{2, 2};
inline constexpr std::array<format::Byte, 4> kUpgradePackageMagic{'H', 'F', 'U', 'P'};
inline constexpr format::SchemaVersion kUpgradePackageSchemaVersion{2, 0};
inline constexpr std::string_view kUpgradePackageSigningDomain{"HFS-UPGRADE-PKG-v2\0", 19};
inline constexpr std::size_t kMaxUpgradePackageManifestPayload = 4096;

[[nodiscard]] constexpr bool version_less(Version lhs, Version rhs) noexcept {
  return lhs.major < rhs.major || (lhs.major == rhs.major && lhs.minor < rhs.minor);
}

[[nodiscard]] constexpr bool valid_sequential_upgrade_step(Version source, Version target) noexcept {
  return (source == kPreviousMinor && target == kCurrentMinor) ||
         (source == kCurrentMinor && target == kCommunityV2Version) ||
         (source == kCommunityV2Version && target == kWave6V22Version);
}

[[nodiscard]] bool is_safe_package_identity(std::string_view identity) noexcept;

struct SignedPackageManifest {
  format::SchemaVersion schema_version{kUpgradePackageSchemaVersion};
  std::string package_identity{};
  Version source_version{};
  Version target_version{};
  std::uint64_t advertised_format_features{};
  format::SchemaVersion min_wire_version{1, 0};
  format::SchemaVersion max_wire_version{1, 1};
  platform::crypto::Digest256 payload_blake3{};
  std::uint64_t payload_size_bytes{};
  std::uint64_t min_free_disk_bytes{};
  platform::crypto::Digest256 signer_key_id{};
  std::uint64_t signer_key_epoch{};
  platform::crypto::Ed25519Signature ed25519_signature{};

  friend bool operator==(const SignedPackageManifest&, const SignedPackageManifest&) = default;
};

[[nodiscard]] Result<platform::crypto::Digest256> package_manifest_signing_digest(
    const SignedPackageManifest& manifest);
[[nodiscard]] Result<SignedPackageManifest> sign_package_manifest(
    SignedPackageManifest manifest, std::span<const format::Byte, 32> ed25519_seed);
[[nodiscard]] Result<format::Bytes> encode_package_manifest(const SignedPackageManifest& manifest);
[[nodiscard]] Result<SignedPackageManifest> decode_package_manifest(std::span<const format::Byte> encoded);

class PackageTrustVerifier final {
 public:
  PackageTrustVerifier() = default;

  [[nodiscard]] platform::ports::Status register_release_signer(
      const platform::ports::ScopedKeyDescriptor& descriptor);
  [[nodiscard]] platform::ports::Status revoke_release_signer(
      const platform::crypto::Digest256& key_id, std::uint64_t new_min_key_epoch = 0);
  void set_minimum_key_epoch(std::uint64_t min_epoch) noexcept;
  [[nodiscard]] std::uint64_t minimum_key_epoch() const noexcept;

  [[nodiscard]] Result<SignedPackageManifest> verify_bundle(
      std::span<const format::Byte> encoded_manifest,
      std::span<const format::Byte> package_payload_bytes,
      std::optional<Version> expected_source = std::nullopt,
      std::optional<Version> expected_target = std::nullopt) const;

 private:
  struct DigestHash {
    std::size_t operator()(const platform::crypto::Digest256& d) const noexcept;
  };

  mutable std::mutex mutex_{};
  platform::ports::KeyRoleRegistry role_registry_{};
  std::unordered_map<platform::crypto::Digest256, platform::ports::ScopedKeyDescriptor, DigestHash>
      descriptors_{};
  std::uint64_t min_key_epoch_{1};
};

}  // namespace harnessfs::upgrade
