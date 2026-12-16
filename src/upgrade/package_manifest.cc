#include <harnessfs/upgrade/package_manifest.hpp>

#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <cstring>

namespace harnessfs::upgrade {
namespace {

bool wire_le(format::SchemaVersion lhs, format::SchemaVersion rhs) noexcept {
  return lhs.major < rhs.major || (lhs.major == rhs.major && lhs.minor <= rhs.minor);
}

Result<bool> validate_manifest_unsigned(const SignedPackageManifest& m) {
  if (m.schema_version != kUpgradePackageSchemaVersion) {
    return Result<bool>::failure(Errc::invalid_argument, "unsupported package manifest schema version");
  }
  if (!is_safe_package_identity(m.package_identity)) {
    return Result<bool>::failure(Errc::invalid_argument, "unsafe or malformed package identity");
  }
  if (!supported_source(m.source_version)) {
    return Result<bool>::failure(Errc::unsupported_source, "package source version is not supported");
  }
  if (!supported_target(m.target_version) ||
      !valid_sequential_upgrade_step(m.source_version, m.target_version)) {
    return Result<bool>::failure(Errc::unsupported_target,
                                 "package target version is not a valid sequential upgrade step");
  }
  if ((m.advertised_format_features & kRetiredV21FeatureBits) != 0 ||
      (m.advertised_format_features & ~understood_format_features(m.target_version)) != 0 ||
      (m.advertised_format_features != 0 &&
       !format::feature_implications_satisfied(m.advertised_format_features))) {
    return Result<bool>::failure(Errc::feature_gate_rejected,
                                 "package advertises retired or invalid format features");
  }
  if (m.min_wire_version.major == 0 || !wire_le(m.min_wire_version, m.max_wire_version)) {
    return Result<bool>::failure(Errc::invalid_argument, "invalid wire version bounds in package");
  }
  if (format::detail::all_zero(m.payload_blake3) || m.payload_size_bytes == 0 ||
      format::detail::all_zero(m.signer_key_id) || m.signer_key_epoch == 0) {
    return Result<bool>::failure(Errc::invalid_argument,
                                 "package manifest missing payload digest or signer binding");
  }
  return Result<bool>::success(true);
}

}  // namespace

bool is_safe_package_identity(std::string_view identity) noexcept {
  if (identity.empty() || identity.size() > kMaximumIdentityBytes || identity.front() == '-' ||
      identity.find("..") != std::string_view::npos) {
    return false;
  }
  return std::all_of(identity.begin(), identity.end(), [](unsigned char ch) {
    return ch >= 0x21U && ch <= 0x7EU && ch != '/' && ch != '\\' && ch != ':';
  });
}

Result<platform::crypto::Digest256> package_manifest_signing_digest(
    const SignedPackageManifest& manifest) {
  const auto valid = validate_manifest_unsigned(manifest);
  if (!valid) {
    return Result<platform::crypto::Digest256>::failure(valid.error().code, valid.error().detail);
  }
  platform::crypto::Blake3Hasher hasher;
  hasher.update(kUpgradePackageSigningDomain);
  hasher.update_le16(manifest.schema_version.major);
  hasher.update_le16(manifest.schema_version.minor);
  hasher.update_le16(static_cast<std::uint16_t>(manifest.package_identity.size()));
  hasher.update(manifest.package_identity);
  hasher.update_le16(manifest.source_version.major);
  hasher.update_le16(manifest.source_version.minor);
  hasher.update_le16(manifest.target_version.major);
  hasher.update_le16(manifest.target_version.minor);
  hasher.update_le64(manifest.advertised_format_features);
  hasher.update_le16(manifest.min_wire_version.major);
  hasher.update_le16(manifest.min_wire_version.minor);
  hasher.update_le16(manifest.max_wire_version.major);
  hasher.update_le16(manifest.max_wire_version.minor);
  hasher.update(manifest.payload_blake3);
  hasher.update_le64(manifest.payload_size_bytes);
  hasher.update_le64(manifest.min_free_disk_bytes);
  hasher.update(manifest.signer_key_id);
  hasher.update_le64(manifest.signer_key_epoch);
  return Result<platform::crypto::Digest256>::success(hasher.finalize());
}

Result<SignedPackageManifest> sign_package_manifest(
    SignedPackageManifest manifest, std::span<const format::Byte, 32> ed25519_seed) {
  const auto digest = package_manifest_signing_digest(manifest);
  if (!digest) {
    return Result<SignedPackageManifest>::failure(digest.error().code, digest.error().detail);
  }
  const auto sig = platform::crypto::ed25519_sign(
      ed25519_seed, std::span<const format::Byte>(digest.value()));
  if (!sig) {
    return Result<SignedPackageManifest>::failure(Errc::invalid_argument, "Ed25519 signing failed");
  }
  manifest.ed25519_signature = sig.value();
  return Result<SignedPackageManifest>::success(std::move(manifest));
}

Result<format::Bytes> encode_package_manifest(const SignedPackageManifest& manifest) {
  const auto valid = validate_manifest_unsigned(manifest);
  if (!valid) return Result<format::Bytes>::failure(valid.error().code, valid.error().detail);
  if (format::detail::all_zero(manifest.ed25519_signature)) {
    return Result<format::Bytes>::failure(Errc::preflight_rejected, "manifest lacks signature");
  }
  format::Writer body;
  body.var16({reinterpret_cast<const format::Byte*>(manifest.package_identity.data()),
              manifest.package_identity.size()});
  body.u16(manifest.source_version.major);
  body.u16(manifest.source_version.minor);
  body.u16(manifest.target_version.major);
  body.u16(manifest.target_version.minor);
  body.u64(manifest.advertised_format_features);
  body.u16(manifest.min_wire_version.major);
  body.u16(manifest.min_wire_version.minor);
  body.u16(manifest.max_wire_version.major);
  body.u16(manifest.max_wire_version.minor);
  body.fixed(manifest.payload_blake3);
  body.u64(manifest.payload_size_bytes);
  body.u64(manifest.min_free_disk_bytes);
  body.fixed(manifest.signer_key_id);
  body.u64(manifest.signer_key_epoch);
  body.fixed(manifest.ed25519_signature);
  return Result<format::Bytes>::success(
      format::detail::encode_frame(kUpgradePackageMagic, manifest.schema_version, body.bytes()));
}

Result<SignedPackageManifest> decode_package_manifest(std::span<const format::Byte> encoded) {
  const auto frame = format::detail::decode_frame(
      encoded, kUpgradePackageMagic, {2, 0, 0}, kMaxUpgradePackageManifestPayload);
  if (!frame) {
    return Result<SignedPackageManifest>::failure(Errc::preflight_rejected,
                                                  "corrupt or unframed upgrade package header");
  }
  SignedPackageManifest m;
  m.schema_version = frame.value().version;
  format::detail::Reader r(frame.value().payload);
  format::Bytes id_raw;
  if (!r.var16(id_raw, kMaximumIdentityBytes) || !r.u16(m.source_version.major) ||
      !r.u16(m.source_version.minor) || !r.u16(m.target_version.major) ||
      !r.u16(m.target_version.minor) || !r.u64(m.advertised_format_features) ||
      !r.u16(m.min_wire_version.major) || !r.u16(m.min_wire_version.minor) ||
      !r.u16(m.max_wire_version.major) || !r.u16(m.max_wire_version.minor) ||
      !r.fixed(m.payload_blake3) || !r.u64(m.payload_size_bytes) ||
      !r.u64(m.min_free_disk_bytes) || !r.fixed(m.signer_key_id) ||
      !r.u64(m.signer_key_epoch) || !r.fixed(m.ed25519_signature) || r.remaining() != 0) {
    return Result<SignedPackageManifest>::failure(Errc::preflight_rejected,
                                                  "truncated or trailing bytes in package manifest");
  }
  m.package_identity.assign(reinterpret_cast<const char*>(id_raw.data()), id_raw.size());
  const auto valid = validate_manifest_unsigned(m);
  if (!valid) {
    return Result<SignedPackageManifest>::failure(valid.error().code, valid.error().detail);
  }
  if (format::detail::all_zero(m.ed25519_signature)) {
    return Result<SignedPackageManifest>::failure(Errc::preflight_rejected,
                                                  "zero Ed25519 signature in package manifest");
  }
  return Result<SignedPackageManifest>::success(std::move(m));
}

std::size_t PackageTrustVerifier::DigestHash::operator()(
    const platform::crypto::Digest256& d) const noexcept {
  std::size_t out = 0;
  std::memcpy(&out, d.data(), sizeof(out));
  return out;
}

platform::ports::Status PackageTrustVerifier::register_release_signer(
    const platform::ports::ScopedKeyDescriptor& descriptor) {
  const auto role_ok = platform::ports::validate_key_role_binding(
      descriptor, platform::ports::KeyRole::developer_ci);
  if (!role_ok) return role_ok;
  std::lock_guard<std::mutex> lock(mutex_);
  if (descriptor.key_epoch < min_key_epoch_) {
    return platform::ports::Status::failure(platform::ports::PortErrc::stale_epoch,
                                            "release signer key epoch below trust floor");
  }
  const auto reg = role_registry_.register_key(descriptor);
  if (!reg) return reg;
  descriptors_[descriptor.key_id] = descriptor;
  return platform::ports::Status::success();
}

platform::ports::Status PackageTrustVerifier::revoke_release_signer(
    const platform::crypto::Digest256& key_id, std::uint64_t new_min_key_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (new_min_key_epoch > min_key_epoch_) min_key_epoch_ = new_min_key_epoch;
  return role_registry_.revoke_key(key_id);
}

void PackageTrustVerifier::set_minimum_key_epoch(std::uint64_t min_epoch) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  if (min_epoch > 0) min_key_epoch_ = min_epoch;
}

std::uint64_t PackageTrustVerifier::minimum_key_epoch() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return min_key_epoch_;
}

Result<SignedPackageManifest> PackageTrustVerifier::verify_bundle(
    std::span<const format::Byte> encoded_manifest,
    std::span<const format::Byte> package_payload_bytes,
    std::optional<Version> expected_source, std::optional<Version> expected_target) const {
  auto decoded = decode_package_manifest(encoded_manifest);
  if (!decoded) return decoded;
  const auto& m = decoded.value();

  if (expected_source && m.source_version != *expected_source) {
    return Result<SignedPackageManifest>::failure(
        Errc::unsupported_source, "bundle source version mismatches cluster version");
  }
  if (expected_target && m.target_version != *expected_target) {
    return Result<SignedPackageManifest>::failure(
        Errc::unsupported_target, "bundle target version mismatches requested target");
  }
  if (package_payload_bytes.size() != m.payload_size_bytes ||
      platform::crypto::blake3_256(package_payload_bytes) != m.payload_blake3) {
    return Result<SignedPackageManifest>::failure(
        Errc::preflight_rejected, "upgrade bundle payload length or BLAKE3 digest mismatch");
  }

  platform::crypto::Ed25519PublicKey pubkey{};
  std::uint64_t registered_epoch = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (m.signer_key_epoch < min_key_epoch_ ||
        !role_registry_.verify_role(m.signer_key_id, platform::ports::KeyRole::developer_ci)) {
      return Result<SignedPackageManifest>::failure(
          Errc::preflight_rejected, "release signer key unknown, stale, revoked, or wrong role");
    }
    const auto it = descriptors_.find(m.signer_key_id);
    if (it == descriptors_.end()) {
      return Result<SignedPackageManifest>::failure(Errc::preflight_rejected,
                                                    "release signer descriptor missing");
    }
    pubkey = it->second.public_key;
    registered_epoch = it->second.key_epoch;
  }
  if (registered_epoch != m.signer_key_epoch) {
    return Result<SignedPackageManifest>::failure(
        Errc::preflight_rejected, "release signer key epoch mismatches registered descriptor");
  }
  const auto digest = package_manifest_signing_digest(m);
  if (!digest ||
      !platform::crypto::ed25519_verify(
          pubkey, std::span<const format::Byte>(digest.value()), m.ed25519_signature)) {
    return Result<SignedPackageManifest>::failure(
        Errc::preflight_rejected, "Ed25519 signature verification failed on upgrade package");
  }
  return decoded;
}

}  // namespace harnessfs::upgrade
