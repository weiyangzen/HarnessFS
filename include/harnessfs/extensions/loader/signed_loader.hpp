#pragma once

#include <harnessfs/extensions/loader/plugin_abi_v2.h>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::extensions::loader {

inline constexpr std::array<std::uint8_t, 8> kSignatureMagicV2{'H','F','S','E','X','T','2','\0'};
inline constexpr std::string_view kSignaturePreimageDomainV2{"HFS-EXT-PLUGIN-SIG-v2\0", 22};
inline constexpr std::size_t kSignatureFileSizeV2 = 160;
inline constexpr std::size_t kMaximumPluginBytesV2 = 64ULL * 1024ULL * 1024ULL;

enum class LoadErrc : std::uint8_t {
  none = 0, invalid_argument, io_error, symlink_rejected, invalid_signature,
  tampered_payload, untrusted_key, dlopen_failed, missing_symbol, incompatible_abi,
};

struct LoadError { LoadErrc code{LoadErrc::none}; std::string detail; };

class LoadedPlugin final {
 public:
  LoadedPlugin() = default;
  ~LoadedPlugin();
  LoadedPlugin(const LoadedPlugin&) = delete;
  LoadedPlugin& operator=(const LoadedPlugin&) = delete;
  LoadedPlugin(LoadedPlugin&& other) noexcept;
  LoadedPlugin& operator=(LoadedPlugin&& other) noexcept;

  [[nodiscard]] const hfs_extension_plugin_manifest_v2& manifest() const noexcept { return manifest_; }
  template <class Descriptor>
  [[nodiscard]] const Descriptor* descriptor_as() const noexcept {
    return static_cast<const Descriptor*>(manifest_.descriptor);
  }
  [[nodiscard]] std::uint64_t key_epoch() const noexcept { return key_epoch_; }

 private:
  friend class PluginLoader;
  LoadedPlugin(void* h, hfs_extension_plugin_manifest_v2 m, std::uint64_t e) noexcept
      : dl_handle_(h), manifest_(m), key_epoch_(e) {}
  void reset() noexcept;
  void* dl_handle_{nullptr};
  hfs_extension_plugin_manifest_v2 manifest_{};
  std::uint64_t key_epoch_{};
};

class LoadResult final {
 public:
  [[nodiscard]] static LoadResult success(LoadedPlugin p) { LoadResult r; r.plugin_.emplace(std::move(p)); return r; }
  [[nodiscard]] static LoadResult failure(LoadErrc c, std::string d) { LoadResult r; r.error_ = {c, std::move(d)}; return r; }
  [[nodiscard]] explicit operator bool() const noexcept { return plugin_.has_value(); }
  [[nodiscard]] LoadedPlugin& value() & { return *plugin_; }
  [[nodiscard]] const LoadedPlugin& value() const& { return *plugin_; }
  [[nodiscard]] LoadedPlugin&& value() && { return std::move(*plugin_); }
  [[nodiscard]] const LoadError& error() const noexcept { return error_; }
 private:
  std::optional<LoadedPlugin> plugin_;
  LoadError error_;
};

class PluginLoader final {
 public:
  [[nodiscard]] static LoadResult load(
      std::string_view so_path, std::string_view sig_path,
      const platform::crypto::Ed25519PublicKey& trusted_public_key,
      hfs_extension_kind_v2 expected_kind, std::uint32_t expected_descriptor_size,
      std::uint32_t expected_descriptor_abi_version) noexcept;
};

[[nodiscard]] std::optional<std::vector<std::uint8_t>> encode_detached_signature_v2(
    std::uint64_t key_epoch, const platform::crypto::Ed25519KeyPair& signer,
    std::span<const std::uint8_t> plugin_bytes) noexcept;

}  // namespace harnessfs::extensions::loader
