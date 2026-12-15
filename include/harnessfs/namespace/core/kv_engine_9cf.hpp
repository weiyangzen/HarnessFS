#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_core {

using KvBytes = std::vector<std::byte>;

enum class CfId : std::uint8_t {
  cf_inodes = 0,
  cf_dentries = 1,
  cf_overlays = 2,
  cf_versions_hot = 3,
  cf_version_refs = 4,
  cf_open_pins = 5,
  cf_snapshots = 6,
  cf_quota_ledger = 7,
  cf_cluster_security = 8,
};

inline constexpr std::size_t kColumnFamilyCount = 9;
inline constexpr std::uint8_t kWave6VersionRefsTagMin = 0x40;
inline constexpr std::uint8_t kWave6VersionRefsTagMax = 0x48;

[[nodiscard]] constexpr std::string_view cf_name(CfId cf) noexcept {
  switch (cf) {
    case CfId::cf_inodes:
      return "cf_inodes";
    case CfId::cf_dentries:
      return "cf_dentries";
    case CfId::cf_overlays:
      return "cf_overlays";
    case CfId::cf_versions_hot:
      return "cf_versions_hot";
    case CfId::cf_version_refs:
      return "cf_version_refs";
    case CfId::cf_open_pins:
      return "cf_open_pins";
    case CfId::cf_snapshots:
      return "cf_snapshots";
    case CfId::cf_quota_ledger:
      return "cf_quota_ledger";
    case CfId::cf_cluster_security:
      return "cf_cluster_security";
  }
  return "unknown";
}

[[nodiscard]] inline constexpr bool is_valid_cf(CfId cf) noexcept {
  return static_cast<std::size_t>(cf) < kColumnFamilyCount;
}

struct KvBatchOp {
  CfId cf{CfId::cf_inodes};
  bool is_delete{false};
  KvBytes key{};
  KvBytes value{};
};

class KvWriteBatch {
 public:
  void put(CfId cf, std::span<const std::byte> key,
           std::span<const std::byte> value);
  void del(CfId cf, std::span<const std::byte> key);
  void clear() noexcept { ops_.clear(); }
  [[nodiscard]] bool empty() const noexcept { return ops_.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return ops_.size(); }
  [[nodiscard]] const std::vector<KvBatchOp>& ops() const noexcept {
    return ops_;
  }

 private:
  std::vector<KvBatchOp> ops_{};
};

class KvReader {
 public:
  using ScanVisitor = std::function<bool(std::span<const std::byte> key,
                                         std::span<const std::byte> value)>;

  virtual ~KvReader() = default;

  [[nodiscard]] virtual platform::ports::Result<std::optional<KvBytes>> get(
      CfId cf, std::span<const std::byte> key) const = 0;

  [[nodiscard]] virtual platform::ports::Status scan_prefix(
      CfId cf, std::span<const std::byte> prefix,
      const ScanVisitor& visitor) const = 0;
};

struct KvEngineStats {
  std::uint64_t write_batches_committed{0};
  std::uint64_t read_ops{0};
  std::uint64_t wal_bytes{0};
  std::uint64_t checkpoints_completed{0};
  bool is_rocksdb{false};
};

struct KvEngineOptions {
  std::uint64_t wal_checkpoint_threshold_bytes{16ULL * 1024ULL * 1024ULL};
  bool sync_on_write{false};
};

class KvEngine9Cf : public KvReader {
 public:
  ~KvEngine9Cf() override = default;

  [[nodiscard]] static platform::ports::Result<std::shared_ptr<KvEngine9Cf>>
  open_durable(const std::filesystem::path& dir,
               KvEngineOptions options = {});

  [[nodiscard]] static std::shared_ptr<KvEngine9Cf> open_in_memory();

  [[nodiscard]] virtual platform::ports::Status write_batch(
      const KvWriteBatch& batch, bool sync = false) = 0;

  [[nodiscard]] virtual platform::ports::Status checkpoint() = 0;

  [[nodiscard]] virtual platform::ports::Result<KvBytes>
  create_snapshot_image() const = 0;

  [[nodiscard]] virtual platform::ports::Status restore_snapshot_image(
      std::span<const std::byte> image) = 0;

  [[nodiscard]] virtual KvEngineStats stats() const noexcept = 0;
};

namespace kv_codec {

inline void append_u8(KvBytes& out, std::uint8_t v) { out.push_back(static_cast<std::byte>(v)); }
inline void append_be32(KvBytes& out, std::uint32_t v) {
  for (int sh = 24; sh >= 0; sh -= 8) out.push_back(static_cast<std::byte>((v >> sh) & 0xffU));
}
inline void append_be64(KvBytes& out, std::uint64_t v) {
  for (int sh = 56; sh >= 0; sh -= 8) out.push_back(static_cast<std::byte>((v >> sh) & 0xffULL));
}
inline void append_le32(KvBytes& out, std::uint32_t v) {
  for (int sh = 0; sh < 32; sh += 8) out.push_back(static_cast<std::byte>((v >> sh) & 0xffU));
}
inline void append_le64(KvBytes& out, std::uint64_t v) {
  for (int sh = 0; sh < 64; sh += 8) out.push_back(static_cast<std::byte>((v >> sh) & 0xffULL));
}
inline void append_raw(KvBytes& out, std::span<const std::byte> s) { out.insert(out.end(), s.begin(), s.end()); }
inline void append_raw(KvBytes& out, std::span<const std::uint8_t> s) {
  for (std::uint8_t b : s) out.push_back(static_cast<std::byte>(b));
}
inline void append_str(KvBytes& out, std::string_view sv) {
  for (char c : sv) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
}
[[nodiscard]] inline bool read_u8(std::span<const std::byte> in, std::size_t& off, std::uint8_t& out) noexcept {
  if (off >= in.size()) return false;
  out = std::to_integer<std::uint8_t>(in[off++]);
  return true;
}
[[nodiscard]] inline bool read_le32(std::span<const std::byte> in, std::size_t& off, std::uint32_t& out) noexcept {
  if (in.size() - off < 4) return false;
  out = 0;
  for (int sh = 0; sh < 32; sh += 8) out |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[off++])) << sh;
  return true;
}
[[nodiscard]] inline bool read_le64(std::span<const std::byte> in, std::size_t& off, std::uint64_t& out) noexcept {
  if (in.size() - off < 8) return false;
  out = 0;
  for (int sh = 0; sh < 64; sh += 8) out |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(in[off++])) << sh;
  return true;
}
[[nodiscard]] inline bool read_be64(std::span<const std::byte> in, std::size_t& off, std::uint64_t& out) noexcept {
  if (in.size() - off < 8) return false;
  out = 0;
  for (int i = 0; i < 8; ++i) out = (out << 8U) | static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(in[off++]));
  return true;
}

[[nodiscard]] platform::ports::Result<KvBytes> encode_9cf_snapshot(const KvReader& reader);
[[nodiscard]] platform::ports::Status decode_9cf_snapshot(
    std::span<const std::byte> image,
    const std::function<void(CfId, KvBytes&&, KvBytes&&)>& sink);

}  // namespace kv_codec

}  // namespace harnessfs::namespace_core
