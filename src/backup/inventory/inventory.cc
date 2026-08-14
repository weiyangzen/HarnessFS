#include <harnessfs/backup/inventory/inventory.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <limits>

namespace harnessfs::backup::inventory {
namespace {

constexpr std::array<Byte, 4> kInventoryMagic{'H', 'F', 'B', 'I'};
constexpr std::array<Byte, 4> kRootMagic{'H', 'F', 'B', 'R'};
constexpr std::size_t kMaximumTextBytes = 4096;
constexpr std::size_t kMaximumSignatureBytes = 64U * 1024U;

template <std::size_t Size>
bool zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

bool known(ObjectKind kind) noexcept {
  return kind >= ObjectKind::metadata_checkpoint &&
         kind <= ObjectKind::content;
}

bool valid_text(std::string_view text) noexcept {
  return !text.empty() && text.size() <= kMaximumTextBytes &&
         std::find(text.begin(), text.end(), '\0') == text.end();
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u16(std::uint16_t value) {
    u8(static_cast<Byte>(value));
    u8(static_cast<Byte>(value >> 8U));
  }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      u8(static_cast<Byte>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      u8(static_cast<Byte>(value >> shift));
    }
  }
  template <std::size_t Size>
  void fixed(const std::array<Byte, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void raw(std::span<const Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void bytes(std::span<const Byte> value) {
    u32(static_cast<std::uint32_t>(value.size()));
    raw(value);
  }
  void string(std::string_view value) {
    bytes(std::span<const Byte>(
        reinterpret_cast<const Byte*>(value.data()), value.size()));
  }
  [[nodiscard]] Bytes finish() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const Byte> bytes) : bytes_(bytes) {}
  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u16(std::uint16_t& value) {
    if (remaining() < 2) return false;
    value = static_cast<std::uint16_t>(bytes_[offset_]) |
            static_cast<std::uint16_t>(bytes_[offset_ + 1]) << 8U;
    offset_ += 2;
    return true;
  }
  bool u32(std::uint32_t& value) {
    if (remaining() < 4) return false;
    value = 0;
    for (unsigned shift = 0; shift != 32; shift += 8) {
      value |= static_cast<std::uint32_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    if (remaining() < 8) return false;
    value = 0;
    for (unsigned shift = 0; shift != 64; shift += 8) {
      value |= static_cast<std::uint64_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<Byte, Size>& value) {
    if (remaining() < Size) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
                value.begin());
    offset_ += Size;
    return true;
  }
  bool bytes(Bytes& value, std::size_t maximum) {
    std::uint32_t size = 0;
    if (!u32(size) || size > maximum || remaining() < size) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 bytes_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return true;
  }
  bool string(std::string& value, std::size_t maximum) {
    Bytes bytes_value;
    if (!bytes(bytes_value, maximum)) return false;
    value.assign(reinterpret_cast<const char*>(bytes_value.data()),
                 bytes_value.size());
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }
  [[nodiscard]] std::size_t offset() const noexcept { return offset_; }

 private:
  std::span<const Byte> bytes_;
  std::size_t offset_{};
};

void write_boundary(Writer& writer, const RecoveryBoundary& value) {
  writer.u64(value.namespace_sequence);
  writer.u64(value.checkpoint_index);
  writer.u64(value.checkpoint_term);
  writer.u64(value.membership_epoch);
  writer.u64(value.raft_tail_first);
  writer.u64(value.raft_tail_last);
}

bool read_boundary(Reader& reader, RecoveryBoundary& value) {
  return reader.u64(value.namespace_sequence) &&
         reader.u64(value.checkpoint_index) &&
         reader.u64(value.checkpoint_term) &&
         reader.u64(value.membership_epoch) &&
         reader.u64(value.raft_tail_first) &&
         reader.u64(value.raft_tail_last);
}

void write_state(Writer& writer, const BoundState& state) {
  writer.fixed(state.cluster_uuid);
  write_boundary(writer, state.boundary);
  writer.u32(static_cast<std::uint32_t>(state.format_features.size()));
  for (const auto& feature : state.format_features) writer.string(feature);
  writer.bytes(state.policy_catalog);
  writer.bytes(state.identities);
}

bool read_state(Reader& reader, BoundState& state) {
  std::uint32_t feature_count = 0;
  if (!reader.fixed(state.cluster_uuid) ||
      !read_boundary(reader, state.boundary) ||
      !reader.u32(feature_count) || feature_count > 65'536) {
    return false;
  }
  state.format_features.reserve(feature_count);
  for (std::uint32_t index = 0; index != feature_count; ++index) {
    std::string feature;
    if (!reader.string(feature, kMaximumTextBytes)) return false;
    state.format_features.push_back(std::move(feature));
  }
  return reader.bytes(state.policy_catalog, kMaximumStateBytes) &&
         reader.bytes(state.identities, kMaximumStateBytes);
}

void write_parent(Writer& writer, const std::optional<Digest256>& parent) {
  writer.u8(parent ? 1 : 0);
  if (parent) writer.fixed(*parent);
}

bool read_parent(Reader& reader, std::optional<Digest256>& parent) {
  std::uint8_t present = 0;
  if (!reader.u8(present) || present > 1) return false;
  if (present != 0) {
    Digest256 value{};
    if (!reader.fixed(value)) return false;
    parent = value;
  }
  return true;
}

void write_root_prefix(Writer& writer, const BackupRoot& root) {
  writer.fixed(kRootMagic);
  writer.u16(root.version);
  write_state(writer, root.state);
  write_parent(writer, root.parent_root);
  writer.fixed(root.inventory_digest);
  writer.string(root.signature.signer_id);
}

}  // namespace

Errc validate_boundary(const RecoveryBoundary& value) noexcept {
  if (value.namespace_sequence == 0 || value.checkpoint_index == 0 ||
      value.checkpoint_term == 0 || value.membership_epoch == 0 ||
      value.checkpoint_index > value.namespace_sequence) {
    return Errc::invalid_boundary;
  }
  if (value.checkpoint_index == value.namespace_sequence) {
    return value.raft_tail_first == 0 && value.raft_tail_last == 0
               ? Errc::none
               : Errc::invalid_boundary;
  }
  return value.raft_tail_first == value.checkpoint_index + 1 &&
                 value.raft_tail_last == value.namespace_sequence
             ? Errc::none
             : Errc::invalid_boundary;
}

Errc validate_state(const BoundState& state) noexcept {
  if (zero(state.cluster_uuid) ||
      validate_boundary(state.boundary) != Errc::none ||
      state.format_features.empty() || state.policy_catalog.empty() ||
      state.identities.empty() ||
      state.format_features.size() > 65'536 ||
      state.policy_catalog.size() > kMaximumStateBytes ||
      state.identities.size() > kMaximumStateBytes) {
    return validate_boundary(state.boundary) != Errc::none
               ? Errc::invalid_boundary
               : Errc::invalid_argument;
  }
  for (std::size_t index = 0; index != state.format_features.size(); ++index) {
    if (!valid_text(state.format_features[index]) ||
        (index != 0 &&
         state.format_features[index - 1] >= state.format_features[index])) {
      return Errc::noncanonical;
    }
  }
  return Errc::none;
}

Errc validate_inventory(const Inventory& value) noexcept {
  if (value.version != kInventoryVersion) return Errc::unsupported_version;
  if (const auto error = validate_state(value.state); error != Errc::none) {
    return error;
  }
  if (value.parent_root && zero(*value.parent_root)) {
    return Errc::invalid_argument;
  }
  if (value.entries.empty()) return Errc::empty_inventory;
  if (value.entries.size() > kMaximumInventoryEntries) {
    return Errc::resource_limit;
  }
  std::size_t checkpoints = 0;
  std::size_t tails = 0;
  std::size_t namespace_objects = 0;
  for (std::size_t index = 0; index != value.entries.size(); ++index) {
    const auto& entry = value.entries[index];
    if (!known(entry.logical_id.kind) || zero(entry.logical_id.object_id) ||
        entry.logical_id.generation == 0 || zero(entry.content_digest) ||
        entry.byte_length == 0) {
      return Errc::invalid_argument;
    }
    if (index != 0) {
      if (entry.logical_id == value.entries[index - 1].logical_id) {
        return Errc::duplicate_object;
      }
      if (entry.logical_id < value.entries[index - 1].logical_id) {
        return Errc::noncanonical;
      }
    }
    if (entry.logical_id.kind == ObjectKind::metadata_checkpoint) {
      ++checkpoints;
      if (entry.logical_id.generation !=
              value.state.boundary.checkpoint_index ||
          entry.logical_id.extent_index !=
              value.state.boundary.checkpoint_term) {
        return Errc::invalid_boundary;
      }
    } else if (entry.logical_id.kind == ObjectKind::raft_tail) {
      ++tails;
      if (entry.logical_id.generation !=
              value.state.boundary.raft_tail_first ||
          entry.logical_id.extent_index !=
              value.state.boundary.raft_tail_last) {
        return Errc::invalid_boundary;
      }
    } else if (entry.logical_id.kind == ObjectKind::namespace_metadata) {
      ++namespace_objects;
    }
  }
  const bool expects_tail = value.state.boundary.raft_tail_first != 0;
  if (checkpoints != 1 || tails != (expects_tail ? 1U : 0U) ||
      namespace_objects == 0) {
    return Errc::invalid_boundary;
  }
  return Errc::none;
}

Errc validate_root(const BackupRoot& value) noexcept {
  if (value.version != kRootVersion) return Errc::unsupported_version;
  if (const auto error = validate_state(value.state); error != Errc::none) {
    return error;
  }
  if ((value.parent_root && zero(*value.parent_root)) ||
      zero(value.inventory_digest) ||
      !valid_text(value.signature.signer_id) ||
      value.signature.bytes.empty() ||
      value.signature.bytes.size() > kMaximumSignatureBytes) {
    return Errc::invalid_argument;
  }
  return Errc::none;
}

Result<Bytes> encode_inventory(const Inventory& value) {
  if (const auto error = validate_inventory(value); error != Errc::none) {
    return Result<Bytes>::failure(error);
  }
  Writer writer;
  writer.fixed(kInventoryMagic);
  writer.u16(value.version);
  write_state(writer, value.state);
  write_parent(writer, value.parent_root);
  writer.u32(static_cast<std::uint32_t>(value.entries.size()));
  for (const auto& entry : value.entries) {
    writer.u8(static_cast<std::uint8_t>(entry.logical_id.kind));
    writer.fixed(entry.logical_id.object_id);
    writer.u64(entry.logical_id.generation);
    writer.u64(entry.logical_id.extent_index);
    writer.fixed(entry.content_digest);
    writer.u64(entry.byte_length);
  }
  return Result<Bytes>::success(std::move(writer).finish());
}

Result<Inventory> decode_inventory(std::span<const Byte> bytes) {
  Reader reader(bytes);
  std::array<Byte, 4> magic{};
  Inventory value;
  std::uint32_t entry_count = 0;
  if (!reader.fixed(magic) || magic != kInventoryMagic ||
      !reader.u16(value.version)) {
    return Result<Inventory>::failure(Errc::malformed, reader.offset());
  }
  if (value.version != kInventoryVersion) {
    return Result<Inventory>::failure(Errc::unsupported_version, 4,
                                      value.version);
  }
  if (!read_state(reader, value.state) ||
      !read_parent(reader, value.parent_root) || !reader.u32(entry_count) ||
      entry_count > kMaximumInventoryEntries) {
    return Result<Inventory>::failure(Errc::malformed, reader.offset());
  }
  value.entries.reserve(entry_count);
  for (std::uint32_t index = 0; index != entry_count; ++index) {
    Entry entry;
    std::uint8_t kind = 0;
    if (!reader.u8(kind) ||
        !reader.fixed(entry.logical_id.object_id) ||
        !reader.u64(entry.logical_id.generation) ||
        !reader.u64(entry.logical_id.extent_index) ||
        !reader.fixed(entry.content_digest) ||
        !reader.u64(entry.byte_length)) {
      return Result<Inventory>::failure(Errc::malformed, reader.offset());
    }
    entry.logical_id.kind = static_cast<ObjectKind>(kind);
    value.entries.push_back(entry);
  }
  if (reader.remaining() != 0) {
    return Result<Inventory>::failure(Errc::noncanonical, reader.offset());
  }
  if (const auto error = validate_inventory(value); error != Errc::none) {
    return Result<Inventory>::failure(error);
  }
  return Result<Inventory>::success(std::move(value));
}

Result<Bytes> root_signing_bytes(const BackupRoot& value) {
  BackupRoot structural = value;
  structural.signature.bytes = {1};
  if (const auto error = validate_root(structural); error != Errc::none) {
    return Result<Bytes>::failure(error);
  }
  Writer writer;
  write_root_prefix(writer, value);
  return Result<Bytes>::success(std::move(writer).finish());
}

Result<Bytes> encode_root(const BackupRoot& value) {
  if (const auto error = validate_root(value); error != Errc::none) {
    return Result<Bytes>::failure(error);
  }
  Writer writer;
  write_root_prefix(writer, value);
  writer.bytes(value.signature.bytes);
  return Result<Bytes>::success(std::move(writer).finish());
}

Result<BackupRoot> decode_root(std::span<const Byte> bytes) {
  Reader reader(bytes);
  std::array<Byte, 4> magic{};
  BackupRoot value;
  if (!reader.fixed(magic) || magic != kRootMagic ||
      !reader.u16(value.version)) {
    return Result<BackupRoot>::failure(Errc::malformed, reader.offset());
  }
  if (value.version != kRootVersion) {
    return Result<BackupRoot>::failure(Errc::unsupported_version, 4,
                                       value.version);
  }
  if (!read_state(reader, value.state) ||
      !read_parent(reader, value.parent_root) ||
      !reader.fixed(value.inventory_digest) ||
      !reader.string(value.signature.signer_id, kMaximumTextBytes) ||
      !reader.bytes(value.signature.bytes, kMaximumSignatureBytes) ||
      reader.remaining() != 0) {
    return Result<BackupRoot>::failure(Errc::malformed, reader.offset());
  }
  if (const auto error = validate_root(value); error != Errc::none) {
    return Result<BackupRoot>::failure(error);
  }
  return Result<BackupRoot>::success(std::move(value));
}

Digest256 digest(std::span<const Byte> bytes) noexcept {
  return manifest::blake3_256(bytes);
}

std::string digest_hex(const Digest256& value) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string result(64, '0');
  for (std::size_t index = 0; index != value.size(); ++index) {
    result[index * 2] = alphabet[value[index] >> 4U];
    result[index * 2 + 1] = alphabet[value[index] & 0x0fU];
  }
  return result;
}

Result<Digest256> parse_digest(std::string_view text) {
  if (text.size() != 64) {
    return Result<Digest256>::failure(Errc::invalid_argument);
  }
  auto nibble = [](char value) -> int {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    return -1;
  };
  Digest256 result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    const int high = nibble(text[index * 2]);
    const int low = nibble(text[index * 2 + 1]);
    if (high < 0 || low < 0) {
      return Result<Digest256>::failure(Errc::invalid_argument, index * 2);
    }
    result[index] = static_cast<Byte>((high << 4) | low);
  }
  return Result<Digest256>::success(result);
}

}  // namespace harnessfs::backup::inventory
