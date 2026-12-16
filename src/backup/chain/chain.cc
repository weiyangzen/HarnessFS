#include <harnessfs/backup/chain/chain.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <set>

namespace harnessfs::backup::chain {
namespace {

constexpr std::array<std::uint8_t, 4> kMagic{'H', 'F', 'C', 'H'};
constexpr std::size_t kMaximumSignerBytes = 255;
constexpr std::size_t kMaximumSignatureBytes = 4096;
constexpr std::size_t kEncodedIdBytes = 49;
constexpr std::size_t kEncodedEntryBytes = 89;

template <std::size_t Size>
bool zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

bool known(inventory::ObjectKind kind) noexcept {
  return inventory::is_known_object_kind(kind);
}

bool valid_id(const LogicalObjectId& id) noexcept {
  return known(id.kind) && !zero(id.object_id) && id.generation != 0;
}

bool valid_entry(const Entry& entry) noexcept {
  return valid_id(entry.logical_id) && !zero(entry.content_digest) &&
         entry.byte_length != 0;
}

bool valid_signer(std::string_view value) noexcept {
  return !value.empty() && value.size() <= kMaximumSignerBytes &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte >= 0x21 && byte <= 0x7e;
         });
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u16(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value >> 8U));
    u8(static_cast<std::uint8_t>(value));
  }
  void u32(std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  template <std::size_t Size>
  void fixed(const std::array<std::uint8_t, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void bytes(std::span<const std::uint8_t> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] Bytes finish() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}
  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u16(std::uint16_t& value) {
    std::uint8_t high = 0;
    std::uint8_t low = 0;
    if (!u8(high) || !u8(low)) return false;
    value = static_cast<std::uint16_t>((high << 8U) | low);
    return true;
  }
  bool u32(std::uint32_t& value) {
    value = 0;
    for (int index = 0; index != 4; ++index) {
      std::uint8_t byte = 0;
      if (!u8(byte)) return false;
      value = (value << 8U) | byte;
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    value = 0;
    for (int index = 0; index != 8; ++index) {
      std::uint8_t byte = 0;
      if (!u8(byte)) return false;
      value = (value << 8U) | byte;
    }
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<std::uint8_t, Size>& value) {
    if (remaining() < Size) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
                value.begin());
    offset_ += Size;
    return true;
  }
  bool bytes(std::size_t size, Bytes& value) {
    if (remaining() < size) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 bytes_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }
  [[nodiscard]] std::size_t offset() const noexcept { return offset_; }

 private:
  std::span<const std::uint8_t> bytes_;
  std::size_t offset_{};
};

void write_id(Writer& writer, const LogicalObjectId& id) {
  writer.u8(static_cast<std::uint8_t>(id.kind));
  writer.fixed(id.object_id);
  writer.u64(id.generation);
  writer.u64(id.extent_index);
}

bool read_id(Reader& reader, LogicalObjectId& id) {
  std::uint8_t kind = 0;
  if (!reader.u8(kind) || !reader.fixed(id.object_id) ||
      !reader.u64(id.generation) || !reader.u64(id.extent_index)) {
    return false;
  }
  id.kind = static_cast<inventory::ObjectKind>(kind);
  return true;
}

void write_entry(Writer& writer, const Entry& entry) {
  write_id(writer, entry.logical_id);
  writer.fixed(entry.content_digest);
  writer.u64(entry.byte_length);
}

bool read_entry(Reader& reader, Entry& entry) {
  return read_id(reader, entry.logical_id) &&
         reader.fixed(entry.content_digest) && reader.u64(entry.byte_length);
}

Result<Bytes> encode_impl(const Manifest& value, bool include_signature) {
  if (const auto error = validate(value, include_signature);
      error != Errc::none) {
    return Result<Bytes>::failure(error);
  }
  Writer writer;
  writer.fixed(kMagic);
  writer.u16(value.version);
  writer.u8(static_cast<std::uint8_t>(value.kind));
  writer.u64(value.ordinal);
  writer.u8(value.parent_manifest ? 1 : 0);
  if (value.parent_manifest) writer.fixed(*value.parent_manifest);
  writer.fixed(value.selected_root);
  writer.fixed(value.inventory_digest);
  writer.fixed(value.cluster_uuid);
  writer.u64(value.namespace_sequence);
  writer.u32(static_cast<std::uint32_t>(value.upserts.size()));
  for (const auto& entry : value.upserts) write_entry(writer, entry);
  writer.u32(static_cast<std::uint32_t>(value.removals.size()));
  for (const auto& id : value.removals) write_id(writer, id);
  writer.u16(static_cast<std::uint16_t>(value.signature.signer_id.size()));
  writer.bytes(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(value.signature.signer_id.data()),
      value.signature.signer_id.size()));
  if (include_signature) {
    writer.u16(static_cast<std::uint16_t>(value.signature.bytes.size()));
    writer.bytes(value.signature.bytes);
  }
  return Result<Bytes>::success(std::move(writer).finish());
}

Result<Bytes> get_verified(const exporter::ObjectSink& source,
                           const Digest256& address) {
  auto loaded = source.get(address);
  if (!loaded) {
    return Result<Bytes>::failure(Errc::missing_object, 0,
                                  std::string(loaded.error().detail));
  }
  if (!loaded.value()) {
    return Result<Bytes>::failure(Errc::missing_object, 0,
                                  inventory::digest_hex(address));
  }
  if (inventory::digest(*loaded.value()) != address) {
    return Result<Bytes>::failure(Errc::object_digest, 0,
                                  inventory::digest_hex(address));
  }
  return Result<Bytes>::success(std::move(*loaded.value()));
}

Result<Manifest> signed_manifest(Manifest value,
                                 const exporter::RootSigner& signer) {
  value.signature.signer_id = std::string(signer.signer_id());
  value.signature.bytes.clear();
  auto canonical = signing_bytes(value);
  if (!canonical) return Result<Manifest>::failure(canonical.error().code);
  auto signature = signer.sign(canonical.value());
  if (!signature || signature.value().empty() ||
      signature.value().size() > kMaximumSignatureBytes) {
    return Result<Manifest>::failure(Errc::invalid_signature);
  }
  value.signature.bytes = std::move(signature).value();
  if (const auto error = validate(value); error != Errc::none) {
    return Result<Manifest>::failure(error);
  }
  return Result<Manifest>::success(std::move(value));
}

Errc validate_snapshot(const Snapshot& snapshot) {
  auto root_bytes = inventory::encode_root(snapshot.root);
  auto inventory_bytes = inventory::encode_inventory(snapshot.inventory);
  if (!root_bytes || !inventory_bytes ||
      inventory::digest(root_bytes.value()) != snapshot.root_digest ||
      inventory::digest(inventory_bytes.value()) !=
          snapshot.root.inventory_digest ||
      snapshot.root.state != snapshot.inventory.state ||
      snapshot.root.parent_root != snapshot.inventory.parent_root) {
    return Errc::invalid_root;
  }
  return Errc::none;
}

}  // namespace

Errc validate(const Manifest& value, bool require_signature) noexcept {
  if (value.version != kManifestVersion) return Errc::unsupported_version;
  if (value.kind != ManifestKind::full &&
      value.kind != ManifestKind::incremental) {
    return Errc::invalid_argument;
  }
  if (zero(value.selected_root) || zero(value.inventory_digest) ||
      zero(value.cluster_uuid) || value.namespace_sequence == 0 ||
      !valid_signer(value.signature.signer_id)) {
    return Errc::invalid_argument;
  }
  if (value.upserts.size() > kMaximumDeltaEntries ||
      value.removals.size() > kMaximumDeltaEntries ||
      value.upserts.size() + value.removals.size() > kMaximumDeltaEntries) {
    return Errc::resource_limit;
  }
  if (value.kind == ManifestKind::full) {
    if (value.ordinal != 0 || value.parent_manifest ||
        !value.removals.empty() || value.upserts.empty()) {
      return Errc::ordering;
    }
  } else if (value.ordinal == 0 || !value.parent_manifest) {
    return Errc::ordering;
  } else if (value.upserts.empty() && value.removals.empty()) {
    return Errc::empty_incremental;
  }
  if (value.parent_manifest && zero(*value.parent_manifest)) {
    return Errc::invalid_argument;
  }
  for (std::size_t index = 0; index != value.upserts.size(); ++index) {
    if (!valid_entry(value.upserts[index])) return Errc::invalid_argument;
    if (index != 0 &&
        !(value.upserts[index - 1].logical_id <
          value.upserts[index].logical_id)) {
      return Errc::noncanonical;
    }
  }
  for (std::size_t index = 0; index != value.removals.size(); ++index) {
    if (!valid_id(value.removals[index])) return Errc::invalid_argument;
    if (index != 0 && !(value.removals[index - 1] < value.removals[index])) {
      return Errc::noncanonical;
    }
    const auto overlap = std::lower_bound(
        value.upserts.begin(), value.upserts.end(), value.removals[index],
        [](const Entry& entry, const LogicalObjectId& id) {
          return entry.logical_id < id;
        });
    if (overlap != value.upserts.end() &&
        overlap->logical_id == value.removals[index]) {
      return Errc::substitution;
    }
  }
  if (require_signature &&
      (value.signature.bytes.empty() ||
       value.signature.bytes.size() > kMaximumSignatureBytes)) {
    return Errc::invalid_signature;
  }
  return Errc::none;
}

Result<Bytes> signing_bytes(const Manifest& value) {
  return encode_impl(value, false);
}

Result<Bytes> encode(const Manifest& value) {
  return encode_impl(value, true);
}

Result<Manifest> decode(std::span<const std::uint8_t> bytes) {
  Reader reader(bytes);
  std::array<std::uint8_t, 4> magic{};
  Manifest value;
  std::uint8_t kind = 0;
  std::uint8_t has_parent = 0;
  std::uint32_t upserts = 0;
  std::uint32_t removals = 0;
  std::uint16_t signer_size = 0;
  std::uint16_t signature_size = 0;
  if (!reader.fixed(magic) || magic != kMagic ||
      !reader.u16(value.version)) {
    return Result<Manifest>::failure(Errc::malformed, reader.offset());
  }
  if (value.version != kManifestVersion) {
    return Result<Manifest>::failure(Errc::unsupported_version, 4);
  }
  if (!reader.u8(kind) || !reader.u64(value.ordinal) ||
      !reader.u8(has_parent) || has_parent > 1) {
    return Result<Manifest>::failure(Errc::malformed, reader.offset());
  }
  value.kind = static_cast<ManifestKind>(kind);
  if (has_parent) {
    value.parent_manifest.emplace();
    if (!reader.fixed(*value.parent_manifest)) {
      return Result<Manifest>::failure(Errc::malformed, reader.offset());
    }
  }
  if (!reader.fixed(value.selected_root) ||
      !reader.fixed(value.inventory_digest) ||
      !reader.fixed(value.cluster_uuid) ||
      !reader.u64(value.namespace_sequence) || !reader.u32(upserts) ||
      upserts > kMaximumDeltaEntries ||
      upserts > reader.remaining() / kEncodedEntryBytes) {
    return Result<Manifest>::failure(Errc::malformed, reader.offset());
  }
  value.upserts.resize(upserts);
  for (auto& entry : value.upserts) {
    if (!read_entry(reader, entry)) {
      return Result<Manifest>::failure(Errc::malformed, reader.offset());
    }
  }
  if (!reader.u32(removals) || removals > kMaximumDeltaEntries ||
      removals > reader.remaining() / kEncodedIdBytes ||
      static_cast<std::size_t>(upserts) + removals > kMaximumDeltaEntries) {
    return Result<Manifest>::failure(Errc::malformed, reader.offset());
  }
  value.removals.resize(removals);
  for (auto& id : value.removals) {
    if (!read_id(reader, id)) {
      return Result<Manifest>::failure(Errc::malformed, reader.offset());
    }
  }
  Bytes signer;
  if (!reader.u16(signer_size) || !reader.bytes(signer_size, signer) ||
      !reader.u16(signature_size) || signature_size > kMaximumSignatureBytes ||
      !reader.bytes(signature_size, value.signature.bytes) ||
      reader.remaining() != 0) {
    return Result<Manifest>::failure(Errc::malformed, reader.offset());
  }
  value.signature.signer_id.assign(signer.begin(), signer.end());
  if (const auto error = validate(value); error != Errc::none) {
    return Result<Manifest>::failure(error);
  }
  auto canonical = encode(value);
  if (!canonical || canonical.value().size() != bytes.size() ||
      !std::equal(canonical.value().begin(), canonical.value().end(),
                  bytes.begin())) {
    return Result<Manifest>::failure(Errc::noncanonical);
  }
  return Result<Manifest>::success(std::move(value));
}

Digest256 digest(std::span<const std::uint8_t> bytes) noexcept {
  return inventory::digest(bytes);
}

Result<Snapshot> load_snapshot(const exporter::ObjectSink& source,
                               const Digest256& selected_root,
                               const exporter::RootVerifier& verifier) {
  auto root_bytes = get_verified(source, selected_root);
  if (!root_bytes) return Result<Snapshot>::failure(root_bytes.error().code);
  auto root = inventory::decode_root(root_bytes.value());
  if (!root) return Result<Snapshot>::failure(Errc::invalid_root);
  auto canonical = inventory::root_signing_bytes(root.value());
  if (!canonical ||
      !verifier.verify(root.value().signature.signer_id, canonical.value(),
                       root.value().signature.bytes)) {
    return Result<Snapshot>::failure(Errc::invalid_signature);
  }
  auto inventory_bytes = get_verified(source, root.value().inventory_digest);
  if (!inventory_bytes) {
    return Result<Snapshot>::failure(inventory_bytes.error().code);
  }
  auto document = inventory::decode_inventory(inventory_bytes.value());
  if (!document || document.value().state != root.value().state ||
      document.value().parent_root != root.value().parent_root) {
    return Result<Snapshot>::failure(Errc::invalid_root);
  }
  std::map<Digest256, Bytes> payloads;
  for (std::size_t index = 0; index != document.value().entries.size();
       ++index) {
    auto object =
        get_verified(source, document.value().entries[index].content_digest);
    if (!object || object.value().size() !=
                       document.value().entries[index].byte_length) {
      return Result<Snapshot>::failure(
          object ? Errc::incomplete : object.error().code, index);
    }
    payloads.emplace(document.value().entries[index].content_digest,
                     std::move(object).value());
  }
  auto dag_ok = exporter::verify_structural_dag(
      document.value().state, document.value().entries,
      [&](const Digest256& d) -> exporter::Result<Bytes> {
        const auto it = payloads.find(d);
        if (it == payloads.end()) {
          return exporter::Result<Bytes>::failure(
              exporter::Errc::missing_object);
        }
        return exporter::Result<Bytes>::success(it->second);
      });
  if (!dag_ok) {
    return Result<Snapshot>::failure(Errc::invalid_root, 0,
                                     dag_ok.error().detail);
  }
  return Result<Snapshot>::success(
      {selected_root, std::move(root).value(), std::move(document).value()});
}

Result<Manifest> make_full(const Snapshot& snapshot,
                           const exporter::RootSigner& signer) {
  if (const auto error = validate_snapshot(snapshot); error != Errc::none) {
    return Result<Manifest>::failure(error);
  }
  if (snapshot.root.parent_root ||
      snapshot.inventory.parent_root ||
      snapshot.inventory.state != snapshot.root.state) {
    return Result<Manifest>::failure(Errc::parent_mismatch);
  }
  auto encoded_inventory = inventory::encode_inventory(snapshot.inventory);
  if (!encoded_inventory ||
      inventory::digest(encoded_inventory.value()) !=
          snapshot.root.inventory_digest) {
    return Result<Manifest>::failure(Errc::invalid_root);
  }
  Manifest value;
  value.selected_root = snapshot.root_digest;
  value.inventory_digest = snapshot.root.inventory_digest;
  value.cluster_uuid = snapshot.root.state.cluster_uuid;
  value.namespace_sequence =
      snapshot.root.state.boundary.namespace_sequence;
  value.upserts = snapshot.inventory.entries;
  return signed_manifest(std::move(value), signer);
}

Result<Manifest> make_incremental(const Manifest& parent_manifest,
                                  const Snapshot& parent_snapshot,
                                  const Snapshot& next_snapshot,
                                  const exporter::RootSigner& signer) {
  if (const auto error = validate_snapshot(parent_snapshot);
      error != Errc::none) {
    return Result<Manifest>::failure(error);
  }
  if (const auto error = validate_snapshot(next_snapshot);
      error != Errc::none) {
    return Result<Manifest>::failure(error);
  }
  auto parent_bytes = encode(parent_manifest);
  if (!parent_bytes ||
      parent_manifest.selected_root != parent_snapshot.root_digest ||
      parent_manifest.inventory_digest !=
          parent_snapshot.root.inventory_digest ||
      parent_manifest.cluster_uuid != parent_snapshot.root.state.cluster_uuid ||
      parent_manifest.namespace_sequence !=
          parent_snapshot.root.state.boundary.namespace_sequence) {
    return Result<Manifest>::failure(Errc::parent_mismatch);
  }
  if (next_snapshot.root.parent_root != parent_snapshot.root_digest ||
      next_snapshot.inventory.parent_root != parent_snapshot.root_digest) {
    return Result<Manifest>::failure(Errc::fork);
  }
  if (parent_snapshot.root.state.cluster_uuid !=
          next_snapshot.root.state.cluster_uuid ||
      parent_manifest.cluster_uuid != next_snapshot.root.state.cluster_uuid) {
    return Result<Manifest>::failure(Errc::wrong_cluster);
  }
  if (next_snapshot.root.state.boundary.namespace_sequence <=
      parent_snapshot.root.state.boundary.namespace_sequence) {
    return Result<Manifest>::failure(Errc::rollback);
  }
  auto encoded_inventory = inventory::encode_inventory(next_snapshot.inventory);
  if (!encoded_inventory ||
      inventory::digest(encoded_inventory.value()) !=
          next_snapshot.root.inventory_digest) {
    return Result<Manifest>::failure(Errc::invalid_root);
  }
  Manifest value;
  value.kind = ManifestKind::incremental;
  value.ordinal = parent_manifest.ordinal + 1;
  if (value.ordinal == 0) return Result<Manifest>::failure(Errc::resource_limit);
  value.parent_manifest = digest(parent_bytes.value());
  value.selected_root = next_snapshot.root_digest;
  value.inventory_digest = next_snapshot.root.inventory_digest;
  value.cluster_uuid = next_snapshot.root.state.cluster_uuid;
  value.namespace_sequence =
      next_snapshot.root.state.boundary.namespace_sequence;

  const auto& before = parent_snapshot.inventory.entries;
  const auto& after = next_snapshot.inventory.entries;
  std::size_t left = 0;
  std::size_t right = 0;
  while (left != before.size() || right != after.size()) {
    if (left == before.size() ||
        (right != after.size() &&
         after[right].logical_id < before[left].logical_id)) {
      value.upserts.push_back(after[right++]);
    } else if (right == after.size() ||
               before[left].logical_id < after[right].logical_id) {
      value.removals.push_back(before[left++].logical_id);
    } else {
      if (before[left] != after[right]) {
        return Result<Manifest>::failure(Errc::substitution, left);
      }
      ++left;
      ++right;
    }
  }
  if (value.upserts.empty() && value.removals.empty()) {
    return Result<Manifest>::failure(Errc::empty_incremental);
  }
  return signed_manifest(std::move(value), signer);
}

}  // namespace harnessfs::backup::chain
