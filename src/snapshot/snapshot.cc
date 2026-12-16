#include <harnessfs/snapshot/snapshot.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <utility>

namespace harnessfs::snapshot {
namespace {

constexpr std::array<std::uint8_t, 4> kRecordMagic{'H', 'F', 'S', 'P'};
constexpr std::uint16_t kJournalFormatVersion = 1;
constexpr std::size_t kRecordHeaderBytes = 20;
constexpr std::size_t kRecordChecksumBytes = 4;
constexpr std::size_t kMinimumJournalBytes = 1024;
constexpr std::size_t kMaximumJournalBytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr std::size_t kMaximumNameLimit = 4096;
constexpr std::size_t kMaximumKeyLimit = 64U * 1024U;
constexpr std::size_t kMaximumValueLimit = 16U * 1024U * 1024U;

enum class RecordKind : std::uint8_t {
  config = 1,
  publish,
  create,
  erase,
  prune,
  maintenance,
  reclaim,
};

struct Version {
  NamespaceSequence sequence{};
  MetadataImage image;
  bool is_retained{false};
  std::size_t serialized_bytes{};
};

struct PruneCandidate {
  std::string key;
  NamespaceSequence sequence{};
};

Status failure(SnapshotErrc code, int system_error = 0,
               std::uint64_t detail = 0) {
  return {{code, system_error, detail}};
}

template <class T>
Result<T> result_failure(const SnapshotError& error) {
  return Result<T>::failure(error.code, error.system_error, error.detail);
}

bool valid_kind(MaintenanceKind kind) noexcept {
  return kind >= MaintenanceKind::compaction &&
         kind <= MaintenanceKind::upgrade;
}

std::size_t kind_index(MaintenanceKind kind) noexcept {
  return static_cast<std::size_t>(kind);
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u16(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value));
    u8(static_cast<std::uint8_t>(value >> 8U));
  }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  void raw(std::span<const std::uint8_t> bytes) {
    bytes_.insert(bytes_.end(), bytes.begin(), bytes.end());
  }
  void string(std::string_view value) {
    u32(static_cast<std::uint32_t>(value.size()));
    raw(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()), value.size()));
  }
  void block(const manifest::BlockRef& value) {
    raw(value.object_id);
    u64(value.generation);
    u64(value.block_index);
    u64(value.logical_begin);
    u64(value.logical_end);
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
  bool raw(std::span<std::uint8_t> output) {
    if (remaining() < output.size()) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                output.size(), output.begin());
    offset_ += output.size();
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
    std::uint32_t size = 0;
    if (!u32(size) || size > maximum || remaining() < size) return false;
    value.assign(reinterpret_cast<const char*>(bytes_.data() + offset_), size);
    offset_ += size;
    return true;
  }
  bool block(manifest::BlockRef& value) {
    return raw(value.object_id) && u64(value.generation) &&
           u64(value.block_index) && u64(value.logical_begin) &&
           u64(value.logical_end);
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const std::uint8_t> bytes_;
  std::size_t offset_{};
};

std::uint32_t get_u32(std::span<const std::uint8_t> bytes,
                      std::size_t offset) noexcept {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(bytes[offset++]) << shift;
  }
  return value;
}

std::uint64_t get_u64(std::span<const std::uint8_t> bytes,
                      std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(bytes[offset++]) << shift;
  }
  return value;
}

Bytes encode_record(RecordKind kind, std::uint64_t operation_index,
                    std::span<const std::uint8_t> payload) {
  Writer writer;
  writer.raw(kRecordMagic);
  writer.u16(kJournalFormatVersion);
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.u8(0);
  writer.u32(static_cast<std::uint32_t>(payload.size()));
  writer.u64(operation_index);
  writer.raw(payload);
  Bytes result = std::move(writer).finish();
  Writer checksum;
  checksum.u32(platform::crypto::crc32c(result));
  const Bytes suffix = std::move(checksum).finish();
  result.insert(result.end(), suffix.begin(), suffix.end());
  return result;
}

bool valid_config(const SnapshotConfig& config) noexcept {
  return config.storage_nodes >= 2 &&
         config.topology_epoch != 0 && config.maximum_snapshots != 0 &&
         config.maximum_metadata_keys != 0 &&
         config.maximum_metadata_versions != 0 &&
         config.maximum_changes_per_commit != 0 &&
         config.maximum_manifest_blocks_per_version != 0 &&
         config.maximum_name_bytes != 0 &&
         config.maximum_name_bytes <= kMaximumNameLimit &&
         config.maximum_key_bytes != 0 &&
         config.maximum_key_bytes <= kMaximumKeyLimit &&
         config.maximum_value_bytes <= kMaximumValueLimit &&
         config.maximum_journal_bytes >= kMinimumJournalBytes &&
         config.maximum_journal_bytes <= kMaximumJournalBytes &&
         config.maximum_metadata_keys <=
             std::numeric_limits<std::uint32_t>::max() &&
         config.maximum_metadata_versions <=
             std::numeric_limits<std::uint32_t>::max() &&
         config.maximum_changes_per_commit <=
             std::numeric_limits<std::uint32_t>::max() &&
         config.maximum_manifest_blocks_per_version <=
             std::numeric_limits<std::uint32_t>::max();
}

Bytes encode_config(const SnapshotConfig& config) {
  Writer writer;
  writer.u8(config.storage_nodes);
  writer.u64(config.topology_epoch);
  writer.u64(config.maximum_snapshots);
  writer.u64(config.maximum_metadata_keys);
  writer.u64(config.maximum_metadata_versions);
  writer.u64(config.maximum_changes_per_commit);
  writer.u64(config.maximum_manifest_blocks_per_version);
  writer.u64(config.maximum_name_bytes);
  writer.u64(config.maximum_key_bytes);
  writer.u64(config.maximum_value_bytes);
  writer.u64(config.maximum_journal_bytes);
  return std::move(writer).finish();
}

Result<SnapshotConfig> decode_config(std::span<const std::uint8_t> payload) {
  Reader reader(payload);
  SnapshotConfig config;
  std::uint64_t snapshots = 0;
  std::uint64_t keys = 0;
  std::uint64_t versions = 0;
  std::uint64_t changes = 0;
  std::uint64_t blocks = 0;
  std::uint64_t names = 0;
  std::uint64_t key_bytes = 0;
  std::uint64_t value_bytes = 0;
  std::uint64_t journal_bytes = 0;
  if (!reader.u8(config.storage_nodes) ||
      !reader.u64(config.topology_epoch) || !reader.u64(snapshots) ||
      !reader.u64(keys) || !reader.u64(versions) || !reader.u64(changes) ||
      !reader.u64(blocks) || !reader.u64(names) ||
      !reader.u64(key_bytes) || !reader.u64(value_bytes) ||
      !reader.u64(journal_bytes) || reader.remaining() != 0 ||
      snapshots > std::numeric_limits<std::size_t>::max() ||
      keys > std::numeric_limits<std::size_t>::max() ||
      versions > std::numeric_limits<std::size_t>::max() ||
      changes > std::numeric_limits<std::size_t>::max() ||
      blocks > std::numeric_limits<std::size_t>::max() ||
      names > std::numeric_limits<std::size_t>::max() ||
      key_bytes > std::numeric_limits<std::size_t>::max() ||
      value_bytes > std::numeric_limits<std::size_t>::max() ||
      journal_bytes > std::numeric_limits<std::size_t>::max()) {
    return Result<SnapshotConfig>::failure(SnapshotErrc::corrupt_journal);
  }
  config.maximum_snapshots = static_cast<std::size_t>(snapshots);
  config.maximum_metadata_keys = static_cast<std::size_t>(keys);
  config.maximum_metadata_versions = static_cast<std::size_t>(versions);
  config.maximum_changes_per_commit = static_cast<std::size_t>(changes);
  config.maximum_manifest_blocks_per_version =
      static_cast<std::size_t>(blocks);
  config.maximum_name_bytes = static_cast<std::size_t>(names);
  config.maximum_key_bytes = static_cast<std::size_t>(key_bytes);
  config.maximum_value_bytes = static_cast<std::size_t>(value_bytes);
  config.maximum_journal_bytes = static_cast<std::size_t>(journal_bytes);
  if (!valid_config(config)) {
    return Result<SnapshotConfig>::failure(SnapshotErrc::corrupt_journal);
  }
  return Result<SnapshotConfig>::success(config);
}

bool valid_text(std::string_view value, std::size_t maximum) noexcept {
  return !value.empty() && value.size() <= maximum &&
         std::find(value.begin(), value.end(), '\0') == value.end();
}

bool all_zero(const manifest::Digest256& digest) noexcept {
  return std::all_of(digest.begin(), digest.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

bool valid_block(const manifest::BlockRef& block) noexcept {
  return !all_zero(block.object_id) && block.generation != 0 &&
         block.logical_begin <= block.logical_end;
}

Bytes encode_publish(const NamespaceCommit& commit) {
  Writer writer;
  writer.u64(commit.sequence);
  writer.u32(static_cast<std::uint32_t>(commit.changes.size()));
  for (const auto& change : commit.changes) {
    writer.string(change.key);
    writer.u8(change.present ? 1 : 0);
    writer.u32(static_cast<std::uint32_t>(change.value.size()));
    writer.raw(change.value);
    writer.u32(static_cast<std::uint32_t>(change.manifest_blocks.size()));
    for (const auto& block : change.manifest_blocks) writer.block(block);
  }
  return std::move(writer).finish();
}

Bytes encode_create(const SnapshotPin& pin) {
  Writer writer;
  writer.u64(pin.id);
  writer.u64(pin.namespace_sequence);
  writer.string(pin.name);
  return std::move(writer).finish();
}

Bytes encode_erase(const SnapshotPin& pin) {
  Writer writer;
  writer.u64(pin.id);
  writer.string(pin.name);
  return std::move(writer).finish();
}

Bytes encode_prune(MaintenanceKind kind, std::uint64_t epoch,
                   NamespaceSequence before,
                   const std::vector<PruneCandidate>& candidates) {
  Writer writer;
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.u64(epoch);
  writer.u64(before);
  writer.u32(static_cast<std::uint32_t>(candidates.size()));
  for (const auto& candidate : candidates) {
    writer.string(candidate.key);
    writer.u64(candidate.sequence);
  }
  return std::move(writer).finish();
}

Bytes encode_maintenance(MaintenanceKind kind, std::uint64_t epoch) {
  Writer writer;
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.u64(epoch);
  return std::move(writer).finish();
}

Bytes encode_reclaim(MaintenanceKind kind, std::uint64_t epoch,
                     std::string_view key, NamespaceSequence sequence) {
  Writer writer;
  writer.u8(static_cast<std::uint8_t>(kind));
  writer.u64(epoch);
  writer.string(key);
  writer.u64(sequence);
  return std::move(writer).finish();
}

}  // namespace

struct MemoryJournal::Impl {
  explicit Impl(Bytes initial) : bytes(std::move(initial)) {}
  mutable std::mutex mutex;
  Bytes bytes;
  int next_error{};
};

MemoryJournal::MemoryJournal() : impl_(std::make_shared<Impl>(Bytes{})) {}
MemoryJournal::MemoryJournal(Bytes bytes)
    : impl_(std::make_shared<Impl>(std::move(bytes))) {}
MemoryJournal::~MemoryJournal() = default;

Result<Bytes> MemoryJournal::load() const {
  std::lock_guard lock(impl_->mutex);
  return Result<Bytes>::success(impl_->bytes);
}

Status MemoryJournal::append(std::span<const std::uint8_t> record) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->next_error != 0) {
    const int error = std::exchange(impl_->next_error, 0);
    return failure(SnapshotErrc::io_error, error);
  }
  impl_->bytes.insert(impl_->bytes.end(), record.begin(), record.end());
  return {};
}

Bytes MemoryJournal::bytes() const {
  std::lock_guard lock(impl_->mutex);
  return impl_->bytes;
}

void MemoryJournal::fail_next_append(int system_error) {
  std::lock_guard lock(impl_->mutex);
  impl_->next_error = system_error == 0 ? EIO : system_error;
}

struct SnapshotCatalog::Impl {
  std::shared_ptr<DurableJournal> journal;
  SnapshotConfig config;
  mutable std::mutex mutex;
  std::map<std::string, std::vector<Version>, std::less<>> versions;
  std::map<std::string, SnapshotPin, std::less<>> snapshots;
  std::map<std::string, std::size_t, std::less<>> snapshot_record_bytes;
  std::map<NamespaceSequence, std::size_t> pinned_sequences;
  std::map<manifest::BlockRef, std::size_t> retained_block_counts;
  std::set<std::string, std::less<>> retained_historical_keys;
  std::array<std::uint64_t, 5> maintenance_epochs{};
  NamespaceSequence latest_sequence{};
  SnapshotId next_snapshot_id{1};
  std::uint64_t operation_index{};
  std::size_t metadata_versions{};
  std::size_t journal_bytes{};
  std::size_t live_journal_bytes{};

  [[nodiscard]] Status validate_image(const MetadataImage& image) const {
    if (!valid_text(image.key, config.maximum_key_bytes) ||
        image.value.size() > config.maximum_value_bytes ||
        image.manifest_blocks.size() >
            config.maximum_manifest_blocks_per_version ||
        (!image.present &&
         (!image.value.empty() || !image.manifest_blocks.empty()))) {
      return failure(SnapshotErrc::invalid_argument);
    }
    std::set<manifest::BlockRef> unique;
    for (const auto& block : image.manifest_blocks) {
      if (!valid_block(block) || !unique.insert(block).second) {
        return failure(SnapshotErrc::invalid_argument);
      }
    }
    return {};
  }

  [[nodiscard]] Status validate_publish(const NamespaceCommit& commit,
                                        bool replay) const {
    if (commit.sequence == 0 || commit.sequence <= latest_sequence ||
        commit.changes.size() > config.maximum_changes_per_commit) {
      return failure(replay ? SnapshotErrc::corrupt_journal
                            : SnapshotErrc::invalid_argument,
                     0, commit.sequence);
    }
    if (metadata_versions > config.maximum_metadata_versions -
                                std::min(config.maximum_metadata_versions,
                                         commit.changes.size())) {
      return failure(replay ? SnapshotErrc::corrupt_journal
                            : SnapshotErrc::resource_limit);
    }
    std::set<std::string, std::less<>> keys;
    std::size_t new_keys = 0;
    for (const auto& image : commit.changes) {
      const auto valid = validate_image(image);
      if (!valid || !keys.insert(image.key).second) {
        return failure(replay ? SnapshotErrc::corrupt_journal
                              : SnapshotErrc::invalid_argument);
      }
      if (!versions.contains(image.key)) ++new_keys;
    }
    if (new_keys > config.maximum_metadata_keys -
                       std::min(config.maximum_metadata_keys, versions.size())) {
      return failure(replay ? SnapshotErrc::corrupt_journal
                            : SnapshotErrc::resource_limit);
    }
    return {};
  }

  [[nodiscard]] bool retained(const std::vector<Version>& history,
                              std::size_t index) const noexcept {
    if (index >= history.size()) return false;
    if (index + 1 == history.size()) {
      if (history[index].image.present) return true;
      if (index == 0) return false;
      return pinned_sequences.lower_bound(history[index].sequence) !=
             pinned_sequences.end();
    }
    const auto selected = pinned_sequences.lower_bound(history[index].sequence);
    return selected != pinned_sequences.end() &&
           selected->first < history[index + 1].sequence;
  }

  void set_version_retained(Version& version, bool should_retain) {
    if (version.is_retained == should_retain) return;
    version.is_retained = should_retain;
    for (const auto& block : version.image.manifest_blocks) {
      if (should_retain) {
        ++retained_block_counts[block];
      } else {
        const auto it = retained_block_counts.find(block);
        if (it != retained_block_counts.end() && --it->second == 0) {
          retained_block_counts.erase(it);
        }
      }
    }
  }

  void update_key_retentions(const std::string& key,
                             std::vector<Version>& history) {
    bool has_non_tail_retained = false;
    for (std::size_t index = 0; index != history.size(); ++index) {
      const bool should = retained(history, index);
      set_version_retained(history[index], should);
      if (should && index + 1 < history.size()) {
        has_non_tail_retained = true;
      }
    }
    if (has_non_tail_retained) {
      retained_historical_keys.insert(key);
    } else {
      retained_historical_keys.erase(key);
    }
  }

  void refresh_retentions_on_unpin() {
    std::vector<std::string> keys(retained_historical_keys.begin(),
                                  retained_historical_keys.end());
    for (const auto& key : keys) {
      const auto it = versions.find(key);
      if (it == versions.end()) {
        retained_historical_keys.erase(key);
        continue;
      }
      update_key_retentions(key, it->second);
    }
  }

  [[nodiscard]] Status append_record(RecordKind kind,
                                     std::span<const std::uint8_t> payload,
                                     std::size_t* record_bytes = nullptr,
                                     bool is_maintenance = false) {
    if (operation_index == std::numeric_limits<std::uint64_t>::max() ||
        payload.size() > std::numeric_limits<std::uint32_t>::max()) {
      return failure(SnapshotErrc::counter_exhausted);
    }
    const Bytes record = encode_record(kind, operation_index + 1, payload);
    if (!is_maintenance &&
        record.size() > config.maximum_journal_bytes -
                            std::min(config.maximum_journal_bytes,
                                     live_journal_bytes)) {
      return failure(SnapshotErrc::resource_limit);
    }
    const Status status = journal->append(record);
    if (!status) return status;
    ++operation_index;
    journal_bytes += record.size();
    if (!is_maintenance) {
      live_journal_bytes += record.size();
    }
    if (record_bytes != nullptr) *record_bytes = record.size();
    return {};
  }

  void install_publish(NamespaceCommit commit, std::size_t record_size) {
    latest_sequence = commit.sequence;
    const std::size_t count = commit.changes.size();
    const std::size_t base_bytes = count == 0 ? 0 : record_size / count;
    const std::size_t rem_bytes = count == 0 ? 0 : record_size % count;
    for (std::size_t i = 0; i != count; ++i) {
      auto& image = commit.changes[i];
      const std::string key = image.key;
      auto& history = versions[key];
      history.push_back(
          {commit.sequence, std::move(image), false,
           base_bytes + (i == 0 ? rem_bytes : 0)});
      if (history.size() >= 2) {
        const std::size_t prev_idx = history.size() - 2;
        const bool prev_ret = retained(history, prev_idx);
        set_version_retained(history[prev_idx], prev_ret);
        if (prev_ret) {
          retained_historical_keys.insert(key);
        }
      }
      const bool tail_ret = retained(history, history.size() - 1);
      set_version_retained(history.back(), tail_ret);
      ++metadata_versions;
    }
  }

  [[nodiscard]] Status remove_candidates(
      const std::vector<PruneCandidate>& candidates, bool replay) {
    std::map<std::string_view, std::set<NamespaceSequence>> pending_by_key;
    for (const auto& candidate : candidates) {
      pending_by_key[candidate.key].insert(candidate.sequence);
    }
    for (const auto& candidate : candidates) {
      const auto found = versions.find(candidate.key);
      if (found == versions.end()) {
        return failure(replay ? SnapshotErrc::corrupt_journal
                              : SnapshotErrc::not_found);
      }
      const auto version = std::lower_bound(
          found->second.begin(), found->second.end(), candidate.sequence,
          [](const Version& entry, NamespaceSequence sequence) {
            return entry.sequence < sequence;
          });
      if (version == found->second.end() ||
          version->sequence != candidate.sequence) {
        return failure(replay ? SnapshotErrc::corrupt_journal
                              : SnapshotErrc::not_found);
      }
      const auto index = static_cast<std::size_t>(version - found->second.begin());
      if (retained(found->second, index)) {
        bool allow_trailing_tombstone = false;
        if (index + 1 == found->second.size() &&
            !found->second[index].image.present) {
          const auto& key_pending = pending_by_key[candidate.key];
          allow_trailing_tombstone = true;
          for (std::size_t j = 0; j < index; ++j) {
            if (!key_pending.contains(found->second[j].sequence)) {
              allow_trailing_tombstone = false;
              break;
            }
          }
        }
        if (!allow_trailing_tombstone) {
          return failure(replay ? SnapshotErrc::corrupt_journal
                                : SnapshotErrc::retained,
                         0, candidate.sequence);
        }
      }
    }
    std::set<std::string, std::less<>> touched_keys;
    for (const auto& candidate : candidates) {
      auto found = versions.find(candidate.key);
      if (found == versions.end()) continue;
      const auto version = std::lower_bound(
          found->second.begin(), found->second.end(), candidate.sequence,
          [](const Version& entry, NamespaceSequence sequence) {
            return entry.sequence < sequence;
          });
      if (version == found->second.end() ||
          version->sequence != candidate.sequence) {
        continue;
      }
      set_version_retained(*version, false);
      live_journal_bytes -=
          std::min(live_journal_bytes, version->serialized_bytes);
      found->second.erase(version);
      --metadata_versions;
      if (found->second.empty()) {
        retained_historical_keys.erase(found->first);
        touched_keys.erase(found->first);
        versions.erase(found);
      } else {
        touched_keys.insert(found->first);
      }
    }
    for (const auto& key : touched_keys) {
      if (const auto found = versions.find(key); found != versions.end()) {
        update_key_retentions(found->first, found->second);
      }
    }
    return {};
  }

  [[nodiscard]] Status replay_record(RecordKind kind,
                                     std::span<const std::uint8_t> payload,
                                     std::size_t record_size) {
    Reader reader(payload);
    if (kind == RecordKind::publish) {
      if (record_size > config.maximum_journal_bytes -
                            std::min(config.maximum_journal_bytes,
                                     live_journal_bytes)) {
        return failure(SnapshotErrc::resource_limit);
      }
      NamespaceCommit commit;
      std::uint32_t count = 0;
      if (!reader.u64(commit.sequence) || !reader.u32(count) ||
          count > config.maximum_changes_per_commit) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      commit.changes.reserve(count);
      for (std::uint32_t index = 0; index != count; ++index) {
        MetadataImage image;
        std::uint8_t present = 0;
        std::uint32_t block_count = 0;
        if (!reader.string(image.key, config.maximum_key_bytes) ||
            !reader.u8(present) || present > 1 ||
            !reader.bytes(image.value, config.maximum_value_bytes) ||
            !reader.u32(block_count) ||
            block_count > config.maximum_manifest_blocks_per_version) {
          return failure(SnapshotErrc::corrupt_journal);
        }
        image.present = present != 0;
        image.manifest_blocks.resize(block_count);
        for (auto& block : image.manifest_blocks) {
          if (!reader.block(block)) {
            return failure(SnapshotErrc::corrupt_journal);
          }
        }
        commit.changes.push_back(std::move(image));
      }
      const auto valid = validate_publish(commit, true);
      if (!valid || reader.remaining() != 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      live_journal_bytes += record_size;
      install_publish(std::move(commit), record_size);
      return {};
    }
    if (kind == RecordKind::create) {
      if (record_size > config.maximum_journal_bytes -
                            std::min(config.maximum_journal_bytes,
                                     live_journal_bytes)) {
        return failure(SnapshotErrc::resource_limit);
      }
      SnapshotPin pin;
      if (!reader.u64(pin.id) || !reader.u64(pin.namespace_sequence) ||
          !reader.string(pin.name, config.maximum_name_bytes) ||
          reader.remaining() != 0 || pin.id != next_snapshot_id ||
          !valid_text(pin.name, config.maximum_name_bytes) ||
          pin.namespace_sequence != latest_sequence ||
          snapshots.contains(pin.name) ||
          snapshots.size() >= config.maximum_snapshots) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      pin.committed_record = operation_index;
      ++next_snapshot_id;
      ++pinned_sequences[pin.namespace_sequence];
      live_journal_bytes += record_size;
      snapshot_record_bytes[pin.name] = record_size;
      snapshots.emplace(pin.name, std::move(pin));
      return {};
    }
    if (kind == RecordKind::erase) {
      SnapshotId id = 0;
      std::string name;
      if (!reader.u64(id) || !reader.string(name, config.maximum_name_bytes) ||
          reader.remaining() != 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto found = snapshots.find(name);
      if (found == snapshots.end() || found->second.id != id) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      auto selected = pinned_sequences.find(found->second.namespace_sequence);
      if (selected == pinned_sequences.end() || selected->second == 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      if (const auto srb = snapshot_record_bytes.find(name);
          srb != snapshot_record_bytes.end()) {
        live_journal_bytes -= std::min(live_journal_bytes, srb->second);
        snapshot_record_bytes.erase(srb);
      }
      if (--selected->second == 0) {
        pinned_sequences.erase(selected);
        refresh_retentions_on_unpin();
      }
      snapshots.erase(found);
      return {};
    }
    if (kind == RecordKind::prune) {
      std::uint8_t raw_kind = 0;
      std::uint64_t epoch = 0;
      NamespaceSequence before = 0;
      std::uint32_t count = 0;
      if (!reader.u8(raw_kind) || !reader.u64(epoch) ||
          !reader.u64(before) || !reader.u32(count) ||
          count > config.maximum_metadata_versions) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto maintenance = static_cast<MaintenanceKind>(raw_kind);
      if (!valid_kind(maintenance) || epoch == 0 ||
          epoch <= maintenance_epochs[kind_index(maintenance)]) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      std::vector<PruneCandidate> candidates;
      candidates.reserve(count);
      for (std::uint32_t index = 0; index != count; ++index) {
        PruneCandidate candidate;
        if (!reader.string(candidate.key, config.maximum_key_bytes) ||
            !reader.u64(candidate.sequence) || candidate.sequence >= before) {
          return failure(SnapshotErrc::corrupt_journal);
        }
        candidates.push_back(std::move(candidate));
      }
      if (reader.remaining() != 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto removed = remove_candidates(candidates, true);
      if (!removed) return removed;
      maintenance_epochs[kind_index(maintenance)] = epoch;
      return {};
    }
    if (kind == RecordKind::reclaim) {
      std::uint8_t raw_kind = 0;
      std::uint64_t epoch = 0;
      PruneCandidate candidate;
      if (!reader.u8(raw_kind) || !reader.u64(epoch) ||
          !reader.string(candidate.key, config.maximum_key_bytes) ||
          !reader.u64(candidate.sequence) || reader.remaining() != 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto maintenance = static_cast<MaintenanceKind>(raw_kind);
      if (!valid_kind(maintenance) || epoch == 0 ||
          epoch <= maintenance_epochs[kind_index(maintenance)]) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto removed = remove_candidates({std::move(candidate)}, true);
      if (!removed) return removed;
      maintenance_epochs[kind_index(maintenance)] = epoch;
      return {};
    }
    if (kind == RecordKind::maintenance) {
      std::uint8_t raw_kind = 0;
      std::uint64_t epoch = 0;
      if (!reader.u8(raw_kind) || !reader.u64(epoch) ||
          reader.remaining() != 0) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      const auto maintenance = static_cast<MaintenanceKind>(raw_kind);
      if (!valid_kind(maintenance) || epoch == 0 ||
          epoch <= maintenance_epochs[kind_index(maintenance)]) {
        return failure(SnapshotErrc::corrupt_journal);
      }
      maintenance_epochs[kind_index(maintenance)] = epoch;
      return {};
    }
    return failure(SnapshotErrc::corrupt_journal);
  }
};

SnapshotCatalog::SnapshotCatalog(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
SnapshotCatalog::~SnapshotCatalog() = default;

Result<std::unique_ptr<SnapshotCatalog>> SnapshotCatalog::open(
    std::shared_ptr<DurableJournal> journal, SnapshotConfig config) {
  if (!journal || !valid_config(config)) {
    return Result<std::unique_ptr<SnapshotCatalog>>::failure(
        SnapshotErrc::invalid_config);
  }
  auto loaded = journal->load();
  if (!loaded) return result_failure<std::unique_ptr<SnapshotCatalog>>(loaded.error());
  if (loaded.value().size() > kMaximumJournalBytes) {
    return Result<std::unique_ptr<SnapshotCatalog>>::failure(
        SnapshotErrc::resource_limit);
  }

  auto impl = std::make_unique<Impl>();
  impl->journal = std::move(journal);
  impl->config = config;
  if (loaded.value().empty()) {
    const Bytes payload = encode_config(config);
    const Bytes record = encode_record(RecordKind::config, 1, payload);
    const Status appended = impl->journal->append(record);
    if (!appended) {
      return result_failure<std::unique_ptr<SnapshotCatalog>>(appended.error);
    }
    impl->operation_index = 1;
    impl->journal_bytes = record.size();
    impl->live_journal_bytes = record.size();
    return Result<std::unique_ptr<SnapshotCatalog>>::success(
        std::unique_ptr<SnapshotCatalog>(
            new SnapshotCatalog(std::move(impl))));
  }

  std::span<const std::uint8_t> bytes(loaded.value());
  std::size_t offset = 0;
  bool saw_config = false;
  while (offset < bytes.size()) {
    if (bytes.size() - offset < kRecordHeaderBytes + kRecordChecksumBytes ||
        !std::equal(kRecordMagic.begin(), kRecordMagic.end(),
                    bytes.begin() + static_cast<std::ptrdiff_t>(offset))) {
      return Result<std::unique_ptr<SnapshotCatalog>>::failure(
          SnapshotErrc::corrupt_journal, 0, offset);
    }
    const std::uint16_t version =
        static_cast<std::uint16_t>(bytes[offset + 4]) |
        static_cast<std::uint16_t>(bytes[offset + 5]) << 8U;
    if (version != kJournalFormatVersion) {
      return Result<std::unique_ptr<SnapshotCatalog>>::failure(
          SnapshotErrc::unsupported_version, 0, version);
    }
    if (bytes[offset + 7] != 0) {
      return Result<std::unique_ptr<SnapshotCatalog>>::failure(
          SnapshotErrc::corrupt_journal, 0, offset + 7);
    }
    const auto payload_size = get_u32(bytes, offset + 8);
    const auto operation_index = get_u64(bytes, offset + 12);
    const std::size_t record_size = kRecordHeaderBytes + payload_size +
                                    kRecordChecksumBytes;
    if (record_size > bytes.size() - offset ||
        operation_index != impl->operation_index + 1) {
      return Result<std::unique_ptr<SnapshotCatalog>>::failure(
          SnapshotErrc::corrupt_journal, 0, offset);
    }
    const auto expected = get_u32(bytes, offset + record_size - 4);
    if (platform::crypto::crc32c(bytes.subspan(offset, record_size - 4)) !=
        expected) {
      return Result<std::unique_ptr<SnapshotCatalog>>::failure(
          SnapshotErrc::corrupt_journal, 0, offset);
    }
    const auto kind = static_cast<RecordKind>(bytes[offset + 6]);
    const auto payload = bytes.subspan(offset + kRecordHeaderBytes,
                                       payload_size);
    ++impl->operation_index;
    if (!saw_config) {
      if (kind != RecordKind::config || operation_index != 1) {
        return Result<std::unique_ptr<SnapshotCatalog>>::failure(
            SnapshotErrc::corrupt_journal);
      }
      auto stored = decode_config(payload);
      if (!stored) {
        return result_failure<std::unique_ptr<SnapshotCatalog>>(stored.error());
      }
      if (stored.value().storage_nodes != config.storage_nodes ||
          stored.value().topology_epoch != config.topology_epoch) {
        return Result<std::unique_ptr<SnapshotCatalog>>::failure(
            SnapshotErrc::topology_mismatch);
      }
      if (stored.value() != config) {
        return Result<std::unique_ptr<SnapshotCatalog>>::failure(
            SnapshotErrc::invalid_config);
      }
      impl->live_journal_bytes = record_size;
      saw_config = true;
    } else {
      if (kind == RecordKind::config) {
        return Result<std::unique_ptr<SnapshotCatalog>>::failure(
            SnapshotErrc::corrupt_journal);
      }
      const Status replayed = impl->replay_record(kind, payload, record_size);
      if (!replayed) {
        return result_failure<std::unique_ptr<SnapshotCatalog>>(replayed.error);
      }
    }
    offset += record_size;
  }
  if (!saw_config) {
    return Result<std::unique_ptr<SnapshotCatalog>>::failure(
        SnapshotErrc::corrupt_journal);
  }
  impl->journal_bytes = bytes.size();
  return Result<std::unique_ptr<SnapshotCatalog>>::success(
      std::unique_ptr<SnapshotCatalog>(
          new SnapshotCatalog(std::move(impl))));
}

Status SnapshotCatalog::publish(const NamespaceCommit& commit) {
  std::lock_guard lock(impl_->mutex);
  const Status valid = impl_->validate_publish(commit, false);
  if (!valid) return valid;
  const Bytes payload = encode_publish(commit);
  std::size_t record_size = 0;
  const Status appended =
      impl_->append_record(RecordKind::publish, payload, &record_size);
  if (!appended) return appended;
  impl_->install_publish(commit, record_size);
  return {};
}

Result<SnapshotCreation> SnapshotCatalog::create(
    std::string name, NamespaceSequence expected_sequence) {
  std::lock_guard lock(impl_->mutex);
  if (!valid_text(name, impl_->config.maximum_name_bytes)) {
    return Result<SnapshotCreation>::failure(SnapshotErrc::invalid_argument);
  }
  if (expected_sequence != impl_->latest_sequence) {
    return Result<SnapshotCreation>::failure(
        SnapshotErrc::stale_selection, 0, impl_->latest_sequence);
  }
  if (impl_->snapshots.contains(name)) {
    return Result<SnapshotCreation>::failure(SnapshotErrc::already_exists);
  }
  if (impl_->snapshots.size() >= impl_->config.maximum_snapshots) {
    return Result<SnapshotCreation>::failure(SnapshotErrc::resource_limit);
  }
  if (impl_->next_snapshot_id == std::numeric_limits<SnapshotId>::max()) {
    return Result<SnapshotCreation>::failure(SnapshotErrc::counter_exhausted);
  }
  SnapshotPin pin{impl_->next_snapshot_id, std::move(name),
                  impl_->latest_sequence, impl_->operation_index + 1};
  const Bytes payload = encode_create(pin);
  std::size_t journal_bytes = 0;
  const Status appended =
      impl_->append_record(RecordKind::create, payload, &journal_bytes);
  if (!appended) return result_failure<SnapshotCreation>(appended.error);
  ++impl_->next_snapshot_id;
  ++impl_->pinned_sequences[pin.namespace_sequence];
  impl_->snapshot_record_bytes[pin.name] = journal_bytes;
  impl_->snapshots.emplace(pin.name, pin);
  return Result<SnapshotCreation>::success(
      {std::move(pin), 0, journal_bytes});
}

Status SnapshotCatalog::erase(std::string_view name) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->snapshots.find(name);
  if (found == impl_->snapshots.end()) return failure(SnapshotErrc::not_found);
  const Bytes payload = encode_erase(found->second);
  const Status appended =
      impl_->append_record(RecordKind::erase, payload, nullptr, true);
  if (!appended) return appended;
  if (const auto srb = impl_->snapshot_record_bytes.find(name);
      srb != impl_->snapshot_record_bytes.end()) {
    impl_->live_journal_bytes -=
        std::min(impl_->live_journal_bytes, srb->second);
    impl_->snapshot_record_bytes.erase(srb);
  }
  auto selected = impl_->pinned_sequences.find(found->second.namespace_sequence);
  if (--selected->second == 0) {
    impl_->pinned_sequences.erase(selected);
    impl_->refresh_retentions_on_unpin();
  }
  impl_->snapshots.erase(found);
  return {};
}

std::optional<SnapshotPin> SnapshotCatalog::pin(std::string_view name) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->snapshots.find(name);
  if (found == impl_->snapshots.end()) return std::nullopt;
  return found->second;
}

std::vector<SnapshotPin> SnapshotCatalog::list_snapshots() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<SnapshotPin> result;
  result.reserve(impl_->snapshots.size());
  for (const auto& [name, pin] : impl_->snapshots) {
    (void)name;
    result.push_back(pin);
  }
  std::sort(result.begin(), result.end(),
            [](const SnapshotPin& a, const SnapshotPin& b) {
              return a.id < b.id;
            });
  return result;
}

Result<VersionView> SnapshotCatalog::read(
    std::string_view snapshot_name, std::string_view metadata_key) const {
  std::lock_guard lock(impl_->mutex);
  const auto selected = impl_->snapshots.find(snapshot_name);
  if (selected == impl_->snapshots.end()) {
    return Result<VersionView>::failure(SnapshotErrc::not_found);
  }
  const auto found = impl_->versions.find(metadata_key);
  if (found == impl_->versions.end()) {
    return Result<VersionView>::failure(SnapshotErrc::not_found);
  }
  const auto version = std::upper_bound(
      found->second.begin(), found->second.end(),
      selected->second.namespace_sequence,
      [](NamespaceSequence sequence, const Version& entry) {
        return sequence < entry.sequence;
      });
  if (version == found->second.begin() || !std::prev(version)->image.present) {
    return Result<VersionView>::failure(SnapshotErrc::not_found);
  }
  const auto& visible = *std::prev(version);
  return Result<VersionView>::success(
      {selected->second, visible.sequence, visible.image});
}

bool SnapshotCatalog::version_retained(
    std::string_view metadata_key,
    NamespaceSequence version_sequence) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->versions.find(metadata_key);
  if (found == impl_->versions.end()) return false;
  const auto version = std::lower_bound(
      found->second.begin(), found->second.end(), version_sequence,
      [](const Version& entry, NamespaceSequence sequence) {
        return entry.sequence < sequence;
      });
  if (version == found->second.end() ||
      version->sequence != version_sequence) return false;
  return impl_->retained(
      found->second,
      static_cast<std::size_t>(version - found->second.begin()));
}

bool SnapshotCatalog::manifest_retained(
    const manifest::BlockRef& block) const {
  std::lock_guard lock(impl_->mutex);
  return impl_->retained_block_counts.contains(block);
}

Result<CompactionReport> SnapshotCatalog::compact(
    NamespaceSequence before_sequence, std::uint64_t maintenance_epoch) {
  std::lock_guard lock(impl_->mutex);
  if (before_sequence == 0 || maintenance_epoch == 0 ||
      maintenance_epoch <= impl_->maintenance_epochs[
                               kind_index(MaintenanceKind::compaction)]) {
    return Result<CompactionReport>::failure(
        SnapshotErrc::invalid_argument);
  }
  CompactionReport report{MaintenanceKind::compaction, maintenance_epoch,
                          before_sequence, 0, 0, 0};
  std::vector<PruneCandidate> candidates;
  for (const auto& [key, history] : impl_->versions) {
    std::size_t key_removed_non_tail = 0;
    for (std::size_t index = 0; index != history.size(); ++index) {
      if (history[index].sequence >= before_sequence) continue;
      ++report.versions_considered;
      const bool is_tail = (index + 1 == history.size());
      if (is_tail && !history[index].image.present && history.size() >= 2 &&
          key_removed_non_tail + 1 == history.size()) {
        candidates.push_back({key, history[index].sequence});
        continue;
      }
      if (impl_->retained(history, index)) {
        ++report.retained_versions;
      } else {
        candidates.push_back({key, history[index].sequence});
        if (!is_tail) ++key_removed_non_tail;
      }
    }
  }
  const Bytes payload = encode_prune(MaintenanceKind::compaction,
                                     maintenance_epoch, before_sequence,
                                     candidates);
  const Status appended =
      impl_->append_record(RecordKind::prune, payload, nullptr, true);
  if (!appended) return result_failure<CompactionReport>(appended.error);
  const Status removed = impl_->remove_candidates(candidates, false);
  if (!removed) return result_failure<CompactionReport>(removed.error);
  impl_->maintenance_epochs[kind_index(MaintenanceKind::compaction)] =
      maintenance_epoch;
  report.versions_removed = candidates.size();
  return Result<CompactionReport>::success(report);
}

Status SnapshotCatalog::reclaim_version(
    std::string_view metadata_key, NamespaceSequence version_sequence,
    MaintenanceKind kind, std::uint64_t maintenance_epoch) {
  std::lock_guard lock(impl_->mutex);
  if (!valid_kind(kind) || maintenance_epoch == 0 ||
      maintenance_epoch <= impl_->maintenance_epochs[kind_index(kind)]) {
    return failure(SnapshotErrc::invalid_argument);
  }
  const auto found = impl_->versions.find(metadata_key);
  if (found == impl_->versions.end()) return failure(SnapshotErrc::not_found);
  const auto version = std::lower_bound(
      found->second.begin(), found->second.end(), version_sequence,
      [](const Version& entry, NamespaceSequence sequence) {
        return entry.sequence < sequence;
      });
  if (version == found->second.end() || version->sequence != version_sequence) {
    return failure(SnapshotErrc::not_found);
  }
  const auto index =
      static_cast<std::size_t>(version - found->second.begin());
  if (impl_->retained(found->second, index)) {
    return failure(SnapshotErrc::retained, 0, version_sequence);
  }
  const std::vector<PruneCandidate> candidates{
      {std::string(metadata_key), version_sequence}};
  const Bytes payload =
      encode_reclaim(kind, maintenance_epoch, metadata_key, version_sequence);
  const Status appended =
      impl_->append_record(RecordKind::reclaim, payload, nullptr, true);
  if (!appended) return appended;
  const Status removed = impl_->remove_candidates(candidates, false);
  if (!removed) return removed;
  impl_->maintenance_epochs[kind_index(kind)] = maintenance_epoch;
  return {};
}

Status SnapshotCatalog::maintenance_barrier(
    MaintenanceKind kind, std::uint64_t maintenance_epoch) {
  std::lock_guard lock(impl_->mutex);
  if (!valid_kind(kind) || maintenance_epoch == 0 ||
      maintenance_epoch <= impl_->maintenance_epochs[kind_index(kind)]) {
    return failure(SnapshotErrc::invalid_argument);
  }
  const Bytes payload = encode_maintenance(kind, maintenance_epoch);
  const Status appended =
      impl_->append_record(RecordKind::maintenance, payload, nullptr, true);
  if (!appended) return appended;
  impl_->maintenance_epochs[kind_index(kind)] = maintenance_epoch;
  return {};
}

NamespaceSequence SnapshotCatalog::latest_sequence() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->latest_sequence;
}

std::size_t SnapshotCatalog::snapshot_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->snapshots.size();
}

std::size_t SnapshotCatalog::metadata_version_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->metadata_versions;
}

std::uint8_t SnapshotCatalog::storage_nodes() const noexcept {
  return impl_->config.storage_nodes;
}

std::size_t SnapshotCatalog::required_metadata_replicas() const noexcept {
  return impl_->config.storage_nodes <= 2 ? impl_->config.storage_nodes : 3;
}

std::uint64_t SnapshotCatalog::maintenance_epoch(
    MaintenanceKind kind) const noexcept {
  std::lock_guard lock(impl_->mutex);
  if (!valid_kind(kind)) return 0;
  return impl_->maintenance_epochs[kind_index(kind)];
}

}  // namespace harnessfs::snapshot
