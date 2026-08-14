#include <harnessfs/store/recovery/recovery.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::store::recovery {
namespace {

std::optional<std::uint64_t> parse_segment_name(std::string_view name) {
  constexpr std::string_view prefix = "segment-";
  constexpr std::string_view suffix = ".hfsseg";
  if (name.size() != prefix.size() + 16 + suffix.size() ||
      name.substr(0, prefix.size()) != prefix ||
      name.substr(name.size() - suffix.size()) != suffix) {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  for (char character : name.substr(prefix.size(), 16)) {
    std::uint8_t digit;
    if (character >= '0' && character <= '9') {
      digit = static_cast<std::uint8_t>(character - '0');
    } else if (character >= 'a' && character <= 'f') {
      digit = static_cast<std::uint8_t>(character - 'a' + 10);
    } else {
      return std::nullopt;
    }
    value = (value << 4U) | digit;
  }
  return value == 0 ? std::nullopt : std::optional<std::uint64_t>(value);
}

std::string segment_name(std::uint64_t id) {
  std::ostringstream output;
  output << "segment-" << std::hex << std::nouppercase << std::setw(16)
         << std::setfill('0') << id << ".hfsseg";
  return output.str();
}

RecoveryError from_index(const index::IndexError& error) {
  using I = index::IndexErrc;
  RecoveryErrc code = RecoveryErrc::io_error;
  switch (error.code) {
    case I::none: code = RecoveryErrc::none; break;
    case I::invalid_argument: code = RecoveryErrc::invalid_argument; break;
    case I::already_indexed: code = RecoveryErrc::already_indexed; break;
    case I::not_found: code = RecoveryErrc::not_found; break;
    case I::io_error: code = RecoveryErrc::io_error; break;
    case I::corrupt_checkpoint: code = RecoveryErrc::corrupt_checkpoint; break;
    case I::corrupt_wal: code = RecoveryErrc::corrupt_wal; break;
    case I::unsupported_version: code = RecoveryErrc::unsupported_version; break;
    case I::resource_limit: code = RecoveryErrc::resource_limit; break;
  }
  return {code, error.system_error, error.offset};
}

RecoveryError from_segment(const segment::SegmentError& error) {
  if (error.code == segment::SegmentErrc::io_error) {
    return {RecoveryErrc::io_error, error.system_error, error.offset};
  }
  if (error.code == segment::SegmentErrc::unsupported_version) {
    return {RecoveryErrc::unsupported_version, error.system_error, error.offset};
  }
  if (error.code == segment::SegmentErrc::not_found) {
    return {RecoveryErrc::not_found, error.system_error, error.offset};
  }
  return {RecoveryErrc::corrupt_segment, error.system_error, error.offset};
}

template <class T>
Result<T> failure(RecoveryError error) {
  return Result<T>::failure(error.code, error.system_error, error.detail);
}

Result<std::size_t> footer_record_count(const std::filesystem::path& path) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
  }
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0) {
    const int error = errno;
    ::close(descriptor);
    return Result<std::size_t>::failure(RecoveryErrc::io_error, error);
  }
  if (!S_ISREG(metadata.st_mode) ||
      metadata.st_size < static_cast<off_t>(segment::kSegmentFooterSize) ||
      metadata.st_size > static_cast<off_t>(segment::kMaximumSegmentSize)) {
    ::close(descriptor);
    return Result<std::size_t>::failure(RecoveryErrc::corrupt_segment);
  }
  std::array<segment::Byte, segment::kSegmentFooterSize> footer{};
  std::size_t done = 0;
  const auto offset = static_cast<std::uint64_t>(metadata.st_size) - footer.size();
  while (done != footer.size()) {
    const auto read = ::pread(descriptor, footer.data() + done,
                              footer.size() - done,
                              static_cast<off_t>(offset + done));
    if (read < 0 && errno == EINTR) continue;
    if (read <= 0) {
      const int error = errno;
      ::close(descriptor);
      return Result<std::size_t>::failure(RecoveryErrc::io_error, error);
    }
    done += static_cast<std::size_t>(read);
  }
  ::close(descriptor);
  std::uint32_t count = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    count |= static_cast<std::uint32_t>(footer[24 + shift / 8]) << shift;
  }
  return Result<std::size_t>::success(count);
}

}  // namespace

struct RestartStore::Impl {
  std::filesystem::path segment_directory;
  RecoveryLimits limits;
  index::DurableIndex index;
  RecoveryInfo info;

  [[nodiscard]] Status validate_catalog(
      const std::unordered_map<std::uint64_t,
                               std::filesystem::path>& paths) const {
    std::size_t records_checked = 0;
    std::size_t visible_entries = 0;
    for (std::uint64_t id : index.segments()) {
      auto bounded_count = footer_record_count(paths.at(id));
      if (!bounded_count) return {bounded_count.error()};
      const auto count = bounded_count.value();
      if (count > limits.maximum_records_per_segment ||
          count > limits.maximum_records_scanned - records_checked) {
        return {{RecoveryErrc::resource_limit, 0, count}};
      }
      auto reader = segment::SegmentReader::open(paths.at(id));
      if (!reader) return {from_segment(reader.error())};
      if (reader.value().segment_id() != id ||
          reader.value().records().size() != count) {
        return {{RecoveryErrc::corrupt_segment, 0, id}};
      }
      for (const auto& record : reader.value().records()) {
        auto location = index.lookup(record.id);
        if (!location || location.value().segment_id < id ||
            (location.value().segment_id == id &&
             location.value().record != record)) {
          return {{RecoveryErrc::corrupt_checkpoint, 0, id}};
        }
        if (location.value().segment_id == id) ++visible_entries;
      }
      records_checked += count;
    }
    if (visible_entries != index.size()) {
      return {{RecoveryErrc::corrupt_checkpoint, 0, visible_entries}};
    }
    return {};
  }

  [[nodiscard]] Status scan_and_commit(const std::filesystem::path& path,
                                       std::uint64_t expected_id) {
    auto bounded_count = footer_record_count(path);
    if (!bounded_count) return {bounded_count.error()};
    const auto count = bounded_count.value();
    if (info.segments_scanned >= limits.maximum_segments_scanned ||
        count > limits.maximum_records_per_segment ||
        count > limits.maximum_records_scanned - info.records_scanned) {
      return {{RecoveryErrc::resource_limit, 0, count}};
    }
    auto reader = segment::SegmentReader::open(path);
    if (!reader) return {from_segment(reader.error())};
    if (reader.value().segment_id() != expected_id) {
      return {{RecoveryErrc::corrupt_segment, 0, expected_id}};
    }
    if (reader.value().records().size() != count) {
      return {{RecoveryErrc::corrupt_segment, 0, expected_id}};
    }
    const auto status = index.commit_segment(expected_id, reader.value().records());
    if (!status) return {from_index(status.error)};
    ++info.segments_scanned;
    info.records_scanned += count;
    info.peak_scan_records = std::max(info.peak_scan_records, count);
    return {};
  }
};

RestartStore::RestartStore() noexcept = default;
RestartStore::~RestartStore() = default;
RestartStore::RestartStore(RestartStore&&) noexcept = default;
RestartStore& RestartStore::operator=(RestartStore&&) noexcept = default;
RestartStore::RestartStore(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<RestartStore> RestartStore::open(
    const std::filesystem::path& segment_directory,
    const std::filesystem::path& state_directory, RecoveryLimits limits) {
  if (segment_directory.empty() || state_directory.empty() ||
      limits.maximum_segments_scanned == 0 ||
      limits.maximum_records_per_segment == 0 ||
      limits.maximum_records_scanned == 0) {
    return Result<RestartStore>::failure(RecoveryErrc::invalid_argument);
  }
  std::error_code discovery_error;
  std::filesystem::directory_iterator iterator(segment_directory, discovery_error);
  if (discovery_error) {
    return Result<RestartStore>::failure(RecoveryErrc::io_error,
                                         discovery_error.value());
  }
  std::unordered_map<std::uint64_t, std::filesystem::path> paths;
  const std::filesystem::directory_iterator end;
  while (iterator != end) {
    const auto path = iterator->path();
    const auto id = parse_segment_name(path.filename().string());
    if (id) {
      if (paths.size() >= limits.maximum_segments_scanned ||
          paths.size() >= limits.index_limits.maximum_segments) {
        return Result<RestartStore>::failure(RecoveryErrc::resource_limit);
      }
      paths.emplace(*id, path);
    }
    iterator.increment(discovery_error);
    if (discovery_error) {
      return Result<RestartStore>::failure(RecoveryErrc::io_error,
                                           discovery_error.value());
    }
  }
  auto restored = index::DurableIndex::open(state_directory, limits.index_limits);
  if (!restored) return failure<RestartStore>(from_index(restored.error()));

  auto implementation = std::make_unique<Impl>();
  implementation->segment_directory = segment_directory;
  implementation->limits = limits;
  implementation->index = std::move(restored).value();
  implementation->info.checkpoint_restored =
      implementation->index.open_info().checkpoint_loaded;
  implementation->info.torn_wal_tail_discarded =
      implementation->index.open_info().torn_wal_tail_discarded;
  implementation->info.wal_transactions_replayed =
      implementation->index.open_info().wal_transactions_replayed;

  const auto known = implementation->index.segments();
  std::unordered_set<std::uint64_t> known_set(known.begin(), known.end());
  for (std::uint64_t id : known) {
    if (!paths.contains(id)) {
      return Result<RestartStore>::failure(RecoveryErrc::missing_segment, 0, id);
    }
  }
  if (!known.empty()) {
    const auto status = implementation->validate_catalog(paths);
    if (!status) return failure<RestartStore>(status.error);
  }
  std::vector<std::uint64_t> unindexed;
  for (const auto& [id, path] : paths) {
    static_cast<void>(path);
    if (!known_set.contains(id)) unindexed.push_back(id);
  }
  std::sort(unindexed.begin(), unindexed.end());
  for (std::uint64_t id : unindexed) {
    const auto status = implementation->scan_and_commit(paths.at(id), id);
    if (!status) return failure<RestartStore>(status.error);
  }
  if (!unindexed.empty() && limits.checkpoint_after_scan) {
    const auto status = implementation->index.checkpoint();
    if (!status) return failure<RestartStore>(from_index(status.error));
  }
  return Result<RestartStore>::success(RestartStore(std::move(implementation)));
}

Status RestartStore::admit(const std::filesystem::path& sealed_segment) {
  if (!impl_ || sealed_segment.empty()) {
    return {{RecoveryErrc::invalid_argument, 0, 0}};
  }
  std::error_code error;
  const auto expected_directory = std::filesystem::weakly_canonical(
      impl_->segment_directory, error);
  if (error) return {{RecoveryErrc::io_error, error.value(), 0}};
  const auto actual = std::filesystem::weakly_canonical(sealed_segment, error);
  if (error) return {{RecoveryErrc::io_error, error.value(), 0}};
  if (actual.parent_path() != expected_directory) {
    return {{RecoveryErrc::invalid_argument, 0, 0}};
  }
  const auto id = parse_segment_name(actual.filename().string());
  if (!id) return {{RecoveryErrc::invalid_argument, 0, 0}};
  return impl_->scan_and_commit(actual, *id);
}

Status RestartStore::checkpoint() {
  if (!impl_) return {{RecoveryErrc::invalid_argument, 0, 0}};
  const auto status = impl_->index.checkpoint();
  return status ? Status{} : Status{from_index(status.error)};
}

Result<index::Location> RestartStore::lookup(const segment::RecordId& id) const {
  if (!impl_) return Result<index::Location>::failure(RecoveryErrc::invalid_argument);
  auto result = impl_->index.lookup(id);
  if (!result) return failure<index::Location>(from_index(result.error()));
  return Result<index::Location>::success(std::move(result).value());
}

Result<segment::Bytes> RestartStore::read(const segment::RecordId& id) const {
  auto location = lookup(id);
  if (!location) return failure<segment::Bytes>(location.error());
  const auto path = impl_->segment_directory / segment_name(location.value().segment_id);
  auto reader = segment::SegmentReader::open(path);
  if (!reader) return failure<segment::Bytes>(from_segment(reader.error()));
  auto bytes = reader.value().read(location.value().record);
  if (!bytes) return failure<segment::Bytes>(from_segment(bytes.error()));
  return Result<segment::Bytes>::success(std::move(bytes).value());
}

std::vector<index::Location> RestartStore::entries() const {
  return impl_ ? impl_->index.entries() : std::vector<index::Location>{};
}
std::size_t RestartStore::size() const noexcept {
  return impl_ ? impl_->index.size() : 0;
}
const RecoveryInfo& RestartStore::recovery_info() const noexcept {
  static const RecoveryInfo empty;
  return impl_ ? impl_->info : empty;
}

}  // namespace harnessfs::store::recovery
