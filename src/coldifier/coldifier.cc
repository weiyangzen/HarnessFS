#include <harnessfs/coldifier/coldifier.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::coldifier {
namespace {

constexpr std::string_view kProgressMagic = "HFSCLD01";
constexpr std::uint32_t kProgressVersion = 1;
constexpr std::size_t kMaximumProgressBytes = 64U * 1024U;

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

class FileDescriptor {
 public:
  FileDescriptor() noexcept = default;
  explicit FileDescriptor(int descriptor) noexcept : descriptor_(descriptor) {}
  ~FileDescriptor() {
    if (descriptor_ >= 0) ::close(descriptor_);
  }
  FileDescriptor(FileDescriptor&& other) noexcept
      : descriptor_(std::exchange(other.descriptor_, -1)) {}
  FileDescriptor& operator=(FileDescriptor&& other) noexcept {
    if (this != &other) {
      if (descriptor_ >= 0) ::close(descriptor_);
      descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
  }
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;
  [[nodiscard]] int get() const noexcept { return descriptor_; }
  [[nodiscard]] explicit operator bool() const noexcept {
    return descriptor_ >= 0;
  }

 private:
  int descriptor_{-1};
};

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      bytes_.push_back(static_cast<Byte>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      bytes_.push_back(static_cast<Byte>(value >> shift));
    }
  }
  void text(std::string_view value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  template <std::size_t Size>
  void fixed(const std::array<Byte, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void span(std::span<const Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }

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
  bool text(std::string_view value) {
    if (remaining() < value.size() ||
        !std::equal(value.begin(), value.end(), bytes_.begin() + offset_)) {
      return false;
    }
    offset_ += value.size();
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
  bool take(std::size_t size, Bytes& value) {
    if (remaining() < size) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 bytes_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const Byte> bytes_;
  std::size_t offset_{};
};

void encode_target(Writer& writer,
                   const distributed::cold::ShardTarget& target) {
  writer.fixed(target.storage_node_uuid);
  writer.fixed(target.device_uuid);
}

Digest256 fingerprint(const ConversionTask& task) {
  Writer writer;
  writer.text("HFSCLDT1");
  writer.u64(task.operation_id);
  writer.fixed(task.object.content_id);
  writer.u64(task.object.object_generation);
  writer.u64(task.extent_index);
  writer.u32(task.pg_index);
  writer.u32(task.logical_length);
  writer.fixed(task.content_root);
  writer.fixed(task.cluster_uuid);
  writer.u64(task.expected_locator_epoch);
  writer.u64(task.source_encoding_generation);
  writer.u64(task.source_layout_epoch);
  writer.u8(static_cast<std::uint8_t>(task.source_protection));
  writer.u32(task.target_layout.pg_index);
  writer.u64(task.target_layout.layout_epoch);
  writer.u8(static_cast<std::uint8_t>(task.target_layout.geometry.id));
  writer.u32(static_cast<std::uint32_t>(task.target_layout.geometry.matrix_id));
  writer.u8(task.target_layout.geometry.k);
  writer.u8(task.target_layout.geometry.m);
  writer.u32(static_cast<std::uint32_t>(task.target_layout.targets.size()));
  for (const auto& target : task.target_layout.targets) {
    encode_target(writer, target);
  }
  writer.u64(task.target_encoding_generation);
  return manifest::blake3_256(writer.bytes());
}

bool accepted_geometry(const distributed::cold::Geometry& geometry) noexcept {
  return geometry == distributed::cold::kCold2Plus1 ||
         geometry == distributed::cold::kCold3Plus1 ||
         geometry == distributed::cold::kCold2Plus2;
}

Errc validate_task(const ConversionTask& task) {
  if (task.operation_id == 0 || all_zero(task.object.content_id) ||
      task.object.object_generation == 0 || all_zero(task.content_root) ||
      all_zero(task.cluster_uuid) || task.expected_locator_epoch == 0 ||
      task.source_encoding_generation == 0 || task.source_layout_epoch == 0 ||
      task.logical_length != codec::kMaximumLogicalExtent ||
      task.target_layout.pg_index != task.pg_index ||
      task.target_layout.layout_epoch < task.source_layout_epoch ||
      task.target_encoding_generation <= task.source_encoding_generation) {
    return Errc::invalid_task;
  }
  if (task.source_protection != SourceProtection::rep2 &&
      task.source_protection != SourceProtection::rep3) {
    return Errc::invalid_task;
  }
  const auto& geometry = task.target_layout.geometry;
  if (!accepted_geometry(geometry)) return Errc::not_coldifiable;
  const auto codec_geometry = codec::geometry(geometry.matrix_id);
  if (!codec_geometry || codec_geometry->replicated() ||
      codec_geometry->data_shards != geometry.k ||
      codec_geometry->parity_shards != geometry.m ||
      task.target_layout.targets.size() != geometry.width()) {
    return Errc::invalid_task;
  }
  std::set<Uuid> nodes;
  std::set<Uuid> devices;
  for (const auto& target : task.target_layout.targets) {
    if (all_zero(target.storage_node_uuid) || all_zero(target.device_uuid) ||
        !nodes.insert(target.storage_node_uuid).second ||
        !devices.insert(target.device_uuid).second) {
      return Errc::invalid_task;
    }
  }
  return Errc::none;
}

std::size_t seal_count(const Progress& progress) noexcept {
  return static_cast<std::size_t>(std::count_if(
      progress.seals.begin(), progress.seals.end(),
      [](const auto& seal) { return seal.has_value(); }));
}

bool valid_phase(Phase phase) noexcept {
  return phase == Phase::prepared || phase == Phase::sealing ||
         phase == Phase::sealed || phase == Phase::committed;
}

bool valid_progress(const Progress& progress) {
  if (progress.operation_id == 0 || all_zero(progress.task_fingerprint) ||
      !valid_phase(progress.phase) || progress.seals.empty() ||
      progress.seals.size() > codec::kMaximumShards) {
    return false;
  }
  const auto count = seal_count(progress);
  if (progress.phase == Phase::prepared) {
    return count == 0 && progress.committed_locator_epoch == 0;
  }
  if (progress.phase == Phase::sealing) {
    return count != 0 && count < progress.seals.size() &&
           progress.committed_locator_epoch == 0;
  }
  if (progress.phase == Phase::sealed) {
    return count == progress.seals.size() &&
           progress.committed_locator_epoch == 0;
  }
  return count == progress.seals.size() &&
         progress.committed_locator_epoch != 0;
}

Errc monotonic_update(const Progress& prior, const Progress& next) {
  if (!valid_progress(prior) || !valid_progress(next)) {
    return Errc::corrupt_progress;
  }
  if (prior.operation_id != next.operation_id ||
      prior.task_fingerprint != next.task_fingerprint ||
      prior.seals.size() != next.seals.size()) {
    return Errc::operation_conflict;
  }
  if (static_cast<std::uint8_t>(next.phase) <
      static_cast<std::uint8_t>(prior.phase)) {
    return Errc::operation_conflict;
  }
  for (std::size_t index = 0; index != prior.seals.size(); ++index) {
    if (prior.seals[index] && prior.seals[index] != next.seals[index]) {
      return Errc::operation_conflict;
    }
  }
  if (prior.committed_locator_epoch != 0 &&
      prior.committed_locator_epoch != next.committed_locator_epoch) {
    return Errc::operation_conflict;
  }
  return Errc::none;
}

Bytes encode_progress(const Progress& progress) {
  if (!valid_progress(progress)) return {};
  Writer writer;
  writer.text(kProgressMagic);
  writer.u32(kProgressVersion);
  writer.u64(progress.operation_id);
  writer.fixed(progress.task_fingerprint);
  writer.u8(static_cast<std::uint8_t>(progress.phase));
  writer.u8(static_cast<std::uint8_t>(progress.seals.size()));
  writer.u64(progress.committed_locator_epoch);
  for (const auto& optional_seal : progress.seals) {
    writer.u8(optional_seal ? 1 : 0);
    if (!optional_seal) continue;
    const auto& shard = optional_seal->location;
    writer.fixed(shard.storage_node);
    writer.fixed(shard.device);
    writer.u64(shard.segment_id);
    writer.u64(shard.byte_offset);
    writer.u32(shard.byte_length);
    writer.u32(shard.shard_index);
    writer.fixed(shard.payload_digest);
    writer.u64(shard.seal_sequence);
    auto receipt = format::encode_receipt(optional_seal->receipt);
    if (!receipt || receipt.value().size() > 4096) return {};
    writer.u32(static_cast<std::uint32_t>(receipt.value().size()));
    writer.span(receipt.value());
  }
  writer.fixed(manifest::blake3_256(writer.bytes()));
  return std::move(writer).take();
}

Result<Progress> decode_progress(std::span<const Byte> bytes,
                                 OperationId expected_operation) {
  if (bytes.size() < kProgressMagic.size() + 4 + 8 + 32 + 2 + 8 + 32 ||
      bytes.size() > kMaximumProgressBytes) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 checksum{};
  std::copy(bytes.end() - 32, bytes.end(), checksum.begin());
  if (manifest::blake3_256(body) != checksum) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  Reader reader(body);
  std::uint32_t version{};
  std::uint8_t phase{};
  std::uint8_t count{};
  Progress progress;
  if (!reader.text(kProgressMagic) || !reader.u32(version) ||
      version != kProgressVersion || !reader.u64(progress.operation_id) ||
      progress.operation_id != expected_operation ||
      !reader.fixed(progress.task_fingerprint) || !reader.u8(phase) ||
      !reader.u8(count) || count == 0 || count > codec::kMaximumShards ||
      !reader.u64(progress.committed_locator_epoch)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  progress.phase = static_cast<Phase>(phase);
  progress.seals.resize(count);
  for (std::size_t index = 0; index != count; ++index) {
    std::uint8_t present{};
    if (!reader.u8(present) || present > 1) {
      return Result<Progress>::failure(Errc::corrupt_progress);
    }
    if (present == 0) continue;
    locator::ShardSeal seal;
    std::uint32_t receipt_size{};
    Bytes receipt_bytes;
    if (!reader.fixed(seal.location.storage_node) ||
        !reader.fixed(seal.location.device) ||
        !reader.u64(seal.location.segment_id) ||
        !reader.u64(seal.location.byte_offset) ||
        !reader.u32(seal.location.byte_length) ||
        !reader.u32(seal.location.shard_index) ||
        !reader.fixed(seal.location.payload_digest) ||
        !reader.u64(seal.location.seal_sequence) ||
        !reader.u32(receipt_size) || receipt_size > 4096 ||
        !reader.take(receipt_size, receipt_bytes)) {
      return Result<Progress>::failure(Errc::corrupt_progress);
    }
    auto receipt = format::decode_receipt(receipt_bytes);
    if (!receipt) return Result<Progress>::failure(Errc::corrupt_progress);
    seal.receipt = std::move(receipt).value();
    progress.seals[index] = std::move(seal);
  }
  if (reader.remaining() != 0 || !valid_progress(progress)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  return Result<Progress>::success(std::move(progress));
}

bool read_exact(int descriptor, std::span<Byte> output) noexcept {
  std::size_t offset = 0;
  while (offset != output.size()) {
    const auto result = ::pread(descriptor, output.data() + offset,
                                output.size() - offset,
                                static_cast<off_t>(offset));
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    offset += static_cast<std::size_t>(result);
  }
  return true;
}

bool write_exact(int descriptor, std::span<const Byte> input) noexcept {
  std::size_t offset = 0;
  while (offset != input.size()) {
    const auto result = ::write(descriptor, input.data() + offset,
                                input.size() - offset);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    offset += static_cast<std::size_t>(result);
  }
  return true;
}

std::string record_name(OperationId operation) {
  return "operation-" + std::to_string(operation) + ".progress";
}

Result<std::optional<Progress>> load_file(int directory_descriptor,
                                          OperationId operation) {
  if (operation == 0) {
    return Result<std::optional<Progress>>::failure(Errc::invalid_task);
  }
  const auto name = record_name(operation);
  const int raw = ::openat(directory_descriptor, name.c_str(),
                           O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (raw < 0) {
    if (errno == ENOENT) {
      return Result<std::optional<Progress>>::success(std::nullopt);
    }
    return Result<std::optional<Progress>>::failure(Errc::journal_failure);
  }
  FileDescriptor descriptor(raw);
  struct stat metadata {};
  if (::fstat(raw, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
      metadata.st_size <= 0 ||
      static_cast<std::uint64_t>(metadata.st_size) > kMaximumProgressBytes) {
    return Result<std::optional<Progress>>::failure(Errc::corrupt_progress);
  }
  Bytes bytes(static_cast<std::size_t>(metadata.st_size));
  if (!read_exact(raw, bytes)) {
    return Result<std::optional<Progress>>::failure(Errc::journal_failure);
  }
  auto decoded = decode_progress(bytes, operation);
  if (!decoded) {
    return Result<std::optional<Progress>>::failure(decoded.error());
  }
  return Result<std::optional<Progress>>::success(
      std::optional<Progress>(std::move(decoded).value()));
}

bool same_source(const locator::PinnedLocator& current,
                 const ConversionTask& task) noexcept {
  const auto& encoding = current.encoding();
  const auto parity = task.source_protection == SourceProtection::rep2 ? 1U : 2U;
  return current.key() == task.object &&
         current.epoch() == task.expected_locator_epoch &&
         encoding.object() == task.object &&
         encoding.cluster_uuid() == task.cluster_uuid &&
         encoding.extent_index() == task.extent_index &&
         encoding.generation() == task.source_encoding_generation &&
         encoding.layout_epoch() == task.source_layout_epoch &&
         encoding.data_shards() == 1 && encoding.parity_shards() == parity &&
         encoding.shards().size() == parity + 1;
}

bool seal_matches(const locator::ShardSeal& seal, const ConversionTask& task,
                  const codec::EncodedStripe& stripe,
                  std::size_t shard_index) noexcept {
  if (shard_index >= task.target_layout.targets.size() ||
      shard_index >= stripe.shards.size()) {
    return false;
  }
  const auto& target = task.target_layout.targets[shard_index];
  const auto& location = seal.location;
  const auto& receipt = seal.receipt;
  const auto digest = manifest::blake3_256(stripe.shards[shard_index]);
  return location.storage_node == target.storage_node_uuid &&
         location.device == target.device_uuid && location.segment_id != 0 &&
         location.byte_length == stripe.shards[shard_index].size() &&
         location.shard_index == shard_index &&
         location.payload_digest == digest &&
         location.seal_sequence == receipt.seal_sequence &&
         receipt.cluster_uuid == task.cluster_uuid &&
         receipt.object_id == task.object.content_id &&
         receipt.data_generation == task.object.object_generation &&
         receipt.extent_index == task.extent_index &&
         receipt.layout_epoch == task.target_layout.layout_epoch &&
         receipt.storage_node_uuid == target.storage_node_uuid &&
         receipt.device_uuid == target.device_uuid &&
         receipt.shard_index == shard_index &&
         receipt.k == task.target_layout.geometry.k &&
         receipt.m == task.target_layout.geometry.m &&
         receipt.payload_length == stripe.shards[shard_index].size() &&
         receipt.payload_blake3 == digest && receipt.seal_sequence != 0 &&
         static_cast<bool>(format::encode_receipt(receipt));
}

Result<codec::EncodedStripe> read_and_encode(HotReader& reader,
                                             const ConversionTask& task) {
  auto payload = reader.read_hot(task);
  if (!payload) return Result<codec::EncodedStripe>::failure(payload.error());
  if (payload.value().size() != task.logical_length ||
      manifest::blake3_256(payload.value()) != task.content_root) {
    return Result<codec::EncodedStripe>::failure(Errc::source_mismatch);
  }
  auto encoded = codec::encode(task.target_layout.geometry.matrix_id,
                               payload.value());
  if (!encoded || encoded.value().shards.size() !=
                      task.target_layout.geometry.width()) {
    return Result<codec::EncodedStripe>::failure(Errc::codec_failure);
  }
  return Result<codec::EncodedStripe>::success(std::move(encoded).value());
}

locator::EncodingCandidate candidate_from(const ConversionTask& task,
                                           const Progress& progress) {
  locator::EncodingCandidate candidate;
  candidate.object = task.object;
  candidate.cluster_uuid = task.cluster_uuid;
  candidate.layout_epoch = task.target_layout.layout_epoch;
  candidate.extent_index = task.extent_index;
  candidate.encoding_generation = task.target_encoding_generation;
  candidate.data_shards = task.target_layout.geometry.k;
  candidate.parity_shards = task.target_layout.geometry.m;
  for (const auto& seal : progress.seals) candidate.shards.push_back(*seal);
  return candidate;
}

}  // namespace

LayoutDecision community_layout(placement::Policy policy,
                                std::size_t storage_nodes) noexcept {
  if (storage_nodes < 2 || storage_nodes > 4) {
    return {LayoutDisposition::unsupported_topology, std::nullopt};
  }
  if (policy == placement::Policy::raid5) {
    if (storage_nodes == 2) {
      return {LayoutDisposition::rep2_only, std::nullopt};
    }
    return {LayoutDisposition::cold,
            storage_nodes == 3 ? distributed::cold::kCold2Plus1
                               : distributed::cold::kCold3Plus1};
  }
  if (policy == placement::Policy::raid6) {
    if (storage_nodes == 2) {
      return {LayoutDisposition::unavailable, std::nullopt};
    }
    if (storage_nodes == 3) {
      return {LayoutDisposition::rep3_only, std::nullopt};
    }
    return {LayoutDisposition::cold, distributed::cold::kCold2Plus2};
  }
  return {LayoutDisposition::unavailable, std::nullopt};
}

struct MemoryJournal::Impl {
  std::mutex mutex;
  std::map<OperationId, Progress> records;
};

MemoryJournal::MemoryJournal() : impl_(std::make_unique<Impl>()) {}
MemoryJournal::~MemoryJournal() = default;
MemoryJournal::MemoryJournal(MemoryJournal&&) noexcept = default;
MemoryJournal& MemoryJournal::operator=(MemoryJournal&&) noexcept = default;

Result<std::optional<Progress>> MemoryJournal::load(OperationId operation_id) {
  if (!impl_ || operation_id == 0) {
    return Result<std::optional<Progress>>::failure(Errc::invalid_task);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->records.find(operation_id);
  if (found == impl_->records.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status MemoryJournal::store(const Progress& progress) {
  if (!impl_ || !valid_progress(progress)) {
    return Status::failure(Errc::corrupt_progress);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->records.find(progress.operation_id);
  if (found != impl_->records.end()) {
    const auto error = monotonic_update(found->second, progress);
    if (error != Errc::none) return Status::failure(error);
  }
  impl_->records.insert_or_assign(progress.operation_id, progress);
  return Status::success();
}

struct FileJournal::Impl {
  std::filesystem::path directory;
  FileDescriptor directory_descriptor;
  FileDescriptor lock_descriptor;
  std::mutex mutex;
};

FileJournal::FileJournal(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
FileJournal::~FileJournal() = default;
FileJournal::FileJournal(FileJournal&&) noexcept = default;
FileJournal& FileJournal::operator=(FileJournal&&) noexcept = default;

Result<std::unique_ptr<FileJournal>> FileJournal::open(
    std::filesystem::path directory) {
  if (directory.empty()) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::invalid_task);
  }
  std::error_code filesystem_error;
  std::filesystem::create_directories(directory, filesystem_error);
  if (filesystem_error) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  FileDescriptor directory_descriptor(
      ::open(directory.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW));
  if (!directory_descriptor) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  FileDescriptor lock_descriptor(::openat(
      directory_descriptor.get(), "coldifier.lock",
      O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!lock_descriptor) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  if (::flock(lock_descriptor.get(), LOCK_EX | LOCK_NB) != 0) {
    return Result<std::unique_ptr<FileJournal>>::failure(
        errno == EWOULDBLOCK ? Errc::journal_busy : Errc::journal_failure);
  }
  auto implementation = std::make_unique<Impl>();
  implementation->directory = std::filesystem::absolute(directory);
  implementation->directory_descriptor = std::move(directory_descriptor);
  implementation->lock_descriptor = std::move(lock_descriptor);
  return Result<std::unique_ptr<FileJournal>>::success(
      std::unique_ptr<FileJournal>(
          new FileJournal(std::move(implementation))));
}

Result<std::optional<Progress>> FileJournal::load(OperationId operation_id) {
  if (!impl_) {
    return Result<std::optional<Progress>>::failure(Errc::journal_failure);
  }
  std::lock_guard lock(impl_->mutex);
  return load_file(impl_->directory_descriptor.get(), operation_id);
}

Status FileJournal::store(const Progress& progress) {
  if (!impl_ || !valid_progress(progress)) {
    return Status::failure(Errc::corrupt_progress);
  }
  std::lock_guard lock(impl_->mutex);
  auto prior = load_file(impl_->directory_descriptor.get(),
                         progress.operation_id);
  if (!prior) return Status::failure(prior.error());
  if (prior.value()) {
    const auto error = monotonic_update(*prior.value(), progress);
    if (error != Errc::none) return Status::failure(error);
  }
  const auto encoded = encode_progress(progress);
  if (encoded.empty()) return Status::failure(Errc::corrupt_progress);
  const auto final_name = record_name(progress.operation_id);
  const auto temporary_name = final_name + ".tmp";
  FileDescriptor temporary(::openat(
      impl_->directory_descriptor.get(), temporary_name.c_str(),
      O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!temporary || !write_exact(temporary.get(), encoded) ||
      ::fdatasync(temporary.get()) != 0 ||
      ::renameat(impl_->directory_descriptor.get(), temporary_name.c_str(),
                 impl_->directory_descriptor.get(), final_name.c_str()) != 0 ||
      ::fsync(impl_->directory_descriptor.get()) != 0) {
    const int ignored = ::unlinkat(impl_->directory_descriptor.get(),
                                   temporary_name.c_str(), 0);
    static_cast<void>(ignored);
    return Status::failure(Errc::journal_failure);
  }
  return Status::success();
}

HotStoreReader::HotStoreReader(
    const distributed::hot::HotRecordStore& store) noexcept
    : store_(&store) {}

Result<Bytes> HotStoreReader::read_hot(const ConversionTask& task) {
  if (store_ == nullptr) return Result<Bytes>::failure(Errc::source_unavailable);
  distributed::hot::RecordKey key{task.object.content_id,
                                  task.object.object_generation,
                                  task.extent_index};
  auto payload = store_->read(key);
  if (!payload) return Result<Bytes>::failure(Errc::source_unavailable);
  return Result<Bytes>::success(std::move(payload).value());
}

PgLocatorPublisher::PgLocatorPublisher(
    locator::PgLocatorJournal& journal) noexcept
    : journal_(&journal) {}

Result<locator::LocatorEpoch> PgLocatorPublisher::publish(
    OperationId operation_id, const ConversionTask& task,
    const locator::SealedEncoding& replacement) {
  static_cast<void>(operation_id);
  if (journal_ == nullptr) {
    return Result<locator::LocatorEpoch>::failure(Errc::locator_unavailable);
  }
  auto current = journal_->pin(task.object);
  if (!current) {
    return Result<locator::LocatorEpoch>::failure(Errc::locator_unavailable);
  }
  if (current.value().encoding() == replacement) {
    return Result<locator::LocatorEpoch>::success(current.value().epoch());
  }
  if (!same_source(current.value(), task)) {
    return Result<locator::LocatorEpoch>::failure(Errc::locator_conflict);
  }
  auto published = journal_->compare_exchange(
      task.object, task.expected_locator_epoch, replacement);
  if (published) {
    return Result<locator::LocatorEpoch>::success(published.value());
  }
  if (published.error().code == locator::LocatorErrc::stale_epoch) {
    auto replay = journal_->pin(task.object);
    if (replay && replay.value().encoding() == replacement) {
      return Result<locator::LocatorEpoch>::success(replay.value().epoch());
    }
    return Result<locator::LocatorEpoch>::failure(Errc::locator_conflict);
  }
  if (published.error().code == locator::LocatorErrc::io_error ||
      published.error().code == locator::LocatorErrc::busy) {
    return Result<locator::LocatorEpoch>::failure(Errc::locator_unavailable);
  }
  return Result<locator::LocatorEpoch>::failure(Errc::locator_conflict);
}

Executor::Executor(Journal& journal, HotReader& reader,
                   ShardStore& shard_store,
                   LocatorPublisher& locator_publisher) noexcept
    : journal_(&journal),
      reader_(&reader),
      shard_store_(&shard_store),
      locator_(&locator_publisher) {}

Result<AdvanceResult> Executor::advance(const ConversionTask& task) {
  const auto task_error = validate_task(task);
  if (task_error != Errc::none) {
    return Result<AdvanceResult>::failure(task_error);
  }
  const auto identity = fingerprint(task);
  auto loaded = journal_->load(task.operation_id);
  if (!loaded) return Result<AdvanceResult>::failure(loaded.error());
  if (!loaded.value()) {
    auto encoded = read_and_encode(*reader_, task);
    if (!encoded) return Result<AdvanceResult>::failure(encoded.error());
    Progress progress;
    progress.operation_id = task.operation_id;
    progress.task_fingerprint = identity;
    progress.seals.resize(task.target_layout.geometry.width());
    if (const auto status = journal_->store(progress); !status) {
      return Result<AdvanceResult>::failure(status.code);
    }
    return Result<AdvanceResult>::success(
        {Outcome::advanced, Phase::prepared, 0, 0});
  }

  Progress progress = std::move(*loaded.value());
  if (progress.task_fingerprint != identity ||
      progress.seals.size() != task.target_layout.geometry.width()) {
    return Result<AdvanceResult>::failure(Errc::operation_conflict);
  }
  if (progress.phase == Phase::committed) {
    return Result<AdvanceResult>::success(
        {Outcome::already_complete, Phase::committed,
         progress.seals.size(), progress.committed_locator_epoch});
  }
  if (progress.phase == Phase::prepared || progress.phase == Phase::sealing) {
    auto stripe = read_and_encode(*reader_, task);
    if (!stripe) return Result<AdvanceResult>::failure(stripe.error());
    const auto missing = std::find_if(progress.seals.begin(),
                                      progress.seals.end(),
                                      [](const auto& value) { return !value; });
    if (missing == progress.seals.end()) {
      return Result<AdvanceResult>::failure(Errc::corrupt_progress);
    }
    const auto index = static_cast<std::size_t>(
        std::distance(progress.seals.begin(), missing));
    const auto& payload = stripe.value().shards[index];
    SealRequest request{
        task.operation_id,
        task.object,
        task.cluster_uuid,
        task.extent_index,
        task.target_layout.layout_epoch,
        task.target_encoding_generation,
        task.target_layout.geometry.k,
        task.target_layout.geometry.m,
        static_cast<std::uint8_t>(index),
        task.target_layout.targets[index],
        payload,
        manifest::blake3_256(payload),
    };
    auto sealed = shard_store_->seal(request);
    if (!sealed) return Result<AdvanceResult>::failure(sealed.error());
    if (!seal_matches(sealed.value(), task, stripe.value(), index)) {
      return Result<AdvanceResult>::failure(Errc::invalid_seal);
    }
    progress.seals[index] = std::move(sealed).value();
    const auto count = seal_count(progress);
    progress.phase = count == progress.seals.size() ? Phase::sealed
                                                    : Phase::sealing;
    if (const auto status = journal_->store(progress); !status) {
      return Result<AdvanceResult>::failure(status.code);
    }
    return Result<AdvanceResult>::success(
        {Outcome::advanced, progress.phase, count, 0});
  }

  if (progress.phase != Phase::sealed) {
    return Result<AdvanceResult>::failure(Errc::corrupt_progress);
  }
  auto candidate = candidate_from(task, progress);
  auto protected_encoding = locator::SealedEncoding::seal(candidate);
  if (!protected_encoding) {
    return Result<AdvanceResult>::failure(Errc::invalid_seal);
  }
  auto published = locator_->publish(task.operation_id, task,
                                     protected_encoding.value());
  if (!published) return Result<AdvanceResult>::failure(published.error());
  progress.phase = Phase::committed;
  progress.committed_locator_epoch = published.value();
  if (const auto status = journal_->store(progress); !status) {
    return Result<AdvanceResult>::failure(status.code);
  }
  return Result<AdvanceResult>::success(
      {Outcome::completed, Phase::committed, progress.seals.size(),
       progress.committed_locator_epoch});
}

Result<std::optional<Progress>> Executor::progress(
    OperationId operation_id) {
  return journal_->load(operation_id);
}

}  // namespace harnessfs::coldifier
