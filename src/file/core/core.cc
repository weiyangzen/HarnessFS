#include <harnessfs/file/core/core.hpp>

#include <algorithm>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <shared_mutex>

namespace harnessfs::file::core {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

class Encoder {
 public:
  void raw(std::span<const Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }

  void u16(std::uint16_t value) {
    bytes_.push_back(static_cast<Byte>(value >> 8U));
    bytes_.push_back(static_cast<Byte>(value));
  }

  void u64(std::uint64_t value) {
    for (unsigned shift = 64; shift != 0; shift -= 8) {
      bytes_.push_back(static_cast<Byte>(value >> (shift - 8)));
    }
  }

  void length(std::size_t value) { u64(static_cast<std::uint64_t>(value)); }

  void bytes(std::span<const Byte> value) {
    length(value.size());
    raw(value);
  }

  void values(const std::set<std::uint64_t>& value) {
    length(value.size());
    for (const auto element : value) {
      u64(element);
    }
  }

  [[nodiscard]] Bytes finish() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

Status failure(PublicationErrc code, std::uint64_t subject = 0,
               std::uint64_t expected = 0, std::uint64_t actual = 0) {
  return {{code, subject, expected, actual, {}}};
}

}  // namespace

bool StagedGeneration::fully_protected() const noexcept {
  return required_domains == durable_receipts;
}

std::vector<std::uint64_t> StagedGeneration::missing_domains() const {
  std::vector<std::uint64_t> missing;
  std::set_difference(required_domains.begin(), required_domains.end(),
                      durable_receipts.begin(), durable_receipts.end(),
                      std::back_inserter(missing));
  return missing;
}

Bytes encode_manifest(const Manifest& manifest) {
  Encoder encoder;
  constexpr std::array<Byte, 4> magic{'H', 'F', 'F', 'M'};
  encoder.raw(magic);
  encoder.u16(kManifestFormatVersion);
  encoder.raw(manifest.root);
  encoder.u64(manifest.logical_size);
  encoder.length(manifest.leaves.size());
  for (const auto& leaf : manifest.leaves) {
    encoder.raw(leaf.extent.content_id);
    encoder.u64(leaf.extent.object_generation);
    encoder.u64(leaf.logical_offset);
    encoder.u64(leaf.logical_length);
    encoder.raw(leaf.content_root);
  }
  return std::move(encoder).finish();
}

struct PublicationCore::Impl {
  explicit Impl(PublicationConfig initial_config)
      : config(initial_config), cluster_epoch(initial_config.cluster_epoch),
        term(initial_config.term) {}

  PublicationConfig config;
  mutable std::shared_mutex mutex;
  std::uint64_t cluster_epoch;
  std::uint64_t term;
  std::uint64_t namespace_sequence{};
  std::uint64_t next_stage{1};
  std::map<ObjectKey, ExtentObject> extents;
  std::map<ObjectId, Bytes> manifest_objects;
  std::map<std::uint64_t, std::uint64_t> write_epochs;
  std::map<std::uint64_t, StagedGeneration> staging;
  std::map<std::uint64_t, std::map<std::uint64_t, FileGeneration>> generations;

  [[nodiscard]] std::uint64_t visible_generation_number(
      std::uint64_t inode) const {
    const auto found = generations.find(inode);
    if (found == generations.end() || found->second.empty()) {
      return 0;
    }
    return found->second.rbegin()->first;
  }

  [[nodiscard]] Status validate_control(ControlAuthority authority) const {
    if (authority.cluster_epoch != cluster_epoch) {
      return failure(PublicationErrc::stale_cluster_epoch, 0, cluster_epoch,
                     authority.cluster_epoch);
    }
    if (authority.term != term) {
      return failure(PublicationErrc::stale_term, 0, term, authority.term);
    }
    return {};
  }

  [[nodiscard]] Status validate_write(WriteAuthority authority,
                                      std::uint64_t inode) const {
    if (const auto status = validate_control(authority.control()); !status) {
      return status;
    }
    if (authority.inode != inode) {
      return failure(PublicationErrc::wrong_authority_inode, inode, inode,
                     authority.inode);
    }
    const auto found = write_epochs.find(inode);
    const auto current = found == write_epochs.end() ? 0 : found->second;
    if (current == 0 || authority.write_epoch != current) {
      return failure(PublicationErrc::stale_write_epoch, inode, current,
                     authority.write_epoch);
    }
    return {};
  }
};

PublicationCore::PublicationCore() noexcept = default;
PublicationCore::~PublicationCore() = default;
PublicationCore::PublicationCore(PublicationCore&&) noexcept = default;
PublicationCore& PublicationCore::operator=(PublicationCore&&) noexcept = default;

PublicationCore::PublicationCore(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<PublicationCore> PublicationCore::create(PublicationConfig config) {
  if (config.cluster_epoch == 0 || config.term == 0 ||
      config.maximum_manifest_extents == 0) {
    return Result<PublicationCore>::failure(PublicationErrc::invalid_config);
  }
  return Result<PublicationCore>::success(
      PublicationCore(std::make_unique<Impl>(config)));
}

Result<bool> PublicationCore::register_extent(ExtentObject extent) {
  if (!impl_ || all_zero(extent.key.content_id) ||
      extent.key.object_generation == 0 || all_zero(extent.content_root) ||
      extent.payload.empty()) {
    return Result<bool>::failure(PublicationErrc::invalid_argument);
  }
  if (extent.payload.size() > kMaximumExtentSize) {
    return Result<bool>::failure(PublicationErrc::resource_limit, 0,
                                 kMaximumExtentSize, extent.payload.size());
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->extents.find(extent.key);
  if (found != impl_->extents.end()) {
    if (found->second == extent) {
      return Result<bool>::success(false);
    }
    return Result<bool>::failure(PublicationErrc::immutable_conflict,
                                 extent.key.object_generation);
  }
  impl_->extents.emplace(extent.key, std::move(extent));
  return Result<bool>::success(true);
}

Result<StagedGeneration> PublicationCore::stage(
    std::uint64_t inode, Manifest manifest,
    std::span<const std::uint64_t> required_domains) {
  if (!impl_ || inode == 0) {
    return Result<StagedGeneration>::failure(PublicationErrc::invalid_inode,
                                             inode);
  }
  if (required_domains.empty()) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::empty_protection_set);
  }
  std::set<std::uint64_t> domains(required_domains.begin(),
                                  required_domains.end());
  if (domains.contains(0)) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::invalid_protection_domain);
  }
  if (all_zero(manifest.root)) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::malformed_manifest);
  }

  std::unique_lock lock(impl_->mutex);
  if (manifest.leaves.size() > impl_->config.maximum_manifest_extents) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::resource_limit, inode,
        impl_->config.maximum_manifest_extents, manifest.leaves.size());
  }
  std::uint64_t previous_end = 0;
  bool first = true;
  for (const auto& leaf : manifest.leaves) {
    if (leaf.logical_length == 0 ||
        leaf.logical_offset >
            std::numeric_limits<std::uint64_t>::max() - leaf.logical_length) {
      return Result<StagedGeneration>::failure(
          PublicationErrc::malformed_manifest, inode);
    }
    const auto leaf_end = leaf.logical_offset + leaf.logical_length;
    if ((!first && leaf.logical_offset < previous_end) ||
        leaf_end > manifest.logical_size) {
      return Result<StagedGeneration>::failure(
          PublicationErrc::malformed_manifest, inode);
    }
    const auto object = impl_->extents.find(leaf.extent);
    if (object == impl_->extents.end()) {
      return Result<StagedGeneration>::failure(PublicationErrc::unknown_extent,
                                               leaf.extent.object_generation);
    }
    if (leaf.content_root != object->second.content_root ||
        leaf.logical_length != object->second.payload.size()) {
      return Result<StagedGeneration>::failure(
          PublicationErrc::malformed_manifest,
          leaf.extent.object_generation);
    }
    first = false;
    previous_end = leaf_end;
  }

  auto manifest_bytes = encode_manifest(manifest);
  const auto existing_root = impl_->manifest_objects.find(manifest.root);
  if (existing_root != impl_->manifest_objects.end() &&
      existing_root->second != manifest_bytes) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::immutable_conflict);
  }
  if (impl_->next_stage == std::numeric_limits<std::uint64_t>::max()) {
    return Result<StagedGeneration>::failure(
        PublicationErrc::counter_exhausted);
  }

  const auto id = impl_->next_stage;
  StagedGeneration staged{id, inode, std::move(manifest),
                          std::move(manifest_bytes), std::move(domains), {}};
  if (existing_root == impl_->manifest_objects.end()) {
    impl_->manifest_objects.emplace(staged.manifest.root,
                                    staged.manifest_bytes);
  }
  impl_->staging.emplace(id, staged);
  ++impl_->next_stage;
  return Result<StagedGeneration>::success(std::move(staged));
}

Result<bool> PublicationCore::record_receipt(std::uint64_t stage,
                                             std::uint64_t domain) {
  if (!impl_) {
    return Result<bool>::failure(PublicationErrc::unknown_stage, stage);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<bool>::failure(PublicationErrc::unknown_stage, stage);
  }
  if (!found->second.required_domains.contains(domain)) {
    return Result<bool>::failure(PublicationErrc::unexpected_receipt, stage,
                                 0, domain);
  }
  return Result<bool>::success(
      found->second.durable_receipts.insert(domain).second);
}

Result<StagedGeneration> PublicationCore::discard_stage(std::uint64_t stage) {
  if (!impl_) {
    return Result<StagedGeneration>::failure(PublicationErrc::unknown_stage,
                                             stage);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<StagedGeneration>::failure(PublicationErrc::unknown_stage,
                                             stage);
  }
  auto discarded = std::move(found->second);
  impl_->staging.erase(found);
  return Result<StagedGeneration>::success(std::move(discarded));
}

Result<WriteAuthority> PublicationCore::acquire_write(std::uint64_t inode) {
  if (!impl_ || inode == 0) {
    return Result<WriteAuthority>::failure(PublicationErrc::invalid_inode,
                                           inode);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->write_epochs.find(inode);
  const auto current = found == impl_->write_epochs.end() ? 0 : found->second;
  if (current == std::numeric_limits<std::uint64_t>::max()) {
    return Result<WriteAuthority>::failure(
        PublicationErrc::counter_exhausted, inode);
  }
  const auto next = current + 1;
  impl_->write_epochs[inode] = next;
  return Result<WriteAuthority>::success(
      {impl_->cluster_epoch, impl_->term, inode, next});
}

Status PublicationCore::elect(std::uint64_t proposed_term) {
  if (!impl_) {
    return failure(PublicationErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  if (proposed_term <= impl_->term) {
    return failure(PublicationErrc::term_not_increasing, 0, impl_->term + 1,
                   proposed_term);
  }
  impl_->term = proposed_term;
  return {};
}

Status PublicationCore::recover(std::uint64_t proposed_cluster_epoch) {
  if (!impl_) {
    return failure(PublicationErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  if (proposed_cluster_epoch <= impl_->cluster_epoch) {
    return failure(PublicationErrc::cluster_epoch_not_increasing, 0,
                   impl_->cluster_epoch + 1, proposed_cluster_epoch);
  }
  impl_->cluster_epoch = proposed_cluster_epoch;
  return {};
}

Result<FileGeneration> PublicationCore::publish(
    std::uint64_t stage, std::uint64_t expected_generation,
    WriteAuthority authority) {
  if (!impl_) {
    return Result<FileGeneration>::failure(PublicationErrc::unknown_stage,
                                           stage);
  }
  std::unique_lock lock(impl_->mutex);
  const auto staged = impl_->staging.find(stage);
  if (staged == impl_->staging.end()) {
    return Result<FileGeneration>::failure(PublicationErrc::unknown_stage,
                                           stage);
  }
  if (const auto status = impl_->validate_write(authority, staged->second.inode);
      !status) {
    return Result<FileGeneration>::failure(
        status.error.code, status.error.subject, status.error.expected,
        status.error.actual, status.error.details);
  }
  if (!staged->second.fully_protected()) {
    return Result<FileGeneration>::failure(
        PublicationErrc::incomplete_protection, stage, 0, 0,
        staged->second.missing_domains());
  }
  const auto current =
      impl_->visible_generation_number(staged->second.inode);
  if (current != expected_generation) {
    return Result<FileGeneration>::failure(PublicationErrc::generation_conflict,
                                           staged->second.inode,
                                           expected_generation, current);
  }
  if (current == std::numeric_limits<std::uint64_t>::max() ||
      impl_->namespace_sequence == std::numeric_limits<std::uint64_t>::max()) {
    return Result<FileGeneration>::failure(
        PublicationErrc::counter_exhausted, staged->second.inode);
  }

  const auto data_generation = current + 1;
  const auto sequence = impl_->namespace_sequence + 1;
  FileGeneration generation{staged->second.inode, data_generation,
                            staged->second.manifest,
                            staged->second.manifest_bytes, sequence};
  // try_emplace is the only potentially allocating state change. On failure,
  // the old root, sequence, and stage remain intact. Readers cannot observe the
  // insertion until this exclusive lock is released.
  auto& versions = impl_->generations[generation.inode];
  const auto [position, inserted] =
      versions.try_emplace(data_generation, generation);
  if (!inserted) {
    return Result<FileGeneration>::failure(PublicationErrc::generation_conflict,
                                           generation.inode, data_generation,
                                           position->first);
  }
  impl_->staging.erase(staged);
  impl_->namespace_sequence = sequence;
  return Result<FileGeneration>::success(std::move(generation));
}

std::optional<StagedGeneration> PublicationCore::stage_state(
    std::uint64_t stage) const {
  if (!impl_) {
    return std::nullopt;
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  return found == impl_->staging.end()
             ? std::nullopt
             : std::optional<StagedGeneration>(found->second);
}

std::optional<FileGeneration> PublicationCore::visible(
    std::uint64_t inode) const {
  if (!impl_) {
    return std::nullopt;
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->generations.find(inode);
  return found == impl_->generations.end() || found->second.empty()
             ? std::nullopt
             : std::optional<FileGeneration>(found->second.rbegin()->second);
}

std::optional<FileGeneration> PublicationCore::generation(
    std::uint64_t inode, std::uint64_t data_generation) const {
  if (!impl_) {
    return std::nullopt;
  }
  std::shared_lock lock(impl_->mutex);
  const auto versions = impl_->generations.find(inode);
  if (versions == impl_->generations.end()) {
    return std::nullopt;
  }
  const auto found = versions->second.find(data_generation);
  return found == versions->second.end()
             ? std::nullopt
             : std::optional<FileGeneration>(found->second);
}

Result<Bytes> PublicationCore::read(std::uint64_t inode,
                                    std::uint64_t logical_offset,
                                    std::size_t length) const {
  if (!impl_) {
    return Result<Bytes>::failure(PublicationErrc::no_visible_generation,
                                  inode);
  }
  std::shared_lock lock(impl_->mutex);
  const auto versions = impl_->generations.find(inode);
  if (versions == impl_->generations.end() || versions->second.empty()) {
    return Result<Bytes>::failure(PublicationErrc::no_visible_generation,
                                  inode);
  }
  const auto& manifest = versions->second.rbegin()->second.manifest;
  if (logical_offset >= manifest.logical_size || length == 0) {
    return Result<Bytes>::success({});
  }
  const auto available = manifest.logical_size - logical_offset;
  const auto requested = static_cast<std::uint64_t>(length);
  const auto result_length = std::min(available, requested);
  if (result_length > std::numeric_limits<std::size_t>::max()) {
    return Result<Bytes>::failure(PublicationErrc::resource_limit, inode);
  }
  Bytes result(static_cast<std::size_t>(result_length), 0);
  const auto read_end = logical_offset + result_length;
  auto it = std::upper_bound(
      manifest.leaves.begin(), manifest.leaves.end(), logical_offset,
      [](std::uint64_t off, const ManifestLeaf& leaf) {
        return off < leaf.logical_offset;
      });
  if (it != manifest.leaves.begin()) {
    auto prev = std::prev(it);
    if (prev->logical_offset + prev->logical_length > logical_offset) {
      it = prev;
    }
  }
  for (; it != manifest.leaves.end() && it->logical_offset < read_end; ++it) {
    const auto& leaf = *it;
    const auto leaf_end = leaf.logical_offset + leaf.logical_length;
    const auto overlap_start = std::max(logical_offset, leaf.logical_offset);
    const auto overlap_end = std::min(read_end, leaf_end);
    if (overlap_start >= overlap_end) {
      continue;
    }
    const auto object = impl_->extents.find(leaf.extent);
    if (object == impl_->extents.end()) {
      return Result<Bytes>::failure(PublicationErrc::unknown_extent,
                                    leaf.extent.object_generation);
    }
    const auto source_offset = overlap_start - leaf.logical_offset;
    const auto destination_offset = overlap_start - logical_offset;
    const auto count = overlap_end - overlap_start;
    std::copy_n(object->second.payload.begin() +
                    static_cast<std::ptrdiff_t>(source_offset),
                static_cast<std::ptrdiff_t>(count),
                result.begin() +
                    static_cast<std::ptrdiff_t>(destination_offset));
  }
  return Result<Bytes>::success(std::move(result));
}

Result<Bytes> PublicationCore::read_generation(std::uint64_t inode,
                                              std::uint64_t data_generation,
                                              std::uint64_t logical_offset,
                                              std::size_t length) const {
  if (!impl_) {
    return Result<Bytes>::failure(PublicationErrc::no_visible_generation,
                                  inode);
  }
  std::shared_lock lock(impl_->mutex);
  const auto versions = impl_->generations.find(inode);
  if (versions == impl_->generations.end()) {
    return Result<Bytes>::failure(PublicationErrc::no_visible_generation,
                                  inode);
  }
  const auto gen_it = versions->second.find(data_generation);
  if (gen_it == versions->second.end()) {
    return Result<Bytes>::failure(PublicationErrc::no_visible_generation,
                                  inode);
  }
  const auto& manifest = gen_it->second.manifest;
  if (logical_offset >= manifest.logical_size || length == 0) {
    return Result<Bytes>::success({});
  }
  const auto available = manifest.logical_size - logical_offset;
  const auto requested = static_cast<std::uint64_t>(length);
  const auto result_length = std::min(available, requested);
  if (result_length > std::numeric_limits<std::size_t>::max()) {
    return Result<Bytes>::failure(PublicationErrc::resource_limit, inode);
  }
  Bytes result(static_cast<std::size_t>(result_length), 0);
  const auto read_end = logical_offset + result_length;
  auto it = std::upper_bound(
      manifest.leaves.begin(), manifest.leaves.end(), logical_offset,
      [](std::uint64_t off, const ManifestLeaf& leaf) {
        return off < leaf.logical_offset;
      });
  if (it != manifest.leaves.begin()) {
    auto prev = std::prev(it);
    if (prev->logical_offset + prev->logical_length > logical_offset) {
      it = prev;
    }
  }
  for (; it != manifest.leaves.end() && it->logical_offset < read_end; ++it) {
    const auto& leaf = *it;
    const auto leaf_end = leaf.logical_offset + leaf.logical_length;
    const auto overlap_start = std::max(logical_offset, leaf.logical_offset);
    const auto overlap_end = std::min(read_end, leaf_end);
    if (overlap_start >= overlap_end) {
      continue;
    }
    const auto object = impl_->extents.find(leaf.extent);
    if (object == impl_->extents.end()) {
      return Result<Bytes>::failure(PublicationErrc::unknown_extent,
                                    leaf.extent.object_generation);
    }
    const auto source_offset = overlap_start - leaf.logical_offset;
    const auto destination_offset = overlap_start - logical_offset;
    const auto count = overlap_end - overlap_start;
    std::copy_n(object->second.payload.begin() +
                    static_cast<std::ptrdiff_t>(source_offset),
                static_cast<std::ptrdiff_t>(count),
                result.begin() +
                    static_cast<std::ptrdiff_t>(destination_offset));
  }
  return Result<Bytes>::success(std::move(result));
}

bool PublicationCore::extent_reachable(const ObjectKey& extent) const {
  if (!impl_) {
    return false;
  }
  std::shared_lock lock(impl_->mutex);
  for (const auto& [inode, versions] : impl_->generations) {
    static_cast<void>(inode);
    for (const auto& [number, generation] : versions) {
      static_cast<void>(number);
      if (std::any_of(generation.manifest.leaves.begin(),
                      generation.manifest.leaves.end(),
                      [&](const ManifestLeaf& leaf) {
                        return leaf.extent == extent;
                      })) {
        return true;
      }
    }
  }
  return false;
}

bool PublicationCore::manifest_root_reachable(const ObjectId& root) const {
  if (!impl_) {
    return false;
  }
  std::shared_lock lock(impl_->mutex);
  for (const auto& [inode, versions] : impl_->generations) {
    static_cast<void>(inode);
    for (const auto& [number, generation] : versions) {
      static_cast<void>(number);
      if (generation.manifest.root == root) {
        return true;
      }
    }
  }
  return false;
}

std::uint64_t PublicationCore::cluster_epoch() const noexcept {
  if (!impl_) {
    return 0;
  }
  std::shared_lock lock(impl_->mutex);
  return impl_->cluster_epoch;
}

std::uint64_t PublicationCore::term() const noexcept {
  if (!impl_) {
    return 0;
  }
  std::shared_lock lock(impl_->mutex);
  return impl_->term;
}

std::uint64_t PublicationCore::namespace_sequence() const noexcept {
  if (!impl_) {
    return 0;
  }
  std::shared_lock lock(impl_->mutex);
  return impl_->namespace_sequence;
}

ControlAuthority PublicationCore::control_authority() const noexcept {
  if (!impl_) {
    return {};
  }
  std::shared_lock lock(impl_->mutex);
  return {impl_->cluster_epoch, impl_->term};
}

Bytes PublicationCore::canonical_bytes() const {
  if (!impl_) {
    return {};
  }
  std::shared_lock lock(impl_->mutex);
  Encoder encoder;
  constexpr std::array<Byte, 4> magic{'H', 'F', 'S', 'P'};
  encoder.raw(magic);
  encoder.u16(kCanonicalFormatVersion);
  encoder.u64(impl_->cluster_epoch);
  encoder.u64(impl_->term);
  encoder.u64(impl_->config.cleanup_grace_sequences);
  encoder.u64(impl_->namespace_sequence);
  encoder.u64(impl_->next_stage);
  encoder.u64(1);  // next snapshot id in the reference model
  encoder.u64(1);  // next open-pin id in the reference model
  encoder.u64(1);  // next delete-intent id in the reference model

  encoder.length(impl_->write_epochs.size());
  for (const auto& [inode, epoch] : impl_->write_epochs) {
    encoder.u64(inode);
    encoder.u64(epoch);
  }
  encoder.length(impl_->staging.size());
  for (const auto& [id, stage] : impl_->staging) {
    encoder.u64(id);
    encoder.u64(stage.inode);
    encoder.bytes(stage.manifest_bytes);
    encoder.values(stage.required_domains);
    encoder.values(stage.durable_receipts);
  }
  encoder.length(impl_->generations.size());
  for (const auto& [inode, versions] : impl_->generations) {
    encoder.u64(inode);
    encoder.length(versions.size());
    for (const auto& [number, generation] : versions) {
      encoder.u64(number);
      encoder.bytes(generation.manifest_bytes);
      encoder.u64(generation.published_at_sequence);
    }
  }
  encoder.length(0);  // snapshots
  encoder.length(0);  // open pins
  encoder.length(0);  // tombstones
  encoder.length(0);  // delete intents
  encoder.length(0);  // deleted generations
  return std::move(encoder).finish();
}

}  // namespace harnessfs::file::core
