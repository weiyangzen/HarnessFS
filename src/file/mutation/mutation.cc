#include <harnessfs/file/mutation/mutation.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
#include <set>

namespace harnessfs::file::mutation {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<core::Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](core::Byte byte) { return byte == 0; });
}

bool checked_end(std::uint64_t offset, std::uint64_t length,
                 std::uint64_t& end) noexcept {
  if (offset > std::numeric_limits<std::uint64_t>::max() - length) {
    return false;
  }
  end = offset + length;
  return true;
}

std::vector<AllocationRange> normalize(
    std::vector<AllocationRange> ranges) {
  std::sort(ranges.begin(), ranges.end(), [](const auto& left,
                                             const auto& right) {
    return left.offset < right.offset;
  });
  std::vector<AllocationRange> result;
  for (const auto& range : ranges) {
    if (range.length == 0) {
      continue;
    }
    const auto end = range.offset + range.length;
    if (result.empty()) {
      result.push_back(range);
      continue;
    }
    auto& previous = result.back();
    const auto previous_end = previous.offset + previous.length;
    if (range.offset > previous_end) {
      result.push_back(range);
    } else if (end > previous_end) {
      previous.length = end - previous.offset;
    }
  }
  return result;
}

std::vector<AllocationRange> add_range(
    std::vector<AllocationRange> ranges, std::uint64_t offset,
    std::uint64_t length) {
  if (length != 0) {
    ranges.push_back({offset, length});
  }
  return normalize(std::move(ranges));
}

std::vector<AllocationRange> remove_range(
    const std::vector<AllocationRange>& ranges, std::uint64_t offset,
    std::uint64_t length) {
  const auto end = offset + length;
  std::vector<AllocationRange> result;
  for (const auto& range : ranges) {
    const auto range_end = range.offset + range.length;
    if (range_end <= offset || range.offset >= end) {
      result.push_back(range);
      continue;
    }
    if (range.offset < offset) {
      result.push_back({range.offset, offset - range.offset});
    }
    if (range_end > end) {
      result.push_back({end, range_end - end});
    }
  }
  return normalize(std::move(result));
}

std::vector<AllocationRange> trim_to(
    const std::vector<AllocationRange>& ranges, std::uint64_t size) {
  std::vector<AllocationRange> result;
  for (const auto& range : ranges) {
    if (range.offset >= size) {
      continue;
    }
    const auto end = range.offset + range.length;
    result.push_back({range.offset, std::min(end, size) - range.offset});
  }
  return result;
}

std::vector<AllocationRange> insert_gap(
    const std::vector<AllocationRange>& ranges, std::uint64_t offset,
    std::uint64_t length) {
  std::vector<AllocationRange> result;
  for (const auto& range : ranges) {
    const auto end = range.offset + range.length;
    if (end <= offset) {
      result.push_back(range);
    } else if (range.offset >= offset) {
      result.push_back({range.offset + length, range.length});
    } else {
      result.push_back({range.offset, offset - range.offset});
      result.push_back({offset + length, end - offset});
    }
  }
  return normalize(std::move(result));
}

std::vector<AllocationRange> collapse_gap(
    const std::vector<AllocationRange>& ranges, std::uint64_t offset,
    std::uint64_t length) {
  const auto end = offset + length;
  auto without = remove_range(ranges, offset, length);
  for (auto& range : without) {
    if (range.offset >= end) {
      range.offset -= length;
    }
  }
  return normalize(std::move(without));
}

std::uint64_t allocated_bytes(
    const std::vector<AllocationRange>& ranges) noexcept {
  std::uint64_t total = 0;
  for (const auto& range : ranges) {
    total += range.length;
  }
  return total;
}

template <class T>
Result<T> publication_failure(const core::PublicationError& error) {
  return Result<T>::failure(MutationErrc::publication_failure, error.subject,
                            error.expected, error.actual, error);
}

template <class T>
Result<T> integrity_failure(const core::PublicationError& error) {
  return Result<T>::failure(MutationErrc::integrity_failure, error.subject,
                            error.expected, error.actual, error);
}

bool supported_fallocate_mode(FallocateMode mode) noexcept {
  const auto bits = static_cast<std::uint32_t>(mode);
  constexpr auto keep = static_cast<std::uint32_t>(FallocateMode::keep_size);
  constexpr auto punch = static_cast<std::uint32_t>(FallocateMode::punch_hole);
  constexpr auto collapse =
      static_cast<std::uint32_t>(FallocateMode::collapse_range);
  constexpr auto zero = static_cast<std::uint32_t>(FallocateMode::zero_range);
  constexpr auto insert =
      static_cast<std::uint32_t>(FallocateMode::insert_range);
  return bits == 0 || bits == keep || bits == (punch | keep) ||
         bits == collapse || bits == zero || bits == (zero | keep) ||
         bits == insert;
}

}  // namespace

MutationRequest MutationRequest::open_truncate(std::uint64_t inode) {
  return {MutationKind::open_truncate, inode, 0, 0, {},
          FallocateMode::allocate};
}

MutationRequest MutationRequest::truncate(std::uint64_t inode,
                                          std::uint64_t size) {
  return {MutationKind::truncate, inode, 0, size, {},
          FallocateMode::allocate};
}

MutationRequest MutationRequest::append(std::uint64_t inode,
                                        core::Bytes data) {
  return {MutationKind::append, inode, 0, 0, std::move(data),
          FallocateMode::allocate};
}

MutationRequest MutationRequest::sparse_write(std::uint64_t inode,
                                              std::uint64_t offset,
                                              core::Bytes data) {
  return {MutationKind::sparse_write, inode, offset, 0, std::move(data),
          FallocateMode::allocate};
}

MutationRequest MutationRequest::fallocate(std::uint64_t inode,
                                           std::uint64_t offset,
                                           std::uint64_t length,
                                           FallocateMode mode) {
  return {MutationKind::fallocate, inode, offset, length, {}, mode};
}

struct MutationCoordinator::Impl {
  enum class OperationState : std::uint8_t { pending, committed, aborted };

  struct OperationRecord {
    MutationRequest request;
    core::WriteAuthority authority;
    std::set<std::uint64_t> required_domains;
    PreparedMutation prepared;
    OperationState state{OperationState::pending};
    CommitResult result;
  };

  Impl(IntegrityProvider& provider, MutationConfig initial_config,
       core::PublicationCore publication_core)
      : integrity(provider), config(initial_config),
        publication(std::move(publication_core)) {}

  IntegrityProvider& integrity;
  MutationConfig config;
  mutable std::mutex mutex;
  core::PublicationCore publication;
  std::map<core::ObjectId, MutationManifest> catalog;
  std::map<OperationId, OperationRecord> operations;

  [[nodiscard]] Result<AdmissionUsage> admit(
      const MutationManifest& manifest) const {
    if (manifest.data.logical_size > config.maximum_file_size) {
      return Result<AdmissionUsage>::failure(
          MutationErrc::no_space, manifest.data.logical_size,
          config.maximum_file_size, manifest.data.logical_size);
    }
    for (const auto& range : manifest.allocations) {
      const auto end = range.offset + range.length;
      if (end > config.maximum_file_size) {
        return Result<AdmissionUsage>::failure(
            MutationErrc::no_space, end, config.maximum_file_size, end);
      }
    }
    const auto logical = allocated_bytes(manifest.allocations);
    if (logical > config.maximum_logical_allocation) {
      return Result<AdmissionUsage>::failure(
          MutationErrc::no_space, logical,
          config.maximum_logical_allocation, logical);
    }
    if (logical != 0 &&
        config.raw_bytes_per_logical_byte >
            std::numeric_limits<std::uint64_t>::max() / logical) {
      return Result<AdmissionUsage>::failure(MutationErrc::no_space, logical,
                                             config.maximum_raw_allocation,
                                             UINT64_MAX);
    }
    const auto raw = logical * config.raw_bytes_per_logical_byte;
    if (raw > config.maximum_raw_allocation) {
      return Result<AdmissionUsage>::failure(
          MutationErrc::no_space, raw, config.maximum_raw_allocation, raw);
    }
    return Result<AdmissionUsage>::success({logical, raw});
  }

  [[nodiscard]] Result<MutationView> visible_locked(
      std::uint64_t inode) const {
    const auto generation = publication.visible(inode);
    if (!generation) {
      return Result<MutationView>::failure(
          MutationErrc::no_visible_generation, inode);
    }
    const auto manifest = catalog.find(generation->manifest.root);
    if (manifest == catalog.end() ||
        manifest->second.data != generation->manifest) {
      return Result<MutationView>::failure(
          MutationErrc::immutable_conflict, inode);
    }
    const auto usage = admit(manifest->second);
    if (!usage) {
      return Result<MutationView>::failure(
          usage.error().code, usage.error().subject, usage.error().expected,
          usage.error().actual, usage.error().publication);
    }
    return Result<MutationView>::success(
        {*generation, manifest->second.allocations, usage.value()});
  }

  [[nodiscard]] Result<core::ManifestLeaf> seal(
      core::Bytes payload, std::uint64_t logical_offset) {
    const auto expected = payload;
    auto sealed = integrity.seal_extent(std::move(payload));
    if (!sealed) {
      return integrity_failure<core::ManifestLeaf>(sealed.error());
    }
    if (sealed.value().payload != expected || expected.empty() ||
        expected.size() > core::kMaximumExtentSize ||
        all_zero(sealed.value().key.content_id) ||
        sealed.value().key.object_generation == 0 ||
        all_zero(sealed.value().content_root)) {
      return Result<core::ManifestLeaf>::failure(
          MutationErrc::integrity_failure, logical_offset,
          expected.size(), sealed.value().payload.size());
    }
    auto registered = publication.register_extent(sealed.value());
    if (!registered) {
      return publication_failure<core::ManifestLeaf>(registered.error());
    }
    return Result<core::ManifestLeaf>::success(
        {sealed.value().key, logical_offset, expected.size(),
         sealed.value().content_root});
  }

  [[nodiscard]] Result<std::vector<core::ManifestLeaf>> seal_bytes(
      std::span<const core::Byte> payload, std::uint64_t logical_offset) {
    std::vector<core::ManifestLeaf> leaves;
    std::size_t consumed = 0;
    while (consumed != payload.size()) {
      const auto remaining = payload.size() - consumed;
      const auto count = std::min<std::size_t>(remaining,
                                               core::kMaximumExtentSize);
      core::Bytes chunk(payload.begin() + static_cast<std::ptrdiff_t>(consumed),
                        payload.begin() +
                            static_cast<std::ptrdiff_t>(consumed + count));
      auto leaf = seal(std::move(chunk), logical_offset + consumed);
      if (!leaf) {
        return Result<std::vector<core::ManifestLeaf>>::failure(
            leaf.error().code, leaf.error().subject, leaf.error().expected,
            leaf.error().actual, leaf.error().publication);
      }
      leaves.push_back(std::move(leaf).value());
      consumed += count;
    }
    return Result<std::vector<core::ManifestLeaf>>::success(std::move(leaves));
  }

  [[nodiscard]] Result<core::ManifestLeaf> copy_slice(
      std::uint64_t inode, std::uint64_t offset, std::uint64_t length,
      std::uint64_t destination) {
    auto bytes = publication.read(inode, offset, static_cast<std::size_t>(length));
    if (!bytes) {
      return publication_failure<core::ManifestLeaf>(bytes.error());
    }
    return seal(std::move(bytes).value(), destination);
  }

  [[nodiscard]] Result<std::vector<core::ManifestLeaf>> remove_data(
      std::uint64_t inode, const std::vector<core::ManifestLeaf>& leaves,
      std::uint64_t offset, std::uint64_t length) {
    const auto end = offset + length;
    std::vector<core::ManifestLeaf> result;
    result.reserve(leaves.size());
    auto it = std::upper_bound(
        leaves.begin(), leaves.end(), offset,
        [](std::uint64_t off, const core::ManifestLeaf& l) {
          return off < l.logical_offset;
        });
    if (it != leaves.begin()) {
      auto prev = std::prev(it);
      if (prev->logical_offset + prev->logical_length > offset) it = prev;
    }
    result.insert(result.end(), leaves.begin(), it);
    for (; it != leaves.end() && it->logical_offset < end; ++it) {
      const auto& leaf = *it;
      const auto leaf_end = leaf.logical_offset + leaf.logical_length;
      if (leaf.logical_offset < offset) {
        auto prefix = copy_slice(inode, leaf.logical_offset,
                                 offset - leaf.logical_offset,
                                 leaf.logical_offset);
        if (!prefix) {
          return Result<std::vector<core::ManifestLeaf>>::failure(
              prefix.error().code, prefix.error().subject,
              prefix.error().expected, prefix.error().actual,
              prefix.error().publication);
        }
        result.push_back(std::move(prefix).value());
      }
      if (leaf_end > end) {
        auto suffix = copy_slice(inode, end, leaf_end - end, end);
        if (!suffix) {
          return Result<std::vector<core::ManifestLeaf>>::failure(
              suffix.error().code, suffix.error().subject,
              suffix.error().expected, suffix.error().actual,
              suffix.error().publication);
        }
        result.push_back(std::move(suffix).value());
      }
    }
    result.insert(result.end(), it, leaves.end());
    return Result<std::vector<core::ManifestLeaf>>::success(std::move(result));
  }

  [[nodiscard]] Result<std::vector<core::ManifestLeaf>> split_at(
      std::uint64_t inode, const std::vector<core::ManifestLeaf>& leaves,
      std::uint64_t point) {
    std::vector<core::ManifestLeaf> result;
    result.reserve(leaves.size() + 1);
    auto it = std::upper_bound(
        leaves.begin(), leaves.end(), point,
        [](std::uint64_t pt, const core::ManifestLeaf& l) {
          return pt < l.logical_offset;
        });
    if (it != leaves.begin()) {
      auto prev = std::prev(it);
      if (prev->logical_offset + prev->logical_length > point &&
          prev->logical_offset < point) {
        result.insert(result.end(), leaves.begin(), prev);
        const auto end = prev->logical_offset + prev->logical_length;
        auto left = copy_slice(inode, prev->logical_offset,
                               point - prev->logical_offset,
                               prev->logical_offset);
        auto right = copy_slice(inode, point, end - point, point);
        if (!left || !right) {
          const auto& error = !left ? left.error() : right.error();
          return Result<std::vector<core::ManifestLeaf>>::failure(
              error.code, error.subject, error.expected, error.actual,
              error.publication);
        }
        result.push_back(std::move(left).value());
        result.push_back(std::move(right).value());
        result.insert(result.end(), it, leaves.end());
        return Result<std::vector<core::ManifestLeaf>>::success(
            std::move(result));
      }
    }
    result = leaves;
    return Result<std::vector<core::ManifestLeaf>>::success(std::move(result));
  }

  [[nodiscard]] Result<MutationManifest> shape(
      const MutationManifest& base, const MutationRequest& request) const {
    MutationManifest candidate = base;
    candidate.data.root = {};
    std::uint64_t end = 0;
    switch (request.kind) {
      case MutationKind::open_truncate:
        candidate.data.logical_size = 0;
        candidate.allocations.clear();
        break;
      case MutationKind::truncate:
        if (request.length < candidate.data.logical_size) {
          candidate.allocations =
              trim_to(candidate.allocations, request.length);
        }
        candidate.data.logical_size = request.length;
        break;
      case MutationKind::append:
        if (!checked_end(candidate.data.logical_size, request.data.size(), end)) {
          return Result<MutationManifest>::failure(
              MutationErrc::range_overflow, request.inode);
        }
        candidate.allocations = add_range(candidate.allocations,
                                          candidate.data.logical_size,
                                          request.data.size());
        candidate.data.logical_size = end;
        break;
      case MutationKind::sparse_write:
        if (request.data.empty()) {
          break;
        }
        if (!checked_end(request.offset, request.data.size(), end)) {
          return Result<MutationManifest>::failure(
              MutationErrc::range_overflow, request.inode);
        }
        candidate.allocations = add_range(candidate.allocations, request.offset,
                                          request.data.size());
        candidate.data.logical_size =
            std::max(candidate.data.logical_size, end);
        break;
      case MutationKind::fallocate: {
        if (request.length == 0 ||
            !checked_end(request.offset, request.length, end)) {
          return Result<MutationManifest>::failure(
              request.length == 0 ? MutationErrc::invalid_argument
                                  : MutationErrc::range_overflow,
              request.inode);
        }
        if (!supported_fallocate_mode(request.mode)) {
          return Result<MutationManifest>::failure(
              MutationErrc::unsupported_fallocate_mode, request.inode,
              0, static_cast<std::uint32_t>(request.mode));
        }
        if (has_flag(request.mode, FallocateMode::punch_hole)) {
          candidate.allocations = remove_range(candidate.allocations,
                                               request.offset, request.length);
        } else if (has_flag(request.mode, FallocateMode::collapse_range)) {
          if (end >= candidate.data.logical_size) {
            return Result<MutationManifest>::failure(
                MutationErrc::invalid_argument, request.inode,
                candidate.data.logical_size, end);
          }
          candidate.allocations = collapse_gap(candidate.allocations,
                                               request.offset, request.length);
          candidate.data.logical_size -= request.length;
        } else if (has_flag(request.mode, FallocateMode::insert_range)) {
          if (request.offset >= candidate.data.logical_size ||
              candidate.data.logical_size >
                  std::numeric_limits<std::uint64_t>::max() - request.length) {
            return Result<MutationManifest>::failure(
                request.offset >= candidate.data.logical_size
                    ? MutationErrc::invalid_argument
                    : MutationErrc::range_overflow,
                request.inode);
          }
          for (const auto& range : candidate.allocations) {
            if (range.offset + range.length >
                std::numeric_limits<std::uint64_t>::max() - request.length) {
              return Result<MutationManifest>::failure(
                  MutationErrc::range_overflow, request.inode);
            }
          }
          candidate.allocations = insert_gap(candidate.allocations,
                                             request.offset, request.length);
          candidate.data.logical_size += request.length;
        } else {
          candidate.allocations = add_range(candidate.allocations,
                                            request.offset, request.length);
          if (!has_flag(request.mode, FallocateMode::keep_size)) {
            candidate.data.logical_size =
                std::max(candidate.data.logical_size, end);
          }
        }
        break;
      }
    }
    return Result<MutationManifest>::success(std::move(candidate));
  }

  [[nodiscard]] Result<std::vector<core::ManifestLeaf>> transform_data(
      std::uint64_t inode, const core::Manifest& base,
      const MutationRequest& request) {
    std::vector<core::ManifestLeaf> leaves = base.leaves;
    switch (request.kind) {
      case MutationKind::open_truncate:
        leaves.clear();
        break;
      case MutationKind::truncate:
        if (request.length < base.logical_size) {
          auto transformed = remove_data(inode, leaves, request.length,
                                         base.logical_size - request.length);
          if (!transformed) {
            return transformed;
          }
          leaves = std::move(transformed).value();
        }
        break;
      case MutationKind::append: {
        if (request.data.empty()) {
          break;
        }
        auto appended = seal_bytes(request.data, base.logical_size);
        if (!appended) {
          return appended;
        }
        auto values = std::move(appended).value();
        leaves.insert(leaves.end(), values.begin(), values.end());
        break;
      }
      case MutationKind::sparse_write: {
        if (request.data.empty()) {
          break;
        }
        auto transformed = remove_data(inode, leaves, request.offset,
                                       request.data.size());
        if (!transformed) {
          return transformed;
        }
        leaves = std::move(transformed).value();
        auto written = seal_bytes(request.data, request.offset);
        if (!written) {
          return written;
        }
        auto values = std::move(written).value();
        leaves.insert(leaves.end(), values.begin(), values.end());
        break;
      }
      case MutationKind::fallocate:
        if (has_flag(request.mode, FallocateMode::punch_hole) ||
            has_flag(request.mode, FallocateMode::zero_range)) {
          auto transformed = remove_data(inode, leaves, request.offset,
                                         request.length);
          if (!transformed) {
            return transformed;
          }
          leaves = std::move(transformed).value();
        } else if (has_flag(request.mode, FallocateMode::collapse_range)) {
          const auto end = request.offset + request.length;
          auto transformed = remove_data(inode, leaves, request.offset,
                                         request.length);
          if (!transformed) {
            return transformed;
          }
          leaves = std::move(transformed).value();
          for (auto& leaf : leaves) {
            if (leaf.logical_offset >= end) {
              leaf.logical_offset -= request.length;
            }
          }
        } else if (has_flag(request.mode, FallocateMode::insert_range)) {
          auto transformed = split_at(inode, leaves, request.offset);
          if (!transformed) {
            return transformed;
          }
          leaves = std::move(transformed).value();
          for (auto& leaf : leaves) {
            if (leaf.logical_offset >= request.offset) {
              leaf.logical_offset += request.length;
            }
          }
        }
        break;
    }
    std::sort(leaves.begin(), leaves.end(), [](const auto& left,
                                               const auto& right) {
      return left.logical_offset < right.logical_offset;
    });
    return Result<std::vector<core::ManifestLeaf>>::success(std::move(leaves));
  }
};

MutationCoordinator::MutationCoordinator() noexcept = default;
MutationCoordinator::~MutationCoordinator() = default;
MutationCoordinator::MutationCoordinator(MutationCoordinator&&) noexcept =
    default;
MutationCoordinator& MutationCoordinator::operator=(
    MutationCoordinator&&) noexcept = default;

MutationCoordinator::MutationCoordinator(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<MutationCoordinator> MutationCoordinator::create(
    IntegrityProvider& integrity, MutationConfig config) {
  if (config.maximum_file_size == 0 ||
      config.raw_bytes_per_logical_byte == 0) {
    return Result<MutationCoordinator>::failure(
        MutationErrc::invalid_config);
  }
  auto publication = core::PublicationCore::create(config.publication);
  if (!publication) {
    return Result<MutationCoordinator>::failure(
        MutationErrc::invalid_config, 0, 0, 0, publication.error());
  }
  return Result<MutationCoordinator>::success(MutationCoordinator(
      std::make_unique<Impl>(integrity, config,
                             std::move(publication).value())));
}

core::Result<core::WriteAuthority> MutationCoordinator::acquire_write(
    std::uint64_t inode) {
  if (!impl_) {
    return core::Result<core::WriteAuthority>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.acquire_write(inode);
}

core::Status MutationCoordinator::elect(std::uint64_t proposed_term) {
  if (!impl_) {
    return {{core::PublicationErrc::invalid_config, 0, 0, 0, {}}};
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.elect(proposed_term);
}

core::Status MutationCoordinator::recover(
    std::uint64_t proposed_cluster_epoch) {
  if (!impl_) {
    return {{core::PublicationErrc::invalid_config, 0, 0, 0, {}}};
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.recover(proposed_cluster_epoch);
}

Result<PreparedMutation> MutationCoordinator::prepare(
    OperationId operation, MutationRequest request,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains) {
  if (!impl_) {
    return Result<PreparedMutation>::failure(MutationErrc::invalid_config);
  }
  if (all_zero(operation)) {
    return Result<PreparedMutation>::failure(
        MutationErrc::invalid_operation_id);
  }
  if (request.inode == 0) {
    return Result<PreparedMutation>::failure(MutationErrc::invalid_inode);
  }
  std::set<std::uint64_t> domains(required_domains.begin(),
                                  required_domains.end());
  if (domains.empty() || domains.contains(0)) {
    const auto code = domains.empty()
                          ? core::PublicationErrc::empty_protection_set
                          : core::PublicationErrc::invalid_protection_domain;
    return Result<PreparedMutation>::failure(
        MutationErrc::publication_failure, request.inode, 0, 0,
        {code, request.inode, 0, 0, {}});
  }
  std::lock_guard lock(impl_->mutex);
  const auto repeated = impl_->operations.find(operation);
  if (repeated != impl_->operations.end()) {
    if (repeated->second.request != request ||
        repeated->second.authority != authority ||
        repeated->second.required_domains != domains) {
      return Result<PreparedMutation>::failure(
          MutationErrc::operation_conflict, request.inode);
    }
    if (repeated->second.state == Impl::OperationState::aborted) {
      return Result<PreparedMutation>::failure(
          MutationErrc::operation_aborted, request.inode);
    }
    auto prepared = repeated->second.prepared;
    prepared.replayed = true;
    prepared.committed =
        repeated->second.state == Impl::OperationState::committed;
    return Result<PreparedMutation>::success(std::move(prepared));
  }

  if ((request.kind == MutationKind::open_truncate &&
       (request.offset != 0 || request.length != 0 || !request.data.empty() ||
        request.mode != FallocateMode::allocate)) ||
      (request.kind == MutationKind::truncate &&
       (request.offset != 0 || !request.data.empty() ||
        request.mode != FallocateMode::allocate)) ||
      ((request.kind == MutationKind::append ||
        request.kind == MutationKind::sparse_write) &&
       (request.length != 0 || request.mode != FallocateMode::allocate)) ||
      (request.kind == MutationKind::fallocate && !request.data.empty())) {
    return Result<PreparedMutation>::failure(MutationErrc::invalid_argument,
                                             request.inode);
  }

  MutationManifest base;
  std::uint64_t expected_generation = 0;
  const auto visible = impl_->publication.visible(request.inode);
  if (!visible) {
    if (request.kind != MutationKind::open_truncate) {
      return Result<PreparedMutation>::failure(
          MutationErrc::no_visible_generation, request.inode);
    }
  } else {
    expected_generation = visible->data_generation;
    const auto catalog = impl_->catalog.find(visible->manifest.root);
    if (catalog == impl_->catalog.end() ||
        catalog->second.data != visible->manifest) {
      return Result<PreparedMutation>::failure(
          MutationErrc::immutable_conflict, request.inode);
    }
    base = catalog->second;
  }

  auto candidate = impl_->shape(base, request);
  if (!candidate) {
    return Result<PreparedMutation>::failure(
        candidate.error().code, candidate.error().subject,
        candidate.error().expected, candidate.error().actual,
        candidate.error().publication);
  }
  auto admission = impl_->admit(candidate.value());
  if (!admission) {
    return Result<PreparedMutation>::failure(
        admission.error().code, admission.error().subject,
        admission.error().expected, admission.error().actual,
        admission.error().publication);
  }
  auto leaves = impl_->transform_data(request.inode, base.data, request);
  if (!leaves) {
    return Result<PreparedMutation>::failure(
        leaves.error().code, leaves.error().subject, leaves.error().expected,
        leaves.error().actual, leaves.error().publication);
  }
  candidate.value().data.leaves = std::move(leaves).value();
  auto root = impl_->integrity.identify_manifest(candidate.value());
  if (!root) {
    return integrity_failure<PreparedMutation>(root.error());
  }
  if (all_zero(root.value())) {
    return Result<PreparedMutation>::failure(
        MutationErrc::integrity_failure, request.inode);
  }
  candidate.value().data.root = root.value();
  const auto existing = impl_->catalog.find(root.value());
  if (existing != impl_->catalog.end() &&
      existing->second != candidate.value()) {
    return Result<PreparedMutation>::failure(
        MutationErrc::immutable_conflict, request.inode);
  }
  if (existing == impl_->catalog.end()) {
    impl_->catalog.emplace(root.value(), candidate.value());
  }
  auto staged = impl_->publication.stage(request.inode, candidate.value().data,
                                         required_domains);
  if (!staged) {
    return publication_failure<PreparedMutation>(staged.error());
  }
  PreparedMutation prepared{operation,
                            staged.value().id,
                            expected_generation,
                            candidate.value(),
                            admission.value(),
                            false,
                            false};
  impl_->operations.emplace(
      operation, Impl::OperationRecord{std::move(request), authority,
                                       std::move(domains), prepared,
                                       Impl::OperationState::pending, {}});
  return Result<PreparedMutation>::success(std::move(prepared));
}

Result<bool> MutationCoordinator::record_receipt(OperationId operation,
                                                 std::uint64_t domain) {
  if (!impl_) {
    return Result<bool>::failure(MutationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(operation);
  if (found == impl_->operations.end()) {
    return Result<bool>::failure(MutationErrc::unknown_operation);
  }
  if (found->second.state == Impl::OperationState::aborted) {
    return Result<bool>::failure(MutationErrc::operation_aborted,
                                 found->second.request.inode);
  }
  if (found->second.state == Impl::OperationState::committed) {
    return Result<bool>::success(false);
  }
  auto recorded =
      impl_->publication.record_receipt(found->second.prepared.stage, domain);
  if (!recorded) {
    return publication_failure<bool>(recorded.error());
  }
  return Result<bool>::success(recorded.value());
}

Result<CommitResult> MutationCoordinator::commit(OperationId operation) {
  if (!impl_) {
    return Result<CommitResult>::failure(MutationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(operation);
  if (found == impl_->operations.end()) {
    return Result<CommitResult>::failure(MutationErrc::unknown_operation);
  }
  if (found->second.state == Impl::OperationState::aborted) {
    return Result<CommitResult>::failure(
        MutationErrc::operation_aborted, found->second.request.inode);
  }
  if (found->second.state == Impl::OperationState::committed) {
    auto replay = found->second.result;
    replay.replayed = true;
    return Result<CommitResult>::success(std::move(replay));
  }
  auto published = impl_->publication.publish(
      found->second.prepared.stage,
      found->second.prepared.expected_generation, found->second.authority);
  if (!published) {
    return publication_failure<CommitResult>(published.error());
  }
  auto visible = impl_->visible_locked(found->second.request.inode);
  if (!visible) {
    return Result<CommitResult>::failure(
        visible.error().code, visible.error().subject, visible.error().expected,
        visible.error().actual, visible.error().publication);
  }
  found->second.state = Impl::OperationState::committed;
  found->second.prepared.committed = true;
  found->second.result = {std::move(visible).value(), false};
  return Result<CommitResult>::success(found->second.result);
}

Result<bool> MutationCoordinator::abort(OperationId operation) {
  if (!impl_) {
    return Result<bool>::failure(MutationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(operation);
  if (found == impl_->operations.end()) {
    return Result<bool>::failure(MutationErrc::unknown_operation);
  }
  if (found->second.state != Impl::OperationState::pending) {
    return Result<bool>::success(false);
  }
  auto discarded =
      impl_->publication.discard_stage(found->second.prepared.stage);
  if (!discarded) {
    return publication_failure<bool>(discarded.error());
  }
  found->second.state = Impl::OperationState::aborted;
  return Result<bool>::success(true);
}

Result<CommitResult> MutationCoordinator::synchronize(
    OperationId operation, MutationRequest request,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains,
    std::span<const std::uint64_t> durable_receipts) {
  auto prepared = prepare(operation, std::move(request), authority,
                          required_domains);
  if (!prepared) {
    return Result<CommitResult>::failure(
        prepared.error().code, prepared.error().subject,
        prepared.error().expected, prepared.error().actual,
        prepared.error().publication);
  }
  for (const auto domain : durable_receipts) {
    auto recorded = record_receipt(operation, domain);
    if (!recorded) {
      return Result<CommitResult>::failure(
          recorded.error().code, recorded.error().subject,
          recorded.error().expected, recorded.error().actual,
          recorded.error().publication);
    }
  }
  return commit(operation);
}

Result<CommitResult> MutationCoordinator::synchronized_open_truncate(
    OperationId operation, std::uint64_t inode,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains,
    std::span<const std::uint64_t> durable_receipts) {
  return synchronize(operation, MutationRequest::open_truncate(inode),
                     authority, required_domains, durable_receipts);
}

Result<CommitResult> MutationCoordinator::synchronized_write(
    OperationId operation, MutationRequest request,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains,
    std::span<const std::uint64_t> durable_receipts) {
  if (request.kind != MutationKind::append &&
      request.kind != MutationKind::sparse_write) {
    return Result<CommitResult>::failure(
        MutationErrc::wrong_operation_kind, request.inode);
  }
  return synchronize(operation, std::move(request), authority,
                     required_domains, durable_receipts);
}

Result<MutationView> MutationCoordinator::visible(std::uint64_t inode) const {
  if (!impl_) {
    return Result<MutationView>::failure(MutationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->visible_locked(inode);
}

core::Result<core::Bytes> MutationCoordinator::read(
    std::uint64_t inode, std::uint64_t logical_offset,
    std::size_t length) const {
  if (!impl_) {
    return core::Result<core::Bytes>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.read(inode, logical_offset, length);
}

core::Result<core::Bytes> MutationCoordinator::read_generation(
    std::uint64_t inode, std::uint64_t data_generation,
    std::uint64_t logical_offset, std::size_t length) const {
  if (!impl_) {
    return core::Result<core::Bytes>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.read_generation(inode, data_generation,
                                            logical_offset, length);
}

core::Bytes MutationCoordinator::canonical_publication_bytes() const {
  if (!impl_) {
    return {};
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->publication.canonical_bytes();
}

std::uint64_t MutationCoordinator::namespace_sequence() const noexcept {
  return impl_ ? impl_->publication.namespace_sequence() : 0;
}

}  // namespace harnessfs::file::mutation
