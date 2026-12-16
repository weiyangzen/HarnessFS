#include <harnessfs/file/durability/durability.hpp>

#include <algorithm>
#include <limits>
#include <mutex>

namespace harnessfs::file::durability {
namespace {

constexpr Metadata kKnownMetadata =
    Metadata::data_dependent | Metadata::timestamps |
    Metadata::independent_attributes;
constexpr Metadata kDeferredMetadata =
    Metadata::timestamps | Metadata::independent_attributes;

bool valid_metadata(Metadata value) noexcept {
  const auto bits = static_cast<std::uint8_t>(value);
  const auto known = static_cast<std::uint8_t>(kKnownMetadata);
  return (bits & static_cast<std::uint8_t>(~known)) == 0 &&
         (value & Metadata::data_dependent) == Metadata::data_dependent;
}

std::vector<core::ObjectKey> extent_set(
    const mutation::MutationManifest& manifest) {
  std::vector<core::ObjectKey> result;
  result.reserve(manifest.data.leaves.size());
  for (const auto& leaf : manifest.data.leaves) {
    result.push_back(leaf.extent);
  }
  std::sort(result.begin(), result.end());
  result.erase(std::unique(result.begin(), result.end()), result.end());
  return result;
}

std::vector<std::uint64_t> domain_set(
    std::span<const std::uint64_t> domains) {
  std::vector<std::uint64_t> result(domains.begin(), domains.end());
  std::sort(result.begin(), result.end());
  result.erase(std::unique(result.begin(), result.end()), result.end());
  return result;
}

bool boundary_matches(OpenMode mode, Boundary boundary) noexcept {
  switch (mode) {
    case OpenMode::ordinary:
      return boundary == Boundary::fsync || boundary == Boundary::fdatasync ||
             boundary == Boundary::close;
    case OpenMode::sync: return boundary == Boundary::sync_write;
    case OpenMode::dsync: return boundary == Boundary::dsync_write;
  }
  return false;
}

bool data_only(Boundary boundary) noexcept {
  return boundary == Boundary::fdatasync ||
         boundary == Boundary::dsync_write;
}

bool application_confirmed(Boundary boundary) noexcept {
  return boundary != Boundary::close;
}

template <class T>
Result<T> mutation_failure(const mutation::MutationError& error) {
  return Result<T>::failure(DurabilityErrc::mutation_failure, error.subject,
                            error.expected, error.actual, error);
}

}  // namespace

struct DurabilityCoordinator::Impl {
  enum class State : std::uint8_t { pending, committed, aborted };

  struct OperationRecord {
    mutation::MutationRequest request;
    core::WriteAuthority authority;
    std::vector<std::uint64_t> required_domains;
    Metadata dirty_metadata{Metadata::none};
    OpenMode mode{OpenMode::ordinary};
    PreparedPublication prepared;
    std::map<std::uint64_t, GenerationReceipt> receipts;
    State state{State::pending};
    Boundary boundary{Boundary::fsync};
    BoundaryResult result;
    std::uint64_t expires_at_ns{0};
  };

  Impl(mutation::MutationCoordinator value, mutation::MutationConfig initial)
      : coordinator(std::move(value)), config(initial) {
    image.base_cluster_epoch = config.publication.cluster_epoch;
    image.current_cluster_epoch = config.publication.cluster_epoch;
  }

  std::size_t evict_expired_locked(std::uint64_t now_ns) {
    if (now_ns == 0) return 0;
    std::vector<std::uint64_t> expired_inodes;
    for (const auto& [ino, op] : pending_inodes) {
      auto oit = operations.find(op);
      if (oit != operations.end() &&
          oit->second.state == State::pending &&
          oit->second.expires_at_ns != 0 &&
          now_ns >= oit->second.expires_at_ns) {
        expired_inodes.push_back(ino);
      }
    }
    for (const auto ino : expired_inodes) {
      const auto op = pending_inodes.at(ino);
      auto oit = operations.find(op);
      if (oit != operations.end()) {
        (void)coordinator.abort(op);
        oit->second.state = State::aborted;
      }
      pending_inodes.erase(ino);
    }
    return expired_inodes.size();
  }

  mutation::MutationCoordinator coordinator;
  mutation::MutationConfig config;
  mutable std::mutex mutex;
  std::map<mutation::OperationId, OperationRecord> operations;
  std::map<std::uint64_t, mutation::OperationId> pending_inodes;
  std::map<std::uint64_t, Metadata> deferred_metadata;
  RecoveryImage image;
};

DurabilityCoordinator::DurabilityCoordinator() noexcept = default;
DurabilityCoordinator::~DurabilityCoordinator() = default;
DurabilityCoordinator::DurabilityCoordinator(DurabilityCoordinator&&) noexcept =
    default;
DurabilityCoordinator& DurabilityCoordinator::operator=(
    DurabilityCoordinator&&) noexcept = default;

DurabilityCoordinator::DurabilityCoordinator(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<DurabilityCoordinator> DurabilityCoordinator::create(
    mutation::IntegrityProvider& integrity, mutation::MutationConfig config) {
  auto coordinator = mutation::MutationCoordinator::create(integrity, config);
  if (!coordinator) {
    return Result<DurabilityCoordinator>::failure(
        DurabilityErrc::invalid_config, coordinator.error().subject,
        coordinator.error().expected, coordinator.error().actual,
        coordinator.error());
  }
  return Result<DurabilityCoordinator>::success(DurabilityCoordinator(
      std::make_unique<Impl>(std::move(coordinator).value(), config)));
}

core::Result<core::WriteAuthority> DurabilityCoordinator::acquire_write(
    std::uint64_t inode) {
  if (!impl_) {
    return core::Result<core::WriteAuthority>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->coordinator.acquire_write(inode);
}

Result<PreparedPublication> DurabilityCoordinator::stage(
    mutation::OperationId operation, mutation::MutationRequest request,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains,
    Metadata dirty_metadata, OpenMode mode) {
  return stage_with_lease(operation, std::move(request), authority,
                          required_domains, dirty_metadata, mode, 0, 0);
}

Result<PreparedPublication> DurabilityCoordinator::stage_with_lease(
    mutation::OperationId operation, mutation::MutationRequest request,
    core::WriteAuthority authority,
    std::span<const std::uint64_t> required_domains,
    Metadata dirty_metadata, OpenMode mode, std::uint64_t now_ns,
    std::uint64_t lease_ns) {
  if (!impl_) {
    return Result<PreparedPublication>::failure(
        DurabilityErrc::invalid_config);
  }
  if (!valid_metadata(dirty_metadata)) {
    return Result<PreparedPublication>::failure(
        DurabilityErrc::invalid_metadata, request.inode, 0,
        static_cast<std::uint8_t>(dirty_metadata));
  }
  const auto domains = domain_set(required_domains);
  std::lock_guard lock(impl_->mutex);
  impl_->evict_expired_locked(now_ns);
  const auto repeated = impl_->operations.find(operation);
  if (repeated != impl_->operations.end()) {
    const auto& record = repeated->second;
    if (record.state == Impl::State::aborted) {
      return Result<PreparedPublication>::failure(
          DurabilityErrc::operation_conflict, request.inode);
    }
    if (record.request != request ||
        record.required_domains != domains ||
        record.dirty_metadata != dirty_metadata || record.mode != mode) {
      return Result<PreparedPublication>::failure(
          DurabilityErrc::operation_conflict, request.inode);
    }
    if (record.state == Impl::State::pending &&
        record.authority != authority) {
      return Result<PreparedPublication>::failure(
          DurabilityErrc::operation_conflict, request.inode);
    }
    auto prepared = record.prepared;
    prepared.replayed = true;
    prepared.committed = record.state == Impl::State::committed;
    return Result<PreparedPublication>::success(std::move(prepared));
  }
  if (impl_->pending_inodes.contains(request.inode)) {
    return Result<PreparedPublication>::failure(
        DurabilityErrc::dirty_generation_exists, request.inode);
  }
  auto staged = impl_->coordinator.prepare(operation, request, authority,
                                            required_domains);
  if (!staged) {
    return mutation_failure<PreparedPublication>(staged.error());
  }
  if (staged.value().expected_generation ==
      std::numeric_limits<std::uint64_t>::max()) {
    (void)impl_->coordinator.abort(operation);
    return Result<PreparedPublication>::failure(
        DurabilityErrc::mixed_generation, request.inode);
  }
  PreparedPublication prepared{
      operation,
      staged.value().stage,
      request.inode,
      staged.value().expected_generation,
      staged.value().expected_generation + 1,
      staged.value().candidate.data.root,
      extent_set(staged.value().candidate),
      domains,
      dirty_metadata,
      mode,
      false,
      false};
  const std::uint64_t exp =
      (now_ns != 0 && lease_ns != 0)
          ? (lease_ns > std::numeric_limits<std::uint64_t>::max() - now_ns
                 ? std::numeric_limits<std::uint64_t>::max()
                 : now_ns + lease_ns)
          : 0;
  impl_->operations.emplace(
      operation,
      Impl::OperationRecord{request, authority, domains, dirty_metadata, mode,
                            prepared, {}, Impl::State::pending,
                            Boundary::fsync, {}, exp});
  impl_->pending_inodes.emplace(request.inode, operation);
  return Result<PreparedPublication>::success(std::move(prepared));
}

Result<bool> DurabilityCoordinator::abort(mutation::OperationId operation) {
  if (!impl_) {
    return Result<bool>::failure(DurabilityErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(operation);
  if (found == impl_->operations.end()) {
    return Result<bool>::failure(DurabilityErrc::unknown_operation);
  }
  if (found->second.state != Impl::State::pending) {
    return Result<bool>::success(false);
  }
  auto aborted = impl_->coordinator.abort(operation);
  if (!aborted) {
    return mutation_failure<bool>(aborted.error());
  }
  found->second.state = Impl::State::aborted;
  impl_->pending_inodes.erase(found->second.prepared.inode);
  return Result<bool>::success(true);
}

std::size_t DurabilityCoordinator::evict_expired_pending(std::uint64_t now_ns) {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->evict_expired_locked(now_ns);
}

Result<bool> DurabilityCoordinator::submit_receipt(
    GenerationReceipt receipt) {
  if (!impl_) {
    return Result<bool>::failure(DurabilityErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(receipt.operation);
  if (found == impl_->operations.end()) {
    return Result<bool>::failure(DurabilityErrc::unknown_operation);
  }
  auto& record = found->second;
  const auto& expected = record.prepared;
  auto canonical_extents = receipt.sealed_extents;
  std::sort(canonical_extents.begin(), canonical_extents.end());
  canonical_extents.erase(
      std::unique(canonical_extents.begin(), canonical_extents.end()),
      canonical_extents.end());
  const bool canonical = canonical_extents == receipt.sealed_extents;
  const bool expected_domain = std::binary_search(
      record.required_domains.begin(), record.required_domains.end(),
      receipt.domain);
  if (receipt.stage != expected.stage || receipt.inode != expected.inode ||
      receipt.data_generation != expected.data_generation ||
      receipt.manifest_root != expected.manifest_root ||
      receipt.sealed_extents != expected.expected_extents || !canonical ||
      !receipt.manifest_root_durable || !expected_domain) {
    return Result<bool>::failure(
        DurabilityErrc::receipt_mismatch, expected.inode,
        expected.data_generation, receipt.data_generation);
  }
  const auto duplicate = record.receipts.find(receipt.domain);
  if (duplicate != record.receipts.end()) {
    if (duplicate->second == receipt) {
      return Result<bool>::success(false);
    }
    return Result<bool>::failure(DurabilityErrc::receipt_mismatch,
                                 expected.inode);
  }
  if (record.state == Impl::State::committed) {
    return Result<bool>::success(false);
  }
  auto recorded = impl_->coordinator.record_receipt(receipt.operation,
                                                    receipt.domain);
  if (!recorded) {
    return mutation_failure<bool>(recorded.error());
  }
  record.receipts.emplace(receipt.domain, std::move(receipt));
  return Result<bool>::success(recorded.value());
}

Result<BoundaryResult> DurabilityCoordinator::complete(
    mutation::OperationId operation, Boundary boundary,
    ReplyDisposition reply) {
  if (!impl_) {
    return Result<BoundaryResult>::failure(DurabilityErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->operations.find(operation);
  if (found == impl_->operations.end()) {
    return Result<BoundaryResult>::failure(
        DurabilityErrc::unknown_operation);
  }
  auto& record = found->second;
  if (record.state == Impl::State::committed) {
    if (record.boundary != boundary) {
      return Result<BoundaryResult>::failure(
          DurabilityErrc::boundary_conflict, record.prepared.inode,
          static_cast<std::uint8_t>(record.boundary),
          static_cast<std::uint8_t>(boundary));
    }
    if (reply == ReplyDisposition::lost) {
      return Result<BoundaryResult>::failure(
          DurabilityErrc::reply_lost, record.prepared.inode,
          record.result.data_generation, record.result.data_generation);
    }
    auto replay = record.result;
    replay.replayed = true;
    return Result<BoundaryResult>::success(std::move(replay));
  }
  if (!boundary_matches(record.mode, boundary)) {
    return Result<BoundaryResult>::failure(
        DurabilityErrc::boundary_conflict, record.prepared.inode,
        static_cast<std::uint8_t>(record.mode),
        static_cast<std::uint8_t>(boundary));
  }
  std::vector<std::uint64_t> missing;
  for (const auto domain : record.required_domains) {
    if (!record.receipts.contains(domain)) {
      missing.push_back(domain);
    }
  }
  if (!missing.empty()) {
    return Result<BoundaryResult>::failure(
        DurabilityErrc::incomplete_receipts, record.prepared.inode,
        record.required_domains.size(), record.receipts.size(), {},
        std::move(missing));
  }
  auto committed = impl_->coordinator.commit(operation);
  if (!committed) {
    return mutation_failure<BoundaryResult>(committed.error());
  }
  const auto& generation = committed.value().visible.generation;
  if (generation.inode != record.prepared.inode ||
      generation.data_generation != record.prepared.data_generation ||
      generation.manifest.root != record.prepared.manifest_root) {
    return Result<BoundaryResult>::failure(
        DurabilityErrc::mixed_generation, record.prepared.inode,
        record.prepared.data_generation, generation.data_generation);
  }
  const auto prior_deferred = impl_->deferred_metadata.contains(
                                  record.prepared.inode)
                                  ? impl_->deferred_metadata.at(
                                        record.prepared.inode)
                                  : Metadata::none;
  const auto committed_metadata = data_only(boundary)
                                      ? Metadata::data_dependent
                                      : (record.dirty_metadata |
                                         prior_deferred);
  const auto deferred = data_only(boundary)
                            ? (prior_deferred |
                               (record.dirty_metadata & kDeferredMetadata))
                            : Metadata::none;
  BoundaryResult result{operation,
                        boundary,
                        record.prepared.inode,
                        generation.data_generation,
                        generation.manifest.root,
                        record.required_domains,
                        committed_metadata,
                        deferred,
                        true,
                        true,
                        true,
                        application_confirmed(boundary),
                        false};
  record.state = Impl::State::committed;
  record.boundary = boundary;
  record.result = result;
  impl_->pending_inodes.erase(record.prepared.inode);
  if (deferred == Metadata::none) {
    impl_->deferred_metadata.erase(record.prepared.inode);
  } else {
    impl_->deferred_metadata[record.prepared.inode] = deferred;
  }
  impl_->image.committed.push_back(
      {operation, record.request, record.required_domains,
       record.dirty_metadata, record.mode, boundary, result});
  if (reply == ReplyDisposition::lost) {
    return Result<BoundaryResult>::failure(
        DurabilityErrc::reply_lost, record.prepared.inode,
        result.data_generation, result.data_generation);
  }
  return Result<BoundaryResult>::success(std::move(result));
}

Result<mutation::MutationView> DurabilityCoordinator::visible(
    std::uint64_t inode) const {
  if (!impl_) {
    return Result<mutation::MutationView>::failure(
        DurabilityErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  auto visible = impl_->coordinator.visible(inode);
  if (!visible) {
    return mutation_failure<mutation::MutationView>(visible.error());
  }
  return Result<mutation::MutationView>::success(std::move(visible).value());
}

core::Result<core::Bytes> DurabilityCoordinator::read(
    std::uint64_t inode, std::uint64_t logical_offset,
    std::size_t length) const {
  if (!impl_) {
    return core::Result<core::Bytes>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->coordinator.read(inode, logical_offset, length);
}

core::Result<core::Bytes> DurabilityCoordinator::read_generation(
    std::uint64_t inode, std::uint64_t data_generation,
    std::uint64_t logical_offset, std::size_t length) const {
  if (!impl_) {
    return core::Result<core::Bytes>::failure(
        core::PublicationErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->coordinator.read_generation(inode, data_generation,
                                            logical_offset, length);
}

RecoveryImage DurabilityCoordinator::recovery_image() const {
  if (!impl_) {
    return {};
  }
  std::lock_guard lock(impl_->mutex);
  return impl_->image;
}

std::uint64_t DurabilityCoordinator::cluster_epoch() const {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->image.current_cluster_epoch;
}

Result<DurabilityCoordinator> DurabilityCoordinator::restart(
    mutation::IntegrityProvider& integrity, mutation::MutationConfig config,
    const RecoveryImage& image, std::uint64_t new_cluster_epoch) {
  if (image.format_version != 1 ||
      image.base_cluster_epoch != config.publication.cluster_epoch ||
      image.current_cluster_epoch < image.base_cluster_epoch) {
    return Result<DurabilityCoordinator>::failure(
        DurabilityErrc::invalid_recovery_image);
  }
  if (new_cluster_epoch <= image.current_cluster_epoch) {
    return Result<DurabilityCoordinator>::failure(
        DurabilityErrc::stale_recovery_epoch, 0,
        image.current_cluster_epoch + 1, new_cluster_epoch);
  }
  auto created = create(integrity, config);
  if (!created) {
    return created;
  }
  auto coordinator = std::move(created).value();
  std::set<mutation::OperationId> operations;
  for (const auto& durable : image.committed) {
    if (!operations.insert(durable.operation).second ||
        durable.committed.operation != durable.operation ||
        durable.committed.boundary != durable.boundary) {
      return Result<DurabilityCoordinator>::failure(
          DurabilityErrc::invalid_recovery_image);
    }
    auto authority = coordinator.acquire_write(durable.request.inode);
    if (!authority) {
      return Result<DurabilityCoordinator>::failure(
          DurabilityErrc::invalid_recovery_image);
    }
    auto prepared = coordinator.stage(
        durable.operation, durable.request, authority.value(),
        durable.required_domains, durable.dirty_metadata, durable.mode);
    if (!prepared) {
      return Result<DurabilityCoordinator>::failure(
          DurabilityErrc::invalid_recovery_image, durable.request.inode);
    }
    for (const auto domain : prepared.value().required_domains) {
      GenerationReceipt receipt{prepared.value().operation,
                                prepared.value().stage,
                                prepared.value().inode,
                                prepared.value().data_generation,
                                domain,
                                prepared.value().manifest_root,
                                prepared.value().expected_extents,
                                true};
      if (!coordinator.submit_receipt(std::move(receipt))) {
        return Result<DurabilityCoordinator>::failure(
            DurabilityErrc::invalid_recovery_image,
            prepared.value().inode);
      }
    }
    auto committed = coordinator.complete(durable.operation,
                                          durable.boundary);
    if (!committed || committed.value() != durable.committed) {
      return Result<DurabilityCoordinator>::failure(
          DurabilityErrc::mixed_generation, durable.request.inode,
          durable.committed.data_generation,
          committed ? committed.value().data_generation : 0);
    }
  }
  if (coordinator.recovery_image().committed != image.committed) {
    return Result<DurabilityCoordinator>::failure(
        DurabilityErrc::invalid_recovery_image);
  }
  {
    std::lock_guard lock(coordinator.impl_->mutex);
    const auto recovered =
        coordinator.impl_->coordinator.recover(new_cluster_epoch);
    if (!recovered) {
      return Result<DurabilityCoordinator>::failure(
          DurabilityErrc::stale_recovery_epoch, 0,
          coordinator.impl_->image.current_cluster_epoch + 1,
          new_cluster_epoch);
    }
    coordinator.impl_->image.current_cluster_epoch = new_cluster_epoch;
  }
  return Result<DurabilityCoordinator>::success(std::move(coordinator));
}

}  // namespace harnessfs::file::durability
