#include "HFS-C-0043.hpp"

#include <algorithm>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>

namespace harnessfs::client::fast_path {
namespace {

bool valid(GenerationKey key) noexcept {
  return key.inode != 0 && key.generation != 0 && key.data_generation != 0;
}

struct KeyLess {
  bool operator()(GenerationKey left, GenerationKey right) const noexcept {
    return std::tuple{left.inode, left.generation, left.data_generation} <
           std::tuple{right.inode, right.generation, right.data_generation};
  }
};

}  // namespace

struct FastPathDispatch::Impl {
  struct Entry {
    std::uint64_t process_generation{};
    bool recalling{};
  };
  struct Use {
    GenerationKey key{};
    std::uint64_t process_generation{};
  };

  mutable std::mutex mutex;
  passthrough::GenerationStore store;
  FallbackRead fallback;
  std::map<GenerationKey, Entry, KeyLess> entries;
  std::map<GenerationKey, bool, KeyLess> revoked;
  std::map<std::uint64_t, Use> uses;
  std::optional<std::pair<std::uint64_t, GenerationKey>> pending_recall;
  std::map<std::uint64_t, GenerationKey> newest;
  std::uint64_t process_generation{};
  std::uint64_t next_ticket{1};
  std::uint64_t acknowledged{};
  DispatchStats counters{};
  RevocationCause cause{RevocationCause::none};
  bool healthy{};

  bool used(GenerationKey key) const {
    return std::any_of(uses.begin(), uses.end(), [key](const auto& pair) {
      return pair.second.key == key;
    });
  }

  void drop(GenerationKey key, RevocationCause why) {
    entries.erase(key);
    revoked.insert_or_assign(key, true);
    (void)store.revoke(key);
    cause = why;
  }
};

FastPathDispatch::FastPathDispatch(FallbackRead fallback)
    : impl_(std::make_unique<Impl>()) {
  impl_->fallback = std::move(fallback);
}
FastPathDispatch::~FastPathDispatch() = default;
FastPathDispatch::FastPathDispatch(FastPathDispatch&&) noexcept = default;
FastPathDispatch& FastPathDispatch::operator=(FastPathDispatch&&) noexcept =
    default;

core::Error FastPathDispatch::restore(std::uint64_t process_generation) {
  if (process_generation == 0) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->uses.empty()) return {EBUSY};
  // A restarted child must carry a strictly newer identity. Accepting an old
  // or reused process generation would let a delayed publication from the
  // failed child repopulate the fast map after the failure fence.
  if (impl_->process_generation != 0 &&
      process_generation <= impl_->process_generation) {
    return {ESTALE};
  }
  impl_->store.clear();
  impl_->entries.clear();
  impl_->revoked.clear();
  impl_->newest.clear();
  impl_->pending_recall.reset();
  impl_->acknowledged = 0;
  impl_->process_generation = process_generation;
  impl_->cause = RevocationCause::none;
  impl_->healthy = true;
  return {};
}

core::Error FastPathDispatch::publish(
    passthrough::ImmutableGeneration generation) {
  if (!generation.eligible()) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  const GenerationKey key = generation.key;
  if (impl_->revoked.contains(key)) return {ESTALE};
  const auto latest = impl_->newest.find(generation.key.inode);
  if (latest != impl_->newest.end() &&
      (generation.key.generation < latest->second.generation ||
       (generation.key.generation == latest->second.generation &&
        generation.key.data_generation < latest->second.data_generation))) {
    return {ESTALE};
  }
  const core::Error stored = impl_->store.publish(std::move(generation));
  if (stored) return stored;
  if (latest != impl_->newest.end() && latest->second != key) {
    for (auto it = impl_->entries.begin(); it != impl_->entries.end();) {
      if (it->first.inode == key.inode && it->first != key) {
        (void)impl_->store.revoke(it->first);
        impl_->revoked.insert_or_assign(it->first, true);
        it = impl_->entries.erase(it);
      } else {
        ++it;
      }
    }
    impl_->cause = RevocationCause::generation_change;
  }
  impl_->entries.insert_or_assign(key, Impl::Entry{impl_->process_generation, false});
  impl_->newest.insert_or_assign(key.inode, key);
  return {};
}

core::Result<ReadLease> FastPathDispatch::begin_read(GenerationKey key) {
  if (!valid(key)) return core::Result<ReadLease>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) {
    ++impl_->counters.rejected_reads;
    return core::Result<ReadLease>::failure(ENOTCONN);
  }
  const auto entry = impl_->entries.find(key);
  if (entry == impl_->entries.end()) {
    if (impl_->revoked.contains(key)) {
      ++impl_->counters.rejected_reads;
      return core::Result<ReadLease>::failure(ESTALE);
    }
    // Missing entries are eligible for the fallback only when no identity
    // transition has fenced this inode.  The fallback cannot resurrect an old
    // generation after recall or generation change.
    const auto latest = impl_->newest.find(key.inode);
    if (latest != impl_->newest.end() && latest->second != key) {
      ++impl_->counters.rejected_reads;
      return core::Result<ReadLease>::failure(ESTALE);
    }
    ++impl_->counters.fallback_reads;
    return core::Result<ReadLease>::failure(ENOENT);
  }
  if (entry->second.recalling || entry->second.process_generation != impl_->process_generation) {
    ++impl_->counters.rejected_reads;
    return core::Result<ReadLease>::failure(ESTALE);
  }
  if (impl_->next_ticket == 0 ||
      impl_->next_ticket == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<ReadLease>::failure(EOVERFLOW);
  }
  const std::uint64_t ticket = impl_->next_ticket++;
  impl_->uses.emplace(ticket, Impl::Use{key, impl_->process_generation});
  ++impl_->counters.fast_reads;
  return core::Result<ReadLease>::success({ticket, key});
}

core::Result<ReadResult> FastPathDispatch::read(ReadLease lease,
                                                std::uint64_t offset,
                                                std::size_t size) {
  if (lease.ticket == 0 || !valid(lease.key)) {
    return core::Result<ReadResult>::failure(EINVAL);
  }
  std::lock_guard lock(impl_->mutex);
  const auto use = impl_->uses.find(lease.ticket);
  if (use == impl_->uses.end() || use->second.key != lease.key) {
    return core::Result<ReadResult>::failure(ESTALE);
  }
  const auto entry = impl_->entries.find(lease.key);
  if (!impl_->healthy || entry == impl_->entries.end() || entry->second.recalling ||
      use->second.process_generation != impl_->process_generation) {
    return core::Result<ReadResult>::failure(!impl_->healthy ? ENOTCONN : ESTALE);
  }
  auto bytes = impl_->store.read(lease.key, offset, size);
  if (!bytes) return core::Result<ReadResult>::failure(bytes.error().number);
  return core::Result<ReadResult>::success(
      {std::move(bytes.value()), Route::fast_path, lease.key});
}

core::Result<ReadResult> FastPathDispatch::read(GenerationKey key,
                                                std::uint64_t offset,
                                                std::size_t size) {
  auto lease = begin_read(key);
  if (lease) {
    auto result = read(lease.value(), offset, size);
    const core::Error finished = finish_read(lease.value());
    if (result && finished) {
      return core::Result<ReadResult>::failure(finished.number);
    }
    return result;
  }
  if (lease.error().number != ENOENT) {
    return core::Result<ReadResult>::failure(lease.error().number);
  }
  FallbackRead fallback;
  std::uint64_t observed_process{};
  std::optional<GenerationKey> observed_latest;
  {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->healthy) return core::Result<ReadResult>::failure(ENOTCONN);
    const auto latest = impl_->newest.find(key.inode);
    if (latest != impl_->newest.end() && latest->second != key) {
      return core::Result<ReadResult>::failure(ESTALE);
    }
    fallback = impl_->fallback;
    observed_process = impl_->process_generation;
    if (latest != impl_->newest.end()) observed_latest = latest->second;
  }
  if (!fallback) return core::Result<ReadResult>::failure(ENOENT);
  auto bytes = fallback(key, offset, size);
  if (!bytes) return core::Result<ReadResult>::failure(bytes.error().number);
  {
    std::lock_guard lock(impl_->mutex);
    const auto latest = impl_->newest.find(key.inode);
    if (!impl_->healthy || impl_->process_generation != observed_process) {
      return core::Result<ReadResult>::failure(ENOTCONN);
    }
    if (impl_->revoked.contains(key) ||
        (latest != impl_->newest.end() && latest->second != key) ||
        (observed_latest.has_value() != (latest != impl_->newest.end()))) {
      return core::Result<ReadResult>::failure(ESTALE);
    }
  }
  return core::Result<ReadResult>::success(
      {std::move(bytes.value()), Route::fallback, key});
}

core::Error FastPathDispatch::write(GenerationKey key, std::uint64_t offset,
                                    std::span<const std::byte> bytes) {
  (void)key;
  (void)offset;
  (void)bytes;
  return {EROFS};
}

core::Error FastPathDispatch::finish_read(ReadLease lease) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->uses.find(lease.ticket);
  if (found == impl_->uses.end()) return {ENOENT};
  if (found->second.key != lease.key) return {EINVAL};
  impl_->uses.erase(found);
  return {};
}

core::Error FastPathDispatch::recall(std::uint64_t sequence, GenerationKey key) {
  if (sequence == 0 || !valid(key)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  if (sequence <= impl_->acknowledged) return {};
  if (impl_->pending_recall && *impl_->pending_recall != std::pair{sequence, key}) {
    return {EBUSY};
  }
  impl_->pending_recall = std::pair{sequence, key};
  const auto found = impl_->entries.find(key);
  if (found != impl_->entries.end()) found->second.recalling = true;
  if (impl_->used(key)) return {EBUSY};
  impl_->drop(key, RevocationCause::recall);
  impl_->acknowledged = sequence;
  impl_->pending_recall.reset();
  return {};
}

core::Error FastPathDispatch::generation_changed(std::uint64_t inode,
                                                 GenerationKey current) {
  if (inode == 0 || current.inode != inode || !valid(current)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  const auto latest = impl_->newest.find(inode);
  if (latest != impl_->newest.end() &&
      (current.generation < latest->second.generation ||
       (current.generation == latest->second.generation &&
        current.data_generation < latest->second.data_generation))) {
    return {ESTALE};
  }
  for (auto it = impl_->entries.begin(); it != impl_->entries.end();) {
    if (it->first.inode == inode && it->first != current) {
      (void)impl_->store.revoke(it->first);
      impl_->revoked.insert_or_assign(it->first, true);
      it = impl_->entries.erase(it);
      impl_->cause = RevocationCause::generation_change;
    } else {
      ++it;
    }
  }
  impl_->newest.insert_or_assign(inode, current);
  return {};
}

core::Error FastPathDispatch::process_failed() {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {};
  impl_->healthy = false;
  impl_->cause = RevocationCause::process_failure;
  impl_->entries.clear();
  impl_->revoked.clear();
  impl_->store.clear();
  impl_->pending_recall.reset();
  return {};
}

bool FastPathDispatch::healthy() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->healthy;
}

std::uint64_t FastPathDispatch::process_generation() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->process_generation;
}

std::uint64_t FastPathDispatch::acknowledged_recall() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->acknowledged;
}

RevocationCause FastPathDispatch::last_revocation() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->cause;
}

DispatchStats FastPathDispatch::stats() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->counters;
}

std::size_t FastPathDispatch::in_flight() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->uses.size();
}

std::size_t FastPathDispatch::size() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->entries.size();
}

}  // namespace harnessfs::client::fast_path
