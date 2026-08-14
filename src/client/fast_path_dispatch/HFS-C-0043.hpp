#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>

#include "../passthrough/passthrough.hpp"

namespace harnessfs::client::fast_path {

using passthrough::GenerationKey;

enum class Route {
  fast_path,
  fallback,
};

enum class RevocationCause {
  none,
  recall,
  generation_change,
  process_failure,
};

struct ReadLease {
  std::uint64_t ticket{};
  GenerationKey key{};
};

struct ReadResult {
  core::Bytes bytes;
  Route route{Route::fallback};
  GenerationKey key{};
};

struct DispatchStats {
  std::uint64_t fast_reads{};
  std::uint64_t fallback_reads{};
  std::uint64_t rejected_reads{};
};

using FallbackRead = std::function<core::Result<core::Bytes>(
    GenerationKey, std::uint64_t, std::size_t)>;

// FastPathDispatch is the safety boundary for the local-NVMe passthrough.
// Only a complete immutable local generation can enter the fast map. Recall,
// identity change, or child-process failure removes authorization before any
// subsequent read can return bytes from the old image.
class FastPathDispatch final {
 public:
  explicit FastPathDispatch(FallbackRead fallback = {});
  ~FastPathDispatch();
  FastPathDispatch(FastPathDispatch&&) noexcept;
  FastPathDispatch& operator=(FastPathDispatch&&) noexcept;
  FastPathDispatch(const FastPathDispatch&) = delete;
  FastPathDispatch& operator=(const FastPathDispatch&) = delete;

  [[nodiscard]] core::Error restore(std::uint64_t process_generation);
  [[nodiscard]] core::Error publish(passthrough::ImmutableGeneration generation);
  [[nodiscard]] core::Result<ReadLease> begin_read(GenerationKey key);
  [[nodiscard]] core::Result<ReadResult> read(ReadLease lease,
                                              std::uint64_t offset,
                                              std::size_t size);
  // Convenience operation for callers that do not need to hold a lease. It
  // selects the fast path when authorized and otherwise invokes the supplied
  // fallback for an eligible-but-not-materialized key.
  [[nodiscard]] core::Result<ReadResult> read(GenerationKey key,
                                              std::uint64_t offset,
                                              std::size_t size);
  // The local image has no write lease by design. This explicit operation is
  // useful to adapters so an attempted mutation cannot accidentally fall
  // through to a copy-on-write implementation.
  [[nodiscard]] core::Error write(GenerationKey key,
                                  std::uint64_t offset,
                                  std::span<const std::byte> bytes);
  [[nodiscard]] core::Error finish_read(ReadLease lease);

  // A recall first blocks new readers. Retry after all leases for the key have
  // finished; only then is the immutable image removed and the recall ACKed.
  [[nodiscard]] core::Error recall(std::uint64_t sequence, GenerationKey key);
  [[nodiscard]] core::Error generation_changed(std::uint64_t inode,
                                                GenerationKey current);
  [[nodiscard]] core::Error process_failed();

  [[nodiscard]] bool healthy() const noexcept;
  [[nodiscard]] std::uint64_t process_generation() const noexcept;
  [[nodiscard]] std::uint64_t acknowledged_recall() const noexcept;
  [[nodiscard]] RevocationCause last_revocation() const noexcept;
  [[nodiscard]] DispatchStats stats() const noexcept;
  [[nodiscard]] std::size_t in_flight() const noexcept;
  [[nodiscard]] std::size_t size() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

using PassthroughDispatch = FastPathDispatch;

}  // namespace harnessfs::client::fast_path

// Keep the feature discoverable from either client namespace: callers that
// own materialization naturally use `passthrough`, while mount dispatch code
// can use `fast_path` without introducing a second implementation type.
namespace harnessfs::client::passthrough {
using FastPathDispatch = fast_path::FastPathDispatch;
using PassthroughDispatch = fast_path::FastPathDispatch;
using ReadOnlyPassthrough = fast_path::FastPathDispatch;
}
