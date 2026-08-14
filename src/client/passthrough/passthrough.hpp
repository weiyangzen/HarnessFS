#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include <harnessfs/client/core/core.hpp>

namespace harnessfs::client::passthrough {

// A generation is the smallest identity that can authorize a local read.
// The inode incarnation and its data generation are both included: an inode
// number by itself is never sufficient to reuse a locally materialized image.
struct GenerationKey {
  std::uint64_t inode{};
  std::uint64_t generation{};
  std::uint64_t data_generation{};

  friend constexpr bool operator==(const GenerationKey&, const GenerationKey&) =
      default;
  friend constexpr bool operator!=(const GenerationKey& left,
                                   const GenerationKey& right) noexcept {
    return !(left == right);
  }
};

enum class Materialization {
  local_nvme,
  other,
};

// ImmutableGeneration owns a complete byte image.  A complete image is
// published atomically and is never mutated in place; callers can therefore
// compare every returned byte with the original image.
struct ImmutableGeneration {
  GenerationKey key{};
  core::Bytes bytes;
  bool complete{};
  bool immutable{};
  Materialization materialization{Materialization::other};

  [[nodiscard]] bool eligible() const noexcept;
};

// The store is deliberately read-only after publication.  Replacing a key is
// only allowed with an equal byte image; a different image is an immutable
// conflict rather than a silent cache overwrite.
class GenerationStore final {
 public:
  GenerationStore();
  ~GenerationStore();
  GenerationStore(GenerationStore&&) noexcept;
  GenerationStore& operator=(GenerationStore&&) noexcept;
  GenerationStore(const GenerationStore&) = delete;
  GenerationStore& operator=(const GenerationStore&) = delete;

  [[nodiscard]] core::Error publish(ImmutableGeneration generation);
  [[nodiscard]] core::Result<ImmutableGeneration> find(GenerationKey key) const;
  [[nodiscard]] core::Result<core::Bytes> read(GenerationKey key,
                                               std::uint64_t offset,
                                               std::size_t size) const;
  [[nodiscard]] core::Error revoke(GenerationKey key);
  [[nodiscard]] core::Error generation_changed(std::uint64_t inode,
                                                GenerationKey current);
  void clear() noexcept;
  [[nodiscard]] std::size_t size() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// A deterministic materializer used by the local-NVMe adapter.  The caller
// supplies the already verified bytes and the trust boundary records whether
// the source was complete, immutable, and local.  No partial image is ever
// admitted to GenerationStore.
[[nodiscard]] ImmutableGeneration make_generation(
    GenerationKey key, std::span<const std::byte> bytes,
    bool complete = true, bool immutable = true,
    Materialization materialization = Materialization::local_nvme);

}  // namespace harnessfs::client::passthrough
