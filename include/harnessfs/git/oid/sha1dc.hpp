#pragma once

#include <harnessfs/format/codec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace harnessfs::git::oid {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Sha1Digest = std::array<Byte, 20>;

struct Sha1DcDetectionInfo {
  bool collision_detected{false};
  std::uint64_t colliding_block_index{0};
  std::uint8_t dv_type{0};
  std::uint8_t dv_k{0};
  std::uint8_t dv_b{0};

  friend constexpr bool operator==(const Sha1DcDetectionInfo&, const Sha1DcDetectionInfo&) = default;
};

struct Sha1DcOutput {
  Sha1Digest standard_sha1{};
  Sha1Digest safe_sha1{};
  Sha1DcDetectionInfo detection{};

  friend constexpr bool operator==(const Sha1DcOutput&, const Sha1DcOutput&) = default;
};

class Sha1DcHasher {
 public:
  Sha1DcHasher() noexcept;

  void reset() noexcept;
  void update(std::span<const Byte> data) noexcept;
  void update(std::string_view text) noexcept {
    update(std::span<const Byte>(reinterpret_cast<const Byte*>(text.data()), text.size()));
  }

  [[nodiscard]] bool collision_detected() const noexcept {
    return detection_.collision_detected;
  }
  [[nodiscard]] Sha1DcDetectionInfo detection_info() const noexcept {
    return detection_;
  }

  [[nodiscard]] Sha1DcOutput finalize() const noexcept;

  [[nodiscard]] static bool inspect_aligned_block_pair(std::span<const Byte> aligned_stream,
      Sha1DcDetectionInfo* out_info = nullptr) noexcept;

 private:
  void process_block(const Byte block[64], std::array<std::uint32_t, 5>& state,
                     std::array<std::array<std::uint32_t, 5>, 32>& prev_ihvout2,
                     bool& has_prev_block, std::uint64_t block_idx, Sha1DcDetectionInfo& det) const noexcept;

  std::array<std::uint32_t, 5> ihv_{};
  std::array<std::uint32_t, 5> safe_ihv_{};
  std::array<std::array<std::uint32_t, 5>, 32> prev_ihvout2_{};
  bool has_prev_block_{false};
  std::uint64_t total_bytes_{0};
  std::uint64_t blocks_processed_{0};
  std::array<Byte, 64> buffer_{};
  std::size_t buffer_len_{0};
  Sha1DcDetectionInfo detection_{};
};

[[nodiscard]] Sha1DcOutput sha1dc_evaluate(std::span<const Byte> data) noexcept;

[[nodiscard]] std::string sha1_to_hex(std::span<const Byte, 20> digest) noexcept;

[[nodiscard]] std::string sha256_to_hex(std::span<const Byte, 32> digest) noexcept;

}  // namespace harnessfs::git::oid
