#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <harnessfs/extensions/io/extension.h>

namespace harnessfs::extensions::io {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using Digest256 = std::array<Byte, HFS_IO_DIGEST_BYTES_V1>;

inline constexpr std::uint64_t kMaximumLogicalBytes = 4U * 1024U * 1024U;
inline constexpr std::uint64_t kMaximumAllocationBytes =
    32U * 1024U * 1024U;
inline constexpr std::uint64_t kMaximumPhysicalIoBytes =
    64U * 1024U * 1024U;
inline constexpr std::uint64_t kMaximumTimeoutNs = 60'000'000'000ULL;
inline constexpr std::uint32_t kMaximumRetryLimit = 8;
inline constexpr std::uint32_t kMaximumAmplificationPpm = 8'000'000;
inline constexpr std::uint32_t kMaximumAdvice = 65'535;

enum class Hook : std::uint8_t {
  submission = 1,
  buffer = 2,
  verified_read = 3,
  ec_operation = 4,
};

enum class EcMode : std::uint8_t { none = 0, encode = 1, decode = 2 };

struct Contract {
  std::uint64_t operation_id{};
  std::uint64_t logical_length{};
  Digest256 payload_checksum{};
  Digest256 receipt_digest{};
  std::uint64_t deadline_ns{};
  std::uint64_t timeout_ns{};
  std::uint64_t cancellation_token{};
  std::uint64_t cancellation_generation{};
  std::uint64_t allocation_limit_bytes{};
  std::uint64_t physical_io_limit_bytes{};
  std::uint32_t amplification_limit_ppm{};
  std::uint32_t retry_attempt{};
  std::uint32_t retry_limit{};
  bool cancelled{};

  friend bool operator==(const Contract&, const Contract&) = default;
};

struct EcParameters {
  EcMode mode{EcMode::none};
  std::uint32_t matrix_id{};
  std::uint32_t data_shards{};
  std::uint32_t parity_shards{};
  std::uint32_t missing_mask{};

  friend bool operator==(const EcParameters&, const EcParameters&) = default;
};

struct Operation {
  Hook hook{Hook::submission};
  Contract contract;
  std::vector<std::span<const Byte>> inputs;
  std::vector<std::size_t> output_capacities;
  EcParameters ec;
};

enum class ExtensionTrust : std::uint8_t { untrusted = 1, trusted = 2 };

struct ExtensionCandidate {
  const hfs_io_extension_v1* descriptor{};
  ExtensionTrust trust{ExtensionTrust::untrusted};
};

enum class ExtensionDisposition : std::uint8_t {
  absent,
  untrusted,
  incompatible,
  unavailable,
  failed,
  panicked,
  malformed,
  bounds_rejected,
  candidate_rejected,
  used,
};

struct CandidateOutput {
  std::vector<Bytes> buffers;
  std::uint64_t allocated_bytes{};
  std::uint64_t physical_io_bytes{};
  std::array<std::uint32_t, 4> advice{};
};

struct CommunityProof {
  bool used_single_durability_path{};
  bool used_single_verification_path{};
  bool checksum_verified{};
  bool receipt_verified{};
};

struct PreparedOperation {
  Contract contract;
  std::vector<Bytes> buffers;
  std::uint64_t allocated_bytes{};
  std::uint64_t physical_io_bytes{};
  CommunityProof proof;
};

enum class PrepareCode : std::uint8_t {
  ready,
  candidate_rejected,
  operation_rejected,
};

struct PrepareResult {
  PrepareCode code{PrepareCode::operation_rejected};
  PreparedOperation operation;
};

enum class CommitCode : std::uint8_t {
  success,
  retry,
  cancelled,
  timed_out,
  rejected,
};

struct CommitResult {
  CommitCode code{CommitCode::rejected};
  Contract contract;
  std::uint64_t allocated_bytes{};
  std::uint64_t physical_io_bytes{};
  bool published{};
  bool bytes_exposed{};
};

// This is the only authority that may verify, publish, or expose bytes.  The
// first phase must have no externally visible side effects.  A rejected
// extension candidate is prepared again with candidate == nullptr, ensuring
// that fallback occurs before commit.
class CommunityAuthority {
 public:
  virtual ~CommunityAuthority() = default;
  virtual PrepareResult prepare(const Operation& operation,
                                const CandidateOutput* candidate) = 0;
  virtual CommitResult commit(const Operation& operation,
                              const PreparedOperation& prepared) = 0;
};

class Runtime {
 public:
  virtual ~Runtime() = default;
  [[nodiscard]] virtual std::uint64_t now_ns() const noexcept = 0;
  [[nodiscard]] virtual bool cancelled(
      std::uint64_t token, std::uint64_t generation) const noexcept = 0;
};

class SteadyRuntime final : public Runtime {
 public:
  [[nodiscard]] std::uint64_t now_ns() const noexcept override;
  [[nodiscard]] bool cancelled(std::uint64_t token,
                               std::uint64_t generation) const noexcept override;
};

enum class DispatchCode : std::uint8_t {
  success,
  retry,
  cancelled,
  timed_out,
  invalid_request,
  community_rejected,
  failed_closed,
};

struct DispatchResult {
  DispatchCode code{DispatchCode::failed_closed};
  ExtensionDisposition extension{ExtensionDisposition::absent};
  Contract contract;
  std::vector<Bytes> buffers;
  std::uint64_t allocated_bytes{};
  std::uint64_t physical_io_bytes{};
  bool used_community_fallback{};
  bool published{};
  bool bytes_exposed{};

  [[nodiscard]] std::string_view stable_code() const noexcept;
  [[nodiscard]] explicit operator bool() const noexcept {
    return code == DispatchCode::success;
  }
};

class Dispatcher {
 public:
  [[nodiscard]] DispatchResult dispatch(
      const Operation& operation, CommunityAuthority& community,
      Runtime& runtime, ExtensionCandidate extension = {}) const noexcept;
};

[[nodiscard]] std::string_view to_string(DispatchCode code) noexcept;
[[nodiscard]] std::string_view to_string(
    ExtensionDisposition disposition) noexcept;

}  // namespace harnessfs::extensions::io
