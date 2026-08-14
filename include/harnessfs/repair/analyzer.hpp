#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::repair {

enum class FailureKind : std::uint8_t {
  host = 1,
  device = 2,
};

enum class LayoutKind : std::uint8_t {
  hot = 1,
  cold = 2,
};

enum class Policy : std::uint8_t {
  raid5 = 1,
  raid6 = 2,
};

enum class Gate : std::uint8_t {
  self_healing = 1,
  runtime = 2,
  release = 3,
};

enum class AnalysisErrc : std::uint8_t {
  none = 0,
  empty_host_id,
  empty_device_id,
  empty_record_id,
  duplicate_host_id,
  duplicate_device_id,
  duplicate_record_id,
  unknown_host,
  unknown_device,
  device_host_mismatch,
  invalid_geometry,
  invalid_shard,
  duplicate_shard_index,
  duplicate_record_host,
  empty_failure_set,
  duplicate_failure_id,
  unknown_failure_id,
  byte_overflow,
  matrix_too_large,
  invalid_plan,
  community_topology_required,
  community_layout_matrix_incomplete,
  gate_not_satisfied,
  signer_rejected,
};

enum class NonCertificationReason : std::uint8_t {
  none = 0,
  invalid_plan,
  losses_exceed_layout_tolerance,
  no_eligible_survivor,
  insufficient_device_free_bytes,
  grouped_assignment_cut,
};

struct Host {
  std::string id;

  friend bool operator==(const Host&, const Host&) = default;
};

struct Device {
  std::string host_id;
  std::string id;
  std::uint64_t free_bytes{};
  bool eligible{true};

  friend bool operator==(const Device&, const Device&) = default;
};

struct Shard {
  std::uint8_t index{};
  std::string host_id;
  std::string device_id;

  friend bool operator==(const Shard&, const Shard&) = default;
};

struct Record {
  std::string id;
  LayoutKind layout{LayoutKind::cold};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint64_t shard_bytes{};
  std::vector<Shard> shards;

  friend bool operator==(const Record&, const Record&) = default;
};

struct Plan {
  std::vector<Host> hosts;
  std::vector<Device> devices;
  std::vector<Record> records;

  friend bool operator==(const Plan&, const Plan&) = default;
};

struct FailureSet {
  FailureKind kind{FailureKind::host};
  std::vector<std::string> ids;

  friend bool operator==(const FailureSet&, const FailureSet&) = default;
};

struct RepairPlacement {
  std::string record_id;
  std::uint8_t shard_index{};
  std::string lost_host_id;
  std::string lost_device_id;
  std::string survivor_host_id;
  std::string survivor_device_id;
  std::uint64_t bytes{};

  friend bool operator==(const RepairPlacement&, const RepairPlacement&) =
      default;
};

struct NonCertification {
  NonCertificationReason reason{NonCertificationReason::none};
  std::string record_id;
  std::uint64_t required_bytes{};
  std::uint64_t eligible_free_bytes{};
  std::uint32_t unplaced_shards{};

  friend bool operator==(const NonCertification&, const NonCertification&) =
      default;
};

struct Analysis {
  AnalysisErrc error{AnalysisErrc::none};
  bool decodable{};
  bool writable{};
  bool every_record_satisfies_policy{};
  bool self_heals_in_place{};
  std::uint64_t bytes_at_risk{};
  std::uint64_t repair_bytes{};
  std::vector<RepairPlacement> placements;
  NonCertification non_certification;

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == AnalysisErrc::none;
  }

  friend bool operator==(const Analysis&, const Analysis&) = default;
};

struct MatrixRequest {
  std::string cluster_id;
  std::uint64_t placement_epoch{};
  Policy policy{Policy::raid6};
  Plan plan;

  friend bool operator==(const MatrixRequest&, const MatrixRequest&) = default;
};

struct MatrixScenario {
  FailureSet failure;
  Analysis analysis;

  friend bool operator==(const MatrixScenario&, const MatrixScenario&) =
      default;
};

struct MatrixAuthority {
  bool planning_only{true};
  bool community_topology_exhausted{};
  bool community_layouts_exhausted{};
  bool community_host_losses_exhausted{};
  bool community_device_losses_exhausted{};
  bool community_runtime_eligible{};
  bool community_release_eligible{};

  friend bool operator==(const MatrixAuthority&, const MatrixAuthority&) =
      default;
};

struct MatrixReport {
  std::uint32_t schema_version{1};
  MatrixRequest request;
  AnalysisErrc error{AnalysisErrc::none};
  MatrixAuthority authority;
  std::vector<MatrixScenario> scenarios;

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == AnalysisErrc::none;
  }

  friend bool operator==(const MatrixReport&, const MatrixReport&) = default;
};

struct SignedCertificate {
  std::uint32_t schema_version{1};
  Gate gate{Gate::runtime};
  std::string signer_id;
  MatrixReport report;
  std::string signed_payload;
  std::string signature;

  friend bool operator==(const SignedCertificate&, const SignedCertificate&) =
      default;
};

struct CertificateResult {
  SignedCertificate certificate;
  AnalysisErrc error{AnalysisErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == AnalysisErrc::none;
  }
};

using Signer = std::function<std::string(std::string_view)>;
using SignatureVerifier =
    std::function<bool(std::string_view, std::string_view, std::string_view)>;

[[nodiscard]] const char* to_string(FailureKind value) noexcept;
[[nodiscard]] const char* to_string(LayoutKind value) noexcept;
[[nodiscard]] const char* to_string(Policy value) noexcept;
[[nodiscard]] const char* to_string(Gate value) noexcept;
[[nodiscard]] const char* to_string(AnalysisErrc value) noexcept;
[[nodiscard]] const char* to_string(NonCertificationReason value) noexcept;

// Analyzes one exact failure set. Positive results contain a whole-shard
// destination for every missing shard; destinations share neither a record's
// surviving host nor more bytes than the target device declared free.
[[nodiscard]] Analysis analyze(const Plan& plan, const FailureSet& failure);
[[nodiscard]] bool validate_analysis(const Plan& plan,
                                     const FailureSet& failure,
                                     const Analysis& analysis) noexcept;

// Enumerates every one- and two-host and one- and two-device loss set, including
// the beyond-tolerance cases that must be certified as non-decodable. Reports
// for arbitrary N are useful planning evidence, but only a complete N=2..4
// HOT+COLD matrix receives Community authority.
[[nodiscard]] MatrixReport analyze_matrix(const MatrixRequest& request);
[[nodiscard]] bool validate_matrix_report(const MatrixReport& report) noexcept;

// Runtime and release certificates require an externally supplied signer.
// Signature bytes use the repository's canonical 64-byte lowercase-hex shape.
[[nodiscard]] CertificateResult issue_certificate(const MatrixReport& report,
                                                  Gate gate,
                                                  std::string signer_id,
                                                  const Signer& signer);
[[nodiscard]] bool certificate_accepts(
    const SignedCertificate& certificate, Gate gate,
    const SignatureVerifier& verifier) noexcept;

[[nodiscard]] std::string signing_payload(const MatrixReport& report, Gate gate,
                                          std::string_view signer_id);
[[nodiscard]] std::string to_json(const Analysis& analysis);
[[nodiscard]] std::string to_json(const MatrixReport& report);
[[nodiscard]] std::string to_json(const SignedCertificate& certificate);

}  // namespace harnessfs::repair
