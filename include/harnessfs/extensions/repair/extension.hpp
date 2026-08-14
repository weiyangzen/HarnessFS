#pragma once

#include <harnessfs/extensions/repair/extension.h>

#include <cstdint>
#include <memory>

namespace harnessfs::extensions::repair {

enum class Trust : std::uint8_t { untrusted = 0, trusted = 1 };

struct Candidate {
  const hfs_repair_extension_v1* descriptor{};
  Trust trust{Trust::untrusted};
};

enum class HookDisposition : std::uint8_t {
  absent = 0,
  untrusted,
  incompatible,
  retain_failed,
  ready,
  applied,
  failed,
  stale,
  malformed,
  cancelled,
};

class Extension final {
 public:
  explicit Extension(Candidate candidate = {}) noexcept;
  ~Extension();
  Extension(Extension&&) noexcept;
  Extension& operator=(Extension&&) noexcept;
  Extension(const Extension&) = delete;
  Extension& operator=(const Extension&) = delete;

  [[nodiscard]] HookDisposition availability() const noexcept;
  [[nodiscard]] bool callable() const noexcept;

  [[nodiscard]] HookDisposition prioritize(
      const hfs_repair_priority_request_v1& request,
      hfs_repair_priority_response_v1& response) noexcept;
  [[nodiscard]] HookDisposition acquire_resources(
      const hfs_repair_resource_request_v1& request,
      hfs_repair_resource_lease_v1& lease) noexcept;
  [[nodiscard]] HookDisposition observe_progress(
      const hfs_repair_progress_event_v1& event) noexcept;
  [[nodiscard]] HookDisposition foreground_p99(
      const hfs_repair_foreground_p99_v1& feedback,
      hfs_repair_foreground_p99_response_v1& response) noexcept;

 private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::extensions::repair
