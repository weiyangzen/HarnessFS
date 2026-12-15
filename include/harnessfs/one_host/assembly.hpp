#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace harnessfs::client::core {
class FileModel;
}  // namespace harnessfs::client::core

namespace harnessfs::one_host {

enum class Phase : std::uint8_t { pending = 1, serving = 2 };

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  not_found,
  already_initialized,
  not_serving,
  busy,
  corrupt,
  resource_limit,
  io_error,
};

struct Error {
  Errc code{Errc::none};
  int system_error{};
  std::string detail;
  [[nodiscard]] explicit operator bool() const noexcept {
    return code != Errc::none;
  }
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::string detail = {},
                        int system_error = 0) {
    Result result;
    result.error_ = {code, system_error, std::move(detail)};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

struct StoreInfo {
  std::string cluster_id;
  Phase phase{Phase::pending};
  std::uint64_t sequence{};
  std::uint64_t namespace_sequence{};
  std::uint64_t publication_sequence{};
  std::uint64_t locator_sequence{};
  std::size_t files{};
};

struct LegacyProbeResult {
  bool detected{false};
  std::uint64_t offset{0};

  friend constexpr bool operator==(const LegacyProbeResult&,
                                   const LegacyProbeResult&) = default;
};

struct V01InodeAttrs {
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t size{};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};
  std::uint64_t data_generation{1};

  friend constexpr bool operator==(const V01InodeAttrs&,
                                   const V01InodeAttrs&) = default;
};

struct V01SetattrDelta {
  static constexpr std::uint32_t kMode = 1U << 0U;
  static constexpr std::uint32_t kUid = 1U << 1U;
  static constexpr std::uint32_t kGid = 1U << 2U;
  static constexpr std::uint32_t kSize = 1U << 3U;
  static constexpr std::uint32_t kAtime = 1U << 4U;
  static constexpr std::uint32_t kMtime = 1U << 5U;

  std::uint32_t fields{};
  V01InodeAttrs values{};
};

// Probes {0, 1 MiB, 129 MiB} read-only for legacy v0.1 HFS1HOSTSNAP0001 magic.
[[nodiscard]] Result<LegacyProbeResult> probe_legacy_v01_format(
    const std::filesystem::path& device);
[[nodiscard]] bool v01_lock_ranges_overlap(
    std::uint64_t left_start, std::uint64_t left_length,
    std::uint64_t right_start, std::uint64_t right_length) noexcept;
[[nodiscard]] std::uint64_t v01_statfs_free_inodes(
    std::size_t file_count,
    std::uint64_t max_files = 1'000'000ULL) noexcept;
[[nodiscard]] std::size_t v01_bounded_read_length(
    std::uint64_t file_size, std::size_t actual_data_size,
    std::uint64_t offset, std::size_t requested) noexcept;
[[nodiscard]] Result<V01InodeAttrs> v01_validate_and_apply_setattr(
    V01InodeAttrs& target, const V01SetattrDelta& delta,
    std::uint64_t max_size, bool persist_succeeds) noexcept;

// v0.1 write path is retired in v2.0. initialize/promote_serving/open_model
// probe for HFS1HOSTSNAP0001 and fail closed; inspect() remains read-only for
// v0.1 -> v2.0 migration.
[[nodiscard]] Result<bool> initialize(const std::filesystem::path& device,
                                      std::string_view cluster_id);
[[nodiscard]] Result<bool> promote_serving(
    const std::filesystem::path& device, std::string_view cluster_id);
[[nodiscard]] Result<StoreInfo> inspect(const std::filesystem::path& device,
                                        std::string_view cluster_id);
[[nodiscard]] Result<std::shared_ptr<client::core::FileModel>> open_model(
    const std::filesystem::path& device, std::string_view cluster_id);
[[nodiscard]] std::string_view to_string(Errc error) noexcept;

}  // namespace harnessfs::one_host
