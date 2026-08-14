#pragma once

#include <harnessfs/client/core/core.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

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

// The device contains two independently checksummed snapshots.  Publishing a
// snapshot clears and syncs the inactive header before writing its payload and
// final header, so a forced restart observes either the prior commit or all of
// the new commit.  A nonempty malformed slot is corruption, never a fallback.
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
