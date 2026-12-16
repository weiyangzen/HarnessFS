#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace harnessfs::raid::advisor {

// Pure ISO C++20 128-bit signed integer (zero -Wpedantic extensions) for exact
// migration headroom ceil_div and arbitrary-scale JSON integer round-tripping.
struct Int128 {
  bool negative{false};
  std::uint64_t hi{0ULL}, lo{0ULL};

  constexpr Int128() noexcept = default;
  constexpr Int128(bool neg, std::uint64_t h, std::uint64_t l) noexcept : negative(neg), hi(h), lo(l) {}
  constexpr Int128(std::int64_t v) noexcept {
    if (v < 0) { negative = true; lo = static_cast<std::uint64_t>(-(v + 1)) + 1ULL; }
    else { lo = static_cast<std::uint64_t>(v); }
  }
  static constexpr Int128 from_u64(std::uint64_t v) noexcept { return {false, 0ULL, v}; }
  static constexpr Int128 from_u128(std::uint64_t h, std::uint64_t l) noexcept { return {false, h, l}; }

  [[nodiscard]] constexpr bool is_zero() const noexcept { return hi == 0ULL && lo == 0ULL; }
  [[nodiscard]] constexpr bool fits_i64() const noexcept {
    if (hi != 0ULL) return false;
    return !negative ? (lo <= static_cast<std::uint64_t>(INT64_MAX))
                     : (lo <= static_cast<std::uint64_t>(INT64_MAX) + 1ULL);
  }
  [[nodiscard]] constexpr bool fits_u64() const noexcept { return (!negative || is_zero()) && hi == 0ULL; }
  [[nodiscard]] constexpr std::int64_t to_i64() const noexcept {
    if (is_zero()) return 0;
    if (!negative) return static_cast<std::int64_t>(lo);
    return (lo == static_cast<std::uint64_t>(INT64_MAX) + 1ULL) ? INT64_MIN : -static_cast<std::int64_t>(lo);
  }
  [[nodiscard]] constexpr std::uint64_t to_u64() const noexcept { return lo; }
  [[nodiscard]] double to_double() const noexcept;
  [[nodiscard]] std::string to_decimal() const;

  friend bool operator==(const Int128& a, const Int128& b) noexcept;
  friend bool operator<(const Int128& a, const Int128& b) noexcept;
  friend bool operator<=(const Int128& a, const Int128& b) noexcept { return !(b < a); }
  friend bool operator>(const Int128& a, const Int128& b) noexcept { return b < a; }
  friend bool operator>=(const Int128& a, const Int128& b) noexcept { return !(a < b); }
};

[[nodiscard]] Int128 u128_add(const Int128& a, const Int128& b) noexcept;
[[nodiscard]] Int128 u128_mul(const Int128& a, const Int128& b) noexcept;
[[nodiscard]] Int128 u128_ceil_div(const Int128& num, const Int128& den) noexcept;

class AdvisorJsonValue {
 public:
  using Array = std::vector<AdvisorJsonValue>;
  using Object = std::vector<std::pair<std::string, AdvisorJsonValue>>;
  using Storage = std::variant<std::nullptr_t, bool, Int128, double, std::string, Array, Object>;

  AdvisorJsonValue() : data_(nullptr) {}
  AdvisorJsonValue(std::nullptr_t) : data_(nullptr) {}
  AdvisorJsonValue(bool b) : data_(b) {}
  AdvisorJsonValue(int v) : data_(Int128(static_cast<std::int64_t>(v))) {}
  AdvisorJsonValue(std::int64_t v) : data_(Int128(v)) {}
  AdvisorJsonValue(std::uint64_t v) : data_(Int128::from_u64(v)) {}
  AdvisorJsonValue(std::uint32_t v) : data_(Int128::from_u64(static_cast<std::uint64_t>(v))) {}
  AdvisorJsonValue(Int128 v) : data_(v) {}
  AdvisorJsonValue(double v) : data_(v) {}
  AdvisorJsonValue(const char* s) : data_(std::string(s)) {}
  AdvisorJsonValue(std::string s) : data_(std::move(s)) {}
  AdvisorJsonValue(std::string_view s) : data_(std::string(s)) {}
  AdvisorJsonValue(Array a) : data_(std::move(a)) {}
  AdvisorJsonValue(Object o) : data_(std::move(o)) {}

  [[nodiscard]] static AdvisorJsonValue make_object() { return AdvisorJsonValue(Object{}); }
  [[nodiscard]] static AdvisorJsonValue make_array() { return AdvisorJsonValue(Array{}); }
  [[nodiscard]] static AdvisorJsonValue obj(std::initializer_list<std::pair<std::string, AdvisorJsonValue>> kvs) {
    Object o;
    o.reserve(kvs.size());
    for (const auto& kv : kvs) o.emplace_back(kv.first, kv.second);
    return AdvisorJsonValue(std::move(o));
  }
  [[nodiscard]] static AdvisorJsonValue arr(std::initializer_list<AdvisorJsonValue> elems) {
    return AdvisorJsonValue(Array(elems.begin(), elems.end()));
  }

  [[nodiscard]] bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data_); }
  [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(data_); }
  [[nodiscard]] bool is_int() const noexcept { return std::holds_alternative<Int128>(data_); }
  [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<double>(data_); }
  [[nodiscard]] bool is_number() const noexcept { return is_int() || is_double(); }
  [[nodiscard]] bool is_finite_number() const noexcept;
  [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(data_); }
  [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(data_); }
  [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(data_); }

  [[nodiscard]] bool as_bool() const { return std::get<bool>(data_); }
  [[nodiscard]] const Int128& as_int() const { return std::get<Int128>(data_); }
  [[nodiscard]] double as_double() const { return is_int() ? std::get<Int128>(data_).to_double() : std::get<double>(data_); }
  [[nodiscard]] const std::string& as_string() const { return std::get<std::string>(data_); }
  [[nodiscard]] const Array& as_array() const { return std::get<Array>(data_); }
  [[nodiscard]] Array& as_array_mut() { return std::get<Array>(data_); }
  [[nodiscard]] const Object& as_object() const { return std::get<Object>(data_); }
  [[nodiscard]] Object& as_object_mut() { return std::get<Object>(data_); }

  [[nodiscard]] const AdvisorJsonValue* find(std::string_view key) const;
  [[nodiscard]] AdvisorJsonValue* find_mut(std::string_view key);
  [[nodiscard]] bool contains(std::string_view key) const { return find(key) != nullptr; }
  void set(std::string key, AdvisorJsonValue value);
  void push_back(AdvisorJsonValue value);

  [[nodiscard]] std::string py_type_name() const;
  [[nodiscard]] std::string py_str() const;
  [[nodiscard]] std::string py_repr() const;
  [[nodiscard]] std::string dump_compact_sorted(bool ensure_ascii = true) const;
  [[nodiscard]] std::string dump_pretty(int indent = 2, bool ensure_ascii = false) const;

 private:
  Storage data_;
};

[[nodiscard]] platform::ports::Result<AdvisorJsonValue> parse_advisor_json(std::string_view text);
[[nodiscard]] double py_round(double x, int ndigits) noexcept;
[[nodiscard]] std::string py_format_float(double v);

}  // namespace harnessfs::raid::advisor
