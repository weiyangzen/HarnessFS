#include <harnessfs/raid/advisor/advisor_json.hpp>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace harnessfs::raid::advisor {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;

int cmp_u128(std::uint64_t ah, std::uint64_t al, std::uint64_t bh, std::uint64_t bl) noexcept {
  if (ah != bh) return ah < bh ? -1 : 1;
  return al == bl ? 0 : (al < bl ? -1 : 1);
}

void u128_add_raw(std::uint64_t ah, std::uint64_t al, std::uint64_t bh, std::uint64_t bl,
                  std::uint64_t& oh, std::uint64_t& ol) noexcept {
  ol = al + bl;
  oh = ah + bh + (ol < al ? 1ULL : 0ULL);
}

void u128_sub_raw(std::uint64_t ah, std::uint64_t al, std::uint64_t bh, std::uint64_t bl,
                  std::uint64_t& oh, std::uint64_t& ol) noexcept {
  const std::uint64_t borrow = (al < bl) ? 1ULL : 0ULL;
  ol = al - bl;
  oh = ah - bh - borrow;
}

void u64_mul_wide(std::uint64_t a, std::uint64_t b, std::uint64_t& hi, std::uint64_t& lo) noexcept {
  const std::uint64_t a0 = a & 0xFFFFFFFFULL, a1 = a >> 32U, b0 = b & 0xFFFFFFFFULL, b1 = b >> 32U;
  const std::uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const std::uint64_t mid = (p00 >> 32U) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
  lo = (p00 & 0xFFFFFFFFULL) | (mid << 32U);
  hi = p11 + (p01 >> 32U) + (p10 >> 32U) + (mid >> 32U);
}

void u128_divmod_raw(std::uint64_t nh, std::uint64_t nl, std::uint64_t dh, std::uint64_t dl,
                     std::uint64_t& qh, std::uint64_t& ql, std::uint64_t& rh, std::uint64_t& rl) noexcept {
  qh = ql = rh = rl = 0ULL;
  if (dh == 0ULL && dl == 0ULL) return;
  for (int bit = 127; bit >= 0; --bit) {
    rh = (rh << 1U) | (rl >> 63U);
    rl = (rl << 1U) | ((bit >= 64 ? (nh >> static_cast<unsigned>(bit - 64))
                                  : (nl >> static_cast<unsigned>(bit))) & 1ULL);
    if (cmp_u128(rh, rl, dh, dl) >= 0) {
      u128_sub_raw(rh, rl, dh, dl, rh, rl);
      if (bit >= 64) qh |= (1ULL << static_cast<unsigned>(bit - 64));
      else ql |= (1ULL << static_cast<unsigned>(bit));
    }
  }
}

void append_utf8(std::string& out, std::uint32_t cp) {
  if (cp <= 0x7FU) { out.push_back(static_cast<char>(cp)); }
  else if (cp <= 0x7FFU) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0xFFFFU) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

void append_escaped_json_string(std::string& out, std::string_view s, bool ensure_ascii) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back('"');
  for (std::size_t i = 0U; i < s.size();) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == '"') { out += "\\\""; ++i; }
    else if (c == '\\') { out += "\\\\"; ++i; }
    else if (c == '\b') { out += "\\b"; ++i; }
    else if (c == '\f') { out += "\\f"; ++i; }
    else if (c == '\n') { out += "\\n"; ++i; }
    else if (c == '\r') { out += "\\r"; ++i; }
    else if (c == '\t') { out += "\\t"; ++i; }
    else if (c < 0x20U) { out += "\\u00"; out.push_back(kHex[c >> 4U]); out.push_back(kHex[c & 0xFU]); ++i; }
    else if (c < 0x80U || !ensure_ascii) { out.push_back(static_cast<char>(c)); ++i; }
    else {
      std::uint32_t cp = c; std::size_t len = 1U;
      if ((c & 0xE0U) == 0xC0U && i + 1U < s.size()) {
        cp = ((c & 0x1FU) << 6U) | (static_cast<unsigned char>(s[i + 1U]) & 0x3FU); len = 2U;
      } else if ((c & 0xF0U) == 0xE0U && i + 2U < s.size()) {
        cp = ((c & 0x0FU) << 12U) | ((static_cast<unsigned char>(s[i + 1U]) & 0x3FU) << 6U) | (static_cast<unsigned char>(s[i + 2U]) & 0x3FU); len = 3U;
      } else if ((c & 0xF8U) == 0xF0U && i + 3U < s.size()) {
        cp = ((c & 0x07U) << 18U) | ((static_cast<unsigned char>(s[i + 1U]) & 0x3FU) << 12U) | ((static_cast<unsigned char>(s[i + 2U]) & 0x3FU) << 6U) | (static_cast<unsigned char>(s[i + 3U]) & 0x3FU); len = 4U;
      }
      auto emit_u16 = [&](std::uint32_t u) {
        out += "\\u";
        for (int sh = 12; sh >= 0; sh -= 4) out.push_back(kHex[(u >> static_cast<unsigned>(sh)) & 0xFU]);
      };
      if (cp <= 0xFFFFU) emit_u16(cp);
      else { const std::uint32_t v = cp - 0x10000U; emit_u16(0xD800U | (v >> 10U)); emit_u16(0xDC00U | (v & 0x3FFU)); }
      i += len;
    }
  }
  out.push_back('"');
}

void dump_impl(const AdvisorJsonValue& v, std::string& out, bool pretty, int indent,
               int depth, bool sort_keys, bool ensure_ascii) {
  if (v.is_null()) { out += "null"; }
  else if (v.is_bool()) { out += v.as_bool() ? "true" : "false"; }
  else if (v.is_int()) { out += v.as_int().to_decimal(); }
  else if (v.is_double()) { out += py_format_float(v.as_double()); }
  else if (v.is_string()) { append_escaped_json_string(out, v.as_string(), ensure_ascii); }
  else if (v.is_array()) {
    const auto& arr = v.as_array();
    if (arr.empty()) { out += "[]"; return; }
    out.push_back('[');
    for (std::size_t i = 0U; i != arr.size(); ++i) {
      if (i > 0U) out.push_back(',');
      if (pretty) { out.push_back('\n'); out.append(static_cast<std::size_t>((depth + 1) * indent), ' '); }
      dump_impl(arr[i], out, pretty, indent, depth + 1, sort_keys, ensure_ascii);
    }
    if (pretty) { out.push_back('\n'); out.append(static_cast<std::size_t>(depth * indent), ' '); }
    out.push_back(']');
  } else {
    const auto& obj = v.as_object();
    if (obj.empty()) { out += "{}"; return; }
    std::vector<std::size_t> order(obj.size());
    for (std::size_t i = 0U; i != obj.size(); ++i) order[i] = i;
    if (sort_keys) {
      std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) { return obj[a].first < obj[b].first; });
    }
    out.push_back('{');
    for (std::size_t idx = 0U; idx != order.size(); ++idx) {
      const auto& kv = obj[order[idx]];
      if (idx > 0U) out.push_back(',');
      if (pretty) { out.push_back('\n'); out.append(static_cast<std::size_t>((depth + 1) * indent), ' '); }
      append_escaped_json_string(out, kv.first, ensure_ascii);
      out += pretty ? ": " : ":";
      dump_impl(kv.second, out, pretty, indent, depth + 1, sort_keys, ensure_ascii);
    }
    if (pretty) { out.push_back('\n'); out.append(static_cast<std::size_t>(depth * indent), ' '); }
    out.push_back('}');
  }
}

class JsonParser {
 public:
  explicit JsonParser(std::string_view src) : s_(src) {}
  Result<AdvisorJsonValue> parse_root() {
    skip_ws();
    auto v = parse_value(0);
    if (!v) return v;
    skip_ws();
    if (pos_ != s_.size()) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Extra data after JSON root value");
    return v;
  }

 private:
  void skip_ws() noexcept {
    while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) ++pos_;
  }

  Result<AdvisorJsonValue> parse_value(int depth) {
    if (depth > 128) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "JSON nesting depth exceeded");
    skip_ws();
    if (pos_ >= s_.size()) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Unexpected end of JSON input");
    const char c = s_[pos_];
    if (c == '{') return parse_object(depth + 1);
    if (c == '[') return parse_array(depth + 1);
    if (c == '"') {
      auto str = parse_string();
      return str ? Result<AdvisorJsonValue>::success(AdvisorJsonValue(std::move(str.value())))
                 : Result<AdvisorJsonValue>::failure(str.error());
    }
    if (c == 't' && s_.substr(pos_, 4U) == "true") { pos_ += 4U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(true)); }
    if (c == 'f' && s_.substr(pos_, 5U) == "false") { pos_ += 5U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(false)); }
    if (c == 'n' && s_.substr(pos_, 4U) == "null") { pos_ += 4U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(nullptr)); }
    if (c == 'N' && s_.substr(pos_, 3U) == "NaN") { pos_ += 3U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(std::numeric_limits<double>::quiet_NaN())); }
    if (c == 'I' && s_.substr(pos_, 8U) == "Infinity") { pos_ += 8U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(std::numeric_limits<double>::infinity())); }
    if (c == '-' && s_.substr(pos_, 9U) == "-Infinity") { pos_ += 9U; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(-std::numeric_limits<double>::infinity())); }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
    return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Expecting value at position " + std::to_string(pos_));
  }

  Result<std::uint32_t> parse_hex4() {
    if (pos_ + 4U > s_.size()) return Result<std::uint32_t>::failure(PortErrc::invalid_argument, "Truncated \\u escape");
    std::uint32_t v = 0U;
    for (int i = 0; i != 4; ++i) {
      const char c = s_[pos_++];
      v <<= 4U;
      if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(10 + c - 'a');
      else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(10 + c - 'A');
      else return Result<std::uint32_t>::failure(PortErrc::invalid_argument, "Invalid hex digit in \\u escape");
    }
    return Result<std::uint32_t>::success(v);
  }

  Result<std::string> parse_string() {
    ++pos_;
    std::string out;
    while (pos_ < s_.size()) {
      const unsigned char c = static_cast<unsigned char>(s_[pos_++]);
      if (c == '"') return Result<std::string>::success(std::move(out));
      if (c < 0x20U) return Result<std::string>::failure(PortErrc::invalid_argument, "Unescaped control char in string");
      if (c != '\\') { out.push_back(static_cast<char>(c)); continue; }
      if (pos_ >= s_.size()) return Result<std::string>::failure(PortErrc::invalid_argument, "Unterminated escape");
      switch (s_[pos_++]) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          auto u1 = parse_hex4();
          if (!u1) return Result<std::string>::failure(u1.error());
          std::uint32_t cp = u1.value();
          if (cp >= 0xD800U && cp <= 0xDBFFU && pos_ + 2U <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1U] == 'u') {
            pos_ += 2U;
            auto u2 = parse_hex4();
            if (!u2) return Result<std::string>::failure(u2.error());
            if (u2.value() < 0xDC00U || u2.value() > 0xDFFFU) return Result<std::string>::failure(PortErrc::invalid_argument, "Invalid surrogate pair");
            cp = 0x10000U + (((cp - 0xD800U) << 10U) | (u2.value() - 0xDC00U));
          }
          append_utf8(out, cp);
          break;
        }
        default: return Result<std::string>::failure(PortErrc::invalid_argument, "Invalid escape sequence");
      }
    }
    return Result<std::string>::failure(PortErrc::invalid_argument, "Unterminated JSON string");
  }

  Result<AdvisorJsonValue> parse_number() {
    const std::size_t start = pos_;
    const bool neg = (s_[pos_] == '-');
    if (neg) ++pos_;
    if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Invalid number");
    if (s_[pos_] == '0') ++pos_;
    else while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    bool is_float = false;
    if (pos_ < s_.size() && s_[pos_] == '.') {
      is_float = true; ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Invalid fraction");
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      is_float = true; ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Invalid exponent");
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    const std::string tok(s_.substr(start, pos_ - start));
    if (is_float) {
      char* endptr = nullptr;
      const double dv = std::strtod(tok.c_str(), &endptr);
      if (endptr != tok.c_str() + tok.size()) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Bad float");
      return Result<AdvisorJsonValue>::success(AdvisorJsonValue(dv));
    }
    Int128 acc{};
    const Int128 ten = Int128::from_u64(10ULL);
    for (std::size_t i = neg ? 1U : 0U; i != tok.size(); ++i) {
      if (acc.hi > (UINT64_MAX / 10ULL)) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Integer exceeds 128-bit range");
      acc = u128_add(u128_mul(acc, ten), Int128::from_u64(static_cast<std::uint64_t>(tok[i] - '0')));
    }
    acc.negative = neg && !acc.is_zero();
    return Result<AdvisorJsonValue>::success(AdvisorJsonValue(acc));
  }

  Result<AdvisorJsonValue> parse_array(int depth) {
    ++pos_;
    AdvisorJsonValue::Array arr;
    skip_ws();
    if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(std::move(arr))); }
    while (true) {
      auto elem = parse_value(depth);
      if (!elem) return elem;
      arr.push_back(std::move(elem.value()));
      skip_ws();
      if (pos_ >= s_.size()) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Unterminated array");
      if (s_[pos_] == ']') { ++pos_; return Result<AdvisorJsonValue>::success(AdvisorJsonValue(std::move(arr))); }
      if (s_[pos_] != ',') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Expected ',' or ']'");
      ++pos_;
    }
  }

  Result<AdvisorJsonValue> parse_object(int depth) {
    ++pos_;
    AdvisorJsonValue obj = AdvisorJsonValue::make_object();
    skip_ws();
    if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return Result<AdvisorJsonValue>::success(std::move(obj)); }
    while (true) {
      skip_ws();
      if (pos_ >= s_.size() || s_[pos_] != '"') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Expected quoted key");
      auto k = parse_string();
      if (!k) return Result<AdvisorJsonValue>::failure(k.error());
      skip_ws();
      if (pos_ >= s_.size() || s_[pos_] != ':') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Expected ':'");
      ++pos_;
      auto val = parse_value(depth);
      if (!val) return val;
      obj.set(std::move(k.value()), std::move(val.value()));
      skip_ws();
      if (pos_ >= s_.size()) return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Unterminated object");
      if (s_[pos_] == '}') { ++pos_; return Result<AdvisorJsonValue>::success(std::move(obj)); }
      if (s_[pos_] != ',') return Result<AdvisorJsonValue>::failure(PortErrc::invalid_argument, "Expected ',' or '}'");
      ++pos_;
    }
  }

  std::string_view s_;
  std::size_t pos_{0U};
};

}  // namespace

double Int128::to_double() const noexcept {
  const double mag = static_cast<double>(hi) * 18446744073709551616.0 + static_cast<double>(lo);
  return (negative && !is_zero()) ? -mag : mag;
}

std::string Int128::to_decimal() const {
  if (is_zero()) return "0";
  std::uint64_t h = hi, l = lo;
  std::string digits;
  while (h != 0ULL || l != 0ULL) {
    std::uint64_t qh = 0ULL, ql = 0ULL, rh = 0ULL, rl = 0ULL;
    u128_divmod_raw(h, l, 0ULL, 10ULL, qh, ql, rh, rl);
    digits.push_back(static_cast<char>('0' + rl));
    h = qh; l = ql;
  }
  if (negative) digits.push_back('-');
  std::reverse(digits.begin(), digits.end());
  return digits;
}

bool operator==(const Int128& a, const Int128& b) noexcept {
  if (a.is_zero() && b.is_zero()) return true;
  return a.negative == b.negative && a.hi == b.hi && a.lo == b.lo;
}

bool operator<(const Int128& a, const Int128& b) noexcept {
  const bool an = a.negative && !a.is_zero(), bn = b.negative && !b.is_zero();
  if (an != bn) return an;
  const int c = cmp_u128(a.hi, a.lo, b.hi, b.lo);
  return an ? (c > 0) : (c < 0);
}

Int128 u128_add(const Int128& a, const Int128& b) noexcept {
  Int128 r{}; u128_add_raw(a.hi, a.lo, b.hi, b.lo, r.hi, r.lo); return r;
}

Int128 u128_mul(const Int128& a, const Int128& b) noexcept {
  std::uint64_t hi = 0ULL, lo = 0ULL;
  u64_mul_wide(a.lo, b.lo, hi, lo);
  hi += a.hi * b.lo + a.lo * b.hi;
  return Int128::from_u128(hi, lo);
}

Int128 u128_ceil_div(const Int128& num, const Int128& den) noexcept {
  if (num.is_zero() || den.is_zero()) return Int128::from_u64(0ULL);
  std::uint64_t qh = 0ULL, ql = 0ULL, rh = 0ULL, rl = 0ULL;
  u128_divmod_raw(num.hi, num.lo, den.hi, den.lo, qh, ql, rh, rl);
  if (rh != 0ULL || rl != 0ULL) u128_add_raw(qh, ql, 0ULL, 1ULL, qh, ql);
  return Int128::from_u128(qh, ql);
}

bool AdvisorJsonValue::is_finite_number() const noexcept {
  return is_int() || (is_double() && std::isfinite(std::get<double>(data_)));
}

const AdvisorJsonValue* AdvisorJsonValue::find(std::string_view key) const {
  if (!is_object()) return nullptr;
  for (const auto& kv : as_object()) if (kv.first == key) return &kv.second;
  return nullptr;
}

AdvisorJsonValue* AdvisorJsonValue::find_mut(std::string_view key) {
  if (!is_object()) return nullptr;
  for (auto& kv : as_object_mut()) if (kv.first == key) return &kv.second;
  return nullptr;
}

void AdvisorJsonValue::set(std::string key, AdvisorJsonValue value) {
  if (!is_object()) data_ = Object{};
  for (auto& kv : as_object_mut()) {
    if (kv.first == key) { kv.second = std::move(value); return; }
  }
  as_object_mut().emplace_back(std::move(key), std::move(value));
}

void AdvisorJsonValue::push_back(AdvisorJsonValue value) {
  if (!is_array()) data_ = Array{};
  as_array_mut().push_back(std::move(value));
}

std::string AdvisorJsonValue::py_type_name() const {
  if (is_null()) return "NoneType";
  if (is_bool()) return "bool";
  if (is_int()) return "int";
  if (is_double()) return "float";
  if (is_string()) return "str";
  return is_array() ? "list" : "dict";
}

std::string AdvisorJsonValue::py_str() const {
  if (is_null()) return "None";
  if (is_bool()) return as_bool() ? "True" : "False";
  if (is_int()) return as_int().to_decimal();
  if (is_double()) return py_format_float(as_double());
  return is_string() ? as_string() : dump_compact_sorted(false);
}

std::string AdvisorJsonValue::py_repr() const { return is_string() ? ("'" + as_string() + "'") : py_str(); }
std::string AdvisorJsonValue::dump_compact_sorted(bool ensure_ascii) const {
  std::string out; dump_impl(*this, out, false, 0, 0, true, ensure_ascii); return out;
}
std::string AdvisorJsonValue::dump_pretty(int indent, bool ensure_ascii) const {
  std::string out; dump_impl(*this, out, true, indent, 0, false, ensure_ascii); return out;
}
Result<AdvisorJsonValue> parse_advisor_json(std::string_view text) { return JsonParser(text).parse_root(); }

double py_round(double x, int ndigits) noexcept {
  if (!std::isfinite(x)) return x;
  char buf[128];
  std::snprintf(buf, sizeof(buf), "%.*f", ndigits, x);
  double r = std::strtod(buf, nullptr);
  if (r == 0.0) r = std::signbit(x) ? -0.0 : 0.0;
  return r;
}

std::string py_format_float(double v) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return std::signbit(v) ? "-Infinity" : "Infinity";
  char buf[128];
  const double av = std::fabs(v);
  const auto fmt = (v == 0.0 || (av >= 1e-4 && av < 1e16))
                       ? std::chars_format::fixed : std::chars_format::scientific;
  auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v, fmt);
  std::string s(buf, ptr);
  if (s.find('.') == std::string::npos && s.find('e') == std::string::npos) s += ".0";
  return s;
}

}  // namespace harnessfs::raid::advisor
