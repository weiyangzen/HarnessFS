#include <harnessfs/git/checks/transactional_outbox.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace harnessfs::git::checks {
namespace {

inline constexpr std::array<Byte, 4> kOutboxMagic{'H', 'F', 'O', 'B'};
inline constexpr std::string_view kHttpsScheme = "https://";

void append_be64(Bytes& out, std::uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(
        static_cast<Byte>((v >> static_cast<unsigned>(shift)) & 0xFFU));
  }
}

[[nodiscard]] bool is_well_formed_https_url(std::string_view url) noexcept {
  if (!url.starts_with(kHttpsScheme) || url.size() <= kHttpsScheme.size() ||
      url.size() > 2048U) {
    return false;
  }
  for (const char ch : url) {
    const auto u = static_cast<unsigned char>(ch);
    if (u <= 0x20U || u >= 0x7FU) return false;
  }
  const std::string_view rest = url.substr(kHttpsScheme.size());
  const std::size_t slash = rest.find('/');
  const std::string_view authority =
      slash == std::string_view::npos ? rest : rest.substr(0U, slash);
  if (authority.empty() || authority.front() == '.' ||
      authority.find('@') != std::string_view::npos) {
    return false;
  }
  return true;
}

}  // namespace

ChecksError TrustedWebhookAllowlistV21::add_allowed_https_prefix(
    std::string_view https_url_prefix) {
  if (!is_well_formed_https_url(https_url_prefix)) {
    return {ChecksErrc::invalid_argument,
            "webhook allowlist entry must be a valid https:// URL prefix"};
  }
  const std::string p(https_url_prefix);
  if (std::find(allowed_prefixes_.begin(), allowed_prefixes_.end(), p) ==
      allowed_prefixes_.end()) {
    allowed_prefixes_.push_back(p);
  }
  return {};
}

bool TrustedWebhookAllowlistV21::is_url_allowed(
    std::string_view candidate_url) const noexcept {
  if (!is_well_formed_https_url(candidate_url)) return false;
  for (const auto& pfx : allowed_prefixes_) {
    if (!candidate_url.starts_with(pfx)) continue;
    if (candidate_url.size() == pfx.size() || pfx.back() == '/' ||
        candidate_url[pfx.size()] == '/' || candidate_url[pfx.size()] == '?') {
      return true;
    }
  }
  return false;
}

Bytes make_cf_outbox_key_0x48(const Uuid& repository_id,
                              std::uint64_t outbox_sequence) {
  Bytes k;
  k.reserve(25U);
  k.push_back(kWebhookOutboxPrefix0x48);
  k.insert(k.end(), repository_id.begin(), repository_id.end());
  append_be64(k, outbox_sequence);
  return k;
}

ChecksResult<Bytes> encode_outbox_message_v21(const OutboxMessageV21& msg) {
  const auto st_raw = static_cast<std::uint8_t>(msg.state);
  if (format::detail::all_zero(msg.repository_id) || msg.outbox_sequence == 0U ||
      format::detail::all_zero(msg.stable_event_id) ||
      format::detail::all_zero(msg.endpoint_id) ||
      msg.endpoint_config_version == 0U ||
      !is_well_formed_https_url(msg.destination_url) ||
      msg.signed_payload.empty() ||
      msg.signed_payload.size() > format::w6::kMaxApplyBundleBytes ||
      format::detail::all_zero(msg.payload_digest) || st_raw < 1U ||
      st_raw > 4U || msg.max_attempts == 0U || msg.max_attempts > 32U ||
      msg.dead_letter_reason.size() > 1024U) {
    return ChecksResult<Bytes>::failure(ChecksErrc::invalid_argument,
                                        "invalid OutboxMessageV21");
  }
  if (platform::crypto::blake3_256(msg.signed_payload) != msg.payload_digest) {
    return ChecksResult<Bytes>::failure(
        ChecksErrc::format_invalid, "OutboxMessageV21 payload_digest mismatch");
  }

  format::Writer w(192U + msg.destination_url.size() +
                   msg.signed_payload.size() + msg.dead_letter_reason.size());
  w.fixed(msg.repository_id);
  w.u64(msg.outbox_sequence);
  w.fixed(msg.stable_event_id);
  w.fixed(msg.endpoint_id);
  w.u64(msg.endpoint_config_version);
  w.var16(std::span<const Byte>(
      reinterpret_cast<const Byte*>(msg.destination_url.data()),
      msg.destination_url.size()));
  w.var32(msg.signed_payload);
  w.fixed(msg.payload_digest);
  w.u8(st_raw);
  w.u32(msg.attempt_count);
  w.u32(msg.max_attempts);
  w.u64(msg.next_visible_unix_ms);
  w.u32(static_cast<std::uint32_t>(msg.last_http_status));
  w.var16(std::span<const Byte>(
      reinterpret_cast<const Byte*>(msg.dead_letter_reason.data()),
      msg.dead_letter_reason.size()));
  return ChecksResult<Bytes>::success(format::detail::encode_frame(
      kOutboxMagic, format::w6::kForgeV21Version, w.bytes()));
}

ChecksResult<OutboxMessageV21> decode_outbox_message_v21(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(
      bytes, kOutboxMagic, {2, 1, 1}, 2U * format::w6::kMaxApplyBundleBytes);
  if (!frame) {
    return ChecksResult<OutboxMessageV21>::failure(ChecksErrc::format_invalid,
                                                   "bad HFOB outbox frame");
  }
  format::detail::Reader r(frame.value().payload);
  OutboxMessageV21 m;
  Bytes url_bytes;
  Bytes reason_bytes;
  Byte st_raw = 0;
  std::uint32_t raw_http_status = 0;
  if (!r.fixed(m.repository_id) || !r.u64(m.outbox_sequence) ||
      !r.fixed(m.stable_event_id) || !r.fixed(m.endpoint_id) ||
      !r.u64(m.endpoint_config_version) || !r.var16(url_bytes, 2048U) ||
      !r.var32(m.signed_payload, format::w6::kMaxApplyBundleBytes) ||
      !r.fixed(m.payload_digest) || !r.u8(st_raw) || !r.u32(m.attempt_count) ||
      !r.u32(m.max_attempts) || !r.u64(m.next_visible_unix_ms) ||
      !r.u32(raw_http_status) || !r.var16(reason_bytes, 1024U) ||
      r.remaining() != 0U || st_raw < 1U || st_raw > 4U) {
    return ChecksResult<OutboxMessageV21>::failure(
        ChecksErrc::format_invalid, "malformed HFOB outbox payload");
  }
  m.last_http_status = static_cast<std::int32_t>(raw_http_status);
  m.destination_url.assign(reinterpret_cast<const char*>(url_bytes.data()),
                           url_bytes.size());
  m.dead_letter_reason.assign(
      reinterpret_cast<const char*>(reason_bytes.data()), reason_bytes.size());
  m.state = static_cast<OutboxDeliveryState>(st_raw);
  if (!encode_outbox_message_v21(m)) {
    return ChecksResult<OutboxMessageV21>::failure(
        ChecksErrc::format_invalid, "invalid OutboxMessageV21 field values");
  }
  return ChecksResult<OutboxMessageV21>::success(std::move(m));
}

TransactionalWebhookOutbox::TransactionalWebhookOutbox(
    const TrustedWebhookAllowlistV21& allowlist,
    HfgpD4ArtifactPinTracker* pin_tracker) noexcept
    : allowlist_(allowlist), pin_tracker_(pin_tracker) {}

ChecksError TransactionalWebhookOutbox::upsert_endpoint_config(
    const OutboxEndpointConfigV21& config) {
  if (format::detail::all_zero(config.endpoint_id) ||
      config.config_version == 0U || config.max_delivery_attempts == 0U ||
      config.max_delivery_attempts > 32U || config.base_backoff_ms == 0U ||
      config.max_backoff_ms < config.base_backoff_ms) {
    return {ChecksErrc::invalid_argument, "invalid OutboxEndpointConfigV21"};
  }
  if (!allowlist_.is_url_allowed(config.destination_url)) {
    return {ChecksErrc::destination_not_allowlisted,
            "endpoint destination_url rejected by trusted policy allowlist"};
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = endpoints_.find(config.endpoint_id);
  if (it != endpoints_.end()) {
    if (it->second == config) return {};
    if (config.config_version <= it->second.config_version) {
      return {ChecksErrc::stale_endpoint_config_version,
              "endpoint config_version must increase monotonically"};
    }
  }
  endpoints_[config.endpoint_id] = config;
  return {};
}

ChecksResult<OutboxEnqueueOutcome> TransactionalWebhookOutbox::enqueue_event(
    const Uuid& repository_id, const Digest256& stable_event_id,
    const Uuid& endpoint_id, std::span<const Byte> signed_payload,
    std::uint64_t now_unix_ms, std::uint64_t raft_seq) {
  if (format::detail::all_zero(repository_id) ||
      format::detail::all_zero(stable_event_id) ||
      format::detail::all_zero(endpoint_id) || signed_payload.empty() ||
      signed_payload.size() > format::w6::kMaxApplyBundleBytes) {
    return ChecksResult<OutboxEnqueueOutcome>::failure(
        ChecksErrc::invalid_argument, "invalid outbox enqueue arguments");
  }

  Digest256 pdig{};
  OutboxMessageV21 msg;
  Bytes key_0x48;
  Bytes val_0x48;

  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto ep_it = endpoints_.find(endpoint_id);
    if (ep_it == endpoints_.end() || !ep_it->second.enabled) {
      return ChecksResult<OutboxEnqueueOutcome>::failure(
          ChecksErrc::endpoint_not_found_or_disabled,
          "webhook endpoint missing or disabled");
    }
    if (!allowlist_.is_url_allowed(ep_it->second.destination_url)) {
      return ChecksResult<OutboxEnqueueOutcome>::failure(
          ChecksErrc::destination_not_allowlisted,
          "webhook endpoint URL no longer permitted by trusted allowlist");
    }

    const auto dedup_key =
        std::make_tuple(repository_id, endpoint_id, stable_event_id);
    if (const auto dit = dedup_index_.find(dedup_key);
        dit != dedup_index_.end()) {
      const auto mit =
          messages_.find(std::make_pair(repository_id, dit->second));
      if (mit != messages_.end()) {
        const Bytes ex_key = make_cf_outbox_key_0x48(repository_id, dit->second);
        const auto kv_it = cf_kv_0x48_.find(ex_key);
        OutboxEnqueueOutcome dup;
        dup.message = mit->second;
        dup.deduplicated_existing = true;
        dup.kv_delta_0x48 = {publication::kCfVersionRefsId, ex_key,
                             format::w6::ApplyKvOp::put,
                             kv_it != cf_kv_0x48_.end() ? kv_it->second
                                                        : Bytes{}};
        return ChecksResult<OutboxEnqueueOutcome>::success(std::move(dup));
      }
    }

    const std::uint64_t seq = ++next_seq_by_repo_[repository_id];
    pdig = platform::crypto::blake3_256(signed_payload);

    msg.repository_id = repository_id;
    msg.outbox_sequence = seq;
    msg.stable_event_id = stable_event_id;
    msg.endpoint_id = endpoint_id;
    msg.endpoint_config_version = ep_it->second.config_version;
    msg.destination_url = ep_it->second.destination_url;
    msg.signed_payload.assign(signed_payload.begin(), signed_payload.end());
    msg.payload_digest = pdig;
    msg.state = OutboxDeliveryState::pending;
    msg.attempt_count = 0U;
    msg.max_attempts = ep_it->second.max_delivery_attempts;
    msg.next_visible_unix_ms = now_unix_ms;

    auto enc = encode_outbox_message_v21(msg);
    if (!enc) {
      --next_seq_by_repo_[repository_id];
      return ChecksResult<OutboxEnqueueOutcome>::failure(enc.error().code,
                                                         enc.error().detail);
    }
    key_0x48 = make_cf_outbox_key_0x48(repository_id, seq);
    val_0x48 = std::move(enc.value());

    messages_.emplace(std::make_pair(repository_id, seq), msg);
    dedup_index_.emplace(dedup_key, seq);
    cf_kv_0x48_[key_0x48] = val_0x48;
  }

  if (pin_tracker_ != nullptr) {
    (void)pin_tracker_->pin_collab_or_outbox_root(pdig, raft_seq);
  }

  OutboxEnqueueOutcome out;
  out.message = std::move(msg);
  out.deduplicated_existing = false;
  out.kv_delta_0x48 = {publication::kCfVersionRefsId, std::move(key_0x48),
                       format::w6::ApplyKvOp::put, std::move(val_0x48)};
  return ChecksResult<OutboxEnqueueOutcome>::success(std::move(out));
}

std::vector<OutboxMessageV21> TransactionalWebhookOutbox::poll_due_deliveries(
    const Uuid& repository_id, std::uint64_t now_unix_ms,
    std::size_t max_batch) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<OutboxMessageV21> due;
  auto it = messages_.lower_bound(std::make_pair(repository_id, 0ULL));
  while (it != messages_.end() && it->first.first == repository_id &&
         due.size() < max_batch) {
    const auto& m = it->second;
    if ((m.state == OutboxDeliveryState::pending ||
         m.state == OutboxDeliveryState::retry_scheduled) &&
        m.next_visible_unix_ms <= now_unix_ms) {
      due.push_back(m);
    }
    ++it;
  }
  return due;
}

ChecksResult<OutboxAttemptOutcome>
TransactionalWebhookOutbox::record_delivery_attempt(
    const Uuid& repository_id, std::uint64_t outbox_sequence,
    std::int32_t http_status, std::uint64_t now_unix_ms,
    std::string_view failure_detail) {
  Digest256 unpin_candidate{};
  bool should_unpin = false;
  OutboxAttemptOutcome out;

  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto mit =
        messages_.find(std::make_pair(repository_id, outbox_sequence));
    if (mit == messages_.end()) {
      return ChecksResult<OutboxAttemptOutcome>::failure(
          ChecksErrc::outbox_message_not_found, "unknown outbox_sequence");
    }
    auto& msg = mit->second;
    if (msg.state == OutboxDeliveryState::delivered ||
        msg.state == OutboxDeliveryState::dead_letter) {
      const Bytes k = make_cf_outbox_key_0x48(repository_id, outbox_sequence);
      out.updated_message = msg;
      out.kv_delta_0x48 = {publication::kCfVersionRefsId, k,
                           format::w6::ApplyKvOp::put, cf_kv_0x48_[k]};
      return ChecksResult<OutboxAttemptOutcome>::success(std::move(out));
    }

    msg.attempt_count += 1U;
    msg.last_http_status = http_status;

    if (http_status >= 200 && http_status < 300) {
      msg.state = OutboxDeliveryState::delivered;
      msg.dead_letter_reason.clear();
      unpin_candidate = msg.payload_digest;
      should_unpin = true;
      for (const auto& [_, other] : messages_) {
        if ((other.state == OutboxDeliveryState::pending ||
             other.state == OutboxDeliveryState::retry_scheduled) &&
            other.payload_digest == unpin_candidate) {
          should_unpin = false;
          break;
        }
      }
    } else if (msg.attempt_count >= msg.max_attempts) {
      msg.state = OutboxDeliveryState::dead_letter;
      msg.dead_letter_reason =
          failure_detail.empty() ? std::string("max_delivery_attempts_exhausted")
                                 : std::string(failure_detail);
    } else {
      std::uint64_t base_ms = 1000ULL;
      std::uint64_t max_ms = 60000ULL;
      if (const auto epit = endpoints_.find(msg.endpoint_id);
          epit != endpoints_.end()) {
        base_ms = epit->second.base_backoff_ms;
        max_ms = epit->second.max_backoff_ms;
      }
      const std::uint32_t shift =
          std::min<std::uint32_t>(msg.attempt_count - 1U, 20U);
      const std::uint64_t backoff =
          std::min<std::uint64_t>(max_ms, base_ms << shift);
      msg.state = OutboxDeliveryState::retry_scheduled;
      msg.next_visible_unix_ms = now_unix_ms + backoff;
    }

    auto enc = encode_outbox_message_v21(msg);
    if (!enc) {
      return ChecksResult<OutboxAttemptOutcome>::failure(enc.error().code,
                                                         enc.error().detail);
    }
    Bytes k = make_cf_outbox_key_0x48(repository_id, outbox_sequence);
    cf_kv_0x48_[k] = enc.value();
    out.updated_message = msg;
    out.kv_delta_0x48 = {publication::kCfVersionRefsId, std::move(k),
                         format::w6::ApplyKvOp::put, std::move(enc.value())};
  }

  if (should_unpin && pin_tracker_ != nullptr) {
    pin_tracker_->unpin_collab_or_outbox_root(unpin_candidate);
  }
  return ChecksResult<OutboxAttemptOutcome>::success(std::move(out));
}

std::optional<OutboxMessageV21> TransactionalWebhookOutbox::get_message(
    const Uuid& repository_id, std::uint64_t outbox_sequence) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it =
      messages_.find(std::make_pair(repository_id, outbox_sequence));
  return it == messages_.end() ? std::nullopt : std::make_optional(it->second);
}

std::uint64_t TransactionalWebhookOutbox::acked_contiguous_watermark(
    const Uuid& repository_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::uint64_t wm = 0ULL;
  auto it = messages_.lower_bound(std::make_pair(repository_id, 1ULL));
  while (it != messages_.end() && it->first.first == repository_id) {
    if (it->first.second != wm + 1ULL) break;
    if (it->second.state != OutboxDeliveryState::delivered &&
        it->second.state != OutboxDeliveryState::dead_letter) {
      break;
    }
    wm = it->first.second;
    ++it;
  }
  return wm;
}

std::map<Bytes, Bytes> TransactionalWebhookOutbox::snapshot_0x48_kv() const {
  std::lock_guard<std::mutex> lock(mu_);
  return cf_kv_0x48_;
}

ChecksError TransactionalWebhookOutbox::recover_from_0x48_kv(
    const std::map<Bytes, Bytes>& cf_version_refs_kv, std::uint64_t raft_seq) {
  std::map<Uuid, std::uint64_t> next_seq;
  std::map<std::pair<Uuid, std::uint64_t>, OutboxMessageV21> next_msgs;
  std::map<std::tuple<Uuid, Uuid, Digest256>, std::uint64_t> next_dedup;
  std::map<Bytes, Bytes> next_kv;
  std::vector<Digest256> active_pins;

  for (const auto& [k, v] : cf_version_refs_kv) {
    if (k.empty() || k.front() != kWebhookOutboxPrefix0x48) continue;
    if (k.size() != 25U) {
      return {ChecksErrc::format_invalid, "malformed 0x48 outbox key size"};
    }
    auto dec = decode_outbox_message_v21(v);
    if (!dec) return dec.error();
    const auto& m = dec.value();
    if (make_cf_outbox_key_0x48(m.repository_id, m.outbox_sequence) != k) {
      return {ChecksErrc::format_invalid,
              "0x48 outbox key does not match OutboxMessageV21 identity"};
    }
    next_seq[m.repository_id] =
        std::max(next_seq[m.repository_id], m.outbox_sequence);
    next_dedup[std::make_tuple(m.repository_id, m.endpoint_id,
                               m.stable_event_id)] = m.outbox_sequence;
    if (m.state == OutboxDeliveryState::pending ||
        m.state == OutboxDeliveryState::retry_scheduled) {
      active_pins.push_back(m.payload_digest);
    }
    next_msgs.emplace(std::make_pair(m.repository_id, m.outbox_sequence),
                      std::move(dec.value()));
    next_kv.emplace(k, v);
  }

  {
    std::lock_guard<std::mutex> lock(mu_);
    next_seq_by_repo_ = std::move(next_seq);
    messages_ = std::move(next_msgs);
    dedup_index_ = std::move(next_dedup);
    cf_kv_0x48_ = std::move(next_kv);
  }
  if (pin_tracker_ != nullptr) {
    for (const auto& d : active_pins) {
      (void)pin_tracker_->pin_collab_or_outbox_root(d, raft_seq);
    }
  }
  return {};
}

}  // namespace harnessfs::git::checks
