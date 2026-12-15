#include <harnessfs/namespace/handles/handles_v2.hpp>

#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/random.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <utility>

namespace harnessfs::namespace_handles {
namespace {

namespace ports = platform::ports;
namespace cluster = platform::cluster;
namespace crypto = platform::crypto;
namespace kv_codec = namespace_core::kv_codec;

constexpr std::array<std::uint8_t, 4> kHandleKeyStateMagic{'H', 'F', 'H', 'K'};
constexpr std::uint32_t kHandleKeyStateVersion = 2U;
constexpr std::size_t kHandleKeyStateEncodedBytes = 117U;

struct ScopedBytesCleanse {
  namespace_core::KvBytes& buf;
  ~ScopedBytesCleanse() noexcept {
    if (!buf.empty()) crypto::cleanse_memory(buf.data(), buf.size());
  }
};

struct ScopedArrayCleanse {
  std::array<crypto::Byte, 32>& buf;
  ~ScopedArrayCleanse() noexcept {
    crypto::cleanse_memory(buf.data(), buf.size());
  }
};

ports::PortError map_cluster_error(const cluster::ClusterError& err) {
  using CE = cluster::ClusterErrc;
  using PE = ports::PortErrc;
  PE code = PE::internal_error;
  switch (err.code) {
    case CE::none: code = PE::none; break;
    case CE::invalid_argument:
    case CE::overflow: code = PE::invalid_argument; break;
    case CE::permission_denied:
    case CE::access_denied: code = PE::permission_denied; break;
    case CE::stale_handle:
    case CE::stale_epoch: code = PE::stale_epoch; break;
    case CE::not_found:
    case CE::no_data: code = PE::not_found; break;
    case CE::already_exists:
    case CE::conflict: code = PE::conflict; break;
    case CE::unavailable: code = PE::unavailable; break;
    case CE::unauthenticated: code = PE::unauthenticated; break;
    case CE::not_supported: code = PE::unsupported_feature; break;
    case CE::no_space: code = PE::no_space; break;
    case CE::io_error:
    case CE::crypto_error: code = PE::io_error; break;
    default: code = PE::internal_error; break;
  }
  return ports::PortError{code, err.sys_errno, 0, err.message};
}

ports::Status persist_key_state(namespace_core::KvEngine9Cf& kv,
                                const HandleKeyState& state) {
  auto encoded = encode_handle_key_state(state);
  if (!encoded) return ports::Status::failure(encoded.error());
  ScopedBytesCleanse cleanse_enc{encoded.value()};
  namespace_core::KvWriteBatch batch;
  batch.put(namespace_core::CfId::cf_cluster_security, kHandleKeyRingStorageKey,
            encoded.value());
  return kv.write_batch(batch, true);
}

ports::Bytes encode_u64_le(std::uint64_t value) {
  ports::Bytes out;
  for (int sh = 0; sh < 64; sh += 8) {
    out.push_back(static_cast<std::uint8_t>((value >> sh) & 0xffU));
  }
  return out;
}

template <class T>
ports::Result<T> fail_res(ports::PortErrc code, const char* msg) {
  return ports::Result<T>::failure(code, msg);
}

}  // namespace

void HandleKeyState::clear() noexcept {
  cluster_id.fill(0);
  current_epoch = 0;
  current_master_key.reset();
  has_previous = false;
  previous_epoch = 0;
  previous_master_key.reset();
  last_applied_raft_index = 0;
}

HandleKeyState::~HandleKeyState() noexcept { clear(); }

ports::Bytes encode_rotate_handle_key_cmd(
    RotateHandleKeyAction action, std::uint64_t new_key_epoch,
    std::optional<std::span<const crypto::Byte>> master_key) {
  ports::Bytes out;
  out.push_back(static_cast<std::uint8_t>(action));
  auto ep = encode_u64_le(new_key_epoch);
  out.insert(out.end(), ep.begin(), ep.end());
  if (action == RotateHandleKeyAction::rotate && master_key.has_value()) {
    out.push_back(1U);
    out.insert(out.end(), master_key->begin(), master_key->end());
  } else {
    out.push_back(0U);
  }
  return out;
}

ports::Result<RotateHandleKeyCmd> decode_rotate_handle_key_cmd(
    std::span<const std::uint8_t> body) {
  RotateHandleKeyCmd cmd;
  if (body.empty()) return ports::Result<RotateHandleKeyCmd>::success(std::move(cmd));

  const std::uint8_t raw_action = body[0];
  if (raw_action != static_cast<std::uint8_t>(RotateHandleKeyAction::rotate) &&
      raw_action != static_cast<std::uint8_t>(RotateHandleKeyAction::retire_previous)) {
    return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "unknown action");
  }
  cmd.action = static_cast<RotateHandleKeyAction>(raw_action);
  if (body.size() == 1U) return ports::Result<RotateHandleKeyCmd>::success(std::move(cmd));
  if (body.size() < 10U) {
    return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "truncated cmd");
  }
  for (int i = 0; i < 8; ++i) {
    cmd.new_key_epoch |= static_cast<std::uint64_t>(body[1U + static_cast<std::size_t>(i)]) << (i * 8);
  }
  const std::uint8_t has_key = body[9U];
  if (has_key > 1U) return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "bad has_key");
  if (has_key == 0U) {
    if (body.size() != 10U) return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "trailing bytes");
    return ports::Result<RotateHandleKeyCmd>::success(std::move(cmd));
  }
  if (cmd.action != RotateHandleKeyAction::rotate || body.size() != 10U + cluster::kMasterKeyBytes) {
    return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "invalid master_key len");
  }
  const auto key_span = body.subspan(10U, cluster::kMasterKeyBytes);
  if (cluster::is_all_zero(key_span)) {
    return fail_res<RotateHandleKeyCmd>(ports::PortErrc::invalid_argument, "zero master_key");
  }
  cmd.has_explicit_master_key = true;
  std::copy(key_span.begin(), key_span.end(), cmd.master_key.mutable_view().begin());
  return ports::Result<RotateHandleKeyCmd>::success(std::move(cmd));
}

ports::Result<namespace_core::KvBytes> encode_handle_key_state(
    const HandleKeyState& state) {
  if (cluster::is_all_zero(state.cluster_id) || state.current_epoch == 0 ||
      cluster::is_all_zero(state.current_master_key.span())) {
    return fail_res<namespace_core::KvBytes>(ports::PortErrc::invalid_argument, "invalid active state");
  }
  if (state.has_previous &&
      (state.previous_epoch == 0 || state.previous_epoch >= state.current_epoch ||
       cluster::is_all_zero(state.previous_master_key.span()))) {
    return fail_res<namespace_core::KvBytes>(ports::PortErrc::invalid_argument, "invalid previous state");
  }

  namespace_core::KvBytes out;
  out.reserve(kHandleKeyStateEncodedBytes);
  kv_codec::append_raw(out, kHandleKeyStateMagic);
  kv_codec::append_le32(out, kHandleKeyStateVersion);
  kv_codec::append_raw(out, state.cluster_id);
  kv_codec::append_le64(out, state.current_epoch);
  kv_codec::append_raw(out, state.current_master_key.span());
  kv_codec::append_u8(out, state.has_previous ? 1U : 0U);
  kv_codec::append_le64(out, state.has_previous ? state.previous_epoch : 0ULL);
  if (state.has_previous) {
    kv_codec::append_raw(out, state.previous_master_key.span());
  } else {
    std::array<crypto::Byte, 32> zeros{};
    kv_codec::append_raw(out, zeros);
  }
  kv_codec::append_le64(out, state.last_applied_raft_index);
  kv_codec::append_le32(out, crypto::crc32c(out));
  return ports::Result<namespace_core::KvBytes>::success(std::move(out));
}

ports::Result<HandleKeyState> decode_handle_key_state(
    std::span<const std::byte> raw) {
  if (raw.size() != kHandleKeyStateEncodedBytes) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "bad length");
  }
  const std::size_t payload_len = raw.size() - 4U;
  std::size_t crc_off = payload_len;
  std::uint32_t stored_crc = 0;
  if (!kv_codec::read_le32(raw, crc_off, stored_crc) ||
      stored_crc != crypto::crc32c(raw.first(payload_len))) {
    return fail_res<HandleKeyState>(ports::PortErrc::checksum_mismatch, "crc32c mismatch");
  }
  for (std::size_t i = 0; i < kHandleKeyStateMagic.size(); ++i) {
    if (std::to_integer<std::uint8_t>(raw[i]) != kHandleKeyStateMagic[i]) {
      return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "bad magic");
    }
  }
  std::size_t off = 4U;
  std::uint32_t version = 0;
  if (!kv_codec::read_le32(raw, off, version) || version != kHandleKeyStateVersion) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "bad version");
  }

  HandleKeyState state;
  for (crypto::Byte& b : state.cluster_id) b = std::to_integer<crypto::Byte>(raw[off++]);
  if (!kv_codec::read_le64(raw, off, state.current_epoch)) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "truncated");
  }
  for (crypto::Byte& b : state.current_master_key.mutable_view()) {
    b = std::to_integer<crypto::Byte>(raw[off++]);
  }
  std::uint8_t has_prev = 0;
  if (!kv_codec::read_u8(raw, off, has_prev) || has_prev > 1U ||
      !kv_codec::read_le64(raw, off, state.previous_epoch)) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "bad previous");
  }
  state.has_previous = (has_prev == 1U);
  for (crypto::Byte& b : state.previous_master_key.mutable_view()) {
    b = std::to_integer<crypto::Byte>(raw[off++]);
  }
  if (!kv_codec::read_le64(raw, off, state.last_applied_raft_index) || off != payload_len) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "truncated index");
  }
  if (cluster::is_all_zero(state.cluster_id) || state.current_epoch == 0 ||
      cluster::is_all_zero(state.current_master_key.span()) ||
      (state.has_previous &&
       (state.previous_epoch == 0 || state.previous_epoch >= state.current_epoch ||
        cluster::is_all_zero(state.previous_master_key.span())))) {
    return fail_res<HandleKeyState>(ports::PortErrc::corrupt_data, "inconsistent state");
  }
  if (!state.has_previous) {
    state.previous_epoch = 0;
    state.previous_master_key.reset();
  }
  return ports::Result<HandleKeyState>::success(std::move(state));
}

HandleAuthority::HandleAuthority(
    std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
    std::shared_ptr<HandleKeyRing> keyring, HandleKeyState initial_state)
    : sm_(std::move(sm)), keyring_(std::move(keyring)), state_(std::move(initial_state)) {}

HandleAuthority::~HandleAuthority() { state_.clear(); }

ports::Result<std::shared_ptr<HandleAuthority>> HandleAuthority::open_or_bootstrap(
    std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
    cluster::ClusterId cluster_id,
    std::optional<std::span<const crypto::Byte>> initial_master_key) {
  if (!sm || !sm->kv_engine()) {
    return fail_res<std::shared_ptr<HandleAuthority>>(ports::PortErrc::invalid_argument, "null sm");
  }
  if (cluster::is_all_zero(cluster_id)) {
    return fail_res<std::shared_ptr<HandleAuthority>>(ports::PortErrc::invalid_argument, "zero cluster_id");
  }
  auto existing = sm->kv_engine()->get(namespace_core::CfId::cf_cluster_security, kHandleKeyRingStorageKey);
  if (!existing) return ports::Result<std::shared_ptr<HandleAuthority>>::failure(existing.error());

  auto keyring = std::make_shared<HandleKeyRing>();
  HandleKeyState state;
  if (existing.value().has_value()) {
    ScopedBytesCleanse cleanse_existing{*existing.value()};
    auto decoded = decode_handle_key_state(*existing.value());
    if (!decoded) return ports::Result<std::shared_ptr<HandleAuthority>>::failure(decoded.error());
    state = std::move(decoded).value();
    if (state.cluster_id != cluster_id) {
      return ports::Result<std::shared_ptr<HandleAuthority>>::failure(
          ports::PortError{ports::PortErrc::stale_epoch, ESTALE, 0, "cluster_id mismatch"});
    }
    if (state.has_previous) {
      if (auto st = keyring->set_initial_key(state.cluster_id, state.previous_epoch, state.previous_master_key.span()); !st) {
        return ports::Result<std::shared_ptr<HandleAuthority>>::failure(map_cluster_error(st.error()));
      }
      if (auto st = keyring->rotate_key(state.current_epoch, state.current_master_key.span()); !st) {
        return ports::Result<std::shared_ptr<HandleAuthority>>::failure(map_cluster_error(st.error()));
      }
    } else if (auto st = keyring->set_initial_key(state.cluster_id, state.current_epoch, state.current_master_key.span()); !st) {
      return ports::Result<std::shared_ptr<HandleAuthority>>::failure(map_cluster_error(st.error()));
    }
  } else {
    state.cluster_id = cluster_id;
    state.current_epoch = 1ULL;
    if (initial_master_key.has_value()) {
      if (initial_master_key->size() < cluster::kMasterKeyBytes ||
          cluster::is_all_zero(
              initial_master_key->first(cluster::kMasterKeyBytes))) {
        return fail_res<std::shared_ptr<HandleAuthority>>(ports::PortErrc::invalid_argument, "bad initial key");
      }
      std::copy_n(initial_master_key->begin(), 32U, state.current_master_key.mutable_view().begin());
    } else {
      auto rnd = crypto::random_array<32>();
      if (!rnd) return fail_res<std::shared_ptr<HandleAuthority>>(ports::PortErrc::io_error, "csprng failed");
      ScopedArrayCleanse cleanse_rnd{rnd.value()};
      std::copy(rnd.value().begin(), rnd.value().end(), state.current_master_key.mutable_view().begin());
    }
    if (auto st = keyring->set_initial_key(state.cluster_id, state.current_epoch, state.current_master_key.span()); !st) {
      return ports::Result<std::shared_ptr<HandleAuthority>>::failure(map_cluster_error(st.error()));
    }
    if (auto pst = persist_key_state(*sm->kv_engine(), state); !pst) {
      return ports::Result<std::shared_ptr<HandleAuthority>>::failure(pst.error());
    }
  }

  return ports::Result<std::shared_ptr<HandleAuthority>>::success(
      std::shared_ptr<HandleAuthority>(new HandleAuthority(
          std::move(sm), std::move(keyring), std::move(state))));
}

void HandleAuthority::register_hfsc_handler() { register_hfsc_handler(sm_); }

void HandleAuthority::register_hfsc_handler(
    const std::shared_ptr<namespace_core::UnifiedMetadataStateMachine>& sm) {
  if (!sm) return;
  std::weak_ptr<HandleAuthority> weak_self = weak_from_this();
  sm->register_command_handler(
      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_handle_key),
      [weak_self](const ports::MetadataApplyRequest& req, namespace_core::ScopedKvAccessor&,
                  std::uint64_t seq) -> ports::Result<ports::Bytes> {
        auto self = weak_self.lock();
        if (!self) return fail_res<ports::Bytes>(ports::PortErrc::unavailable, "HandleAuthority gone");
        auto cmd_res = decode_rotate_handle_key_cmd(req.command.body);
        if (!cmd_res) return ports::Result<ports::Bytes>::failure(cmd_res.error());
        const RotateHandleKeyCmd& cmd = cmd_res.value();

        std::lock_guard lock(self->mu_);
        if (seq <= self->state_.last_applied_raft_index) {
          return ports::Result<ports::Bytes>::success(encode_u64_le(self->state_.current_epoch));
        }
        std::uint64_t out_epoch = self->state_.current_epoch;
        if (cmd.action == RotateHandleKeyAction::retire_previous) {
          if (auto st = self->apply_retire_previous_locked(seq); !st) {
            return ports::Result<ports::Bytes>::failure(st.error());
          }
        } else {
          std::optional<std::uint64_t> req_epoch =
              cmd.new_key_epoch != 0 ? std::optional<std::uint64_t>{cmd.new_key_epoch} : std::nullopt;
          std::optional<std::span<const crypto::Byte>> key_opt =
              cmd.has_explicit_master_key ? std::optional<std::span<const crypto::Byte>>{cmd.master_key.span()} : std::nullopt;
          auto rot = self->apply_rotate_locked(req_epoch, key_opt, seq);
          if (!rot) return ports::Result<ports::Bytes>::failure(rot.error());
          out_epoch = rot.value();
        }
        return ports::Result<ports::Bytes>::success(encode_u64_le(out_epoch));
      });
}

ports::Result<EncodedHandleV2> HandleAuthority::mint_v2(
    ports::InodeId exposed_ino, std::uint64_t exposed_generation,
    HandleDomain domain, std::optional<crypto::Digest256> authority_scope_id) const {
  auto minted = keyring_->mint(exposed_ino, exposed_generation, domain, authority_scope_id);
  if (!minted) return ports::Result<EncodedHandleV2>::failure(map_cluster_error(minted.error()));
  return ports::Result<EncodedHandleV2>::success(minted.value());
}

ports::Result<FileHandleClaims> HandleAuthority::verify_v2(
    const EncodedHandleV2& handle, HandleDomain domain,
    std::optional<crypto::Digest256> authority_scope_id) const {
  return verify_v2(
      handle,
      [this](ports::InodeId exposed_ino, std::uint64_t exposed_gen) -> ports::Status {
        if (cluster::is_overlay_exposed_inode(exposed_ino)) {
          return sm_->verify_overlay_handle(exposed_ino, exposed_gen);
        }
        if (cluster::is_canonical_inode(exposed_ino)) {
          auto inode_res = sm_->read_inode(exposed_ino);
          if (!inode_res) {
            if (inode_res.error().sys_errno == ENOENT ||
                inode_res.error().code == ports::PortErrc::not_found) {
              return ports::Status::failure(
                  ports::PortError{ports::PortErrc::stale_epoch, ESTALE, 0, "inode missing"});
            }
            return ports::Status::failure(inode_res.error());
          }
          if (inode_res.value().inode_gen != exposed_gen) {
            return ports::Status::failure(
                ports::PortError{ports::PortErrc::stale_epoch, ESTALE, 0, "inode_gen mismatch"});
          }
          return ports::Status::success();
        }
        return ports::Status::failure(
            ports::PortError{ports::PortErrc::stale_epoch, ESTALE, 0, "non-mintable inode"});
      },
      domain, authority_scope_id);
}

ports::Result<FileHandleClaims> HandleAuthority::verify_v2(
    const EncodedHandleV2& handle, const InodeGenVerifier& verify_inode_gen,
    HandleDomain domain, std::optional<crypto::Digest256> authority_scope_id) const {
  auto verified = keyring_->verify(handle, domain, authority_scope_id);
  if (!verified) return ports::Result<FileHandleClaims>::failure(map_cluster_error(verified.error()));
  if (verify_inode_gen) {
    if (auto st = verify_inode_gen(verified.value().exposed_ino, verified.value().exposed_generation); !st) {
      return ports::Result<FileHandleClaims>::failure(st.error());
    }
  }
  return ports::Result<FileHandleClaims>::success(verified.value());
}

ports::Result<std::uint64_t> HandleAuthority::rotate_handle_key(
    std::optional<std::uint64_t> new_key_epoch,
    std::optional<std::span<const crypto::Byte>> new_master_key,
    std::uint64_t raft_index) {
  std::lock_guard lock(mu_);
  return apply_rotate_locked(new_key_epoch, new_master_key, raft_index);
}

ports::Status HandleAuthority::retire_previous_key(std::uint64_t raft_index) {
  std::lock_guard lock(mu_);
  return apply_retire_previous_locked(raft_index);
}

ports::Result<std::uint64_t> HandleAuthority::apply_rotate_locked(
    std::optional<std::uint64_t> requested_epoch,
    std::optional<std::span<const crypto::Byte>> new_master_key,
    std::uint64_t raft_index) {
  if (state_.current_epoch == UINT64_MAX && !requested_epoch.has_value()) {
    return ports::Result<std::uint64_t>::failure(
        ports::PortError{ports::PortErrc::invalid_argument, EOVERFLOW, 0, "epoch overflow"});
  }
  const std::uint64_t target_epoch = requested_epoch.value_or(state_.current_epoch + 1ULL);
  if (target_epoch == 0 || target_epoch <= state_.current_epoch) {
    return fail_res<std::uint64_t>(ports::PortErrc::invalid_argument, "epoch must advance");
  }
  crypto::FixedSecret<32> next_key;
  if (new_master_key.has_value()) {
    if (new_master_key->size() < cluster::kMasterKeyBytes ||
        cluster::is_all_zero(
            new_master_key->first(cluster::kMasterKeyBytes))) {
      return fail_res<std::uint64_t>(ports::PortErrc::invalid_argument, "bad master key");
    }
    std::copy_n(new_master_key->begin(), 32U, next_key.mutable_view().begin());
  } else {
    auto rnd = crypto::random_array<32>();
    if (!rnd) return fail_res<std::uint64_t>(ports::PortErrc::io_error, "csprng failed");
    ScopedArrayCleanse cleanse_rnd{rnd.value()};
    std::copy(rnd.value().begin(), rnd.value().end(), next_key.mutable_view().begin());
  }
  {
    HandleKeyRing staging;
    if (auto probe = staging.set_initial_key(state_.cluster_id, target_epoch, next_key.span()); !probe) {
      return ports::Result<std::uint64_t>::failure(map_cluster_error(probe.error()));
    }
  }
  HandleKeyState candidate;
  candidate.cluster_id = state_.cluster_id;
  candidate.has_previous = true;
  candidate.previous_epoch = state_.current_epoch;
  candidate.previous_master_key = crypto::FixedSecret<32>::from_array(state_.current_master_key.view());
  candidate.current_epoch = target_epoch;
  candidate.current_master_key = crypto::FixedSecret<32>::from_array(next_key.view());
  candidate.last_applied_raft_index = std::max(state_.last_applied_raft_index, raft_index);

  if (auto pst = persist_key_state(*sm_->kv_engine(), candidate); !pst) {
    return ports::Result<std::uint64_t>::failure(pst.error());
  }
  if (auto rot = keyring_->rotate_key(target_epoch, next_key.span()); !rot) {
    return ports::Result<std::uint64_t>::failure(map_cluster_error(rot.error()));
  }
  state_ = std::move(candidate);
  return ports::Result<std::uint64_t>::success(target_epoch);
}

ports::Status HandleAuthority::apply_retire_previous_locked(std::uint64_t raft_index) {
  HandleKeyState candidate;
  candidate.cluster_id = state_.cluster_id;
  candidate.current_epoch = state_.current_epoch;
  candidate.current_master_key = crypto::FixedSecret<32>::from_array(state_.current_master_key.view());
  candidate.has_previous = false;
  candidate.previous_epoch = 0;
  candidate.last_applied_raft_index = std::max(state_.last_applied_raft_index, raft_index);
  if (auto pst = persist_key_state(*sm_->kv_engine(), candidate); !pst) return pst;
  if (auto ret = keyring_->retire_previous_key(); !ret) {
    return ports::Status::failure(map_cluster_error(ret.error()));
  }
  state_ = std::move(candidate);
  return ports::Status::success();
}

cluster::ClusterId HandleAuthority::cluster_id() const noexcept { return keyring_->cluster_id(); }
std::optional<std::uint64_t> HandleAuthority::current_epoch() const noexcept { return keyring_->current_epoch(); }
std::optional<std::uint64_t> HandleAuthority::previous_epoch() const noexcept { return keyring_->previous_epoch(); }
std::uint64_t HandleAuthority::last_applied_raft_index() const noexcept {
  std::lock_guard lock(mu_);
  return state_.last_applied_raft_index;
}

}  // namespace harnessfs::namespace_handles
