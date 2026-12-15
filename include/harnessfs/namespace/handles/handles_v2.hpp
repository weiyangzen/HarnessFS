#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/handles/handles.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>

namespace harnessfs::namespace_handles {

using EncodedHandleV2 = platform::cluster::EncodedHandle;
using HandleDomain = platform::cluster::HandleDomain;
using FileHandleClaims = platform::cluster::FileHandleClaims;
using HandleKeyRing = platform::cluster::HandleKeyRing;
using MonotonicExposureGen = platform::cluster::MonotonicExposureGen;

inline constexpr std::size_t kEncodedHandleV2Bytes =
    platform::cluster::kEncodedHandleBytes;

// Distinct key in CfId::cf_cluster_security (must never collide with
// security::ca's "trust_snapshot").
inline constexpr std::array<std::byte, 19> kHandleKeyRingStorageKey{
    std::byte{0x10}, std::byte{'h'}, std::byte{'a'}, std::byte{'n'},
    std::byte{'d'},  std::byte{'l'}, std::byte{'e'}, std::byte{'_'},
    std::byte{'k'},  std::byte{'e'}, std::byte{'y'}, std::byte{'_'},
    std::byte{'r'},  std::byte{'i'}, std::byte{'n'}, std::byte{'g'},
    std::byte{'_'},  std::byte{'v'}, std::byte{'2'},
};

[[nodiscard]] inline constexpr platform::cluster::ClusterId
to_platform_cluster_id(ClusterId id) noexcept {
  return id.bytes;
}

[[nodiscard]] inline constexpr ClusterId from_platform_cluster_id(
    const platform::cluster::ClusterId& id) noexcept {
  return ClusterId{id};
}

enum class RotateHandleKeyAction : std::uint8_t {
  rotate = 1,
  retire_previous = 2,
};

struct RotateHandleKeyCmd {
  RotateHandleKeyAction action{RotateHandleKeyAction::rotate};
  std::uint64_t new_key_epoch{0};  // 0 => auto current_epoch + 1
  bool has_explicit_master_key{false};
  platform::crypto::FixedSecret<32> master_key{};
};

[[nodiscard]] platform::ports::Bytes encode_rotate_handle_key_cmd(
    RotateHandleKeyAction action, std::uint64_t new_key_epoch = 0,
    std::optional<std::span<const platform::crypto::Byte>> master_key =
        std::nullopt);

[[nodiscard]] platform::ports::Result<RotateHandleKeyCmd>
decode_rotate_handle_key_cmd(std::span<const std::uint8_t> body);

struct HandleKeyState {
  platform::cluster::ClusterId cluster_id{};
  std::uint64_t current_epoch{0};
  platform::crypto::FixedSecret<32> current_master_key{};
  bool has_previous{false};
  std::uint64_t previous_epoch{0};
  platform::crypto::FixedSecret<32> previous_master_key{};
  std::uint64_t last_applied_raft_index{0};

  HandleKeyState() = default;
  HandleKeyState(const HandleKeyState&) = delete;
  HandleKeyState& operator=(const HandleKeyState&) = delete;
  HandleKeyState(HandleKeyState&&) noexcept = default;
  HandleKeyState& operator=(HandleKeyState&&) noexcept = default;

  void clear() noexcept;
  ~HandleKeyState() noexcept;
};

[[nodiscard]] platform::ports::Result<namespace_core::KvBytes>
encode_handle_key_state(const HandleKeyState& state);

[[nodiscard]] platform::ports::Result<HandleKeyState> decode_handle_key_state(
    std::span<const std::byte> raw);

// Coordinates 72-byte LE handle minting/verification, dual-active epoch
// rotation (HFSC opcode 25), and durable keyring persistence in
// CfId::cf_cluster_security.
class HandleAuthority final
    : public std::enable_shared_from_this<HandleAuthority> {
 public:
  using InodeGenVerifier = std::function<platform::ports::Status(
      platform::ports::InodeId exposed_ino, std::uint64_t exposed_gen)>;

  [[nodiscard]] static platform::ports::Result<std::shared_ptr<HandleAuthority>>
  open_or_bootstrap(
      std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
      platform::cluster::ClusterId cluster_id,
      std::optional<std::span<const platform::crypto::Byte>> initial_master_key =
          std::nullopt);

  ~HandleAuthority();

  HandleAuthority(const HandleAuthority&) = delete;
  HandleAuthority& operator=(const HandleAuthority&) = delete;

  void register_hfsc_handler();
  void register_hfsc_handler(
      const std::shared_ptr<namespace_core::UnifiedMetadataStateMachine>& sm);

  [[nodiscard]] platform::ports::Result<EncodedHandleV2> mint_v2(
      platform::ports::InodeId exposed_ino, std::uint64_t exposed_generation,
      HandleDomain domain = HandleDomain::file_handle_v2,
      std::optional<platform::crypto::Digest256> authority_scope_id =
          std::nullopt) const;

  [[nodiscard]] platform::ports::Result<FileHandleClaims> verify_v2(
      const EncodedHandleV2& handle,
      HandleDomain domain = HandleDomain::file_handle_v2,
      std::optional<platform::crypto::Digest256> authority_scope_id =
          std::nullopt) const;

  [[nodiscard]] platform::ports::Result<FileHandleClaims> verify_v2(
      const EncodedHandleV2& handle, const InodeGenVerifier& verify_inode_gen,
      HandleDomain domain = HandleDomain::file_handle_v2,
      std::optional<platform::crypto::Digest256> authority_scope_id =
          std::nullopt) const;

  [[nodiscard]] platform::ports::Result<std::uint64_t> rotate_handle_key(
      std::optional<std::uint64_t> new_key_epoch = std::nullopt,
      std::optional<std::span<const platform::crypto::Byte>> new_master_key =
          std::nullopt,
      std::uint64_t raft_index = 0);

  [[nodiscard]] platform::ports::Status retire_previous_key(
      std::uint64_t raft_index = 0);

  [[nodiscard]] std::shared_ptr<HandleKeyRing> keyring() const noexcept {
    return keyring_;
  }
  [[nodiscard]] platform::cluster::ClusterId cluster_id() const noexcept;
  [[nodiscard]] std::optional<std::uint64_t> current_epoch() const noexcept;
  [[nodiscard]] std::optional<std::uint64_t> previous_epoch() const noexcept;
  [[nodiscard]] std::uint64_t last_applied_raft_index() const noexcept;

 private:
  HandleAuthority(
      std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm,
      std::shared_ptr<HandleKeyRing> keyring, HandleKeyState initial_state);

  platform::ports::Result<std::uint64_t> apply_rotate_locked(
      std::optional<std::uint64_t> requested_epoch,
      std::optional<std::span<const platform::crypto::Byte>> new_master_key,
      std::uint64_t raft_index);

  platform::ports::Status apply_retire_previous_locked(
      std::uint64_t raft_index);

  std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> sm_;
  std::shared_ptr<HandleKeyRing> keyring_;
  mutable std::mutex mu_;
  HandleKeyState state_;
};

}  // namespace harnessfs::namespace_handles
