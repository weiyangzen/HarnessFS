#include "harnessfs/platform/wal/superblock.hpp"

#include "harnessfs/platform/crypto/blake3.hpp"
#include "harnessfs/platform/crypto/crc32c.hpp"

#include <errno.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace harnessfs::platform::wal {
namespace {

constexpr std::array<std::byte, 4> kSuperblockMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'S'}, std::byte{'B'}};
constexpr std::string_view kSuperblockDomain{"HFS-WAL-SB-v2\0", 14};

Digest256 compute_superblock_digest(
    std::span<const std::byte, 32> hdr_prefix,
    std::span<const std::byte> payload) noexcept {
  auto hasher = crypto::Blake3Hasher::derive_key(kSuperblockDomain);
  hasher.update(hdr_prefix);
  hasher.update(payload);
  return hasher.finalize();
}

enum class SlotReadKind : std::uint8_t {
  valid = 0,
  missing = 1,
  corrupt = 2,
};

struct SlotReadOutcome {
  SlotReadKind kind{SlotReadKind::missing};
  std::uint64_t generation{0};
  std::vector<std::byte> payload{};
  WalError error{};
};

SlotReadOutcome read_and_verify_slot(int dir_fd, std::string_view filename,
                                     std::uint32_t expected_slot_index,
                                     std::uint32_t max_payload_bytes) {
  SlotReadOutcome out;
  auto fd_res = openat_readonly_nofollow(dir_fd, filename);
  if (!fd_res) {
    if (fd_res.error().code == WalErrc::not_found) {
      out.kind = SlotReadKind::missing;
      return out;
    }
    out.kind = SlotReadKind::corrupt;
    out.error = fd_res.error();
    return out;
  }
  UniqueFd fd = std::move(fd_res.value());

  auto sz_res = regular_file_size(fd.get());
  if (!sz_res) {
    out.kind = SlotReadKind::corrupt;
    out.error = sz_res.error();
    return out;
  }
  const std::uint64_t sz = sz_res.value();
  if (sz < kSuperblockHeaderBytes) {
    out.kind = SlotReadKind::corrupt;
    out.error = WalError{WalErrc::corrupt_superblock, 0,
                         "superblock smaller than 64-byte header"};
    return out;
  }

  std::array<std::byte, kSuperblockHeaderBytes> hdr{};
  Status st = pread_all(fd.get(), hdr, 0);
  if (!st) {
    out.kind = SlotReadKind::corrupt;
    out.error = st.error();
    return out;
  }

  if (!std::equal(kSuperblockMagic.begin(), kSuperblockMagic.end(),
                  hdr.begin()) ||
      decode_le16(hdr, 4) != kSuperblockFormatVersion ||
      decode_le16(hdr, 6) != 0) {
    out.kind = SlotReadKind::corrupt;
    out.error =
        WalError{WalErrc::corrupt_superblock, 0, "bad superblock magic/version"};
    return out;
  }

  const std::uint32_t expected_hcrc =
      crypto::crc32c(std::span<const std::byte>(hdr.data(), 28));
  if (decode_le32(hdr, 28) != expected_hcrc) {
    out.kind = SlotReadKind::corrupt;
    out.error =
        WalError{WalErrc::corrupt_superblock, 0, "superblock header crc32c"};
    return out;
  }

  const std::uint64_t generation = decode_le64(hdr, 8);
  const std::uint32_t slot_index = decode_le32(hdr, 16);
  const std::uint32_t payload_len = decode_le32(hdr, 20);
  const std::uint32_t expected_pcrc = decode_le32(hdr, 24);
  if (generation == 0 || slot_index != expected_slot_index ||
      payload_len > max_payload_bytes ||
      sz != static_cast<std::uint64_t>(kSuperblockHeaderBytes) + payload_len) {
    out.kind = SlotReadKind::corrupt;
    out.error = WalError{WalErrc::corrupt_superblock, 0,
                         "superblock generation/slot/length mismatch"};
    return out;
  }

  std::vector<std::byte> payload(payload_len);
  if (payload_len > 0) {
    st = pread_all(fd.get(), payload, kSuperblockHeaderBytes);
    if (!st) {
      out.kind = SlotReadKind::corrupt;
      out.error = st.error();
      return out;
    }
  }

  if (crypto::crc32c(payload) != expected_pcrc) {
    out.kind = SlotReadKind::corrupt;
    out.error = WalError{WalErrc::corrupt_superblock, 0,
                         "superblock payload crc32c mismatch"};
    return out;
  }

  const Digest256 expected_b3 = compute_superblock_digest(
      std::span<const std::byte, 32>(hdr.data(), 32), payload);
  Digest256 actual_b3{};
  for (std::size_t i = 0; i < actual_b3.size(); ++i) {
    actual_b3[i] = std::to_integer<crypto::Byte>(hdr[32 + i]);
  }
  if (!crypto::constant_time_equal(actual_b3, expected_b3)) {
    out.kind = SlotReadKind::corrupt;
    out.error = WalError{WalErrc::corrupt_superblock, 0,
                         "superblock BLAKE3 digest mismatch"};
    return out;
  }

  out.kind = SlotReadKind::valid;
  out.generation = generation;
  out.payload = std::move(payload);
  return out;
}

std::vector<std::byte> encode_superblock_frame(
    std::uint64_t generation, std::uint32_t slot_index,
    std::span<const std::byte> payload) {
  std::vector<std::byte> frame(kSuperblockHeaderBytes + payload.size());
  auto hdr = std::span<std::byte, kSuperblockHeaderBytes>(
      frame.data(), kSuperblockHeaderBytes);
  std::copy(kSuperblockMagic.begin(), kSuperblockMagic.end(), hdr.begin());
  encode_le16(hdr, 4, kSuperblockFormatVersion);
  encode_le16(hdr, 6, 0);
  encode_le64(hdr, 8, generation);
  encode_le32(hdr, 16, slot_index);
  encode_le32(hdr, 20, static_cast<std::uint32_t>(payload.size()));
  encode_le32(hdr, 24, crypto::crc32c(payload));
  const std::uint32_t hcrc =
      crypto::crc32c(std::span<const std::byte>(hdr.data(), 28));
  encode_le32(hdr, 28, hcrc);

  const Digest256 digest = compute_superblock_digest(
      std::span<const std::byte, 32>(hdr.data(), 32), payload);
  for (std::size_t i = 0; i < digest.size(); ++i) {
    hdr[32 + i] = static_cast<std::byte>(digest[i]);
  }
  if (!payload.empty()) {
    std::copy(payload.begin(), payload.end(),
              frame.begin() + kSuperblockHeaderBytes);
  }
  return frame;
}

}  // namespace

DualSlotSuperblock::DualSlotSuperblock(UniqueFd dir_fd, FileLock lock,
                                       SuperblockOptions options,
                                       std::size_t orphans_swept)
    : dir_fd_(std::move(dir_fd)),
      lock_(std::move(lock)),
      options_(std::move(options)),
      orphans_swept_(orphans_swept) {}

DualSlotSuperblock::~DualSlotSuperblock() { (void)close(); }

Result<std::unique_ptr<DualSlotSuperblock>> DualSlotSuperblock::open(
    const std::filesystem::path& dir, SuperblockOptions options) {
  if (!is_valid_entry_name(options.slot_a_filename) ||
      !is_valid_entry_name(options.slot_b_filename) ||
      options.slot_a_filename == options.slot_b_filename ||
      options.max_payload_bytes == 0) {
    return Result<std::unique_ptr<DualSlotSuperblock>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid superblock options");
  }
  if (options.acquire_lock &&
      (!is_valid_entry_name(options.lock_filename) ||
       options.lock_filename == options.slot_a_filename ||
       options.lock_filename == options.slot_b_filename)) {
    return Result<std::unique_ptr<DualSlotSuperblock>>::failure(
        WalErrc::invalid_argument, EINVAL, "invalid superblock lock filename");
  }

  auto dir_res =
      open_directory_nofollow(dir, /*create_if_missing=*/true, options.sync_mode);
  if (!dir_res) {
    return Result<std::unique_ptr<DualSlotSuperblock>>::failure(dir_res.error());
  }
  UniqueFd dir_fd = std::move(dir_res.value());

  FileLock lock;
  if (options.acquire_lock) {
    auto lock_res = FileLock::acquire(dir_fd.get(), options.lock_filename,
                                      options.lock_mode);
    if (!lock_res) {
      return Result<std::unique_ptr<DualSlotSuperblock>>::failure(
          lock_res.error());
    }
    lock = std::move(lock_res.value());
  }

  std::size_t orphans_swept = 0;
  if (options.acquire_lock && options.sweep_orphans_on_open) {
    auto sweep_res = sweep_temp_orphans(dir_fd.get(), options.sync_mode);
    if (!sweep_res) {
      return Result<std::unique_ptr<DualSlotSuperblock>>::failure(
          sweep_res.error());
    }
    orphans_swept = sweep_res.value();
  }

  auto sb = std::unique_ptr<DualSlotSuperblock>(new DualSlotSuperblock(
      std::move(dir_fd), std::move(lock), std::move(options), orphans_swept));

  auto load_res = sb->load();
  if (!load_res) {
    return Result<std::unique_ptr<DualSlotSuperblock>>::failure(
        load_res.error());
  }
  return Result<std::unique_ptr<DualSlotSuperblock>>::success(std::move(sb));
}

Result<std::optional<SuperblockState>> DualSlotSuperblock::load() {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Result<std::optional<SuperblockState>>::failure(
        WalErrc::closed, 0, "superblock store is closed");
  }

  SlotReadOutcome a = read_and_verify_slot(
      dir_fd_.get(), options_.slot_a_filename, 0, options_.max_payload_bytes);
  SlotReadOutcome b = read_and_verify_slot(
      dir_fd_.get(), options_.slot_b_filename, 1, options_.max_payload_bytes);

  if (a.kind == SlotReadKind::missing && b.kind == SlotReadKind::missing) {
    has_active_ = false;
    current_generation_ = 0;
    active_slot_ = 0;
    known_repair_slot_.reset();
    return Result<std::optional<SuperblockState>>::success(std::nullopt);
  }

  if (a.kind != SlotReadKind::valid && b.kind != SlotReadKind::valid) {
    return Result<std::optional<SuperblockState>>::failure(
        WalErrc::corrupt_superblock, 0,
        "both superblock slots are corrupt or unavailable");
  }

  SuperblockState state;
  state.orphans_swept = orphans_swept_;

  if (a.kind == SlotReadKind::valid && b.kind == SlotReadKind::valid) {
    if (a.generation == b.generation) {
      if (!crypto::constant_time_equal(
              std::span<const std::byte>(a.payload),
              std::span<const std::byte>(b.payload))) {
        return Result<std::optional<SuperblockState>>::failure(
            WalErrc::corrupt_superblock, 0,
            "conflicting superblock payloads at equal generation");
      }
      state.generation = a.generation;
      state.active_slot = 0;
      state.payload = std::move(a.payload);
    } else if (a.generation > b.generation) {
      state.generation = a.generation;
      state.active_slot = 0;
      state.payload = std::move(a.payload);
    } else {
      state.generation = b.generation;
      state.active_slot = 1;
      state.payload = std::move(b.payload);
    }
    known_repair_slot_.reset();
  } else if (a.kind == SlotReadKind::valid) {
    state.generation = a.generation;
    state.active_slot = 0;
    state.payload = std::move(a.payload);
    if (b.kind == SlotReadKind::corrupt) {
      state.fallback_used = true;
      state.corrupt_slot = 1;
    } else {
      state.missing_slot = 1;
    }
    known_repair_slot_ = 1;
  } else {
    state.generation = b.generation;
    state.active_slot = 1;
    state.payload = std::move(b.payload);
    if (a.kind == SlotReadKind::corrupt) {
      state.fallback_used = true;
      state.corrupt_slot = 0;
    } else {
      state.missing_slot = 0;
    }
    known_repair_slot_ = 0;
  }

  has_active_ = true;
  current_generation_ = state.generation;
  active_slot_ = state.active_slot;
  return Result<std::optional<SuperblockState>>::success(std::move(state));
}

Result<SuperblockState> DualSlotSuperblock::commit(
    std::uint64_t next_generation, std::span<const std::byte> payload) {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Result<SuperblockState>::failure(WalErrc::closed, 0,
                                            "superblock store is closed");
  }
  if (payload.size() > options_.max_payload_bytes) {
    return Result<SuperblockState>::failure(
        WalErrc::record_too_large, EMSGSIZE,
        "superblock payload exceeds max_payload_bytes");
  }
  if (next_generation == 0 ||
      (has_active_ && next_generation <= current_generation_)) {
    return Result<SuperblockState>::failure(
        WalErrc::stale_generation, EINVAL,
        "superblock generation must strictly increase");
  }

  std::uint32_t target_slot = 0;
  if (has_active_) {
    target_slot = known_repair_slot_.has_value() ? *known_repair_slot_
                                                 : (1u - active_slot_);
  }

  const std::string_view target_name =
      (target_slot == 0) ? options_.slot_a_filename : options_.slot_b_filename;
  const std::vector<std::byte> frame =
      encode_superblock_frame(next_generation, target_slot, payload);

  Status wr = write_atomic_file(dir_fd_.get(), target_name, frame, "sb",
                                options_.sync_mode);
  if (!wr) {
    return Result<SuperblockState>::failure(wr.error());
  }

  has_active_ = true;
  current_generation_ = next_generation;
  active_slot_ = target_slot;
  known_repair_slot_.reset();

  SuperblockState out;
  out.generation = next_generation;
  out.active_slot = target_slot;
  out.payload.assign(payload.begin(), payload.end());
  out.orphans_swept = orphans_swept_;
  return Result<SuperblockState>::success(std::move(out));
}

Result<SuperblockState> DualSlotSuperblock::commit(
    std::uint64_t next_generation, std::string_view payload) {
  return commit(next_generation, std::as_bytes(std::span<const char>(payload)));
}

std::uint64_t DualSlotSuperblock::current_generation() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return current_generation_;
}

std::uint32_t DualSlotSuperblock::active_slot() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return active_slot_;
}

Status DualSlotSuperblock::close() noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  if (closed_) {
    return Status::success();
  }
  closed_ = true;
  Status st = lock_.release();
  dir_fd_.reset();
  return st;
}

}  // namespace harnessfs::platform::wal
