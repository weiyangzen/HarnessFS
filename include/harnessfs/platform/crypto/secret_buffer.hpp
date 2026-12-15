#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <new>
#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

class SecretBuffer {
 public:
  SecretBuffer() noexcept = default;
  ~SecretBuffer() { clear(); }

  SecretBuffer(const SecretBuffer&) = delete;
  SecretBuffer& operator=(const SecretBuffer&) = delete;

  SecretBuffer(SecretBuffer&& other) noexcept
      : data_(other.data_), size_(other.size_) {
    other.data_ = nullptr;
    other.size_ = 0;
  }

  SecretBuffer& operator=(SecretBuffer&& other) noexcept {
    if (this != &other) {
      clear();
      data_ = other.data_;
      size_ = other.size_;
      other.data_ = nullptr;
      other.size_ = 0;
    }
    return *this;
  }

  [[nodiscard]] static Result<SecretBuffer> allocate(std::size_t size) noexcept {
    SecretBuffer buf;
    if (size == 0) {
      return Result<SecretBuffer>::success(std::move(buf));
    }
    Byte* raw = new (std::nothrow) Byte[size]();
    if (raw == nullptr) {
      return Result<SecretBuffer>::failure(CryptoErrc::allocation_failed, size);
    }
    buf.data_ = raw;
    buf.size_ = size;
    return Result<SecretBuffer>::success(std::move(buf));
  }

  [[nodiscard]] static Result<SecretBuffer> copy_from(
      std::span<const Byte> data) noexcept {
    auto allocated = allocate(data.size());
    if (!allocated) {
      return allocated;
    }
    if (!data.empty()) {
      std::copy(data.begin(), data.end(), allocated.value().data_);
    }
    return allocated;
  }

  [[nodiscard]] static Result<SecretBuffer> copy_from(
      std::span<const std::byte> data) noexcept {
    return copy_from(as_bytes(data));
  }

  [[nodiscard]] static Result<SecretBuffer> copy_from(
      std::string_view text) noexcept {
    return copy_from(as_bytes(text));
  }

  [[nodiscard]] Status resize(std::size_t new_size) noexcept {
    if (new_size == size_) {
      return Status::success();
    }
    if (new_size == 0) {
      clear();
      return Status::success();
    }
    Byte* next = new (std::nothrow) Byte[new_size]();
    if (next == nullptr) {
      return Status::failure(CryptoErrc::allocation_failed, new_size);
    }
    if (data_ != nullptr && size_ > 0) {
      const std::size_t copy_len = std::min(size_, new_size);
      std::copy_n(data_, copy_len, next);
      cleanse_memory(data_, size_);
      delete[] data_;
    }
    data_ = next;
    size_ = new_size;
    return Status::success();
  }

  void clear() noexcept {
    if (data_ != nullptr) {
      if (size_ > 0) {
        cleanse_memory(data_, size_);
      }
      delete[] data_;
      data_ = nullptr;
    }
    size_ = 0;
  }

  [[nodiscard]] std::span<const Byte> view() const noexcept {
    return {data_, size_};
  }
  [[nodiscard]] std::span<Byte> mutable_view() noexcept {
    return {data_, size_};
  }
  [[nodiscard]] const Byte* data() const noexcept { return data_; }
  [[nodiscard]] Byte* mutable_data() noexcept { return data_; }
  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

 private:
  Byte* data_{nullptr};
  std::size_t size_{0};
};

template <std::size_t N>
class FixedSecret {
 public:
  FixedSecret() noexcept = default;
  ~FixedSecret() { reset(); }

  FixedSecret(const FixedSecret&) = delete;
  FixedSecret& operator=(const FixedSecret&) = delete;

  FixedSecret(FixedSecret&& other) noexcept : data_(other.data_) {
    other.reset();
  }

  FixedSecret& operator=(FixedSecret&& other) noexcept {
    if (this != &other) {
      reset();
      data_ = other.data_;
      other.reset();
    }
    return *this;
  }

  [[nodiscard]] static FixedSecret from_array(
      std::span<const Byte, N> src) noexcept {
    FixedSecret out;
    std::copy(src.begin(), src.end(), out.data_.begin());
    return out;
  }

  void reset() noexcept { cleanse_memory(data_.data(), data_.size()); }

  [[nodiscard]] std::span<const Byte, N> view() const noexcept { return data_; }
  [[nodiscard]] std::span<Byte, N> mutable_view() noexcept { return data_; }
  [[nodiscard]] std::span<const Byte> span() const noexcept { return data_; }
  [[nodiscard]] const Byte* data() const noexcept { return data_.data(); }
  [[nodiscard]] Byte* mutable_data() noexcept { return data_.data(); }
  [[nodiscard]] constexpr std::size_t size() const noexcept { return N; }

 private:
  std::array<Byte, N> data_{};
};

}  // namespace harnessfs::platform::crypto
