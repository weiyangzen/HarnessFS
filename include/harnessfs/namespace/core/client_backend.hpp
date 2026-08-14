#pragma once

#include <memory>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/namespace/core/core.hpp>

namespace harnessfs::namespace_core {

// Adapts committed namespace views to the existing low-level client
// Dispatcher. The item does not own data publication, so this backend provides
// read-only empty-file opens and rejects write operations with EROFS.
class NamespaceBackend final : public client::core::FileModel {
 public:
  explicit NamespaceBackend(std::shared_ptr<MvccNamespace> metadata);
  ~NamespaceBackend() override;

  NamespaceBackend(const NamespaceBackend&) = delete;
  NamespaceBackend& operator=(const NamespaceBackend&) = delete;

  [[nodiscard]] client::core::Result<client::core::Inode> lookup(
      std::uint64_t parent, std::string_view name) override;
  [[nodiscard]] client::core::Result<client::core::Inode> getattr(
      std::uint64_t inode) override;
  [[nodiscard]] client::core::Result<client::core::ModelOpen> open(
      std::uint64_t inode, std::uint64_t generation, int flags) override;
  [[nodiscard]] client::core::Result<client::core::ModelRead> read(
      std::uint64_t token, std::uint64_t offset, std::size_t size) override;
  [[nodiscard]] client::core::Result<client::core::ModelWrite> write(
      std::uint64_t token, std::uint64_t offset,
      std::span<const std::byte> data, bool append,
      bool synchronous) override;
  [[nodiscard]] client::core::Result<client::core::Inode> flush(
      std::uint64_t token, bool data_only) override;
  [[nodiscard]] client::core::Result<client::core::Inode> close(
      std::uint64_t token) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::namespace_core
