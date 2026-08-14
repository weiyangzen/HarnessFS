#pragma once

#include <harnessfs/file/durability/durability.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <utility>

namespace harnessfs::file::durability::testing {

inline core::Bytes bytes(std::string value) {
  return core::Bytes(value.begin(), value.end());
}

inline mutation::OperationId operation(std::uint64_t value) {
  mutation::OperationId result{};
  for (std::size_t index = 0; index != 8; ++index) {
    result[index] = static_cast<core::Byte>(value >> (index * 8U));
  }
  return result;
}

class Hasher {
 public:
  explicit Hasher(std::uint64_t tag)
      : lanes_{0xcbf29ce484222325ULL ^ tag,
               0x9e3779b97f4a7c15ULL + tag,
               0x94d049bb133111ebULL ^ (tag << 1U),
               0x2545f4914f6cdd1dULL + (tag << 2U)} {}

  void byte(core::Byte value) {
    for (std::size_t lane = 0; lane != lanes_.size(); ++lane) {
      lanes_[lane] ^= static_cast<std::uint64_t>(value + lane * 37U);
      lanes_[lane] *= 0x100000001b3ULL + lane * 2U;
      lanes_[lane] ^= lanes_[lane] >> 29U;
    }
  }

  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      byte(static_cast<core::Byte>(value >> shift));
    }
  }

  void object(const core::ObjectId& value) {
    for (const auto element : value) byte(element);
  }

  void data(std::span<const core::Byte> value) {
    u64(value.size());
    for (const auto element : value) byte(element);
  }

  [[nodiscard]] core::ObjectId finish() const {
    core::ObjectId result{};
    for (std::size_t lane = 0; lane != lanes_.size(); ++lane) {
      for (std::size_t index = 0; index != 8; ++index) {
        result[lane * 8 + index] =
            static_cast<core::Byte>(lanes_[lane] >> (index * 8U));
      }
    }
    return result;
  }

 private:
  std::array<std::uint64_t, 4> lanes_;
};

class TestIntegrity final : public mutation::IntegrityProvider {
 public:
  core::Result<core::ExtentObject> seal_extent(
      core::Bytes payload) override {
    Hasher content(1);
    content.data(payload);
    Hasher root(2);
    root.data(payload);
    core::ExtentObject object{{content.finish(), 1}, root.finish(),
                              std::move(payload)};
    objects_[object.key] = object;
    return core::Result<core::ExtentObject>::success(std::move(object));
  }

  core::Result<core::ObjectId> identify_manifest(
      const mutation::MutationManifest& manifest) override {
    Hasher hash(3);
    hash.u64(manifest.data.logical_size);
    hash.u64(manifest.data.leaves.size());
    for (const auto& leaf : manifest.data.leaves) {
      hash.object(leaf.extent.content_id);
      hash.u64(leaf.extent.object_generation);
      hash.u64(leaf.logical_offset);
      hash.u64(leaf.logical_length);
      hash.object(leaf.content_root);
    }
    hash.u64(manifest.allocations.size());
    for (const auto& range : manifest.allocations) {
      hash.u64(range.offset);
      hash.u64(range.length);
    }
    return core::Result<core::ObjectId>::success(hash.finish());
  }

 private:
  std::map<core::ObjectKey, core::ExtentObject> objects_;
};

inline GenerationReceipt receipt(const PreparedPublication& prepared,
                                 std::uint64_t domain) {
  return {prepared.operation,
          prepared.stage,
          prepared.inode,
          prepared.data_generation,
          domain,
          prepared.manifest_root,
          prepared.expected_extents,
          true};
}

inline Metadata all_metadata() {
  return Metadata::data_dependent | Metadata::timestamps |
         Metadata::independent_attributes;
}

}  // namespace harnessfs::file::durability::testing
