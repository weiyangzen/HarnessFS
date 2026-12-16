#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>

#include <cstdint>

namespace harnessfs::platform::ports::w6 {

class Wave6CapabilityAuthPort : public CapabilityAuthPort {
 public:
  ~Wave6CapabilityAuthPort() override = default;
  [[nodiscard]] virtual Result<cluster::EncodedHandle> mint_scoped_file_handle_v22(
      const AuthorityScope& scope, InodeId exposed_ino, std::uint64_t cross_incarnation_monotonic_gen) const = 0;
  [[nodiscard]] virtual Result<cluster::FileHandleClaims> verify_scoped_file_handle_v22(
      const AuthorityScope& expected_scope, const cluster::EncodedHandle& handle) const = 0;
  [[nodiscard]] virtual Result<format::w6::ProductWriteReceiptV22> sign_product_write_receipt_v22(
      const format::w6::ProductWriteReceiptV22& unsigned_receipt) = 0;
  [[nodiscard]] virtual Status verify_product_write_receipt_v22(
      const format::w6::ProductWriteReceiptV22& receipt,
      const format::w6::ProductStripeLayoutV22& expected_layout) const = 0;
  [[nodiscard]] virtual Status verify_collab_event_v21(const format::w6::CollabEventV21& event) const = 0;
  [[nodiscard]] virtual Status verify_key_role_isolation(
      const Digest256& key_id, KeyRole required_role, const AuthorityScope& expected_scope) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
