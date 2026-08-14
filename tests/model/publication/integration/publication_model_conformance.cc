#include "../../../cpp/publication/durability/test_support.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>

namespace {

namespace core = harnessfs::file::core;
namespace durability = harnessfs::file::durability;
namespace mutation = harnessfs::file::mutation;
namespace support = harnessfs::file::durability::testing;

struct Generation {
  std::uint64_t number{};
  core::ObjectId root{};

  friend bool operator==(const Generation&, const Generation&) = default;
};

// This deliberately small oracle has no product calls. It models the release
// invariant consumed by this executable: a candidate remains invisible until
// every exact domain proof exists and one boundary commits its root.
class PublicationOracle {
 public:
  bool stage(const durability::PreparedPublication& candidate) {
    if (pending_.has_value() ||
        candidate.data_generation !=
            (visible_ ? visible_->number + 1 : 1)) {
      return false;
    }
    pending_ = Pending{candidate.data_generation,
                       candidate.manifest_root,
                       candidate.expected_extents,
                       {candidate.required_domains.begin(),
                        candidate.required_domains.end()},
                       {}};
    return true;
  }

  bool receipt(const durability::GenerationReceipt& proof) {
    if (!pending_ || proof.data_generation != pending_->number ||
        proof.manifest_root != pending_->root ||
        proof.sealed_extents != pending_->extents ||
        !proof.manifest_root_durable ||
        !pending_->required.contains(proof.domain)) {
      return false;
    }
    pending_->received.insert(proof.domain);
    return true;
  }

  bool commit() {
    if (!pending_ || pending_->required != pending_->received) return false;
    visible_ = Generation{pending_->number, pending_->root};
    pending_.reset();
    return true;
  }

  bool observe(const Generation& observed) const {
    return visible_.has_value() && *visible_ == observed;
  }

  bool observe_none() const { return !visible_.has_value(); }

 private:
  struct Pending {
    std::uint64_t number{};
    core::ObjectId root{};
    std::vector<core::ObjectKey> extents;
    std::set<std::uint64_t> required;
    std::set<std::uint64_t> received;
  };

  std::optional<Generation> visible_;
  std::optional<Pending> pending_;
};

int failures = 0;

void check(bool condition, const std::string& description) {
  if (!condition) {
    std::cerr << "CONFORMANCE REJECT: " << description << '\n';
    ++failures;
  }
}

std::optional<Generation> observed(
    const durability::DurabilityCoordinator& product, std::uint64_t inode) {
  auto visible = product.visible(inode);
  if (!visible) return std::nullopt;
  return Generation{visible.value().generation.data_generation,
                    visible.value().generation.manifest.root};
}

void bootstrap_publication_conformance() {
  support::TestIntegrity integrity;
  auto created = durability::DurabilityCoordinator::create(integrity);
  check(static_cast<bool>(created), "product coordinator failed to create");
  if (!created) return;
  auto product = std::move(created).value();
  PublicationOracle oracle;
  constexpr std::uint64_t inode = 71;
  const std::array<std::uint64_t, 2> domains{31, 32};
  auto authority = product.acquire_write(inode);
  check(static_cast<bool>(authority), "writer authority failed");
  if (!authority) return;

  auto initial = product.stage(
      support::operation(1), mutation::MutationRequest::open_truncate(inode),
      authority.value(), domains, support::all_metadata());
  check(initial && oracle.stage(initial.value()),
        "initial candidate disagrees with model");
  check(!observed(product, inode) && oracle.observe_none(),
        "candidate was visible before any receipt");
  if (!initial) return;
  for (const auto domain : domains) {
    auto proof = support::receipt(initial.value(), domain);
    check(oracle.receipt(proof) && product.submit_receipt(std::move(proof)),
          "initial exact receipt disagrees with model");
  }
  auto initialized =
      product.complete(initial.value().operation, durability::Boundary::fsync);
  check(initialized && oracle.commit(), "initial fsync failed model commit");
  auto first_observed = observed(product, inode);
  check(first_observed && oracle.observe(*first_observed),
        "initial visible root disagrees with model");
  if (!initialized || !first_observed) return;

  auto candidate = product.stage(
      support::operation(2),
      mutation::MutationRequest::sparse_write(inode, 0,
                                              support::bytes("model-data")),
      authority.value(), domains, support::all_metadata());
  check(candidate && oracle.stage(candidate.value()),
        "data candidate disagrees with model");
  if (!candidate) return;

  auto wrong_generation = support::receipt(candidate.value(), domains[0]);
  ++wrong_generation.data_generation;
  check(!oracle.receipt(wrong_generation) &&
            !product.submit_receipt(wrong_generation),
        "mixed-generation receipt was not rejected");

  auto first_proof = support::receipt(candidate.value(), domains[0]);
  check(oracle.receipt(first_proof) &&
            product.submit_receipt(std::move(first_proof)),
        "first data receipt disagrees with model");
  auto early = product.complete(candidate.value().operation,
                                durability::Boundary::fdatasync);
  auto still_old = observed(product, inode);
  check(!early && !oracle.commit() && still_old &&
            oracle.observe(*still_old),
        "partial receipts prematurely changed the visible generation");

  Generation premature{candidate.value().data_generation,
                       candidate.value().manifest_root};
  check(!oracle.observe(premature),
        "runner accepted a candidate before its boundary");
  Generation mixed{candidate.value().data_generation,
                   first_observed->root};
  check(!oracle.observe(mixed),
        "runner accepted generation and root from different commits");

  auto last_proof = support::receipt(candidate.value(), domains[1]);
  check(oracle.receipt(last_proof) &&
            product.submit_receipt(std::move(last_proof)),
        "last data receipt disagrees with model");
  auto lost = product.complete(candidate.value().operation,
                               durability::Boundary::fdatasync,
                               durability::ReplyDisposition::lost);
  check(!lost &&
            lost.error().code == durability::DurabilityErrc::reply_lost &&
            oracle.commit(),
        "lost reply did not leave one model commit");
  auto after_lost = observed(product, inode);
  check(after_lost && oracle.observe(*after_lost),
        "lost reply exposed neither exact old nor exact new root");
  auto retry = product.complete(candidate.value().operation,
                                durability::Boundary::fdatasync);
  check(retry && retry.value().replayed,
        "lost reply retry did not deduplicate");

  const auto image = product.recovery_image();
  auto restarted = durability::DurabilityCoordinator::restart(
      integrity, {}, image, 2);
  check(static_cast<bool>(restarted), "committed model history failed restart");
  if (!restarted || !after_lost) return;
  auto after_restart = observed(restarted.value(), inode);
  check(after_restart && *after_restart == *after_lost &&
            oracle.observe(*after_restart),
        "restart produced a mixed or prematurely durable generation");
}

}  // namespace

int main() {
  bootstrap_publication_conformance();
  if (failures != 0) {
    std::cerr << failures << " publication-model checks rejected\n";
    return 1;
  }
  std::cout << "publication-model conformance passed; mixed and premature "
               "generations rejected\n";
  return 0;
}
