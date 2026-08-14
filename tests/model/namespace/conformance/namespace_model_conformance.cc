#include <harnessfs/namespace/quota/quota.hpp>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <set>
#include <sstream>
#include <string>

namespace attributes = harnessfs::namespace_attributes;
namespace core = harnessfs::namespace_core;
namespace handles = harnessfs::namespace_handles;
namespace quota = harnessfs::namespace_quota;

namespace {

int failures;

void check(bool condition, const char* description) {
  if (!condition) {
    std::cerr << "CONFORMANCE REJECT: " << description << '\n';
    ++failures;
  }
}

void check(const quota::MutationResult& result, const char* description) {
  check(static_cast<bool>(result), description);
}

template <class T>
void check(const core::Result<T>& result, const char* description) {
  check(static_cast<bool>(result), description);
}

core::RequestId request(std::uint64_t sequence) {
  return {core::ClientId::tagged(0x42), sequence};
}

void observe(std::set<std::string>& operations, quota::OperationKind kind) {
  operations.emplace(quota::operation_name(kind));
}

std::string frozen_fixture() {
  const auto path = std::filesystem::path(__FILE__).parent_path() /
                    "../../../fixtures/model/namespace/operation_coverage_v1.txt";
  std::ifstream input(path);
  std::ostringstream bytes;
  bytes << input.rdbuf();
  return bytes.str();
}

void complete_history_agrees_with_the_independent_inventory() {
  const auto cluster = handles::ClusterId::tagged(9);
  const handles::FileHandle root{cluster, 1, 1};
  const handles::FileHandle file{cluster, 2, 2};
  auto storage = std::make_shared<core::MemoryStorage>();
  auto opened = quota::NamespaceLedger::open(root, storage);
  check(static_cast<bool>(opened), "aggregate ledger opens");
  if (!opened) return;
  auto ledger = opened.value();
  std::set<std::string> observed;

  observe(observed, quota::OperationKind::get_quota);
  check(ledger->get_quota(root), "get-quota succeeds");
  observe(observed, quota::OperationKind::set_quota);
  check(ledger->apply_set_quota(1, 1,
                                {request(1), root, {{100}, {200}}}),
        "set-quota succeeds");

  quota::CreateCommand create{request(2), root, "alpha", file,
                              attributes::InodeKind::regular,
                              0640, 1000, 1000, 5, 8};
  observe(observed, quota::OperationKind::create);
  auto created = ledger->apply_create(1, 2, create);
  check(created && created.attributes, "create succeeds");
  observe(observed, quota::OperationKind::lookup);
  check(ledger->lookup(root, "alpha") &&
            ledger->lookup(root, "alpha").value() == file,
        "lookup returns the created handle");
  observe(observed, quota::OperationKind::getattr);
  check(ledger->getattr(file) && ledger->getattr(file).value().mode == 0640,
        "getattr returns the created mode");

  quota::SetAttributesCommand set_attributes{
      request(3), file, created.attributes->attribute_generation, {}};
  set_attributes.change.mode = 0600;
  set_attributes.change.logical_bytes = 7;
  set_attributes.change.raw_bytes = 10;
  set_attributes.change.xattrs.push_back(
      {"user.model", attributes::Bytes{std::byte{0x01}}});
  observe(observed, quota::OperationKind::setattr);
  auto changed = ledger->apply_set_attributes(1, 3, set_attributes);
  check(changed && changed.attributes && changed.attributes->mode == 0600 &&
            ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 10},
        "setattr and quota delta commit together");

  observe(observed, quota::OperationKind::link);
  check(ledger->apply_link(1, 4, {request(4), file, root, "beta"}) &&
            ledger->get_quota(root).value().usage == quota::QuotaUsage{14, 20},
        "link adds the independent model's second direct charge");
  observe(observed, quota::OperationKind::readdir);
  check(ledger->readdir(root) && ledger->readdir(root).value().size() == 2,
        "readdir observes both links");
  observe(observed, quota::OperationKind::open);
  auto pin = ledger->apply_open(1, 5, {request(5), file});
  check(pin && pin.pin, "open commits a pin");
  observe(observed, quota::OperationKind::rename);
  check(ledger->apply_rename(
            1, 6, {request(6), root, "alpha", root, "gamma",
                   quota::RenameMode::no_replace, file}),
        "rename commits as one namespace operation");
  observe(observed, quota::OperationKind::unlink);
  check(ledger->apply_unlink(1, 7,
                             {request(7), root, "beta", file}) &&
            ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 10},
        "unlink releases one model charge");
  observe(observed, quota::OperationKind::close);
  check(pin.pin && ledger->apply_close(1, 8, {request(8), *pin.pin}),
        "close releases the model pin");

  std::string declared;
  for (const auto operation : quota::kOperationInventory) {
    declared += operation;
    declared += '\n';
  }
  declared += "result:success\nresult:stale\nresult:conflict\nresult:retry\n";
  check(declared == frozen_fixture(),
        "C++ inventory exactly matches the frozen Rust-model fixture");
  check(observed.size() == quota::kOperationInventory.size(),
        "history is nonempty for every frozen namespace operation");

  quota::SetAttributesCommand stale{request(9),
                                    handles::FileHandle{cluster, 2, 99},
                                    1,
                                    {}};
  stale.change.uid = 7;
  auto stale_result = ledger->apply_set_attributes(1, 9, stale);
  check(!stale_result && stale_result.error == ESTALE,
        "stale generation is a durable semantic result");
  auto conflict = create;
  conflict.name = "different";
  auto conflict_result = ledger->apply_create(1, 10, conflict);
  check(!conflict_result && conflict_result.error == EPROTO &&
            ledger->latest_sequence() == 9,
        "conflicting retry cannot publish");

  check(ledger->elect(2) == 0, "election is durable");
  auto old_leader_retry = ledger->apply_create(1, 10, create);
  check(!old_leader_retry && old_leader_retry.error == ESTALE,
        "old leader retry is fenced");
  auto elected_retry = ledger->apply_create(2, 10, create);
  check(elected_retry && elected_retry.replayed &&
            elected_retry.committed_sequence == 2 &&
            ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 10},
        "elected retry returns the original result without double charge");

  ledger.reset();
  opened = quota::NamespaceLedger::open(root, storage);
  check(opened && opened.value()->leader_term() == 2 &&
            opened.value()->latest_sequence() == 9 &&
            opened.value()->lookup(root, "gamma") &&
            opened.value()->getxattr(file, "user.model"),
        "crash replay restores the exact elected aggregate state");
}

}  // namespace

int main() {
  complete_history_agrees_with_the_independent_inventory();
  if (failures != 0) {
    std::cerr << failures << " namespace-model conformance check(s) rejected\n";
    return 1;
  }
  std::cout << "namespace-model conformance passed\n";
  return 0;
}
