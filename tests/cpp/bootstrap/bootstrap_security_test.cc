#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include <harnessfs/platform/crypto/types.hpp>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {
using namespace harnessfs;
using namespace harnessfs::community::bootstrap;
#define REQUIRE(cond) do { if (!(cond)) throw std::runtime_error(std::string("failed: ") + #cond + " line " + std::to_string(__LINE__)); } while (false)

struct MemoryStore final : public StateStore {
  std::optional<State> load() const override { return state; }
  bool create(const State& v) override { if (state) return false; state = v; return true; }
  bool compare_exchange(std::uint64_t rev, const State& repl) override {
    if (!state || state->revision != rev || repl.revision != rev + 1) return false;
    state = repl; return true;
  }
  bool erase_pending(std::uint64_t rev, std::string_view cid) override {
    if (!state || state->revision != rev || state->cluster_id != cid || state->phase != Phase::pending) return false;
    state.reset(); return true;
  }
  std::optional<State> state;
};
struct MockMutations final : public edition::MutationPort {
  bool quorum{true}, commit_ok{true}, format_ok{true}, place_ok{true};
  std::vector<std::string> committed, staged;
  bool raft_quorum_available(std::uint64_t) const noexcept override { return quorum; }
  bool commit_raft_membership(const edition::Proposal&) override { if (!commit_ok) return false; staged.emplace_back("MEMBERSHIP"); return true; }
  bool format_storage_devices(const edition::Proposal&) override { if (!format_ok) return false; staged.emplace_back("DEVICE"); return true; }
  bool enable_shard_placement(const edition::Proposal&) override {
    if (!place_ok) return false;
    staged.emplace_back("PLACEMENT"); committed.insert(committed.end(), staged.begin(), staged.end()); staged.clear(); return true;
  }
  void rollback() { staged.clear(); }
};
edition::SafetyProof all_safe() { return {true, true, true, true, true, true}; }
std::string make_secret(char c) { return std::string(40, c); }

void test_server_clock_expiry_ignores_wire_clock() {
  MemoryStore store; MockMutations mut; std::uint64_t now = 1000;
  Service svc(store, mut, [&] { return now; }, [&] { mut.rollback(); });
  REQUIRE(svc.initialize_pending("c1", "s1").code == Errc::none);
  auto tok = svc.issue_token({"t1", make_secret('a'), now, now + 60, make_secret('b')});
  REQUIRE(tok && tok.value->encoded.starts_with("hfsj_v2_t1."));
  now = 1060;
  auto plan = svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false, tok.value->encoded, 1});
  REQUIRE(!plan && plan.error.code == Errc::token_expired);
}

void test_hkdf_psk_independent_and_cleansed() {
  MemoryStore store; MockMutations mut; std::uint64_t now = 2000;
  Service svc(store, mut, [&] { return now; });
  REQUIRE(svc.initialize_pending("c2", "s1").code == Errc::none);
  auto tok = svc.issue_token({"t2", make_secret('c'), now, now + 120, make_secret('d')});
  REQUIRE(tok);
  const auto& rec = store.state->tokens.at(0);
  REQUIRE(rec.digest.starts_with("sha256:") && rec.psk_hex.size() == 64);
  auto cred = token_credential(tok.value->encoded);
  auto spsk = decode_psk_hex(rec.psk_hex);
  auto dbytes = decode_psk_hex(std::string_view(rec.digest).substr(7));
  REQUIRE(cred && spsk && dbytes);
  REQUIRE(std::memcmp(cred.value->psk.data(), spsk->data(), 32) == 0);
  REQUIRE(std::memcmp(dbytes->data(), spsk->data(), 32) != 0);
  REQUIRE(svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false,
                         "hfsj_v2_t2." + make_secret('x') + "." + make_secret('d'), now}).error.code == Errc::token_unknown);
  REQUIRE(svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false,
                         "hfsj_v2_t2." + make_secret('c') + "." + make_secret('y'), now}).error.code == Errc::token_unknown);
  auto* raw = spsk->data(); spsk->reset();
  for (std::size_t i = 0; i < 32; ++i) REQUIRE(raw[i] == 0);
}

void test_migration_grants_and_invalidation() {
  MemoryStore store; MockMutations mut; std::uint64_t now = 3000;
  Service svc(store, mut, [&] { return now; });
  REQUIRE(svc.initialize_pending("c3", "s1").code == Errc::none);
  MigrationGrantScope scope{"mig-01", 1, 2, true};
  auto tok = svc.issue_token({"tmig", make_secret('e'), now, now + 300, make_secret('f'), scope});
  REQUIRE(tok);
  REQUIRE(svc.plan_join({edition::Operation::join, "w1", edition::NodeRole::storage, {}, false, tok.value->encoded, now, scope}).error.code == Errc::invalid_request);
  REQUIRE(svc.plan_join({edition::Operation::join, "w1", edition::NodeRole::metadata_witness, {}, false, tok.value->encoded, now}).error.code == Errc::invalid_request);
  auto non_mig = svc.issue_token({"treg", make_secret('m'), now, now + 300, make_secret('n')});
  REQUIRE(non_mig);
  REQUIRE(svc.plan_join({edition::Operation::join, "w1", edition::NodeRole::metadata_witness, {}, false,
                         non_mig.value->encoded, now, MigrationGrantScope{"forged", 1, 999, true}}).error.code == Errc::invalid_request);
  JoinRequest as_wit{edition::Operation::join, "w1", edition::NodeRole::metadata_witness, {}, false, tok.value->encoded, now, scope};
  auto ok = svc.plan_join(as_wit);
  REQUIRE(ok && ok.value->admission.decision.admitted());
  REQUIRE(svc.invalidate_migration_grants("w1", true).code == Errc::none);
  REQUIRE(store.state->roster_generation == 2);
  REQUIRE(store.state->tokens.at(0).consumed && store.state->tokens.at(0).psk_hex.empty());
  REQUIRE(svc.plan_join(as_wit).error.code == Errc::token_consumed);
}

void test_safety_proof_falsification_and_rollback() {
  MemoryStore store; MockMutations mut; std::uint64_t now = 4000;
  Service svc(store, mut, [&] { return now; }, [&] { mut.rollback(); });
  REQUIRE(svc.initialize_pending("c4", "s1").code == Errc::none);
  auto tok = svc.issue_token({"t4", make_secret('g'), now, now + 300, make_secret('h')});
  REQUIRE(tok);
  auto plan = svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false, tok.value->encoded, now});
  REQUIRE(plan);
  for (int b = 0; b < 6; ++b) {
    auto p = all_safe();
    if (b == 0) p.mutual_tls_authenticated = false;
    if (b == 1) p.checksum_policy_preserved = false;
    if (b == 2) p.fencing_current = false;
    if (b == 3) p.repair_reserve_preserved = false;
    if (b == 4) p.backup_recovery_preserved = false;
    if (b == 5) p.plan_first_confirmation = false;
    auto res = svc.apply_join(*plan.value, plan.value->id, p);
    REQUIRE(res.error.code == Errc::mutation_failed && !res.token_consumed);
  }
  mut.format_ok = false;
  auto failed = svc.apply_join(*plan.value, plan.value->id, all_safe());
  REQUIRE(failed.error.code == Errc::mutation_failed && !failed.changed && !failed.apply.membership_committed);
  REQUIRE(mut.committed.empty() && mut.staged.empty() && store.state->nodes.size() == 1 && store.state->tokens.at(0).psk_hex.empty());

  struct CasFailStore final : public StateStore {
    MemoryStore inner; int cas_calls{0};
    std::optional<State> load() const override { return inner.load(); }
    bool create(const State& v) override { return inner.create(v); }
    bool compare_exchange(std::uint64_t r, const State& s) override { return (++cas_calls == 3) ? false : inner.compare_exchange(r, s); }
    bool erase_pending(std::uint64_t r, std::string_view c) override { return inner.erase_pending(r, c); }
  } cas_store;
  struct StagedMut final : public edition::MutationPort {
    std::vector<std::string> committed, staged;
    bool raft_quorum_available(std::uint64_t) const noexcept override { return true; }
    bool commit_raft_membership(const edition::Proposal&) override { staged.emplace_back("M"); return true; }
    bool format_storage_devices(const edition::Proposal&) override { staged.emplace_back("D"); return true; }
    bool enable_shard_placement(const edition::Proposal&) override { staged.emplace_back("P"); return true; }
    void finalize() { committed.insert(committed.end(), staged.begin(), staged.end()); staged.clear(); }
  } sm;
  Service cas_svc(cas_store, sm, [&] { return now; }, [&] { sm.staged.clear(); });
  REQUIRE(cas_svc.initialize_pending("c4b", "s1").code == Errc::none);
  auto t_cas = cas_svc.issue_token({"tcas", make_secret('p'), now, now + 300, make_secret('q')});
  REQUIRE(t_cas);
  auto p_cas = cas_svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false, t_cas.value->encoded, now});
  REQUIRE(p_cas);
  auto r_cas = cas_svc.apply_join(*p_cas.value, p_cas.value->id, all_safe());
  if (r_cas.changed) sm.finalize();
  REQUIRE(r_cas.error.code == Errc::stale_plan && !r_cas.changed && sm.committed.empty() && sm.staged.empty());
}

void test_file_store_nofollow_and_persistence() {
  const auto root = std::filesystem::temp_directory_path() / ("hfs-sec008-store-" + std::to_string(::getpid()));
  std::error_code ec; std::filesystem::remove_all(root, ec);
  FileStateStore store(root); MockMutations mut; std::uint64_t now = 5000;
  Service svc(store, mut, [&] { return now; });
  REQUIRE(svc.initialize_pending("c5", "s1").code == Errc::none);
  auto t5 = svc.issue_token({"t5", make_secret('i'), now, now + 10, make_secret('j')});
  REQUIRE(t5);
  FileStateStore reloaded(root); auto loaded = reloaded.load();
  REQUIRE(loaded && loaded->schema_version == 2 && loaded->tokens.size() == 1);
  const std::string raw_psk = loaded->tokens.at(0).psk_hex;
  REQUIRE(raw_psk.size() == 64);
  now = 5015;
  auto exp_plan = svc.plan_join({edition::Operation::join, "s2", edition::NodeRole::storage, {}, false, t5.value->encoded, 1});
  REQUIRE(!exp_plan && exp_plan.error.code == Errc::token_expired);
  std::ifstream disk_in(root / "bootstrap.state");
  std::string disk_bytes((std::istreambuf_iterator<char>(disk_in)), {});
  REQUIRE(disk_bytes.find(raw_psk) == std::string::npos);
  auto after_scrub = reloaded.load();
  REQUIRE(after_scrub && after_scrub->tokens.at(0).psk_hex.empty());
  auto wipe = svc.plan_abandon();
  REQUIRE(wipe && svc.apply_abandon(*wipe.value, wipe.value->id).code == Errc::none);
  REQUIRE(!reloaded.load());
  std::filesystem::remove_all(root, ec);
}
}  // namespace

int main() {
  try {
    test_server_clock_expiry_ignores_wire_clock();
    test_hkdf_psk_independent_and_cleansed();
    test_migration_grants_and_invalidation();
    test_safety_proof_falsification_and_rollback();
    test_file_store_nofollow_and_persistence();
    std::cout << "bootstrap_security_test: ALL PASSED\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
