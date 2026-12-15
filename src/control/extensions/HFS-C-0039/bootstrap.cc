#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"

#include <harnessfs/platform/crypto/hkdf.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/crypto/types.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iomanip>
#include <locale>
#include <sstream>
#include <unistd.h>
#include <utility>

namespace harnessfs::community::bootstrap {
namespace {

template <class T>
Result<T> fail(Errc code, std::string detail) {
  return {std::nullopt, {code, std::move(detail)}};
}

bool token_text(std::string_view value, std::size_t minimum,
                std::size_t maximum) {
  return value.size() >= minimum && value.size() <= maximum &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return (byte >= 'a' && byte <= 'z') ||
                  (byte >= 'A' && byte <= 'Z') ||
                  (byte >= '0' && byte <= '9') || byte == '-' || byte == '_';
         });
}

std::string to_hex(std::span<const platform::crypto::Byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const auto b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0fU]);
    out.push_back(kHex[b & 0x0fU]);
  }
  return out;
}

std::string sha256_prefixed(std::string_view material) {
  const auto d = platform::crypto::sha256(material);
  return d ? ("sha256:" + to_hex(d.value())) : std::string{};
}

bool valid_sha256_prefixed(std::string_view value) {
  return value.starts_with("sha256:") && value.size() == 71 &&
         std::all_of(value.begin() + 7, value.end(), [](unsigned char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

std::string digest(std::string_view id, std::string_view secret) {
  std::string material;
  material.reserve(25 + id.size() + secret.size());
  material.append("hfs-bootstrap-verify-v2").push_back('\0');
  material.append(id).push_back('\0');
  material.append(secret);
  auto out = sha256_prefixed(material);
  platform::crypto::cleanse_memory(material.data(), material.size());
  return out;
}

std::optional<platform::crypto::FixedSecret<32>> derive_tls_psk(
    std::string_view id, std::string_view psk_secret) {
  const auto res = platform::crypto::hkdf_sha256(
      platform::crypto::as_bytes(id), platform::crypto::as_bytes(psk_secret),
      "hfs-bootstrap-tls13-psk-v2", 32);
  if (!res || res.value().size() != 32) return std::nullopt;
  return platform::crypto::FixedSecret<32>::from_array(
      std::span<const platform::crypto::Byte, 32>(res.value().data(), 32));
}

struct ParsedToken {
  std::string id;
  platform::crypto::SecretBuffer verify_secret;
  platform::crypto::SecretBuffer psk_secret;
};

std::optional<ParsedToken> split_token(std::string_view encoded) {
  if (encoded.size() > 384) return std::nullopt;
  if (encoded.starts_with("hfsj_v2_")) {
    encoded.remove_prefix(8);
    const auto d1 = encoded.find('.');
    if (d1 == std::string_view::npos) return std::nullopt;
    const auto id = encoded.substr(0, d1);
    const auto rest = encoded.substr(d1 + 1);
    const auto d2 = rest.find('.');
    if (d2 == std::string_view::npos) return std::nullopt;
    const auto v = rest.substr(0, d2);
    const auto p = rest.substr(d2 + 1);
    if (!token_text(id, 1, 64) || !token_text(v, 32, 128) || !token_text(p, 32, 128))
      return std::nullopt;
    auto vb = platform::crypto::SecretBuffer::copy_from(v);
    auto pb = platform::crypto::SecretBuffer::copy_from(p);
    if (!vb || !pb) return std::nullopt;
    return ParsedToken{std::string(id), std::move(vb.value()), std::move(pb.value())};
  }
  if (encoded.starts_with("hfsj_v1_")) {
    encoded.remove_prefix(8);
    const auto separator = encoded.find('.');
    if (separator == std::string_view::npos) return std::nullopt;
    const auto id = encoded.substr(0, separator);
    const auto secret = encoded.substr(separator + 1);
    if (!token_text(id, 1, 64) || !token_text(secret, 32, 128)) return std::nullopt;
    auto vb = platform::crypto::SecretBuffer::copy_from(secret);
    auto pb = platform::crypto::SecretBuffer::copy_from(secret);
    if (!vb || !pb) return std::nullopt;
    return ParsedToken{std::string(id), std::move(vb.value()), std::move(pb.value())};
  }
  return std::nullopt;
}

std::string canonical_proposal_id(const edition::Proposal& p) {
  std::ostringstream c;
  c.imbue(std::locale::classic());
  c << "edition-admission-v1\n" << static_cast<unsigned>(p.operation) << '\n'
    << p.topology_epoch << '\n' << p.current_nodes.size() << '\n';
  for (const auto& n : p.current_nodes) {
    c << n.identity.size() << ':' << n.identity << ':'
      << static_cast<unsigned>(n.role) << '\n';
  }
  c << p.target_identity.size() << ':' << p.target_identity << ':'
    << static_cast<unsigned>(p.target_role) << '\n'
    << p.replaced_identity.size() << ':' << p.replaced_identity << ':'
    << (p.replaced_identity_fenced ? 1 : 0) << '\n';
  return sha256_prefixed(c.str());
}

std::string plan_id(std::string_view kind, std::uint64_t revision,
                    std::string_view admission, std::string_view token) {
  std::ostringstream m;
  m.imbue(std::locale::classic());
  m << "HarnessFS Community " << kind << " plan v2\n"
    << revision << '\n' << admission << '\n' << token << '\n';
  return sha256_prefixed(m.str());
}

bool valid_state(const State& state) {
  if ((state.schema_version != 1 && state.schema_version != 2) ||
      state.revision == 0 || state.topology_epoch == 0 ||
      state.roster_generation == 0 || state.cluster_id.empty() ||
      state.cluster_id.size() > 128 || state.nodes.empty() ||
      state.nodes.size() > edition::kMaximumNodes ||
      state.node_incarnations.size() > edition::kMaximumNodes * 4 ||
      state.tokens.size() > 4096) {
    return false;
  }
  std::vector<std::string_view> identities;
  for (const auto& node : state.nodes) {
    const bool valid_role = node.role == edition::NodeRole::client ||
                            node.role == edition::NodeRole::metadata_witness ||
                            node.role == edition::NodeRole::storage;
    if (node.identity.empty() || node.identity.size() > 128 ||
        !valid_role ||
        std::find(identities.begin(), identities.end(), node.identity) !=
            identities.end()) {
      return false;
    }
    identities.emplace_back(node.identity);
  }
  std::vector<std::string_view> token_ids;
  for (const auto& token : state.tokens) {
    if (!token_text(token.id, 1, 64) ||
        !valid_sha256_prefixed(token.digest) ||
        (!token.psk_hex.empty() && !decode_psk_hex(token.psk_hex)) ||
        token.expires_at_unix_seconds == 0 ||
        std::find(token_ids.begin(), token_ids.end(), token.id) !=
            token_ids.end()) {
      return false;
    }
    if (token.migration.has_value() &&
        (!token_text(token.migration->migration_id, 1, 64) ||
         token.migration->roster_generation == 0 ||
         token.migration->node_incarnation == 0)) {
      return false;
    }
    token_ids.emplace_back(token.id);
  }
  return true;
}

std::string serialize(const State& state) {
  std::ostringstream output;
  output.imbue(std::locale::classic());
  output << "HFS_BOOTSTRAP_STATE_V2\n" << state.revision << ' '
         << state.topology_epoch << ' ' << state.roster_generation << ' '
         << static_cast<unsigned>(state.phase)
         << ' ' << std::quoted(state.cluster_id) << '\n'
         << state.nodes.size() << '\n';
  for (const auto& node : state.nodes) {
    output << static_cast<unsigned>(node.role) << ' '
           << std::quoted(node.identity) << '\n';
  }
  output << state.node_incarnations.size() << '\n';
  for (const auto& inc : state.node_incarnations) {
    output << std::quoted(inc.identity) << ' ' << inc.incarnation << '\n';
  }
  output << state.tokens.size() << '\n';
  for (const auto& token : state.tokens) {
    const std::string_view psk_out =
        (token.consumed || token.psk_hex.empty())
            ? std::string_view{}
            : std::string_view(token.psk_hex);
    output << std::quoted(token.id) << ' ' << std::quoted(token.digest) << ' '
           << std::quoted(psk_out) << ' ' << token.expires_at_unix_seconds
           << ' ' << token.consumed << ' '
           << (token.migration.has_value() ? 1 : 0);
    if (token.migration.has_value()) {
      output << ' ' << std::quoted(token.migration->migration_id) << ' '
             << token.migration->roster_generation << ' '
             << token.migration->node_incarnation << ' '
             << token.migration->non_voter_only;
    }
    output << '\n';
  }
  return output.str();
}

std::optional<State> deserialize(std::string_view bytes) {
  std::istringstream input{std::string(bytes)};
  input.imbue(std::locale::classic());
  std::string magic;
  State state;
  unsigned phase = 0;
  std::size_t node_count = 0;
  std::size_t token_count = 0;
  if (!(input >> magic) ||
      (magic != "HFS_BOOTSTRAP_STATE_V2" && magic != "HFS_BOOTSTRAP_STATE_V1")) {
    return std::nullopt;
  }
  const bool is_v2 = (magic == "HFS_BOOTSTRAP_STATE_V2");
  state.schema_version = is_v2 ? 2 : 1;
  if (!(input >> state.revision >> state.topology_epoch)) return std::nullopt;
  if (is_v2 && !(input >> state.roster_generation)) return std::nullopt;
  if (!(input >> phase >> std::quoted(state.cluster_id)) ||
      (phase != 1 && phase != 2) || !(input >> node_count) ||
      node_count > edition::kMaximumNodes) {
    return std::nullopt;
  }
  state.phase = static_cast<Phase>(phase);
  for (std::size_t index = 0; index != node_count; ++index) {
    unsigned role = 0;
    edition::Node node;
    if (!(input >> role >> std::quoted(node.identity)) || role < 1 || role > 3) {
      return std::nullopt;
    }
    node.role = static_cast<edition::NodeRole>(role);
    state.nodes.push_back(std::move(node));
  }
  if (is_v2) {
    std::size_t ic = 0;
    if (!(input >> ic) || ic > edition::kMaximumNodes * 4) return std::nullopt;
    for (std::size_t i = 0; i != ic; ++i) {
      NodeIncarnation inc;
      if (!(input >> std::quoted(inc.identity) >> inc.incarnation)) return std::nullopt;
      state.node_incarnations.push_back(std::move(inc));
    }
  }
  if (!(input >> token_count) || token_count > 4096) return std::nullopt;
  for (std::size_t index = 0; index != token_count; ++index) {
    TokenRecord token;
    if (!(input >> std::quoted(token.id) >> std::quoted(token.digest))) {
      return std::nullopt;
    }
    if (is_v2 && !(input >> std::quoted(token.psk_hex))) return std::nullopt;
    if (!(input >> token.expires_at_unix_seconds >> token.consumed)) {
      return std::nullopt;
    }
    if (is_v2) {
      int hm = 0;
      if (!(input >> hm) || (hm != 0 && hm != 1)) return std::nullopt;
      if (hm == 1) {
        MigrationGrantScope sc;
        if (!(input >> std::quoted(sc.migration_id) >> sc.roster_generation >>
              sc.node_incarnation >> sc.non_voter_only)) {
          return std::nullopt;
        }
        token.migration = std::move(sc);
      }
    }
    state.tokens.push_back(std::move(token));
  }
  input >> std::ws;
  return input.eof() && valid_state(state) ? std::optional{std::move(state)}
                                          : std::nullopt;
}

std::optional<State> load_from_dir(int dir_fd) {
  auto fd = platform::wal::openat_readonly_nofollow(dir_fd, "bootstrap.state");
  if (!fd) return std::nullopt;
  auto sz = platform::wal::regular_file_size(fd.value().get());
  if (!sz || sz.value() == 0 || sz.value() > 4 * 1024 * 1024) return std::nullopt;
  std::string bytes(static_cast<std::size_t>(sz.value()), '\0');
  auto rd = platform::wal::read_all(
      fd.value().get(), std::as_writable_bytes(std::span{bytes}));
  auto parsed = rd ? deserialize(bytes) : std::nullopt;
  platform::crypto::cleanse_memory(bytes.data(), bytes.size());
  return parsed;
}

bool write_to_dir(int dir_fd, const State& state) {
  auto bytes = serialize(state);
  const auto st = platform::wal::write_atomic_file(
      dir_fd, "bootstrap.state",
      std::as_bytes(std::span{bytes.data(), bytes.size()}), "bs");
  platform::crypto::cleanse_memory(bytes.data(), bytes.size());
  return st.ok();
}

std::uint32_t storage_count(const std::vector<edition::Node>& nodes) {
  return static_cast<std::uint32_t>(std::count_if(
      nodes.begin(), nodes.end(), [](const auto& node) {
        return node.role == edition::NodeRole::storage;
      }));
}

bool adds_or_refreshes_storage(const edition::Proposal& p) {
  return p.target_role == edition::NodeRole::storage &&
         (p.operation == edition::Operation::join ||
          p.operation == edition::Operation::rejoin ||
          p.operation == edition::Operation::replace ||
          p.operation == edition::Operation::role_conversion);
}

std::uint64_t current_incarnation(const State& s, std::string_view id) {
  for (const auto& e : s.node_incarnations) {
    if (e.identity == id) return e.incarnation;
  }
  return 0;
}

void set_incarnation(State& s, std::string_view id, std::uint64_t inc) {
  for (auto& e : s.node_incarnations) {
    if (e.identity == id) {
      e.incarnation = std::max(e.incarnation, inc);
      return;
    }
  }
  s.node_incarnations.push_back({std::string(id), inc});
}

void cleanse_and_revoke_token(TokenRecord& t) {
  t.consumed = true;
  if (!t.psk_hex.empty()) {
    platform::crypto::cleanse_memory(t.psk_hex.data(), t.psk_hex.size());
    t.psk_hex.clear();
  }
}

bool scrub_expired_in_state(State& s, std::uint64_t server_now) {
  if (server_now == 0) return false;
  bool changed = false;
  for (auto& t : s.tokens) {
    if (server_now >= t.expires_at_unix_seconds &&
        (!t.psk_hex.empty() || !t.consumed)) {
      cleanse_and_revoke_token(t);
      changed = true;
    }
  }
  return changed;
}

void revoke_all_migrations(State& s) {
  ++s.roster_generation;
  for (auto& t : s.tokens) {
    if (t.migration.has_value()) cleanse_and_revoke_token(t);
  }
}

void apply_roster(State& state, const edition::Proposal& proposal) {
  auto& nodes = state.nodes;
  const auto found = std::find_if(nodes.begin(), nodes.end(), [&](const auto& n) {
    return n.identity == proposal.target_identity;
  });
  switch (proposal.operation) {
    case edition::Operation::join:
      nodes.push_back({proposal.target_identity, proposal.target_role});
      set_incarnation(state, proposal.target_identity,
                      std::max<std::uint64_t>(
                          1, current_incarnation(state, proposal.target_identity)));
      break;
    case edition::Operation::rejoin:
      set_incarnation(state, proposal.target_identity,
                      current_incarnation(state, proposal.target_identity) + 1);
      break;
    case edition::Operation::replace: {
      const auto old =
          std::find_if(nodes.begin(), nodes.end(), [&](const auto& node) {
            return node.identity == proposal.replaced_identity;
          });
      if (old != nodes.end()) *old = {proposal.target_identity, proposal.target_role};
      set_incarnation(state, proposal.replaced_identity,
                      current_incarnation(state, proposal.replaced_identity) + 1);
      set_incarnation(state, proposal.target_identity, 1);
      revoke_all_migrations(state);
      break;
    }
    case edition::Operation::role_conversion:
      if (found != nodes.end()) found->role = proposal.target_role;
      revoke_all_migrations(state);
      break;
    case edition::Operation::remove:
      if (found != nodes.end()) nodes.erase(found);
      set_incarnation(state, proposal.target_identity,
                      current_incarnation(state, proposal.target_identity) + 1);
      revoke_all_migrations(state);
      break;
  }
}

}  // namespace

std::uint64_t system_unix_seconds() noexcept {
  const auto count = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
  return count > 0 ? static_cast<std::uint64_t>(count) : 0;
}

void scrub_expired_tokens(StateStore& store,
                          std::uint64_t server_now_unix_seconds) {
  if (server_now_unix_seconds == 0) return;
  auto current = store.load();
  if (!current || !scrub_expired_in_state(*current, server_now_unix_seconds)) return;
  ++current->revision;
  (void)store.compare_exchange(current->revision - 1, *current);
}

std::optional<platform::crypto::FixedSecret<32>> decode_psk_hex(
    std::string_view hex) {
  if (hex.size() != 64) return std::nullopt;
  std::array<platform::crypto::Byte, 32> raw{};
  for (std::size_t i = 0; i != 32; ++i) {
    unsigned byte = 0;
    const auto parsed = std::from_chars(hex.data() + i * 2,
                                        hex.data() + i * 2 + 2, byte, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != hex.data() + i * 2 + 2) {
      platform::crypto::cleanse_memory(raw.data(), raw.size());
      return std::nullopt;
    }
    raw[i] = static_cast<platform::crypto::Byte>(byte);
  }
  auto secret = platform::crypto::FixedSecret<32>::from_array(raw);
  platform::crypto::cleanse_memory(raw.data(), raw.size());
  return secret;
}

Result<TokenCredential> token_credential(std::string_view encoded) {
  const auto material = split_token(encoded);
  if (!material) {
    return fail<TokenCredential>(Errc::token_unknown,
                                 "malformed bootstrap token");
  }
  const std::string_view psk_sv(
      reinterpret_cast<const char*>(material->psk_secret.data()),
      material->psk_secret.size());
  auto psk = derive_tls_psk(material->id, psk_sv);
  if (!psk) {
    return fail<TokenCredential>(Errc::state_unavailable,
                                 "token key derivation failed");
  }
  return {TokenCredential{material->id, std::move(*psk)}, {}};
}

FileStateStore::FileStateStore(std::filesystem::path directory)
    : directory_(std::move(directory)) {}

std::optional<State> FileStateStore::load() const {
  auto dir = platform::wal::open_directory_nofollow(directory_, true);
  if (!dir) return std::nullopt;
  auto lock = platform::wal::FileLock::acquire(
      dir.value().get(), "bootstrap.lock",
      platform::wal::LockMode::exclusive_blocking);
  return lock ? load_from_dir(dir.value().get()) : std::nullopt;
}

bool FileStateStore::create(const State& initial) {
  if (!valid_state(initial)) return false;
  auto dir = platform::wal::open_directory_nofollow(directory_, true);
  if (!dir) return false;
  auto lock = platform::wal::FileLock::acquire(
      dir.value().get(), "bootstrap.lock",
      platform::wal::LockMode::exclusive_blocking);
  return lock &&
         !platform::wal::openat_readonly_nofollow(dir.value().get(), "bootstrap.state") &&
         write_to_dir(dir.value().get(), initial);
}

bool FileStateStore::compare_exchange(std::uint64_t expected_revision,
                                      const State& replacement) {
  if (!valid_state(replacement) ||
      replacement.revision != expected_revision + 1) {
    return false;
  }
  auto dir = platform::wal::open_directory_nofollow(directory_, false);
  if (!dir) return false;
  auto lock = platform::wal::FileLock::acquire(
      dir.value().get(), "bootstrap.lock",
      platform::wal::LockMode::exclusive_blocking);
  const auto current = lock ? load_from_dir(dir.value().get()) : std::nullopt;
  return current && current->revision == expected_revision &&
         current->cluster_id == replacement.cluster_id &&
         write_to_dir(dir.value().get(), replacement);
}

bool FileStateStore::erase_pending(std::uint64_t expected_revision,
                                   std::string_view cluster_id) {
  auto dir = platform::wal::open_directory_nofollow(directory_, false);
  if (!dir) return false;
  auto lock = platform::wal::FileLock::acquire(
      dir.value().get(), "bootstrap.lock",
      platform::wal::LockMode::exclusive_blocking);
  const auto current = lock ? load_from_dir(dir.value().get()) : std::nullopt;
  if (!current || current->revision != expected_revision ||
      current->cluster_id != cluster_id || current->phase != Phase::pending ||
      ::unlinkat(dir.value().get(), "bootstrap.state", 0) != 0) {
    return false;
  }
  return platform::wal::sync_dir(dir.value().get()).ok();
}

Service::Service(StateStore& store, const edition::DecisionEngine& decisions,
                 edition::MutationPort& mutations, ClockFn clock,
                 RollbackFn rollback) noexcept
    : store_(store),
      decisions_(decisions),
      mutations_(mutations),
      clock_(std::move(clock)),
      rollback_(std::move(rollback)) {}

Service::Service(StateStore& store, edition::MutationPort& mutations,
                 ClockFn clock, RollbackFn rollback) noexcept
    : store_(store),
      decisions_(owned_decisions_),
      mutations_(mutations),
      clock_(std::move(clock)),
      rollback_(std::move(rollback)) {}

std::uint64_t Service::now_unix_seconds() const {
  return clock_ ? clock_() : system_unix_seconds();
}

Error Service::initialize_pending(std::string cluster_id,
                                  std::string first_storage_identity) {
  if (!token_text(cluster_id, 1, 128) ||
      !token_text(first_storage_identity, 1, 128)) {
    return {Errc::invalid_request, "bounded cluster and node identities required"};
  }
  State state;
  state.cluster_id = std::move(cluster_id);
  state.node_incarnations.push_back({first_storage_identity, 1});
  state.nodes.push_back(
      {std::move(first_storage_identity), edition::NodeRole::storage});
  return store_.create(state)
             ? Error{}
             : Error{Errc::already_initialized,
                     "bootstrap state already exists or cannot be persisted"};
}

Result<IssuedToken> Service::issue_token(const TokenIssueRequest& request) {
  const std::uint64_t server_now = now_unix_seconds();
  const std::uint64_t ref_now =
      request.now_unix_seconds != 0 ? request.now_unix_seconds : server_now;
  if (!token_text(request.id, 1, 64) || !token_text(request.secret, 32, 128) ||
      (!request.psk_secret.empty() && !token_text(request.psk_secret, 32, 128)) ||
      ref_now == 0 || server_now == 0 ||
      request.expires_at_unix_seconds <= ref_now ||
      request.expires_at_unix_seconds <= server_now ||
      request.expires_at_unix_seconds - ref_now > kMaximumTokenLifetimeSeconds ||
      request.expires_at_unix_seconds - server_now > kMaximumTokenLifetimeSeconds) {
    return fail<IssuedToken>(Errc::invalid_request,
                             "token entropy or bounded lifetime is invalid");
  }
  const auto current = store_.load();
  if (!current) {
    return fail<IssuedToken>(Errc::state_unavailable,
                             "bootstrap state is unavailable");
  }
  if (std::any_of(current->tokens.begin(), current->tokens.end(),
                  [&](const auto& token) { return token.id == request.id; })) {
    return fail<IssuedToken>(Errc::invalid_request, "token id already exists");
  }
  std::optional<MigrationGrantScope> migration = request.migration;
  if (migration.has_value()) {
    if (!token_text(migration->migration_id, 1, 64) ||
        migration->node_incarnation == 0) {
      return fail<IssuedToken>(Errc::invalid_request, "invalid migration grant scope");
    }
    if (migration->roster_generation == 0) migration->roster_generation = current->roster_generation;
    else if (migration->roster_generation != current->roster_generation)
      return fail<IssuedToken>(Errc::stale_plan, "migration grant roster_generation mismatch");
    migration->non_voter_only = true;
  }
  const std::string_view psk_s = request.psk_secret.empty() ? request.secret : request.psk_secret;
  auto psk = derive_tls_psk(request.id, psk_s);
  const auto dig = digest(request.id, request.secret);
  if (!psk || !valid_sha256_prefixed(dig)) {
    return fail<IssuedToken>(Errc::state_unavailable, "token key derivation failed");
  }
  State replacement = *current;
  ++replacement.revision;
  scrub_expired_in_state(replacement, server_now);
  replacement.tokens.push_back(
      {request.id, dig, to_hex(psk->span()), request.expires_at_unix_seconds, false, migration});
  if (!store_.compare_exchange(current->revision, replacement)) {
    return fail<IssuedToken>(Errc::stale_plan,
                             "bootstrap state changed while issuing token");
  }
  std::string enc = request.psk_secret.empty()
                        ? ("hfsj_v1_" + request.id + "." + request.secret)
                        : ("hfsj_v2_" + request.id + "." + request.secret + "." + request.psk_secret);
  return {IssuedToken{std::move(enc), request.expires_at_unix_seconds}, {}};
}

Error Service::invalidate_migration_grants(std::string_view target_identity,
                                           bool bump_roster_generation) {
  for (int attempt = 0; attempt < 8; ++attempt) {
    const auto current = store_.load();
    if (!current) return {Errc::state_unavailable, "bootstrap state is unavailable"};
    State replacement = *current;
    ++replacement.revision;
    if (bump_roster_generation) ++replacement.roster_generation;
    if (!target_identity.empty()) {
      set_incarnation(replacement, target_identity,
                      current_incarnation(replacement, target_identity) + 1);
    }
    for (auto& token : replacement.tokens) {
      if (token.migration.has_value()) cleanse_and_revoke_token(token);
    }
    scrub_expired_in_state(replacement, now_unix_seconds());
    if (store_.compare_exchange(current->revision, replacement)) return {};
  }
  return {Errc::stale_plan, "bootstrap state changed during migration invalidation"};
}

Result<JoinPlan> Service::plan_join(const JoinRequest& request) const {
  if (request.operation == edition::Operation::remove) {
    return fail<JoinPlan>(Errc::invalid_request,
                          "the join service cannot remove members");
  }
  const auto current = store_.load();
  if (!current) {
    return fail<JoinPlan>(Errc::state_unavailable,
                          "bootstrap state is unavailable");
  }
  edition::Proposal proposal;
  proposal.operation = request.operation;
  proposal.current_nodes = current->nodes;
  proposal.target_identity = request.target_identity;
  proposal.target_role = request.target_role;
  proposal.replaced_identity = request.replaced_identity;
  proposal.replaced_identity_fenced = request.replaced_identity_fenced;
  proposal.topology_epoch = current->topology_epoch;
  JoinPlan plan;
  plan.expected_revision = current->revision;
  plan.request = request;
  plan.admission.proposal = proposal;
  plan.admission.decision = decisions_.decide(proposal);
  plan.admission.id = canonical_proposal_id(proposal);
  plan.phase_before = current->phase;
  plan.phase_after = current->phase;

  // The public edition boundary is evaluated before any token lookup. This
  // guarantees one stable fifth-node result and zero token or mutation side
  // effects through every transport.
  if (!plan.admission.decision.admitted()) {
    plan.id = plan_id("join", current->revision, plan.admission.id, "edition-deny");
    return {std::move(plan), {}};
  }
  const auto decoded = split_token(request.token);
  if (!decoded) {
    return fail<JoinPlan>(Errc::token_unknown, "malformed bootstrap token");
  }
  const auto token = std::find_if(
      current->tokens.begin(), current->tokens.end(), [&](const auto& record) {
        return record.id == decoded->id;
      });
  const std::string_view vsv(
      reinterpret_cast<const char*>(decoded->verify_secret.data()),
      decoded->verify_secret.size());
  if (token == current->tokens.end() ||
      !platform::crypto::constant_time_equal(token->digest, digest(decoded->id, vsv))) {
    return fail<JoinPlan>(Errc::token_unknown, "unknown bootstrap token");
  }
  const std::uint64_t server_now = now_unix_seconds();
  if (server_now == 0 || server_now >= token->expires_at_unix_seconds) {
    scrub_expired_tokens(store_, server_now);
    return fail<JoinPlan>(Errc::token_expired, "bootstrap token expired");
  }
  if (token->consumed) {
    return fail<JoinPlan>(Errc::token_consumed, "bootstrap token was consumed");
  }
  const std::string_view psv(
      reinterpret_cast<const char*>(decoded->psk_secret.data()),
      decoded->psk_secret.size());
  const auto cpsk = derive_tls_psk(decoded->id, psv);
  if (!cpsk || token->psk_hex.empty() ||
      !platform::crypto::constant_time_equal(token->psk_hex, to_hex(cpsk->span()))) {
    return fail<JoinPlan>(Errc::token_unknown, "bootstrap token key mismatch");
  }
  if (token->migration.has_value()) {
    if (!request.migration.has_value()) {
      return fail<JoinPlan>(Errc::invalid_request,
                            "migration token requires migration grant scope");
    }
    if (token->migration->non_voter_only &&
        request.target_role == edition::NodeRole::storage) {
      return fail<JoinPlan>(Errc::invalid_request,
                            "migration grant is restricted to non-voter roles");
    }
    if (token->migration->roster_generation != current->roster_generation ||
        current_incarnation(*current, request.target_identity) >=
            token->migration->node_incarnation) {
      return fail<JoinPlan>(Errc::token_consumed,
                            "migration grant invalidated by roster or incarnation");
    }
    if (request.migration->migration_id != token->migration->migration_id ||
        request.migration->roster_generation != token->migration->roster_generation ||
        request.migration->node_incarnation != token->migration->node_incarnation) {
      return fail<JoinPlan>(Errc::token_unknown, "migration grant scope mismatch");
    }
  } else if (request.migration.has_value()) {
    return fail<JoinPlan>(Errc::invalid_request,
                          "non-migration token cannot specify migration grant scope");
  }
  plan.token_id = token->id;
  State projected = *current;
  apply_roster(projected, proposal);
  if (storage_count(projected.nodes) >= edition::kCommunityMinimumStorageNodes) {
    plan.phase_after = Phase::serving;
  }
  plan.id = plan_id("join", current->revision, plan.admission.id, token->digest);
  return {std::move(plan), {}};
}

JoinResponse Service::apply_join(const JoinPlan& requested,
                                 std::string_view confirmation,
                                 const edition::SafetyProof& safety) {
  JoinResponse response;
  auto current_plan = plan_join(requested.request);
  if (!current_plan) {
    response.error = current_plan.error;
    return response;
  }
  response.plan = current_plan.value;
  if (requested.schema_version != 1 || requested.id != current_plan.value->id ||
      confirmation != current_plan.value->id ||
      requested.expected_revision != current_plan.value->expected_revision) {
    response.error = {Errc::stale_plan, "confirmation does not bind current state"};
    return response;
  }
  if (!current_plan.value->admission.decision.admitted()) {
    response.apply.decision = current_plan.value->admission.decision;
    return response;
  }
  if (!safety_proof_complete(safety)) {
    response.error = {Errc::mutation_failed,
                      "host safety proof is incomplete"};
    return response;
  }
  if (!mutations_.raft_quorum_available(
          current_plan.value->admission.proposal.topology_epoch)) {
    response.error = {Errc::mutation_failed,
                      "Raft quorum is required before admission mutation"};
    return response;
  }
  auto state = store_.load();
  if (!state || state->revision != requested.expected_revision) {
    response.error = {Errc::stale_plan, "bootstrap state changed before apply"};
    return response;
  }
  const auto token = std::find_if(state->tokens.begin(), state->tokens.end(),
                                  [&](const auto& record) {
                                    return record.id == requested.token_id;
                                  });
  if (token == state->tokens.end() || token->consumed) {
    response.error = {Errc::token_consumed, "bootstrap token was consumed"};
    return response;
  }
  cleanse_and_revoke_token(*token);
  scrub_expired_in_state(*state, now_unix_seconds());
  const auto reserved_revision = ++state->revision;
  if (!store_.compare_exchange(requested.expected_revision, *state)) {
    response.error = {Errc::stale_plan, "token reservation lost a race"};
    return response;
  }
  response.token_consumed = true;
  response.apply.decision = current_plan.value->admission.decision;
  const auto& proposal = current_plan.value->admission.proposal;
  auto fail_rb = [&](Errc code, std::string detail) -> JoinResponse {
    if (rollback_) rollback_();
    response.apply.membership_committed = false;
    response.apply.devices_formatted = false;
    response.apply.shard_placement_enabled = false;
    response.error = {code, std::move(detail)};
    return response;
  };
  if (!mutations_.commit_raft_membership(proposal)) {
    return fail_rb(Errc::mutation_failed, "Raft membership commit failed");
  }
  response.apply.membership_committed = true;
  if (adds_or_refreshes_storage(proposal)) {
    if (!mutations_.format_storage_devices(proposal)) {
      return fail_rb(Errc::mutation_failed, "storage device formatting failed");
    }
    response.apply.devices_formatted = true;
    if (!mutations_.enable_shard_placement(proposal)) {
      return fail_rb(Errc::mutation_failed, "shard placement activation failed");
    }
    response.apply.shard_placement_enabled = true;
  }
  const auto reserved = store_.load();
  if (!reserved || reserved->revision < reserved_revision) {
    return fail_rb(Errc::stale_plan,
                   "admission committed but state finalization requires recovery");
  }
  State completed = *reserved;
  const auto consumed = std::find_if(
      completed.tokens.begin(), completed.tokens.end(), [&](const auto& record) {
        return record.id == requested.token_id && record.consumed;
      });
  if (consumed == completed.tokens.end()) {
    return fail_rb(Errc::stale_plan,
                   "reserved token disappeared before finalization");
  }
  apply_roster(completed, proposal);
  if (consumed->migration.has_value()) {
    set_incarnation(completed, proposal.target_identity,
                    consumed->migration->node_incarnation);
  }
  scrub_expired_in_state(completed, now_unix_seconds());
  completed.phase = requested.phase_after;
  ++completed.topology_epoch;
  ++completed.revision;
  if (!store_.compare_exchange(reserved->revision, completed)) {
    return fail_rb(Errc::stale_plan,
                   "admission committed but state finalization requires recovery");
  }
  response.apply.decision.plan_only = false;
  response.changed = true;
  return response;
}

Result<WipePlan> Service::plan_abandon() const {
  const auto state = store_.load();
  if (!state) {
    return fail<WipePlan>(Errc::state_unavailable,
                          "bootstrap state is unavailable");
  }
  if (state->phase != Phase::pending) {
    return fail<WipePlan>(Errc::not_pending,
                          "a SERVING cluster cannot use bootstrap cleanup");
  }
  WipePlan plan;
  plan.expected_revision = state->revision;
  plan.cluster_id = state->cluster_id;
  plan.id = plan_id("abandoned-bootstrap-wipe", state->revision,
                    state->cluster_id, "all-pending-state");
  return {std::move(plan), {}};
}

Error Service::apply_abandon(const WipePlan& requested,
                             std::string_view confirmation) {
  const auto current = plan_abandon();
  if (!current || requested.schema_version != 1 ||
      requested.id != current.value->id || confirmation != current.value->id ||
      requested.expected_revision != current.value->expected_revision ||
      requested.cluster_id != current.value->cluster_id) {
    return {Errc::stale_plan, "wipe confirmation does not bind pending state"};
  }
  return store_.erase_pending(requested.expected_revision,
                              requested.cluster_id)
             ? Error{}
             : Error{Errc::stale_plan,
                     "pending bootstrap changed before cleanup"};
}

DirectRpc::DirectRpc(Service& service) noexcept : service_(service) {}

JoinResponse DirectRpc::handle(const RpcRequest& request,
                               const edition::SafetyProof& host_safety) {
  const auto plan = service_.plan_join(request.join);
  if (!plan) {
    JoinResponse response;
    response.error = plan.error;
    return response;
  }
  if (request.mode == RpcMode::plan_only ||
      !plan.value->admission.decision.admitted()) {
    JoinResponse response;
    response.plan = plan.value;
    response.apply.decision = plan.value->admission.decision;
    return response;
  }
  return service_.apply_join(*plan.value, request.confirmation, host_safety);
}

std::string_view to_string(Phase phase) noexcept {
  return phase == Phase::serving ? "SERVING" : "PENDING";
}

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_request: return "invalid_request";
    case Errc::state_unavailable: return "state_unavailable";
    case Errc::already_initialized: return "already_initialized";
    case Errc::token_unknown: return "token_unknown";
    case Errc::token_expired: return "token_expired";
    case Errc::token_consumed: return "token_consumed";
    case Errc::stale_plan: return "stale_plan";
    case Errc::not_pending: return "not_pending";
    case Errc::mutation_failed: return "mutation_failed";
  }
  return "invalid_request";
}

bool safety_proof_complete(const edition::SafetyProof& proof) noexcept {
  return proof.mutual_tls_authenticated && proof.checksum_policy_preserved &&
         proof.fencing_current && proof.repair_reserve_preserved &&
         proof.backup_recovery_preserved && proof.plan_first_confirmation;
}

}  // namespace harnessfs::community::bootstrap
