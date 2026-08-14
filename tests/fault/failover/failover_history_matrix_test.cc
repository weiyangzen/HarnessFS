#include <bit>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::uint64_t kFailoverReconnectDeadlineTicks = 8;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

enum class Side { Majority, Minority, Quorumless };
enum class Callback { Healthy, Lost };
enum class Delivery { Reply, LoseReply };

std::string_view name(Side side) {
  switch (side) {
    case Side::Majority:
      return "majority";
    case Side::Minority:
      return "minority";
    case Side::Quorumless:
      return "quorumless";
  }
  throw std::logic_error("invalid side");
}

std::string_view name(Callback callback) {
  return callback == Callback::Healthy ? "healthy" : "lost";
}

struct Topology {
  std::string_view name;
  std::uint64_t voters;
  std::uint64_t storage_voters;
  std::uint64_t quorum;
  bool one_voter_failure_is_advertised;
};

constexpr Topology kTwoOfTwo{"two-of-two", 2, 2, 2, false};
constexpr Topology kTwoStorageWitness{"two-storage-witness", 3, 2, 2, true};
constexpr Topology kThreeVoter{"three-voter", 3, 3, 2, true};

struct RequestKey {
  std::uint64_t client{};
  std::uint64_t sequence{};

  friend bool operator<(const RequestKey& left, const RequestKey& right) {
    return std::pair{left.client, left.sequence} <
           std::pair{right.client, right.sequence};
  }
};

struct CommittedResult {
  std::string request_id;
  std::uint64_t value{};
  std::uint64_t from_generation{};
  std::uint64_t to_generation{};
};

struct Attempt {
  std::string request_id;
  RequestKey key;
  std::uint64_t value{};
  std::uint64_t invoke{};
  std::uint64_t finish{};
  std::string_view outcome;
  Side side{};
  std::uint64_t credential_term{};
  Callback callback{};
  std::uint64_t from_generation{};
  std::uint64_t to_generation{};

  [[nodiscard]] std::string line() const {
    std::ostringstream output;
    output << "attempt"
           << " id=" << request_id << " client=" << key.client
           << " sequence=" << key.sequence << " value=" << value
           << " invoke=" << invoke << " finish=" << finish
           << " outcome=" << outcome << " side=" << name(side)
           << " credential-term=" << credential_term
           << " callback=" << name(callback)
           << " from=" << from_generation << " to=" << to_generation;
    return output.str();
  }
};

class RegisterModel {
 public:
  explicit RegisterModel(std::uint64_t term) : term_(term) {}

  void elect(std::uint64_t term) {
    REQUIRE(term > term_);
    term_ = term;
  }

  [[nodiscard]] std::uint64_t term() const { return term_; }
  [[nodiscard]] std::uint64_t generation() const { return generation_; }
  [[nodiscard]] std::uint64_t value() const { return value_; }

  Attempt attempt(std::string request_id, RequestKey key, std::uint64_t value,
                  std::uint64_t invoke, std::uint64_t finish, Side side,
                  std::uint64_t credential_term, Callback callback,
                  Delivery delivery = Delivery::Reply) {
    REQUIRE(invoke < finish);
    const std::uint64_t before = generation_;
    std::string_view outcome;

    if (side == Side::Quorumless) {
      outcome = "refused-stopped";
    } else if (side == Side::Minority) {
      outcome = "refused-minority";
    } else if (const auto found = dedup_.find(key); found != dedup_.end()) {
      REQUIRE(found->second.request_id == request_id);
      REQUIRE(found->second.value == value);
      return {std::move(request_id), key, value, invoke, finish,
              "deduplicated", side, credential_term, callback,
              found->second.from_generation, found->second.to_generation};
    } else if (callback == Callback::Lost) {
      outcome = "refused-callback";
    } else if (credential_term != term_) {
      outcome = "refused-stale";
    } else {
      REQUIRE(generation_ != UINT64_MAX);
      ++generation_;
      value_ = value;
      CommittedResult result{request_id, value, before, generation_};
      dedup_.emplace(key, std::move(result));
      outcome = delivery == Delivery::LoseReply ? "reply-lost" : "committed";
    }

    return {std::move(request_id), key, value, invoke, finish, outcome, side,
            credential_term, callback, before, generation_};
  }

 private:
  std::uint64_t term_{};
  std::uint64_t generation_{};
  std::uint64_t value_{};
  std::map<RequestKey, CommittedResult> dedup_;
};

struct History {
  std::string filename;
  std::string bytes;
};

class HistoryBuilder {
 public:
  HistoryBuilder(const Topology& topology, std::size_t failed_index,
                 std::uint64_t case_number)
      : topology_(topology),
        failed_index_(failed_index),
        case_number_(case_number),
        full_mask_((std::uint64_t{1} << topology.voters) - 1),
        failure_mask_(std::uint64_t{1} << failed_index),
        survivor_mask_(full_mask_ ^ failure_mask_),
        model_(1) {
    REQUIRE(failed_index < topology.voters);
    REQUIRE(std::popcount(failure_mask_) == 1);
  }

  [[nodiscard]] History build() {
    const std::uint64_t client = 1000 + case_number_ * 10;
    const std::uint64_t concurrent_client = client + 1;
    const std::uint64_t stale_client = client + 2;
    const std::uint64_t minority_client = client + 3;
    const std::uint64_t value_base = case_number_ * 100;

    add(model_.attempt(id("base"), {client, 1}, value_base + 11, 1, 2,
                       Side::Majority, 1, Callback::Healthy));
    add(model_.attempt(id("lost"), {client, 2}, value_base + 22, 3, 4,
                       Side::Majority, 1, Callback::Healthy,
                       Delivery::LoseReply));
    event("partition", 5, "reachable-mask", survivor_mask_);
    if (!topology_.one_voter_failure_is_advertised) {
      event("status-stopped", 5, "reachable-mask", survivor_mask_);
    }
    event("callback-loss", 6, "client", client, "side",
          topology_.one_voter_failure_is_advertised ? "minority"
                                                    : "quorumless");
    cache_attempt(client, 7,
                  topology_.one_voter_failure_is_advertised
                      ? Side::Minority
                      : Side::Quorumless,
                  1, Callback::Lost, "denied-callback");

    if (topology_.one_voter_failure_is_advertised) {
      quorum_available_at_ = 5;
      leader_ready_at_ = 9;
      reconnected_at_ = 11;
      add(model_.attempt(id("minority"), {minority_client, 1},
                         value_base + 33, 7, 8, Side::Minority, 1,
                         Callback::Healthy));
      event("election", leader_ready_at_, "term", 2);
      model_.elect(2);
      add(model_.attempt(id("callback"), {client, 3}, value_base + 44,
                         9, 10, Side::Majority, 2, Callback::Lost));
    } else {
      quorum_available_at_ = 12;
      leader_ready_at_ = 15;
      reconnected_at_ = 18;
      add(model_.attempt(id("stopped"), {minority_client, 1},
                         value_base + 33, 7, 8, Side::Quorumless, 1,
                         Callback::Lost));
      event("quorum-restored", quorum_available_at_, "reachable-mask",
            full_mask_);
      event("election", leader_ready_at_, "term", 2);
      model_.elect(2);
      add(model_.attempt(id("callback"), {client, 3}, value_base + 44,
                         16, 17, Side::Majority, 2, Callback::Lost));
    }

    add(model_.attempt(id("stale"), {stale_client, 1}, value_base + 55,
                       leader_ready_at_, leader_ready_at_ + 1, Side::Majority,
                       1, Callback::Healthy));
    event("reconnect", reconnected_at_, "client", client, "term", 2);
    add(model_.attempt(id("lost"), {client, 2}, value_base + 22,
                       reconnected_at_ + 1, reconnected_at_ + 2,
                       Side::Majority, 1, Callback::Healthy));
    if (topology_.one_voter_failure_is_advertised) {
      add(model_.attempt(id("minority-post-recovery"),
                         {minority_client, 2}, value_base + 88,
                         reconnected_at_ + 1, reconnected_at_ + 2,
                         Side::Minority, 2, Callback::Healthy));
    }

    const std::uint64_t concurrent_start = reconnected_at_ + 3;
    add(model_.attempt(id("concurrent-a"), {client, 3}, value_base + 66,
                       concurrent_start, concurrent_start + 4, Side::Majority,
                       2, Callback::Healthy));
    add(model_.attempt(id("concurrent-b"), {concurrent_client, 1},
                       value_base + 77, concurrent_start + 1,
                       concurrent_start + 3, Side::Majority, 2,
                       Callback::Healthy));

    REQUIRE(reconnected_at_ >= quorum_available_at_);
    REQUIRE(reconnected_at_ - quorum_available_at_ <=
            kFailoverReconnectDeadlineTicks);
    REQUIRE(model_.generation() == 4);
    REQUIRE(attempts_.size() ==
            (topology_.one_voter_failure_is_advertised ? 9 : 8));

    std::ostringstream output;
    output << "HFS_FAILOVER_HISTORY_V1\n";
    meta(output, "case", case_name());
    meta(output, "topology", topology_.name);
    meta(output, "voters", topology_.voters);
    meta(output, "storage-voters", topology_.storage_voters);
    meta(output, "independent-voter-domains", topology_.voters);
    meta(output, "quorum", topology_.quorum);
    meta(output, "failure-mask", failure_mask_);
    meta(output, "advertised-majority",
         topology_.one_voter_failure_is_advertised ? "true" : "false");
    meta(output, "outage-status",
         topology_.one_voter_failure_is_advertised ? "electing" : "stopped");
    meta(output, "deadline-ticks", kFailoverReconnectDeadlineTicks);
    meta(output, "quorum-available-at", quorum_available_at_);
    meta(output, "leader-ready-at", leader_ready_at_);
    meta(output, "reconnected-at", reconnected_at_);
    meta(output, "final-generation", model_.generation());
    meta(output, "final-value", model_.value());
    for (const auto& line : records_) output << line << '\n';

    const std::string base = std::string(topology_.name) + "-fail-voter-" +
                             std::to_string(failed_index_ + 1);
    return {base + ".history", std::move(output).str()};
  }

 private:
  [[nodiscard]] std::string id(std::string_view suffix) const {
    return "case-" + std::to_string(case_number_) + "-" +
           std::string(suffix);
  }

  [[nodiscard]] std::string case_name() const {
    return std::string(topology_.name) + "-fail-voter-" +
           std::to_string(failed_index_ + 1);
  }

  void add(Attempt attempt) {
    if (attempt.outcome.starts_with("refused-")) {
      REQUIRE(attempt.from_generation == attempt.to_generation);
    }
    if (attempt.side != Side::Majority) {
      REQUIRE(attempt.outcome.starts_with("refused-"));
    }
    records_.push_back(attempt.line());
    attempts_.push_back(std::move(attempt));
  }

  void cache_attempt(std::uint64_t client, std::uint64_t at, Side side,
                     std::uint64_t credential_term, Callback callback,
                     std::string_view outcome) {
    std::ostringstream output;
    output << "cache client=" << client << " at=" << at
           << " kind=write side=" << name(side)
           << " credential-term=" << credential_term
           << " callback=" << name(callback) << " outcome=" << outcome
           << " generation=" << model_.generation();
    records_.push_back(std::move(output).str());
  }

  template <class Value>
  void event(std::string_view kind, std::uint64_t at,
             std::string_view key, const Value& value) {
    std::ostringstream output;
    output << "event kind=" << kind << " at=" << at << ' ' << key << '='
           << value;
    records_.push_back(std::move(output).str());
  }

  template <class First, class Second>
  void event(std::string_view kind, std::uint64_t at,
             std::string_view first_key, const First& first,
             std::string_view second_key, const Second& second) {
    std::ostringstream output;
    output << "event kind=" << kind << " at=" << at << ' ' << first_key
           << '=' << first << ' ' << second_key << '=' << second;
    records_.push_back(std::move(output).str());
  }

  template <class Value>
  static void meta(std::ostringstream& output, std::string_view key,
                   const Value& value) {
    output << "meta " << key << '=' << value << '\n';
  }

  const Topology& topology_;
  std::size_t failed_index_{};
  std::uint64_t case_number_{};
  std::uint64_t full_mask_{};
  std::uint64_t failure_mask_{};
  std::uint64_t survivor_mask_{};
  RegisterModel model_;
  std::uint64_t quorum_available_at_{};
  std::uint64_t leader_ready_at_{};
  std::uint64_t reconnected_at_{};
  std::vector<std::string> records_;
  std::vector<Attempt> attempts_;
};

std::vector<History> build_corpus() {
  std::vector<History> histories;
  std::uint64_t case_number = 1;
  for (const Topology* topology :
       {&kTwoOfTwo, &kTwoStorageWitness, &kThreeVoter}) {
    for (std::size_t failed = 0; failed < topology->voters; ++failed) {
      histories.push_back(
          HistoryBuilder(*topology, failed, case_number++).build());
    }
  }
  REQUIRE(histories.size() == 8);
  return histories;
}

void self_check(const std::vector<History>& histories) {
  std::map<std::string_view, std::size_t> topologies;
  for (const auto& history : histories) {
    REQUIRE(!history.bytes.empty());
    REQUIRE(history.bytes.starts_with("HFS_FAILOVER_HISTORY_V1\n"));
    REQUIRE(history.bytes.find("outcome=reply-lost") != std::string::npos);
    REQUIRE(history.bytes.find("outcome=deduplicated") != std::string::npos);
    REQUIRE(history.bytes.find("outcome=refused-callback") !=
            std::string::npos);
    REQUIRE(history.bytes.find("outcome=refused-stale") != std::string::npos);
    REQUIRE(history.bytes.find("kind=write") != std::string::npos);
    for (std::string_view topology :
         {"two-of-two", "two-storage-witness", "three-voter"}) {
      if (history.bytes.find("meta topology=" + std::string(topology) + "\n") !=
          std::string::npos) {
        ++topologies[topology];
      }
    }
  }
  REQUIRE(topologies["two-of-two"] == 2);
  REQUIRE(topologies["two-storage-witness"] == 3);
  REQUIRE(topologies["three-voter"] == 3);
}

void write_corpus(const std::filesystem::path& directory,
                  const std::vector<History>& histories) {
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error) {
    throw std::runtime_error("create history directory: " + error.message());
  }
  for (const auto& history : histories) {
    const auto path = directory / history.filename;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output || !(output << history.bytes) || !output.flush()) {
      throw std::runtime_error("write history: " + path.string());
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::optional<std::filesystem::path> output_directory;
    if (argc == 3 && std::string_view(argv[1]) == "--output-dir") {
      output_directory = argv[2];
    } else if (argc != 1) {
      std::cerr << "usage: " << argv[0] << " [--output-dir PATH]\n";
      return 2;
    }

    const auto histories = build_corpus();
    self_check(histories);
    if (output_directory) write_corpus(*output_directory, histories);
    std::cout << "modeled 8 deterministic Community failover histories\n";
    return 0;
  } catch (const std::exception& exception) {
    std::cerr << "failover history matrix: " << exception.what() << '\n';
    return 1;
  }
}
