#include <harnessfs/codec/codec.hpp>
#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/repair/reconstruction/reconstruction.hpp>
#include <harnessfs/repair/verify/verify.hpp>

#include "../../cpp/repair/reconstruction/test_support.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace codec = harnessfs::codec;
namespace manifest = harnessfs::manifest;
namespace reconstruction = harnessfs::repair::reconstruction;
namespace reconstruction_support =
    harnessfs::repair::reconstruction::test_support;
namespace verify = harnessfs::repair::verify;
namespace verify_support = harnessfs::repair::verify::test_support;

namespace {

constexpr std::size_t kVerificationBlockBytes = 16U * 1024U;
constexpr std::string_view kHeader =
    "case_id\tmatrix\tseed\tlogical_bytes\tcorrupt_shard\tblock_index\t"
    "byte_in_block\txor_mask\tmissing_shard\toriginal_blake3";

struct CorpusCase {
  std::string id;
  codec::MatrixId matrix{};
  std::string matrix_name;
  std::uint64_t seed{};
  std::size_t logical_bytes{};
  std::uint8_t corrupt_shard{};
  std::size_t block_index{};
  std::size_t byte_in_block{};
  std::uint8_t xor_mask{};
  std::optional<std::uint8_t> missing_shard;
  std::optional<manifest::Digest256> original_root;
};

class Generator {
 public:
  explicit Generator(std::uint64_t seed) : state_(seed) {}

  [[nodiscard]] std::uint64_t next() noexcept {
    state_ += 0x9e37'79b9'7f4a'7c15ULL;
    std::uint64_t value = state_;
    value = (value ^ (value >> 30U)) * 0xbf58'476d'1ce4'e5b9ULL;
    value = (value ^ (value >> 27U)) * 0x94d0'49bb'1331'11ebULL;
    return value ^ (value >> 31U);
  }

  [[nodiscard]] std::uint8_t byte() noexcept {
    return static_cast<std::uint8_t>(next() & 0xffU);
  }

 private:
  std::uint64_t state_;
};

std::vector<std::string_view> split_tabs(std::string_view line) {
  std::vector<std::string_view> fields;
  while (true) {
    const auto tab = line.find('\t');
    fields.push_back(line.substr(0, tab));
    if (tab == std::string_view::npos) return fields;
    line.remove_prefix(tab + 1U);
  }
}

std::uint64_t unsigned_value(std::string_view text, std::string_view field) {
  int base = 10;
  if (text.starts_with("0x") || text.starts_with("0X")) {
    text.remove_prefix(2);
    base = 16;
  }
  std::uint64_t value{};
  const auto result =
      std::from_chars(text.data(), text.data() + text.size(), value, base);
  if (text.empty() || result.ec != std::errc{} ||
      result.ptr != text.data() + text.size()) {
    throw std::runtime_error("invalid " + std::string(field));
  }
  return value;
}

std::uint8_t byte_value(std::string_view text, std::string_view field) {
  const auto value = unsigned_value(text, field);
  if (value > 0xffU) throw std::runtime_error("out-of-range " + std::string(field));
  return static_cast<std::uint8_t>(value);
}

codec::MatrixId matrix_value(std::string_view text) {
  if (text == "rep2_v1") return codec::MatrixId::rep2_v1;
  if (text == "rep3_v1") return codec::MatrixId::rep3_v1;
  if (text == "xor_2_1_v1") return codec::MatrixId::xor_2_1_v1;
  if (text == "xor_3_1_v1") return codec::MatrixId::xor_3_1_v1;
  if (text == "xor_4_1_v1") return codec::MatrixId::xor_4_1_v1;
  if (text == "pq_2_2_v1") return codec::MatrixId::pq_2_2_v1;
  if (text == "pq_3_2_v1") return codec::MatrixId::pq_3_2_v1;
  if (text == "pq_4_2_v1") return codec::MatrixId::pq_4_2_v1;
  throw std::runtime_error("unknown matrix");
}

std::optional<manifest::Digest256> digest_value(std::string_view text) {
  if (text == "-") return std::nullopt;
  if (text.size() != 64U) throw std::runtime_error("invalid original_blake3");
  manifest::Digest256 digest{};
  for (std::size_t index = 0; index != digest.size(); ++index) {
    const auto pair = text.substr(index * 2U, 2U);
    std::uint16_t byte{};
    const auto parsed =
        std::from_chars(pair.data(), pair.data() + pair.size(), byte, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != pair.data() + pair.size()) {
      throw std::runtime_error("invalid original_blake3");
    }
    digest[index] = static_cast<std::uint8_t>(byte);
  }
  return digest;
}

CorpusCase parse_case(std::string_view line) {
  const auto fields = split_tabs(line);
  if (fields.size() != 10U) throw std::runtime_error("wrong field count");
  CorpusCase item;
  item.id = fields[0];
  item.matrix = matrix_value(fields[1]);
  item.matrix_name = fields[1];
  item.seed = unsigned_value(fields[2], "seed");
  item.logical_bytes = unsigned_value(fields[3], "logical_bytes");
  item.corrupt_shard = byte_value(fields[4], "corrupt_shard");
  item.block_index = unsigned_value(fields[5], "block_index");
  item.byte_in_block = unsigned_value(fields[6], "byte_in_block");
  item.xor_mask = byte_value(fields[7], "xor_mask");
  if (fields[8] != "-") {
    item.missing_shard = byte_value(fields[8], "missing_shard");
  }
  item.original_root = digest_value(fields[9]);
  return item;
}

std::vector<CorpusCase> load_corpus() {
  std::ifstream input(HFS_C0051_CORPUS_PATH);
  if (!input) throw std::runtime_error("cannot open corruption corpus");
  std::vector<CorpusCase> result;
  std::set<std::string> ids;
  std::string line;
  bool saw_header = false;
  while (std::getline(input, line)) {
    if (line.empty() || line.starts_with('#')) continue;
    if (!saw_header) {
      if (line != kHeader) throw std::runtime_error("wrong corpus header");
      saw_header = true;
      continue;
    }
    auto item = parse_case(line);
    if (item.id.empty() || !ids.insert(item.id).second) {
      throw std::runtime_error("empty or duplicate case_id");
    }
    const auto geometry = codec::geometry(item.matrix).value();
    if (item.seed == 0 || item.logical_bytes == 0 ||
        item.logical_bytes > codec::kMaximumLogicalExtent ||
        item.corrupt_shard >= geometry.total_shards() ||
        item.block_index >
            std::numeric_limits<std::size_t>::max() /
                kVerificationBlockBytes ||
        item.byte_in_block >= kVerificationBlockBytes || item.xor_mask == 0 ||
        (item.missing_shard &&
         (*item.missing_shard >= geometry.total_shards() ||
          *item.missing_shard == item.corrupt_shard)) ||
        1U + (item.missing_shard ? 1U : 0U) > geometry.parity_shards) {
      throw std::runtime_error("invalid corpus case " + item.id);
    }
    if (!item.original_root) {
      throw std::runtime_error("missing original_blake3 for " + item.id);
    }
    result.push_back(std::move(item));
  }
  if (!saw_header || result.empty()) {
    throw std::runtime_error("empty corruption corpus");
  }
  return result;
}

std::vector<std::uint8_t> payload_for(const CorpusCase& item) {
  Generator generator(item.seed);
  std::vector<std::uint8_t> payload(item.logical_bytes);
  for (auto& byte : payload) byte = generator.byte();
  return payload;
}

std::string digest_hex(const manifest::Digest256& digest) {
  std::ostringstream output;
  output << std::hex << std::setfill('0');
  for (const auto byte : digest) output << std::setw(2) << unsigned{byte};
  return output.str();
}

bool check(bool condition, const CorpusCase& item,
           std::string_view assertion) {
  if (!condition) {
    std::cerr << item.id << ": failed: " << assertion << '\n';
  }
  return condition;
}

#define REQUIRE(item, expression)                         \
  do {                                                    \
    if (!check(static_cast<bool>(expression), item,       \
               #expression)) {                           \
      return false;                                       \
    }                                                     \
  } while (false)

bool run_case(const CorpusCase& item, std::size_t ordinal) {
  const auto logical = payload_for(item);
  const auto text = std::string_view(
      reinterpret_cast<const char*>(logical.data()), logical.size());
  auto fixture = verify_support::fixture(
      item.matrix, static_cast<std::uint8_t>(32U + ordinal), text);
  REQUIRE(item, fixture.logical == logical);
  REQUIRE(item, !fixture.stripe.shards.empty());
  const auto original_root = manifest::blake3_256(logical);
  REQUIRE(item, *item.original_root == original_root);

  const auto offset = item.block_index * kVerificationBlockBytes +
                      item.byte_in_block;
  REQUIRE(item, offset < fixture.candidates[item.corrupt_shard]->payload.size());
  fixture.candidates[item.corrupt_shard]->payload[offset] ^= item.xor_mask;
  if (item.missing_shard) fixture.candidates[*item.missing_shard].reset();

  const auto verification =
      verify::verify_record(fixture.expected, fixture.candidates);
  REQUIRE(item, verification);
  REQUIRE(item, verification.content_root_verified);
  REQUIRE(item,
          verification.candidates[item.corrupt_shard].reason ==
              verify::CandidateRejectReason::checksum_mismatch);
  if (item.missing_shard) {
    REQUIRE(item,
            verification.candidates[*item.missing_shard].reason ==
                verify::CandidateRejectReason::missing);
  }
  REQUIRE(item,
          std::none_of(verification.sources.begin(),
                       verification.sources.end(), [&](const auto& source) {
                         return source.shard_index == item.corrupt_shard;
                       }));

  std::vector<std::optional<codec::Shard>> read_sources(
      fixture.stripe.shards.size());
  for (const auto& source : verification.sources) {
    read_sources[source.shard_index] =
        fixture.candidates[source.shard_index]->payload;
  }
  const auto verified_read =
      codec::decode(item.matrix, logical.size(), read_sources);
  REQUIRE(item, verified_read);
  REQUIRE(item, verified_read.value() == logical);
  REQUIRE(item,
          manifest::blake3_256(verified_read.value()) == original_root);

  const auto selected = verify::select_repair_sources(
      fixture.expected, fixture.candidates, item.corrupt_shard);
  REQUIRE(item, selected);
  REQUIRE(item, selected.source_checksums_verified);
  REQUIRE(item, selected.content_root_verified);
  REQUIRE(item,
          selected.repaired_payload ==
              fixture.stripe.shards[item.corrupt_shard]);

  reconstruction::RepairTask task;
  task.operation_id = 50'000U + ordinal;
  task.expected = fixture.expected;
  task.candidates = fixture.candidates;
  task.repair_shard = item.corrupt_shard;
  task.target.storage_node_uuid = verify_support::uuid(240);
  task.target.device_uuid = verify_support::uuid(241);
  task.target.layout_epoch = fixture.expected.layout_epoch + 1U;
  task.target.eligible = true;
  REQUIRE(item,
          std::none_of(task.expected.shards.begin(),
                       task.expected.shards.end(), [&](const auto& shard) {
                         return shard.storage_node_uuid ==
                                    task.target.storage_node_uuid ||
                                shard.device_uuid == task.target.device_uuid;
                       }));

  reconstruction::MemoryJournal journal;
  reconstruction_support::IdempotentShardStore store;
  reconstruction_support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator);
  auto reconstructed =
      executor.advance(task, reconstruction_support::unlimited_grant());
  REQUIRE(item, reconstructed);
  REQUIRE(item,
          reconstructed.value().phase == reconstruction::Phase::reconstructed);
  auto sealed = executor.advance(task, reconstruction_support::unlimited_grant());
  REQUIRE(item, sealed);
  REQUIRE(item, sealed.value().phase == reconstruction::Phase::sealed);
  auto committed =
      executor.advance(task, reconstruction_support::unlimited_grant());
  REQUIRE(item, committed);
  REQUIRE(item,
          committed.value().outcome == reconstruction::Outcome::completed);
  REQUIRE(item, store.physical_mutations == 1U);
  REQUIRE(item, locator.logical_mutations == 1U);
  REQUIRE(item,
          store.payloads.at(task.operation_id) ==
              fixture.stripe.shards[item.corrupt_shard]);
  REQUIRE(item,
          store.receipts.at(task.operation_id).storage_node_uuid ==
              task.target.storage_node_uuid);

  std::vector<std::optional<codec::Shard>> repaired_sources(
      fixture.stripe.shards.size());
  for (const auto& source : selected.sources) {
    repaired_sources[source.shard_index] =
        fixture.candidates[source.shard_index]->payload;
  }
  repaired_sources[item.corrupt_shard] = store.payloads.at(task.operation_id);
  const auto repaired_read =
      codec::decode(item.matrix, logical.size(), repaired_sources);
  REQUIRE(item, repaired_read);
  REQUIRE(item, repaired_read.value() == logical);
  REQUIRE(item,
          manifest::blake3_256(repaired_read.value()) == original_root);

  std::cout << item.id << '\t' << item.matrix_name << '\t'
            << item.block_index << '\t' << unsigned{item.corrupt_shard} << '\t'
            << digest_hex(original_root) << '\n';
  return true;
}

}  // namespace

int main() {
  try {
    const auto corpus = load_corpus();
    std::set<codec::MatrixId> matrices;
    std::set<std::size_t> blocks;
    std::size_t passed = 0;
    for (std::size_t index = 0; index != corpus.size(); ++index) {
      matrices.insert(corpus[index].matrix);
      blocks.insert(corpus[index].block_index);
      if (run_case(corpus[index], index)) ++passed;
    }
    if (corpus.size() != 32U || matrices.size() != 8U || blocks.size() != 4U ||
        passed != corpus.size()) {
      std::cerr << "corpus coverage failed: cases=" << corpus.size()
                << " matrices=" << matrices.size()
                << " blocks=" << blocks.size() << " passed=" << passed
                << '\n';
      return 1;
    }
    std::cout << "HFS-C-0051 exact repair: ok; cases=" << passed
              << "; matrices=" << matrices.size()
              << "; verification_block_bytes=" << kVerificationBlockBytes
              << '\n';
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "corpus error: " << error.what() << '\n';
    return 2;
  }
}
