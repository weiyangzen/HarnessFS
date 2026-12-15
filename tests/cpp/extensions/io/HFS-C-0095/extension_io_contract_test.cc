#include <harnessfs/extensions/io/dispatcher.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs::extensions::io;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Bytes bytes(std::string_view value) {
  return Bytes(value.begin(), value.end());
}

class FakeRuntime final : public Runtime {
 public:
  std::uint64_t now{100};
  bool is_cancelled{};

  [[nodiscard]] std::uint64_t now_ns() const noexcept override { return now; }
  [[nodiscard]] bool cancelled(std::uint64_t token,
                               std::uint64_t generation) const noexcept override {
    return is_cancelled && token == 7 && generation == 9;
  }
};

Contract contract(std::size_t logical_length) {
  Contract value;
  value.operation_id = 41;
  value.logical_length = logical_length;
  value.payload_checksum.fill(0x31);
  value.receipt_digest.fill(0x72);
  value.deadline_ns = 1'100;
  value.timeout_ns = 1'000;
  value.cancellation_token = 7;
  value.cancellation_generation = 9;
  value.allocation_limit_bytes = 1'024;
  value.physical_io_limit_bytes = 64;
  value.amplification_limit_ppm = 8'000'000;
  value.retry_limit = 2;
  return value;
}

Operation operation(Hook hook, const Bytes& payload) {
  Operation result;
  result.hook = hook;
  result.contract = contract(payload.size());
  result.inputs.push_back(payload);
  if (hook == Hook::buffer || hook == Hook::verified_read) {
    result.output_capacities.push_back(payload.size());
  } else if (hook == Hook::ec_operation) {
    result.output_capacities = {payload.size(), payload.size(), payload.size()};
    result.ec = {EcMode::encode, 0x01030201U, 2, 1, 0};
  }
  return result;
}

enum class CallbackMode {
  normal,
  unavailable,
  failed,
  panicked_status,
  corrupt_contract,
  excessive_physical,
  excessive_advice,
  excessive_output,
  late,
  cancel,
};

struct CallbackContext {
  CallbackMode mode{CallbackMode::normal};
  FakeRuntime* runtime{};
  unsigned calls{};
  hfs_io_request_v1 last_request{};
};

extern "C" std::int32_t extension_hook(
    void* opaque, const hfs_io_request_v1* request,
    hfs_io_response_v1* response) {
  auto& context = *static_cast<CallbackContext*>(opaque);
  ++context.calls;
  context.last_request = *request;
  if (context.mode == CallbackMode::unavailable) {
    return HFS_IO_EXTENSION_CALL_UNAVAILABLE;
  }
  if (context.mode == CallbackMode::failed) {
    return HFS_IO_EXTENSION_CALL_FAILED;
  }
  if (context.mode == CallbackMode::panicked_status) {
    return HFS_IO_EXTENSION_CALL_PANICKED;
  }
  if (context.mode == CallbackMode::late) context.runtime->now = 1'100;
  if (context.mode == CallbackMode::cancel) context.runtime->is_cancelled = true;

  response->outcome = HFS_IO_EXTENSION_CANDIDATE;
  response->input_bytes_consumed = 0;
  for (std::uint32_t index = 0; index != request->input_count; ++index) {
    response->input_bytes_consumed += request->inputs[index].length;
  }
  response->output_count = request->output_count;
  for (std::uint32_t index = 0; index != request->output_count; ++index) {
    const auto length =
        context.mode == CallbackMode::excessive_output
            ? request->outputs[index].capacity
            : std::min(request->outputs[index].capacity,
                       request->contract.logical_length);
    response->output_lengths[index] = length;
    response->allocated_bytes += request->outputs[index].capacity;
    for (std::uint64_t offset = 0; offset != length; ++offset) {
      request->outputs[index].data[offset] =
          context.mode == CallbackMode::corrupt_contract
              ? static_cast<std::uint8_t>('X')
              : request->inputs[0].data[(offset + index) %
                                        request->inputs[0].length];
    }
  }
  response->physical_io_bytes = request->contract.logical_length;
  if (context.mode == CallbackMode::corrupt_contract) {
    ++response->contract.retry_limit;
  }
  if (context.mode == CallbackMode::excessive_physical) {
    response->physical_io_bytes = request->contract.physical_io_limit_bytes + 1;
  }
  if (context.mode == CallbackMode::excessive_advice) {
    response->advice[0] = kMaximumAdvice + 1;
  }
  return HFS_IO_EXTENSION_CALL_OK;
}

hfs_io_extension_v1 descriptor(CallbackContext* context,
                               hfs_io_hook_v1_fn function = extension_hook) {
  hfs_io_extension_v1 result{};
  result.struct_size = HFS_IO_EXTENSION_V1_SIZE;
  result.abi_version = HFS_IO_EXTENSION_ABI_V1;
  result.context = context;
  result.submission = function;
  result.buffer = function;
  result.verified_read = function;
  result.ec_operation = function;
  return result;
}

ExtensionCandidate trusted(const hfs_io_extension_v1& extension) {
  return {&extension, ExtensionTrust::trusted};
}

class RecordingCommunity final : public CommunityAuthority {
 public:
  explicit RecordingCommunity(Bytes fallback) : fallback_(std::move(fallback)) {}

  PrepareResult prepare(const Operation& request,
                        const CandidateOutput* candidate) override {
    ++prepare_calls;
    saw_candidates.push_back(candidate != nullptr);
    if (candidate != nullptr && reject_candidate) {
      return {PrepareCode::candidate_rejected, {}};
    }
    PreparedOperation prepared;
    prepared.contract = request.contract;
    if (candidate != nullptr) {
      prepared.buffers = candidate->buffers;
      prepared.allocated_bytes = candidate->allocated_bytes;
      prepared.physical_io_bytes = candidate->physical_io_bytes;
    } else {
      switch (request.hook) {
        case Hook::submission: break;
        case Hook::buffer:
        case Hook::verified_read: prepared.buffers.push_back(fallback_); break;
        case Hook::ec_operation:
          if (request.ec.mode == EcMode::decode) {
            prepared.buffers.push_back(fallback_);
          } else {
            for (std::size_t index = 0;
                 index != request.output_capacities.size(); ++index) {
              prepared.buffers.push_back(fallback_);
            }
          }
          break;
      }
      for (const auto& output : prepared.buffers) {
        prepared.allocated_bytes += output.size();
      }
      prepared.physical_io_bytes = request.contract.logical_length;
    }
    prepared.proof = {true, true, true, true};
    if (malformed_prepare) ++prepared.contract.retry_limit;
    return {PrepareCode::ready, std::move(prepared)};
  }

  CommitResult commit(const Operation& request,
                      const PreparedOperation& prepared) override {
    ++commit_calls;
    CommitResult result;
    result.code = commit_code;
    result.contract = request.contract;
    result.allocated_bytes = prepared.allocated_bytes;
    result.physical_io_bytes = prepared.physical_io_bytes;
    result.published = publish || request.hook == Hook::submission;
    result.bytes_exposed = expose || request.hook == Hook::verified_read;
    return result;
  }

  Bytes fallback_;
  unsigned prepare_calls{};
  unsigned commit_calls{};
  std::vector<bool> saw_candidates;
  bool reject_candidate{};
  bool malformed_prepare{};
  bool publish{};
  bool expose{};
  CommitCode commit_code{CommitCode::success};
};

void every_hook_crosses_the_same_bounded_community_path() {
  const auto payload = bytes("data");
  FakeRuntime runtime;
  CallbackContext callback{CallbackMode::normal, &runtime};
  auto extension = descriptor(&callback);

  for (const auto hook : {Hook::submission, Hook::buffer,
                          Hook::verified_read, Hook::ec_operation}) {
    RecordingCommunity community(payload);
    const auto request = operation(hook, payload);
    const auto result =
        Dispatcher{}.dispatch(request, community, runtime, trusted(extension));
    REQUIRE(result);
    REQUIRE(result.extension == ExtensionDisposition::used);
    REQUIRE(!result.used_community_fallback);
    REQUIRE(community.prepare_calls == 1);
    REQUIRE(community.commit_calls == 1);
    REQUIRE(community.saw_candidates == std::vector<bool>{true});
    REQUIRE(result.contract == request.contract);
    REQUIRE(result.allocated_bytes <= request.contract.allocation_limit_bytes);
    REQUIRE(result.physical_io_bytes <=
            request.contract.physical_io_limit_bytes);
    REQUIRE(callback.last_request.contract.logical_length == payload.size());
    REQUIRE(callback.last_request.contract.retry_limit == 2);
    REQUIRE(callback.last_request.contract.cancellation_token == 7);
    REQUIRE(callback.last_request.contract.allocation_limit_bytes == 1'024);
    REQUIRE(callback.last_request.contract.amplification_limit_ppm ==
            8'000'000);
    if (hook == Hook::submission) REQUIRE(result.published);
    if (hook == Hook::verified_read) REQUIRE(result.bytes_exposed);
  }
  REQUIRE(callback.calls == 4);
}

void unavailable_invalid_mixed_and_unwinding_extensions_fall_back() {
  const auto payload = bytes("safe");
  const auto request = operation(Hook::buffer, payload);
  FakeRuntime runtime;

  RecordingCommunity absent(payload);
  auto result = Dispatcher{}.dispatch(request, absent, runtime);
  REQUIRE(result && result.used_community_fallback);
  REQUIRE(result.extension == ExtensionDisposition::absent);
  REQUIRE(result.buffers == std::vector<Bytes>{payload});

  CallbackContext callback{CallbackMode::normal, &runtime};
  auto extension = descriptor(&callback);
  RecordingCommunity untrusted(payload);
  result = Dispatcher{}.dispatch(
      request, untrusted, runtime,
      {&extension, ExtensionTrust::untrusted});
  REQUIRE(result && result.extension == ExtensionDisposition::untrusted);
  REQUIRE(callback.calls == 0);

  extension.abi_version++;
  RecordingCommunity mixed_descriptor(payload);
  result = Dispatcher{}.dispatch(request, mixed_descriptor, runtime,
                                 trusted(extension));
  REQUIRE(result && result.extension == ExtensionDisposition::incompatible);
  REQUIRE(callback.calls == 0);

  extension = descriptor(&callback);
  extension.struct_size = HFS_IO_EXTENSION_V1_SIZE + 32U;
  RecordingCommunity oversized_descriptor(payload);
  result = Dispatcher{}.dispatch(request, oversized_descriptor, runtime,
                                 trusted(extension));
  REQUIRE(result && result.extension == ExtensionDisposition::incompatible);
  REQUIRE(callback.calls == 0);

  extension = descriptor(&callback);
  callback.mode = CallbackMode::corrupt_contract;
  RecordingCommunity mixed_response(payload);
  result = Dispatcher{}.dispatch(request, mixed_response, runtime,
                                 trusted(extension));
  REQUIRE(result && result.extension == ExtensionDisposition::malformed);
  REQUIRE(result.used_community_fallback);
  REQUIRE(result.buffers == std::vector<Bytes>{payload});

  for (const auto mode : {CallbackMode::unavailable, CallbackMode::failed,
                          CallbackMode::panicked_status,
                          CallbackMode::excessive_physical,
                          CallbackMode::excessive_advice}) {
    callback.mode = mode;
    RecordingCommunity community(payload);
    result = Dispatcher{}.dispatch(request, community, runtime,
                                   trusted(extension));
    REQUIRE(result && result.used_community_fallback);
    REQUIRE(community.saw_candidates == std::vector<bool>{false});
  }

  callback.mode = CallbackMode::panicked_status;
  RecordingCommunity panicked(payload);
  result = Dispatcher{}.dispatch(request, panicked, runtime, trusted(extension));
  REQUIRE(result && result.extension == ExtensionDisposition::panicked);
  REQUIRE(result.used_community_fallback);
}

void community_rejects_candidate_before_fallback_and_commit() {
  const auto payload = bytes("bind");
  const auto request = operation(Hook::verified_read, payload);
  FakeRuntime runtime;
  CallbackContext callback{CallbackMode::normal, &runtime};
  auto extension = descriptor(&callback);
  RecordingCommunity community(payload);
  community.reject_candidate = true;

  const auto result =
      Dispatcher{}.dispatch(request, community, runtime, trusted(extension));
  REQUIRE(result);
  REQUIRE(result.extension == ExtensionDisposition::candidate_rejected);
  REQUIRE(result.used_community_fallback);
  REQUIRE(community.prepare_calls == 2);
  REQUIRE(community.commit_calls == 1);
  REQUIRE(community.saw_candidates == std::vector<bool>({true, false}));
  REQUIRE(result.buffers == std::vector<Bytes>{payload});
  REQUIRE(result.bytes_exposed);
}

void timeout_and_cancellation_stop_before_community_side_effects() {
  const auto payload = bytes("stop");
  const auto request = operation(Hook::buffer, payload);

  FakeRuntime late_runtime;
  CallbackContext late{CallbackMode::late, &late_runtime};
  auto extension = descriptor(&late);
  RecordingCommunity late_community(payload);
  auto result = Dispatcher{}.dispatch(request, late_community, late_runtime,
                                      trusted(extension));
  REQUIRE(result.code == DispatchCode::timed_out);
  REQUIRE(late_community.prepare_calls == 0);
  REQUIRE(late_community.commit_calls == 0);
  REQUIRE(result.buffers.empty() && !result.published && !result.bytes_exposed);

  FakeRuntime cancel_runtime;
  CallbackContext cancel{CallbackMode::cancel, &cancel_runtime};
  extension = descriptor(&cancel);
  RecordingCommunity cancel_community(payload);
  result = Dispatcher{}.dispatch(request, cancel_community, cancel_runtime,
                                 trusted(extension));
  REQUIRE(result.code == DispatchCode::cancelled);
  REQUIRE(cancel_community.prepare_calls == 0);
  REQUIRE(cancel_community.commit_calls == 0);

  auto already_cancelled = request;
  already_cancelled.contract.cancelled = true;
  RecordingCommunity pre_cancel(payload);
  result = Dispatcher{}.dispatch(already_cancelled, pre_cancel, cancel_runtime);
  REQUIRE(result.code == DispatchCode::cancelled);
  REQUIRE(pre_cancel.prepare_calls == 0);
}

void malformed_community_or_commit_results_fail_closed() {
  const auto payload = bytes("lock");
  const auto request = operation(Hook::buffer, payload);
  FakeRuntime runtime;

  RecordingCommunity malformed(payload);
  malformed.malformed_prepare = true;
  auto result = Dispatcher{}.dispatch(request, malformed, runtime);
  REQUIRE(result.code == DispatchCode::failed_closed);
  REQUIRE(malformed.commit_calls == 0);
  REQUIRE(result.buffers.empty());

  RecordingCommunity publication_bypass(payload);
  publication_bypass.publish = true;
  result = Dispatcher{}.dispatch(request, publication_bypass, runtime);
  REQUIRE(result.code == DispatchCode::failed_closed);
  REQUIRE(result.buffers.empty());

  RecordingCommunity retry(payload);
  retry.commit_code = CommitCode::retry;
  result = Dispatcher{}.dispatch(request, retry, runtime);
  REQUIRE(result.code == DispatchCode::retry);
  REQUIRE(result.buffers.empty());

  auto exhausted_request = request;
  exhausted_request.contract.retry_attempt =
      exhausted_request.contract.retry_limit;
  RecordingCommunity exhausted(payload);
  exhausted.commit_code = CommitCode::retry;
  result = Dispatcher{}.dispatch(exhausted_request, exhausted, runtime);
  REQUIRE(result.code == DispatchCode::failed_closed);
}

void request_and_resource_bounds_fail_before_any_hook() {
  const auto payload = bytes("edge");
  const auto base = operation(Hook::buffer, payload);
  FakeRuntime runtime;
  CallbackContext callback{CallbackMode::normal, &runtime};
  const auto extension = descriptor(&callback);

  std::vector<Operation> invalid;
  invalid.push_back(base);
  invalid.back().contract.logical_length++;
  invalid.push_back(base);
  invalid.back().contract.payload_checksum.fill(0);
  invalid.push_back(base);
  invalid.back().contract.receipt_digest.fill(0);
  invalid.push_back(base);
  invalid.back().contract.deadline_ns = runtime.now;
  invalid.push_back(base);
  invalid.back().contract.timeout_ns = kMaximumTimeoutNs + 1;
  invalid.push_back(base);
  invalid.back().contract.retry_attempt = 3;
  invalid.push_back(base);
  invalid.back().contract.allocation_limit_bytes = 2;
  invalid.push_back(base);
  invalid.back().contract.amplification_limit_ppm = 0;

  for (const auto& request : invalid) {
    RecordingCommunity community(payload);
    const auto result = Dispatcher{}.dispatch(request, community, runtime,
                                              trusted(extension));
    REQUIRE(result.code == DispatchCode::invalid_request);
    REQUIRE(community.prepare_calls == 0 && community.commit_calls == 0);
  }
  REQUIRE(callback.calls == 0);
}

void ec_decode_shape_is_bounded_too() {
  const auto payload = bytes("cold");
  Operation decode;
  decode.hook = Hook::ec_operation;
  decode.contract = contract(payload.size());
  decode.inputs = {payload, payload, payload};
  decode.output_capacities = {payload.size()};
  decode.ec = {EcMode::decode, 0x01030201U, 2, 1, 0b100};
  FakeRuntime runtime;
  CallbackContext callback{CallbackMode::normal, &runtime};
  auto extension = descriptor(&callback);
  RecordingCommunity community(payload);
  const auto result =
      Dispatcher{}.dispatch(decode, community, runtime, trusted(extension));
  REQUIRE(result);
  REQUIRE(result.buffers == std::vector<Bytes>{payload});
}

void ec_output_amplification_is_measured_not_merely_reported() {
  const auto payload = bytes("cold");
  auto encode = operation(Hook::ec_operation, payload);
  encode.output_capacities = {16, 16, 16};
  FakeRuntime runtime;
  CallbackContext callback{CallbackMode::excessive_output, &runtime};
  auto extension = descriptor(&callback);
  RecordingCommunity community(payload);
  const auto result =
      Dispatcher{}.dispatch(encode, community, runtime, trusted(extension));
  REQUIRE(result);
  REQUIRE(result.extension == ExtensionDisposition::malformed);
  REQUIRE(result.used_community_fallback);
  REQUIRE(result.buffers ==
          std::vector<Bytes>({payload, payload, payload}));
  REQUIRE(result.physical_io_bytes <= encode.contract.physical_io_limit_bytes);
}

}  // namespace

int main() {
  try {
    every_hook_crosses_the_same_bounded_community_path();
    unavailable_invalid_mixed_and_unwinding_extensions_fall_back();
    community_rejects_candidate_before_fallback_and_commit();
    timeout_and_cancellation_stop_before_community_side_effects();
    malformed_community_or_commit_results_fail_closed();
    request_and_resource_bounds_fail_before_any_hook();
    ec_decode_shape_is_bounded_too();
    ec_output_amplification_is_measured_not_merely_reported();
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
  return 0;
}
