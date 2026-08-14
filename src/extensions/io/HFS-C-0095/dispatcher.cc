#include <harnessfs/extensions/io/dispatcher.hpp>

#include <algorithm>
#include <chrono>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>

namespace harnessfs::extensions::io {
namespace {

static_assert(std::is_standard_layout_v<hfs_io_contract_v1>);
static_assert(std::is_standard_layout_v<hfs_io_request_v1>);
static_assert(std::is_standard_layout_v<hfs_io_response_v1>);
static_assert(std::is_standard_layout_v<hfs_io_extension_v1>);
static_assert(sizeof(std::uint32_t) == 4);
static_assert(sizeof(std::uint64_t) == 8);

template <class Range>
bool all_zero(const Range& bytes) noexcept {
  return std::all_of(std::begin(bytes), std::end(bytes),
                     [](auto value) { return value == 0; });
}

template <class Range, class Size>
std::optional<std::uint64_t> byte_sum(const Range& buffers,
                                      Size size) noexcept {
  std::uint64_t total = 0;
  for (const auto& buffer : buffers) {
    const auto value = static_cast<std::uint64_t>(size(buffer));
    if (value > std::numeric_limits<std::uint64_t>::max() - total) {
      return std::nullopt;
    }
    total += value;
  }
  return total;
}

bool known_hook(Hook hook) noexcept {
  switch (hook) {
    case Hook::submission:
    case Hook::buffer:
    case Hook::verified_read:
    case Hook::ec_operation: return true;
  }
  return false;
}

std::uint64_t amplification_cap(const Contract& contract) noexcept {
  return
      contract.logical_length * contract.amplification_limit_ppm /
      UINT64_C(1'000'000);
}

bool valid_resources(const Contract& contract, std::uint64_t allocation,
                     std::uint64_t physical) noexcept {
  return allocation <= contract.allocation_limit_bytes &&
         allocation <= kMaximumAllocationBytes &&
         physical <= contract.physical_io_limit_bytes &&
         physical <= amplification_cap(contract) &&
         physical <= kMaximumPhysicalIoBytes;
}

bool valid_contract(const Contract& contract, std::uint64_t now) noexcept {
  return contract.operation_id != 0 && contract.logical_length != 0 &&
         contract.logical_length <= kMaximumLogicalBytes &&
         !all_zero(contract.payload_checksum) &&
         !all_zero(contract.receipt_digest) && contract.deadline_ns > now &&
         contract.timeout_ns != 0 &&
         contract.timeout_ns <= kMaximumTimeoutNs &&
         contract.deadline_ns - now <= contract.timeout_ns &&
         contract.cancellation_token != 0 &&
         contract.cancellation_generation != 0 &&
         contract.allocation_limit_bytes <= kMaximumAllocationBytes &&
         contract.physical_io_limit_bytes <= kMaximumPhysicalIoBytes &&
         contract.amplification_limit_ppm != 0 &&
         contract.amplification_limit_ppm <= kMaximumAmplificationPpm &&
         contract.retry_limit <= kMaximumRetryLimit &&
         contract.retry_attempt <= contract.retry_limit;
}

bool valid_operation_shape(const Operation& operation) noexcept {
  if (!known_hook(operation.hook) ||
      operation.inputs.size() > HFS_IO_MAX_BUFFERS_V1 ||
      operation.output_capacities.size() > HFS_IO_MAX_BUFFERS_V1) {
    return false;
  }
  const auto input_bytes = byte_sum(
      operation.inputs, [](const auto& input) { return input.size(); });
  const auto output_bytes = byte_sum(
      operation.output_capacities, [](std::size_t capacity) { return capacity; });
  if (!input_bytes || !output_bytes ||
      *input_bytes > amplification_cap(operation.contract) ||
      *output_bytes > operation.contract.allocation_limit_bytes) {
    return false;
  }
  for (const auto input : operation.inputs) {
    if (input.empty() && operation.hook != Hook::ec_operation) return false;
  }

  switch (operation.hook) {
    case Hook::submission:
      return operation.ec.mode == EcMode::none &&
             operation.inputs.size() == 1 &&
             operation.inputs.front().size() ==
                 operation.contract.logical_length &&
             operation.output_capacities.empty();
    case Hook::buffer:
    case Hook::verified_read:
      return operation.ec.mode == EcMode::none &&
             operation.inputs.size() == 1 &&
             operation.inputs.front().size() ==
                 operation.contract.logical_length &&
             operation.output_capacities.size() == 1 &&
             operation.output_capacities.front() >=
                 operation.contract.logical_length;
    case Hook::ec_operation: {
      const auto width = operation.ec.data_shards +
                         operation.ec.parity_shards;
      if (operation.ec.matrix_id == 0 || operation.ec.data_shards == 0 ||
          operation.ec.data_shards > 4 || operation.ec.parity_shards == 0 ||
          operation.ec.parity_shards > 2 || width > HFS_IO_MAX_BUFFERS_V1 ||
          operation.ec.missing_mask >= (UINT32_C(1) << width)) {
        return false;
      }
      if (operation.ec.mode == EcMode::encode) {
        return operation.ec.missing_mask == 0 &&
               operation.inputs.size() == 1 &&
               operation.inputs.front().size() ==
                   operation.contract.logical_length &&
               operation.output_capacities.size() == width;
      }
      if (operation.ec.mode == EcMode::decode) {
        return operation.ec.missing_mask != 0 &&
               operation.inputs.size() == width &&
               operation.output_capacities.size() == 1 &&
               operation.output_capacities.front() >=
                   operation.contract.logical_length;
      }
      return false;
    }
  }
  return false;
}

hfs_io_hook_v1 abi_hook(Hook hook) noexcept {
  switch (hook) {
    case Hook::submission: return HFS_IO_HOOK_SUBMISSION;
    case Hook::buffer: return HFS_IO_HOOK_BUFFER;
    case Hook::verified_read: return HFS_IO_HOOK_VERIFIED_READ;
    case Hook::ec_operation: return HFS_IO_HOOK_EC_OPERATION;
  }
  return 0;
}

hfs_io_ec_mode_v1 abi_ec_mode(EcMode mode) noexcept {
  switch (mode) {
    case EcMode::none: return HFS_IO_EC_NONE;
    case EcMode::encode: return HFS_IO_EC_ENCODE;
    case EcMode::decode: return HFS_IO_EC_DECODE;
  }
  return UINT32_MAX;
}

hfs_io_contract_v1 abi_contract(const Contract& contract) noexcept {
  hfs_io_contract_v1 result{};
  result.struct_size = HFS_IO_CONTRACT_V1_SIZE;
  result.abi_version = HFS_IO_EXTENSION_ABI_V1;
  result.operation_id = contract.operation_id;
  result.logical_length = contract.logical_length;
  std::copy(contract.payload_checksum.begin(), contract.payload_checksum.end(),
            result.payload_checksum);
  std::copy(contract.receipt_digest.begin(), contract.receipt_digest.end(),
            result.receipt_digest);
  result.deadline_ns = contract.deadline_ns;
  result.timeout_ns = contract.timeout_ns;
  result.cancellation_token = contract.cancellation_token;
  result.cancellation_generation = contract.cancellation_generation;
  result.allocation_limit_bytes = contract.allocation_limit_bytes;
  result.physical_io_limit_bytes = contract.physical_io_limit_bytes;
  result.amplification_limit_ppm = contract.amplification_limit_ppm;
  result.retry_attempt = contract.retry_attempt;
  result.retry_limit = contract.retry_limit;
  result.cancelled = contract.cancelled ? 1U : 0U;
  return result;
}

bool contract_matches(const hfs_io_contract_v1& abi,
                      const Contract& contract) noexcept {
  return abi.struct_size == HFS_IO_CONTRACT_V1_SIZE &&
         abi.abi_version == HFS_IO_EXTENSION_ABI_V1 &&
         abi.operation_id == contract.operation_id &&
         abi.logical_length == contract.logical_length &&
         std::equal(std::begin(abi.payload_checksum),
                    std::end(abi.payload_checksum),
                    contract.payload_checksum.begin()) &&
         std::equal(std::begin(abi.receipt_digest),
                    std::end(abi.receipt_digest),
                    contract.receipt_digest.begin()) &&
         abi.deadline_ns == contract.deadline_ns &&
         abi.timeout_ns == contract.timeout_ns &&
         abi.cancellation_token == contract.cancellation_token &&
         abi.cancellation_generation == contract.cancellation_generation &&
         abi.allocation_limit_bytes == contract.allocation_limit_bytes &&
         abi.physical_io_limit_bytes == contract.physical_io_limit_bytes &&
         abi.amplification_limit_ppm ==
             contract.amplification_limit_ppm &&
         abi.retry_attempt == contract.retry_attempt &&
         abi.retry_limit == contract.retry_limit &&
         abi.cancelled == (contract.cancelled ? 1U : 0U) &&
         all_zero(abi.reserved);
}

hfs_io_hook_v1_fn hook_function(const hfs_io_extension_v1& extension,
                                Hook hook) noexcept {
  switch (hook) {
    case Hook::submission: return extension.submission;
    case Hook::buffer: return extension.buffer;
    case Hook::verified_read: return extension.verified_read;
    case Hook::ec_operation: return extension.ec_operation;
  }
  return nullptr;
}

bool valid_descriptor(const hfs_io_extension_v1& extension) noexcept {
  return extension.struct_size == HFS_IO_EXTENSION_V1_SIZE &&
         extension.abi_version == HFS_IO_EXTENSION_ABI_V1 &&
         extension.flags == 0 && extension.reserved0 == 0 &&
         all_zero(extension.reserved);
}

bool output_shape(const Operation& operation,
                  const std::vector<Bytes>& buffers) noexcept {
  if (buffers.size() != operation.output_capacities.size()) return false;
  for (std::size_t index = 0; index != buffers.size(); ++index) {
    if (buffers[index].size() > operation.output_capacities[index]) return false;
  }
  const auto total =
      byte_sum(buffers, [](const auto& buffer) { return buffer.size(); });
  if (!total) return false;
  switch (operation.hook) {
    case Hook::submission: return *total == 0;
    case Hook::buffer:
    case Hook::verified_read:
      return *total == operation.contract.logical_length;
    case Hook::ec_operation:
      if (operation.ec.mode == EcMode::decode) {
        return *total == operation.contract.logical_length;
      }
      return *total != 0;
  }
  return false;
}

bool valid_prepared(const Operation& request,
                    const PreparedOperation& prepared) noexcept {
  const auto output_bytes = byte_sum(
      prepared.buffers, [](const auto& buffer) { return buffer.size(); });
  return prepared.contract == request.contract && output_bytes &&
         output_shape(request, prepared.buffers) &&
         *output_bytes <= amplification_cap(request.contract) &&
         prepared.allocated_bytes >= *output_bytes &&
         valid_resources(request.contract, prepared.allocated_bytes,
                         prepared.physical_io_bytes) &&
         prepared.proof.used_single_durability_path &&
         prepared.proof.used_single_verification_path &&
         prepared.proof.checksum_verified && prepared.proof.receipt_verified;
}

bool stopped(const Contract& contract, const Runtime& runtime) noexcept {
  return contract.cancelled ||
         runtime.cancelled(contract.cancellation_token,
                           contract.cancellation_generation);
}

DispatchResult stopped_result(const Operation& operation,
                              ExtensionDisposition disposition,
                              bool fallback) {
  DispatchResult result;
  result.code = DispatchCode::cancelled;
  result.extension = disposition;
  result.contract = operation.contract;
  result.used_community_fallback = fallback;
  return result;
}

DispatchResult timeout_result(const Operation& operation,
                              ExtensionDisposition disposition,
                              bool fallback) {
  DispatchResult result;
  result.code = DispatchCode::timed_out;
  result.extension = disposition;
  result.contract = operation.contract;
  result.used_community_fallback = fallback;
  return result;
}

}  // namespace

std::uint64_t SteadyRuntime::now_ns() const noexcept {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

bool SteadyRuntime::cancelled(std::uint64_t,
                              std::uint64_t) const noexcept {
  return false;
}

DispatchResult Dispatcher::dispatch(const Operation& operation,
                                    CommunityAuthority& community,
                                    Runtime& runtime,
                                    ExtensionCandidate extension) const
    noexcept {
  DispatchResult result;
  result.contract = operation.contract;
  try {
    const auto initial_now = runtime.now_ns();
    if (!valid_contract(operation.contract, initial_now) ||
        !valid_operation_shape(operation)) {
      result.code = DispatchCode::invalid_request;
      return result;
    }
    if (stopped(operation.contract, runtime)) {
      return stopped_result(operation, ExtensionDisposition::absent, false);
    }

    ExtensionDisposition disposition = ExtensionDisposition::absent;
    std::optional<CandidateOutput> candidate;
    const auto* descriptor = extension.descriptor;
    if (descriptor != nullptr) {
      if (extension.trust != ExtensionTrust::trusted) {
        disposition = ExtensionDisposition::untrusted;
      } else if (!valid_descriptor(*descriptor)) {
        disposition = ExtensionDisposition::incompatible;
      } else {
        const auto function = hook_function(*descriptor, operation.hook);
        if (function == nullptr) {
          disposition = ExtensionDisposition::unavailable;
        } else {
          CandidateOutput scratch;
          scratch.buffers.reserve(operation.output_capacities.size());
          for (const auto capacity : operation.output_capacities) {
            scratch.buffers.emplace_back(capacity);
          }
          const auto scratch_bytes = byte_sum(
              scratch.buffers,
              [](const auto& buffer) { return buffer.capacity(); });
          if (!scratch_bytes ||
              *scratch_bytes > operation.contract.allocation_limit_bytes) {
            disposition = ExtensionDisposition::bounds_rejected;
          } else {
            hfs_io_request_v1 request{};
            request.struct_size = HFS_IO_REQUEST_V1_SIZE;
            request.abi_version = HFS_IO_EXTENSION_ABI_V1;
            request.hook = abi_hook(operation.hook);
            request.contract = abi_contract(operation.contract);
            request.input_count =
                static_cast<std::uint32_t>(operation.inputs.size());
            request.output_count = static_cast<std::uint32_t>(
                operation.output_capacities.size());
            for (std::size_t index = 0; index != operation.inputs.size();
                 ++index) {
              request.inputs[index].data = operation.inputs[index].data();
              request.inputs[index].length = operation.inputs[index].size();
            }
            for (std::size_t index = 0; index != scratch.buffers.size();
                 ++index) {
              request.outputs[index].data = scratch.buffers[index].data();
              request.outputs[index].capacity = scratch.buffers[index].size();
            }
            request.ec_mode = abi_ec_mode(operation.ec.mode);
            request.ec_matrix_id = operation.ec.matrix_id;
            request.ec_data_shards = operation.ec.data_shards;
            request.ec_parity_shards = operation.ec.parity_shards;
            request.ec_missing_mask = operation.ec.missing_mask;

            hfs_io_response_v1 response{};
            response.struct_size = HFS_IO_RESPONSE_V1_SIZE;
            response.abi_version = HFS_IO_EXTENSION_ABI_V1;
            response.contract = request.contract;
            std::int32_t status = HFS_IO_EXTENSION_CALL_FAILED;
            try {
              status = function(descriptor->context, &request, &response);
            } catch (...) {
              status = HFS_IO_EXTENSION_CALL_PANICKED;
            }
            if (stopped(operation.contract, runtime)) {
              return stopped_result(operation, disposition, false);
            }
            if (runtime.now_ns() >= operation.contract.deadline_ns) {
              return timeout_result(operation, disposition, false);
            }
            if (status != HFS_IO_EXTENSION_CALL_OK) {
              disposition =
                  status == HFS_IO_EXTENSION_CALL_UNAVAILABLE
                      ? ExtensionDisposition::unavailable
                  : (status == HFS_IO_EXTENSION_CALL_PANICKED
                         ? ExtensionDisposition::panicked
                         : ExtensionDisposition::failed);
            } else {
              const auto input_bytes = byte_sum(
                  operation.inputs,
                  [](const auto& input) { return input.size(); });
              bool valid = input_bytes &&
                           response.struct_size == HFS_IO_RESPONSE_V1_SIZE &&
                           response.abi_version == HFS_IO_EXTENSION_ABI_V1 &&
                           response.outcome == HFS_IO_EXTENSION_CANDIDATE &&
                           response.flags == 0 && response.reserved0 == 0 &&
                           all_zero(response.reserved) &&
                           contract_matches(response.contract,
                                            operation.contract) &&
                           response.input_bytes_consumed == *input_bytes &&
                           response.output_count == request.output_count &&
                           valid_resources(operation.contract,
                                           std::max(response.allocated_bytes,
                                                    *scratch_bytes),
                                           response.physical_io_bytes);
              for (std::size_t index = 0; valid &&
                                           index != scratch.buffers.size();
                   ++index) {
                valid = response.output_lengths[index] <=
                        scratch.buffers[index].size();
              }
              for (std::size_t index = scratch.buffers.size();
                   valid && index != HFS_IO_MAX_BUFFERS_V1; ++index) {
                valid = response.output_lengths[index] == 0;
              }
              for (const auto advice : response.advice) {
                valid = valid && advice <= kMaximumAdvice;
              }
              if (valid) {
                for (std::size_t index = 0; index != scratch.buffers.size();
                     ++index) {
                  scratch.buffers[index].resize(
                      static_cast<std::size_t>(response.output_lengths[index]));
                }
                scratch.allocated_bytes =
                    std::max(response.allocated_bytes, *scratch_bytes);
                scratch.physical_io_bytes = response.physical_io_bytes;
                std::copy(std::begin(response.advice),
                          std::end(response.advice), scratch.advice.begin());
                const auto candidate_output_bytes = byte_sum(
                    scratch.buffers,
                    [](const auto& buffer) { return buffer.size(); });
                if (candidate_output_bytes &&
                    *candidate_output_bytes <=
                        amplification_cap(operation.contract) &&
                    output_shape(operation, scratch.buffers)) {
                  candidate.emplace(std::move(scratch));
                  disposition = ExtensionDisposition::used;
                } else {
                  disposition = ExtensionDisposition::malformed;
                }
              } else {
                disposition = ExtensionDisposition::malformed;
              }
            }
          }
        }
      }
    }

    result.used_community_fallback = !candidate.has_value();
    PrepareResult prepared;
    try {
      prepared = community.prepare(operation,
                                   candidate ? &*candidate : nullptr);
    } catch (...) {
      result.code = DispatchCode::failed_closed;
      result.extension = disposition;
      return result;
    }
    if (stopped(operation.contract, runtime)) {
      return stopped_result(operation, disposition,
                            result.used_community_fallback);
    }
    if (runtime.now_ns() >= operation.contract.deadline_ns) {
      return timeout_result(operation, disposition,
                            result.used_community_fallback);
    }
    if (prepared.code == PrepareCode::candidate_rejected && candidate) {
      disposition = ExtensionDisposition::candidate_rejected;
      candidate.reset();
      result.used_community_fallback = true;
      try {
        prepared = community.prepare(operation, nullptr);
      } catch (...) {
        result.code = DispatchCode::failed_closed;
        result.extension = disposition;
        return result;
      }
    }
    if (prepared.code != PrepareCode::ready) {
      result.code = DispatchCode::community_rejected;
      result.extension = disposition;
      return result;
    }
    if (!valid_prepared(operation, prepared.operation)) {
      result.code = DispatchCode::failed_closed;
      result.extension = disposition;
      return result;
    }
    if (stopped(operation.contract, runtime)) {
      return stopped_result(operation, disposition,
                            result.used_community_fallback);
    }
    if (runtime.now_ns() >= operation.contract.deadline_ns) {
      return timeout_result(operation, disposition,
                            result.used_community_fallback);
    }

    CommitResult committed;
    try {
      committed = community.commit(operation, prepared.operation);
    } catch (...) {
      result.code = DispatchCode::failed_closed;
      result.extension = disposition;
      return result;
    }
    result.extension = disposition;
    const auto prepared_output_bytes = byte_sum(
        prepared.operation.buffers,
        [](const auto& buffer) { return buffer.size(); });
    if (committed.contract != operation.contract ||
        !prepared_output_bytes ||
        committed.allocated_bytes < *prepared_output_bytes ||
        !valid_resources(operation.contract, committed.allocated_bytes,
                         committed.physical_io_bytes) ||
        (committed.published && operation.hook != Hook::submission) ||
        (committed.bytes_exposed &&
         operation.hook != Hook::verified_read) ||
        (committed.code != CommitCode::success &&
         (committed.published || committed.bytes_exposed))) {
      result.code = DispatchCode::failed_closed;
      return result;
    }
    if (runtime.now_ns() >= operation.contract.deadline_ns &&
        committed.code == CommitCode::success) {
      result.code = DispatchCode::failed_closed;
      return result;
    }
    if (stopped(operation.contract, runtime) &&
        committed.code == CommitCode::success) {
      result.code = DispatchCode::failed_closed;
      return result;
    }

    result.allocated_bytes = committed.allocated_bytes;
    result.physical_io_bytes = committed.physical_io_bytes;
    result.published = committed.published;
    result.bytes_exposed = committed.bytes_exposed;
    switch (committed.code) {
      case CommitCode::success:
        result.code = DispatchCode::success;
        result.buffers = std::move(prepared.operation.buffers);
        break;
      case CommitCode::retry:
        result.code = operation.contract.retry_attempt <
                              operation.contract.retry_limit
                          ? DispatchCode::retry
                          : DispatchCode::failed_closed;
        break;
      case CommitCode::cancelled: result.code = DispatchCode::cancelled; break;
      case CommitCode::timed_out: result.code = DispatchCode::timed_out; break;
      case CommitCode::rejected:
        result.code = DispatchCode::community_rejected;
        break;
    }
    return result;
  } catch (...) {
    result.code = DispatchCode::failed_closed;
    result.buffers.clear();
    result.published = false;
    result.bytes_exposed = false;
    return result;
  }
}

std::string_view DispatchResult::stable_code() const noexcept {
  return to_string(code);
}

std::string_view to_string(DispatchCode code) noexcept {
  switch (code) {
    case DispatchCode::success: return "success";
    case DispatchCode::retry: return "retry";
    case DispatchCode::cancelled: return "cancelled";
    case DispatchCode::timed_out: return "timed_out";
    case DispatchCode::invalid_request: return "invalid_request";
    case DispatchCode::community_rejected: return "community_rejected";
    case DispatchCode::failed_closed: return "failed_closed";
  }
  return "failed_closed";
}

std::string_view to_string(ExtensionDisposition disposition) noexcept {
  switch (disposition) {
    case ExtensionDisposition::absent: return "absent";
    case ExtensionDisposition::untrusted: return "untrusted";
    case ExtensionDisposition::incompatible: return "incompatible";
    case ExtensionDisposition::unavailable: return "unavailable";
    case ExtensionDisposition::failed: return "failed";
    case ExtensionDisposition::panicked: return "panicked";
    case ExtensionDisposition::malformed: return "malformed";
    case ExtensionDisposition::bounds_rejected: return "bounds_rejected";
    case ExtensionDisposition::candidate_rejected:
      return "candidate_rejected";
    case ExtensionDisposition::used: return "used";
  }
  return "failed";
}

}  // namespace harnessfs::extensions::io
