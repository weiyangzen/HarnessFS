#include <harnessfs/extensions/io/dispatcher.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>

namespace harnessfs::extensions::io {
namespace {

static_assert(std::is_standard_layout_v<hfs_io_contract_v1> &&
              std::is_standard_layout_v<hfs_io_request_v1> &&
              std::is_standard_layout_v<hfs_io_response_v1> &&
              std::is_standard_layout_v<hfs_io_extension_v1>);

template <class Range>
bool all_zero(const Range& b) noexcept {
  return std::all_of(std::begin(b), std::end(b), [](auto v) { return v == 0; });
}

template <class Range, class Size>
std::optional<std::uint64_t> byte_sum(const Range& bufs, Size sz) noexcept {
  std::uint64_t total = 0;
  for (const auto& b : bufs) {
    const auto v = static_cast<std::uint64_t>(sz(b));
    if (v > std::numeric_limits<std::uint64_t>::max() - total) return std::nullopt;
    total += v;
  }
  return total;
}

std::uint64_t amp_cap(const Contract& c) noexcept {
  return c.logical_length * c.amplification_limit_ppm / UINT64_C(1'000'000);
}
bool valid_resources(const Contract& c, std::uint64_t alloc, std::uint64_t phys) noexcept {
  return alloc <= c.allocation_limit_bytes && alloc <= kMaximumAllocationBytes &&
         phys <= c.physical_io_limit_bytes && phys <= amp_cap(c) && phys <= kMaximumPhysicalIoBytes;
}
bool valid_contract(const Contract& c, std::uint64_t now) noexcept {
  return c.operation_id != 0 && c.logical_length != 0 && c.logical_length <= kMaximumLogicalBytes &&
         !all_zero(c.payload_checksum) && !all_zero(c.receipt_digest) && c.deadline_ns > now &&
         c.timeout_ns != 0 && c.timeout_ns <= kMaximumTimeoutNs && c.deadline_ns - now <= c.timeout_ns &&
         c.cancellation_token != 0 && c.cancellation_generation != 0 &&
         c.allocation_limit_bytes <= kMaximumAllocationBytes &&
         c.physical_io_limit_bytes <= kMaximumPhysicalIoBytes &&
         c.amplification_limit_ppm != 0 && c.amplification_limit_ppm <= kMaximumAmplificationPpm &&
         c.retry_limit <= kMaximumRetryLimit && c.retry_attempt <= c.retry_limit;
}

bool valid_shape(const Operation& op) noexcept {
  if ((op.hook != Hook::submission && op.hook != Hook::buffer && op.hook != Hook::verified_read &&
       op.hook != Hook::ec_operation) || op.inputs.size() > HFS_IO_MAX_BUFFERS_V1 ||
      op.output_capacities.size() > HFS_IO_MAX_BUFFERS_V1) return false;
  const auto in_b = byte_sum(op.inputs, [](const auto& b) { return b.size(); });
  const auto out_b = byte_sum(op.output_capacities, [](std::size_t c) { return c; });
  if (!in_b || !out_b || *in_b > amp_cap(op.contract) || *out_b > op.contract.allocation_limit_bytes) return false;
  for (const auto in : op.inputs) if (in.empty() && op.hook != Hook::ec_operation) return false;
  if (op.hook == Hook::submission) {
    return op.ec.mode == EcMode::none && op.inputs.size() == 1 &&
           op.inputs.front().size() == op.contract.logical_length && op.output_capacities.empty();
  }
  if (op.hook == Hook::buffer || op.hook == Hook::verified_read) {
    return op.ec.mode == EcMode::none && op.inputs.size() == 1 &&
           op.inputs.front().size() == op.contract.logical_length && op.output_capacities.size() == 1 &&
           op.output_capacities.front() >= op.contract.logical_length;
  }
  const auto w = op.ec.data_shards + op.ec.parity_shards;
  if (op.ec.matrix_id == 0 || op.ec.data_shards == 0 || op.ec.data_shards > 4 ||
      op.ec.parity_shards == 0 || op.ec.parity_shards > 2 || w > HFS_IO_MAX_BUFFERS_V1 ||
      op.ec.missing_mask >= (UINT32_C(1) << w)) return false;
  if (op.ec.mode == EcMode::encode) {
    return op.ec.missing_mask == 0 && op.inputs.size() == 1 &&
           op.inputs.front().size() == op.contract.logical_length && op.output_capacities.size() == w;
  }
  return op.ec.mode == EcMode::decode && op.ec.missing_mask != 0 && op.inputs.size() == w &&
         op.output_capacities.size() == 1 && op.output_capacities.front() >= op.contract.logical_length;
}

hfs_io_contract_v1 abi_contract(const Contract& c) noexcept {
  hfs_io_contract_v1 r{HFS_IO_CONTRACT_V1_SIZE, HFS_IO_EXTENSION_ABI_V1, c.operation_id, c.logical_length,
                       {}, {}, c.deadline_ns, c.timeout_ns, c.cancellation_token, c.cancellation_generation,
                       c.allocation_limit_bytes, c.physical_io_limit_bytes, c.amplification_limit_ppm,
                       c.retry_attempt, c.retry_limit, c.cancelled ? 1U : 0U, {}};
  std::copy(c.payload_checksum.begin(), c.payload_checksum.end(), r.payload_checksum);
  std::copy(c.receipt_digest.begin(), c.receipt_digest.end(), r.receipt_digest);
  return r;
}

bool contract_matches(const hfs_io_contract_v1& a, const Contract& c) noexcept {
  return a.struct_size == HFS_IO_CONTRACT_V1_SIZE && a.abi_version == HFS_IO_EXTENSION_ABI_V1 &&
         a.operation_id == c.operation_id && a.logical_length == c.logical_length &&
         std::equal(std::begin(a.payload_checksum), std::end(a.payload_checksum), c.payload_checksum.begin()) &&
         std::equal(std::begin(a.receipt_digest), std::end(a.receipt_digest), c.receipt_digest.begin()) &&
         a.deadline_ns == c.deadline_ns && a.timeout_ns == c.timeout_ns &&
         a.cancellation_token == c.cancellation_token && a.cancellation_generation == c.cancellation_generation &&
         a.allocation_limit_bytes == c.allocation_limit_bytes &&
         a.physical_io_limit_bytes == c.physical_io_limit_bytes &&
         a.amplification_limit_ppm == c.amplification_limit_ppm && a.retry_attempt == c.retry_attempt &&
         a.retry_limit == c.retry_limit && a.cancelled == (c.cancelled ? 1U : 0U) && all_zero(a.reserved);
}

hfs_io_hook_v1_fn hook_fn(const hfs_io_extension_v1& ext, Hook h) noexcept {
  switch (h) {
    case Hook::submission: return ext.submission;
    case Hook::buffer: return ext.buffer;
    case Hook::verified_read: return ext.verified_read;
    case Hook::ec_operation: return ext.ec_operation;
  }
  return nullptr;
}
std::int32_t invoke_io(hfs_io_hook_v1_fn fn, void* ctx, const hfs_io_request_v1* req,
                       hfs_io_response_v1* resp) noexcept {
  return fn(ctx, req, resp);
}

bool output_shape(const Operation& op, const std::vector<Bytes>& bufs) noexcept {
  if (bufs.size() != op.output_capacities.size()) return false;
  for (std::size_t i = 0; i != bufs.size(); ++i) if (bufs[i].size() > op.output_capacities[i]) return false;
  const auto total = byte_sum(bufs, [](const auto& b) { return b.size(); });
  if (!total) return false;
  if (op.hook == Hook::submission) return *total == 0;
  if (op.hook == Hook::buffer || op.hook == Hook::verified_read) return *total == op.contract.logical_length;
  return op.ec.mode == EcMode::decode ? (*total == op.contract.logical_length) : (*total != 0);
}

bool valid_prepared(const Operation& req, const PreparedOperation& prep) noexcept {
  const auto out_b = byte_sum(prep.buffers, [](const auto& b) { return b.size(); });
  return prep.contract == req.contract && out_b && output_shape(req, prep.buffers) &&
         *out_b <= amp_cap(req.contract) && prep.allocated_bytes >= *out_b &&
         valid_resources(req.contract, prep.allocated_bytes, prep.physical_io_bytes) &&
         prep.proof.used_single_durability_path && prep.proof.used_single_verification_path &&
         prep.proof.checksum_verified && prep.proof.receipt_verified;
}

bool stopped(const Contract& c, const Runtime& rt) noexcept {
  return c.cancelled || rt.cancelled(c.cancellation_token, c.cancellation_generation);
}
DispatchResult halt(DispatchCode code, const Operation& op, ExtensionDisposition disp, bool fb) {
  return {code, disp, op.contract, {}, 0, 0, fb, false, false};
}

}  // namespace

std::uint64_t SteadyRuntime::now_ns() const noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
}
bool SteadyRuntime::cancelled(std::uint64_t, std::uint64_t) const noexcept { return false; }

DispatchResult Dispatcher::dispatch(const Operation& operation, CommunityAuthority& community,
                                    Runtime& runtime, ExtensionCandidate extension) const noexcept {
  DispatchResult result{DispatchCode::failed_closed, ExtensionDisposition::absent, operation.contract, {}, 0, 0, false, false, false};
  try {
    if (!valid_contract(operation.contract, runtime.now_ns()) || !valid_shape(operation)) {
      result.code = DispatchCode::invalid_request; return result;
    }
    if (stopped(operation.contract, runtime)) return halt(DispatchCode::cancelled, operation, ExtensionDisposition::absent, false);

    ExtensionDisposition disp = ExtensionDisposition::absent;
    std::optional<CandidateOutput> candidate;
    if (const auto* d = extension.descriptor; d != nullptr) {
      if (extension.trust != ExtensionTrust::trusted) disp = ExtensionDisposition::untrusted;
      else if (d->struct_size != HFS_IO_EXTENSION_V1_SIZE || d->abi_version != HFS_IO_EXTENSION_ABI_V1 ||
               d->flags != 0 || d->reserved0 != 0 || !all_zero(d->reserved)) disp = ExtensionDisposition::incompatible;
      else if (const auto fn = hook_fn(*d, operation.hook); fn == nullptr) disp = ExtensionDisposition::unavailable;
      else {
        CandidateOutput scratch;
        scratch.buffers.reserve(operation.output_capacities.size());
        for (const auto cap : operation.output_capacities) scratch.buffers.emplace_back(cap);
        const auto scratch_b = byte_sum(scratch.buffers, [](const auto& b) { return b.capacity(); });
        if (!scratch_b || *scratch_b > operation.contract.allocation_limit_bytes) disp = ExtensionDisposition::bounds_rejected;
        else {
          hfs_io_request_v1 req{};
          req.struct_size = HFS_IO_REQUEST_V1_SIZE; req.abi_version = HFS_IO_EXTENSION_ABI_V1;
          req.hook = static_cast<hfs_io_hook_v1>(operation.hook);
          req.contract = abi_contract(operation.contract);
          req.input_count = static_cast<std::uint32_t>(operation.inputs.size());
          req.output_count = static_cast<std::uint32_t>(operation.output_capacities.size());
          for (std::size_t i = 0; i != operation.inputs.size(); ++i) req.inputs[i] = {operation.inputs[i].data(), operation.inputs[i].size()};
          for (std::size_t i = 0; i != scratch.buffers.size(); ++i) req.outputs[i] = {scratch.buffers[i].data(), scratch.buffers[i].size()};
          req.ec_mode = static_cast<hfs_io_ec_mode_v1>(operation.ec.mode);
          req.ec_matrix_id = operation.ec.matrix_id; req.ec_data_shards = operation.ec.data_shards;
          req.ec_parity_shards = operation.ec.parity_shards; req.ec_missing_mask = operation.ec.missing_mask;
          hfs_io_response_v1 resp{};
          resp.struct_size = HFS_IO_RESPONSE_V1_SIZE; resp.abi_version = HFS_IO_EXTENSION_ABI_V1; resp.contract = req.contract;
          const std::int32_t status = invoke_io(fn, d->context, &req, &resp);
          if (stopped(operation.contract, runtime)) return halt(DispatchCode::cancelled, operation, disp, false);
          if (runtime.now_ns() >= operation.contract.deadline_ns) return halt(DispatchCode::timed_out, operation, disp, false);
          if (status != HFS_IO_EXTENSION_CALL_OK) {
            disp = status == HFS_IO_EXTENSION_CALL_UNAVAILABLE ? ExtensionDisposition::unavailable
                 : status == HFS_IO_EXTENSION_CALL_PANICKED ? ExtensionDisposition::panicked : ExtensionDisposition::failed;
          } else {
            const auto in_b = byte_sum(operation.inputs, [](const auto& b) { return b.size(); });
            bool ok = in_b && resp.struct_size == HFS_IO_RESPONSE_V1_SIZE && resp.abi_version == HFS_IO_EXTENSION_ABI_V1 &&
                      resp.outcome == HFS_IO_EXTENSION_CANDIDATE && resp.flags == 0 && resp.reserved0 == 0 &&
                      all_zero(resp.reserved) && contract_matches(resp.contract, operation.contract) &&
                      resp.input_bytes_consumed == *in_b && resp.output_count == req.output_count &&
                      valid_resources(operation.contract, std::max(resp.allocated_bytes, *scratch_b), resp.physical_io_bytes);
            for (std::size_t i = 0; ok && i != scratch.buffers.size(); ++i) ok = resp.output_lengths[i] <= scratch.buffers[i].size();
            for (std::size_t i = scratch.buffers.size(); ok && i != HFS_IO_MAX_BUFFERS_V1; ++i) ok = resp.output_lengths[i] == 0;
            for (const auto adv : resp.advice) ok = ok && adv <= kMaximumAdvice;
            if (ok) {
              for (std::size_t i = 0; i != scratch.buffers.size(); ++i) scratch.buffers[i].resize(static_cast<std::size_t>(resp.output_lengths[i]));
              scratch.allocated_bytes = std::max(resp.allocated_bytes, *scratch_b);
              scratch.physical_io_bytes = resp.physical_io_bytes;
              std::copy(std::begin(resp.advice), std::end(resp.advice), scratch.advice.begin());
              const auto out_b = byte_sum(scratch.buffers, [](const auto& b) { return b.size(); });
              if (out_b && *out_b <= amp_cap(operation.contract) && output_shape(operation, scratch.buffers)) {
                candidate.emplace(std::move(scratch));
                disp = ExtensionDisposition::used;
              } else disp = ExtensionDisposition::malformed;
            } else disp = ExtensionDisposition::malformed;
          }
        }
      }
    }

    result.used_community_fallback = !candidate.has_value();
    PrepareResult prepared = community.prepare(operation, candidate ? &*candidate : nullptr);
    if (stopped(operation.contract, runtime)) return halt(DispatchCode::cancelled, operation, disp, result.used_community_fallback);
    if (runtime.now_ns() >= operation.contract.deadline_ns) return halt(DispatchCode::timed_out, operation, disp, result.used_community_fallback);
    if (prepared.code == PrepareCode::candidate_rejected && candidate) {
      disp = ExtensionDisposition::candidate_rejected; candidate.reset(); result.used_community_fallback = true;
      prepared = community.prepare(operation, nullptr);
    }
    if (prepared.code != PrepareCode::ready) { result.code = DispatchCode::community_rejected; result.extension = disp; return result; }
    if (!valid_prepared(operation, prepared.operation)) { result.code = DispatchCode::failed_closed; result.extension = disp; return result; }
    if (stopped(operation.contract, runtime)) return halt(DispatchCode::cancelled, operation, disp, result.used_community_fallback);
    if (runtime.now_ns() >= operation.contract.deadline_ns) return halt(DispatchCode::timed_out, operation, disp, result.used_community_fallback);

    CommitResult committed = community.commit(operation, prepared.operation);
    result.extension = disp;
    const auto prep_out = byte_sum(prepared.operation.buffers, [](const auto& b) { return b.size(); });
    if (committed.contract != operation.contract || !prep_out || committed.allocated_bytes < *prep_out ||
        !valid_resources(operation.contract, committed.allocated_bytes, committed.physical_io_bytes) ||
        (committed.published && operation.hook != Hook::submission) ||
        (committed.bytes_exposed && operation.hook != Hook::verified_read) ||
        (committed.code != CommitCode::success && (committed.published || committed.bytes_exposed)) ||
        ((runtime.now_ns() >= operation.contract.deadline_ns || stopped(operation.contract, runtime)) &&
         committed.code == CommitCode::success)) {
      result.code = DispatchCode::failed_closed;
      return result;
    }
    result.allocated_bytes = committed.allocated_bytes;
    result.physical_io_bytes = committed.physical_io_bytes;
    result.published = committed.published;
    result.bytes_exposed = committed.bytes_exposed;
    switch (committed.code) {
      case CommitCode::success: result.code = DispatchCode::success; result.buffers = std::move(prepared.operation.buffers); break;
      case CommitCode::retry:
        result.code = operation.contract.retry_attempt < operation.contract.retry_limit
                          ? DispatchCode::retry : DispatchCode::failed_closed; break;
      case CommitCode::cancelled: result.code = DispatchCode::cancelled; break;
      case CommitCode::timed_out: result.code = DispatchCode::timed_out; break;
      case CommitCode::rejected: result.code = DispatchCode::community_rejected; break;
    }
    return result;
  } catch (const std::exception&) {
    return {DispatchCode::failed_closed, result.extension, operation.contract, {}, 0, 0, result.used_community_fallback, false, false};
  }
}

std::string_view DispatchResult::stable_code() const noexcept { return to_string(code); }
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
    case ExtensionDisposition::candidate_rejected: return "candidate_rejected";
    case ExtensionDisposition::used: return "used";
  }
  return "failed";
}

}  // namespace harnessfs::extensions::io
