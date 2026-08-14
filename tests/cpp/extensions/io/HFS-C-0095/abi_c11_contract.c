#include <harnessfs/extensions/io/extension.h>

_Static_assert(HFS_IO_MAX_BUFFERS_V1 == 6, "frozen buffer bound");
_Static_assert(HFS_IO_DIGEST_BYTES_V1 == 32, "frozen digest width");

static int32_t hook(void* context, const hfs_io_request_v1* request,
                    hfs_io_response_v1* response) {
  (void)context;
  if (request->abi_version != HFS_IO_EXTENSION_ABI_V1) {
    return HFS_IO_EXTENSION_CALL_UNAVAILABLE;
  }
  response->outcome = HFS_IO_EXTENSION_CANDIDATE;
  return HFS_IO_EXTENSION_CALL_OK;
}

int main(void) {
  hfs_io_extension_v1 extension = {0};
  hfs_io_request_v1 request = {0};
  hfs_io_response_v1 response = {0};
  extension.struct_size = HFS_IO_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_IO_EXTENSION_ABI_V1;
  extension.submission = hook;
  request.struct_size = HFS_IO_REQUEST_V1_SIZE;
  request.contract.struct_size = HFS_IO_CONTRACT_V1_SIZE;
  response.struct_size = HFS_IO_RESPONSE_V1_SIZE;
  return extension.struct_size == sizeof(extension) &&
                 request.struct_size == sizeof(request) &&
                 response.struct_size == sizeof(response)
             ? 0
             : 1;
}
