#ifndef HARNESSFS_EXTENSIONS_LOADER_PLUGIN_ABI_V2_H
#define HARNESSFS_EXTENSIONS_LOADER_PLUGIN_ABI_V2_H

#include <stddef.h>
#include <stdint.h>

#ifndef HFS_STATIC_ASSERT
#ifdef __cplusplus
#define HFS_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define HFS_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pure C11 signed dynamic plugin manifest ABI v2.
 *
 * Plugins MUST NOT throw or unwind across the C ABI boundary. A shared object
 * is verified against a detached Ed25519 signature BEFORE dlopen() is called.
 */
#define HFS_EXTENSION_PLUGIN_ABI_V2 UINT32_C(0x00020000)
#define HFS_EXTENSION_PLUGIN_QUERY_SYMBOL_V2 "hfs_extension_query_v2"

typedef uint32_t hfs_extension_kind_v2;
#define HFS_EXTENSION_KIND_CONTROL_V1 UINT32_C(1)
#define HFS_EXTENSION_KIND_IO_V1 UINT32_C(2)
#define HFS_EXTENSION_KIND_REPAIR_V1 UINT32_C(3)
#define HFS_EXTENSION_KIND_EDITION_V1 UINT32_C(4)
#define HFS_EXTENSION_KIND_RETENTION_V2 UINT32_C(5)

typedef struct hfs_extension_plugin_manifest_v2 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_extension_kind_v2 kind;
  uint32_t flags;
  uint32_t descriptor_size;
  uint32_t reserved0;
  const void* descriptor;
  uint8_t reserved[32];
} hfs_extension_plugin_manifest_v2;

#define HFS_EXTENSION_PLUGIN_MANIFEST_V2_SIZE \
  ((uint32_t)sizeof(hfs_extension_plugin_manifest_v2))

HFS_STATIC_ASSERT(sizeof(hfs_extension_plugin_manifest_v2) ==
                      (24 + sizeof(void*) + 32),
                  "hfs_extension_plugin_manifest_v2 size mismatch");
HFS_STATIC_ASSERT(offsetof(hfs_extension_plugin_manifest_v2, descriptor) == 24,
                  "hfs_extension_plugin_manifest_v2 descriptor offset");

typedef int32_t (*hfs_extension_query_v2_fn)(
    hfs_extension_kind_v2 requested_kind,
    hfs_extension_plugin_manifest_v2* out_manifest);

#ifdef __cplusplus
}
#endif

#endif
