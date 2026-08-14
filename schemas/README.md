# HarnessFS format registry

Status: frozen Community v1 contract.

The five JSON files in this directory are the machine-readable logical schemas
for the C++20 binding in `include/harnessfs/format`. Each schema owns its magic,
version, payload layout, size bound, compatibility range, and semantic rules.
Changing one schema never changes another schema's version.

## Common frame

Every integer is unsigned, fixed width, and little-endian. A frame is:

```text
magic[4] | major:u16 | minor:u16 | payload_length:u32 |
payload[payload_length] | crc32c:u32
```

The Castagnoli CRC32C covers every byte from `magic` through the final payload
byte. It is stored little-endian. No implicit padding, native-width integer,
native byte order, or unbounded collection appears on disk or on the wire.

Persistent headers (`HFSP`), durable receipts (`HFSR`), placement maps (`HFSM`),
and Raft commands (`HFSC`) accept exactly version 1.0. Wire envelopes (`HFSW`)
are currently 1.1 and accept 1.0 and 1.1, implementing the current/previous
minor rolling-upgrade promise. Wire 1.0 omits both feature words; all later
fields remain in the same order. Encoders emit the version explicitly carried
by their typed input and otherwise default to the current version.

## Failure and canonicalization rules

Decoders fail closed and return one of the stable `FormatErrc` values. They do
not return partially decoded values.

- Fewer bytes than declared is `truncated`; extra bytes is `trailing_bytes`.
- Wrong magic is `bad_magic`. An out-of-range major or minor is
  `unsupported_version`, checked as soon as the eight-byte identity prefix is
  available so incompatibility is explicit.
- Declared lengths above their schema limit are `size_limit`; inconsistent
  internal or fixed lengths are `length_mismatch`.
- A bad CRC is `checksum_mismatch`. Semantic range, enum, identity, or layout
  failures are `invalid_field`; nonzero reserved bytes and unsorted maps are
  `noncanonical`.
- Unknown required feature bits are `unsupported_feature` and report the
  unknown mask. Unknown optional wire bits are preserved. A placement-map
  signature is transported, but cryptographic key lookup and verification are
  deliberately the caller's responsibility.
- Placement entries are strictly sorted by `(node_uuid, device_uuid)`, contain
  globally unique device UUIDs, and are encoded without map/hash iteration.
  Together with fixed widths, this makes every valid object encode to one byte
  sequence.

The checked-in vectors under `tests/fixtures/formats` are the byte-for-byte
goldens. Contract tests round-trip all vectors, cover wire 1.0/1.1 compatibility,
and exercise version, feature, corruption, truncation, length, canonical-order,
and semantic-layout failures.
