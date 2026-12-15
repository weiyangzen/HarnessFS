"""Normative wire, CLI JSON envelope, CRC32C, and Git pkt-line assertions."""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple


def check(cond: bool, msg: str = "") -> None:
    """Non-strippable runtime assertion (never disabled under python3 -O)."""
    if not cond:
        raise AssertionError(msg or "Assertion failed")

CRC32C_POLY = 0x82F63B78

_CLI_V2_KEYS = {
    "schema_version",
    "command",
    "ok",
    "exit_code",
    "error_code",
    "cluster_uuid",
    "cluster_epoch",
    "raft_index",
    "data",
}

_CLI_V21_REQUIRED_KEYS = _CLI_V2_KEYS | {"authority_scope", "elapsed_ms"}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_DEC_U64_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def _build_crc32c_table() -> Tuple[int, ...]:
    table: List[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ CRC32C_POLY
            else:
                crc >>= 1
        table.append(crc & 0xFFFFFFFF)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    """Compute Castagnoli CRC32C (polynomial 0x82F63B78) over bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"crc32c expects bytes-like input, got {type(data).__name__}")
    crc = 0xFFFFFFFF
    tbl = _CRC32C_TABLE
    for b in data:
        crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def encode_hfs_frame(magic: bytes, major: int, minor: int, payload: bytes) -> bytes:
    """Encode 12 B LE prefix [magic:4|major:u16|minor:u16|len:u32] + payload + 4 B LE CRC32C."""
    if not isinstance(magic, (bytes, bytearray)) or len(magic) != 4:
        raise ValueError(f"magic must be exactly 4 bytes, got {magic!r}")
    if not (0 <= major <= 0xFFFF) or not (0 <= minor <= 0xFFFF):
        raise ValueError(f"version out of u16 bounds: ({major}, {minor})")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes-like")
    if len(payload) > 0xFFFFFFFF:
        raise ValueError("payload exceeds u32 length")
    header = struct.pack("<4sHHI", bytes(magic), major, minor, len(payload))
    body = header + bytes(payload)
    trailer = struct.pack("<I", crc32c(body))
    return body + trailer


def parse_hfs_frame(raw: bytes) -> Tuple[bytes, int, int, bytes]:
    """Decode and verify 12 B LE prefix + payload + 4 B LE CRC32C trailer."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError(f"parse_hfs_frame expects bytes-like, got {type(raw).__name__}")
    buf = bytes(raw)
    if len(buf) < 16:
        raise ValueError(f"truncated frame: length {len(buf)} < 16")
    magic, major, minor, payload_len = struct.unpack("<4sHHI", buf[:12])
    expected_total = 12 + payload_len + 4
    if len(buf) < expected_total:
        raise ValueError(
            f"truncated frame payload: length {len(buf)} < expected {expected_total}"
        )
    if len(buf) > expected_total:
        raise ValueError(
            f"trailing bytes after frame: {len(buf) - expected_total} extra bytes"
        )
    covered = buf[: 12 + payload_len]
    (stored_crc,) = struct.unpack("<I", buf[12 + payload_len :])
    computed_crc = crc32c(covered)
    if stored_crc != computed_crc:
        raise ValueError(
            f"checksum_mismatch: stored=0x{stored_crc:08x} != computed=0x{computed_crc:08x}"
        )
    return magic, major, minor, buf[12 : 12 + payload_len]


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _assert_u64_decimal_str(val: Any, field_name: str) -> None:
    if not isinstance(val, str):
        raise AssertionError(
            f"Field '{field_name}' in hfs.cli.v2.1 must be a decimal string, got {type(val).__name__} ({val!r})"
        )
    if not _DEC_U64_RE.match(val):
        raise AssertionError(
            f"Field '{field_name}' must be canonical decimal digits without leading zeros, got {val!r}"
        )
    parsed = int(val)
    if parsed < 0 or parsed > 0xFFFFFFFFFFFFFFFF:
        raise AssertionError(f"Field '{field_name}' out of uint64 range: {parsed}")


def _lookup_field(obj: Dict[str, Any], path: str) -> Tuple[bool, Any]:
    if path in obj:
        return True, obj[path]
    data = obj.get("data")
    if isinstance(data, dict) and path in data:
        return True, data[path]
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _assert_valid_b64(val: Any, field_name: str) -> bytes:
    if not isinstance(val, str):
        raise AssertionError(
            f"Field '{field_name}' must be a base64 string, got {type(val).__name__}"
        )
    try:
        return base64.b64decode(val.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise AssertionError(f"Field '{field_name}' is not valid base64: {exc}") from exc


def assert_cli_v2_envelope(
    obj: Any,
    expected_cmd: Optional[str] = None,
    expected_ok: Optional[bool] = None,
    expected_exit_code: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate exact Community hfs.cli.v2 JSON envelope contract."""
    if not isinstance(obj, dict):
        raise AssertionError(f"Expected JSON object for hfs.cli.v2, got {type(obj).__name__}")
    actual_keys = set(obj.keys())
    if actual_keys != _CLI_V2_KEYS:
        missing = sorted(_CLI_V2_KEYS - actual_keys)
        extra = sorted(actual_keys - _CLI_V2_KEYS)
        raise AssertionError(
            f"hfs.cli.v2 exact key mismatch: missing={missing}, extra={extra}"
        )
    if obj["schema_version"] != "hfs.cli.v2":
        raise AssertionError(
            f"schema_version must be 'hfs.cli.v2', got {obj['schema_version']!r}"
        )
    if not isinstance(obj["command"], str) or not obj["command"]:
        raise AssertionError(f"command must be non-empty string, got {obj['command']!r}")
    if expected_cmd is not None and obj["command"] != expected_cmd:
        raise AssertionError(
            f"Expected command {expected_cmd!r}, got {obj['command']!r}"
        )
    if not isinstance(obj["ok"], bool):
        raise AssertionError(f"ok must be bool, got {type(obj['ok']).__name__}")
    if expected_ok is not None and obj["ok"] != expected_ok:
        raise AssertionError(f"Expected ok={expected_ok!r}, got {obj['ok']!r}")
    if not _is_exact_int(obj["exit_code"]):
        raise AssertionError(f"exit_code must be int, got {obj['exit_code']!r}")
    if expected_exit_code is not None and obj["exit_code"] != expected_exit_code:
        raise AssertionError(
            f"Expected exit_code={expected_exit_code}, got {obj['exit_code']}"
        )
    if not isinstance(obj["error_code"], str):
        raise AssertionError(f"error_code must be str, got {obj['error_code']!r}")
    if obj["ok"] and obj["exit_code"] != 0:
        raise AssertionError(
            f"ok=True contradicts non-zero exit_code={obj['exit_code']}"
        )
    if not obj["ok"] and obj["exit_code"] == 0:
        raise AssertionError("ok=False contradicts exit_code=0")
    if obj["ok"] and obj["error_code"] != "":
        raise AssertionError(
            f"ok=True requires empty error_code, got {obj['error_code']!r}"
        )
    if not obj["ok"] and obj["error_code"] == "":
        raise AssertionError("ok=False requires non-empty error_code")
    if not isinstance(obj["cluster_uuid"], str) or not _UUID_RE.match(obj["cluster_uuid"]):
        raise AssertionError(
            f"cluster_uuid must be a UUID string, got {obj['cluster_uuid']!r}"
        )
    if not _is_exact_int(obj["cluster_epoch"]) or not (0 <= obj["cluster_epoch"] <= 0xFFFFFFFFFFFFFFFF):
        raise AssertionError(
            f"cluster_epoch must be uint64 int, got {obj['cluster_epoch']!r}"
        )
    if not _is_exact_int(obj["raft_index"]) or not (0 <= obj["raft_index"] <= 0xFFFFFFFFFFFFFFFF):
        raise AssertionError(
            f"raft_index must be uint64 int, got {obj['raft_index']!r}"
        )
    if not isinstance(obj["data"], dict):
        raise AssertionError(f"data must be dict, got {type(obj['data']).__name__}")
    return obj


def assert_cli_v21_envelope(
    obj: Any,
    expected_cmd: Optional[str] = None,
    expected_ok: Optional[bool] = None,
    expected_exit_code: Optional[int] = None,
    require_path_b64: bool = False,
    u64_fields: Sequence[str] = (),
) -> Dict[str, Any]:
    """Validate Wave-6 hfs.cli.v2.1 JSON envelope with authority_scope, elapsed_ms, path_b64 & decimal-string u64s."""
    if not isinstance(obj, dict):
        raise AssertionError(f"Expected JSON object for hfs.cli.v2.1, got {type(obj).__name__}")
    missing = sorted(_CLI_V21_REQUIRED_KEYS - set(obj.keys()))
    if missing:
        raise AssertionError(f"hfs.cli.v2.1 missing required keys: {missing}")
    if obj["schema_version"] != "hfs.cli.v2.1":
        raise AssertionError(
            f"schema_version must be 'hfs.cli.v2.1', got {obj['schema_version']!r}"
        )
    if not isinstance(obj["command"], str) or not obj["command"]:
        raise AssertionError(f"command must be non-empty string, got {obj['command']!r}")
    if expected_cmd is not None and obj["command"] != expected_cmd:
        raise AssertionError(
            f"Expected command {expected_cmd!r}, got {obj['command']!r}"
        )
    if not isinstance(obj["ok"], bool):
        raise AssertionError(f"ok must be bool, got {type(obj['ok']).__name__}")
    if expected_ok is not None and obj["ok"] != expected_ok:
        raise AssertionError(f"Expected ok={expected_ok!r}, got {obj['ok']!r}")
    if not _is_exact_int(obj["exit_code"]):
        raise AssertionError(f"exit_code must be int, got {obj['exit_code']!r}")
    if expected_exit_code is not None and obj["exit_code"] != expected_exit_code:
        raise AssertionError(
            f"Expected exit_code={expected_exit_code}, got {obj['exit_code']}"
        )
    if not isinstance(obj["error_code"], str):
        raise AssertionError(f"error_code must be str, got {obj['error_code']!r}")
    if obj["ok"] and obj["exit_code"] != 0:
        raise AssertionError(
            f"ok=True contradicts non-zero exit_code={obj['exit_code']}"
        )
    if not obj["ok"] and obj["exit_code"] == 0:
        raise AssertionError("ok=False contradicts exit_code=0")
    if obj["ok"] and obj["error_code"] != "":
        raise AssertionError(
            f"ok=True requires empty error_code, got {obj['error_code']!r}"
        )
    if not obj["ok"] and obj["error_code"] == "":
        raise AssertionError("ok=False requires non-empty error_code")
    if not isinstance(obj["cluster_uuid"], str) or not _UUID_RE.match(obj["cluster_uuid"]):
        raise AssertionError(
            f"cluster_uuid must be a UUID string, got {obj['cluster_uuid']!r}"
        )

    for ufield in ("cluster_epoch", "raft_index"):
        val = obj[ufield]
        if isinstance(val, str):
            _assert_u64_decimal_str(val, ufield)
        elif _is_exact_int(val) and 0 <= val <= 0xFFFFFFFFFFFFFFFF:
            pass
        else:
            raise AssertionError(
                f"{ufield} must be uint64 int or decimal u64 string, got {val!r}"
            )

    if not isinstance(obj["authority_scope"], str) or not obj["authority_scope"]:
        raise AssertionError(
            f"authority_scope must be non-empty string, got {obj['authority_scope']!r}"
        )
    elapsed = obj["elapsed_ms"]
    if (
        isinstance(elapsed, bool)
        or not isinstance(elapsed, (int, float))
        or not math.isfinite(elapsed)
        or elapsed < 0
    ):
        raise AssertionError(
            f"elapsed_ms must be finite non-negative number, got {elapsed!r}"
        )
    if not isinstance(obj["data"], dict):
        raise AssertionError(f"data must be dict, got {type(obj['data']).__name__}")

    found_b64, b64_val = _lookup_field(obj, "path_b64")
    if require_path_b64 and not found_b64:
        raise AssertionError("hfs.cli.v2.1 expected 'path_b64' field, but none found")
    if found_b64:
        _assert_valid_b64(b64_val, "path_b64")

    for ufield in u64_fields:
        found, uval = _lookup_field(obj, ufield)
        if not found:
            raise AssertionError(f"Missing expected u64 decimal-string field '{ufield}'")
        _assert_u64_decimal_str(uval, ufield)

    return obj


def assert_git_pktline_not_json(raw_bytes: bytes) -> List[Optional[bytes]]:
    """Verify raw_bytes is valid Git pkt-line framing and NOT a JSON CLI envelope."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("assert_git_pktline_not_json expects bytes-like input")
    buf = bytes(raw_bytes)
    if not buf:
        raise AssertionError("Expected Git pkt-line bytes, got empty output")

    stripped = buf.lstrip()
    if stripped.startswith(b"{") or stripped.startswith(b"["):
        try:
            decoded = json.loads(stripped.decode("utf-8", errors="strict"))
            raise AssertionError(
                f"Git stdio emitted JSON instead of pkt-line: {type(decoded).__name__}"
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

    packets: List[Optional[bytes]] = []
    pos = 0
    while pos < len(buf):
        if pos + 4 > len(buf):
            raise AssertionError(
                f"Truncated pkt-line length header at offset {pos}: {buf[pos:]!r}"
            )
        hdr = buf[pos : pos + 4]
        try:
            hdr_str = hdr.decode("ascii")
        except UnicodeDecodeError as exc:
            raise AssertionError(f"Non-ASCII pkt-line header at offset {pos}: {hdr!r}") from exc
        if not re.match(r"^[0-9a-f]{4}$", hdr_str):
            raise AssertionError(
                f"Invalid Git pkt-line length prefix {hdr_str!r} at offset {pos}"
            )
        pkt_len = int(hdr_str, 16)
        pos += 4
        if pkt_len in (0, 1, 2):
            packets.append(None)
            continue
        if pkt_len < 4:
            raise AssertionError(f"Illegal Git pkt-line length {pkt_len} at offset {pos - 4}")
        payload_len = pkt_len - 4
        if pos + payload_len > len(buf):
            raise AssertionError(
                f"Truncated Git pkt-line payload at offset {pos}: need {payload_len}, have {len(buf) - pos}"
            )
        packets.append(buf[pos : pos + payload_len])
        pos += payload_len

    return packets
