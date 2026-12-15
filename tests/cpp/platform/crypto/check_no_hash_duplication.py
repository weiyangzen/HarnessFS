#!/usr/bin/env python3
"""Static hash-duplication lint with per-file multiset ratchet for HarnessFS (PLT-001)."""

import argparse
import collections
import hashlib
import json
import pathlib
import re
import sys
import tempfile
from typing import Counter, Dict, List, Optional, Pattern, Tuple

EXEMPT_PREFIXES = ("include/harnessfs/platform/crypto/", "src/platform/crypto/")
SCAN_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hpp", ".rs"}

RULES: List[Tuple[str, Pattern[str]]] = [
    ("crc32c_poly", re.compile(r"(?<![0-9A-Za-z_])(?:0x(?:82f6[' _]?3b78|1edc[' _]?6f41|05ec[' _]?76f1|f26b[' _]?8303|e13b[' _]?70f7)|2197175160|517762881)[uUlL]*\b", re.I)),
    ("crc32c_def", re.compile(r"\b(?:std::)?(?:uint32_t|u32)\s+crc32c\s*\([^;]*$")),
    ("fnv1a_const", re.compile(r"(?<![0-9A-Za-z_])(?:1099511628211|14695981039346656037?|2166136261|16777619|0xcbf2[' _]?9ce4[' _]?8422[' _]?2325|0x(?:0+[' _]?)?100[' _]?0000[' _]?01b3|0x0100[' _]?0193|0x811c[' _]?9dc5)[uUlL]*\b", re.I)),
    ("sha256_const", re.compile(r"(?<![0-9A-Za-z_])0x(?:428a[' _]?2f98|7137[' _]?4491|b5c0[' _]?fbcf|e9b5[' _]?dba5|3956[' _]?c25b|59f1[' _]?11f1|923f[' _]?82a4|ab1c[' _]?5ed5)[uUlL]*\b", re.I)),
    ("sha256_def", re.compile(r"\b(?:void|Digest256|std::array<[^>]+>)\s+sha256\s*\([^;]*$")),
    ("blake3_def", re.compile(r"(?:\b(?:Digest256|std::array<[^>]+>)\s+blake3_256\s*\([^;]*$|\bblake3_g\s*\([^;]*$|(?<![0-9A-Za-z_])0x(?:6a09[' _]?e667|bb67[' _]?ae85|3c6e[' _]?f372|a54f[' _]?f53a|510e[' _]?527f|9b05[' _]?688c|1f83[' _]?d9ab|5be0[' _]?cd19)[uUlL]*\b)", re.I)),
]

MULTILINE_RULES: List[Tuple[str, Pattern[str]]] = [
    ("crc32c_def", re.compile(r"\b(?:std::)?(?:uint32_t|u32)\s+crc32c\s*\([^;{}]*\{", re.M)),
    ("sha256_def", re.compile(r"\b(?:void|Digest256|std::array<[^>]+>)\s+sha256\s*\([^;{}]*\{", re.M)),
    ("blake3_def", re.compile(r"(?:\b(?:Digest256|std::array<[^>]+>)\s+blake3_256|\bblake3_g)\s*\([^;{}]*\{", re.M)),
]

LEGACY_BASELINE: Dict[str, List[Tuple[str, str]]] = {
    "include/harnessfs/format/codec.hpp": [("crc32c_def", "4898a0806df03982"), ("crc32c_poly", "3455e78e0b173a80")],
    "src/capability/fencing/fencing.cc": [("crc32c_def", "3b8a5feb5fcebc42"), ("crc32c_poly", "71d3151718c023dc")],
    "src/capability/token/token.cc": [("sha256_const", "f81bddbbaafe3e24"), ("sha256_const", "f13c214a5cdc28b7"), ("blake3_def", "bf43a8b56d0b0b7b"), ("blake3_def", "ebb9546082c1dc2d")],
    "src/control/control.cc": [("sha256_const", "f81bddbbaafe3e24"), ("sha256_const", "f13c214a5cdc28b7"), ("blake3_def", "bf43a8b56d0b0b7b"), ("blake3_def", "ebb9546082c1dc2d")],
    "src/gc/cleaner/cleaner.cc": [
        ("fnv1a_const", "a46d534242cb0845"), ("fnv1a_const", "401713679490780e"),
        ("crc32c_def", "263c52b460dbe94d"), ("crc32c_poly", "3455e78e0b173a80"),
        ("fnv1a_const", "2ea160577cc56912"), ("fnv1a_const", "44efef69c8db1966"), ("fnv1a_const", "44efef69c8db1966"),
    ],
    "src/gc/proof/proof.cc": [
        ("fnv1a_const", "170c6fb9965a6022"), ("fnv1a_const", "419fea82d2c60c15"),
        ("crc32c_def", "dfddf4db675105e9"), ("crc32c_poly", "3455e78e0b173a80"),
    ],
    "src/locator/journal.cc": [
        ("fnv1a_const", "12178c14320c4e0a"), ("fnv1a_const", "41991395a705601d"),
        ("fnv1a_const", "41991395a705601d"), ("fnv1a_const", "513c49e3f86baefa"),
        ("fnv1a_const", "41991395a705601d"), ("crc32c_def", "263c52b460dbe94d"), ("crc32c_poly", "3455e78e0b173a80"),
    ],
    "src/manifest/manifest.cc": [("blake3_def", "ab722776ee446ba5"), ("blake3_def", "64a6d8065435cf93"), ("blake3_def", "6bd234a487a3f8b5"), ("blake3_def", "d56ba23925375410")],
    "src/namespace/core/core.cc": [("fnv1a_const", "f532fdf00e728022"), ("fnv1a_const", "401713679490780e")],
    "src/namespace/directory/directory.cc": [("fnv1a_const", "f532fdf00e728022"), ("fnv1a_const", "401713679490780e")],
    "src/namespace/quota/quota.cc": [("fnv1a_const", "f532fdf00e728022"), ("fnv1a_const", "401713679490780e")],
    "src/namespace/topology/topology.cc": [("fnv1a_const", "f532fdf00e728022"), ("fnv1a_const", "401713679490780e")],
    "src/one_host/assembly.cc": [("fnv1a_const", "f532fdf00e728022"), ("fnv1a_const", "401713679490780e")],
    "src/plan/operation_plan.cc": [("sha256_const", "f81bddbbaafe3e24"), ("sha256_const", "f13c214a5cdc28b7"), ("blake3_def", "bf43a8b56d0b0b7b"), ("blake3_def", "ebb9546082c1dc2d")],
    "src/raft/checkpoint/checkpoint.cc": [("crc32c_def", "b711927420ce6559"), ("crc32c_poly", "71d3151718c023dc")],
    "src/raft/core/core.cc": [("crc32c_def", "473df91329a4f0fa"), ("crc32c_poly", "71d3151718c023dc")],
    "src/rpc/frame/frame.cc": [("crc32c_def", "263c52b460dbe94d"), ("crc32c_poly", "3455e78e0b173a80")],
    "src/session/session.cc": [("crc32c_def", "3b8a5feb5fcebc42"), ("crc32c_poly", "71d3151718c023dc")],
    "src/snapshot/snapshot.cc": [("crc32c_def", "fab5784a0b6bca0f"), ("crc32c_poly", "3455e78e0b173a80")],
    "src/store/index/index.cc": [
        ("fnv1a_const", "513c49e3f86baefa"), ("fnv1a_const", "41991395a705601d"),
        ("crc32c_def", "263c52b460dbe94d"), ("crc32c_poly", "3455e78e0b173a80"),
    ],
    "src/store/segment/segment.cc": [
        ("fnv1a_const", "513c49e3f86baefa"), ("fnv1a_const", "41991395a705601d"),
        ("crc32c_def", "263c52b460dbe94d"), ("crc32c_poly", "3455e78e0b173a80"),
    ],
}


_RAW_STR_RE = re.compile(r'R"([^()\\\s]{0,16})\(')
_NUM_LIT_RE = re.compile(r"[0-9](?:[0-9A-Za-z_]|'[0-9A-Za-z])*")
_CPP_CHAR_RE = re.compile(r"'(?:\\.|[^'\\\n]){1,8}'")
_RS_CHAR_RE = re.compile(r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]+\}|.)|[^'\\\n])'")


def strip_comments(text: str, is_rust: bool = False) -> str:
    out: List[str] = []
    i = 0
    n = len(text)
    in_str = False
    char_re = _RS_CHAR_RE if is_rust else _CPP_CHAR_RE
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if not is_rust and ch == "R" and i + 1 < n and text[i + 1] == '"':
            rm = _RAW_STR_RE.match(text, i)
            if rm:
                end_tok = ")" + rm.group(1) + '"'
                end_pos = text.find(end_tok, rm.end())
                nxt = n if end_pos == -1 else end_pos + len(end_tok)
                out.append(text[i:nxt])
                i = nxt
                continue
        if ch.isdigit() and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            nm = _NUM_LIT_RE.match(text, i)
            if nm:
                out.append(nm.group(0))
                i = nm.end()
                continue
        if ch == "'":
            cm = char_re.match(text, i)
            if cm:
                out.append(cm.group(0))
                i = cm.end()
                continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_repo(
    repo_root: pathlib.Path,
    milestone: str = "L1",
    baseline: Optional[Dict[str, List[Tuple[str, str]]]] = None,
) -> Dict[str, object]:
    if baseline is None:
        baseline = LEGACY_BASELINE

    files_scanned = 0
    baseline_hits = 0
    violations: List[Dict[str, object]] = []

    for sub in ("include", "src"):
        sub_dir = repo_root / sub
        if not sub_dir.is_dir():
            continue
        for path in sorted(sub_dir.rglob("*")):
            if not path.is_file() or path.suffix not in SCAN_SUFFIXES:
                continue
            rel = path.relative_to(repo_root).as_posix()
            if rel.startswith(EXEMPT_PREFIXES):
                continue
            files_scanned += 1
            allowed: Counter[Tuple[str, str]] = collections.Counter(
                baseline.get(rel, [])
            )
            if milestone == "M-010" and rel == "include/harnessfs/format/codec.hpp":
                allowed.clear()

            stripped = strip_comments(
                path.read_text(encoding="utf-8", errors="replace"),
                is_rust=(path.suffix == ".rs"),
            )
            actual: Counter[Tuple[str, str]] = collections.Counter()
            line_records: Dict[Tuple[str, str], List[Tuple[int, str]]] = collections.defaultdict(list)
            matched_lines_by_rule: Dict[str, set] = collections.defaultdict(set)
            for lineno, raw_line in enumerate(stripped.splitlines(), 1):
                norm = " ".join(raw_line.split())
                if not norm:
                    continue
                for rname, pat in RULES:
                    if pat.search(norm):
                        lhash = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
                        key = (rname, lhash)
                        actual[key] += 1
                        line_records[key].append((lineno, norm[:120]))
                        matched_lines_by_rule[rname].add(lineno)
            for rname, mpat in MULTILINE_RULES:
                for m in mpat.finditer(stripped):
                    if "\n" not in m.group(0):
                        continue
                    start_line = stripped.count("\n", 0, m.start()) + 1
                    end_line = stripped.count("\n", 0, m.end()) + 1
                    if any(ln in matched_lines_by_rule[rname] for ln in range(start_line, end_line + 1)):
                        continue
                    norm = " ".join(m.group(0).split())
                    lhash = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
                    key = (rname, lhash)
                    actual[key] += 1
                    line_records[key].append((start_line, norm[:120]))

            for key, count in sorted(actual.items()):
                allow_count = allowed.get(key, 0)
                if count <= allow_count:
                    baseline_hits += count
                else:
                    baseline_hits += allow_count
                    excess = count - allow_count
                    for lineno, snippet in line_records[key][allow_count : allow_count + excess]:
                        violations.append({"file": rel, "line": lineno, "rule": key[0], "line_sha256": key[1], "snippet": snippet})

    return {
        "passed": len(violations) == 0,
        "milestone": milestone,
        "files_scanned": files_scanned,
        "baseline_hits": baseline_hits,
        "violations_count": len(violations),
        "violations": violations,
        "python_version": sys.version.split()[0],
    }


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="hfs_hash_lint_selftest_") as td:
        root = pathlib.Path(td)
        (root / "include/harnessfs/platform/crypto").mkdir(parents=True)
        (root / "src/platform/crypto").mkdir(parents=True)
        (root / "src/demo").mkdir(parents=True)

        # 1. Exempt platform/crypto, comments, char literals, and raw strings must pass
        (root / "src/platform/crypto/crc.cc").write_text(
            "uint32_t crc32c(const uint8_t* p) { return 0x82f63b78U; }\n",
            encoding="utf-8",
        )
        (root / "src/demo/clean.cc").write_text(
            "// 0x82f63b78U in comment is ignored\n"
            "char q = '\"'; // 0x82f63b78U\n"
            "const char* r = R\"tag(hello \"world\")tag\"; // 0x82f63b78U\n"
            "/* 0x1edc6f41U */ int ok() { return 0; }\n",
            encoding="utf-8",
        )
        res = scan_repo(root, baseline={})
        assert res["passed"] is True, res

        # 2. Expanded mutation probes (FNV-1a 20-digit/hex/32-bit, Castagnoli dec/table/multiline, SHA256, BLAKE3)
        probes = [
            "uint64_t f1 = 14695981039346656037ULL;",
            "uint64_t f2 = 0x00000100000001b3ULL;",
            "uint32_t f3 = 2166136261U ^ 16777619U;",
            "uint32_t c1 = 2197175160U;",
            "uint32_t c2 = 517762881U;",
            "uint32_t c3 = 0xf26b8303U ^ 0xe13b70f7U;",
            "uint32_t s1 = 0x3956c25bU ^ 0x59f111f1U ^ 0x923f82a4U ^ 0xab1c5ed5U;",
            "void sha256(const uint8_t* p, size_t n, uint8_t out[32]) {}",
            "void\nsha256(const uint8_t* p, size_t n, uint8_t out[32]) {}",
            "uint32_t b1 = 0xa54ff53aU ^ 0x510e527fU ^ 0x9b05688cU ^ 0x1f83d9abU ^ 0x5be0cd19U;",
            "void blake3_g(uint32_t* v) {}",
            "uint32_t\ncrc32c(const uint8_t* p) { return 0; }",
            "Digest256\nblake3_256(const uint8_t* p) { return {}; }",
        ]
        for idx, code in enumerate(probes):
            pfile = root / f"src/demo/probe_{idx}.cc"
            pfile.write_text(code + "\n", encoding="utf-8")
            pr = scan_repo(root, baseline={})
            assert pr["passed"] is False and pr["violations_count"] >= 1, (idx, code, pr)
            pfile.unlink()

        # 3. New unallowlisted hash copy must fail
        (root / "src/demo/bad_crc.cc").write_text(
            "uint32_t crc32c(int x) {\n  return x ^ 0x82f63b78U;\n}\n",
            encoding="utf-8",
        )
        res_bad = scan_repo(root, baseline={})
        assert res_bad["passed"] is False, res_bad
        assert res_bad["violations_count"] == 2, res_bad

        # 3. Modified line in an allowlisted file must fail
        allow_line = "uint32_t h = 1469598103934665603ULL;"
        allow_hash = hashlib.sha256(allow_line.encode("utf-8")).hexdigest()[:16]
        (root / "src/demo/bad_crc.cc").unlink()
        (root / "src/demo/legacy.cc").write_text(allow_line + "\n", encoding="utf-8")
        custom_base = {"src/demo/legacy.cc": [("fnv1a_const", allow_hash)]}
        assert scan_repo(root, baseline=custom_base)["passed"] is True

        (root / "src/demo/legacy.cc").write_text(
            "uint32_t h = 1469598103934665603ULL; uint32_t extra = 1469598103934665603ULL;\n",
            encoding="utf-8",
        )
        res_mod = scan_repo(root, baseline=custom_base)
        assert res_mod["passed"] is False, res_mod

        # 4. M-010 retires include/harnessfs/format/codec.hpp allowlist
        (root / "include/harnessfs/format").mkdir(parents=True)
        (root / "include/harnessfs/format/codec.hpp").write_text(
            "constexpr std::uint32_t crc32c(std::span<const Byte> input) noexcept {\n",
            encoding="utf-8",
        )
        assert scan_repo(root, milestone="M-010")["passed"] is False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--milestone", choices=("L1", "M-010"), default="L1")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        if args.json:
            print(json.dumps({"self_test": "ok"}))
        else:
            print("check_no_hash_duplication self-test: OK")
        return 0

    report = scan_repo(pathlib.Path(args.repo_root).resolve(), milestone=args.milestone)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"check_no_hash_duplication ({args.milestone}, Python {report['python_version']}): "
            f"passed={report['passed']} files={report['files_scanned']} "
            f"baseline_hits={report['baseline_hits']} violations={report['violations_count']}"
        )
        for v in report["violations"]:
            print(f"  VIOLATION {v['file']}:{v['line']} [{v['rule']}] {v['snippet']}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
