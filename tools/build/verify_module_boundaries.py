#!/usr/bin/env python3
"""HarnessFS dynamic ownership-aware multilingual module boundary verifier."""

import argparse
import ast
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

STAGES = ("L0", "M-000", "M-010", "M-020", "M-030", "M-040", "M-050", "M-060")
STAGE_ORDER = {name: idx for idx, name in enumerate(STAGES)}

CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".h", ".hpp"}
COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
COMMENT_LINE_RE = re.compile(r"//[^\n]*")
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*(["<])([^">]+)[">]', re.MULTILINE)
DEFER_RE = re.compile(r"(?:^|[;\n])[ \t]*cmake_language\s*\(\s*DEFER\b", re.IGNORECASE)
NAME_RE = re.compile(r"\bNAME\s+([a-z][a-z0-9_]*)")
MANIFEST_RE = re.compile(r"\bMANIFEST\s+([^\s\)]+)")
DEPS_RE = re.compile(
    r"\bMODULE_DEPENDENCIES\s+(.*?)(?:\b(?:ROOT_RELATIVE|NAME|TYPE|SOURCES|MODULE_DEPENDENCIES|LOCKED_DEPENDENCIES|COMPILE_DEFINITIONS|INCLUDE_DIRECTORIES)\b|$)",
    re.DOTALL,
)

ALLOWED_DOTFILES = {".gitignore", ".gitkeep"}


def strip_c_comments(text: str) -> str:
    text = COMMENT_BLOCK_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return COMMENT_LINE_RE.sub("", text)


def strip_cmake_comments(text: str) -> str:
    out: List[str] = []
    i = 0
    n = len(text)
    in_quote = False
    while i < n:
        ch = text[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == '"':
            in_quote = True
            out.append(ch)
            i += 1
            continue
        if ch == "#":
            if i + 1 < n and text[i + 1] == "[":
                j = i + 2
                while j < n and text[j] == "=":
                    j += 1
                if j < n and text[j] == "[":
                    close_seq = "]" + ("=" * (j - (i + 2))) + "]"
                    end_idx = text.find(close_seq, j + 1)
                    if end_idx != -1:
                        newlines = text[i : end_idx + len(close_seq)].count("\n")
                        out.append("\n" * newlines)
                        i = end_idx + len(close_seq)
                        continue
            nl = text.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_cmake_call_blocks(text: str, func_name: str) -> List[str]:
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_]){re.escape(func_name)}\s*\(", re.IGNORECASE
    )
    blocks: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = pattern.search(text, pos)
        if not m:
            break
        start = m.end()
        i = start
        depth = 1
        in_quote = False
        while i < n and depth > 0:
            ch = text[i]
            if in_quote:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_quote = False
            else:
                if ch == '"':
                    in_quote = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        blocks.append(text[start:i])
                        i += 1
                        break
            i += 1
        pos = i
    return blocks


def tarjan_sccs(nodes: Set[str], edges: Set[Tuple[str, str]]) -> List[List[str]]:
    adj: Dict[str, List[str]] = {n: [] for n in nodes}
    for u, v in edges:
        if u != v:
            adj.setdefault(u, []).append(v)
            adj.setdefault(v, [])
    for k in adj:
        adj[k].sort()

    index = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    on_stack: Set[str] = set()
    stack: List[str] = []
    sccs: List[List[str]] = []

    sys.setrecursionlimit(max(sys.getrecursionlimit(), len(adj) * 4 + 100))

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in adj.get(v, ()):
            if w not in indices:
                strongconnect(w)
                if lowlink[w] < lowlink[v]:
                    lowlink[v] = lowlink[w]
            elif w in on_stack:
                if indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]

        if lowlink[v] == indices[v]:
            comp: List[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for v in sorted(adj):
        if v not in indices:
            strongconnect(v)
    return sorted(sccs)


def build_stdlib_set() -> Set[str]:
    names: Set[str] = set(sys.builtin_module_names)
    names.add("__future__")
    stdlib_fn = getattr(sys, "stdlib_module_names", None)
    if stdlib_fn is not None:
        names.update(stdlib_fn)
        return names
    stdlib_dir = pathlib.Path(os.__file__).resolve().parent
    for entry in stdlib_dir.iterdir():
        stem = entry.name
        if stem in {"site-packages", "dist-packages", "__pycache__"}:
            continue
        if entry.is_dir() and (entry / "__init__.py").is_file():
            names.add(stem)
        elif entry.is_file() and entry.suffix == ".py":
            names.add(entry.stem)
    dyn = stdlib_dir / "lib-dynload"
    if dyn.is_dir():
        for entry in dyn.iterdir():
            if entry.is_file() and ".so" in entry.name:
                names.add(entry.name.split(".", 1)[0])
    return names


class OwnershipClassifier:
    def __init__(self, ir_data: Dict[str, Any]) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.prefixes: List[Tuple[Tuple[str, ...], str, Dict[str, Any]]] = []
        for node in ir_data.get("nodes", []):
            key = f"{node['blueprint_id']}#{node['item_id']}"
            self.nodes[key] = node
            for p in node.get("owned_paths", []):
                self.prefixes.append((tuple(p), key, node))

    def classify(self, rel_path: str) -> Tuple[Optional[Dict[str, Any]], List[str]]:
        parts = tuple(rel_path.split("/"))
        best_len = -1
        best_nodes: Dict[str, Dict[str, Any]] = {}
        for pt, key, node in self.prefixes:
            if len(parts) >= len(pt) and parts[: len(pt)] == pt:
                if len(pt) > best_len:
                    best_len = len(pt)
                    best_nodes = {key: node}
                elif len(pt) == best_len:
                    best_nodes[key] = node
        if not best_nodes:
            return None, []
        if len(best_nodes) > 1:
            roles = {n["role"] for n in best_nodes.values()}
            bps = {n["blueprint_id"] for n in best_nodes.values()}
            if len(roles) > 1 or len(bps) > 1:
                return None, sorted(best_nodes.keys())
        first_key = sorted(best_nodes.keys())[0]
        return best_nodes[first_key], []


def is_edge_allowed(src_node: Dict[str, Any], dst_node: Dict[str, Any]) -> Tuple[bool, str]:
    s_bp = src_node["blueprint_id"]
    d_bp = dst_node["blueprint_id"]
    s_role = src_node["role"]
    d_role = dst_node["role"]
    if s_bp == d_bp:
        return True, "same-blueprint"
    if s_role == "leaf" and d_role == "platform":
        return True, "leaf->platform"
    if s_role == "platform" and d_role == "platform":
        return True, "platform->platform"
    if s_role == "platform" and d_role == "leaf":
        if bool(src_node.get("harvest", False)):
            return True, "harvest->leaf"
        return False, "plt->leaf"
    if s_role == "leaf" and d_role == "leaf":
        return False, "leaf->leaf"
    if s_role == "master":
        return True, "master"
    return False, f"{s_role}->{d_role}"


def resolve_include(
    repo_root: pathlib.Path,
    src_file: pathlib.Path,
    delim: str,
    target: str,
    basename_index: Dict[str, List[str]],
) -> Optional[str]:
    candidates: List[pathlib.Path] = []
    if delim == '"':
        candidates.append(src_file.parent / target)
    candidates.append(repo_root / "include" / target)
    candidates.append(repo_root / "src" / target)
    candidates.append(repo_root / target)
    for cand in candidates:
        if cand.is_file():
            try:
                return cand.resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                pass
    if delim == '"' and "/" not in target:
        matches = basename_index.get(target, [])
        if len(matches) == 1:
            return matches[0]
    return None


def _resolve_depfile_token(
    tok_str: str, build_dir: pathlib.Path, repo_real: pathlib.Path
) -> Optional[str]:
    tok = pathlib.Path(tok_str)
    if tok.is_absolute():
        try:
            return tok.resolve().relative_to(repo_real).as_posix()
        except ValueError:
            return None
    repo_cand = (repo_real / tok).resolve()
    try:
        rel = repo_cand.relative_to(repo_real).as_posix()
        if repo_cand.exists():
            return rel
    except ValueError:
        pass
    build_cand = (build_dir / tok).resolve()
    try:
        return build_cand.relative_to(repo_real).as_posix()
    except ValueError:
        return None


def parse_depfiles(
    build_dir: pathlib.Path, repo_root: pathlib.Path
) -> List[Tuple[str, str]]:
    repo_real = repo_root.resolve()
    edges: List[Tuple[str, str]] = []
    if not build_dir.is_dir():
        return edges
    for dfile in sorted(build_dir.rglob("*.d")):
        raw = dfile.read_text(encoding="utf-8", errors="replace")
        joined = raw.replace("\\\r\n", " ").replace("\\\n", " ")
        # Unescape "\ " safely
        placeholder = "\x00"
        joined = joined.replace("\\ ", placeholder)
        for rule_line in joined.splitlines():
            if ":" not in rule_line:
                continue
            _, rhs = rule_line.split(":", 1)
            tokens = [t.replace(placeholder, " ").strip() for t in rhs.split() if t.strip()]
            if len(tokens) < 2:
                continue
            src_rel = _resolve_depfile_token(tokens[0], build_dir, repo_real)
            if not src_rel or not (src_rel.startswith("src/") or src_rel.startswith("include/")):
                continue
            for dep_str in tokens[1:]:
                dep_rel = _resolve_depfile_token(dep_str, build_dir, repo_real)
                if not dep_rel or dep_rel == src_rel:
                    continue
                if dep_rel.startswith("src/") or dep_rel.startswith("include/"):
                    edges.append((src_rel, dep_rel))
    return edges


def find_cargo_binary() -> Optional[str]:
    found = shutil.which("cargo")
    if found:
        return found
    fallback = pathlib.Path.home() / ".rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo"
    if fallback.is_file():
        return str(fallback)
    return None


def stage_permits_retire(stage: str, retire_at: str) -> bool:
    # An edge retired at M-010 is permitted at L0 and M-000, forbidden at M-010+.
    return STAGE_ORDER[stage] < STAGE_ORDER[retire_at]


def bp_vertex(node: Dict[str, Any]) -> str:
    if node["blueprint_id"] == "plt":
        if node.get("harvest"):
            return f"plt:harvest#{node['item_id']}"
        return "plt:platform"
    return node["blueprint_id"]


def run_audit(args: argparse.Namespace) -> Tuple[bool, Dict[str, Any]]:
    repo_root = pathlib.Path(args.repo_root).resolve()
    ir_path = pathlib.Path(args.ir)
    if not ir_path.is_absolute():
        ir_path = repo_root / ir_path
    stack_path = pathlib.Path(args.stack)
    if not stack_path.is_absolute():
        stack_path = repo_root / stack_path
    ratchet_path = pathlib.Path(args.ratchet)
    if not ratchet_path.is_absolute():
        ratchet_path = repo_root / ratchet_path

    ir_data = json.loads(ir_path.read_text(encoding="utf-8"))
    stack_data = json.loads(stack_path.read_text(encoding="utf-8"))
    ratchet_data = json.loads(ratchet_path.read_text(encoding="utf-8"))

    allowed_exts = set(stack_data.get("boundaries", {}).get("code_extensions", []))
    classifier = OwnershipClassifier(ir_data)
    stage = args.milestone

    errors: List[str] = []

    # 1. Scan src/ and include/ for ownership, ambiguities, stray dotfiles, extensions
    src_inc_files: List[pathlib.Path] = []
    unowned_src_inc: List[str] = []
    ambiguous_roles: List[Dict[str, Any]] = []
    stray_dotfiles: List[str] = []
    bad_extensions: List[str] = []
    basename_index: Dict[str, List[str]] = {}

    for root_name in ("src", "include", "tests", "tools", "benchmarks"):
        root_dir = repo_root / root_name
        if not root_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in {".git", "target", "__pycache__", ".hfs-build", "e2e_v22"}
            )
            for fname in sorted(filenames):
                fpath = pathlib.Path(dirpath) / fname
                rel = fpath.relative_to(repo_root).as_posix()
                if fname.startswith("."):
                    if fname not in ALLOWED_DOTFILES:
                        stray_dotfiles.append(rel)
                    continue
                if root_name in ("src", "include"):
                    ext = fpath.suffix
                    is_cargo_manifest = root_name == "src" and fname in {"Cargo.toml", "Cargo.lock"}
                    if ext not in allowed_exts and not is_cargo_manifest:
                        bad_extensions.append(rel)
                        continue
                    node, ambig = classifier.classify(rel)
                    if ambig:
                        ambiguous_roles.append({"path": rel, "candidates": ambig})
                    elif node is None:
                        unowned_src_inc.append(rel)
                    if ext in CPP_EXTENSIONS:
                        src_inc_files.append(fpath)
                        basename_index.setdefault(fname, []).append(rel)

    if stray_dotfiles:
        errors.append(f"stray dotfiles detected: {stray_dotfiles}")
    if bad_extensions:
        errors.append(f"unapproved extensions in src/include: {bad_extensions}")
    if ambiguous_roles:
        errors.append(f"equal-specificity role ambiguity: {ambiguous_roles}")
    if unowned_src_inc:
        errors.append(f"unowned files in src/include: {unowned_src_inc}")

    # 2. C/C++ #include + optional .d depfile edge extraction & 32-edge ratchet
    allow_includes: Dict[Tuple[str, str], Dict[str, Any]] = {
        (e["source"], e["target"]): e for e in ratchet_data.get("forbidden_includes", [])
    }
    raw_edges_by_file: Set[Tuple[str, str]] = set()
    for fpath in src_inc_files:
        src_rel = fpath.relative_to(repo_root).as_posix()
        txt = strip_c_comments(fpath.read_text(encoding="utf-8", errors="replace"))
        for match in INCLUDE_RE.finditer(txt):
            delim, target = match.group(1), match.group(2)
            dst_rel = resolve_include(repo_root, fpath, delim, target, basename_index)
            if dst_rel and dst_rel != src_rel:
                raw_edges_by_file.add((src_rel, dst_rel))

    depfile_edges: List[Tuple[str, str]] = []
    bdir_resolved: Optional[pathlib.Path] = None
    if args.build_dir:
        bdir = pathlib.Path(args.build_dir)
        if not bdir.is_absolute():
            bdir = repo_root / bdir
        bdir_resolved = bdir.resolve()
        depfile_edges = parse_depfiles(bdir, repo_root)
        direct_adj: Dict[str, Set[str]] = {}
        for s_rel, d_rel in raw_edges_by_file:
            direct_adj.setdefault(s_rel, set()).add(d_rel)
        reach_cache: Dict[str, Set[str]] = {}

        def reachable_from(start: str) -> Set[str]:
            if start in reach_cache:
                return reach_cache[start]
            visited: Set[str] = set()
            stack: List[str] = list(direct_adj.get(start, ()))
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                for nxt in direct_adj.get(cur, ()):
                    if nxt not in visited:
                        stack.append(nxt)
            reach_cache[start] = visited
            return visited

        for src_rel, dst_rel in depfile_edges:
            if dst_rel not in reachable_from(src_rel):
                raw_edges_by_file.add((src_rel, dst_rel))

    forbidden_includes: List[Dict[str, Any]] = []
    new_forbidden_includes: List[Dict[str, Any]] = []
    retired_violation_includes: List[Dict[str, Any]] = []
    all_bp_edges: Set[Tuple[str, str]] = set()
    non_allow_bp_edges: Set[Tuple[str, str]] = set()
    all_item_edges: Set[Tuple[str, str]] = set()
    non_allow_item_edges: Set[Tuple[str, str]] = set()

    for src_rel, dst_rel in sorted(raw_edges_by_file):
        sn, _ = classifier.classify(src_rel)
        dn, _ = classifier.classify(dst_rel)
        if sn is None or dn is None:
            continue
        s_bp = bp_vertex(sn)
        d_bp = bp_vertex(dn)
        s_it = f"{sn['blueprint_id']}#{sn['item_id']}"
        d_it = f"{dn['blueprint_id']}#{dn['item_id']}"
        all_bp_edges.add((s_bp, d_bp))
        all_item_edges.add((s_it, d_it))

        allowed, kind = is_edge_allowed(sn, dn)
        if allowed:
            non_allow_bp_edges.add((s_bp, d_bp))
            non_allow_item_edges.add((s_it, d_it))
            continue

        rec = {
            "source": src_rel,
            "target": dst_rel,
            "src_node": s_it,
            "dst_node": d_it,
            "kind": kind,
        }
        forbidden_includes.append(rec)
        allow_entry = allow_includes.get((src_rel, dst_rel))
        if allow_entry is None:
            new_forbidden_includes.append(rec)
            non_allow_bp_edges.add((s_bp, d_bp))
            non_allow_item_edges.add((s_it, d_it))
        else:
            rec["retire_at"] = allow_entry["retire_at"]
            if not stage_permits_retire(stage, allow_entry["retire_at"]):
                retired_violation_includes.append(rec)

    if new_forbidden_includes:
        errors.append(
            f"new forbidden C/C++ #include edges ({len(new_forbidden_includes)}): {new_forbidden_includes}"
        )
    if retired_violation_includes:
        errors.append(
            f"forbidden C/C++ #include edges exceeding milestone {stage} ratchet ({len(retired_violation_includes)}): {retired_violation_includes}"
        )

    # 3. CMake hfs-module.cmake MODULE_DEPENDENCIES & 9-path DEFER ratchet
    defer_allowlist = set(ratchet_data.get("defer_allowlist", []))
    defer_paths: List[str] = []
    defer_skip_dirs = {".git", "target", ".hfs-build", "__pycache__", "e2e_v22", "CMakeFiles"}
    cmake_files_for_defer: List[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        cur_dir = pathlib.Path(dirpath).resolve()
        if bdir_resolved is not None and (cur_dir == bdir_resolved or bdir_resolved in cur_dir.parents):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in defer_skip_dirs
            and (bdir_resolved is None or (cur_dir / d).resolve() != bdir_resolved)
        )
        for fname in sorted(filenames):
            if fname == "CMakeLists.txt" or fname.endswith(".cmake"):
                cmake_files_for_defer.append(pathlib.Path(dirpath) / fname)

    for cfile in sorted(cmake_files_for_defer, key=lambda p: p.relative_to(repo_root).as_posix()):
        rel = cfile.relative_to(repo_root).as_posix()
        raw_cmake = cfile.read_text(encoding="utf-8", errors="replace")
        stripped_cmake = strip_cmake_comments(raw_cmake)
        if DEFER_RE.search(stripped_cmake):
            defer_paths.append(rel)

    new_defers = [p for p in defer_paths if p not in defer_allowlist]
    if new_defers:
        errors.append(f"new cmake_language(DEFER) outside 9-path allowlist: {new_defers}")
    if stage in ("M-040",) and (
        len(defer_paths) > 1 or any(p.startswith("src/") for p in defer_paths)
    ):
        errors.append(f"M-040 DEFER ratchet violated (<=1 and 0 in src/): {defer_paths}")
    elif stage in ("M-050", "M-060") and defer_paths:
        errors.append(f"{stage} requires 0 DEFER repo-wide: {defer_paths}")

    cmake_modules: Dict[str, Tuple[str, List[str], Optional[Dict[str, Any]]]] = {}
    rust_tools: List[Tuple[str, str, str]] = []
    for root_name in ("src", "tests", "tools"):
        root_dir = repo_root / root_name
        if not root_dir.is_dir():
            continue
        for mfile in sorted(root_dir.rglob("hfs-module.cmake")):
            rel = mfile.relative_to(repo_root).as_posix()
            txt = strip_cmake_comments(mfile.read_text(encoding="utf-8", errors="replace"))
            owner_node, _ = classifier.classify(rel)
            for blk in extract_cmake_call_blocks(txt, "hfs_add_cpp_module"):
                nm = NAME_RE.search(blk)
                if not nm:
                    continue
                dm = DEPS_RE.search(blk)
                deps = dm.group(1).split() if dm else []
                cmake_modules[nm.group(1)] = (rel, deps, owner_node)
            for blk in extract_cmake_call_blocks(txt, "hfs_add_rust_tool"):
                nm = NAME_RE.search(blk)
                mm = MANIFEST_RE.search(blk)
                if nm and mm:
                    is_root_rel = bool(re.search(r"\bROOT_RELATIVE\b", blk))
                    mpath = (repo_root / mm.group(1)) if is_root_rel else (mfile.parent / mm.group(1))
                    rust_tools.append((nm.group(1), rel, mpath.resolve().relative_to(repo_root).as_posix()))

    allow_cmake: Dict[Tuple[str, str], Dict[str, Any]] = {
        (e["module"], e["dep_module"]): e
        for e in ratchet_data.get("forbidden_cmake_src_deps", [])
    }
    forbidden_cmake: List[Dict[str, Any]] = []
    new_forbidden_cmake: List[Dict[str, Any]] = []
    retired_violation_cmake: List[Dict[str, Any]] = []
    for mod_name, (rel, deps, sn) in sorted(cmake_modules.items()):
        if not rel.startswith("src/") or sn is None:
            continue
        for dep in deps:
            if dep not in cmake_modules:
                continue
            _, _, dn = cmake_modules[dep]
            if dn is None:
                continue
            s_bp = bp_vertex(sn)
            d_bp = bp_vertex(dn)
            s_it = f"{sn['blueprint_id']}#{sn['item_id']}"
            d_it = f"{dn['blueprint_id']}#{dn['item_id']}"
            allowed, kind = is_edge_allowed(sn, dn)
            if allowed:
                non_allow_bp_edges.add((s_bp, d_bp))
                non_allow_item_edges.add((s_it, d_it))
                continue
            rec = {
                "manifest": rel,
                "module": mod_name,
                "dep_module": dep,
                "src_node": s_it,
                "dst_node": d_it,
                "kind": kind,
            }
            forbidden_cmake.append(rec)
            allow_entry = allow_cmake.get((mod_name, dep))
            if allow_entry is None:
                new_forbidden_cmake.append(rec)
                non_allow_bp_edges.add((s_bp, d_bp))
                non_allow_item_edges.add((s_it, d_it))
            else:
                rec["retire_at"] = allow_entry["retire_at"]
                if not stage_permits_retire(stage, allow_entry["retire_at"]):
                    retired_violation_cmake.append(rec)

    if new_forbidden_cmake:
        errors.append(
            f"new forbidden CMake MODULE_DEPENDENCIES ({len(new_forbidden_cmake)}): {new_forbidden_cmake}"
        )
    if retired_violation_cmake:
        errors.append(
            f"CMake MODULE_DEPENDENCIES exceeding milestone {stage} ratchet: {retired_violation_cmake}"
        )

    # Tarjan SCC check on non-allowlisted graph (#include/depfile + src/ CMake MODULE_DEPENDENCIES)
    bp_nodes = {bp_vertex(n) for n in ir_data.get("nodes", [])}
    item_nodes = {f"{n['blueprint_id']}#{n['item_id']}" for n in ir_data.get("nodes", [])}
    bp_sccs = tarjan_sccs(bp_nodes, non_allow_bp_edges)
    item_sccs = tarjan_sccs(item_nodes, non_allow_item_edges)
    if bp_sccs:
        errors.append(f"blueprint dependency SCC cycle(s) outside allowlist: {bp_sccs}")
    if item_sccs:
        errors.append(f"item dependency SCC cycle(s) outside allowlist: {item_sccs}")

    # 4. Rust Cargo offline metadata audit
    cargo_checked = 0
    cargo_forbidden: List[Dict[str, Any]] = []
    missing_cargo_locks: List[str] = []
    for tool_name, mod_rel, cargo_rel in rust_tools:
        lock_file = (repo_root / cargo_rel).parent / "Cargo.lock"
        if not lock_file.is_file():
            missing_cargo_locks.append(cargo_rel)
    if missing_cargo_locks:
        errors.append(f"registered hfs_add_rust_tool missing Cargo.lock: {missing_cargo_locks}")

    if not args.skip_cargo:
        cargo_bin = find_cargo_binary()
        if not cargo_bin:
            errors.append("cargo binary not found for offline cargo metadata audit")
        else:
            env = os.environ.copy()
            env["CARGO_NET_OFFLINE"] = "true"
            cargo_dir = str(pathlib.Path(cargo_bin).parent)
            env["PATH"] = f"{cargo_dir}:{env.get('PATH', '')}"

            cargo_manifests: List[pathlib.Path] = []
            for dirpath, dirnames, filenames in os.walk(repo_root):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in {".git", "target", ".hfs-build", "__pycache__", "e2e_v22"}
                )
                if "Cargo.toml" in filenames:
                    cargo_manifests.append(pathlib.Path(dirpath) / "Cargo.toml")

            for cm in sorted(cargo_manifests):
                cm_rel = cm.relative_to(repo_root).as_posix()
                proc = subprocess.run(
                    [
                        cargo_bin,
                        "metadata",
                        "--offline",
                        "--locked",
                        "--no-deps",
                        "--format-version",
                        "1",
                        "--manifest-path",
                        str(cm),
                    ],
                    cwd=str(repo_root),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    errors.append(
                        f"cargo metadata failed for {cm_rel}: {proc.stderr.strip()}"
                    )
                    continue
                cargo_checked += 1
                meta = json.loads(proc.stdout)
                pkg_by_id = {p["id"]: p for p in meta.get("packages", [])}
                for pkg in meta.get("packages", []):
                    pkg_dir = pathlib.Path(pkg["manifest_path"]).resolve().parent
                    try:
                        pkg_rel = pkg_dir.relative_to(repo_root).as_posix()
                    except ValueError:
                        continue
                    sn, _ = classifier.classify(pkg_rel)
                    if sn is None:
                        continue
                    for dep in pkg.get("dependencies", []):
                        dep_path = dep.get("path")
                        if not dep_path:
                            continue
                        try:
                            dep_rel = pathlib.Path(dep_path).resolve().relative_to(repo_root).as_posix()
                        except ValueError:
                            continue
                        dn, _ = classifier.classify(dep_rel)
                        if dn is None:
                            continue
                        allowed, kind = is_edge_allowed(sn, dn)
                        if not allowed:
                            cargo_forbidden.append(
                                {
                                    "manifest": cm_rel,
                                    "src_node": f"{sn['blueprint_id']}#{sn['item_id']}",
                                    "dst_node": f"{dn['blueprint_id']}#{dn['item_id']}",
                                    "kind": kind,
                                }
                            )
                _ = pkg_by_id
            if cargo_forbidden:
                errors.append(f"forbidden Cargo dependencies: {cargo_forbidden}")

    # 5. Python AST audit in tools/ and Docs/refactor/verify/
    stdlib_mods = build_stdlib_set()
    local_py_mods: Set[str] = {"tools"}
    py_files: List[pathlib.Path] = []
    for py_root in ("tools", "Docs/refactor/verify"):
        rpath = repo_root / py_root
        if not rpath.is_dir():
            continue
        for pf in sorted(rpath.rglob("*.py")):
            py_files.append(pf)
            local_py_mods.add(pf.stem)
            for parent in pf.relative_to(repo_root).parents:
                if parent.name:
                    local_py_mods.add(parent.name)

    py_checked = 0
    py_bad_imports: List[Dict[str, str]] = []
    for pf in py_files:
        rel = pf.relative_to(repo_root).as_posix()
        try:
            tree = ast.parse(pf.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError as exc:
            errors.append(f"Python syntax error in {rel}: {exc}")
            continue
        py_checked += 1
        for node in ast.walk(tree):
            mod_root: Optional[str] = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod_root = alias.name.split(".", 1)[0]
                    if mod_root not in stdlib_mods and mod_root not in local_py_mods:
                        py_bad_imports.append({"file": rel, "import": alias.name})
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mod_root = node.module.split(".", 1)[0]
                if mod_root not in stdlib_mods and mod_root not in local_py_mods:
                    py_bad_imports.append({"file": rel, "import": node.module})
    if py_bad_imports:
        errors.append(f"disallowed non-stdlib/non-local Python imports: {py_bad_imports}")

    passed = len(errors) == 0
    report: Dict[str, Any] = {
        "passed": passed,
        "milestone": stage,
        "python_version": sys.version.split()[0],
        "cpp_files_checked": len(src_inc_files),
        "depfile_edges_checked": len(depfile_edges),
        "unowned_src_include_count": len(unowned_src_inc),
        "ambiguous_role_count": len(ambiguous_roles),
        "stray_dotfiles_count": len(stray_dotfiles),
        "bad_extensions_count": len(bad_extensions),
        "forbidden_includes_count": len(forbidden_includes),
        "new_forbidden_count": len(new_forbidden_includes),
        "retired_violation_includes_count": len(retired_violation_includes),
        "forbidden_cmake_src_count": len(forbidden_cmake),
        "new_forbidden_cmake_count": len(new_forbidden_cmake),
        "defer_count": len(defer_paths),
        "defer_paths": defer_paths,
        "new_defer_count": len(new_defers),
        "bp_sccs_outside_allowlist": bp_sccs,
        "item_sccs_outside_allowlist": item_sccs,
        "cargo_manifests_checked": cargo_checked,
        "cargo_forbidden_count": len(cargo_forbidden),
        "python_files_checked": py_checked,
        "python_bad_imports": py_bad_imports,
        "errors": errors,
    }
    return passed, report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify HarnessFS architectural module boundaries and ratchets."
    )
    parser.add_argument(
        "--repo-root",
        default=str(pathlib.Path(__file__).resolve().parents[2]),
        help="Repository root directory.",
    )
    parser.add_argument("--ir", default="Docs/refactor/stack_ir.json", help="Path to stack_ir.json.")
    parser.add_argument(
        "--stack", default="Docs/refactor/blueprint_stack.json", help="Path to blueprint_stack.json."
    )
    parser.add_argument(
        "--ratchet",
        default="tools/build/boundary_ratchet.v1.json",
        help="Path to boundary_ratchet.v1.json.",
    )
    parser.add_argument(
        "--milestone",
        "--stage",
        dest="milestone",
        choices=STAGES,
        default="L0",
        help="Target milestone/stage ratchet level.",
    )
    parser.add_argument(
        "--build-dir",
        "--depfiles-dir",
        dest="build_dir",
        default=None,
        help="Optional build directory containing -MD/-MF .d depfiles.",
    )
    parser.add_argument("--skip-cargo", action="store_true", help="Skip cargo metadata check.")
    parser.add_argument("--json", "--json-out", dest="json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    passed, report = run_audit(args)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if passed else "FAIL"
        print(
            f"[verify_module_boundaries:{args.milestone}] {status} | "
            f"cpp={report['cpp_files_checked']} unowned={report['unowned_src_include_count']} "
            f"ambig={report['ambiguous_role_count']} forbidden_inc={report['forbidden_includes_count']} "
            f"new_inc={report['new_forbidden_count']} cmake_forb={report['forbidden_cmake_src_count']} "
            f"defer={report['defer_count']} cargo={report['cargo_manifests_checked']} py={report['python_files_checked']}"
        )
        for err in report["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
