#!/usr/bin/env python3
"""HarnessFS dynamic ownership-aware multilingual module boundary verifier (PLT-000 + PLT-014)."""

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

REQUIRED_BLUEPRINTS: Dict[str, str] = {
    "top": "master",
    "plt": "platform",
    "ha": "leaf",
    "perf": "leaf",
    "sec": "leaf",
    "ver": "leaf",
    "git": "leaf",
    "raid": "leaf",
}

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
SKIP_WALK_DIRS = {".git", "target", "__pycache__", ".hfs-build", "e2e_v22"}

SANITIZER_IGNORELIST_BASENAMES = {
    "asan_ignorelist.txt",
    "ubsan_ignorelist.txt",
    "tsan_ignorelist.txt",
    "msan_ignorelist.txt",
    "hwasan_ignorelist.txt",
    "cfi_ignorelist.txt",
    "dfsan_abilist.txt",
    "module.modulemap",
}


def _normalize_rel_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.strip("/")


def _is_sanitizer_ignorelist_token(tok_str: str) -> bool:
    name = pathlib.Path(tok_str.replace("\\", "/")).name.lower()
    if name in SANITIZER_IGNORELIST_BASENAMES:
        return True
    return name.endswith("_ignorelist.txt") or name.endswith("_blacklist.txt")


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
    """Longest-component-prefix architectural ownership classifier across all 8 blueprints."""

    def __init__(
        self,
        ir_data: Dict[str, Any],
        stack_data: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.prefixes: List[Tuple[Tuple[str, ...], str, Dict[str, Any]]] = []
        self.blueprints: Dict[str, str] = {}

        for bp in (stack_data or ir_data).get("blueprints", []):
            bp_id = bp.get("blueprint_id")
            role = bp.get("role")
            if bp_id and role:
                self.blueprints[str(bp_id)] = str(role)

        for node in ir_data.get("nodes", []):
            key = f"{node['blueprint_id']}#{node['item_id']}"
            self.nodes[key] = node
            self.blueprints.setdefault(str(node["blueprint_id"]), str(node["role"]))
            for p in node.get("owned_paths", []):
                parts = tuple(str(seg) for seg in p if str(seg))
                if parts:
                    self.prefixes.append((parts, key, node))

        self.arch_prefixes: List[Tuple[Tuple[str, ...], Dict[str, Any]]] = []
        self._register_architectural_roots(stack_data)

    def _register_architectural_roots(self, stack_data: Optional[Dict[str, Any]]) -> None:
        roots: Dict[Tuple[str, ...], Tuple[str, str, str, bool]] = {
            ("src", "platform"): ("plt", "ARCH_PLATFORM", "platform", False),
            ("include", "harnessfs", "platform"): ("plt", "ARCH_PLATFORM", "platform", False),
            ("include", "harnessfs", "format", "w6"): ("plt", "PLT-013", "platform", False),
            ("include", "harnessfs", "edition", "w6"): ("plt", "PLT-018", "platform", False),
            ("src", "edition", "w6"): ("plt", "PLT-018", "platform", False),
            ("model", "w6"): ("plt", "PLT-015", "platform", False),
            ("tools", "build"): ("plt", "PLT-014", "platform", False),
            ("src", "daemon", "w6"): ("plt", "PLT-016", "platform", True),
            ("src", "git"): ("git", "ARCH_GIT", "leaf", False),
            ("include", "harnessfs", "git"): ("git", "ARCH_GIT", "leaf", False),
            ("src", "raid"): ("raid", "ARCH_RAID", "leaf", False),
            ("include", "harnessfs", "raid"): ("raid", "ARCH_RAID", "leaf", False),
            ("src", "raft"): ("ha", "ARCH_HA", "leaf", False),
            ("include", "harnessfs", "raft"): ("ha", "ARCH_HA", "leaf", False),
            ("src", "codec"): ("perf", "ARCH_PERF", "leaf", False),
            ("include", "harnessfs", "codec"): ("perf", "ARCH_PERF", "leaf", False),
            ("src", "security"): ("sec", "ARCH_SEC", "leaf", False),
            ("include", "harnessfs", "security"): ("sec", "ARCH_SEC", "leaf", False),
            ("sbom",): ("sec", "SEC-009", "leaf", False),
            ("provenance",): ("sec", "SEC-001", "leaf", False),
            ("src", "versioning"): ("ver", "ARCH_VER", "leaf", False),
            ("include", "harnessfs", "versioning"): ("ver", "ARCH_VER", "leaf", False),
        }

        if stack_data and isinstance(stack_data.get("boundaries"), dict):
            bounds = stack_data["boundaries"]
            plat_root = bounds.get("platform_root")
            if isinstance(plat_root, str) and plat_root.strip():
                p_parts = tuple(_normalize_rel_path(plat_root).split("/"))
                roots.setdefault(p_parts, ("plt", "ARCH_PLATFORM", "platform", False))
            leaf_roots = bounds.get("leaf_roots", {})
            if isinstance(leaf_roots, dict):
                for bp_id, root_str in leaf_roots.items():
                    if not isinstance(root_str, str) or not root_str.strip():
                        continue
                    l_parts = tuple(_normalize_rel_path(root_str).split("/"))
                    role = self.blueprints.get(bp_id, "leaf")
                    roots.setdefault(l_parts, (bp_id, f"ARCH_{bp_id.upper()}", role, False))
                    if len(l_parts) == 2 and l_parts[0] == "src":
                        inc_parts = ("include", "harnessfs", l_parts[1])
                        roots.setdefault(inc_parts, (bp_id, f"ARCH_{bp_id.upper()}", role, False))

        for pt, (bp_id, item_id, role, harvest) in sorted(roots.items()):
            self.arch_prefixes.append(
                (
                    pt,
                    {
                        "blueprint_id": bp_id,
                        "item_id": item_id,
                        "role": role,
                        "harvest": harvest,
                        "layer": "L6",
                        "architectural_fallback": True,
                    },
                )
            )

    def classify_with_prefix(
        self, rel_path: str
    ) -> Tuple[Optional[Dict[str, Any]], Tuple[str, ...], List[str]]:
        norm = _normalize_rel_path(rel_path)
        if not norm:
            return None, (), []
        parts = tuple(norm.split("/"))
        best_len = -1
        best_prefix: Tuple[str, ...] = ()
        best_nodes: Dict[str, Dict[str, Any]] = {}
        for pt, key, node in self.prefixes:
            if len(parts) >= len(pt) and parts[: len(pt)] == pt:
                if len(pt) > best_len:
                    best_len = len(pt)
                    best_prefix = pt
                    best_nodes = {key: node}
                elif len(pt) == best_len:
                    best_nodes[key] = node
        if not best_nodes:
            return None, (), []
        if len(best_nodes) > 1:
            roles = {n["role"] for n in best_nodes.values()}
            bps = {n["blueprint_id"] for n in best_nodes.values()}
            if len(roles) > 1 or len(bps) > 1:
                return None, best_prefix, sorted(best_nodes.keys())
        first_key = sorted(best_nodes.keys())[0]
        return best_nodes[first_key], best_prefix, []

    def classify(self, rel_path: str) -> Tuple[Optional[Dict[str, Any]], List[str]]:
        node, _, ambig = self.classify_with_prefix(rel_path)
        return node, ambig

    def classify_architectural(
        self, rel_path: str
    ) -> Tuple[Optional[Dict[str, Any]], List[str], str]:
        node, _, ambig = self.classify_with_prefix(rel_path)
        if ambig:
            return None, ambig, "ambiguous"
        if node is not None:
            return node, [], "item"
        norm = _normalize_rel_path(rel_path)
        if not norm:
            return None, [], "unowned"
        parts = tuple(norm.split("/"))
        best_len = -1
        best_node: Optional[Dict[str, Any]] = None
        for pt, anode in self.arch_prefixes:
            if len(parts) >= len(pt) and parts[: len(pt)] == pt:
                if len(pt) > best_len:
                    best_len = len(pt)
                    best_node = anode
        if best_node is not None:
            return best_node, [], "arch-root"
        return None, [], "unowned"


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
    if not tok_str or _is_sanitizer_ignorelist_token(tok_str):
        return None
    tok = pathlib.Path(tok_str)
    if tok.is_absolute():
        try:
            return tok.resolve().relative_to(repo_real).as_posix()
        except ValueError:
            return None
    repo_cand = (repo_real / tok).resolve()
    try:
        rel = repo_cand.relative_to(repo_real).as_posix()
        if repo_cand.exists() or rel.startswith(("src/", "include/")):
            return rel
    except ValueError:
        pass
    build_cand = (build_dir / tok).resolve()
    try:
        return build_cand.relative_to(repo_real).as_posix()
    except ValueError:
        return None


def parse_depfiles_detailed(
    build_dir: pathlib.Path, repo_root: pathlib.Path
) -> Tuple[List[Tuple[str, str]], int, int]:
    repo_real = repo_root.resolve()
    edges: List[Tuple[str, str]] = []
    files_parsed = 0
    ignorelist_skipped = 0
    if not build_dir.is_dir():
        return edges, files_parsed, ignorelist_skipped
    for dfile in sorted(build_dir.rglob("*.d")):
        files_parsed += 1
        raw = dfile.read_text(encoding="utf-8", errors="replace")
        joined = raw.replace("\\\r\n", " ").replace("\\\n", " ")
        placeholder = "\x00"
        joined = joined.replace("\\ ", placeholder)
        for rule_line in joined.splitlines():
            if ":" not in rule_line:
                continue
            _, rhs = rule_line.split(":", 1)
            raw_tokens = [t.replace(placeholder, " ").strip() for t in rhs.split() if t.strip()]
            tokens: List[str] = []
            for tok in raw_tokens:
                if _is_sanitizer_ignorelist_token(tok):
                    ignorelist_skipped += 1
                    continue
                tokens.append(tok)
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
    return edges, files_parsed, ignorelist_skipped


def parse_depfiles(
    build_dir: pathlib.Path, repo_root: pathlib.Path
) -> List[Tuple[str, str]]:
    edges, _, _ = parse_depfiles_detailed(build_dir, repo_root)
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
    return STAGE_ORDER[stage] < STAGE_ORDER[retire_at]


def bp_vertex(node: Dict[str, Any]) -> str:
    if node["blueprint_id"] == "plt":
        if node.get("harvest"):
            return f"plt:harvest#{node['item_id']}"
        return "plt:platform"
    return node["blueprint_id"]


def _extract_python_imports(tree: ast.AST, rel: str) -> List[Tuple[str, int]]:
    """Return list of (module_name, relative_level) from Import, ImportFrom, and static dynamic imports."""
    found: List[Tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, 0))
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level > 0:
                if base:
                    found.append((base, node.level))
                else:
                    for alias in node.names:
                        if alias.name != "*":
                            found.append((alias.name, node.level))
            elif base:
                found.append((base, 0))
                for alias in node.names:
                    if alias.name != "*":
                        found.append((f"{base}.{alias.name}", 0))
        elif isinstance(node, ast.Call):
            fn = node.func
            is_dyn = False
            if isinstance(fn, ast.Name) and fn.id == "__import__":
                is_dyn = True
            elif isinstance(fn, ast.Attribute) and fn.attr == "import_module":
                if isinstance(fn.value, ast.Name) and fn.value.id == "importlib":
                    is_dyn = True
            if is_dyn and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value.strip():
                    found.append((arg0.value.strip(), 0))
    _ = rel
    return found


def _resolve_relative_py_module(rel: str, mod_name: str, level: int) -> str:
    parts = pathlib.PurePosixPath(rel).parts[:-1]
    ascend = max(0, level - 1)
    if ascend > len(parts):
        return mod_name
    base_parts = parts[: len(parts) - ascend]
    if not mod_name:
        return ".".join(base_parts)
    return ".".join(base_parts + tuple(mod_name.split(".")))


def audit_python_imports(
    repo_root: pathlib.Path,
    classifier: OwnershipClassifier,
    stdlib_mods: Set[str],
    errors: List[str],
) -> Tuple[int, List[Dict[str, Any]], List[Dict[str, Any]]]:
    local_py_mods: Set[str] = {"tools"}
    py_files: List[pathlib.Path] = []
    dotted_to_owner: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    stem_to_owners: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    pkg_to_owners: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}

    scan_roots = ("tools", "Docs/refactor/verify", "sbom", "provenance", "src", "include")
    for py_root in scan_roots:
        rpath = repo_root / py_root
        if not rpath.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(rpath):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                pf = pathlib.Path(dirpath) / fname
                py_files.append(pf)
                rel = pf.relative_to(repo_root).as_posix()
                local_py_mods.add(pf.stem)
                for parent in pf.relative_to(repo_root).parents:
                    if parent.name:
                        local_py_mods.add(parent.name)

                owner_node, _, _ = classifier.classify_architectural(rel)
                if owner_node is not None:
                    dotted = rel[:-3].replace("/", ".")
                    dotted_to_owner[dotted] = (rel, owner_node)
                    if dotted.endswith(".__init__"):
                        dotted_to_owner[dotted[:-9]] = (rel, owner_node)
                    stem_to_owners.setdefault(pf.stem, []).append((rel, owner_node))
                    top_pkg = rel.split("/", 1)[0]
                    pkg_to_owners.setdefault(top_pkg, []).append((rel, owner_node))

    def lookup_target_owner(mod_name: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        if mod_name in dotted_to_owner:
            return dotted_to_owner[mod_name]
        # Walk up dotted prefixes (e.g., sbom.generate_sbom.func -> sbom.generate_sbom)
        segs = mod_name.split(".")
        for end in range(len(segs) - 1, 0, -1):
            cand = ".".join(segs[:end])
            if cand in dotted_to_owner:
                return dotted_to_owner[cand]
        # Match unique stem (e.g., `import advisor_query` or `import security_scan`)
        root = segs[0]
        stem_hits = stem_to_owners.get(root, [])
        if stem_hits:
            bps = {n["blueprint_id"] for _, n in stem_hits}
            if len(bps) == 1:
                return stem_hits[0]
        # Match single-blueprint top-level package (e.g., `from sbom import ...`)
        pkg_hits = pkg_to_owners.get(root, [])
        if pkg_hits:
            bps = {n["blueprint_id"] for _, n in pkg_hits}
            if len(bps) == 1:
                return pkg_hits[0]
        return None

    py_checked = 0
    py_bad_imports: List[Dict[str, Any]] = []
    py_cross_leaf_imports: List[Dict[str, Any]] = []
    seen_bad: Set[Tuple[str, str, str]] = set()

    for pf in sorted(py_files):
        rel = pf.relative_to(repo_root).as_posix()
        try:
            tree = ast.parse(pf.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError as exc:
            errors.append(f"Python syntax error in {rel}: {exc}")
            continue
        py_checked += 1
        src_node, _, _ = classifier.classify_architectural(rel)

        for mod_name, level in _extract_python_imports(tree, rel):
            if level == 0:
                mod_root = mod_name.split(".", 1)[0]
                if mod_root not in stdlib_mods and mod_root not in local_py_mods:
                    dedup_key = (rel, mod_name, "external-dependency")
                    if dedup_key not in seen_bad:
                        seen_bad.add(dedup_key)
                        py_bad_imports.append(
                            {
                                "file": rel,
                                "import": mod_name,
                                "reason": "external-dependency",
                            }
                        )
                    continue
                resolved_mod = mod_name
            else:
                resolved_mod = _resolve_relative_py_module(rel, mod_name, level)

            if src_node is None or src_node.get("role") != "leaf":
                continue
            target_hit = lookup_target_owner(resolved_mod)
            if target_hit is None:
                continue
            dst_rel, dst_node = target_hit
            if dst_rel == rel:
                continue
            if dst_node.get("role") == "leaf" and src_node["blueprint_id"] != dst_node["blueprint_id"]:
                rec = {
                    "file": rel,
                    "import": mod_name,
                    "target_file": dst_rel,
                    "src_node": f"{src_node['blueprint_id']}#{src_node['item_id']}",
                    "dst_node": f"{dst_node['blueprint_id']}#{dst_node['item_id']}",
                    "reason": "leaf->leaf",
                }
                dedup_key = (rel, mod_name, "leaf->leaf")
                if dedup_key not in seen_bad:
                    seen_bad.add(dedup_key)
                    py_cross_leaf_imports.append(rec)
                    py_bad_imports.append(rec)

    return py_checked, py_bad_imports, py_cross_leaf_imports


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
    classifier = OwnershipClassifier(ir_data, stack_data=stack_data)
    stage = args.milestone

    errors: List[str] = []

    # 0. Verify all 8 architectural blueprints & harvest node registration
    missing_bps = sorted(set(REQUIRED_BLUEPRINTS.keys()) - set(classifier.blueprints.keys()))
    if missing_bps:
        errors.append(f"missing required blueprints in stack/IR: {missing_bps}")
    for bp_id, expected_role in sorted(REQUIRED_BLUEPRINTS.items()):
        actual_role = classifier.blueprints.get(bp_id)
        if actual_role is not None and actual_role != expected_role:
            errors.append(f"blueprint '{bp_id}' role must be '{expected_role}', got '{actual_role}'")
    plt016 = classifier.nodes.get("plt#PLT-016")
    if stage == "M-060":
        if plt016 is None or plt016.get("role") != "platform" or not plt016.get("harvest"):
            errors.append("M-060 requires plt#PLT-016 registered as platform harvest node")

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
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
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

    # 2. C/C++ #include + resolved -MD/-MF depfile edge extraction & milestone ratchet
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
    depfiles_parsed = 0
    depfile_ignorelist_skipped = 0
    bdir_resolved: Optional[pathlib.Path] = None
    if args.build_dir:
        bdir = pathlib.Path(args.build_dir)
        if not bdir.is_absolute():
            bdir = repo_root / bdir
        bdir_resolved = bdir.resolve()
        depfile_edges, depfiles_parsed, depfile_ignorelist_skipped = parse_depfiles_detailed(
            bdir, repo_root
        )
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
        sn, _, _ = classifier.classify_architectural(src_rel)
        dn, _, _ = classifier.classify_architectural(dst_rel)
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
        if allow_entry is None or stage == "M-060":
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
    if stage == "M-060" and forbidden_includes and not new_forbidden_includes:
        errors.append(f"M-060 requires 0 forbidden C/C++ #include edges: {forbidden_includes}")

    # 3. CMake hfs-module.cmake MODULE_DEPENDENCIES & DEFER ratchet (0 at M-050/M-060)
    defer_allowlist = set(ratchet_data.get("defer_allowlist", []))
    defer_paths: List[str] = []
    defer_skip_dirs = SKIP_WALK_DIRS | {"CMakeFiles"}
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
            owner_node, _, _ = classifier.classify_architectural(rel)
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
            if allow_entry is None or stage == "M-060":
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
    if stage == "M-060" and forbidden_cmake and not new_forbidden_cmake:
        errors.append(f"M-060 requires 0 forbidden CMake MODULE_DEPENDENCIES: {forbidden_cmake}")

    # Tarjan SCC check on non-allowlisted graph (#include/depfile + src/ CMake MODULE_DEPENDENCIES)
    bp_nodes = {bp_vertex(n) for n in ir_data.get("nodes", [])}
    item_nodes = {f"{n['blueprint_id']}#{n['item_id']}" for n in ir_data.get("nodes", [])}
    bp_sccs = tarjan_sccs(bp_nodes, non_allow_bp_edges)
    item_sccs = tarjan_sccs(item_nodes, non_allow_item_edges)
    if bp_sccs:
        errors.append(f"blueprint dependency SCC cycle(s) outside allowlist: {bp_sccs}")
    if item_sccs:
        errors.append(f"item dependency SCC cycle(s) outside allowlist: {item_sccs}")

    # 4. Rust Cargo offline metadata audit (model/* incl. model/w6, tests/linearizability/*, benchmarks/*, tools/*)
    cargo_checked = 0
    cargo_forbidden: List[Dict[str, Any]] = []
    missing_cargo_locks: List[str] = []
    for _, _, cargo_rel in rust_tools:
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
                cur_dir = pathlib.Path(dirpath).resolve()
                if bdir_resolved is not None and (
                    cur_dir == bdir_resolved or bdir_resolved in cur_dir.parents
                ):
                    dirnames[:] = []
                    continue
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in SKIP_WALK_DIRS
                    and (bdir_resolved is None or (cur_dir / d).resolve() != bdir_resolved)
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
                    errors.append(f"cargo metadata failed for {cm_rel}: {proc.stderr.strip()}")
                    continue
                cargo_checked += 1
                meta = json.loads(proc.stdout)
                for pkg in meta.get("packages", []):
                    pkg_dir = pathlib.Path(pkg["manifest_path"]).resolve().parent
                    try:
                        pkg_rel = pkg_dir.relative_to(repo_root).as_posix()
                    except ValueError:
                        continue
                    sn, _, _ = classifier.classify_architectural(pkg_rel)
                    for dep in pkg.get("dependencies", []):
                        dep_source = dep.get("source")
                        if isinstance(dep_source, str) and dep_source.startswith("git+"):
                            cargo_forbidden.append(
                                {
                                    "manifest": cm_rel,
                                    "dependency": dep.get("name", ""),
                                    "source": dep_source,
                                    "kind": "forbidden-git-source",
                                }
                            )
                        dep_path = dep.get("path")
                        if not dep_path or sn is None:
                            continue
                        try:
                            dep_rel = pathlib.Path(dep_path).resolve().relative_to(repo_root).as_posix()
                        except ValueError:
                            continue
                        dn, _, _ = classifier.classify_architectural(dep_rel)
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
            if cargo_forbidden:
                errors.append(f"forbidden Cargo dependencies: {cargo_forbidden}")

    # 5. Python AST audit in tools/, Docs/refactor/verify/, sbom/, provenance/ (+ src/include)
    stdlib_mods = build_stdlib_set()
    py_checked, py_bad_imports, py_cross_leaf_imports = audit_python_imports(
        repo_root, classifier, stdlib_mods, errors
    )
    if py_bad_imports:
        errors.append(f"disallowed or cross-leaf Python imports: {py_bad_imports}")

    passed = len(errors) == 0
    report: Dict[str, Any] = {
        "passed": passed,
        "milestone": stage,
        "python_version": sys.version.split()[0],
        "blueprints_verified": sorted(classifier.blueprints.keys()),
        "cpp_files_checked": len(src_inc_files),
        "depfiles_parsed": depfiles_parsed,
        "depfile_edges_checked": len(depfile_edges),
        "depfile_ignorelist_tokens_skipped": depfile_ignorelist_skipped,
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
        "python_cross_leaf_imports": py_cross_leaf_imports,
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
