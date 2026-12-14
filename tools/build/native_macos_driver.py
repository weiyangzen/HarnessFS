#!/usr/bin/env python3
"""Native macOS build & validation profile driver when CMake is absent or --native-macos is active."""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional

EXPECTED_PROFILES = [
    "cpp-build",
    "cpp-unit",
    "rust-build",
    "rust-unit",
    "community-production",
    "v2-refactor",
]

REQUIRED_CPP_DEPS = {
    "openssl",
    "rocksdb",
    "libfuse3",
    "libisal",
    "libblake3",
    "liburing",
}

PORTABLE_CPP_SOURCES = [
    "src/codec/codec.cc",
    "src/codec/isa_l.cc",
    "src/codec/portable.cc",
    "src/daemon/core/daemon.cc",
    "src/daemon/queues/bounded_budget.cc",
    "src/edition/community/decision.cc",
    "src/extensions/control/HFS-C-0094/dispatcher.cc",
    "src/extensions/io/HFS-C-0095/dispatcher.cc",
    "src/extensions/repair/HFS-C-0096/extension.cc",
    "src/manifest/manifest.cc",
    "src/placement/planner.cc",
]

PORTABLE_RUST_CRATES = [
    "tools/build/rust_smoke",
    "model/core",
    "model/namespace",
    "model/publication",
    "model/replay",
    "model/session",
    "tests/linearizability",
    "tools/benchmark_audit",
    "benchmarks/analysis",
    "benchmarks/scheduler",
    "benchmarks/runner/core",
]

RUST_SMOKE_CRATES = [
    "tools/build/rust_smoke",
    "benchmarks/analysis",
]


def deterministic_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = "0"
    env["CARGO_NET_OFFLINE"] = "true"
    rustup_bin = str(
        pathlib.Path.home() / ".rustup/toolchains/stable-aarch64-apple-darwin/bin"
    )
    if pathlib.Path(rustup_bin).is_dir():
        env["PATH"] = f"{rustup_bin}:{env.get('PATH', '')}"
    return env


def resolve_tool(name: str, fallback: Optional[str] = None) -> str:
    found = shutil.which(name)
    if found:
        return found
    if fallback and pathlib.Path(fallback).is_file():
        return fallback
    raise RuntimeError(f"required native macOS tool '{name}' not found")


def validate_contracts(source_root: pathlib.Path) -> Dict[str, Any]:
    reg_path = source_root / "tools/build/validation_registry.v1.json"
    dep_path = source_root / "tools/build/dependencies.v1.json"
    registry = json.loads(reg_path.read_text(encoding="utf-8"))
    deps = json.loads(dep_path.read_text(encoding="utf-8"))

    if registry.get("schema_version") != 1:
        raise RuntimeError("validation registry must have schema_version 1")
    profiles = registry.get("profiles", [])
    names = [p.get("name") for p in profiles]
    if names != EXPECTED_PROFILES:
        raise RuntimeError(
            f"validation profiles mismatch: expected {EXPECTED_PROFILES}, got {names}"
        )
    for prof in profiles:
        steps = prof.get("steps", [])
        if len(steps) < 2:
            raise RuntimeError(f"profile '{prof['name']}' has fewer than 2 steps")
        if steps[0].get("name") != "configure":
            raise RuntimeError(f"profile '{prof['name']}' does not begin with configure")
        if prof["name"].endswith("-unit") and steps[-1].get("name") != "unit":
            raise RuntimeError(f"unit profile '{prof['name']}' does not end with unit")

    policy = deps.get("policy", {})
    if policy.get("network_during_profiles") is not False:
        raise RuntimeError("dependency policy must set network_during_profiles=false")
    if policy.get("rust_resolution") != "local-lockfile-offline":
        raise RuntimeError("dependency policy must set rust_resolution=local-lockfile-offline")

    cpp_entries = deps.get("cpp", [])
    seen_deps = set()
    req_fields = (
        "name",
        "provider",
        "package",
        "version",
        "target",
        "sha256",
        "license",
        "source",
        "source_obligation",
    )
    valid_providers = {"cmake-config", "cmake-module", "pkg-config", "static-archive"}
    for entry in cpp_entries:
        for field in req_fields:
            if not entry.get(field):
                raise RuntimeError(f"dependency entry missing required field '{field}'")
        if entry["provider"] not in valid_providers:
            raise RuntimeError(
                f"dependency '{entry['name']}' has unsupported provider '{entry['provider']}'"
            )
        if entry["name"] == "openssl" and entry["provider"] != "cmake-module":
            raise RuntimeError(
                f"openssl dependency must use provider 'cmake-module', got '{entry['provider']}'"
            )
        if entry.get("version_mode", "exact") not in {"exact", "major", "min"}:
            raise RuntimeError(
                f"dependency '{entry['name']}' has invalid version_mode '{entry.get('version_mode')}'"
            )
        if entry.get("link_mode", "any") not in {"any", "shared", "static"}:
            raise RuntimeError(
                f"dependency '{entry['name']}' has invalid link_mode '{entry.get('link_mode')}'"
            )
        if ".invalid" in entry["source"]:
            raise RuntimeError(f"dependency '{entry['name']}' uses forbidden .invalid source")
        seen_deps.add(entry["name"])
    missing_deps = sorted(REQUIRED_CPP_DEPS - seen_deps)
    if missing_deps:
        raise RuntimeError(f"dependencies.v1.json missing required C++ pins: {missing_deps}")

    bootstrap_mod = (
        source_root / "tools/build/modules/bootstrap/hfs-module.cmake"
    ).read_text(encoding="utf-8")
    if re.search(r"\bNAME\s+build_smoke\b", bootstrap_mod):
        raise RuntimeError("production build_smoke target must be removed from bootstrap module")
    if not re.search(r"\bNAME\s+build_smoke_unit\b", bootstrap_mod):
        raise RuntimeError("build_smoke_unit TEST target must remain in bootstrap module")

    hfs_mod = (source_root / "tools/build/cmake/HfsModule.cmake").read_text(encoding="utf-8")
    if 'elseif(target_type STREQUAL "STATIC_LIBRARY")' not in hfs_mod:
        raise RuntimeError("HfsModule.cmake missing PUBLIC propagation for STATIC_LIBRARY")
    return registry


def run_cmd(
    argv: List[str], cwd: pathlib.Path, env: Dict[str, str], label: str
) -> None:
    proc = subprocess.run(argv, cwd=str(cwd), env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")


def generate_and_build_cpp(
    source_root: pathlib.Path,
    tree_dir: pathlib.Path,
    debug: bool,
    env: Dict[str, str],
) -> Dict[str, pathlib.Path]:
    clangxx = resolve_tool("clang++", "/usr/bin/clang++")
    make_bin = resolve_tool("make", "/usr/bin/make")
    ar_bin = resolve_tool("ar", "/usr/bin/ar")

    tree_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = tree_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

    opt_flag = "-O0 -g" if debug else "-O2"
    cxx_flags = (
        f"-std=c++20 {opt_flag} -Wall -Wextra -Wpedantic -Werror "
        f"-I{source_root / 'include'}"
    )

    openssl_root = pathlib.Path("/opt/homebrew/opt/openssl@3")
    has_openssl = (openssl_root / "include/openssl/evp.h").is_file()
    if not has_openssl:
        raise RuntimeError(f"OpenSSL 3 headers not found at {openssl_root}")

    probe_src = tree_dir / "openssl_probe.cc"
    probe_src.write_text(
        "#include <openssl/evp.h>\n"
        "#include <openssl/crypto.h>\n"
        "int main() {\n"
        "  const unsigned long ver = OpenSSL_version_num();\n"
        "  EVP_MD_CTX* ctx = EVP_MD_CTX_new();\n"
        "  if (!ctx) return 1;\n"
        "  EVP_MD_CTX_free(ctx);\n"
        "  return ver >= 0x30000000UL ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )

    objs: List[str] = []
    rules: List[str] = []
    for src_rel in PORTABLE_CPP_SOURCES:
        src_abs = source_root / src_rel
        if not src_abs.is_file():
            raise RuntimeError(f"portable C++ source missing: {src_rel}")
        slug = src_rel.replace("/", "_").replace(".", "_")
        obj_path = obj_dir / f"{slug}.o"
        dep_path = obj_dir / f"{slug}.d"
        objs.append(str(obj_path))
        rules.append(
            f"{obj_path}: {src_abs}\n"
            f"\t$(CXX) $(CXXFLAGS) -MD -MF {dep_path} -c $< -o $@\n"
        )

    lib_path = tree_dir / "libhfs_portable_core.a"
    smoke_bin = tree_dir / "hfs_build_smoke_unit"
    smoke_src = source_root / "tests/cpp/build_smoke.cc"
    smoke_dep = obj_dir / "build_smoke_unit.d"
    openssl_bin = tree_dir / "hfs_openssl3_probe"

    makefile_text = (
        f"CXX := {clangxx}\n"
        f"AR := {ar_bin}\n"
        f"CXXFLAGS := {cxx_flags}\n"
        f"OPENSSL_INC := -I{openssl_root / 'include'}\n"
        f"OPENSSL_LIB := -L{openssl_root / 'lib'} -lcrypto\n\n"
        f"all: {lib_path} {smoke_bin} {openssl_bin}\n\n"
        f"{lib_path}: {' '.join(objs)}\n"
        f"\t$(AR) rcs $@ $^\n\n"
        f"{smoke_bin}: {smoke_src}\n"
        f"\t$(CXX) $(CXXFLAGS) -MD -MF {smoke_dep} $< -o $@\n\n"
        f"{openssl_bin}: {probe_src}\n"
        f"\t$(CXX) -std=c++20 {opt_flag} -Wall -Wextra -Wpedantic -Werror $(OPENSSL_INC) $< $(OPENSSL_LIB) -o $@\n\n"
        + "\n".join(rules)
    )
    (tree_dir / "Makefile").write_text(makefile_text, encoding="utf-8")
    run_cmd([make_bin, "-C", str(tree_dir), "-j4"], source_root, env, "native make C++20 build")
    return {
        "lib": lib_path,
        "smoke_bin": smoke_bin,
        "openssl_bin": openssl_bin,
    }


def run_rust_crates(
    source_root: pathlib.Path,
    crates: List[str],
    target_dir: pathlib.Path,
    test_mode: bool,
    env: Dict[str, str],
) -> None:
    cargo_bin = resolve_tool(
        "cargo",
        str(pathlib.Path.home() / ".rustup/toolchains/stable-aarch64-apple-darwin/bin/cargo"),
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    subcmd = "test" if test_mode else "build"
    for crate_rel in crates:
        manifest = source_root / crate_rel / "Cargo.toml"
        lockfile = source_root / crate_rel / "Cargo.lock"
        if not manifest.is_file() or not lockfile.is_file():
            raise RuntimeError(f"Rust crate missing Cargo.toml or Cargo.lock: {crate_rel}")
        run_cmd(
            [
                cargo_bin,
                subcmd,
                "--manifest-path",
                str(manifest),
                "--locked",
                "--offline",
                "--target-dir",
                str(target_dir),
            ],
            source_root / crate_rel,
            env,
            f"cargo {subcmd} ({crate_rel})",
        )


def run_boundary_check(
    source_root: pathlib.Path,
    build_dir: Optional[pathlib.Path],
    env: Dict[str, str],
) -> None:
    cmd = [
        sys.executable,
        str(source_root / "tools/build/verify_module_boundaries.py"),
        "--repo-root",
        str(source_root),
        "--milestone",
        "L0",
        "--json",
    ]
    if build_dir is not None:
        cmd.extend(["--build-dir", str(build_dir)])
    run_cmd(cmd, source_root, env, "verify_module_boundaries.py")


def execute_profile(
    source_root: pathlib.Path, build_root: pathlib.Path, profile: str
) -> None:
    env = deterministic_env()
    validate_contracts(source_root)
    profile_root = build_root / profile
    tree_dir = profile_root / "tree"
    cargo_dir = profile_root / "cargo"
    profile_root.mkdir(parents=True, exist_ok=True)

    print(f"-- [{profile}] configure (native macOS driver)")
    if profile == "cpp-build":
        print(f"-- [{profile}] build (clang++ -std=c++20 -Werror)")
        generate_and_build_cpp(source_root, tree_dir, debug=False, env=env)
    elif profile == "cpp-unit":
        print(f"-- [{profile}] build (clang++ -std=c++20 -Werror)")
        arts = generate_and_build_cpp(source_root, tree_dir, debug=True, env=env)
        print(f"-- [{profile}] unit")
        run_cmd([str(arts["smoke_bin"])], source_root, env, "hfs_build_smoke_unit")
        run_cmd([str(arts["openssl_bin"])], source_root, env, "hfs_openssl3_probe")
        run_boundary_check(source_root, tree_dir, env)
    elif profile == "rust-build":
        print(f"-- [{profile}] build (cargo --locked --offline)")
        run_rust_crates(source_root, RUST_SMOKE_CRATES, cargo_dir, test_mode=False, env=env)
    elif profile == "rust-unit":
        print(f"-- [{profile}] build (cargo --locked --offline)")
        run_rust_crates(source_root, RUST_SMOKE_CRATES, cargo_dir, test_mode=False, env=env)
        print(f"-- [{profile}] unit (cargo test --locked --offline)")
        run_rust_crates(source_root, PORTABLE_RUST_CRATES, cargo_dir, test_mode=True, env=env)
    elif profile == "community-production":
        print(f"-- [{profile}] build")
        generate_and_build_cpp(source_root, tree_dir, debug=False, env=env)
        run_rust_crates(source_root, RUST_SMOKE_CRATES, cargo_dir, test_mode=False, env=env)
        print(f"-- [{profile}] boundaries")
        run_boundary_check(source_root, tree_dir, env)
    elif profile == "v2-refactor":
        print(f"-- [{profile}] build")
        arts = generate_and_build_cpp(source_root, tree_dir, debug=True, env=env)
        run_rust_crates(source_root, RUST_SMOKE_CRATES, cargo_dir, test_mode=False, env=env)
        print(f"-- [{profile}] boundaries")
        run_boundary_check(source_root, tree_dir, env)
        print(f"-- [{profile}] verify")
        run_cmd([str(arts["smoke_bin"])], source_root, env, "hfs_build_smoke_unit")
        run_cmd([str(arts["openssl_bin"])], source_root, env, "hfs_openssl3_probe")
        run_rust_crates(source_root, PORTABLE_RUST_CRATES, cargo_dir, test_mode=True, env=env)
        run_cmd(
            [sys.executable, "-m", "unittest", "tests/test_hfs_plan.py"],
            source_root,
            env,
            "tests/test_hfs_plan.py",
        )
    else:
        raise RuntimeError(f"unknown profile '{profile}'")
    print(f"-- validation profile '{profile}' passed (native macOS)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Native macOS fallback driver for tools/build/run-profile."
    )
    parser.add_argument("--source-root", required=True, help="Repository root.")
    parser.add_argument("--build-root", default=None, help="Build output root.")
    parser.add_argument("--list", action="store_true", help="List available profiles.")
    parser.add_argument("--profile", default=None, help="Profile name to execute.")
    args = parser.parse_args()

    source_root = pathlib.Path(args.source_root).resolve()
    try:
        registry = validate_contracts(source_root)
        if args.list:
            for prof in registry["profiles"]:
                print(f"{prof['name']}\t{prof['description']}")
            return 0
        if not args.profile:
            raise RuntimeError("a profile name is required")
        broot = (
            pathlib.Path(args.build_root)
            if args.build_root
            else (source_root / ".hfs-build")
        )
        if not broot.is_absolute():
            broot = source_root / broot
        execute_profile(source_root, broot.resolve(), args.profile)
        return 0
    except Exception as exc:
        print(f"native_macos_driver error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
