# Build and validation entry points

Status: accepted bootstrap contract for HFS-C-0001.

## Decision

HarnessFS has one checked-in validation registry,
`tools/build/validation_registry.v1.json`, and one driver,
`tools/build/run-profile`. The registry schema and profile names are versioned;
automation must invoke the driver instead of reproducing build commands.

From a clean checkout, the complete bootstrap argv is:

```sh
tools/build/run-profile --build-root .hfs-build cpp-build
tools/build/run-profile --build-root .hfs-build cpp-unit
tools/build/run-profile --build-root .hfs-build rust-build
tools/build/run-profile --build-root .hfs-build rust-unit
```

Each profile configures its own tree below the supplied build root, so profile
order is irrelevant and source-tree state is never an input. The registry sets
`LC_ALL=C`, `TZ=UTC`, `SOURCE_DATE_EPOCH=0`, and offline Cargo resolution for
every command. The four frozen entries mean:

- `cpp-build`: configure and build every C++20 product target;
- `cpp-unit`: configure and build C++20 targets, then run all C++ unit and build
  contract tests;
- `rust-build`: configure and build every independently registered Rust tool;
- `rust-unit`: configure and build the independent Rust tools, then run their
  unit tests.

The minimum build-system version is CMake 3.20. A C++20 compiler is required by
the C++ profiles; Cargo and rustc are required by the Rust profiles. A missing
tool is a hard configuration failure, never a skipped profile.

## Module self-registration contract

Shared build files are discovery infrastructure, not a list of product
modules. CMake recursively discovers files named `hfs-module.cmake` below
`src/`, `tests/`, and `tools/`, removes duplicates, and includes them in sorted
repository-path order. A later item registers its targets by adding that
manifest inside its own owned module directory. It must not edit
`tools/build/CMakeLists.txt`, `tools/build/cmake/HfsModule.cmake`, or the
validation registry merely to add a module.

A C++ manifest calls:

```cmake
hfs_add_cpp_module(
  NAME namespace_component
  TYPE STATIC_LIBRARY # EXECUTABLE, INTERFACE_LIBRARY, or TEST are also valid
  SOURCES component.cc
  MODULE_DEPENDENCIES other_first_party_module
  LOCKED_DEPENDENCIES pinned_external_name
)
```

Names match `^[a-z][a-z0-9_]*$` and become `hfs_<name>` targets. Source paths
are relative to the manifest directory and must remain inside the repository.
`ROOT_RELATIVE` exists only for bootstrap or repository-wide modules whose
claim explicitly owns root-relative sources. `MODULE_DEPENDENCIES` contains
other registered HarnessFS names without the `hfs_` prefix. Dependency edges
are resolved after every manifest is loaded, so sorted manifest order cannot
silently change linkage. `TEST` targets register a `cpp.<name>` CTest and are
omitted when tests are disabled. Every non-interface target compiles as strict
C++20 with compiler extensions disabled.

An isolated Rust tool keeps its manifest, source, and lockfile together and
registers with:

```cmake
hfs_add_rust_tool(
  NAME model_checker
  MANIFEST Cargo.toml
)
```

The manifest path is relative to `hfs-module.cmake`. A sibling `Cargo.lock` is
mandatory. Build and test commands always use `--locked --offline` and a build
tree target directory, preventing either dependency mutation or source-tree
artifacts. Rust tools are independent crates rather than members of a shared
workspace: adding one therefore never requires an unrelated shared
`Cargo.toml` or `Cargo.lock` edit.

The configure step fails when an enabled language has no registered modules,
when a target name is duplicated, when a source escapes the repository, when a
first-party dependency is absent, or when a Rust tool lacks its local lockfile.
`cpp-unit` also creates a temporary item-local C++ module, configures and builds
it, executes it, and proves the shared CMake entry point was byte-identical
before and after. `rust-unit` performs the corresponding configure/build/hash
proof with a new independently locked Rust crate. Together these are the
executable oracle for the no-shared-file-edit contract.

## Dependency policy

`tools/build/dependencies.v1.json` is the C++ dependency lock and policy
record. C++ modules cannot pass raw external linker names. Every external name
must have one complete registry entry containing its logical name, provider,
package, exact version, and imported target. The current bootstrap has no C++
external dependencies. New pins are deliberate dependency-policy changes and
must be owned and reviewed as such; module registration alone never weakens the
deny-unregistered default.

Each Rust tool owns a committed `Cargo.lock`. Network resolution is disabled by
both the profile environment and Cargo argv. Consequently a missing cached or
vendored crate fails instead of fetching mutable content. A future Rust tool
with third-party crates must declare the crate source and checksum in its lock
and supply the source through the release's pinned vendoring mechanism before
these profiles can pass offline.

Toolchain and supported-platform pins belong in release/packaging metadata;
the build does not download compilers or execute package managers. This keeps
the clean-tree argv deterministic and makes prerequisite drift visible at
configuration time.
