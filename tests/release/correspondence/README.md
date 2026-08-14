# Package/source correspondence fixtures

The executable correspondence verifier is implemented in
tools/release/correspondence. Its unit fixture constructs a DEB with the
complete Community payload and exercises the fail-closed cases required by the
release gate:

* deleting a declared public source file is rejected;
* replacing a packaged executable is rejected even when its checksum inventory
  is regenerated;
* payload links, hard links, special files, duplicate paths, and control-file
  drift are rejected during extraction.

The reproduction orchestrator runs this verifier independently in both clean
build environments and compares the canonical reports byte-for-byte. Keeping
the fixture contract next to the release test surface makes the correspondence
scope explicit without adding another build-time dependency.
