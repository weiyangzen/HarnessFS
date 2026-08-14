# Licensing contract tests

The Community release unit suite scans every configured first-party path and
checks the frozen `LICENSE` digest, root license coverage, embedded SPDX
identifiers, source checksums, exact shipped inventory, and discovered C++,
Cargo, and Debian dependency closure. Generated metadata is then rendered
twice and compared byte for byte.
