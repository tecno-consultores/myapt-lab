<!-- SPDX-License-Identifier: MIT -->

# AGENTS.md — `myapt-lab` (QA-11X Ground-Truth Lab)

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../myapt` (`32` scenarios across Groups A–F).
- **Rule Zero:** Strictly `1` non-root Docker container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), pinned `@sha256:` digest, `--network none --read-only --cap-drop=ALL`, `:ro` upstream mount, zero `/var/run/docker.sock`.
- **Zero-Footprint:** SHA-256 tree digest of `../myapt` verified identical before and after execution.
- **Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|sandbox|clean|help>`.
