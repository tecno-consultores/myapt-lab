<!-- SPDX-License-Identifier: MIT -->

# Testing — `myapt-lab`

- **Contract:** `QA-LAB-11X-STD` (`QA_MAX_CONCURRENT_CONTAINERS=1`, `:ro` upstream mount of `../myapt`, Zero-Footprint SHA-256 verification before and after execution).
- **Container Isolation (Rule Zero):** Pinned `sinfallas/base-python-uv@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7`, `--rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, `--cpus=2.0 --memory=2g --pids-limit=256`, `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m`, non-root UID/GID, zero `/var/run/docker.sock`.
- **Dual-UX Verification:** `./harness/run-lab.sh --json all` (or `make all`) emits minified JSON (`<= 2048 B` PASS, `<= 8192 B` FAIL, `0` ANSI, exit `0` PASS / `1` FAIL / `2` CLI or Rule Zero error) reporting `35/35` scenarios `PASS` with `"zero_footprint":true`.

## Lab Self-Verification Gates (`make qa-ci`)

| Gate | Command / Harness | Requirement | Scope |
| :--- | :--- | :---: | :--- |
| **Shell Lint** | `make qa-shell-lint` (`sinfallas/base-bash-qa`) | `0` errors | `shellcheck -x harness/*.sh` + `shfmt -i 2 -ci -d harness/*.sh` |
| **Python Lint & Typing** | `make qa-py-lint` (`sinfallas/base-python-uv`) | `0` errors | `ruff check`, `ruff format --check`, `mypy` on `harness/verify-lab.py` against `:ro` `../myapt/src` |
| **Harness BATS Self-Tests** | `make qa-selftest` (`tests/harness.bats`) | `100%` PASS | Behavioral fail-closed proofs for `QA_MAX_CONCURRENT_CONTAINERS != 1`, unpinned `QA_PYTHON_IMAGE`, invalid `CMD`/`--tail`/`--log-dir` (repo/upstream/symlink escapes), `SEC-01` `.env` `0644` refusal, Zero-Footprint SHA-256 tamper detection, and `<= 8192 B` FAIL JSON cap |
| **Ground-Truth Suite** | `make all` / `./harness/run-lab.sh --json all` | `35/35` PASS | All Groups A–F scenarios + manifest JSON schema validation + pre/post upstream SHA-256 verification |
| **CALM Architecture** | MCP `validate_calm_architecture` | `0` findings | `architecture/myapt-lab.calm.json` nodes, relationships, and security controls |
