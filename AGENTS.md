<!-- SPDX-License-Identifier: MIT -->
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — `myapt-lab`

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `myapt-lab` enforces **Standard QA-11X** (stacks: `bash`, `python`, tier: `enterprise`, role: `ground-truth-lab`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in the user's prompt language; keep harness scripts, CLI/JSON outputs, tests, commits, and root governance docs strictly in **English**.
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: enterprise | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; sync `CHANGELOG.md`/`TESTING.md` pre-commit).
- **Gates:** (1) **Rule Zero** — run lab verification, linters, and BATS self-tests strictly inside serialized non-root read-only offline Docker (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, pinned `@sha256:` digests, zero `/var/run/docker.sock`); (2) **Objective Critique** — skip praise, verify premises against live `../myapt`; (3) **`QA-TEST-SYNC-01`** — keep all `35` scenarios (`scenarios/*/expected-findings.json` ↔ `harness/verify-lab.py`) and `tests/harness.bats` green; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x`, local `git commit` ONLY (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Project-Specific Invariants (`myapt-lab`)

- **Role (`QA-LAB-11X-STD`):** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../myapt` (`35` scenarios across Groups A–F).
- **Zero-Footprint:** Mount `../myapt` strictly `:ro` and verify its SHA-256 tree digest is byte-identical before and after execution; NEVER mutate or leave `__pycache__` inside `../myapt`.
- **Secret Hygiene (`SEC-01` / `SEC-06`):** Use synthetic `FAKE_TEST_ONLY_*` tokens only; fail closed on top-level non-template `.env*` files with mode other than `0600`/`0400` and bind-mask them to `/dev/null` inside the container.
- **Linux Packaging Policy:** Zero `.deb`/`.rpm`/`nfpm`/`fpm` distribution packaging targets or scripts in this repo (ephemeral `dpkg-deb` calls inside `harness/verify-lab.py` assemble disposable dummy APT test fixtures strictly inside `/sandbox`).
- **Dual-UX CLI & Env:** `./harness/run-lab.sh [--json|-q|--quiet] [--tail <N>] [--log-dir <dir>] <all|scenario <name>|sandbox [--scenario <name>]|clean|help>` (`exit 0/1/2`; `<= 2 KB` PASS / `<= 8 KB` FAIL minified JSON, `0` ANSI; env overrides: `LAB_UPSTREAM_DIR`, `SANDBOX_DIR`, `QA_PYTHON_IMAGE`, `QA_MAX_CONCURRENT_CONTAINERS=1`).
