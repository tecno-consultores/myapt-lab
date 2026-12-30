<!-- SPDX-License-Identifier: MIT -->

# Changelog

All notable changes to **myapt-lab** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

### Security
- Hardened `harness/run-lab.sh` and `harness/_sandbox-path-guard.sh`: validated `--log-dir` (absolute, no `..`/symlinks, outside `LAB_ROOT`, `UPSTREAM_ABS`, and `SANDBOX_ABS`, never `/`/`/tmp`/`$HOME`), enforced non-root `UID != 0` guard, moved default host runner logs outside container-writable `/sandbox:rw`, verified post-run Zero-Footprint SHA-256 even on verifier failure with `export LC_ALL=C`, restricted `sandbox` args strictly to optional `--scenario <name>`, validated `CMD` and `--tail` before log creation, created logs with `umask 077`, and enforced strict post-escape UTF-8 byte caps (`<= 2048 B` PASS, `<= 8192 B` FAIL) on JSON output.
- Hardened Ground-Truth scenarios in `harness/verify-lab.py` against `myapt` Round 2 security contracts:
  - `18-c06`: added hermetic global-IP DNS resolver + isolated `auth.conf`/`apt.conf` paths, asserted exact `fallback_reason`, and added negative IMDS (`169.254.169.254`) and DNS-to-`fe80::1` anti-SSRF rejection checks on `apt-native` fallback.
  - `10-b04`: switched to `https://` targets + DNS-resolved hostnames under `GLOBAL_HTTPS_POLICY` and added `fec0::1`, zone-scoped IPv6 (`fe80::1%eth0`), and `https://` TLS-in-TLS proxy tunneling rejection checks.
  - `12-b06`: added live `execute_apt()` credentialed-proxy verification proving zero proxy leakage in `spec.env`/`spec.args`, ephemeral `0600` `-c` config isolation + `finally` deletion, and `DIRECT` env scrubbing.
  - `22-d04`: added RFC 4880 TPK Tag 5 smuggling, old-format indeterminate length (`length_type == 3`), ASCII control char in armor headers, and duplicate Tag 6 primary-key rejection checks.
  - `34-f06`: added real non-root CLI HostGrid Day-2 blocking checks (`hold`/`unhold`, `--allow-managed-host`) and exact `data["guardrail"]` assertions (`read_only`, `hostgrid_managed_host`, `root_required`).
  - `15-c03`, `28-e05`, `29-f01`, `c01`–`c05`, `d01`–`d04`, `_run_cli`: added `-B`/`PYTHONDONTWRITEBYTECODE=1`, hermetic APT/auth/sources isolation helpers, real Range `200 OK` fallback proof, `allow_managed_host=True` override checks across all 6 HostGrid commands, delegating read-only `simulate_plan` runner in `29-f01`, `is_relative_to()` check in `_StaticRepoHandler`, and Grade A Radon CC (`<= 5`).

### Added
- Added root MIT `LICENSE`, offline Rule Zero BATS self-test suite (`tests/harness.bats`), and `Makefile` QA targets (`qa-shell-lint`, `qa-py-lint`, `qa-selftest`, `qa-ci`, `scenario`).
- Upgraded `harness/verify-lab.py` `main()` to reject invalid CLI arguments with exit `2` and parse/validate every `scenarios/*/expected-findings.json` manifest schema before running each scenario.

### Changed
- Migrated `.qa-11x.json` to QA-11X `schemaVersion: 3`, updated `architecture/myapt-lab.calm.json` to `QA-11X v3.30` (`4` nodes, `5` relationships, `3` controls), expanded `SECURITY.md` (with `Reporting a Vulnerability`), `README.md`, `AGENTS.md`, `TESTING.md`, and `.gitignore`.

## [0.2.0] - 2026-12-28

### Added
- Scenarios `33`–`35` (`35/35` total) covering unmocked offline `apt-mark hold`/`unhold` + `list --held` + `context.held_count`, CLI hold guardrails (`MYAPT_READ_ONLY=1`, non-root, `-o` injection), and Debian `13` (`trixie`) / Ubuntu `26.04` (`resolute`) PPA + `D-01 OPT-B` proxy matrix.

### Changed
- Derived expected `myapt` version dynamically from `myapt.__version__` (with SemVer validation) in `03-a03-env-myapt-json-contract` instead of hardcoding `0.1.0`.
- Extended `28-e05-hostgrid-day2-gate` to assert HostGrid Day-2 blocking across all 6 governed commands (`upgrade`, `remove`, `autoremove`, `fix`, `hold`, `unhold`), and added `held_count` / `hold` / `unhold` checks in Group A.
- Bound `rule-zero-isolation` and `zero-footprint-ro` controls in `architecture/myapt-lab.calm.json` to nodes and relationships (`validate_calm_architecture` PASS: 4 nodes, 3 relationships, 2 controls).

## [0.1.0] - 2026-12-23

### Added
- Initial QA-11X Ground-Truth laboratory for `myapt` (`QA-LAB-11X-STD`, `32/32` scenarios across Groups A–F).
- Non-root offline Rule Zero runner (`harness/run-lab.sh`) with pinned `@sha256:` image, `--network none --read-only --cap-drop=ALL`, `:ro` upstream mount, Zero-Footprint SHA-256 verification, and Dual-UX minified JSON (`<= 2 KB` PASS, `0` ANSI).
