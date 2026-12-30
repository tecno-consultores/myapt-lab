<!-- SPDX-License-Identifier: MIT -->

# `myapt-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for [`myapt`](https://github.com/tecno-consultores/myapt) (sibling checkout `../myapt`) implementing contract `QA-LAB-11X-STD` (`35` adversarial and operational scenarios across Groups A–F).

## Quick Start

```bash
# Run all 35 Ground-Truth scenarios in offline non-root ephemeral Docker (:ro upstream)
./harness/run-lab.sh --json all
./harness/run-lab.sh clean

# Run a single scenario
./harness/run-lab.sh --json scenario 33-f05-real-hold-unhold-and-list-held

# Prepare disposable sandbox only
./harness/run-lab.sh sandbox [--scenario <name>]

# Self-verify harness shell lint, Python lint/typing, BATS self-tests, and 35/35 suite
make qa-ci
```

## CLI Options, Makefile Targets, Environment & Exit Codes

- **CLI Flags:** `-q`/`--quiet` (Pass-Quiet / Fail-Verbose), `--json` (minified JSON `<= 2048 B` PASS, `<= 8192 B` FAIL, `0` ANSI), `--tail <N>` (positive integer trailing lines on failure, default `40`), `--log-dir <dir>` (custom `0700` log dir strictly outside repo, upstream, and `/sandbox:rw`).
- **Makefile Targets:** `make all` (`LAB_FLAGS ?= --json`), `make scenario SCENARIO=<name>`, `make sandbox`, `make clean`, `make help`, `make qa-shell-lint`, `make qa-py-lint`, `make qa-selftest`, `make qa-ci`.
- **Environment Overrides:** `LAB_UPSTREAM_DIR` (default `../myapt`), `SANDBOX_DIR` (default `/tmp/myapt-lab-sandbox`), `QA_PYTHON_IMAGE` (must be pinned `@sha256:<64-hex>`), `QA_MAX_CONCURRENT_CONTAINERS=1` (enforced fail-closed).
- **Exit Codes:** `0` = PASS | `1` = FAIL (scenario failure, `SEC-01`, or Zero-Footprint SHA-256 mutation) | `2` = CLI or Rule Zero violation (`UID 0`, unpinned image, `QA_MAX_CONCURRENT_CONTAINERS != 1`, unsafe `--log-dir`/`CMD`/`--tail`).
- **Prerequisites:** Non-root Linux user (`UID != 0`), Docker Engine, and sibling `../myapt` checkout.

## Scenario Groups (`35` total)

- **Group A (`01`–`06`) — CLI, Dual-UX, JSON & Byte-Capping:** `--help <= 2s`, ultra-compact human default, `MYAPT_JSON=1` (dynamic `myapt.__version__`), `context <= 4 KB` (`held_count`), minification `>= 25%` + `--quiet-ok <= 512 B`, `--max-bytes` truncation.
- **Group B (`07`–`12`) — Config, Input & Anti-SSRF Hardening:** world-writable `config.toml` (`exit 2`), symlink `O_NOFOLLOW` (`exit 2`), package `-o`/metachar injection (`exit 2`), `https://` + DNS-resolved IMDS/`fe80::`/`fec0::1`/scoped IPv6 & TLS-in-TLS proxy block (`exit 4`), RFC1918 allowed only in downloader LAN policy, ephemeral `0600` `-c` proxy isolation + `DIRECT` env scrub + `0640` log redaction.
- **Group C (`13`–`18`) — Parallel Download, Range, Staging & Fallback:** parallel multi-file download, cache-hit skip, HTTP `Range` `206` (`>= 2 MiB`) + real `200 OK` Range fallback, same-FS staging + SHA-256 tamper abort (`exit 4`, `0` files cached), proxy detection forcing `split=1`, `apt-native` fallback (`apt_auth_conf_host` / `missing_strong_checksum`) + negative IMDS/DNS anti-SSRF rejection.
- **Group D (`19`–`23`) — OpenPGP v4, Release Probe & `zstd`:** `ppa add` DEB822 + HostGrid-compatible `.asc`/`.sources` (`0644`), Debian `focal -> jammy -> noble` probe + `dpkg zstd` block (`exit 2`), suite `404` (`exit 2`, `0` writes), CRC-24/fingerprint mismatch + RFC 4880 Tag 5 smuggling / indeterminate length / control header / duplicate Tag 6 rejection (`exit 4`, `0` writes), `ppa remove` `myapt-` prefix guard.
- **Group E (`24`–`28`) — Guardrails & HostGrid Day-2:** `MYAPT_READ_ONLY=1` (`exit 6`), non-root fail-fast (`exit 6`), unexpected removal block (`exit 6`), protected package block (`openssh-server`/`hostgrid-agent`, `exit 6`), `/etc/hostgrid/agent.json` blocking `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` (`exit 6`) with `--allow-managed-host` override while permitting `install` and reads.
- **Group F (`29`–`35`) — Real APT Offline, Hold/Unhold, Matrix, Logs & `agent-init`:** read-only `plan` (`0` writes, `download_bytes > 0`), unmocked real offline `install --update --clean` against local `.deb` repo with `needrestart` absent (`services_to_restart: []`), simulated `postinst` Fail-Verbose + `0640` log + hints, idempotent `agent-init --write` + `--check`, unmocked real `apt-mark hold`/`unhold` + `list --held` + `context.held_count`, CLI hold guardrails (`list --held`, `MYAPT_READ_ONLY=1`, HostGrid Day-2 + `--allow-managed-host`, non-root, `-o` injection), and Debian `13` (`trixie`) / Ubuntu `26.04` (`resolute`) PPA + `D-01 OPT-B` matrix.

## Governance & License

- [`AGENTS.md`](AGENTS.md) · [`TESTING.md`](TESTING.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`architecture/myapt-lab.calm.json`](architecture/myapt-lab.calm.json) · [`llms.txt`](llms.txt)
- Released under the [MIT License](LICENSE).
