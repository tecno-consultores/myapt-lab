<!-- SPDX-License-Identifier: MIT -->

# `myapt-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for [`myapt`](../myapt) implementing contract `QA-LAB-11X-STD` (`35` adversarial and operational scenarios across Groups A–F).

```bash
./harness/run-lab.sh --json all
./harness/run-lab.sh clean
```

## Scenario Groups (`35` total)

- **Group A (`01`–`06`) — CLI, Dual-UX, JSON & Byte-Capping:** `--help <= 2s`, ultra-compact human default, `MYAPT_JSON=1`, `context <= 4 KB`, minification `>= 25%` + `--quiet-ok <= 512 B`, `--max-bytes` truncation.
- **Group B (`07`–`12`) — Config, Input & Anti-SSRF Hardening:** world-writable `config.toml` (`exit 2`), symlink `O_NOFOLLOW` (`exit 2`), package `-o`/metachar injection (`exit 2`), `169.254.169.254` / `fe80::/10` IMDS block (`exit 4`), RFC1918 allowed only in downloader LAN policy, proxy/token redaction.
- **Group C (`13`–`18`) — Parallel Download, Range, Staging & Fallback:** parallel multi-file download, cache-hit skip, HTTP `Range` `206` (`>= 2 MiB`) + `200 OK` fallback, same-FS staging + SHA-256 tamper abort (`exit 4`, `0` files cached), proxy detection forcing `split=1`, `apt-native` fallback on `auth.conf.d` or weak hash.
- **Group D (`19`–`23`) — OpenPGP v4, Release Probe & `zstd`:** `ppa add` DEB822 + HostGrid-compatible `.asc`/`.sources` (`0644`), Debian `focal -> jammy -> noble` probe + `dpkg zstd` block (`exit 2`), suite `404` (`exit 2`, `0` writes), CRC-24/fingerprint mismatch (`exit 4`, `0` writes), `ppa remove` `myapt-` prefix guard.
- **Group E (`24`–`28`) — Guardrails & HostGrid Day-2:** `MYAPT_READ_ONLY=1` (`exit 6`), non-root fail-fast (`exit 6`), unexpected removal block (`exit 6`), protected package block (`openssh-server`/`hostgrid-agent`, `exit 6`), `/etc/hostgrid/agent.json` blocking `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` (`exit 6`) while permitting `install` and reads.
- **Group F (`29`–`35`) — Real APT Offline, Hold/Unhold, Matrix, Logs & `agent-init`:** read-only `plan` (`0` writes), unmocked real offline `install --update --clean` against local `.deb` repo with `needrestart` absent (`services_to_restart: []`), simulated `postinst` Fail-Verbose + rotated `0640` log + hints, idempotent `agent-init --write` + `--check`, unmocked real `apt-mark hold`/`unhold` + `list --held` + `context.held_count`, CLI hold guardrails (`MYAPT_READ_ONLY=1`, non-root, `-o` injection), and Debian `13` (`trixie`) / Ubuntu `26.04` (`resolute`) PPA + `D-01 OPT-B` matrix.
