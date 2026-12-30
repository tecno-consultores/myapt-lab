<!-- SPDX-License-Identifier: MIT -->

# 🔒 Security Policy — `myapt-lab`

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.2.0` (`QA-LAB-11X-STD`, `35/35` scenarios) | ✅ Supported |

## Security Architecture & Active Controls (`QA-11X v3.30`)

- **Synthetic Fixtures Only (`SEC-06`):** All lab fixtures, proxy passwords, and bearer tokens use synthetic `FAKE_TEST_ONLY_*` markers; zero real credentials, tokens, or private keys exist anywhere in the repository.
- **Upstream Secret Protection (`SEC-01`):** Before launching Docker, `harness/run-lab.sh` inspects top-level non-template `${UPSTREAM_ABS}/.env*` files (exempting `*.example`, `*.sample`, `*.template`), fails closed if any file has permissions other than exact `0600` or `0400`, and bind-masks each matched file to `/dev/null:ro` inside the container.
- **Strict Rule Zero Container Isolation:** Refuses execution as root (`UID 0`, exit `2`), requires `QA_MAX_CONCURRENT_CONTAINERS=1` (exit `2`) and an explicit `@sha256:<64-hex>` image digest pin (exit `2`), and launches ephemeral offline containers with `--rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, bounded CPU/memory/PIDs/tmpfs (`--cpus=2.0`, `--memory=2g`, `--pids-limit=256`, `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m`), and zero `/var/run/docker.sock` mount.
- **Zero-Footprint Verification:** Mounts `../myapt` strictly `:ro` (`/upstream:ro`), runs Python with `-B` and `PYTHONDONTWRITEBYTECODE=1`, and compares locale-independent (`LC_ALL=C`) pre- and post-execution SHA-256 tree digests of `../myapt` even when the verifier exits non-zero.
- **Sandbox & Host Log Containment (`_sandbox-path-guard.sh`):** Rejects relative paths, `..` traversal, control characters, shared system directories (`/`, `/tmp`, `$HOME`), symlink segments/ancestors, and paths inside repo/upstream roots; isolates host `0700`/`0600` runner logs strictly outside the container-writable `/sandbox:rw` mount (`umask 077` on creation).
- **Linux Packaging Policy:** Zero `.deb`/`.rpm`/`nfpm`/`fpm` distribution packaging targets or scripts exist in this repository (`dpkg-deb` calls inside `harness/verify-lab.py` construct disposable dummy APT test fixtures strictly inside `/sandbox`).

## Reporting a Vulnerability

Please report security vulnerabilities privately to `@sinfallas` (`soporte@tecnoconsultores.net`) before opening public issues.
