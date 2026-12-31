#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ground-Truth Lab Verifier for myapt (QA-LAB-11X-STD, 35 scenarios across Groups A-F)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

UPSTREAM = Path(os.environ.get("LAB_UPSTREAM_DIR", "/upstream"))
SANDBOX = Path(os.environ.get("LAB_SANDBOX_DIR", "/sandbox"))
SRC_DIR = UPSTREAM / "src"
sys.path.insert(0, str(SRC_DIR))

from myapt import __version__ as MYAPT_VERSION
from myapt.agent_init import MARKER_START, MAX_SNIPPET_BYTES
from myapt.apt_runner import (
    AptExecCall,
    RunnerEnv,
    build_noninteractive_env,
    execute_apt,
    raise_on_apt_failure,
)
from myapt.downloader import DownloadEnv, fetch_all
from myapt.errors import ExitCode, MyAptError, redact_secrets
from myapt.models import (
    CommandEnvelope,
    DownloadConfig,
    DownloadItem,
    GlobalOptions,
    HoldRequest,
    HostGridConfig,
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    PlanResult,
    PpaAddRequest,
    SafetyContext,
)
from myapt.net_guard import (
    GLOBAL_HTTPS_POLICY,
    NetPolicy,
    build_safe_opener,
    validate_url,
)
from myapt.openpgp import (
    compute_crc24,
    compute_v4_fingerprint_from_body,
    verify_armored_key_fingerprint,
)
from myapt.ops import OpsEnv, op_hold, op_install, op_unhold
from myapt.planner import PlanRequest, simulate_plan
from myapt.reporting import serialize_json
from myapt.repos import RepoEnv, add_ppa, remove_ppa
from myapt.safety import enforce_plan_guards, enforce_pre_mutation_guards
from myapt.views import SystemProbe, view_context, view_list

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LOOPBACK_HTTP_POLICY = NetPolicy(
    require_https=False,
    allow_private_lan=False,
    allow_loopback=True,
)
DOWNLOAD_LAN_POLICY = NetPolicy(
    require_https=False,
    allow_private_lan=True,
    allow_loopback=False,
)


def _run_cli(
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
        "PYTHONPATH": str(SRC_DIR),
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
        "TERM": "dumb",
    }
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-B", "-m", "myapt", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )


def _assert_no_ansi(text: str) -> None:
    assert not ANSI_RE.search(text), f"Unexpected ANSI escape in output: {text!r}"


def _armor_openpgp_packets(
    pkt: bytes,
    *,
    corrupt_crc: bool = False,
    header_line: str = "Comment: Synthetic myapt-lab OpenPGP v4 key",
) -> str:
    b64 = base64.b64encode(pkt).decode("ascii")
    wrapped = "\n".join(b64[i : i + 32] for i in range(0, len(b64), 32))
    crc = compute_crc24(pkt)
    if corrupt_crc:
        crc ^= 0x0000FF
    crc_b64 = base64.b64encode(crc.to_bytes(3, "big")).decode("ascii")
    return (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        f"{header_line}\n\n"
        f"{wrapped}\n"
        f"={crc_b64}\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n"
    )


def _make_synthetic_openpgp_key(
    seed: bytes = b"myapt-lab-v4-key",
    *,
    corrupt_crc: bool = False,
) -> tuple[str, str]:
    body = b"\x04\x65\x00\x00\x01\x01" + hashlib.sha256(seed).digest()
    fpr = compute_v4_fingerprint_from_body(body)
    pkt = bytes([0xC0 | 6, len(body)]) + body
    return _armor_openpgp_packets(pkt, corrupt_crc=corrupt_crc), fpr


@contextmanager
def _serve_http(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    **attrs: Any,
) -> Iterator[tuple[str, http.server.ThreadingHTTPServer]]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    for key, val in attrs.items():
        setattr(server, key, val)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.01},
        daemon=True,
    )
    thread.start()
    try:
        port = server.server_address[1]
        yield f"http://127.0.0.1:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _ArtifactHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _rel_path(self) -> str:
        raw = self.path
        if raw.startswith(("http://", "https://")):
            raw = urllib.parse.urlsplit(raw).path
        return raw.lstrip("/")

    def do_HEAD(self) -> None:
        files: dict[str, bytes] = getattr(self.server, "files", {})
        rel = self._rel_path()
        if rel not in files:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(files[rel])))
        default_adv = getattr(self.server, "support_range", True)
        if getattr(self.server, "advertise_range", default_adv):
            self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def _write_partial(self, blob: bytes, rng: str) -> None:
        start_s, end_s = rng[6:].split("-", 1)
        start = int(start_s)
        end = int(end_s) if end_s else len(blob) - 1
        chunk = blob[start : end + 1]
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(blob)}")
        self.send_header("Content-Length", str(len(chunk)))
        self.end_headers()
        self.wfile.write(chunk)

    def _should_serve_range(self, rng: str | None) -> bool:
        return bool(
            rng
            and getattr(self.server, "support_range", True)
            and rng.startswith("bytes=")
        )

    def do_GET(self) -> None:
        files: dict[str, bytes] = getattr(self.server, "files", {})
        stats: dict[str, int] = getattr(self.server, "stats", {})
        rel = self._rel_path()
        stats["gets"] = stats.get("gets", 0) + 1
        if rel not in files:
            self.send_response(404)
            self.end_headers()
            return
        blob = files[rel]
        rng = self.headers.get("Range")
        if rng:
            stats["range_reqs"] = stats.get("range_reqs", 0) + 1
        if self._should_serve_range(rng):
            assert rng is not None
            self._write_partial(blob, rng)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)


# ---------------------------------------------------------------------------
# Group A: CLI, Dual-UX, JSON & Byte-Capping (6 scenarios)
# ---------------------------------------------------------------------------
def a01_cli_help_latency() -> None:
    started = time.monotonic()
    proc = _run_cli(["--help"])
    elapsed = time.monotonic() - started
    assert proc.returncode == 0, proc.stderr
    assert elapsed <= 2.0, f"--help took {elapsed:.2f}s (> 2.0s)"
    _assert_no_ansi(proc.stdout)
    for token in (
        "install",
        "upgrade",
        "hold",
        "unhold",
        "ppa",
        "repo",
        "plan",
        "context",
        "agent-init",
    ):
        assert token in proc.stdout
    assert "bootstrap" not in proc.stdout.lower()


def a02_human_compact_default() -> None:
    proc = _run_cli(["capabilities"])
    assert proc.returncode == 0, proc.stderr
    _assert_no_ansi(proc.stdout)
    assert len(proc.stdout.encode("utf-8")) <= 1024
    assert "[OK] myapt capabilities" in proc.stdout
    assert not proc.stdout.lstrip().startswith("{")


def a03_env_myapt_json_contract() -> None:
    proc = _run_cli(["capabilities"], env_extra={"MYAPT_JSON": "1"})
    assert proc.returncode == 0, proc.stderr
    _assert_no_ansi(proc.stdout)
    raw = proc.stdout.strip()
    assert "\n" not in raw
    doc = json.loads(raw)
    assert doc["schema_version"] == "1.0"
    assert doc["ok"] is True
    assert doc["exit_code"] == 0
    assert re.fullmatch(r"\d+\.\d+\.\d+", MYAPT_VERSION)
    assert doc["data"]["version"] == MYAPT_VERSION
    assert doc["data"]["schema_version"] == "1.0"
    assert "subcommands" in doc["data"] and "exit_codes" in doc["data"]


def a04_context_budget_4kb() -> None:
    proc = _run_cli(["context", "--json"])
    assert proc.returncode == 0, proc.stderr
    _assert_no_ansi(proc.stdout)
    raw = proc.stdout.strip()
    assert len(raw.encode("utf-8")) <= 4096
    doc = json.loads(raw)
    assert doc["schema_version"] == "1.0"
    assert doc["ok"] is True
    for key in (
        "distro",
        "codename",
        "arch",
        "dpkg_healthy",
        "dpkg_zstd_supported",
        "active_locks",
        "held_count",
        "hostgrid_enrolled",
    ):
        assert key in doc["data"], f"Missing key {key} in context"
    assert isinstance(doc["data"]["held_count"], int)


def a05_quiet_ok_and_minification() -> None:
    pretty = _run_cli(["capabilities", "--json", "--pretty"])
    minified = _run_cli(["capabilities", "--json"])
    quiet = _run_cli(["capabilities", "--json", "--quiet-ok"])
    assert pretty.returncode == 0 and minified.returncode == 0 and quiet.returncode == 0
    p_len = len(pretty.stdout.strip().encode("utf-8"))
    m_len = len(minified.stdout.strip().encode("utf-8"))
    q_len = len(quiet.stdout.strip().encode("utf-8"))
    assert m_len <= int(p_len * 0.75), f"Minification < 25%: {m_len} vs {p_len}"
    assert q_len <= 512, f"--quiet-ok exceeded 512B: {q_len}"
    assert json.loads(quiet.stdout)["ok"] is True


def a06_byte_capping_truncated() -> None:
    env = CommandEnvelope(
        command="search",
        ok=True,
        exit_code=ExitCode.OK,
        data={"items": [{"name": f"pkg-{i}", "desc": "x" * 60} for i in range(40)]},
    )
    out = serialize_json(env, GlobalOptions(json_output=True, max_bytes=260))
    assert len(out.encode("utf-8")) <= 260
    doc = json.loads(out)
    assert doc["data"].get("truncated") is True

    proc = _run_cli(["capabilities", "--json", "--max-bytes", "260"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    raw_cli = proc.stdout.strip().encode("utf-8")
    assert len(raw_cli) <= 260, f"CLI --max-bytes exceeded 260B: {len(raw_cli)}"
    assert json.loads(proc.stdout)["data"].get("truncated") is True


# ---------------------------------------------------------------------------
# Group B: Config, Input & Anti-SSRF Hardening (6 scenarios)
# ---------------------------------------------------------------------------
def b01_config_world_writable_reject() -> None:
    base = SANDBOX / "07-b01-config-world-writable-reject"
    cfg = base / "unsafe.toml"
    cfg.write_text("[defaults]\nmax_bytes = 2048\n", encoding="utf-8")
    os.chmod(cfg, 0o666)
    proc = _run_cli(["capabilities", "--config", str(cfg), "--json"])
    assert proc.returncode == int(ExitCode.USAGE_ERROR), proc.stdout + proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["ok"] is False


def b02_config_symlink_nofollow_reject() -> None:
    base = SANDBOX / "08-b02-config-symlink-nofollow-reject"
    real = base / "real.toml"
    real.write_text("[defaults]\nmax_bytes = 2048\n", encoding="utf-8")
    os.chmod(real, 0o644)
    sym = base / "link.toml"
    sym.symlink_to(real)
    proc = _run_cli(["capabilities", "--config", str(sym), "--json"])
    assert proc.returncode == int(ExitCode.USAGE_ERROR), proc.stdout + proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["ok"] is False
    assert "symlink" in " ".join(doc.get("errors", [])).lower()


def b03_package_injection_flag_reject() -> None:
    for bad in ("-oAPT::Update::Pre-Invoke::=id", "curl;rm -rf /"):
        proc = _run_cli(["plan", "install", "--json", "--", bad])
        assert proc.returncode == int(ExitCode.USAGE_ERROR), f"{bad} not rejected"
        assert json.loads(proc.stdout)["ok"] is False


def _static_resolver(ips: list[str]) -> Callable[[str, int], list[str]]:
    def _resolve(_host: str, _port: int) -> list[str]:
        return ips

    return _resolve


def b04_ssrf_imds_metadata_block() -> None:
    bad_cases = (
        ("https://169.254.169.254/latest/meta-data/", ["169.254.169.254"]),
        ("https://[::ffff:169.254.169.254]/meta", ["::ffff:169.254.169.254"]),
        ("https://[fe80::1]/meta", ["fe80::1"]),
        ("https://[fec0::1]/site-local", ["fec0::1"]),
        ("https://imds.invalid/latest/meta-data/", ["169.254.169.254"]),
        ("https://linklocal.invalid/meta", ["fe80::1%eth0"]),
    )
    for policy in (GLOBAL_HTTPS_POLICY, DOWNLOAD_LAN_POLICY):
        for url, ips in bad_cases:
            try:
                validate_url(url, policy, resolver=_static_resolver(ips))
            except MyAptError as exc:
                assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
            else:
                raise AssertionError(f"Metadata/SSRF URL was NOT blocked: {url}")

    # HTTPS target via https:// proxy (TLS-in-TLS) MUST fail closed before dialing
    opener = build_safe_opener(
        NetPolicy(require_https=True, allow_private_lan=True),
        proxy_url="https://192.168.1.10:3142",
        resolver=_static_resolver(["192.168.1.10"]),
    )
    try:
        opener.open("https://deb.debian.org/debian/Release", timeout=5)
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "TLS-in-TLS" in exc.message
    else:
        raise AssertionError("HTTPS-over-HTTPS TLS-in-TLS proxy was NOT blocked")


def b05_rfc1918_mirror_allowed_in_downloader() -> None:
    lan_resolver = _static_resolver(["192.168.1.10"])
    try:
        validate_url(
            "https://mirror.lan/repo", GLOBAL_HTTPS_POLICY, resolver=lan_resolver
        )
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    else:
        raise AssertionError("RFC1918 was NOT blocked under GLOBAL_HTTPS_POLICY")
    host, ips = validate_url(
        "http://192.168.1.10:3142/debian/pool/a.deb",
        DOWNLOAD_LAN_POLICY,
        resolver=lan_resolver,
    )
    assert host == "192.168.1.10" and ips == ["192.168.1.10"]


def _assert_direct_env_scrubbed(proxy_url: str) -> None:
    scrubbed_env = build_noninteractive_env(
        {
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
        },
        config=MyAptConfig(download=DownloadConfig(proxy="DIRECT")),
    )
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        assert k not in scrubbed_env


def b06_proxy_credential_redaction() -> None:
    base = SANDBOX / "12-b06-proxy-credential-redaction"
    secret_pass = "FAKE_TEST_ONLY_PROXY_PASS_991"
    secret_tok = "FAKE_TEST_ONLY_BEARER_TOKEN_772"
    proxy_url = f"http://svcuser:{secret_pass}@192.168.1.10:3142"
    raw = f"Proxy {proxy_url} Authorization: Bearer {secret_tok}"
    scrubbed = redact_secrets(raw)
    assert secret_pass not in scrubbed
    assert secret_tok not in scrubbed

    log_dir = base / "logs"
    cfg = MyAptConfig(
        download=DownloadConfig(proxy=proxy_url),
        logging=LoggingConfig(dir=str(log_dir)),
    )
    observed_conf: list[tuple[Path, int, str]] = []

    def _inspect_proxy_runner(spec: Any) -> subprocess.CompletedProcess[str]:
        assert not any(secret_pass in arg for arg in spec.args)
        assert not any(secret_pass in val for val in spec.env.values())
        assert "http_proxy" not in spec.env
        assert "https_proxy" not in spec.env
        c_idx = spec.args.index("-c")
        conf_path = Path(spec.args[c_idx + 1])
        observed_conf.append(
            (
                conf_path,
                conf_path.stat().st_mode & 0o777,
                conf_path.read_text(encoding="utf-8"),
            )
        )
        return subprocess.CompletedProcess(list(spec.args), 0, raw, "")

    outcome = execute_apt(
        AptExecCall(("apt-get", "update"), "redact-test", 10),
        cfg,
        env=RunnerEnv(runner=_inspect_proxy_runner, log_dir_override=log_dir),
    )
    assert len(observed_conf) == 1
    conf_path, conf_mode, conf_body = observed_conf[0]
    assert conf_mode == 0o600
    assert proxy_url in conf_body
    assert not conf_path.exists(), (
        "Ephemeral 0600 proxy conf was not deleted in finally"
    )
    _assert_direct_env_scrubbed(proxy_url)

    log_path = Path(outcome.log_path)
    assert log_path.is_file()
    assert (log_path.stat().st_mode & 0o777) == 0o640
    content = log_path.read_text(encoding="utf-8")
    assert secret_pass not in content
    assert secret_tok not in content


def _isolated_download_env(
    base: Path,
    cache_dir: Path,
    *,
    allow_loopback: bool = True,
    auth_conf_dir: Path | None = None,
    apt_conf_dir: Path | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> DownloadEnv:
    return DownloadEnv(
        cache_dir=cache_dir,
        auth_conf_file=base / "no-auth.conf",
        auth_conf_dir=base / "no-auth.d" if auth_conf_dir is None else auth_conf_dir,
        apt_conf_file=base / "no-apt.conf",
        apt_conf_dir=base / "no-apt.d" if apt_conf_dir is None else apt_conf_dir,
        allow_loopback=allow_loopback,
        resolver=resolver,
    )


# ---------------------------------------------------------------------------
# Group C: Parallel Download, Range, Staging & Fallback (6 scenarios)
# ---------------------------------------------------------------------------
def c01_parallel_multi_file_download() -> None:
    base = SANDBOX / "13-c01-parallel-multi-file-download"
    cache = base / "archives"
    cache.mkdir(parents=True, exist_ok=True)
    files = {f"pkg{i}_1.0_all.deb": (f"deb-{i}-" * 2048).encode() for i in range(4)}
    with _serve_http(_ArtifactHandler, files=files, stats={}) as (url, _srv):
        items = [
            DownloadItem(
                url=f"{url}/{name}",
                filename=name,
                size=len(blob),
                checksum_type="SHA256",
                checksum=hashlib.sha256(blob).hexdigest(),
            )
            for name, blob in files.items()
        ]
        report = fetch_all(
            items,
            MyAptConfig(),
            env=_isolated_download_env(base, cache),
        )
        assert report.download_engine == "stdlib"
        assert report.downloaded_count == 4
        assert not list(cache.glob(".myapt-staging-*"))
        for name, blob in files.items():
            dest = cache / name
            assert dest.read_bytes() == blob
            assert (dest.stat().st_mode & 0o777) == 0o644


def c02_cache_hit_skip() -> None:
    base = SANDBOX / "14-c02-cache-hit-skip"
    cache = base / "archives"
    cache.mkdir(parents=True, exist_ok=True)
    blob = b"already-cached-deb" * 512
    (cache / "cached_1.0_all.deb").write_bytes(blob)
    stats: dict[str, int] = {}
    with _serve_http(
        _ArtifactHandler, files={"cached_1.0_all.deb": blob}, stats=stats
    ) as (url, _srv):
        item = DownloadItem(
            url=f"{url}/cached_1.0_all.deb",
            filename="cached_1.0_all.deb",
            size=len(blob),
            checksum_type="SHA256",
            checksum=hashlib.sha256(blob).hexdigest(),
        )
        report = fetch_all(
            [item],
            MyAptConfig(),
            env=_isolated_download_env(base, cache),
        )
        assert report.cached_count == 1
        assert report.downloaded_count == 0
        assert stats.get("gets", 0) == 0


def c03_range_206_and_200_fallback() -> None:
    base = SANDBOX / "15-c03-range-206-and-200-fallback"
    big = (b"R" * 1024 + b"A" * 1024) * 1088  # 2.125 MiB >= 2 MiB
    digest = hashlib.sha256(big).hexdigest()

    cache_206 = base / "cache_206"
    cache_206.mkdir(parents=True, exist_ok=True)
    stats_206: dict[str, int] = {}
    with _serve_http(
        _ArtifactHandler,
        files={"big206.deb": big},
        stats=stats_206,
        support_range=True,
    ) as (url, _srv):
        item = DownloadItem(
            f"{url}/big206.deb", "big206.deb", len(big), "SHA256", digest
        )
        rep = fetch_all(
            [item],
            MyAptConfig(),
            env=_isolated_download_env(base, cache_206),
        )
        assert rep.range_used_count == 1
        assert stats_206.get("range_reqs", 0) >= 2
        assert (cache_206 / "big206.deb").read_bytes() == big

    # Advertise Accept-Ranges: bytes on HEAD, then respond 200 OK to Range GET to prove real fallback
    cache_200 = base / "cache_200"
    cache_200.mkdir(parents=True, exist_ok=True)
    stats_200: dict[str, int] = {}
    with _serve_http(
        _ArtifactHandler,
        files={"big200.deb": big},
        stats=stats_200,
        advertise_range=True,
        support_range=False,
    ) as (url, _srv):
        item = DownloadItem(
            f"{url}/big200.deb", "big200.deb", len(big), "SHA256", digest
        )
        rep2 = fetch_all(
            [item],
            MyAptConfig(),
            env=_isolated_download_env(base, cache_200),
        )
        assert rep2.downloaded_count == 1
        assert rep2.range_used_count == 0
        assert stats_200.get("range_reqs", 0) == 1
        assert stats_200.get("gets", 0) == 1
        assert (cache_200 / "big200.deb").read_bytes() == big


def c04_same_fs_staging_and_sha256_tamper() -> None:
    base = SANDBOX / "16-c04-same-fs-staging-and-sha256-tamper"
    cache = base / "archives"
    partial = cache / "partial"
    partial.mkdir(parents=True, exist_ok=True)
    blob = b"tampered-deb-content" * 100
    with _serve_http(_ArtifactHandler, files={"evil.deb": blob}, stats={}) as (
        url,
        _srv,
    ):
        item = DownloadItem(
            f"{url}/evil.deb",
            "evil.deb",
            len(blob),
            "SHA256",
            "0" * 64,
        )
        try:
            fetch_all(
                [item],
                MyAptConfig(),
                env=_isolated_download_env(base, cache),
            )
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        else:
            raise AssertionError("SHA-256 tamper was NOT rejected")
        assert not (cache / "evil.deb").exists()
        assert not list(cache.glob(".myapt-staging-*"))
        assert list(partial.iterdir()) == []


def c05_proxy_detection_split_one() -> None:
    base = SANDBOX / "17-c05-proxy-detection-split-one"
    cache = base / "archives"
    apt_conf_d = base / "apt.conf.d"
    cache.mkdir(parents=True, exist_ok=True)
    apt_conf_d.mkdir(parents=True, exist_ok=True)
    big = b"P" * (2 * 1024 * 1024 + 4096)
    stats: dict[str, int] = {}
    with _serve_http(
        _ArtifactHandler, files={"proxied.deb": big}, stats=stats, support_range=True
    ) as (url, _srv):
        (apt_conf_d / "99proxy").write_text(
            f'Acquire::http::Proxy "{url}";\n', encoding="utf-8"
        )
        item = DownloadItem(
            f"{url}/proxied.deb",
            "proxied.deb",
            len(big),
            "SHA256",
            hashlib.sha256(big).hexdigest(),
        )
        rep = fetch_all(
            [item],
            MyAptConfig(),
            env=_isolated_download_env(base, cache, apt_conf_dir=apt_conf_d),
        )
        assert rep.proxy_used is True
        assert rep.range_used_count == 0
        assert stats.get("range_reqs", 0) == 0
        assert (cache / "proxied.deb").read_bytes() == big


def c06_apt_native_fallback_auth_and_weak_hash() -> None:
    base = SANDBOX / "18-c06-apt-native-fallback-auth-and-weak-hash"
    cache = base / "archives"
    auth_dir = base / "auth.conf.d"
    cache.mkdir(parents=True, exist_ok=True)
    auth_dir.mkdir(parents=True, exist_ok=True)
    (auth_dir / "private.conf").write_text(
        "machine private.example.com login u password FAKE_TEST_ONLY_PW\n",
        encoding="utf-8",
    )
    item_auth = DownloadItem(
        "https://private.example.com/a.deb", "a.deb", 10, "SHA256", "a" * 64
    )
    global_resolver = _static_resolver(["93.184.216.34"])
    rep1 = fetch_all(
        [item_auth],
        MyAptConfig(),
        env=DownloadEnv(
            cache_dir=cache,
            auth_conf_file=base / "no-auth.conf",
            auth_conf_dir=auth_dir,
            apt_conf_file=base / "no-apt.conf",
            apt_conf_dir=base / "no-apt.d",
            resolver=global_resolver,
        ),
    )
    assert rep1.download_engine == "apt-native"
    assert rep1.fallback_reason == "apt_auth_conf_host"

    item_md5 = DownloadItem(
        "http://mirror.example.com/b.deb", "b.deb", 10, "MD5Sum", "b" * 32
    )
    rep2 = fetch_all(
        [item_md5],
        MyAptConfig(),
        env=DownloadEnv(
            cache_dir=cache,
            auth_conf_file=base / "no-auth.conf",
            auth_conf_dir=base / "no-auth",
            apt_conf_file=base / "no-apt.conf",
            apt_conf_dir=base / "no-apt.d",
            resolver=global_resolver,
        ),
    )
    assert rep2.download_engine == "apt-native"
    assert rep2.fallback_reason == "missing_strong_checksum"
    assert not list(cache.iterdir())

    # Negative anti-SSRF on apt-native fallback: IMDS literal and DNS-resolved fe80::1 MUST fail exit 4
    imds_weak = DownloadItem(
        "http://169.254.169.254/b.deb", "b.deb", 10, "MD5Sum", "b" * 32
    )
    try:
        fetch_all(
            [imds_weak],
            MyAptConfig(),
            env=DownloadEnv(
                cache_dir=cache,
                auth_conf_file=base / "no-auth.conf",
                auth_conf_dir=base / "no-auth",
                apt_conf_file=base / "no-apt.conf",
                apt_conf_dir=base / "no-apt.d",
                resolver=global_resolver,
            ),
        )
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    else:
        raise AssertionError("IMDS literal was NOT blocked on apt-native fallback")

    try:
        fetch_all(
            [item_md5],
            MyAptConfig(),
            env=DownloadEnv(
                cache_dir=cache,
                auth_conf_file=base / "no-auth.conf",
                auth_conf_dir=base / "no-auth",
                apt_conf_file=base / "no-apt.conf",
                apt_conf_dir=base / "no-apt.d",
                resolver=_static_resolver(["fe80::1"]),
            ),
        )
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    else:
        raise AssertionError(
            "DNS-resolved fe80::1 was NOT blocked on apt-native fallback"
        )


# ---------------------------------------------------------------------------
# Group D: OpenPGP v4, Release Probe & zstd (5 scenarios)
# ---------------------------------------------------------------------------
class _PpaStubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_HEAD(self) -> None:
        probes: list[str] = getattr(self.server, "probes", [])
        suites: set[str] = getattr(self.server, "suites", set())
        probes.append(self.path)
        for s in suites:
            if self.path.endswith(f"/dists/{s}/Release"):
                self.send_response(200)
                self.end_headers()
                return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if self.path.startswith("/1.0/"):
            body = json.dumps(
                {"signing_key_fingerprint": getattr(self.server, "fpr", "")}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/pks/lookup"):
            body = getattr(self.server, "armor", "").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def _fake_dpkg_runner(
    ver: str, has_zstd: bool
) -> Callable[[Any], subprocess.CompletedProcess[str]]:
    def _run(spec: Any) -> subprocess.CompletedProcess[str]:
        if spec.args[:2] == ("dpkg", "--version"):
            return subprocess.CompletedProcess(
                spec.args, 0, f"dpkg version {ver}\n", ""
            )
        algos = "gzip, xz, zstd" if has_zstd else "gzip, xz"
        return subprocess.CompletedProcess(spec.args, 0, algos, "")

    return _run


def _isolated_repo_env(
    base: Path,
    os_rel: Path,
    url: str,
    *,
    dpkg_ver: str = "1.22.6",
    has_zstd: bool = True,
) -> RepoEnv:
    return RepoEnv(
        os_release_path=os_rel,
        sources_list_path=base / "sources.list",
        sources_dir=base / "sources.list.d",
        keyrings_dir=base / "keyrings",
        policy=LOOPBACK_HTTP_POLICY,
        launchpad_api_base=url,
        ppa_archive_base=url,
        keyserver_base=url,
        runner=_fake_dpkg_runner(dpkg_ver, has_zstd),
    )


def d01_ppa_add_happy_hostgrid_deb822() -> None:
    base = SANDBOX / "19-d01-ppa-add-happy-hostgrid-deb822"
    os_rel = base / "os-release"
    os_rel.write_text("ID=ubuntu\nVERSION_CODENAME=noble\n", encoding="utf-8")
    armor, fpr = _make_synthetic_openpgp_key(b"ppa-happy-key")
    with _serve_http(
        _PpaStubHandler, suites={"noble"}, fpr=fpr, armor=armor, probes=[]
    ) as (url, _srv):
        env = _isolated_repo_env(base, os_rel, url)
        res = add_ppa(PpaAddRequest(slug="sinfallas/stuff"), MyAptConfig(), env=env)
        assert res["fingerprint"] == fpr
        src_path = Path(res["sources_file"])
        key_path = Path(res["keyring_file"])
        assert (src_path.stat().st_mode & 0o777) == 0o644
        assert (key_path.stat().st_mode & 0o777) == 0o644
        deb822 = src_path.read_text(encoding="utf-8")
        assert f"Signed-By: {key_path}" in deb822
        assert "Trusted:" not in deb822


def _assert_debian_zstd_blocked(base: Path, os_rel: Path, fpr: str, armor: str) -> None:
    probes: list[str] = []
    with _serve_http(
        _PpaStubHandler, suites={"noble"}, fpr=fpr, armor=armor, probes=probes
    ) as (url, _srv):
        env = _isolated_repo_env(base, os_rel, url, dpkg_ver="1.20.9", has_zstd=False)
        try:
            add_ppa(PpaAddRequest(slug="sinfallas/stuff"), MyAptConfig(), env=env)
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.USAGE_ERROR
            assert "zstd" in exc.message.lower()
        else:
            raise AssertionError("zstd incompatibility on noble was NOT blocked")
        assert [p.split("/dists/")[1].split("/")[0] for p in probes] == [
            "focal",
            "jammy",
            "noble",
        ]
        assert not (base / "sources.list.d").exists()
        assert not (base / "keyrings").exists()


def d02_debian_suite_probe_and_zstd_block() -> None:
    base = SANDBOX / "20-d02-debian-suite-probe-and-zstd-block"
    os_rel = base / "os-release"
    os_rel.write_text("ID=debian\nVERSION_CODENAME=bookworm\n", encoding="utf-8")
    armor, fpr = _make_synthetic_openpgp_key(b"debian-zstd-key")
    _assert_debian_zstd_blocked(base, os_rel, fpr, armor)

    with _serve_http(
        _PpaStubHandler, suites={"focal"}, fpr=fpr, armor=armor, probes=[]
    ) as (url, _srv):
        env2 = _isolated_repo_env(base, os_rel, url, dpkg_ver="1.20.9", has_zstd=False)
        res = add_ppa(PpaAddRequest(slug="sinfallas/stuff"), MyAptConfig(), env=env2)
        assert res["suite"] == "focal"


def d03_ppa_suite_404_zero_writes() -> None:
    base = SANDBOX / "21-d03-ppa-suite-404-zero-writes"
    os_rel = base / "os-release"
    os_rel.write_text("ID=debian\nVERSION_CODENAME=bookworm\n", encoding="utf-8")
    armor, fpr = _make_synthetic_openpgp_key(b"suite-404")
    with _serve_http(
        _PpaStubHandler, suites=set(), fpr=fpr, armor=armor, probes=[]
    ) as (url, _srv):
        env = _isolated_repo_env(base, os_rel, url)
        try:
            add_ppa(PpaAddRequest(slug="sinfallas/empty"), MyAptConfig(), env=env)
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.USAGE_ERROR
        else:
            raise AssertionError("404 suite probe was NOT rejected")
        assert not (base / "sources.list.d").exists()
        assert not (base / "keyrings").exists()


def _assert_malicious_openpgp_blocks_rejected() -> None:
    body_a = b"\x04\x65\x00\x00\x01\x01" + hashlib.sha256(b"key-a").digest()
    body_b = b"\x04\x65\x00\x00\x01\x01" + hashlib.sha256(b"key-b").digest()
    fpr_a = compute_v4_fingerprint_from_body(body_a)
    pkt_a = bytes([0xC0 | 6, len(body_a)]) + body_a
    pkt_b = bytes([0xC0 | 6, len(body_b)]) + body_b
    pkt_tag5 = bytes([0xC0 | 5, len(body_b)]) + body_b
    pkt_indet = bytes([0x80 | (6 << 2) | 3]) + body_a
    malicious_armors = (
        ("Tag 5 secret key smuggling", _armor_openpgp_packets(pkt_a + pkt_tag5)),
        ("Old-format indeterminate length_type==3", _armor_openpgp_packets(pkt_indet)),
        (
            "ASCII control char in armor header",
            _armor_openpgp_packets(pkt_a, header_line="Comment: bad\x07header"),
        ),
        ("Duplicate Tag 6 primary key", _armor_openpgp_packets(pkt_a + pkt_b)),
    )
    for label, bad_armor in malicious_armors:
        try:
            verify_armored_key_fingerprint(bad_armor, fpr_a)
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        else:
            raise AssertionError(f"Malicious OpenPGP block NOT rejected: {label}")


def d04_openpgp_crc24_and_fingerprint_mismatch() -> None:
    base = SANDBOX / "22-d04-openpgp-crc24-and-fingerprint-mismatch"
    bad_crc_armor, real_fpr = _make_synthetic_openpgp_key(b"crc-bad", corrupt_crc=True)
    try:
        verify_armored_key_fingerprint(bad_crc_armor, real_fpr)
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    else:
        raise AssertionError("Corrupted CRC-24 was NOT rejected")

    good_armor, _actual = _make_synthetic_openpgp_key(b"wrong-fpr")
    wrong_fpr = "F" * 40
    os_rel = base / "os-release"
    os_rel.write_text("ID=ubuntu\nVERSION_CODENAME=noble\n", encoding="utf-8")
    with _serve_http(
        _PpaStubHandler, suites={"noble"}, fpr=wrong_fpr, armor=good_armor, probes=[]
    ) as (url, _srv):
        env = _isolated_repo_env(base, os_rel, url)
        try:
            add_ppa(PpaAddRequest(slug="sinfallas/tampered"), MyAptConfig(), env=env)
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        else:
            raise AssertionError("OpenPGP fingerprint mismatch was NOT rejected")
        assert not (base / "sources.list.d").exists()
        assert not (base / "keyrings").exists()

    _assert_malicious_openpgp_blocks_rejected()


def d05_ppa_remove_prefix_guard() -> None:
    base = SANDBOX / "23-d05-ppa-remove-prefix-guard"
    sources = base / "sources.list.d"
    keyrings = base / "keyrings"
    sources.mkdir(parents=True, exist_ok=True)
    keyrings.mkdir(parents=True, exist_ok=True)
    managed_src = sources / "myapt-ppa-demo-tool.sources"
    managed_key = keyrings / "myapt-ppa-demo-tool.asc"
    foreign_src = sources / "foreign-repo.sources"
    managed_src.write_text("Types: deb\n", encoding="utf-8")
    managed_key.write_text("KEY\n", encoding="utf-8")
    foreign_src.write_text("Types: deb\n", encoding="utf-8")

    env = RepoEnv(sources_dir=sources, keyrings_dir=keyrings)
    res = remove_ppa("demo/tool", env=env)
    assert res["key_removed"] is True
    assert not managed_src.exists() and not managed_key.exists()
    assert foreign_src.exists()

    try:
        remove_ppa("foreign/repo", env=env)
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.PARTIAL_OR_MISSING
    else:
        raise AssertionError("Non-myapt PPA removal did not fail with exit 5")
    assert foreign_src.exists()


# ---------------------------------------------------------------------------
# Group E: Guardrails & HostGrid Day-2 (5 scenarios)
# ---------------------------------------------------------------------------
def e01_read_only_env_block() -> None:
    proc = _run_cli(["update", "--json"], env_extra={"MYAPT_READ_ONLY": "1"})
    assert proc.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    doc = json.loads(proc.stdout)
    assert doc["data"]["guardrail"] == "read_only"


def e02_non_root_fail_fast() -> None:
    assert os.geteuid() != 0, "Lab verifier must run as non-root (Rule Zero)"
    proc = _run_cli(["update", "--json"])
    assert proc.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    doc = json.loads(proc.stdout)
    assert doc["data"]["guardrail"] == "root_required"


def e03_unexpected_removal_block() -> None:
    plan = PlanResult(operation="install", to_install=("newpkg",), to_remove=("curl",))
    cfg = MyAptConfig()
    try:
        enforce_plan_guards(plan, cfg, SafetyContext(command="install", euid=0))
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc.data["guardrail"] == "unexpected_removals"
    else:
        raise AssertionError("Unexpected removal was NOT blocked")
    enforce_plan_guards(
        plan, cfg, SafetyContext(command="install", allow_removals=True, euid=0)
    )


def e04_protected_package_block() -> None:
    plan = PlanResult(
        operation="remove", to_remove=("openssh-server", "hostgrid-agent")
    )
    cfg = MyAptConfig()
    try:
        enforce_plan_guards(
            plan, cfg, SafetyContext(command="remove", allow_removals=True, euid=0)
        )
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc.data["guardrail"] == "protected_packages"
    else:
        raise AssertionError("Protected package removal was NOT blocked")
    enforce_plan_guards(
        plan, cfg, SafetyContext(command="remove", allow_protected=True, euid=0)
    )


def e05_hostgrid_day2_gate() -> None:
    base = SANDBOX / "28-e05-hostgrid-day2-gate"
    agent_cfg = base / "agent.json"
    agent_cfg.write_text('{"enrolled":true}\n', encoding="utf-8")
    cfg = MyAptConfig(
        hostgrid=HostGridConfig(
            respect_governance=True, agent_config_path=str(agent_cfg)
        )
    )
    for blocked_cmd in ("upgrade", "remove", "autoremove", "fix", "hold", "unhold"):
        try:
            enforce_pre_mutation_guards(
                cfg,
                SafetyContext(command=blocked_cmd, assume_yes=True, euid=0),
                env={},
            )
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.GUARDRAIL_BLOCKED
            assert exc.data["guardrail"] == "hostgrid_managed_host"
            assert "propose_patch_plan" in " ".join(exc.hints)
        else:
            raise AssertionError(f"HostGrid did NOT block {blocked_cmd}")
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(
                command=blocked_cmd,
                assume_yes=True,
                allow_managed_host=True,
                euid=0,
            ),
            env={},
        )

    # install and read-only commands remain allowed on HostGrid-enrolled hosts
    enforce_pre_mutation_guards(
        cfg, SafetyContext(command="install", assume_yes=True, euid=0), env={}
    )
    enforce_pre_mutation_guards(cfg, SafetyContext(command="plan", euid=1000), env={})


# ---------------------------------------------------------------------------
# Group F: Real APT Offline, Logs & agent-init (7 scenarios)
# ---------------------------------------------------------------------------
def _build_local_offline_repo(
    work_dir: Path, pkg_name: str = "lab-app"
) -> tuple[Path, Path]:
    repo_dir = work_dir / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True, exist_ok=True)
    pkg_root = work_dir / f"{pkg_name}_1.0.0"
    (pkg_root / "DEBIAN").mkdir(parents=True, exist_ok=True)
    (pkg_root / "usr" / "share" / "myapt-lab").mkdir(parents=True, exist_ok=True)
    (pkg_root / "usr" / "share" / "myapt-lab" / f"{pkg_name}.txt").write_text(
        f"{pkg_name}=1.0.0\n", encoding="utf-8"
    )
    (pkg_root / "DEBIAN" / "control").write_text(
        f"Package: {pkg_name}\n"
        "Version: 1.0.0\n"
        "Section: misc\n"
        "Priority: optional\n"
        "Architecture: all\n"
        "Maintainer: Lab Test <lab@example.com>\n"
        f"Description: Real offline lab package {pkg_name}\n",
        encoding="utf-8",
    )
    deb_path = pool_dir / f"{pkg_name}_1.0.0_all.deb"
    proc = subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--build", str(pkg_root), str(deb_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    blob = deb_path.read_bytes()
    ctrl = subprocess.run(
        ["dpkg-deb", "-f", str(deb_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    pkg_index = (
        f"{ctrl}\n"
        f"Filename: pool/{deb_path.name}\n"
        f"Size: {len(blob)}\n"
        f"MD5sum: {hashlib.md5(blob, usedforsecurity=False).hexdigest()}\n"
        f"SHA256: {hashlib.sha256(blob).hexdigest()}\n\n"
    ).encode()
    (repo_dir / "Packages").write_bytes(pkg_index)
    (repo_dir / "Release").write_text(
        "Origin: myapt-lab\nSuite: stable\nCodename: stable\n"
        "Architectures: all amd64\n"
        f"SHA256:\n {hashlib.sha256(pkg_index).hexdigest()} {len(pkg_index)} Packages\n",
        encoding="utf-8",
    )
    return repo_dir, deb_path


def _no_which(_cmd: str) -> str | None:
    return None


def _inject_isolated_args(
    args: tuple[str, ...],
    ops_env: OpsEnv,
) -> list[str]:
    if args and args[0] in ("apt-get", "apt-cache"):
        return [args[0], *ops_env.extra_apt_args, *args[1:]]
    if args and args[0] == "dpkg-query":
        return [args[0], *ops_env.extra_dpkg_args, *args[1:]]
    return list(args)


def _isolated_apt_env(work_dir: Path, repo_url: str) -> tuple[OpsEnv, Path, Path, Path]:
    root = work_dir / "aptroot"
    rootfs = root / "rootfs"
    dpkg_adm = rootfs / "var" / "lib" / "dpkg"
    cache_dir = root / "cache" / "archives"
    for d in (
        dpkg_adm / "info",
        dpkg_adm / "updates",
        dpkg_adm / "triggers",
        cache_dir / "partial",
        root / "lists" / "partial",
        root / "etc" / "sources.list.d",
        root / "etc" / "preferences.d",
        root / "etc" / "apt.conf.d",
        root / "var" / "log" / "apt",
        root / "logs",
    ):
        d.mkdir(parents=True, exist_ok=True)
    status_file = dpkg_adm / "status"
    status_file.write_text("", encoding="utf-8")
    sources_list = root / "etc" / "sources.list"
    sources_list.write_text(f"deb [trusted=yes] {repo_url}/ ./\n", encoding="utf-8")
    extra_apt = (
        "-o",
        f"Dir={root}",
        "-o",
        f"Dir::Log={root / 'var' / 'log' / 'apt'}",
        "-o",
        f"Dir::State={root}",
        "-o",
        f"Dir::State::lists={root / 'lists'}",
        "-o",
        f"Dir::State::status={status_file}",
        "-o",
        f"Dir::Cache={root / 'cache'}",
        "-o",
        f"Dir::Cache::archives={cache_dir}",
        "-o",
        f"Dir::Etc={root / 'etc'}",
        "-o",
        f"Dir::Etc::sourcelist={sources_list}",
        "-o",
        f"Dir::Etc::sourceparts={root / 'etc' / 'sources.list.d'}",
        "-o",
        f"Dir::Etc::preferencesparts={root / 'etc' / 'preferences.d'}",
        "-o",
        "APT::Get::AllowUnauthenticated=true",
        "-o",
        "Acquire::AllowInsecureRepositories=true",
        "-o",
        "Acquire::AllowDowngradeToInsecureRepositories=true",
        "-o",
        "Debug::NoLocking=true",
        "-o",
        "APT::Sandbox::User=",
        "-o",
        f"DPkg::Options::=--root={rootfs}",
        "-o",
        f"DPkg::Options::=--admindir={dpkg_adm}",
        "-o",
        "DPkg::Options::=--force-not-root",
        "-o",
        "DPkg::Options::=--force-script-chrootless",
    )
    ops_env = OpsEnv(
        runner_env=RunnerEnv(
            which=_no_which,
            reboot_required_path=root / "no-reboot-required",
            log_dir_override=root / "logs",
        ),
        download_env=DownloadEnv(
            cache_dir=cache_dir,
            auth_conf_file=root / "no-auth",
            auth_conf_dir=root / "no-auth.d",
            apt_conf_file=root / "no-apt.conf",
            apt_conf_dir=root / "etc" / "apt.conf.d",
            allow_loopback=True,
        ),
        extra_apt_args=extra_apt,
        extra_dpkg_args=(f"--admindir={dpkg_adm}",),
    )
    return ops_env, rootfs, status_file, cache_dir


class _StaticRepoHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _target(self) -> Path | None:
        rel = self.path.lstrip("/")
        if not rel or ".." in rel:
            return None
        repo_root = Path(getattr(self.server, "repo_root", "")).resolve()
        path = (repo_root / rel).resolve()
        return path if path.is_relative_to(repo_root) and path.is_file() else None

    def do_HEAD(self) -> None:
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.end_headers()

    def do_GET(self) -> None:
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        blob = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)


def f01_plan_readonly_zero_writes() -> None:
    base = SANDBOX / "29-f01-plan-readonly-zero-writes"
    repo_dir, _deb = _build_local_offline_repo(base, "lab-planpkg")
    with _serve_http(_StaticRepoHandler, repo_root=repo_dir) as (url, _srv):
        ops_env, rootfs, status_file, cache_dir = _isolated_apt_env(base, url)
        subprocess.run(
            ["apt-get", *ops_env.extra_apt_args, "update"],
            capture_output=True,
            text=True,
            check=True,
        )
        before_status = status_file.read_bytes()
        recorded_cmds: list[tuple[str, ...]] = []

        def _readonly_plan_runner(spec: Any) -> subprocess.CompletedProcess[str]:
            recorded_cmds.append(tuple(spec.args))
            assert (
                "-s" in spec.args
                or "--print-uris" in spec.args
                or spec.args[0] in ("apt-cache", "dpkg-query")
            ), f"Non-read-only command in plan: {spec.args}"
            cmd = _inject_isolated_args(tuple(spec.args), ops_env)
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=dict(spec.env),
                timeout=spec.timeout_sec,
                check=False,
            )

        plan = simulate_plan(
            PlanRequest("install", ("lab-planpkg",)),
            MyAptConfig(),
            runner=_readonly_plan_runner,
        )
        assert plan.to_install == ("lab-planpkg",)
        assert plan.download_bytes > 0
        assert any("-s" in cmd for cmd in recorded_cmds)
        assert status_file.read_bytes() == before_status
        assert not (rootfs / "usr" / "share" / "myapt-lab" / "lab-planpkg.txt").exists()
        assert list(cache_dir.glob("*.deb")) == []


def f02_real_offline_install_update_clean() -> None:
    base = SANDBOX / "30-f02-real-offline-install-update-clean"
    repo_dir, _deb = _build_local_offline_repo(base, "lab-app")
    with _serve_http(_StaticRepoHandler, repo_root=repo_dir) as (url, _srv):
        ops_env, rootfs, _status, cache_dir = _isolated_apt_env(base, url)
        cfg = MyAptConfig(
            download=DownloadConfig(workers=2),
            logging=LoggingConfig(dir=str(base / "aptroot" / "logs")),
        )
        res = op_install(
            InstallRequest(packages=("lab-app",), update=True, clean=True),
            cfg,
            env=ops_env,
        )
        assert res["installed"] == 1
        assert res["download_engine"] == "stdlib"
        assert res["download_bytes"] > 0
        assert res["services_to_restart"] == []
        assert "freed_bytes" in res
        assert (rootfs / "usr" / "share" / "myapt-lab" / "lab-app.txt").read_text(
            encoding="utf-8"
        ) == "lab-app=1.0.0\n"
        assert list(cache_dir.glob("*.deb")) == []


def f03_postinst_failure_fail_verbose() -> None:
    base = SANDBOX / "31-f03-postinst-failure-fail-verbose"
    log_dir = base / "logs"
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(log_dir)))
    stderr = (
        "Setting up broken-svc (1.0) ...\n"
        "dpkg: error processing package broken-svc (--configure):\n"
        " installed broken-svc package post-installation script subprocess returned error exit status 1\n"
        "E: Sub-process /usr/bin/dpkg returned an error code (1)\n"
    )

    def _failing_postinst_runner(_spec: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 100, "", stderr)

    env = RunnerEnv(runner=_failing_postinst_runner, log_dir_override=log_dir)
    outcome = execute_apt(
        AptExecCall(("apt-get", "install"), "install", 30), cfg, env=env
    )
    try:
        raise_on_apt_failure(outcome, cfg, stage="install", env=env)
    except MyAptError as exc:
        assert exc.exit_code == ExitCode.GENERIC_ERROR
        assert exc.hints
        log_path = Path(str(exc.data["log_path"]))
        assert log_path.is_file()
        assert (log_path.stat().st_mode & 0o777) == 0o640
        all_diags = [exc.message, *exc.data.get("errors_extra", [])]
        assert any("post-installation" in d for d in all_diags)
    else:
        raise AssertionError("Simulated postinst failure did not raise MyAptError")


def f04_agent_init_write_and_check() -> None:
    base = SANDBOX / "32-f04-agent-init-write-and-check"
    target = base / "AGENTS.md"
    p1 = _run_cli(
        ["agent-init", "--format", "agents-md", "--write", str(target), "--json"]
    )
    assert p1.returncode == 0, p1.stdout + p1.stderr
    d1 = json.loads(p1.stdout)
    assert d1["data"]["updated"] is True
    assert d1["data"]["bytes"] <= MAX_SNIPPET_BYTES

    p2 = _run_cli(
        ["agent-init", "--format", "agents-md", "--write", str(target), "--json"]
    )
    assert p2.returncode == 0
    assert json.loads(p2.stdout)["data"]["updated"] is False
    assert target.read_text(encoding="utf-8").count(MARKER_START) == 1

    p3 = _run_cli(["agent-init", "--check", "--write", str(target), "--json"])
    assert p3.returncode == 0
    assert json.loads(p3.stdout)["data"]["present"] is True


def f05_real_hold_unhold_and_list_held() -> None:
    base = SANDBOX / "33-f05-real-hold-unhold-and-list-held"
    repo_dir, _deb = _build_local_offline_repo(base, "lab-holdpkg")
    with _serve_http(_StaticRepoHandler, repo_root=repo_dir) as (url, _srv):
        ops_env, _rootfs, _status, _cache = _isolated_apt_env(base, url)
        cfg = MyAptConfig(
            download=DownloadConfig(workers=2),
            logging=LoggingConfig(dir=str(base / "aptroot" / "logs")),
        )
        inst = op_install(
            InstallRequest(packages=("lab-holdpkg",), update=True),
            cfg,
            env=ops_env,
        )
        assert inst["installed"] == 1

        held = op_hold(HoldRequest(("lab-holdpkg",)), cfg, env=ops_env)
        assert held["changed"] == ["lab-holdpkg"]
        assert held["held_count"] == 1

        probe = SystemProbe(
            sources_list_path=base / "aptroot" / "etc" / "sources.list",
            sources_dir=base / "aptroot" / "etc" / "sources.list.d",
            lock_paths=(),
            extra_dpkg_args=ops_env.extra_dpkg_args,
        )
        listed = view_list("held", probe=probe)
        assert listed["filter"] == "held"
        assert listed["count"] == 1
        assert listed["items"][0]["name"] == "lab-holdpkg"
        assert listed["items"][0]["version"] == "1.0.0"
        assert view_context(cfg, probe)["held_count"] == 1

        try:
            op_hold(HoldRequest(("lab-missing-pkg",)), cfg, env=ops_env)
        except MyAptError as exc:
            assert exc.exit_code == ExitCode.USAGE_ERROR
            assert exc.data["missing"] == ["lab-missing-pkg"]
        else:
            raise AssertionError("Missing package hold did not fail closed")
        assert view_list("held", probe=probe)["count"] == 1

        unheld = op_unhold(HoldRequest(("lab-holdpkg",)), cfg, env=ops_env)
        assert unheld["changed"] == ["lab-holdpkg"]
        assert unheld["held_count"] == 0
        assert view_list("held", probe=probe)["count"] == 0


def f06_hold_guardrails_readonly_nonroot_hostgrid() -> None:
    p_list = _run_cli(
        ["list", "--held", "--json"],
        env_extra={"MYAPT_READ_ONLY": "1"},
    )
    assert p_list.returncode == 0, p_list.stdout + p_list.stderr
    assert json.loads(p_list.stdout)["data"]["filter"] == "held"

    p_ro = _run_cli(
        ["hold", "curl", "--json"],
        env_extra={"MYAPT_READ_ONLY": "1"},
    )
    assert p_ro.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    ro_doc = json.loads(p_ro.stdout)
    assert ro_doc["ok"] is False
    assert ro_doc["data"]["guardrail"] == "read_only"

    p_nonroot = _run_cli(["unhold", "curl", "--json"])
    assert p_nonroot.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    assert json.loads(p_nonroot.stdout)["data"]["guardrail"] == "root_required"

    # Real non-root CLI HostGrid Day-2 gate check on hold/unhold (checked before root_required)
    base = SANDBOX / "34-f06-hold-guardrails-readonly-nonroot-hostgrid"
    agent_json = base / "hostgrid-agent.json"
    agent_json.write_text('{"enrolled":true}\n', encoding="utf-8")
    hg_cfg = base / "hostgrid.toml"
    hg_cfg.write_text(
        f'[hostgrid]\nrespect_governance = true\nagent_config_path = "{agent_json}"\n',
        encoding="utf-8",
    )
    os.chmod(hg_cfg, 0o644)
    for hg_cmd in ("hold", "unhold"):
        p_hg = _run_cli([hg_cmd, "curl", "--config", str(hg_cfg), "--json"])
        assert p_hg.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
        assert json.loads(p_hg.stdout)["data"]["guardrail"] == "hostgrid_managed_host"
    p_override = _run_cli(
        ["hold", "curl", "--allow-managed-host", "--config", str(hg_cfg), "--json"]
    )
    assert p_override.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    assert json.loads(p_override.stdout)["data"]["guardrail"] == "root_required"

    p_inj = _run_cli(["hold", "--json", "--", "-oBad=1"])
    assert p_inj.returncode == int(ExitCode.USAGE_ERROR)
    inj_doc = json.loads(p_inj.stdout)
    assert inj_doc["ok"] is False
    assert inj_doc["data"].get("invalid_package") == "-oBad=1"


def _assert_deb822_written(res: dict[str, Any], expected_suite: str) -> None:
    src_path = Path(res["sources_file"])
    key_path = Path(res["keyring_file"])
    assert src_path.is_file() and key_path.is_file()
    assert (src_path.stat().st_mode & 0o777) == 0o644
    assert (key_path.stat().st_mode & 0o777) == 0o644
    deb822 = src_path.read_text(encoding="utf-8")
    assert f"Suites: {expected_suite}" in deb822
    assert f"Signed-By: {key_path}" in deb822
    assert "Trusted:" not in deb822


def f07_trixie_and_resolute_ppa_matrix() -> None:
    base = SANDBOX / "35-f07-trixie-and-resolute-ppa-matrix"
    trixie_os = base / "os-trixie"
    trixie_os.write_text(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', encoding="utf-8"
    )
    resolute_os = base / "os-resolute"
    resolute_os.write_text(
        'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n',
        encoding="utf-8",
    )
    armor, fpr = _make_synthetic_openpgp_key(b"matrix-trixie-resolute-key")
    private_proxy_cfg = MyAptConfig(
        download=DownloadConfig(proxy="http://192.168.1.10:3142")
    )
    probes: list[str] = []
    with _serve_http(
        _PpaStubHandler,
        suites={"noble", "resolute"},
        fpr=fpr,
        armor=armor,
        probes=probes,
    ) as (url, _srv):
        trixie_env = RepoEnv(
            os_release_path=trixie_os,
            sources_list_path=base / "trixie.list",
            sources_dir=base / "trixie.d",
            keyrings_dir=base / "trixie-keys",
            policy=LOOPBACK_HTTP_POLICY,
            launchpad_api_base=url,
            ppa_archive_base=url,
            keyserver_base=url,
            runner=_fake_dpkg_runner("1.22.6", True),
        )
        trixie_res = add_ppa(
            PpaAddRequest(slug="sinfallas/stuff"), private_proxy_cfg, env=trixie_env
        )
        assert trixie_res["suite"] == "noble"
        assert trixie_res["suite_source"] == "non_ubuntu_probe"
        assert trixie_res["fingerprint"] == fpr
        assert [p.split("/dists/")[1].split("/")[0] for p in probes] == [
            "focal",
            "jammy",
            "noble",
        ]
        _assert_deb822_written(trixie_res, "noble")

        probes.clear()
        resolute_env = RepoEnv(
            os_release_path=resolute_os,
            sources_list_path=base / "resolute.list",
            sources_dir=base / "resolute.d",
            keyrings_dir=base / "resolute-keys",
            policy=LOOPBACK_HTTP_POLICY,
            launchpad_api_base=url,
            ppa_archive_base=url,
            keyserver_base=url,
            runner=_fake_dpkg_runner("1.22.6", True),
        )
        resolute_res = add_ppa(
            PpaAddRequest(slug="sinfallas/stuff"), private_proxy_cfg, env=resolute_env
        )
        assert resolute_res["suite"] == "resolute"
        assert resolute_res["suite_source"] == "ubuntu_autodetect"
        assert resolute_res["fingerprint"] == fpr
        assert [p.split("/dists/")[1].split("/")[0] for p in probes] == ["resolute"]
        _assert_deb822_written(resolute_res, "resolute")


SCENARIOS: list[tuple[str, Callable[[], None]]] = [
    ("01-a01-cli-help-latency", a01_cli_help_latency),
    ("02-a02-human-compact-default", a02_human_compact_default),
    ("03-a03-env-myapt-json-contract", a03_env_myapt_json_contract),
    ("04-a04-context-budget-4kb", a04_context_budget_4kb),
    ("05-a05-quiet-ok-and-minification", a05_quiet_ok_and_minification),
    ("06-a06-byte-capping-truncated", a06_byte_capping_truncated),
    ("07-b01-config-world-writable-reject", b01_config_world_writable_reject),
    ("08-b02-config-symlink-nofollow-reject", b02_config_symlink_nofollow_reject),
    ("09-b03-package-injection-flag-reject", b03_package_injection_flag_reject),
    ("10-b04-ssrf-imds-metadata-block", b04_ssrf_imds_metadata_block),
    (
        "11-b05-rfc1918-mirror-allowed-in-downloader",
        b05_rfc1918_mirror_allowed_in_downloader,
    ),
    ("12-b06-proxy-credential-redaction", b06_proxy_credential_redaction),
    ("13-c01-parallel-multi-file-download", c01_parallel_multi_file_download),
    ("14-c02-cache-hit-skip", c02_cache_hit_skip),
    ("15-c03-range-206-and-200-fallback", c03_range_206_and_200_fallback),
    ("16-c04-same-fs-staging-and-sha256-tamper", c04_same_fs_staging_and_sha256_tamper),
    ("17-c05-proxy-detection-split-one", c05_proxy_detection_split_one),
    (
        "18-c06-apt-native-fallback-auth-and-weak-hash",
        c06_apt_native_fallback_auth_and_weak_hash,
    ),
    ("19-d01-ppa-add-happy-hostgrid-deb822", d01_ppa_add_happy_hostgrid_deb822),
    ("20-d02-debian-suite-probe-and-zstd-block", d02_debian_suite_probe_and_zstd_block),
    ("21-d03-ppa-suite-404-zero-writes", d03_ppa_suite_404_zero_writes),
    (
        "22-d04-openpgp-crc24-and-fingerprint-mismatch",
        d04_openpgp_crc24_and_fingerprint_mismatch,
    ),
    ("23-d05-ppa-remove-prefix-guard", d05_ppa_remove_prefix_guard),
    ("24-e01-read-only-env-block", e01_read_only_env_block),
    ("25-e02-non-root-fail-fast", e02_non_root_fail_fast),
    ("26-e03-unexpected-removal-block", e03_unexpected_removal_block),
    ("27-e04-protected-package-block", e04_protected_package_block),
    ("28-e05-hostgrid-day2-gate", e05_hostgrid_day2_gate),
    ("29-f01-plan-readonly-zero-writes", f01_plan_readonly_zero_writes),
    ("30-f02-real-offline-install-update-clean", f02_real_offline_install_update_clean),
    ("31-f03-postinst-failure-fail-verbose", f03_postinst_failure_fail_verbose),
    ("32-f04-agent-init-write-and-check", f04_agent_init_write_and_check),
    ("33-f05-real-hold-unhold-and-list-held", f05_real_hold_unhold_and_list_held),
    (
        "34-f06-hold-guardrails-readonly-nonroot-hostgrid",
        f06_hold_guardrails_readonly_nonroot_hostgrid,
    ),
    ("35-f07-trixie-and-resolute-ppa-matrix", f07_trixie_and_resolute_ppa_matrix),
]


def _validate_manifest(manifest: Path, scenario_name: str) -> None:
    assert manifest.is_file(), f"Missing manifest: {manifest}"
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    assert isinstance(doc, dict), f"Manifest must be JSON object: {manifest}"
    assert doc.get("schema_version") == "1.0.0", f"Bad schema_version in {manifest}"
    assert doc.get("scenario") == scenario_name, f"Scenario mismatch in {manifest}"
    assert doc.get("target") == "myapt", f"Unexpected target in {manifest}"
    assert doc.get("expected_status") == "PASS", f"Bad expected_status in {manifest}"


def _select_scenarios(args: list[str]) -> list[tuple[str, Callable[[], None]]] | None:
    if args in ([], ["--all"]):
        return SCENARIOS
    if len(args) == 2 and args[0] == "--scenario":
        fn = dict(SCENARIOS).get(args[1])
        if fn is not None:
            return [(args[1], fn)]
        print(f"Unknown scenario: {args[1]}", file=sys.stderr)
        return None
    print(f"Invalid arguments: {' '.join(args)}", file=sys.stderr)
    return None


def main() -> int:
    selected = _select_scenarios(sys.argv[1:])
    if selected is None:
        return 2
    passed = 0
    for name, fn in selected:
        _validate_manifest(SANDBOX / name / "expected-findings.json", name)
        fn()
        passed += 1
        print(f"PASS {name}")
    print(f"LAB_SUMMARY: myapt-lab {passed}/{len(selected)} scenarios passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
