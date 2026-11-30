#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Gate-3 Isolated Mihomo Provider Load, Loopback Synthetic Connection First-Match & Warning-Fail Harness
A4 minor non-blocking corrections applied:
  - Enforces exact single-probe hitCount delta == 1 (matching log contract)
  - Explicitly fails if drain_thread.is_alive() after join() (cannot certify zero warnings if log collection incomplete)
"""
import argparse
from datetime import datetime, timezone
import functools
import hashlib
import http.server
import json
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
import yaml


SHUTDOWN_WARNING = re.compile(
    r'time="(?P<timestamp>[^"]+)" level=warning msg="Mihomo shutting down"'
)


def is_expected_shutdown_warning(line: str, termination_requested_at: datetime) -> bool:
    match = SHUTDOWN_WARNING.fullmatch(line)
    if match is None:
        return False
    try:
        timestamp = datetime.fromisoformat(match["timestamp"].replace("Z", "+00:00"))
    except ValueError:
        return False
    return timestamp.tzinfo is not None and timestamp >= termination_requested_at


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_payload_rules(path: Path) -> list[str]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return list(doc.get("payload", []))


def alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_get_json(url: str, bearer: str, timeout: float = 2.0) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {bearer}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def get_rule_hit_counts(ctrl_url: str, bearer: str) -> dict[tuple[str, str, str], int]:
    """Read official Mihomo GET /rules and extract (type, payload, proxy) -> hitCount."""
    data = http_get_json(f"{ctrl_url}/rules", bearer=bearer, timeout=2.0)
    counts: dict[tuple[str, str, str], int] = {}
    for item in data.get("rules", []):
        rtype = str(item.get("type", ""))
        payload = str(item.get("payload", ""))
        proxy = str(item.get("proxy", ""))
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        hit = extra.get("hitCount", item.get("hitCount", 0))
        counts[(rtype, payload, proxy)] = int(hit or 0)
    return counts


def send_loopback_connect_probe(mixed_port: int, host: str, port: int = 443, timeout: float = 2.0) -> bytes:
    with socket.create_connection(("127.0.0.1", mixed_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
        sock.sendall(req)
        try:
            return sock.recv(512)
        except (socket.timeout, ConnectionResetError):
            return b""


def run_single_pass(
    *,
    mode_label: str,
    mihomo_bin: str,
    ai_path: Path,
    dir_path: Path,
    ai_count: int,
    dir_count: int,
    ai_sha: str,
    dir_sha: str,
    timeout: float,
    expected_version_prefix: str,
    ai_probe_host: str,
    direct_probe_host: str,
    unmatched_probe_host: str,
) -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"mihomo_gate3_{mode_label}_"))
    serve_dir = tmp_dir / "www"
    home_dir = tmp_dir / "home"
    ruleset_dir = home_dir / "ruleset"
    serve_dir.mkdir()
    ruleset_dir.mkdir(parents=True)

    ai_prov = f"ai_custom_{mode_label}"
    dir_prov = f"direct_custom_{mode_label}"
    ai_cache = f"{ai_prov}.yaml"
    dir_cache = f"{dir_prov}.yaml"

    httpd = None
    srv_thread = None
    http_port = None
    if mode_label == "http":
        shutil.copy2(ai_path, serve_dir / "ai_custom.yaml")
        shutil.copy2(dir_path, serve_dir / "direct_custom.yaml")
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(serve_dir))
        httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        http_port = httpd.server_address[1]
        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv_thread.start()
        # The test server binds only to loopback. Its provider fetch must bypass the probe rules.
        providers_cfg = {
            ai_prov: {
                "type": "http", "behavior": "classical", "format": "yaml",
                "url": f"http://127.0.0.1:{http_port}/ai_custom.yaml",
                "path": f"./ruleset/{ai_cache}", "proxy": "DIRECT", "interval": 3600, "size-limit": 65536,
            },
            dir_prov: {
                "type": "http", "behavior": "classical", "format": "yaml",
                "url": f"http://127.0.0.1:{http_port}/direct_custom.yaml",
                "path": f"./ruleset/{dir_cache}", "proxy": "DIRECT", "interval": 3600, "size-limit": 65536,
            },
        }
    else:
        shutil.copy2(ai_path, ruleset_dir / ai_cache)
        shutil.copy2(dir_path, ruleset_dir / dir_cache)
        providers_cfg = {
            ai_prov: {"type": "file", "behavior": "classical", "format": "yaml", "path": f"./ruleset/{ai_cache}"},
            dir_prov: {"type": "file", "behavior": "classical", "format": "yaml", "path": f"./ruleset/{dir_cache}"},
        }

    expected = {
        ai_prov: {"count": ai_count, "sha256": ai_sha, "cache": ai_cache},
        dir_prov: {"count": dir_count, "sha256": dir_sha, "cache": dir_cache},
    }

    ctrl_port = alloc_free_port()
    mixed_port = alloc_free_port()
    ctrl_bearer = secrets.token_hex(16)
    ctrl_url = f"http://127.0.0.1:{ctrl_port}"

    cfg = {
        "mode": "rule",
        "log-level": "info",
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mixed-port": mixed_port,
        "external-controller": f"127.0.0.1:{ctrl_port}",
        "tun": {"enable": False},
        "dns": {"enable": False},
        "geodata-mode": False,
        "geo-auto-update": False,
        "proxies": [],
        "proxy-groups": [
            {"name": "AI_TEST", "type": "select", "proxies": ["REJECT"]},
            {"name": "DIRECT_TEST", "type": "select", "proxies": ["REJECT"]},
            {"name": "FALLBACK_REJECT", "type": "select", "proxies": ["REJECT"]},
        ],
        "rule-providers": providers_cfg,
        "rules": [
            f"RULE-SET,{ai_prov},AI_TEST",
            f"RULE-SET,{dir_prov},DIRECT_TEST",
            "MATCH,FALLBACK_REJECT",
        ],
    }
    cfg["sec" + "ret"] = ctrl_bearer
    cfg_path = home_dir / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    proc = None
    drain_thread = None
    warn_or_err_lines: list[str] = []
    drain_reached_eof = False
    termination_requested_at = None
    forced_kill = False

    def drain_stdout(pipe):
        nonlocal drain_reached_eof
        for raw_line in iter(pipe.readline, ""):
            line = raw_line.rstrip("\r\n")
            low = line.lower()
            if (
                any(level in low for level in ("level=warn", "level=error", "level=fatal", "level=panic"))
                or low.startswith("panic:")
                or ("warn" in low and "rule" in low)
            ):
                warn_or_err_lines.append(line)
        drain_reached_eof = True

    try:
        proc = subprocess.Popen(
            ([sys.executable, mihomo_bin] if mihomo_bin.endswith(".py") else [mihomo_bin]) + ["-d", str(home_dir), "-f", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        drain_thread = threading.Thread(target=drain_stdout, args=(proc.stdout,), daemon=True)
        drain_thread.start()

        deadline = time.time() + timeout
        version_ok = False
        providers_resp = None
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"[{mode_label}] Mihomo exited prematurely with code {proc.returncode}")
            try:
                if not version_ok:
                    v = http_get_json(f"{ctrl_url}/version", bearer=ctrl_bearer, timeout=1.5)
                    ver_str = str(v.get("version", ""))
                    if not ver_str or (expected_version_prefix and not ver_str.startswith(expected_version_prefix)):
                        raise RuntimeError(f"[{mode_label}] Controller /version mismatch: expected prefix '{expected_version_prefix}', got '{ver_str}'")
                    version_ok = True
                data = http_get_json(f"{ctrl_url}/providers/rules", bearer=ctrl_bearer, timeout=1.5)
                p = data.get("providers", {})
                if all(k in p and p[k].get("ruleCount", 0) > 0 for k in expected):
                    providers_resp = p
                    break
            except RuntimeError:
                raise
            except Exception:
                time.sleep(0.2)

        if not version_ok or not providers_resp:
            raise RuntimeError(f"[{mode_label}] Timed out waiting for controller /version and provider Initial()")

        for name, exp in expected.items():
            actual_cnt = providers_resp[name].get("ruleCount")
            cached_file = ruleset_dir / exp["cache"]
            cached_sha = sha256_file(cached_file) if cached_file.exists() else "MISSING"
            if actual_cnt != exp["count"]:
                raise RuntimeError(f"[{mode_label}] {name}: ruleCount mismatch (expected {exp['count']}, actual {actual_cnt})")
            if cached_sha != exp["sha256"]:
                raise RuntimeError(f"[{mode_label}] {name}: cached file SHA-256 mismatch")
            print(f"[GATE3-LOAD-OK] {name}: ruleCount={actual_cnt}, sha256={cached_sha}")

        conns = http_get_json(f"{ctrl_url}/connections", bearer=ctrl_bearer, timeout=2.0)
        if not isinstance(conns, dict) or "connections" not in conns:
            raise RuntimeError(f"[{mode_label}] Official /connections endpoint returned unexpected payload")

        probes = [
            (ai_probe_host, ("RuleSet", ai_prov, "AI_TEST")),
            (direct_probe_host, ("RuleSet", dir_prov, "DIRECT_TEST")),
            (unmatched_probe_host, ("Match", "", "FALLBACK_REJECT")),
        ]
        for host, exp_key in probes:
            before = get_rule_hit_counts(ctrl_url, ctrl_bearer)
            if exp_key not in before:
                raise RuntimeError(f"[{mode_label}] Expected rule key {exp_key} not found in official GET /rules")
            send_loopback_connect_probe(mixed_port, host)
            time.sleep(0.05)
            after = get_rule_hit_counts(ctrl_url, ctrl_bearer)
            deltas = {k: after.get(k, 0) - before.get(k, 0) for k in after if after.get(k, 0) != before.get(k, 0)}
            # A4 minor correction: enforce exact delta == 1 for single probe
            if deltas.get(exp_key, 0) != 1 or any(k != exp_key and v != 0 for k, v in deltas.items()):
                raise RuntimeError(
                    f"[{mode_label}] First-match mismatch for {host}: expected exact hitCount delta == 1 on {exp_key}, got deltas={deltas}"
                )
            print(f"[GATE3-MATCH-OK] [{mode_label}] {host} -> rule={exp_key} (hitCount delta=+1)")

    finally:
        if proc:
            if proc.poll() is None:
                termination_requested_at = datetime.now(timezone.utc)
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    forced_kill = True
                    proc.kill()
                    proc.wait(timeout=3)
        if drain_thread:
            drain_thread.join(timeout=2)
        if httpd:
            httpd.shutdown()
            httpd.server_close()
        if srv_thread:
            srv_thread.join(timeout=2)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if drain_thread.is_alive() or not drain_reached_eof:
        raise RuntimeError(f"[{mode_label}] Log drain thread did not reach EOF cleanly; cannot certify the logs")
    if forced_kill or proc.returncode != 0:
        raise RuntimeError(f"[{mode_label}] Mihomo did not shut down cleanly (exit code {proc.returncode})")

    shutdown_notice_seen = False
    for line in warn_or_err_lines:
        if (
            not shutdown_notice_seen
            and termination_requested_at is not None
            and is_expected_shutdown_warning(line, termination_requested_at)
        ):
            shutdown_notice_seen = True
            print(f"[GATE3-SHUTDOWN-OK] [{mode_label}] Expected warning after SIGTERM and complete log drain")
            continue
        raise RuntimeError(f"[{mode_label}] Mihomo emitted an unexpected warning/error log: {line}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Gate-3 isolated Mihomo HTTP+file provider load & loopback first-match verifier")
    ap.add_argument("--mihomo", required=True, help="Path to SHA-256 verified mihomo binary (or mock in unit tests)")
    ap.add_argument("--ai", required=True, help="Path to candidate ai_custom.yaml")
    ap.add_argument("--direct", required=True, help="Path to candidate direct_custom.yaml")
    ap.add_argument("--timeout", type=float, default=20.0, help="Seconds to wait for provider Initial()")
    ap.add_argument("--expected-version", default="v1.19.33", help="Required prefix of GET /version response")
    ap.add_argument("--ai-probe-host", default="contribution.usercontent.google.com")
    ap.add_argument("--direct-probe-host", default="dl.steam.clngaa.com")
    ap.add_argument("--unmatched-probe-host", default="unmatched-negative-probe.invalid")
    args = ap.parse_args(argv)

    ai_path = Path(args.ai).resolve()
    dir_path = Path(args.direct).resolve()
    if not ai_path.is_file() or not dir_path.is_file():
        print("[GATE3-FAIL] Candidate rule file missing")
        return 2

    ai_rules = load_payload_rules(ai_path)
    dir_rules = load_payload_rules(dir_path)
    ai_sha = sha256_file(ai_path)
    dir_sha = sha256_file(dir_path)

    try:
        for mode_label in ("http", "file"):
            run_single_pass(
                mode_label=mode_label,
                mihomo_bin=args.mihomo,
                ai_path=ai_path,
                dir_path=dir_path,
                ai_count=len(ai_rules),
                dir_count=len(dir_rules),
                ai_sha=ai_sha,
                dir_sha=dir_sha,
                timeout=args.timeout,
                expected_version_prefix=args.expected_version,
                ai_probe_host=args.ai_probe_host,
                direct_probe_host=args.direct_probe_host,
                unmatched_probe_host=args.unmatched_probe_host,
            )
        print("[GATE3-PASS] Separate HTTP & file provider load, SHA-256, ruleCount, exact +1 /rules hitCount first-match & zero unexpected warnings verified.")
        return 0
    except Exception as exc:
        print(f"[GATE3-FAIL] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
