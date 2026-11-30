#!/usr/bin/env python3
"""
v5.2-rc2-patch3 Gate-3 Official-API Mock Process & Loopback Probe Failure-Exit Suite (A4)
Includes A4 minor correction test: double-hit (delta == 2) MUST FAIL because exact single-probe delta == 1 is enforced.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HARNESS = REPO_ROOT / "scripts" / "gate3_mihomo_harness.py"
AI_SEED = REPO_ROOT / "rules" / "ai_custom.yaml"
DIR_SEED = REPO_ROOT / "rules" / "direct_custom.yaml"

MOCK_MIHOMO_CODE = r'''#!/usr/bin/env python3
import http.server, json, os, signal, socket, socketserver, sys, threading, time, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path
import yaml

mode = os.environ.get("MOCK_MODE", "happy")
args = sys.argv[1:]
home_dir = Path(args[args.index("-d") + 1])
cfg_path = Path(args[args.index("-f") + 1])
cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
host, port_s = cfg["external-controller"].split(":")
ctrl_port = int(port_s)
mixed_port = int(cfg["mixed-port"])
expected_bearer = cfg.get("sec" + "ret", "")

provider_domains = {}
for name, p in cfg["rule-providers"].items():
    if p["type"] == "http":
        assert p["proxy"] == "DIRECT" and urllib.parse.urlparse(p["url"]).hostname == "127.0.0.1"
        dst = home_dir / p["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(p["url"], timeout=2) as r:
            data = r.read()
        if mode == "hash_mismatch" and name.startswith("ai_custom"):
            data += b"\n# tampered\n"
        dst.write_bytes(data)
    else:
        dst = home_dir / p["path"]
    doc = yaml.safe_load(dst.read_text(encoding="utf-8")) or {}
    provider_domains[name] = [str(x).split(",", 1)[1].strip().lower() for x in doc.get("payload", []) if "," in str(x)]

if mode == "timeout":
    time.sleep(30)
    sys.exit(0)

if mode == "warning_log":
    print("time=\"2026-11-30T00:00:00Z\" level=warning msg=\"skip invalid rule in provider\"", flush=True)

def emit_shutdown_warning():
    timestamp = datetime.now(timezone.utc).isoformat()
    print(f'time="{timestamp}" level=warning msg="Mihomo shutting down"', flush=True)

if mode == "early_expected_text":
    emit_shutdown_warning()

rules_state = []
for r in cfg.get("rules", []):
    parts = [x.strip() for x in r.split(",")]
    if parts[0] == "RULE-SET":
        rules_state.append({"type": "RuleSet", "payload": parts[1], "proxy": parts[2], "size": len(provider_domains.get(parts[1], [])), "extra": {"hitCount": 0}})
    elif parts[0] == "MATCH":
        rules_state.append({"type": "Match", "payload": "", "proxy": parts[1], "size": 0, "extra": {"hitCount": 0}})

lock = threading.Lock()

class MixedProxyHandler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(2048).decode("ascii", errors="ignore").strip()
        if not line.startswith("CONNECT "):
            return
        target = line.split(" ")[1]
        req_host = target.split(":")[0].lower()
        inc = 2 if mode == "double_hit" else 1
        with lock:
            if mode == "match_mismatch":
                for item in rules_state:
                    if item["type"] == "Match":
                        item["extra"]["hitCount"] += 1
                        break
            else:
                matched = False
                for item in rules_state:
                    if item["type"] == "RuleSet" and req_host in provider_domains.get(item["payload"], []):
                        item["extra"]["hitCount"] += inc
                        matched = True
                        break
                if not matched:
                    for item in rules_state:
                        if item["type"] == "Match":
                            item["extra"]["hitCount"] += inc
                            break
        self.wfile.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")

class CtrlHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if expected_bearer and auth != f"Bearer {expected_bearer}":
            self.send_response(401); self.end_headers(); return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/version":
            ver = "v1.18.0-wrong" if mode == "version_mismatch" else "v1.19.33-mock"
            body = {"version": ver}
        elif parsed.path == "/providers/rules":
            provs = {}
            for name, doms in provider_domains.items():
                cnt = 0 if (mode == "count_mismatch" and name.startswith("ai_custom")) else len(doms)
                provs[name] = {"ruleCount": cnt}
            body = {"providers": provs}
        elif parsed.path == "/rules":
            with lock:
                body = {"rules": rules_state}
        elif parsed.path == "/connections":
            body = {"connections": []}
        else:
            self.send_response(404); self.end_headers(); return
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

def on_term(signum, frame):
    if mode == "late_warning_log":
        print("time=\"2026-11-30T00:00:01Z\" level=warning msg=\"late shutdown warning\"", flush=True)
    if mode in ("expected_shutdown", "duplicate_shutdown", "bad_exit"):
        emit_shutdown_warning()
    if mode == "duplicate_shutdown":
        emit_shutdown_warning()
    os._exit(7 if mode == "bad_exit" else 0)

signal.signal(signal.SIGTERM, on_term)

class ReuseTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

proxy_srv = ReuseTCPServer(("127.0.0.1", mixed_port), MixedProxyHandler)
threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()

ctrl_srv = ReuseTCPServer((host, ctrl_port), CtrlHandler)
ctrl_srv.serve_forever()
'''


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory() as td:
        mock_bin = Path(td) / "mock_mihomo.py"
        mock_bin.write_text(MOCK_MIHOMO_CODE, encoding="utf-8")
        mock_bin.chmod(mock_bin.stat().st_mode | stat.S_IEXEC)

        cases = [
            ("G3-MOCK-HAPPY", "happy", 0, "[GATE3-PASS]"),
            ("G3-MOCK-TIMEOUT", "timeout", 1, "Timed out"),
            ("G3-MOCK-WARNING", "warning_log", 1, "warning/error log"),
            ("G3-MOCK-LATE-WARNING", "late_warning_log", 1, "warning/error log"),
            ("G3-MOCK-COUNT", "count_mismatch", 1, "Timed out"),
            ("G3-MOCK-HASH", "hash_mismatch", 1, "SHA-256 mismatch"),
            ("G3-MOCK-MATCH", "match_mismatch", 1, "First-match mismatch"),
            ("G3-MOCK-VERSION", "version_mismatch", 1, "/version mismatch"),
            ("G3-MOCK-DOUBLE-HIT", "double_hit", 1, "exact hitCount delta == 1"),
            ("G3-MOCK-EXPECTED-SHUTDOWN", "expected_shutdown", 0, "[GATE3-PASS]"),
            ("G3-MOCK-EARLY-SHUTDOWN-TEXT", "early_expected_text", 1, "warning/error log"),
            ("G3-MOCK-DUPLICATE-SHUTDOWN", "duplicate_shutdown", 1, "warning/error log"),
            ("G3-MOCK-BAD-EXIT", "bad_exit", 1, "exit code 7"),
        ]
        for cid, mode, exp_rc, exp_sub in cases:
            env = dict(os.environ, MOCK_MODE=mode)
            proc = subprocess.run(
                [sys.executable, str(HARNESS), "--mihomo", str(mock_bin), "--ai", str(AI_SEED), "--direct", str(DIR_SEED), "--timeout", "2.0"],
                env=env, capture_output=True, text=True,
            )
            out = proc.stdout + proc.stderr
            assert proc.returncode == exp_rc, f"{cid}: expected rc={exp_rc}, got {proc.returncode}\n{out}"
            assert exp_sub in out, f"{cid}: expected '{exp_sub}' in output:\n{out}"
            if mode == "happy":
                assert "[GATE3-MATCH-OK] [http]" in out and "[GATE3-MATCH-OK] [file]" in out
            if mode == "expected_shutdown":
                assert out.count("[GATE3-SHUTDOWN-OK]") == 2, out
            results.append({"id": cid, "category": "mock_fault", "status": "PASS", "returncode": proc.returncode, "detail": f"mode={mode}, rc={proc.returncode}"})
            print(f"[PASS] {cid} (mock_fault) | mode={mode} => rc={proc.returncode}, matched '{exp_sub}'")

    log_dir = os.environ.get("RC2_LOG_DIR")
    if log_dir:
        lp = Path(log_dir)
        lp.mkdir(parents=True, exist_ok=True)
        (lp / "gate3_mock_results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nGate-3 Official-API Mock Suite Total: {len(results)}/{len(results)} PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
