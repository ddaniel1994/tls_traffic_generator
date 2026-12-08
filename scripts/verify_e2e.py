#!/usr/bin/env python3
"""Comprehensive automated two-VM acceptance verification suite for TLS Traffic Generator.

Exercises the Orchestrator REST + SSE API (:9100), VM Control Agents (:9101),
and underlying VM network/process state via sshpass:
  Test 1: Cluster Discovery & Safety Guards (eth0->enp6s18, DOWN NIC, reserved ports, subnet overlap, TLS policy)
  Test 2: TLS Options & Cipher Matrix over enp6s18 (TLS 1.3, ALPN/SNI/mTLS/OCSP, TLS 1.2 ECDSA/RSA + Resumption, TLS 1.0/1.1 @SECLEVEL=0, Negative Test)
  Test 3: 1,000,000+ Unique Connections & Multi-IP Scale over enp6s18
  Test 4: High Bulk Bidirectional Throughput over enp6s18
  Test 5: SSE Telemetry Stream, JSON/CSV Export, Forced Abort & Non-Interference Cleanup
"""

from __future__ import annotations

import argparse
import copy
import csv
import http.client
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

RESERVED_PORTS_FIXED = {2001, 2002, 8000, 8001, 8002, 8080}
RESERVED_PORT_MIN = 30000
RESERVED_PORT_MAX = 31099


class TestFailure(AssertionError):
    """Raised when an E2E acceptance assertion fails."""


def _is_reserved_port(port: int) -> bool:
    return port in RESERVED_PORTS_FIXED or (RESERVED_PORT_MIN <= port <= RESERVED_PORT_MAX)


def _http_raw(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 30.0,
) -> tuple[int, str, dict[str, str]]:
    data: bytes | None = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, body, resp_headers
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, body, resp_headers


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 30.0,
) -> tuple[int, Any]:
    status, body, _ = _http_raw(method, url, payload=payload, timeout=timeout)
    if not body.strip():
        return status, {}
    try:
        return status, json.loads(body)
    except json.JSONDecodeError:
        return status, {"raw": body}


def _ssh_exec(ip: str, user: str, password: str, remote_cmd: str, timeout: float = 15.0) -> str:
    env = os.environ.copy()
    env["SSHPASS"] = password
    cmd = [
        "sshpass",
        "-e",
        "ssh",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        f"{user}@{ip}",
        remote_cmd,
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"SSH command on {ip} failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout


def _get_reserved_listeners(ip: str, user: str, password: str) -> set[tuple[str, int]]:
    out = _ssh_exec(ip, user, password, "ss -H -tln")
    listeners: set[tuple[str, int]] = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local_addr = cols[3]
        m = re.match(r"^(?:\[([^\]]+)\]|([^:]+)):(\d+)$", local_addr)
        if not m:
            continue
        ip_part = (m.group(1) or m.group(2) or "*").split("%", 1)[0]
        port = int(m.group(3))
        if _is_reserved_port(port):
            listeners.add((ip_part, port))
    return listeners


def _get_agent_fd_count(ip: str, user: str, password: str) -> int:
    out = _ssh_exec(
        ip,
        user,
        password,
        "pid=$(cat /var/run/tlsgen-agent/agent.pid 2>/dev/null || pgrep -f '[p]ython.*tlsgen_agent.py' | head -n1); "
        "if [ -n \"$pid\" ] && [ -d \"/proc/$pid/fd\" ]; then ls -1 \"/proc/$pid/fd\" | wc -l; else echo -1; fi",
    ).strip()
    return int(out) if out.lstrip("-").isdigit() else -1


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise TestFailure(msg)


def _assert_clean_vms(
    client_ip: str,
    server_ip: str,
    agent_port: int,
    ssh_user: str,
    ssh_pass: str,
) -> None:
    for role, ip in (("client", client_ip), ("server", server_ip)):
        status, health = _http_json("GET", f"http://{ip}:{agent_port}/health", timeout=10.0)
        _assert(status == 200, f"{role} agent /health returned {status}: {health}")
        _assert(
            health.get("state") == "IDLE",
            f"{role} agent expected IDLE state, got {health.get('state')} (health={health})",
        )
        _assert(
            health.get("engine_pid") is None,
            f"{role} agent still has engine_pid={health.get('engine_pid')}",
        )

        routes_main = _ssh_exec(ip, ssh_user, ssh_pass, "ip -4 route show proto 199").strip()
        routes_local = _ssh_exec(ip, ssh_user, ssh_pass, "ip -4 route show table local proto 199").strip()
        _assert(routes_main == "", f"{role} VM has leftover main proto 199 routes:\n{routes_main}")
        _assert(routes_local == "", f"{role} VM has leftover local proto 199 routes:\n{routes_local}")

        procs = _ssh_exec(ip, ssh_user, ssh_pass, "pgrep -x tlsgen-engine || true").strip()
        _assert(procs == "", f"{role} VM still has running tlsgen-engine PIDs: {procs}")


def _base_config(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "allow_mismatch_negative_test": False,
        "network": {
            "client_interface": "enp6s18",
            "server_interface": "enp6s18",
            "client_cidr": "172.20.0.0/24",
            "server_cidr": "172.21.0.0/24",
            "server_ports": [8443],
            "tuple_distribution": "round_robin",
            "auto_cleanup_routes": True,
        },
        "load": {
            "mode": "cps",
            "worker_threads": 4,
            "target_cps": 0,
            "max_concurrent": 32,
            "ramp_up_sec": 0,
            "stop_condition": {
                "type": "total_connections",
                "duration_sec": 0,
                "total_connections": 100,
                "total_bytes": 0,
            },
            "close_mode": "graceful_fin",
            "payload_direction": "bidirectional",
            "io_chunk_bytes": 4096,
            "requests_per_conn": 1,
            "think_time_ms": 0,
        },
        "tls": {
            "shared": {
                "seclevel": 2,
                "min_version": "TLSv1.3",
                "max_version": "TLSv1.3",
                "cipher_list": (
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
                ),
                "ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
                "groups": "X25519:secp256r1:secp384r1",
                "sigalgs": "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256",
                "client_sigalgs": "",
                "server_cipher_preference": True,
                "alpn": ["h2", "http/1.1"],
                "alpn_enforce": False,
                "resumption": {
                    "mode": "none",
                    "reuse_count": 0,
                    "ticket_lifetime_sec": 300,
                    "num_tickets": 2,
                },
                "mtls_verify": "none",
                "verify_hostname": False,
                "verify_depth": 4,
                "ocsp_stapling": {"server_staple": False, "client_require": False},
                "extended_master_secret": True,
                "encrypt_then_mac": True,
                "middlebox_compat": True,
                "allow_renegotiation": False,
                "key_update_bytes": 0,
                "early_data": False,
                "max_send_fragment": 16384,
                "ssl_conf_cmds": [],
            },
            "client_overrides": None,
            "server_overrides": None,
            "sni": {"mode": "fixed", "value": "tls.lab.local", "list": []},
            "pki": {
                "mode": "auto_ephemeral",
                "key_type": "ECDSA-P256",
                "ca_pem": "",
                "server_cert_pem": "",
                "server_key_pem": "",
                "client_cert_pem": "",
                "client_key_pem": "",
            },
        },
    }


def _ensure_idle(orch_url: str) -> None:
    st, cur = _http_json("GET", f"{orch_url}/api/runs/current")
    _assert(st == 200, f"GET /api/runs/current returned {st}: {cur}")
    if cur.get("state") != "IDLE":
        r_st, r_body = _http_json("POST", f"{orch_url}/api/cluster/reset", {})
        _assert(r_st == 200 and r_body.get("state") == "IDLE", f"Cluster reset failed: {r_st} {r_body}")


def _run_and_wait(
    orch_url: str,
    run_config: dict[str, Any],
    timeout_sec: float = 120.0,
    progress_interval: float = 5.0,
) -> dict[str, Any]:
    _ensure_idle(orch_url)
    st, start_resp = _http_json("POST", f"{orch_url}/api/runs/start", run_config, timeout=60.0)
    _assert(
        st == 200 and start_resp.get("started") is True,
        f"Run '{run_config.get('name')}' failed to start (HTTP {st}): {json.dumps(start_resp, indent=2)}",
    )
    run_id = start_resp["run_id"]

    deadline = time.monotonic() + timeout_sec
    last_log = 0.0
    while time.monotonic() < deadline:
        c_st, cur = _http_json("GET", f"{orch_url}/api/runs/current", timeout=15.0)
        _assert(c_st == 200, f"GET /api/runs/current returned {c_st}: {cur}")
        state = cur.get("state")
        if state == "IDLE":
            e_st, exported = _http_json("GET", f"{orch_url}/api/runs/{run_id}/export?format=json", timeout=30.0)
            _assert(e_st == 200, f"Export JSON for {run_id} failed ({e_st}): {exported}")
            return {
                "run_id": run_id,
                "run": exported,
                "latest_snapshot": cur.get("latest_snapshot") or {},
            }
        if state == "ERROR":
            raise TestFailure(
                f"Run '{run_config.get('name')}' ({run_id}) entered ERROR state: "
                f"{cur.get('last_error')} | snapshot={cur.get('latest_snapshot')}"
            )
        now = time.monotonic()
        if progress_interval > 0 and (now - last_log) >= progress_interval:
            snap = (cur.get("latest_snapshot") or {}).get("combined") or {}
            print(
                f"    [progress] {run_id} state={state} "
                f"ok={snap.get('completed_total', 0)} err={snap.get('failed_total', 0)} "
                f"cps={snap.get('succeeded_cps', 0):.0f} active={snap.get('active_conns', 0)} "
                f"tx_mbps={snap.get('tx_bps', 0)/1e6:.1f} rx_mbps={snap.get('rx_bps', 0)/1e6:.1f}",
                flush=True,
            )
            last_log = now
        time.sleep(0.5)

    # Timed out -> force abort so cluster is left clean
    _http_json("POST", f"{orch_url}/api/runs/abort", {})
    raise TestFailure(f"Run '{run_config.get('name')}' ({run_id}) timed out after {timeout_sec}s.")


def _extract_metrics(result: dict[str, Any]) -> dict[str, Any]:
    run_rec = result.get("run") or {}
    snap = result.get("latest_snapshot") or {}
    combined = run_rec.get("summary") or snap.get("combined") or {}
    if not combined and run_rec.get("timeseries"):
        combined = run_rec["timeseries"][-1].get("combined") or {}
    c_stats = (snap.get("client") or {}).get("stats") or {}
    if not c_stats and run_rec.get("timeseries"):
        c_stats = (run_rec["timeseries"][-1].get("client") or {}).get("stats") or {}
    return {
        "combined": combined,
        "client_stats": c_stats,
        "status": run_rec.get("status"),
        "timeseries": run_rec.get("timeseries") or [],
    }


def _read_sse_snapshots(orch_url: str, min_events: int = 2, timeout: float = 20.0) -> list[dict[str, Any]]:
    parsed = urllib.parse.urlparse(orch_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    events: list[dict[str, Any]] = []
    try:
        conn.request("GET", "/api/runs/current/stream", headers={"Accept": "text/event-stream"})
        resp = conn.getresponse()
        _assert(resp.status == 200, f"SSE stream returned HTTP {resp.status}")

        event_name = "message"
        data_lines: list[str] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(events) < min_events:
            raw_line = resp.fp.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    raw_data = "\n".join(data_lines)
                    try:
                        payload = json.loads(raw_data)
                    except json.JSONDecodeError:
                        payload = None
                    if event_name == "telemetry" and isinstance(payload, dict):
                        if payload.get("state") == "RUNNING" and payload.get("combined"):
                            events.append(payload)
                    event_name = "message"
                    data_lines = []
            elif line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].strip())
    finally:
        conn.close()
    return events


def run_test_1(ctx: dict[str, Any]) -> None:
    print("\n=== Test 1: Discovery & Safety Guards ===", flush=True)
    orch = ctx["orch_url"]

    st, cluster = _http_json("GET", f"{orch}/api/cluster/status")
    _assert(st == 200, f"GET /api/cluster/status failed ({st}): {cluster}")
    _assert(cluster.get("client", {}).get("reachable") is True, f"Client VM unreachable: {cluster.get('client')}")
    _assert(cluster.get("server", {}).get("reachable") is True, f"Server VM unreachable: {cluster.get('server')}")
    _assert(cluster.get("state") == "IDLE", f"Cluster state expected IDLE, got {cluster.get('state')}")

    caps = cluster.get("capabilities") or {}
    _assert(bool(caps.get("protocols")), f"Missing capabilities.protocols: {caps}")
    _assert(bool(caps.get("tls12_ciphers")), "Missing capabilities.tls12_ciphers")
    _assert(bool(caps.get("tls13_ciphersuites")), "Missing capabilities.tls13_ciphersuites")

    c_ifaces = {i["name"]: i for i in (cluster["client"].get("interfaces") or {}).get("interfaces", [])}
    s_ifaces = {i["name"]: i for i in (cluster["server"].get("interfaces") or {}).get("interfaces", [])}
    _assert(
        c_ifaces.get("enp6s18", {}).get("operstate", "").upper() == "UP",
        f"Client enp6s18 not UP: {c_ifaces.get('enp6s18')}",
    )
    _assert(
        s_ifaces.get("enp6s18", {}).get("operstate", "").upper() == "UP",
        f"Server enp6s18 not UP: {s_ifaces.get('enp6s18')}",
    )
    print("  [ok] Cluster discovery & capabilities intersection verified.")

    # eth0 -> enp6s18 smart resolution
    cfg_eth0 = _base_config("Test1-eth0-resolution")
    cfg_eth0["network"]["client_interface"] = "eth0"
    cfg_eth0["network"]["server_interface"] = "eth0"
    v_st, v_res = _http_json("POST", f"{orch}/api/runs/validate", cfg_eth0)
    _assert(v_st == 200 and v_res.get("valid") is True, f"eth0 validation failed: {v_res}")
    c_res_name = (v_res["interface_resolution"]["client"] or {}).get("resolved_interface") or (
        v_res["interface_resolution"]["client"] or {}
    ).get("resolved")
    s_res_name = (v_res["interface_resolution"]["server"] or {}).get("resolved_interface") or (
        v_res["interface_resolution"]["server"] or {}
    ).get("resolved")
    _assert(c_res_name == "enp6s18", f"Client eth0 resolved to {c_res_name!r}, expected 'enp6s18'")
    _assert(s_res_name == "enp6s18", f"Server eth0 resolved to {s_res_name!r}, expected 'enp6s18'")
    print("  [ok] eth0 -> enp6s18 smart resolution verified on both VMs.")

    # Negative validation cases
    def expect_rejected(label: str, mutator: Any) -> None:
        bad = _base_config(f"Test1-Neg-{label}")
        mutator(bad)
        r_st, r_body = _http_json("POST", f"{orch}/api/runs/validate", bad)
        _assert(
            r_st == 200 and r_body.get("valid") is False and len(r_body.get("errors") or []) > 0,
            f"Expected validation rejection for '{label}', got status={r_st} body={r_body}",
        )
        print(f"  [ok] Rejected ({label}): {r_body['errors'][0]}")

    expect_rejected("DOWN NIC enp6s19", lambda c: c["network"].update({"client_interface": "enp6s19"}))

    # Also check POST /api/runs/start returns HTTP 400 on DOWN NIC
    bad_start = _base_config("Test1-Neg-Start-DOWN")
    bad_start["network"]["client_interface"] = "enp6s19"
    s_st, s_body = _http_json("POST", f"{orch}/api/runs/start", bad_start)
    _assert(s_st == 400 and s_body.get("started") is False, f"Expected HTTP 400 start rejection, got {s_st} {s_body}")

    expect_rejected("Reserved port 8080", lambda c: c["network"].update({"server_ports": [8080]}))
    expect_rejected("Reserved port 30050", lambda c: c["network"].update({"server_ports": [30050]}))
    expect_rejected("Client mgmt subnet 10.204.138.0/24", lambda c: c["network"].update({"client_cidr": "10.204.138.0/24"}))
    expect_rejected("Server mgmt subnet 10.204.138.0/24", lambda c: c["network"].update({"server_cidr": "10.204.138.0/24"}))

    def set_seclevel2_tls10(c: dict[str, Any]) -> None:
        c["tls"]["shared"]["seclevel"] = 2
        c["tls"]["shared"]["min_version"] = "TLSv1"
        c["tls"]["shared"]["max_version"] = "TLSv1.2"

    expect_rejected("@SECLEVEL=2 with TLSv1", set_seclevel2_tls10)

    def set_ecdsa_krsa_mismatch(c: dict[str, Any]) -> None:
        c["tls"]["pki"]["key_type"] = "ECDSA-P256"
        c["tls"]["shared"]["min_version"] = "TLSv1.2"
        c["tls"]["shared"]["max_version"] = "TLSv1.2"
        c["tls"]["shared"]["cipher_list"] = "AES256-GCM-SHA384:AES128-GCM-SHA256"

    expect_rejected("ECDSA cert with kRSA-only cipherlist", set_ecdsa_krsa_mismatch)


def run_test_2(ctx: dict[str, Any]) -> None:
    print("\n=== Test 2: TLS Options & Cipher Matrix over enp6s18 ===", flush=True)
    orch = ctx["orch_url"]

    # 2a-1: TLS 1.3 + AES-256-GCM + ALPN h2 + SNI + mTLS required + OCSP stapling
    cfg_13_full = _base_config("Test2a-1-TLS13-mTLS-ALPN-SNI-OCSP")
    cfg_13_full["load"]["stop_condition"]["total_connections"] = 100
    cfg_13_full["tls"]["shared"].update(
        {
            "min_version": "TLSv1.3",
            "max_version": "TLSv1.3",
            "ciphersuites": "TLS_AES_256_GCM_SHA384",
            "alpn": ["h2"],
            "alpn_enforce": True,
            "mtls_verify": "required",
            "verify_hostname": True,
            "ocsp_stapling": {"server_staple": True, "client_require": True},
        }
    )
    res_13a = _run_and_wait(orch, cfg_13_full, timeout_sec=60.0)
    m_13a = _extract_metrics(res_13a)
    comb = m_13a["combined"]
    _assert(m_13a["status"] == "COMPLETED", f"2a-1 status={m_13a['status']}")
    _assert(comb.get("completed_total", 0) >= 100, f"2a-1 completed_total={comb.get('completed_total')}")
    _assert(comb.get("failed_total", 0) == 0, f"2a-1 failed_total={comb.get('failed_total')} errors={comb.get('errors')}")
    bd = comb.get("tls_breakdown") or {}
    _assert((bd.get("by_tls_version") or {}).get("TLSv1.3", 0) >= 100, f"2a-1 by_tls_version={bd.get('by_tls_version')}")
    _assert((bd.get("by_alpn") or {}).get("h2", 0) >= 100, f"2a-1 by_alpn={bd.get('by_alpn')}")
    _assert(
        (bd.get("by_cipher") or {}).get("TLS_AES_256_GCM_SHA384", 0) >= 100,
        f"2a-1 by_cipher={bd.get('by_cipher')}",
    )
    print(f"  [ok] 2a-1 TLS 1.3 (AES-256-GCM + ALPN h2 + SNI + mTLS + OCSP): ok={comb['completed_total']}")

    # 2a-2: TLS 1.3 second ciphersuite (TLS_CHACHA20_POLY1305_SHA256)
    cfg_13_chacha = _base_config("Test2a-2-TLS13-ChaCha20")
    cfg_13_chacha["load"]["stop_condition"]["total_connections"] = 50
    cfg_13_chacha["tls"]["shared"]["ciphersuites"] = "TLS_CHACHA20_POLY1305_SHA256"
    res_13b = _run_and_wait(orch, cfg_13_chacha, timeout_sec=60.0)
    m_13b = _extract_metrics(res_13b)
    _assert(m_13b["combined"].get("completed_total", 0) >= 50, f"2a-2 completed={m_13b['combined']}")
    _assert(m_13b["combined"].get("failed_total", 0) == 0, f"2a-2 failed={m_13b['combined']}")
    _assert(
        ((m_13b["combined"].get("tls_breakdown") or {}).get("by_cipher") or {}).get("TLS_CHACHA20_POLY1305_SHA256", 0)
        >= 50,
        f"2a-2 by_cipher={m_13b['combined'].get('tls_breakdown')}",
    )
    print(f"  [ok] 2a-2 TLS 1.3 (ChaCha20-Poly1305): ok={m_13b['combined']['completed_total']}")

    # 2b-1: TLS 1.2 ECDSA + Session Ticket Resumption
    cfg_12_ecdsa = _base_config("Test2b-1-TLS12-ECDSA-Resumption")
    cfg_12_ecdsa["load"]["worker_threads"] = 2
    cfg_12_ecdsa["load"]["max_concurrent"] = 8
    cfg_12_ecdsa["load"]["stop_condition"]["total_connections"] = 200
    cfg_12_ecdsa["tls"]["shared"].update(
        {
            "min_version": "TLSv1.2",
            "max_version": "TLSv1.2",
            "cipher_list": "ECDHE-ECDSA-AES128-GCM-SHA256",
            "resumption": {"mode": "tickets", "reuse_count": 4, "ticket_lifetime_sec": 300, "num_tickets": 2},
        }
    )
    res_12a = _run_and_wait(orch, cfg_12_ecdsa, timeout_sec=60.0)
    m_12a = _extract_metrics(res_12a)
    comb_12a = m_12a["combined"]
    resumed = int(m_12a["client_stats"].get("resumed_sessions", comb_12a.get("resumed_total", 0)) or 0)
    _assert(comb_12a.get("completed_total", 0) >= 200, f"2b-1 completed={comb_12a}")
    _assert(comb_12a.get("failed_total", 0) == 0, f"2b-1 failed={comb_12a}")
    _assert(resumed > 0, f"2b-1 expected resumed_sessions > 0, got {resumed} (summary={comb_12a})")
    _assert(
        ((comb_12a.get("tls_breakdown") or {}).get("by_cipher") or {}).get("ECDHE-ECDSA-AES128-GCM-SHA256", 0) >= 200,
        f"2b-1 by_cipher={comb_12a.get('tls_breakdown')}",
    )
    print(f"  [ok] 2b-1 TLS 1.2 ECDSA + Tickets: ok={comb_12a['completed_total']}, resumed_sessions={resumed}")

    # 2b-2: TLS 1.2 RSA
    cfg_12_rsa = _base_config("Test2b-2-TLS12-RSA")
    cfg_12_rsa["load"]["worker_threads"] = 2
    cfg_12_rsa["load"]["max_concurrent"] = 16
    cfg_12_rsa["load"]["stop_condition"]["total_connections"] = 100
    cfg_12_rsa["tls"]["pki"]["key_type"] = "RSA-2048"
    cfg_12_rsa["tls"]["shared"].update(
        {
            "min_version": "TLSv1.2",
            "max_version": "TLSv1.2",
            "cipher_list": "ECDHE-RSA-AES128-GCM-SHA256",
        }
    )
    res_12b = _run_and_wait(orch, cfg_12_rsa, timeout_sec=60.0)
    m_12b = _extract_metrics(res_12b)
    _assert(m_12b["combined"].get("completed_total", 0) >= 100, f"2b-2 completed={m_12b['combined']}")
    _assert(m_12b["combined"].get("failed_total", 0) == 0, f"2b-2 failed={m_12b['combined']}")
    _assert(
        ((m_12b["combined"].get("tls_breakdown") or {}).get("by_cipher") or {}).get("ECDHE-RSA-AES128-GCM-SHA256", 0)
        >= 100,
        f"2b-2 by_cipher={m_12b['combined'].get('tls_breakdown')}",
    )
    print(f"  [ok] 2b-2 TLS 1.2 RSA: ok={m_12b['combined']['completed_total']}")

    # 2c: Legacy TLS 1.0 and TLS 1.1 with @SECLEVEL=0
    for ver_label in ("TLSv1", "TLSv1.1"):
        cfg_leg = _base_config(f"Test2c-Legacy-{ver_label}")
        cfg_leg["load"]["worker_threads"] = 2
        cfg_leg["load"]["max_concurrent"] = 10
        cfg_leg["load"]["stop_condition"]["total_connections"] = 50
        cfg_leg["tls"]["pki"]["key_type"] = "RSA-2048"
        cfg_leg["tls"]["shared"].update(
            {
                "seclevel": 0,
                "min_version": ver_label,
                "max_version": ver_label,
                "cipher_list": "ALL:@SECLEVEL=0",
            }
        )
        res_leg = _run_and_wait(orch, cfg_leg, timeout_sec=60.0)
        m_leg = _extract_metrics(res_leg)
        c_leg = m_leg["combined"]
        _assert(c_leg.get("completed_total", 0) >= 50, f"2c {ver_label} completed={c_leg}")
        _assert(c_leg.get("failed_total", 0) == 0, f"2c {ver_label} failed={c_leg}")
        _assert(
            ((c_leg.get("tls_breakdown") or {}).get("by_tls_version") or {}).get(ver_label, 0) >= 50,
            f"2c {ver_label} by_tls_version={c_leg.get('tls_breakdown')}",
        )
        print(f"  [ok] 2c Legacy {ver_label} @SECLEVEL=0: ok={c_leg['completed_total']}")

    # 2d: Negative Test Mode (allow_mismatch_negative_test=True)
    cfg_neg = _base_config("Test2d-Negative-Mismatch")
    cfg_neg["allow_mismatch_negative_test"] = True
    cfg_neg["load"]["worker_threads"] = 2
    cfg_neg["load"]["max_concurrent"] = 10
    cfg_neg["load"]["stop_condition"]["total_connections"] = 50
    cfg_neg["tls"]["client_overrides"] = {"min_version": "TLSv1.2", "max_version": "TLSv1.2"}
    cfg_neg["tls"]["server_overrides"] = {"min_version": "TLSv1.3", "max_version": "TLSv1.3"}
    res_neg = _run_and_wait(orch, cfg_neg, timeout_sec=60.0)
    m_neg = _extract_metrics(res_neg)
    c_neg = m_neg["combined"]
    err_total = int(m_neg["client_stats"].get("tls_handshakes_err", c_neg.get("failed_total", 0)) or 0)
    cats = (c_neg.get("errors") or {}).get("by_category") or {}
    _assert(err_total > 0, f"2d expected tls_handshakes_err > 0, got {err_total} (summary={c_neg})")
    _assert(c_neg.get("completed_total", 0) == 0, f"2d expected 0 successful handshakes, got {c_neg.get('completed_total')}")
    _assert(sum(int(v or 0) for v in cats.values()) > 0, f"2d expected categorized error counts, got {cats}")
    print(f"  [ok] 2d Negative Test Mode: tls_handshakes_err={err_total}, categories={ {k:v for k,v in cats.items() if v} }")


def run_test_3(ctx: dict[str, Any]) -> None:
    n_conns = int(ctx["scale_connections"])
    print(f"\n=== Test 3: {n_conns:,} Unique Connections & Multi-IP Scale over enp6s18 ===", flush=True)
    orch = ctx["orch_url"]
    c_ip, s_ip = ctx["client_vm"], ctx["server_vm"]
    ssh_user, ssh_pass = ctx["ssh_user"], ctx["ssh_pass"]

    fd_c_before = _get_agent_fd_count(c_ip, ssh_user, ssh_pass)
    fd_s_before = _get_agent_fd_count(s_ip, ssh_user, ssh_pass)

    cfg_scale = _base_config(f"Test3-Scale-{n_conns}")
    cfg_scale["network"].update(
        {
            "client_interface": "enp6s18",
            "server_interface": "enp6s18",
            "client_cidr": "172.20.0.0/16",
            "server_cidr": "172.21.0.0/20",
            "server_ports": [8443],
            "tuple_distribution": "round_robin",
        }
    )
    cfg_scale["load"].update(
        {
            "mode": "cps",
            "worker_threads": 12,
            "target_cps": 0,
            "max_concurrent": 4000,
            "ramp_up_sec": 0,
            "close_mode": "fast_rst",
            "stop_condition": {
                "type": "total_connections",
                "duration_sec": 0,
                "total_connections": n_conns,
                "total_bytes": 0,
            },
        }
    )

    t0 = time.monotonic()
    res = _run_and_wait(orch, cfg_scale, timeout_sec=600.0, progress_interval=5.0)
    elapsed = time.monotonic() - t0
    m = _extract_metrics(res)
    comb = m["combined"]
    c_stats = m["client_stats"]

    hs_ok = int(c_stats.get("tls_handshakes_ok", comb.get("completed_total", 0)) or 0)
    unique_tuples = int(c_stats.get("unique_4tuples", comb.get("unique_4tuples", 0)) or 0)
    _assert(m["status"] == "COMPLETED", f"Test 3 unexpected run status: {m['status']}")
    _assert(hs_ok >= n_conns, f"Test 3 tls_handshakes_ok={hs_ok} < {n_conns}")
    _assert(unique_tuples >= n_conns, f"Test 3 unique_4tuples={unique_tuples} < {n_conns}")

    _assert_clean_vms(c_ip, s_ip, ctx["agent_port"], ssh_user, ssh_pass)

    fd_c_after = _get_agent_fd_count(c_ip, ssh_user, ssh_pass)
    fd_s_after = _get_agent_fd_count(s_ip, ssh_user, ssh_pass)
    if fd_c_before > 0 and fd_c_after > 0:
        _assert(fd_c_after - fd_c_before <= 10, f"Client agent FD leak suspected: {fd_c_before} -> {fd_c_after}")
    if fd_s_before > 0 and fd_s_after > 0:
        _assert(fd_s_after - fd_s_before <= 10, f"Server agent FD leak suspected: {fd_s_before} -> {fd_s_after}")

    avg_cps = hs_ok / elapsed if elapsed > 0 else 0.0
    print(
        f"  [ok] Scale run completed in {elapsed:.1f}s ({avg_cps:,.0f} conn/s): "
        f"tls_handshakes_ok={hs_ok:,}, unique_4tuples={unique_tuples:,}, "
        f"errors={comb.get('failed_total', 0)}, FDs client={fd_c_before}->{fd_c_after} server={fd_s_before}->{fd_s_after}"
    )


def run_test_4(ctx: dict[str, Any]) -> str:
    print("\n=== Test 4: High Bulk Bidirectional Throughput over enp6s18 ===", flush=True)
    orch = ctx["orch_url"]

    cfg_bulk = _base_config("Test4-Bulk-Bidirectional-5s")
    cfg_bulk["load"].update(
        {
            "mode": "bulk",
            "worker_threads": 12,
            "target_cps": 0,
            "max_concurrent": 128,
            "ramp_up_sec": 0,
            "close_mode": "graceful_fin",
            "payload_direction": "bidirectional",
            "io_chunk_bytes": 65536,
            "stop_condition": {
                "type": "duration",
                "duration_sec": 5,
                "total_connections": 0,
                "total_bytes": 0,
            },
        }
    )

    res = _run_and_wait(orch, cfg_bulk, timeout_sec=60.0, progress_interval=2.0)
    m = _extract_metrics(res)
    comb = m["combined"]
    bytes_tx = int(comb.get("bytes_tx", 0) or 0)
    bytes_rx = int(comb.get("bytes_rx", 0) or 0)

    _assert(m["status"] == "COMPLETED", f"Test 4 unexpected status: {m['status']}")
    _assert(comb.get("completed_total", 0) > 0, f"Test 4 no completed TLS handshakes: {comb}")
    _assert(comb.get("failed_total", 0) == 0, f"Test 4 failed_total={comb.get('failed_total')}")
    _assert(bytes_tx > 0 and bytes_rx > 0, f"Test 4 expected TX and RX > 0, got tx={bytes_tx} rx={bytes_rx}")

    peak_tx_bps = max((float((s.get("combined") or {}).get("tx_bps", 0.0) or 0.0) for s in m["timeseries"]), default=0.0)
    peak_rx_bps = max((float((s.get("combined") or {}).get("rx_bps", 0.0) or 0.0) for s in m["timeseries"]), default=0.0)
    avg_tx_mbps = (bytes_tx * 8.0) / (5.0 * 1e6)
    avg_rx_mbps = (bytes_rx * 8.0) / (5.0 * 1e6)
    total_gbps = ((bytes_tx + bytes_rx) * 8.0) / (5.0 * 1e9)
    print(
        f"  [ok] Bulk 5s throughput: TX={avg_tx_mbps:.1f} Mbps (peak {peak_tx_bps/1e6:.1f} Mbps), "
        f"RX={avg_rx_mbps:.1f} Mbps (peak {peak_rx_bps/1e6:.1f} Mbps), "
        f"Combined={total_gbps:.3f} Gbps"
    )
    return res["run_id"]


def run_test_5(ctx: dict[str, Any]) -> None:
    print("\n=== Test 5: SSE Stream, Export & Forced Abort Cleanup ===", flush=True)
    orch = ctx["orch_url"]
    c_ip, s_ip = ctx["client_vm"], ctx["server_vm"]
    ssh_user, ssh_pass = ctx["ssh_user"], ctx["ssh_pass"]

    _ensure_idle(orch)
    cfg_abort = _base_config("Test5-SSE-And-Abort")
    cfg_abort["load"].update(
        {
            "mode": "bulk",
            "worker_threads": 4,
            "max_concurrent": 32,
            "io_chunk_bytes": 16384,
            "stop_condition": {
                "type": "duration",
                "duration_sec": 30,
                "total_connections": 0,
                "total_bytes": 0,
            },
        }
    )

    st, start_resp = _http_json("POST", f"{orch}/api/runs/start", cfg_abort, timeout=30.0)
    _assert(st == 200 and start_resp.get("started") is True, f"Test 5 failed to start: {st} {start_resp}")
    run_id = start_resp["run_id"]

    # Collect >= 2 live SSE telemetry snapshots while RUNNING
    sse_events = _read_sse_snapshots(orch, min_events=2, timeout=20.0)
    _assert(len(sse_events) >= 2, f"Expected >= 2 live SSE telemetry events, got {len(sse_events)}")
    print(f"  [ok] SSE stream delivered {len(sse_events)} live RUNNING telemetry snapshots for {run_id}.")

    # Forced Abort
    a_st, a_body = _http_json("POST", f"{orch}/api/runs/abort", {}, timeout=20.0)
    _assert(a_st == 200 and a_body.get("aborted") is True, f"POST /api/runs/abort failed ({a_st}): {a_body}")
    _assert(a_body.get("state") == "IDLE", f"Expected state=IDLE after abort, got {a_body}")
    _assert_clean_vms(c_ip, s_ip, ctx["agent_port"], ssh_user, ssh_pass)
    print("  [ok] Forced abort cleanly stopped both VMs and removed all proto 199 routes.")

    # Export JSON & CSV
    j_st, j_raw, _ = _http_raw("GET", f"{orch}/api/runs/{run_id}/export?format=json", timeout=20.0)
    _assert(j_st == 200, f"JSON export failed ({j_st}): {j_raw[:200]}")
    j_obj = json.loads(j_raw)
    _assert(j_obj.get("run_id") == run_id and j_obj.get("status") == "ABORTED", f"Unexpected JSON export: {j_obj.keys()}")

    c_st, c_raw, _ = _http_raw("GET", f"{orch}/api/runs/{run_id}/export?format=csv", timeout=20.0)
    _assert(c_st == 200, f"CSV export failed ({c_st}): {c_raw[:200]}")
    rows = list(csv.reader(io.StringIO(c_raw)))
    _assert(len(rows) >= 2, f"Expected CSV header + >=1 row, got {len(rows)} rows")
    print(f"  [ok] JSON and CSV exports succeeded ({len(rows) - 1} CSV timeseries rows).")

    # Verify reserved listening ports on both VMs were completely undisturbed
    after_client_ports = _get_reserved_listeners(c_ip, ssh_user, ssh_pass)
    after_server_ports = _get_reserved_listeners(s_ip, ssh_user, ssh_pass)
    _assert(
        after_client_ports == ctx["baseline_client_ports"],
        f"Client VM reserved ports changed! before={sorted(ctx['baseline_client_ports'])} after={sorted(after_client_ports)}",
    )
    _assert(
        after_server_ports == ctx["baseline_server_ports"],
        f"Server VM reserved ports changed! before={sorted(ctx['baseline_server_ports'])} after={sorted(after_server_ports)}",
    )
    print(
        f"  [ok] Reserved VM listening ports undisturbed "
        f"(client={len(after_client_ports)} listeners, server={len(after_server_ports)} listeners)."
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Automated Two-VM E2E Acceptance Suite for TLS Traffic Generator"
    )
    parser.add_argument("--orchestrator", default="http://127.0.0.1:9100", help="Orchestrator base URL")
    parser.add_argument("--client-vm", default="10.204.138.16", help="Client VM IP")
    parser.add_argument("--server-vm", default="10.204.138.54", help="Server VM IP")
    parser.add_argument("--agent-port", type=int, default=9101, help="VM agent HTTP port")
    parser.add_argument("--ssh-user", default="root", help="SSH username for VM verification")
    parser.add_argument("--ssh-pass", default=os.environ.get("SSHPASS", "pass"), help="SSH password (default: $SSHPASS or 'pass')")
    parser.add_argument("--scale-connections", type=int, default=1000000, help="Connection count for Test 3 (default: 1000000)")
    parser.add_argument("--tests", default="1,2,3,4,5", help="Comma-separated test IDs to run (default: 1,2,3,4,5)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    selected = {int(t.strip()) for t in args.tests.split(",") if t.strip()}

    print(f"[e2e] Orchestrator : {args.orchestrator}")
    print(f"[e2e] Client VM    : {args.client_vm}:{args.agent_port}")
    print(f"[e2e] Server VM    : {args.server_vm}:{args.agent_port}")
    print(f"[e2e] Tests        : {sorted(selected)}")

    baseline_client_ports = _get_reserved_listeners(args.client_vm, args.ssh_user, args.ssh_pass)
    baseline_server_ports = _get_reserved_listeners(args.server_vm, args.ssh_user, args.ssh_pass)
    print(
        f"[e2e] Baseline reserved listeners: client={sorted(baseline_client_ports)}, "
        f"server={sorted(baseline_server_ports)}"
    )

    ctx: dict[str, Any] = {
        "orch_url": args.orchestrator.rstrip("/"),
        "client_vm": args.client_vm,
        "server_vm": args.server_vm,
        "agent_port": args.agent_port,
        "ssh_user": args.ssh_user,
        "ssh_pass": args.ssh_pass,
        "scale_connections": args.scale_connections,
        "baseline_client_ports": baseline_client_ports,
        "baseline_server_ports": baseline_server_ports,
    }

    _ensure_idle(ctx["orch_url"])
    _assert_clean_vms(args.client_vm, args.server_vm, args.agent_port, args.ssh_user, args.ssh_pass)

    runners = {
        1: run_test_1,
        2: run_test_2,
        3: run_test_3,
        4: run_test_4,
        5: run_test_5,
    }

    for tid in sorted(selected):
        if tid not in runners:
            print(f"[e2e] Unknown test ID: {tid}", file=sys.stderr)
            return 2
        runners[tid](ctx)

    print("\n[e2e] ALL SELECTED ACCEPTANCE TESTS PASSED.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except TestFailure as exc:
        print(f"\n[e2e] ASSERTION FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"\n[e2e] UNEXPECTED ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
