"""Comprehensive unit & integration tests for VM Agent (agent/) and Orchestrator (orchestrator/)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.net_manager import CmdResult, NetConfigError, NetworkManager  # noqa: E402
from agent.sys_monitor import SystemMonitor  # noqa: E402
from agent.tlsgen_agent import AgentService, _write_secret_file, create_server  # noqa: E402
from orchestrator.app import RunState, create_app  # noqa: E402
from orchestrator.exporter import (  # noqa: E402
    RunExporter,
    default_run_config,
    normalize_imported_bundle,
)
from orchestrator.validator import (  # noqa: E402
    compute_capability_intersection,
    estimate_scale_and_ram,
    generate_ephemeral_pki,
    validate_multi_profile_conflicts,
    validate_structural,
)

SAMPLE_IP_ADDR = [
    {
        "ifindex": 1,
        "ifname": "lo",
        "operstate": "UNKNOWN",
        "flags": ["LOOPBACK", "UP"],
        "mtu": 65536,
        "link_type": "loopback",
        "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
    },
    {
        "ifindex": 2,
        "ifname": "enp6s18",
        "operstate": "UP",
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "mtu": 1500,
        "link_type": "ether",
        "addr_info": [{"family": "inet", "local": "10.204.138.16", "prefixlen": 21}],
    },
    {
        "ifindex": 3,
        "ifname": "enp6s19",
        "operstate": "DOWN",
        "flags": ["BROADCAST", "MULTICAST"],
        "mtu": 1500,
        "link_type": "ether",
        "addr_info": [],
    },
    {
        "ifindex": 4,
        "ifname": "docker0",
        "operstate": "UP",
        "flags": ["BROADCAST", "MULTICAST", "UP"],
        "mtu": 1500,
        "link_type": "ether",
        "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}],
    },
]

SAMPLE_IP_ROUTE_DEFAULT = [
    {"dst": "default", "gateway": "10.204.136.1", "dev": "enp6s18", "protocol": "dhcp"}
]


class MockIpRunner:
    def __init__(
        self,
        main_routes: list[dict[str, Any]] | None = None,
        local_routes: list[dict[str, Any]] | None = None,
        fail_on_peer: bool = False,
    ) -> None:
        self.commands: list[list[str]] = []
        self.main_routes = main_routes or []
        self.local_routes = local_routes or []
        self.fail_on_peer = fail_on_peer

    def __call__(self, cmd: list[str]) -> CmdResult:
        self.commands.append(cmd)
        if cmd[:3] == ["ip", "-j", "addr"]:
            return CmdResult(0, json.dumps(SAMPLE_IP_ADDR))
        if cmd[:4] == ["ip", "-j", "route", "show"]:
            if "default" in cmd:
                return CmdResult(0, json.dumps(SAMPLE_IP_ROUTE_DEFAULT))
            if "table" in cmd and "local" in cmd:
                return CmdResult(0, json.dumps(self.local_routes))
            if "table" in cmd and "main" in cmd:
                return CmdResult(0, json.dumps(self.main_routes))
        if cmd[:3] == ["ip", "route", "replace"]:
            if self.fail_on_peer and "via" in cmd:
                return CmdResult(2, "", "RTNETLINK answers: Network is unreachable")
            if "local" in cmd:
                dst = cmd[4]
                dev = cmd[cmd.index("dev") + 1] if "dev" in cmd else "enp6s18"
                self.local_routes = [r for r in self.local_routes if r.get("dst") != dst]
                self.local_routes.append({"dst": dst, "dev": dev, "protocol": "199", "type": "local"})
            else:
                dst = cmd[3]
                via = cmd[cmd.index("via") + 1] if "via" in cmd else ""
                dev = cmd[cmd.index("dev") + 1] if "dev" in cmd else "enp6s18"
                self.main_routes = [r for r in self.main_routes if r.get("dst") != dst]
                self.main_routes.append({"dst": dst, "via": via, "dev": dev, "protocol": "199", "type": "unicast"})
            return CmdResult(0, "")
        if cmd[:3] == ["ip", "route", "del"]:
            if "local" in cmd:
                self.local_routes = [r for r in self.local_routes if r.get("protocol") != "199"]
            else:
                self.main_routes = [r for r in self.main_routes if r.get("protocol") != "199"]
            return CmdResult(0, "")
        if cmd[0] == "sysctl":
            return CmdResult(0, "net.ipv4.ip_nonlocal_bind = 1\n")
        return CmdResult(1, "", f"unexpected cmd: {cmd}")


# ---------------------------------------------------------------------------
# WP3: net_manager.py tests
# ---------------------------------------------------------------------------


def test_net_manager_eth0_smart_mapping_and_down_rejection(tmp_path: Path) -> None:
    runner = MockIpRunner()
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / "routes.json")
    info = nm.discover_interfaces()
    assert info["default_data_interface"] == "enp6s18"

    for req in ("eth0", "", "auto"):
        res = nm.resolve_interface(req, info)
        assert res["resolved_interface"] == "enp6s18"
        assert res["auto_mapped"] is True

    direct = nm.resolve_interface("enp6s18", info)
    assert direct["resolved_interface"] == "enp6s18"
    assert direct["auto_mapped"] is False

    with pytest.raises(NetConfigError, match="DOWN"):
        nm.resolve_interface("enp6s19", info)

    with pytest.raises(NetConfigError, match="does not exist"):
        nm.resolve_interface("ut-000", info)


def test_net_manager_protected_subnets_and_reserved_ports(tmp_path: Path) -> None:
    nm = NetworkManager(cmd_runner=MockIpRunner(), routes_file=tmp_path / "routes.json")
    info = nm.discover_interfaces()

    # Overlaps management subnet 10.204.138.0/21
    errs = nm.validate_cidrs("10.204.138.0/24", "172.21.0.0/20", info)
    assert any("10.204.136.0/21" in e or "10.204.138" in e for e in errs)

    # Overlaps docker0 172.17.0.0/16
    errs = nm.validate_cidrs("172.17.5.0/24", "172.21.0.0/20", info)
    assert any("docker0" in e for e in errs)

    # Loopback / link-local / multicast
    for bad_cidr in ("127.0.1.0/24", "169.254.10.0/24", "224.0.0.0/24"):
        errs = nm.validate_cidrs(bad_cidr, "172.21.0.0/20", info)
        assert errs, f"Expected overlap error for {bad_cidr}"

    # Local and peer overlap
    errs = nm.validate_cidrs("172.20.0.0/16", "172.20.10.0/24", info)
    assert any("overlaps peer CIDR" in e for e in errs)

    # Clean disjoint virtual pools pass
    assert nm.validate_cidrs("172.20.0.0/16", "172.21.0.0/20", info) == []

    # Reserved ports & active listening sockets
    for reserved in (2001, 2002, 8000, 8001, 8002, 8080, 30000, 30050, 31099):
        port_errs = nm.validate_ports([reserved], [])
        assert port_errs, f"Port {reserved} must be blocked"

    bound_errs = nm.validate_ports([8443], [{"proto": "tcp", "local_ip": "0.0.0.0", "port": 8443}])
    assert any("already bound" in e for e in bound_errs)

    assert nm.validate_ports([443, 8443], [{"proto": "tcp", "local_ip": "0.0.0.0", "port": 22}]) == []


def test_net_manager_setup_rollback_and_proto199_reaper(tmp_path: Path) -> None:
    routes_file = tmp_path / "routes.json"
    runner = MockIpRunner(
        main_routes=[
            {"dst": "172.21.0.0/20", "via": "10.204.138.54", "dev": "enp6s18", "protocol": "199", "type": "unicast"},
            # Non-199 route must NEVER be deleted even if returned
            {"dst": "10.204.136.0/21", "dev": "enp6s18", "protocol": "kernel", "type": "unicast"},
        ],
        local_routes=[
            {"dst": "172.20.0.0/16", "dev": "enp6s18", "protocol": "199", "type": "local"},
        ],
    )
    nm = NetworkManager(cmd_runner=runner, routes_file=routes_file)
    setup_res = nm.setup_routes("eth0", "172.20.0.0/16", "172.21.0.0/20", "10.204.138.54")
    assert setup_res["resolved_interface"] == "enp6s18"
    assert setup_res["auto_mapped"] is True
    assert routes_file.exists()

    reap_res = nm.reap_orphaned_routes()
    assert len(reap_res["removed_routes"]) == 2
    del_cmds = [c for c in runner.commands if c[:3] == ["ip", "route", "del"]]
    assert len(del_cmds) == 2
    assert all("199" in c for c in del_cmds)
    assert not any("10.204.136.0/21" in " ".join(c) for c in del_cmds)
    assert not routes_file.exists()

    # Rollback on peer route failure
    fail_runner = MockIpRunner(fail_on_peer=True)
    nm_fail = NetworkManager(cmd_runner=fail_runner, routes_file=routes_file)
    with pytest.raises(NetConfigError, match="Failed to install peer route"):
        nm_fail.setup_routes("eth0", "172.20.0.0/16", "172.21.0.0/20", "10.204.138.54")
    assert any(c[:3] == ["ip", "route", "del"] for c in fail_runner.commands)


# ---------------------------------------------------------------------------
# WP3: sys_monitor.py tests
# ---------------------------------------------------------------------------


def test_sys_monitor_proc_parsing_and_listening_ports(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    (proc / "sys" / "net" / "netfilter").mkdir(parents=True)
    (proc / "sys" / "net" / "ipv4").mkdir(parents=True)
    (proc / "sys" / "net" / "core").mkdir(parents=True)
    (proc / "net").mkdir(parents=True)
    (proc / "1234" / "fd").mkdir(parents=True)

    (proc / "stat").write_text("cpu  100 0 100 800 0 0 0 0 0 0\n", encoding="utf-8")
    (proc / "meminfo").write_text(
        "MemTotal:       8000000 kB\nMemFree:        2000000 kB\nMemAvailable:   6000000 kB\n",
        encoding="utf-8",
    )
    (proc / "1234" / "status").write_text("Name:\ttlsgen\nThreads:\t12\nVmRSS:\t  512000 kB\n", encoding="utf-8")
    for i in range(5):
        (proc / "1234" / "fd" / str(i)).write_text("", encoding="utf-8")

    (proc / "net" / "dev").write_text(
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "enp6s18: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n",
        encoding="utf-8",
    )
    (proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1 1 0000\n",
        encoding="utf-8",
    )
    (proc / "sys" / "net" / "netfilter" / "nf_conntrack_count").write_text("120\n", encoding="utf-8")
    (proc / "sys" / "net" / "netfilter" / "nf_conntrack_max").write_text("262144\n", encoding="utf-8")

    mon = SystemMonitor(proc_root=proc, ss_runner=lambda _c: (1, ""))
    assert mon.get_cpu_percent() == 0.0
    (proc / "stat").write_text("cpu  150 0 150 900 0 0 0 0 0 0\n", encoding="utf-8")
    assert mon.get_cpu_percent() == 50.0

    mem = mon.get_mem_info()
    assert mem["mem_total_mb"] == round(8000000 / 1024.0, 2)
    assert mem["mem_avail_mb"] == round(6000000 / 1024.0, 2)

    pstats = mon.get_process_stats(1234)
    assert pstats["open_fds"] == 5
    assert pstats["rss_mb"] == 500.0
    assert pstats["threads"] == 12

    ct = mon.get_conntrack_info()
    assert ct == {"loaded": True, "count": 120, "max": 262144}

    # Fallback /proc/net/tcp: 0x1F90 == 8080
    listeners = mon.get_listening_ports()
    assert {"proto": "tcp", "local_ip": "0.0.0.0", "port": 8080} in listeners

    # ss -H -tln parser
    mon_ss = SystemMonitor(
        proc_root=proc,
        ss_runner=lambda _c: (
            0,
            "LISTEN 0 4096 0.0.0.0:2001 0.0.0.0:*\nLISTEN 0 4096 [::]:30050 [::]:*\n",
        ),
    )
    ss_ports = {item["port"] for item in mon_ss.get_listening_ports()}
    assert ss_ports == {2001, 30050}


# ---------------------------------------------------------------------------
# WP3: tlsgen_agent.py HTTP & watchdog tests
# ---------------------------------------------------------------------------


def _write_fake_engine(path: Path) -> Path:
    script = """#!/usr/bin/env python3
import json, signal, sys, time

args = sys.argv[1:]
if "--capabilities" in args:
    print(json.dumps({
        "openssl_version": "OpenSSL 3.0.13 30 Jan 2024",
        "default_seclevel": 2,
        "protocols": ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"],
        "tls12_ciphers": [{"name": "ECDHE-ECDSA-AES128-GCM-SHA256", "min_seclevel": 2}],
        "tls13_ciphersuites": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
        "groups": ["X25519", "P-256"],
        "sigalgs": ["ECDSA+SHA256", "RSA-PSS+SHA256"]
    }))
    sys.exit(0)

if "--validate" in args:
    cfg_path = args[args.index("--config") + 1]
    with open(cfg_path) as f:
        cfg = json.load(f)
    print(json.dumps({"valid": True, "errors": [], "warnings": []}))
    sys.exit(0)

if "--run" in args:
    stop = False
    def _sig(_s, _f):
        global stop
        stop = True
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGUSR1, _sig)
    print(json.dumps({"event": "ready"}), flush=True)
    i = 0
    while not stop:
        i += 1
        print(json.dumps({
            "ts_ms": int(time.time() * 1000),
            "stats": {
                "active_conns": 100,
                "attempted_cps": 500,
                "succeeded_cps": 500,
                "failed_cps": 0,
                "tls_handshakes_ok": i * 500,
                "tls_handshakes_err": 0,
                "resumed_sessions": i * 50,
                "unique_4tuples": i * 500,
                "bytes_tx": i * 100000,
                "bytes_rx": i * 100000,
            },
            "latency_us": {"min": 100, "p50": 450, "p95": 900, "p99": 1200, "max": 2000},
            "tls_breakdown": {"by_tls_version": {"TLSv1.3": i * 500}, "by_cipher": {"TLS_AES_256_GCM_SHA384": i * 500}, "by_alpn": {"h2": i * 500}},
            "errors": {"by_category": {}, "recent_openssl_errors": []},
        }), flush=True)
        time.sleep(0.2)
    sys.exit(0)
"""
    path.write_text(script, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)
    return path


def _http_req(url: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_agent_http_endpoints_and_watchdog(tmp_path: Path) -> None:
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    runner = MockIpRunner()
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / "routes.json")
    mon = SystemMonitor(
        ss_runner=lambda _c: (
            0,
            "LISTEN 0 4096 0.0.0.0:2001 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n",
        )
    )
    svc = AgentService(
        role="server",
        engine_bin=str(fake_engine),
        net_manager=nm,
        sys_monitor=mon,
        heartbeat_timeout_sec=0.5,
        enable_watchdog=True,
    )
    server, _ = create_server(host="127.0.0.1", port=0, role="server", service=svc)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    try:
        code, health = _http_req(f"{base}/health")
        assert code == 200 and health["role"] == "server" and health["engine_available"] is True

        code, ifaces = _http_req(f"{base}/interfaces")
        assert code == 200 and ifaces["default_data_interface"] == "enp6s18"

        code, caps = _http_req(f"{base}/capabilities")
        assert code == 200 and "TLS_AES_256_GCM_SHA384" in caps["tls13_ciphersuites"]

        # Validation passes with eth0 -> enp6s18
        cfg = default_run_config()
        code, val = _http_req(f"{base}/validate", "POST", {"role": "server", "run_config": cfg})
        assert code == 200 and val["valid"] is True
        assert val["interface_resolution"]["auto_mapped"] is True

        # Validation rejects reserved port 8080
        bad_cfg = default_run_config()
        bad_cfg["network"]["server_ports"] = [8080]
        code, val_bad = _http_req(f"{base}/validate", "POST", {"role": "server", "run_config": bad_cfg})
        assert code == 200 and val_bad["valid"] is False

        # Setup routes + start engine
        code, r_res = _http_req(
            f"{base}/routes/setup",
            "POST",
            {
                "interface": "eth0",
                "local_cidr": "172.21.0.0/20",
                "peer_cidr": "172.20.0.0/16",
                "peer_gateway_ip": "10.204.138.16",
            },
        )
        assert code == 200 and r_res["resolved_interface"] == "enp6s18"

        pki = generate_ephemeral_pki({"key_type": "ECDSA-P256", "server_cidr": "172.21.0.0/20"})
        code, start_res = _http_req(
            f"{base}/engine/start",
            "POST",
            {"run_id": "test-run-1", "role": "server", "engine_config": cfg, "pki_bundle": pki},
        )
        assert code == 200 and start_res["ready"] is True

        time.sleep(0.25)
        code, tel = _http_req(f"{base}/telemetry")
        assert code == 200 and tel["engine_state"] == "RUNNING"
        assert tel["stats"]["active_conns"] == 100

        code, hb = _http_req(f"{base}/heartbeat", "POST", {"run_id": "test-run-1"})
        assert code == 200 and hb["ok"] is True

        # Wait > 0.5s without heartbeat -> watchdog stops engine and reaps routes
        time.sleep(1.7)
        code, health_after = _http_req(f"{base}/health")
        assert health_after["state"] == "IDLE"
        assert any(c[:3] == ["ip", "route", "del"] for c in runner.commands)
    finally:
        server.shutdown()
        server.server_close()
        svc.shutdown()


# ---------------------------------------------------------------------------
# WP4: validator.py & exporter.py unit tests
# ---------------------------------------------------------------------------


def test_validator_capability_intersection_and_scale() -> None:
    c_caps = {
        "openssl_version": "OpenSSL 3.0.13",
        "default_seclevel": 2,
        "protocols": ["TLSv1.2", "TLSv1.3"],
        "tls12_ciphers": [{"name": "ECDHE-ECDSA-AES128-GCM-SHA256", "min_seclevel": 2}, {"name": "CLIENT-ONLY", "min_seclevel": 1}],
        "tls13_ciphersuites": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
        "groups": ["X25519", "P-256"],
        "sigalgs": ["ECDSA+SHA256"],
    }
    s_caps = {
        "openssl_version": "OpenSSL 3.0.13",
        "default_seclevel": 2,
        "protocols": ["TLSv1.2", "TLSv1.3"],
        "tls12_ciphers": [{"name": "ECDHE-ECDSA-AES128-GCM-SHA256", "min_seclevel": 2}, {"name": "SERVER-ONLY", "min_seclevel": 2}],
        "tls13_ciphersuites": ["TLS_AES_256_GCM_SHA384"],
        "groups": ["X25519", "P-384"],
        "sigalgs": ["ECDSA+SHA256"],
    }
    inter = compute_capability_intersection(c_caps, s_caps)
    assert inter["has_mismatches"] is True
    assert [c["name"] for c in inter["tls12_ciphers"]] == ["ECDHE-ECDSA-AES128-GCM-SHA256"]
    assert inter["mismatches"]["tls13_ciphersuites"]["client_only"] == ["TLS_AES_128_GCM_SHA256"]
    assert inter["mismatches"]["groups"]["server_only"] == ["P-384"]

    cfg = default_run_config()
    cfg["network"]["client_cidr"] = "172.20.0.0/20"  # 4096
    cfg["network"]["server_cidr"] = "172.21.0.0/24"  # 256
    cfg["network"]["server_ports"] = [443]
    scale = estimate_scale_and_ram(cfg, {"mem_avail_mb": 7000}, {"mem_avail_mb": 7000})
    assert scale["ip_pair_space"] == 1_048_576
    assert scale["errors"] == []


def test_validator_structural_negative_cases() -> None:
    cfg = default_run_config()
    # 1. min > max
    cfg["tls"]["shared"]["min_version"] = "TLSv1.3"
    cfg["tls"]["shared"]["max_version"] = "TLSv1.2"
    res = validate_structural(cfg)
    assert res["valid"] is False and any("cannot exceed" in e for e in res["errors"])

    # 2. TLS 1.3 only with empty ciphersuites
    cfg = default_run_config()
    cfg["tls"]["shared"]["min_version"] = "TLSv1.3"
    cfg["tls"]["shared"]["max_version"] = "TLSv1.3"
    cfg["tls"]["shared"]["ciphersuites"] = ""
    res = validate_structural(cfg)
    assert res["valid"] is False and any("ciphersuites is empty" in e for e in res["errors"])

    # 3. TLSv1 with @SECLEVEL=2
    cfg = default_run_config()
    cfg["tls"]["shared"]["min_version"] = "TLSv1"
    cfg["tls"]["shared"]["seclevel"] = 2
    res = validate_structural(cfg)
    assert res["valid"] is False and any("@SECLEVEL=2" in e for e in res["errors"])

    # 4. Disjoint client/server TLS versions: error by default, warning with allow_mismatch_negative_test
    cfg = default_run_config()
    cfg["tls"]["client_overrides"] = {"min_version": "TLSv1.2", "max_version": "TLSv1.2"}
    cfg["tls"]["server_overrides"] = {"min_version": "TLSv1.3", "max_version": "TLSv1.3"}
    res_block = validate_structural(cfg)
    assert res_block["valid"] is False and any("disjoint" in e for e in res_block["errors"])

    cfg["allow_mismatch_negative_test"] = True
    res_neg = validate_structural(cfg)
    assert res_neg["valid"] is True and any("Negative Test Override" in w for w in res_neg["warnings"])

    # 5. Ephemeral PKI generation yields valid X509 certificates
    pki = generate_ephemeral_pki(
        {"key_type": "ECDSA-P256", "server_cidr": "172.21.0.0/24", "sni_hosts": ["api.lab.local"], "generate_ocsp_staple": True}
    )
    srv_cert = x509.load_pem_x509_certificate(pki["server_cert_pem"].encode())
    san = srv_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "api.lab.local" in san.get_values_for_type(x509.DNSName)
    assert pki["ocsp_staple_b64"] != ""


def test_exporter_runs_and_profiles(tmp_path: Path) -> None:
    exp = RunExporter(tmp_path / "data")
    run_rec = {
        "run_id": "run-100",
        "status": "COMPLETED",
        "started_at": 1700000000000,
        "ended_at": 1700000005000,
        "config": default_run_config(),
        "summary": {"completed_total": 5000},
        "timeseries": [
            {
                "ts_ms": 1700000001000,
                "elapsed_sec": 1.0,
                "combined": {
                    "active_conns": 100,
                    "attempted_cps": 500,
                    "succeeded_cps": 500,
                    "failed_cps": 0,
                    "completed_total": 500,
                    "failed_total": 0,
                    "unique_4tuples": 500,
                    "tx_bps": 1e6,
                    "rx_bps": 1e6,
                    "latency_us": {"p50": 400, "p95": 800, "p99": 1200},
                    "resumption_hit_pct": 10.0,
                },
                "client": {"vm_health": {"cpu_pct": 12.5, "mem_avail_mb": 6500, "open_fds": 120}},
                "server": {"vm_health": {"cpu_pct": 15.0, "mem_avail_mb": 6400, "open_fds": 130}},
            }
        ],
    }
    exp.save_run(run_rec)
    assert len(exp.list_runs()) == 1
    csv_text = exp.export_run_csv("run-100")
    assert "succeeded_cps" in csv_text and "500" in csv_text
    json_text = exp.export_run_json("run-100")
    assert json.loads(json_text)["run_id"] == "run-100"

    exp.save_profile("My Profile", default_run_config("My Profile"))
    names = {p["name"] for p in exp.list_profiles()}
    assert {"My Profile", "TLS 1.3 Modern", "mTLS Strict"}.issubset(names)
    assert exp.delete_profile("My Profile") is True


# ---------------------------------------------------------------------------
# WP4: Orchestrator FastAPI + State Machine integration tests
# ---------------------------------------------------------------------------


def _start_mock_agent(role: str, engine_bin: Path, tmp_path: Path, fail_start: bool = False) -> tuple[ThreadingHTTPServer, AgentService, MockIpRunner, int]:
    runner = MockIpRunner()
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / f"{role}_routes.json")
    mon = SystemMonitor(
        ss_runner=lambda _c: (
            0,
            "LISTEN 0 4096 0.0.0.0:2001 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n",
        )
    )
    svc = AgentService(
        role=role,
        engine_bin=str(engine_bin),
        net_manager=nm,
        sys_monitor=mon,
        enable_watchdog=False,
    )
    if fail_start:
        def _boom(_payload: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError("Simulated engine start failure")
        svc.start_engine = _boom  # type: ignore[method-assign]

    server, _ = create_server(host="127.0.0.1", port=0, role=role, service=svc)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, svc, runner, port


def test_orchestrator_end_to_end_lifecycle_and_rollback(tmp_path: Path) -> None:
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    c_srv, c_svc, c_run, c_port = _start_mock_agent("client", fake_engine, tmp_path)
    s_srv, s_svc, s_run, s_port = _start_mock_agent("server", fake_engine, tmp_path)

    try:
        app = create_app(
            client_agent_url=f"http://127.0.0.1:{c_port}",
            server_agent_url=f"http://127.0.0.1:{s_port}",
            data_dir=tmp_path / "orch_data",
            engine_bin="",
        )
        with TestClient(app) as client:
            # 1. Static UI served
            ui_resp = client.get("/")
            assert ui_resp.status_code == 200 and "TLS Traffic Generator" in ui_resp.text
            assert client.get("/static/app.js").status_code == 200

            # 2. Cluster status
            st = client.get("/api/cluster/status").json()
            assert st["state"] == "IDLE"
            assert st["client"]["reachable"] and st["server"]["reachable"]
            assert st["capabilities"]["protocols"] == ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]

            # 3. PKI generate
            pki_resp = client.post("/api/pki/generate", json={"key_type": "ECDSA-P256", "server_cidr": "172.21.0.0/20"})
            assert pki_resp.status_code == 200 and "BEGIN CERTIFICATE" in pki_resp.json()["server_cert_pem"]

            # 4. Validate valid & invalid configs
            cfg = default_run_config()
            assert client.post("/api/runs/validate", json={"run_config": cfg}).json()["valid"] is True

            bad_cfg = default_run_config()
            bad_cfg["network"]["server_ports"] = [8080]
            assert client.post("/api/runs/start", json={"run_config": bad_cfg}).status_code == 400
            assert app.state.manager.state == RunState.IDLE

            # 5. Start run -> RUNNING -> SSE telemetry -> Graceful Stop -> Export
            start_r = client.post("/api/runs/start", json={"run_config": cfg})
            assert start_r.status_code == 200
            run_id = start_r.json()["run_id"]
            assert start_r.json()["state"] == "RUNNING"

            time.sleep(1.2)
            cur = client.get("/api/runs/current").json()
            assert cur["state"] == "RUNNING"
            assert cur["latest_snapshot"]["combined"]["completed_total"] > 0

            with client.stream("GET", "/api/runs/current/stream") as sse_stream:
                lines = []
                for line in sse_stream.iter_lines():
                    if line:
                        lines.append(line)
                    if line.startswith("data:"):
                        break
                assert any(l.startswith("data:") for l in lines)

            stop_r = client.post("/api/runs/stop")
            assert stop_r.status_code == 200 and stop_r.json()["state"] == "IDLE"
            assert any(c[:3] == ["ip", "route", "del"] for c in c_run.commands)
            assert any(c[:3] == ["ip", "route", "del"] for c in s_run.commands)

            # Export JSON & CSV
            exp_json = client.get(f"/api/runs/{run_id}/export?format=json")
            assert exp_json.status_code == 200 and exp_json.json()["run_id"] == run_id
            exp_csv = client.get(f"/api/runs/{run_id}/export?format=csv")
            assert exp_csv.status_code == 200 and "succeeded_cps" in exp_csv.text

            # Profiles CRUD
            assert client.post("/api/profiles", json={"name": "LabProfile", "config": cfg}).status_code == 200
            assert any(p["name"] == "LabProfile" for p in client.get("/api/profiles").json()["profiles"])
            assert client.delete("/api/profiles/LabProfile").status_code == 200

            # Force abort while RUNNING
            start_abort = client.post("/api/runs/start", json={"run_config": cfg})
            assert start_abort.status_code == 200 and start_abort.json()["state"] == "RUNNING"
            abort_r = client.post("/api/runs/abort")
            assert abort_r.status_code == 200 and abort_r.json()["aborted"] is True
            assert abort_r.json()["state"] == "IDLE"
    finally:
        c_srv.shutdown()
        c_srv.server_close()
        c_svc.shutdown()
        s_srv.shutdown()
        s_srv.server_close()
        s_svc.shutdown()


def test_orchestrator_setup_failure_rollback_and_reset(tmp_path: Path) -> None:
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    c_srv, c_svc, c_run, c_port = _start_mock_agent("client", fake_engine, tmp_path, fail_start=True)
    s_srv, s_svc, s_run, s_port = _start_mock_agent("server", fake_engine, tmp_path, fail_start=False)

    try:
        app = create_app(
            client_agent_url=f"http://127.0.0.1:{c_port}",
            server_agent_url=f"http://127.0.0.1:{s_port}",
            data_dir=tmp_path / "orch_rollback",
            engine_bin="",
        )
        with TestClient(app) as client:
            cfg = default_run_config()
            resp = client.post("/api/runs/start", json={"run_config": cfg})
            assert resp.status_code == 500
            assert app.state.manager.state == RunState.ERROR
            # Server must have been stopped and routes cleaned up on both VMs
            assert s_svc.get_health()["state"] == "IDLE"
            assert any(c[:3] == ["ip", "route", "del"] for c in c_run.commands)
            assert any(c[:3] == ["ip", "route", "del"] for c in s_run.commands)

            reset_resp = client.post("/api/cluster/reset")
            assert reset_resp.status_code == 200 and reset_resp.json()["state"] == "IDLE"
    finally:
        c_srv.shutdown()
        c_srv.server_close()
        c_svc.shutdown()
        s_srv.shutdown()
        s_srv.server_close()
        s_svc.shutdown()


def test_security_and_validation_review_fixes(tmp_path: Path) -> None:
    # 1. net_manager protects non-default, non-proto-199 routed subnets from table main
    runner = MockIpRunner(
        main_routes=[
            {"dst": "default", "gateway": "10.204.136.1", "dev": "enp6s18", "protocol": "dhcp"},
            {"dst": "192.168.77.0/24", "via": "10.204.136.1", "dev": "enp6s18", "protocol": "static"},
            {"dst": "172.25.0.0/24", "via": "10.204.138.54", "dev": "enp6s18", "protocol": "199"},
        ]
    )
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / "routes.json")
    info = nm.discover_interfaces()
    assert nm.validate_cidrs("192.168.77.0/24", "172.21.0.0/20", info)
    assert nm.validate_cidrs("172.25.0.0/24", "172.21.0.0/20", info) == []

    # 2. _write_secret_file enforces 0o600 permissions
    secret_path = Path(_write_secret_file(tmp_path, "secret.key", "PRIVATE_KEY"))
    assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600

    # 3. Agent rejects unsanitized run_id & invalid role with HTTP 400
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    srv, svc, _r, port = _start_mock_agent("server", fake_engine, tmp_path)
    base = f"http://127.0.0.1:{port}"
    try:
        cfg = default_run_config()
        for bad_run_id in ("", "../escape", "bad id", "a" * 65, "run;whoami"):
            code, err = _http_req(
                f"{base}/engine/start",
                "POST",
                {"run_id": bad_run_id, "role": "server", "engine_config": cfg},
            )
            assert code == 400 and "Invalid run_id" in err["error"]

        for bad_role in ("admin", "server;id", ""):
            code, err = _http_req(
                f"{base}/engine/start",
                "POST",
                {"run_id": "valid-run_1", "role": bad_role, "engine_config": cfg},
            )
            assert code == 400 and "Invalid role" in err["error"]

            code_v, err_v = _http_req(
                f"{base}/validate",
                "POST",
                {"role": bad_role, "run_config": cfg},
            )
            assert code_v == 400 and "Invalid role" in err_v["error"]
    finally:
        srv.shutdown()
        srv.server_close()
        svc.shutdown()

    # 4. Capability intersection uses min() for max_seclevel across protocols, ciphers, sigalgs
    c_caps = {
        "openssl_version": "OpenSSL 3.0.13",
        "default_seclevel": 2,
        "protocols": [{"name": "TLSv1.1", "max_supported_seclevel": 1, "min_seclevel": 1}],
        "tls12_ciphers": [{"name": "ECDHE-RSA-AES128-SHA", "max_seclevel": 1, "min_seclevel": 1}],
        "tls13_ciphersuites": [{"name": "TLS_AES_128_GCM_SHA256", "max_seclevel": 3, "min_seclevel": 3}],
        "groups": ["X25519"],
        "sigalgs": [{"name": "RSA+SHA1", "max_seclevel": 0}],
    }
    s_caps = {
        "openssl_version": "OpenSSL 3.0.13",
        "default_seclevel": 2,
        "protocols": [{"name": "TLSv1.1", "max_supported_seclevel": 0, "min_seclevel": 0}],
        "tls12_ciphers": [{"name": "ECDHE-RSA-AES128-SHA", "max_seclevel": 2, "min_seclevel": 2}],
        "tls13_ciphersuites": [{"name": "TLS_AES_128_GCM_SHA256", "max_seclevel": 5, "min_seclevel": 5}],
        "groups": ["X25519"],
        "sigalgs": [{"name": "RSA+SHA1", "max_seclevel": 1}],
    }
    inter = compute_capability_intersection(c_caps, s_caps)
    assert inter["protocols"][0]["max_seclevel"] == 0
    assert inter["tls12_ciphers"][0]["max_seclevel"] == 1
    assert inter["tls12_ciphers"][0]["min_seclevel"] == 1
    assert inter["tls13_ciphersuites"][0]["max_seclevel"] == 3
    assert inter["sigalgs"][0]["max_seclevel"] == 0

    # 5. Stop condition limits validation
    for s_type, field in (
        ("duration", "duration_sec"),
        ("total_connections", "total_connections"),
        ("total_bytes", "total_bytes"),
    ):
        bad = default_run_config()
        bad["load"]["stop_condition"] = {
            "type": s_type,
            "duration_sec": 0,
            "total_connections": 0,
            "total_bytes": 0,
        }
        val = validate_structural(bad)
        assert val["valid"] is False and any(field in e for e in val["errors"])

    manual_cfg = default_run_config()
    manual_cfg["load"]["stop_condition"] = {
        "type": "manual",
        "duration_sec": 0,
        "total_connections": 0,
        "total_bytes": 0,
    }
    assert validate_structural(manual_cfg)["valid"] is True

    # 6. Exporter redacts private keys in saved runs & writes 0o600 files
    exp = RunExporter(tmp_path / "exp_data")
    rec_cfg = default_run_config()
    rec_cfg["tls"]["pki"]["server_key_pem"] = "-----BEGIN PRIVATE KEY-----\nSECRET_SERVER\n-----END PRIVATE KEY-----"
    rec_cfg["tls"]["pki"]["client_key_pem"] = "-----BEGIN PRIVATE KEY-----\nSECRET_CLIENT\n-----END PRIVATE KEY-----"
    run_file = exp.save_run({"run_id": "run-redact", "status": "COMPLETED", "config": rec_cfg, "timeseries": []})
    assert stat.S_IMODE(run_file.stat().st_mode) == 0o600
    saved = json.loads(run_file.read_text(encoding="utf-8"))
    assert saved["config"]["tls"]["pki"]["server_key_pem"] == "[REDACTED]"
    assert saved["config"]["tls"]["pki"]["client_key_pem"] == "[REDACTED]"

    exp.save_profile("SecretProf", rec_cfg)
    prof_file = exp.profiles_dir / "SecretProf.json"
    assert stat.S_IMODE(prof_file.stat().st_mode) == 0o600


def test_orchestrator_ephemeral_pki_regen_ocsp_override_and_idle_stop(tmp_path: Path) -> None:
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    c_srv, c_svc, _cr, c_port = _start_mock_agent("client", fake_engine, tmp_path)
    s_srv, s_svc, _sr, s_port = _start_mock_agent("server", fake_engine, tmp_path)

    captured_start_payloads: list[dict[str, Any]] = []
    orig_start = s_svc.start_engine

    def _spy_start(payload: dict[str, Any]) -> dict[str, Any]:
        captured_start_payloads.append(payload)
        return orig_start(payload)

    s_svc.start_engine = _spy_start  # type: ignore[method-assign]

    try:
        app = create_app(
            client_agent_url=f"http://127.0.0.1:{c_port}",
            server_agent_url=f"http://127.0.0.1:{s_port}",
            data_dir=tmp_path / "orch_pki_test",
            engine_bin="",
        )
        with TestClient(app) as client:
            cfg = default_run_config()
            cfg["network"]["server_cidr"] = "172.22.0.0/24"
            cfg["tls"]["sni"] = {"mode": "fixed", "value": "fresh.lab.local", "list": []}
            # Simulate stale preview PEMs left in form while mode is still auto_ephemeral
            cfg["tls"]["pki"]["mode"] = "auto_ephemeral"
            cfg["tls"]["pki"]["server_cert_pem"] = "STALE_PREVIEW_CERT"
            # Enable OCSP stapling only in server_overrides
            cfg["tls"]["shared"]["ocsp_stapling"]["server_staple"] = False
            cfg["tls"]["server_overrides"] = {"ocsp_stapling": {"server_staple": True}}

            start_r = client.post("/api/runs/start", json={"run_config": cfg})
            assert start_r.status_code == 200
            assert len(captured_start_payloads) == 1
            pki_sent = captured_start_payloads[0]["pki_bundle"]
            assert pki_sent["server_cert_pem"] != "STALE_PREVIEW_CERT"
            assert pki_sent.get("ocsp_response_b64")
            srv_cert = x509.load_pem_x509_certificate(pki_sent["server_cert_pem"].encode("utf-8"))
            san = srv_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert "fresh.lab.local" in san.get_values_for_type(x509.DNSName)

            time.sleep(0.5)
            stop_r = client.post("/api/runs/stop")
            assert stop_r.status_code == 200 and stop_r.json()["state"] == "IDLE"
            cur = client.get("/api/runs/current").json()
            if cur.get("latest_snapshot"):
                assert cur["latest_snapshot"]["state"] == "IDLE"
    finally:
        c_srv.shutdown()
        c_srv.server_close()
        c_svc.shutdown()
        s_srv.shutdown()
        s_srv.server_close()
        s_svc.shutdown()


def test_agent_real_engine_binary_capabilities_and_validate(tmp_path: Path) -> None:
    real_engine = REPO_ROOT / "engine" / "build" / "tlsgen-engine"
    if not real_engine.exists() or not os.access(real_engine, os.X_OK):
        pytest.skip(f"Compiled engine binary not present at {real_engine}")

    runner = MockIpRunner()
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / "routes.json")
    mon = SystemMonitor(ss_runner=lambda _c: (0, "LISTEN 0 4096 0.0.0.0:2001 0.0.0.0:*\n"))
    svc = AgentService(
        role="server",
        engine_bin=str(real_engine),
        net_manager=nm,
        sys_monitor=mon,
        enable_watchdog=False,
    )
    try:
        caps = svc.get_capabilities(refresh=True)
        assert "openssl_version" in caps
        assert len(caps.get("tls13_ciphersuites", [])) > 0
        assert len(caps.get("tls12_ciphers", [])) > 0
        assert "max_seclevel" in caps["tls12_ciphers"][0]

        cfg = default_run_config()
        pki = generate_ephemeral_pki(
            {"key_type": "ECDSA-P256", "server_cidr": cfg["network"]["server_cidr"], "sni_hosts": ["tls.lab.local"]},
            engine_bin=str(real_engine),
        )
        cfg["tls"]["pki"].update(pki)
        res = svc.validate({"role": "server", "run_config": cfg})
        assert res["valid"] is True, f"Real engine --validate failed: {res}"

        # Negative validation against real engine binary (disjoint TLS versions)
        bad_cfg = default_run_config()
        bad_cfg["tls"]["pki"].update(pki)
        bad_cfg["tls"]["client_overrides"] = {"min_version": "TLSv1.2", "max_version": "TLSv1.2"}
        bad_cfg["tls"]["server_overrides"] = {"min_version": "TLSv1.3", "max_version": "TLSv1.3"}
        bad_res = svc.validate({"role": "server", "run_config": bad_cfg})
        assert bad_res["valid"] is False
        assert len(bad_res["errors"]) > 0
    finally:
        svc.shutdown()


def test_cluster_targets_and_profile_import_export(tmp_path: Path) -> None:
    app = create_app(
        client_agent_url="http://127.0.0.1:59901",
        server_agent_url="http://127.0.0.1:59902",
        data_dir=tmp_path / "orch_targets_profiles",
        engine_bin="",
    )
    with TestClient(app) as client:
        # 1. Invalid target rejections (400)
        r_bad = client.post(
            "/api/cluster/targets",
            json={"client_agent_url": "ftp://10.0.0.1:9101", "server_agent_url": "http://10.0.0.2:9101"},
        )
        assert r_bad.status_code == 400
        r_bad_port = client.post(
            "/api/cluster/targets",
            json={"client_ip": "10.0.0.1", "client_port": 70000, "server_ip": "10.0.0.2", "server_port": 9101},
        )
        assert r_bad_port.status_code == 400

        # 2. Valid target update (accepts bare IP + port)
        r_ok = client.post(
            "/api/cluster/targets",
            json={"client_ip": "10.204.138.98", "client_port": 9101, "server_ip": "10.204.138.99", "server_port": 9102},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["client"]["url"] == "http://10.204.138.98:9101"
        assert body["server"]["url"] == "http://10.204.138.99:9102"
        assert body["default_client_agent_url"] == "http://127.0.0.1:59901"

        # 3. Blocked while RUNNING (409)
        app.state.manager.state = RunState.RUNNING
        r_busy = client.post(
            "/api/cluster/targets",
            json={"client_ip": "10.204.138.16", "server_ip": "10.204.138.54"},
        )
        assert r_busy.status_code == 409
        app.state.manager.state = RunState.IDLE

        # 4. Export built-in profile & 404 on missing
        exp_builtin = client.get("/api/profiles/TLS%201.3%20Modern/export")
        assert exp_builtin.status_code == 200
        assert "attachment;" in exp_builtin.headers.get("content-disposition", "")
        assert exp_builtin.json()["tls"]["shared"]["max_version"] == "TLSv1.3"
        assert client.get("/api/profiles/DoesNotExist/export").status_code == 404

        # 5. Import canonical RunConfig, wrapped {name, config}, and exported run {run_id, config}
        cfg = default_run_config("Imported Direct")
        cfg["network"]["client_cidr"] = "172.25.0.0/16"
        imp1 = client.post("/api/profiles/import", json={"payload": cfg, "save": True})
        assert imp1.status_code == 200
        assert imp1.json()["name"] == "Imported Direct"
        assert imp1.json()["config"]["network"]["client_cidr"] == "172.25.0.0/16"

        imp2 = client.post(
            "/api/profiles/import",
            json={"payload": {"name": "Imported Wrapped", "config": cfg}, "save": True},
        )
        assert imp2.status_code == 200 and imp2.json()["name"] == "Imported Wrapped"

        imp3 = client.post(
            "/api/profiles/import",
            json={"payload": {"run_id": "run-123", "config": cfg}, "name": "From Run Report", "save": False},
        )
        assert imp3.status_code == 200 and imp3.json()["name"] == "From Run Report"
        assert imp3.json()["saved"] is False

        # Export the saved custom profile
        exp_custom = client.get("/api/profiles/Imported%20Direct/export")
        assert exp_custom.status_code == 200
        assert exp_custom.json()["network"]["client_cidr"] == "172.25.0.0/16"

        # Invalid import JSON (missing network/load/tls) -> 400
        imp_bad = client.post("/api/profiles/import", json={"payload": {"name": "Broken"}})
        assert imp_bad.status_code == 400


def test_net_manager_batch_routes_and_overlap_guard(tmp_path: Path) -> None:
    runner = MockIpRunner()
    nm = NetworkManager(cmd_runner=runner, routes_file=tmp_path / "batch_routes.json")
    items = [
        {"interface": "eth0", "local_cidr": "172.20.0.0/16", "peer_cidr": "172.21.0.0/20", "peer_gateway_ip": "10.204.138.54"},
        {"interface": "eth0", "local_cidr": "172.20.0.0/16", "peer_cidr": "172.21.0.0/20", "peer_gateway_ip": "10.204.138.54"},
        {"interface": "eth0", "local_cidr": "172.22.0.0/16", "peer_cidr": "172.23.0.0/20", "peer_gateway_ip": "10.204.138.54"},
    ]
    res = nm.setup_routes_batch(items)
    assert res["resolved_interface"] == "enp6s18"
    assert len(res["installed_routes"]) == 4
    assert len(runner.local_routes) == 2
    assert len(runner.main_routes) == 2
    nm.reap_orphaned_routes()
    assert runner.local_routes == []

    # Reject local vs peer overlap across batch items
    with pytest.raises(NetConfigError, match="overlap"):
        nm.setup_routes_batch([
            {"interface": "eth0", "local_cidr": "172.20.0.0/16", "peer_cidr": "172.21.0.0/20", "peer_gateway_ip": "10.204.138.54"},
            {"interface": "eth0", "local_cidr": "172.21.1.0/24", "peer_cidr": "172.24.0.0/20", "peer_gateway_ip": "10.204.138.54"},
        ])


def test_validator_multi_profile_conflicts_and_wildcard_rule() -> None:
    p1 = default_run_config("TLS13 High CPS")
    p1["network"]["client_cidr"] = "172.20.0.0/16"
    p1["network"]["server_cidr"] = "172.21.0.0/20"  # 4096 IPs -> wildcard bind
    p1["network"]["server_ports"] = [443]

    p2 = default_run_config("TLS12 Bulk")
    p2["network"]["client_cidr"] = "172.20.0.0/16"
    p2["network"]["server_cidr"] = "172.22.0.0/24"
    p2["network"]["server_ports"] = [443]

    # Shared port 443 with >256 server endpoints -> wildcard conflict error
    res_wild = validate_multi_profile_conflicts([p1, p2])
    assert res_wild["valid"] is False
    assert any("wildcard" in e.lower() for e in res_wild["errors"])

    # Disjoint ports -> passes
    p2["network"]["server_ports"] = [8443]
    assert validate_multi_profile_conflicts([p1, p2])["valid"] is True

    # Shared port 443 with <=256 endpoints each AND disjoint server CIDRs -> passes
    p1_small = default_run_config("Small A")
    p1_small["network"]["server_cidr"] = "172.21.1.0/24"  # 256 IPs * 1 port == 256
    p1_small["network"]["server_ports"] = [443]
    p2_small = default_run_config("Small B")
    p2_small["network"]["server_cidr"] = "172.21.2.0/24"
    p2_small["network"]["server_ports"] = [443]
    assert validate_multi_profile_conflicts([p1_small, p2_small])["valid"] is True

    # Cross-profile client CIDR overlapping server CIDR -> fails
    p2_small["network"]["client_cidr"] = "172.21.1.0/24"
    res_cidr = validate_multi_profile_conflicts([p1_small, p2_small])
    assert res_cidr["valid"] is False
    assert any("overlaps" in e for e in res_cidr["errors"])


def test_multi_profile_run_lifecycle_bundle_and_per_profile_telemetry(tmp_path: Path) -> None:
    fake_engine = _write_fake_engine(tmp_path / "tlsgen-engine")
    c_srv, c_svc, c_run, c_port = _start_mock_agent("client", fake_engine, tmp_path)
    s_srv, s_svc, s_run, s_port = _start_mock_agent("server", fake_engine, tmp_path)

    try:
        app = create_app(
            client_agent_url=f"http://127.0.0.1:{c_port}",
            server_agent_url=f"http://127.0.0.1:{s_port}",
            data_dir=tmp_path / "orch_multi",
            engine_bin="",
        )
        with TestClient(app) as client:
            p1 = default_run_config("Profile TLS13 :443")
            p1["network"]["client_cidr"] = "172.20.0.0/16"
            p1["network"]["server_cidr"] = "172.21.0.0/20"
            p1["network"]["server_ports"] = [443]

            p2 = default_run_config("Profile TLS12 :8443")
            p2["tls"]["shared"]["min_version"] = "TLSv1.2"
            p2["tls"]["shared"]["max_version"] = "TLSv1.2"
            p2["network"]["client_cidr"] = "172.22.0.0/16"
            p2["network"]["server_cidr"] = "172.23.0.0/20"
            p2["network"]["server_ports"] = [8443]

            p3_disabled = default_run_config("Disabled Profile")
            p3_disabled["network"]["server_ports"] = [8443]  # would conflict if enabled!
            p3_disabled["enabled"] = False

            # 1. Empty profiles rejected with 400
            assert client.post("/api/runs/start", json={"name": "Empty", "profiles": []}).status_code == 400

            # 2. Bundle import normalization
            bundle_payload = {
                "kind": "tlsgen-run-bundle/v1",
                "name": "Dual Profile Bundle",
                "profiles": [p1, p2, p3_disabled],
            }
            norm = normalize_imported_bundle(bundle_payload)
            assert len(norm["profiles"]) == 3
            imp = client.post("/api/profiles/import", json={"payload": bundle_payload})
            assert imp.status_code == 200
            assert imp.json()["kind"] == "tlsgen-run-bundle/v1"
            assert len(imp.json()["profiles"]) == 3

            # 3. Conflicting enabled profiles -> 400
            p_conflict = default_run_config("Conflict :443")
            p_conflict["network"]["server_ports"] = [443]
            bad = client.post(
                "/api/runs/start",
                json={"name": "Bad Conflict", "profiles": [p1, p_conflict]},
            )
            assert bad.status_code == 400
            assert app.state.manager.state == RunState.IDLE

            # 4. Validate + Start 2 enabled profiles (+ 1 disabled filtered cleanly)
            val = client.post("/api/runs/validate", json=bundle_payload)
            assert val.status_code == 200 and val.json()["valid"] is True
            assert val.json()["profile_count"] == 2

            start = client.post("/api/runs/start", json=bundle_payload)
            assert start.status_code == 200
            assert start.json()["started"] is True
            assert start.json()["profile_count"] == 2

            time.sleep(1.3)
            cur = client.get("/api/runs/current").json()
            assert cur["state"] == "RUNNING"
            snap = cur["latest_snapshot"]
            assert snap is not None
            assert snap["combined"]["completed_total"] >= 20
            assert len(snap["profiles"]) == 2
            names = {r["profile_name"] for r in snap["profiles"]}
            assert names == {"Profile TLS13 :443", "Profile TLS12 :8443"}
            assert all(r["completed_total"] > 0 for r in snap["profiles"])

            # 5. Stop cleanly & verify proto 199 cleanup
            stop = client.post("/api/runs/stop")
            assert stop.status_code == 200 and stop.json()["state"] == "IDLE"
            assert c_run.local_routes == []
            assert s_run.local_routes == []
    finally:
        c_srv.shutdown()
        c_srv.server_close()
        c_svc.shutdown()
        s_srv.shutdown()
        s_srv.server_close()
        s_svc.shutdown()


