#!/usr/bin/env python3
"""Zero-dependency VM Control Agent HTTP server (:9101, Python 3.12 stdlib only)."""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import re
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from agent.net_manager import NetConfigError, NetworkManager
from agent.sys_monitor import SystemMonitor

logger = logging.getLogger("tlsgen_agent")

RESERVED_PORTS_DISPLAY: list[int | str] = [2001, 2002, 8000, 8001, 8002, 8080, "30000-31099"]
DEFAULT_HEARTBEAT_TIMEOUT_SEC = 15.0
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
VALID_ROLES = ("client", "server")


def _validate_run_id(run_id: Any) -> str:
    val = str(run_id)
    if not RUN_ID_RE.fullmatch(val):
        raise ValueError("Invalid run_id: must match ^[A-Za-z0-9_-]{1,64}$.")
    return val


def _validate_role(role: Any) -> str:
    val = str(role)
    if val not in VALID_ROLES:
        raise ValueError(f"Invalid role {val!r}: must be 'client' or 'server'.")
    return val


def resolve_engine_bin(explicit_path: str | None = None) -> str:
    """Locate tlsgen-engine binary from arg, env, /opt/tlsgen/bin, or repo build dir."""
    if explicit_path:
        return explicit_path
    env_bin = os.environ.get("TLSGEN_ENGINE_BIN")
    if env_bin:
        return env_bin
    opt_bin = Path("/opt/tlsgen/bin/tlsgen-engine")
    if opt_bin.exists() and os.access(opt_bin, os.X_OK):
        return str(opt_bin)
    repo_root = Path(__file__).resolve().parent.parent
    local_bin = repo_root / "engine" / "build" / "tlsgen-engine"
    if local_bin.exists():
        return str(local_bin)
    return str(opt_bin)


def _raise_nofile_limit(target: int = 1048576) -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        desired = min(target, hard) if hard != resource.RLIM_INFINITY else target
        if soft < desired:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
    except (OSError, ValueError):
        pass


def _write_secret_file(directory: Path, filename: str, data: str | bytes, mode: int = 0o600) -> str:
    path = directory / filename
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return str(path)


def _materialize_pki_to_dir(directory: Path, pki_bundle: dict[str, Any]) -> dict[str, str]:
    """Write PEMs and optional DER OCSP staple to secure 0600 temp files."""
    paths: dict[str, str] = {}
    pem_fields = {
        "ca_pem": "ca.pem",
        "server_cert_pem": "server_cert.pem",
        "server_key_pem": "server_key.pem",
        "client_cert_pem": "client_cert.pem",
        "client_key_pem": "client_key.pem",
    }
    for key, fname in pem_fields.items():
        val = pki_bundle.get(key)
        if isinstance(val, str) and val.strip():
            paths[f"{key}_path"] = _write_secret_file(directory, fname, val)

    ocsp_b64 = pki_bundle.get("ocsp_response_b64") or pki_bundle.get("ocsp_staple_b64")
    if isinstance(ocsp_b64, str) and ocsp_b64.strip():
        try:
            der_bytes = base64.b64decode(ocsp_b64)
            paths["ocsp_staple_path"] = _write_secret_file(directory, "ocsp_staple.der", der_bytes)
        except Exception as exc:
            logger.warning("Failed to decode ocsp_b64: %s", exc)
    return paths


class _EngineStream:
    """Tracks one tlsgen-engine subprocess belonging to a single or multi-profile run."""

    def __init__(self, stream_id: str, profile_name: str, run_id: str) -> None:
        self.stream_id = stream_id
        self.profile_name = profile_name
        self.run_id = run_id
        self.proc: subprocess.Popen[str] | None = None
        self.temp_dir: Path | None = None
        self.stdout_thread: threading.Thread | None = None
        self.stderr_thread: threading.Thread | None = None
        self.ready_event = threading.Event()
        self.latest_telemetry: dict[str, Any] = {}
        self.recent_stderr: deque[str] = deque(maxlen=100)
        self.last_exit_code: int | None = None
        self.state = "IDLE"


def _aggregate_stream_telemetry(streams: list[_EngineStream]) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], int | None, list[str], int]:
    """Aggregate stats, latency, TLS breakdown, and errors across 0..N engine streams."""
    if not streams:
        return ("IDLE", {}, {}, {}, {}, {}, None, [], int(time.time() * 1000))

    states = [st.state for st in streams]
    if "CRASHED" in states:
        agg_state = "CRASHED"
    elif "STARTING" in states or "RUNNING" in states:
        agg_state = "RUNNING"
    elif "STOPPING" in states:
        agg_state = "STOPPING"
    elif all(s == "STOPPED" for s in states):
        agg_state = "STOPPED"
    elif "ERROR" in states:
        agg_state = "ERROR"
    else:
        agg_state = states[0]

    sum_keys = (
        "active_conns",
        "attempts",
        "tcp_connected",
        "tls_handshakes_ok",
        "tls_handshakes_err",
        "resumed_sessions",
        "bytes_tx",
        "bytes_rx",
        "tuples_generated",
        "unique_4tuples",
        "attempted_cps",
        "succeeded_cps",
        "failed_cps",
        "tx_mbps",
        "rx_mbps",
        "tx_bytes_per_sec",
        "rx_bytes_per_sec",
    )
    agg_stats: dict[str, Any] = {}
    agg_brk: dict[str, dict[str, int]] = {"by_version": {}, "by_cipher": {}, "by_alpn": {}}
    agg_err_cats: dict[str, int] = {}
    agg_samples: list[str] = []
    agg_stderr: list[str] = []
    by_stream: dict[str, Any] = {}

    lat_mins: list[float] = []
    lat_maxs: list[float] = []
    p50_num = 0.0
    p95_num = 0.0
    p99_num = 0.0
    mean_num = 0.0
    lat_weight_total = 0.0
    latest_ts = 0
    last_exit_code: int | None = None

    for st in streams:
        snap = dict(st.latest_telemetry)
        ts_val = int(snap.get("ts_ms", 0) or 0)
        if ts_val > latest_ts:
            latest_ts = ts_val
        if st.last_exit_code is not None:
            last_exit_code = st.last_exit_code

        s_stats = snap.get("stats") or {}
        s_lat = snap.get("latency_us") or {}
        s_brk = snap.get("tls_breakdown") or {}
        s_errs = snap.get("errors") or {}
        s_stderr = list(st.recent_stderr)[-10:]
        agg_stderr.extend([f"[{st.profile_name}] {line}" for line in s_stderr])

        by_stream[st.stream_id] = {
            "stream_id": st.stream_id,
            "profile_name": st.profile_name,
            "engine_state": st.state,
            "exit_code": st.last_exit_code,
            "elapsed_sec": snap.get("elapsed_sec", 0),
            "stats": s_stats,
            "latency_us": s_lat,
            "tls_breakdown": s_brk,
            "errors": s_errs,
        }

        for k in sum_keys:
            if k in s_stats:
                val = s_stats.get(k, 0) or 0
                if isinstance(val, float) or k in ("attempted_cps", "succeeded_cps", "failed_cps", "tx_mbps", "rx_mbps", "tx_bytes_per_sec", "rx_bytes_per_sec"):
                    agg_stats[k] = float(agg_stats.get(k, 0.0)) + float(val)
                else:
                    agg_stats[k] = int(agg_stats.get(k, 0)) + int(val)

        cnt = float(s_lat.get("count", s_stats.get("tls_handshakes_ok", 0)) or 0)
        if cnt > 0:
            lmin = float(s_lat.get("min", 0) or 0)
            lmax = float(s_lat.get("max", 0) or 0)
            if lmin > 0:
                lat_mins.append(lmin)
            if lmax > 0:
                lat_maxs.append(lmax)
            p50_num += float(s_lat.get("p50", 0) or 0) * cnt
            p95_num += float(s_lat.get("p95", 0) or 0) * cnt
            p99_num += float(s_lat.get("p99", 0) or 0) * cnt
            mean_num += float(s_lat.get("mean", 0) or 0) * cnt
            lat_weight_total += cnt

        ver_map = s_brk.get("by_version") or s_brk.get("by_tls_version") or {}
        for vk, vv in ver_map.items():
            agg_brk["by_version"][vk] = agg_brk["by_version"].get(vk, 0) + int(vv or 0)
        for ck, cv in (s_brk.get("by_cipher") or {}).items():
            agg_brk["by_cipher"][ck] = agg_brk["by_cipher"].get(ck, 0) + int(cv or 0)
        for ak, av in (s_brk.get("by_alpn") or {}).items():
            agg_brk["by_alpn"][ak] = agg_brk["by_alpn"].get(ak, 0) + int(av or 0)

        for ek, ev in (s_errs.get("by_category") or s_errs.get("categories") or {}).items():
            agg_err_cats[ek] = agg_err_cats.get(ek, 0) + int(ev or 0)
        for msg in s_errs.get("samples") or s_errs.get("recent_openssl_errors") or []:
            prefix = f"[{st.profile_name}] " if len(streams) > 1 else ""
            agg_samples.append(f"{prefix}{msg}")

    if len(streams) == 1:
        only = dict(streams[0].latest_telemetry)
        agg_lat = only.get("latency_us") or {}
        agg_brk_out = only.get("tls_breakdown") or agg_brk
        agg_err_out = only.get("errors") or {"by_category": agg_err_cats, "samples": agg_samples[-10:]}
        if only.get("stats"):
            agg_stats = dict(only["stats"])
    else:
        agg_lat = {
            "count": int(lat_weight_total),
            "min": min(lat_mins) if lat_mins else 0,
            "max": max(lat_maxs) if lat_maxs else 0,
            "p50": round(p50_num / lat_weight_total, 2) if lat_weight_total > 0 else 0,
            "p95": round(p95_num / lat_weight_total, 2) if lat_weight_total > 0 else 0,
            "p99": round(p99_num / lat_weight_total, 2) if lat_weight_total > 0 else 0,
            "mean": round(mean_num / lat_weight_total, 2) if lat_weight_total > 0 else 0,
        }
        agg_brk_out = agg_brk
        agg_err_out = {"by_category": agg_err_cats, "samples": agg_samples[-15:]}

    return (
        agg_state,
        agg_stats,
        agg_lat,
        agg_brk_out,
        agg_err_out,
        by_stream,
        last_exit_code,
        agg_stderr[-15:],
        latest_ts or int(time.time() * 1000),
    )


class AgentService:
    """Core state, engine supervisor, validation, and watchdog for a single VM."""

    def __init__(
        self,
        role: str = "client",
        engine_bin: str | None = None,
        net_manager: NetworkManager | None = None,
        sys_monitor: SystemMonitor | None = None,
        heartbeat_timeout_sec: float = DEFAULT_HEARTBEAT_TIMEOUT_SEC,
        enable_watchdog: bool = True,
    ) -> None:
        self.role = role if role in ("client", "server") else "client"
        self.engine_bin = resolve_engine_bin(engine_bin)
        self.net_manager = net_manager or NetworkManager()
        self.sys_monitor = sys_monitor or SystemMonitor()
        self.heartbeat_timeout_sec = heartbeat_timeout_sec

        self._lock = threading.RLock()
        self._state = "IDLE"
        self._active_run_id: str | None = None
        self._active_iface: str | None = None
        self._auto_cleanup_on_disconnect = True
        self._last_heartbeat = time.monotonic()

        self._streams: dict[str, _EngineStream] = {}
        self._capabilities_cache: dict[str, Any] | None = None

        self._stop_watchdog = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

        _raise_nofile_limit()
        reap_res = self.net_manager.reap_orphaned_routes()
        if reap_res.get("removed_routes"):
            logger.info("Reaped orphaned proto 199 routes on startup: %s", reap_res["removed_routes"])

        if enable_watchdog:
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop, name="tlsgen-watchdog", daemon=True
            )
            self._watchdog_thread.start()

    def _active_pids_locked(self) -> list[int]:
        return [
            st.proc.pid
            for st in self._streams.values()
            if st.proc is not None and st.proc.poll() is None
        ]

    def shutdown(self) -> None:
        """Cleanly stop watchdog, engine subprocesses, and AnyIP routes."""
        self._stop_watchdog.set()
        if self._watchdog_thread and self._watchdog_thread.is_alive():
            self._watchdog_thread.join(timeout=2.0)
        with self._lock:
            has_live = bool(self._active_pids_locked())
        if has_live:
            try:
                self.stop_engine(force=True, drain_timeout_sec=2.0)
            except Exception:
                pass
        self.net_manager.reap_orphaned_routes()

    def _watchdog_loop(self) -> None:
        while not self._stop_watchdog.wait(1.0):
            should_reap = False
            with self._lock:
                if (
                    self._state == "RUNNING"
                    and self._auto_cleanup_on_disconnect
                    and (time.monotonic() - self._last_heartbeat) > self.heartbeat_timeout_sec
                ):
                    should_reap = True
            if should_reap:
                logger.warning(
                    "Heartbeat watchdog timeout (>%.1fs); stopping engine and reaping proto 199 routes.",
                    self.heartbeat_timeout_sec,
                )
                try:
                    self.stop_engine(force=False, drain_timeout_sec=3.0)
                except Exception as exc:
                    logger.error("Watchdog engine stop error: %s", exc)
                self.net_manager.reap_orphaned_routes()
                with self._lock:
                    self._state = "IDLE"
                    self._active_run_id = None

    def get_health(self) -> dict[str, Any]:
        mem = self.sys_monitor.get_mem_info()
        with self._lock:
            pids = self._active_pids_locked()
            pid = pids[0] if pids else None
            state = self._state
            run_id = self._active_run_id
        engine_path = Path(self.engine_bin)
        return {
            "status": "ok",
            "role": self.role,
            "hostname": socket.gethostname(),
            "cpu_count": self.sys_monitor.get_cpu_count(),
            "mem_total_mb": mem["mem_total_mb"],
            "mem_avail_mb": mem["mem_avail_mb"],
            "openssl_version": ssl.OPENSSL_VERSION,
            "rlimit_nofile": self.sys_monitor.get_rlimit_nofile(),
            "sysctl": self.sys_monitor.get_sysctl_info(),
            "conntrack": self.sys_monitor.get_conntrack_info(),
            "state": state,
            "active_run_id": run_id,
            "engine_pid": pid,
            "engine_pids": pids,
            "engine_bin": self.engine_bin,
            "engine_available": engine_path.exists() and os.access(engine_path, os.X_OK),
        }

    def get_interfaces(self) -> dict[str, Any]:
        return self.net_manager.discover_interfaces()

    def get_ports_listening(self) -> dict[str, Any]:
        return {
            "listening": self.sys_monitor.get_listening_ports(),
            "reserved_ports": RESERVED_PORTS_DISPLAY,
        }

    def get_capabilities(self, refresh: bool = False) -> dict[str, Any]:
        if self._capabilities_cache is not None and not refresh:
            return self._capabilities_cache
        if not Path(self.engine_bin).exists():
            raise FileNotFoundError(f"Engine binary not found at {self.engine_bin}")
        proc = subprocess.run(
            [self.engine_bin, "--capabilities"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"tlsgen-engine --capabilities exited {proc.returncode}: {proc.stderr.strip()}"
            )
        caps = json.loads(proc.stdout)
        self._capabilities_cache = caps
        return caps

    def validate(self, payload: dict[str, Any]) -> dict[str, Any]:
        run_config = payload.get("run_config", payload)
        raw_role = payload.get("role")
        role = _validate_role(raw_role if raw_role is not None else self.role)
        errors: list[str] = []
        warnings: list[str] = []

        network = run_config.get("network", {})
        load = run_config.get("load", {})
        tls_cfg = run_config.get("tls", {})

        req_iface = str(
            network.get(f"{role}_interface", network.get("interface", "eth0"))
        )
        local_cidr = str(
            network.get(f"{role}_cidr", network.get("local_cidr", ""))
        )
        peer_role = "server" if role == "client" else "client"
        peer_cidr = str(
            network.get(f"{peer_role}_cidr", network.get("peer_cidr", ""))
        )

        interfaces_info = self.net_manager.discover_interfaces()
        iface_res: dict[str, Any] | None = None
        try:
            iface_res = self.net_manager.resolve_interface(req_iface, interfaces_info)
        except NetConfigError as exc:
            errors.append(str(exc))

        if local_cidr:
            errors.extend(
                self.net_manager.validate_cidrs(local_cidr, peer_cidr or None, interfaces_info)
            )
        else:
            errors.append(f"Missing {role}_cidr in network configuration.")

        server_ports = network.get("server_ports", [])
        if role == "server":
            listening = self.sys_monitor.get_listening_ports()
            errors.extend(self.net_manager.validate_ports(server_ports, listening))

        # RAM & conntrack estimation
        max_concurrent = int(load.get("max_concurrent", 1000) or 1000)
        io_chunk_bytes = int(load.get("io_chunk_bytes", 4096) or 4096)
        mode = str(load.get("mode", "cps"))
        per_conn_kb = 8.0 + (io_chunk_bytes / 1024.0 if mode in ("bulk", "keepalive") else 0.5)
        estimated_ram_mb = round((max_concurrent * per_conn_kb) / 1024.0 + 64.0, 2)
        mem = self.sys_monitor.get_mem_info()
        avail_mb = mem.get("mem_avail_mb", 0.0)
        if avail_mb > 0 and estimated_ram_mb > avail_mb * 0.75:
            errors.append(
                f"Estimated RAM ({estimated_ram_mb:.1f} MB) exceeds 75% of available VM RAM "
                f"({avail_mb:.1f} MB)."
            )

        conntrack = self.sys_monitor.get_conntrack_info()
        if conntrack.get("loaded") and conntrack.get("max"):
            ct_max = int(conntrack["max"])
            if max_concurrent > int(ct_max * 0.8):
                warnings.append(
                    f"nf_conntrack_max ({ct_max}) may saturate under max_concurrent={max_concurrent}."
                )

        # Invoke tlsgen-engine --validate if binary is available
        if Path(self.engine_bin).exists():
            engine_res = self._invoke_engine_validate(role, run_config, tls_cfg)
            if not engine_res.get("valid", False):
                errors.extend(engine_res.get("errors", []))
            warnings.extend(engine_res.get("warnings", []))
        else:
            errors.append(f"tlsgen-engine binary not found at {self.engine_bin}")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "estimated_ram_mb": estimated_ram_mb,
            "interface_resolution": iface_res,
        }

    def _invoke_engine_validate(
        self, role: str, run_config: dict[str, Any], tls_cfg: dict[str, Any]
    ) -> dict[str, Any]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="tlsgen-val-"))
        os.chmod(tmp_dir, 0o700)
        try:
            pki = tls_cfg.get("pki", {})
            pki_paths = _materialize_pki_to_dir(tmp_dir, pki)
            cfg_copy = json.loads(json.dumps(run_config))
            cfg_copy["role"] = role
            if pki_paths:
                cfg_copy.setdefault("tls", {}).setdefault("pki", {}).update(pki_paths)
            cfg_path = _write_secret_file(tmp_dir, "validate.json", json.dumps(cfg_copy))
            proc = subprocess.run(
                [self.engine_bin, "--validate", "--config", cfg_path],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            raw = proc.stdout.strip() or proc.stderr.strip()
            if raw:
                try:
                    parsed = json.loads(raw)
                    return {
                        "valid": bool(parsed.get("valid", proc.returncode == 0)),
                        "errors": list(parsed.get("errors", [])),
                        "warnings": list(parsed.get("warnings", [])),
                    }
                except json.JSONDecodeError:
                    pass
            if proc.returncode == 0:
                return {"valid": True, "errors": [], "warnings": []}
            return {
                "valid": False,
                "errors": [raw or f"tlsgen-engine --validate failed with exit code {proc.returncode}"],
                "warnings": [],
            }
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def setup_routes(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_routes = payload.get("routes")
        if isinstance(raw_routes, list):
            if not raw_routes:
                raise NetConfigError("routes list cannot be empty.")
            for item in raw_routes:
                if not isinstance(item, dict) or not item.get("local_cidr") or not item.get("peer_cidr") or not item.get("peer_gateway_ip"):
                    raise NetConfigError("Each route entry requires local_cidr, peer_cidr, and peer_gateway_ip.")
            result = self.net_manager.setup_routes_batch(raw_routes)
        else:
            interface = str(payload.get("interface", "eth0"))
            local_cidr = str(payload.get("local_cidr", ""))
            peer_cidr = str(payload.get("peer_cidr", ""))
            peer_gateway_ip = str(payload.get("peer_gateway_ip", ""))
            if not local_cidr or not peer_cidr or not peer_gateway_ip:
                raise NetConfigError("local_cidr, peer_cidr, and peer_gateway_ip are required.")
            result = self.net_manager.setup_routes(
                interface=interface,
                local_cidr=local_cidr,
                peer_cidr=peer_cidr,
                peer_gateway_ip=peer_gateway_ip,
            )
        with self._lock:
            self._active_iface = result["resolved_interface"]
            if "auto_cleanup_on_disconnect" in payload:
                self._auto_cleanup_on_disconnect = bool(payload["auto_cleanup_on_disconnect"])
        return result

    def cleanup_routes(self) -> dict[str, Any]:
        return self.net_manager.reap_orphaned_routes()

    def _start_single_stream(self, item: dict[str, Any]) -> dict[str, Any]:
        raw_run_id = item.get("run_id")
        run_id = _validate_run_id(raw_run_id if raw_run_id is not None else f"run-{int(time.time())}")
        raw_sid = item.get("stream_id", "default")
        stream_id = _validate_run_id(raw_sid)
        profile_name = str(item.get("profile_name") or item.get("engine_config", {}).get("name") or stream_id)
        raw_role = item.get("role")
        role = _validate_role(raw_role if raw_role is not None else self.role)
        engine_config = item.get("engine_config")
        if not isinstance(engine_config, dict):
            raise ValueError("engine_config must be a JSON object.")
        pki_bundle = item.get("pki_bundle") or {}
        ready_timeout = float(item.get("ready_timeout_sec", 10.0))
        auto_cleanup = bool(item.get("auto_cleanup_on_disconnect", True))

        with self._lock:
            # Clear stale completed streams if starting a brand-new run_id
            if self._active_run_id != run_id and not self._active_pids_locked():
                for old in self._streams.values():
                    self._cleanup_stream_temp_locked(old)
                self._streams.clear()

            existing = self._streams.get(stream_id)
            if existing is not None and existing.proc is not None and existing.proc.poll() is None:
                raise RuntimeError(
                    f"Engine already running for stream '{stream_id}' (pid={existing.proc.pid}, run_id={self._active_run_id})"
                )
            if not Path(self.engine_bin).exists():
                raise FileNotFoundError(f"Engine binary not found at {self.engine_bin}")

            tmp_dir = Path(tempfile.mkdtemp(prefix=f"tlsgen-{run_id}-{stream_id}-"))
            os.chmod(tmp_dir, 0o700)
            cfg_copy = json.loads(json.dumps(engine_config))
            if isinstance(pki_bundle, dict) and pki_bundle:
                pki_paths = _materialize_pki_to_dir(tmp_dir, pki_bundle)
                cfg_copy.setdefault("tls", {}).setdefault("pki", {}).update(pki_paths)
            cfg_path = _write_secret_file(tmp_dir, "engine_config.json", json.dumps(cfg_copy))

            st = _EngineStream(stream_id=stream_id, profile_name=profile_name, run_id=run_id)
            st.temp_dir = tmp_dir
            st.state = "STARTING"
            self._streams[stream_id] = st
            self._active_run_id = run_id
            self._auto_cleanup_on_disconnect = auto_cleanup
            self._last_heartbeat = time.monotonic()
            self._state = "STARTING" if not self._active_pids_locked() else "RUNNING"

            proc = subprocess.Popen(
                [self.engine_bin, "--run", "--role", role, "--config", cfg_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            st.proc = proc
            st.stdout_thread = threading.Thread(
                target=self._read_stdout_loop,
                args=(st, proc, run_id),
                name=f"engine-stdout-{stream_id[:16]}",
                daemon=True,
            )
            st.stderr_thread = threading.Thread(
                target=self._read_stderr_loop,
                args=(st, proc),
                name=f"engine-stderr-{stream_id[:16]}",
                daemon=True,
            )
            st.stdout_thread.start()
            st.stderr_thread.start()

        deadline = time.monotonic() + ready_timeout
        while time.monotonic() < deadline:
            if st.ready_event.wait(timeout=0.1):
                with self._lock:
                    st.state = "RUNNING"
                    self._state = "RUNNING"
                return {"pid": proc.pid, "ready": True, "run_id": run_id, "stream_id": stream_id}
            if proc.poll() is not None:
                break

        rc = proc.poll()
        if rc is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
            rc = proc.poll()

        with self._lock:
            stderr_tail = "\n".join(st.recent_stderr)
            self._cleanup_stream_temp_locked(st)
            st.proc = None
            st.state = "ERROR"
            st.last_exit_code = rc
            if not self._active_pids_locked():
                self._state = "ERROR"

        raise RuntimeError(
            f"tlsgen-engine ({stream_id}) failed to emit ready event (rc={rc}): {stderr_tail or 'timeout'}"
        )

    def start_engine(self, payload: dict[str, Any]) -> dict[str, Any]:
        streams_req = payload.get("streams")
        if isinstance(streams_req, list):
            if not streams_req:
                raise ValueError("streams list cannot be empty.")
            started: list[dict[str, Any]] = []
            try:
                for item in streams_req:
                    if not isinstance(item, dict):
                        raise ValueError("Each stream entry must be a JSON object.")
                    merged = {
                        "run_id": payload.get("run_id"),
                        "role": payload.get("role"),
                        "auto_cleanup_on_disconnect": payload.get("auto_cleanup_on_disconnect", True),
                        **item,
                    }
                    started.append(self._start_single_stream(merged))
                return {
                    "ready": True,
                    "run_id": started[0]["run_id"],
                    "pid": started[0]["pid"],
                    "streams": started,
                }
            except Exception:
                # Roll back any already started streams in this batch
                for s in started:
                    try:
                        self.stop_engine(force=True, drain_timeout_sec=2.0, stream_id=s["stream_id"])
                    except Exception:
                        pass
                self.net_manager.reap_orphaned_routes()
                raise

        try:
            return self._start_single_stream(payload)
        except Exception:
            with self._lock:
                has_live = bool(self._active_pids_locked())
            if not has_live:
                self.net_manager.reap_orphaned_routes()
            raise

    def _read_stdout_loop(self, st: _EngineStream, proc: subprocess.Popen[str], run_id: str) -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                text = line.strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    logger.debug("Non-JSON engine stdout (%s): %s", st.stream_id, text)
                    continue
                if isinstance(msg, dict):
                    if msg.get("event") == "ready":
                        st.ready_event.set()
                    else:
                        with self._lock:
                            st.latest_telemetry = msg
        finally:
            rc = proc.wait()
            crashed_flag = False
            with self._lock:
                if st.proc is proc:
                    st.last_exit_code = rc
                    if st.state == "RUNNING":
                        if rc == 0:
                            st.state = "STOPPED"
                        else:
                            st.state = "CRASHED"
                            crashed_flag = True
                    self._cleanup_stream_temp_locked(st)
                    self._refresh_aggregate_state_locked()
            if crashed_flag and rc not in (0, -signal.SIGTERM, -signal.SIGUSR1):
                logger.error(
                    "Engine crashed unexpectedly (rc=%s, run_id=%s, stream=%s); stopping peers & reaping proto 199 routes.",
                    rc,
                    run_id,
                    st.stream_id,
                )
                self.stop_engine(force=True, drain_timeout_sec=2.0)
                self.net_manager.reap_orphaned_routes()
                with self._lock:
                    st.state = "CRASHED"
                    self._state = "CRASHED"

    def _read_stderr_loop(self, st: _EngineStream, proc: subprocess.Popen[str]) -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            stripped = line.rstrip("\r\n")
            if stripped:
                st.recent_stderr.append(stripped)

    def _cleanup_stream_temp_locked(self, st: _EngineStream) -> None:
        if st.temp_dir is not None:
            shutil.rmtree(st.temp_dir, ignore_errors=True)
            st.temp_dir = None

    def _refresh_aggregate_state_locked(self) -> None:
        if not self._streams:
            self._state = "IDLE"
            return
        states = [st.state for st in self._streams.values()]
        if "CRASHED" in states:
            self._state = "CRASHED"
        elif "STARTING" in states or "RUNNING" in states:
            self._state = "RUNNING"
        elif "STOPPING" in states:
            self._state = "STOPPING"
        elif all(s == "STOPPED" for s in states):
            self._state = "STOPPED"
        elif "ERROR" in states:
            self._state = "ERROR"
        else:
            self._state = "IDLE"

    def stop_engine(
        self,
        force: bool = False,
        drain_timeout_sec: float = 10.0,
        stream_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if stream_id is not None:
                targets = [self._streams[stream_id]] if stream_id in self._streams else []
            else:
                targets = list(self._streams.values())

            if not targets:
                if stream_id is None:
                    self._state = "IDLE"
                return {
                    "stopped": True,
                    "exit_code": None,
                    "final_telemetry": self.get_telemetry(),
                }

            procs_to_wait: list[tuple[_EngineStream, subprocess.Popen[str]]] = []
            sig = signal.SIGUSR1 if force else signal.SIGTERM
            for st in targets:
                proc = st.proc
                if proc is not None and proc.poll() is None:
                    st.state = "STOPPING"
                    try:
                        proc.send_signal(sig)
                    except ProcessLookupError:
                        pass
                    procs_to_wait.append((st, proc))
            if stream_id is None:
                self._state = "STOPPING"

        timeout = min(drain_timeout_sec, 3.0) if force else drain_timeout_sec
        deadline = time.monotonic() + timeout
        for _st, proc in procs_to_wait:
            rem = max(0.05, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass

        for st, _proc in procs_to_wait:
            if st.stdout_thread and st.stdout_thread.is_alive():
                st.stdout_thread.join(timeout=1.0)

        last_rc: int | None = None
        with self._lock:
            for st in targets:
                if st.proc is not None:
                    last_rc = st.proc.poll()
                    st.last_exit_code = last_rc
                    st.proc = None
                self._cleanup_stream_temp_locked(st)
                if st.state != "CRASHED":
                    st.state = "IDLE"
            if stream_id is None:
                self._state = "IDLE"
            else:
                self._refresh_aggregate_state_locked()
            final_tel = self.get_telemetry()

        return {
            "stopped": True,
            "exit_code": last_rc,
            "final_telemetry": final_tel,
        }

    def heartbeat(self, run_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._last_heartbeat = time.monotonic()
            return {
                "ok": True,
                "state": self._state,
                "active_run_id": self._active_run_id,
                "run_id_match": run_id is None or run_id == self._active_run_id,
            }

    def get_telemetry(self) -> dict[str, Any]:
        with self._lock:
            streams = list(self._streams.values())
            pids = self._active_pids_locked()
            run_id = self._active_run_id
            iface = self._active_iface
            (
                agg_state,
                agg_stats,
                agg_lat,
                agg_brk,
                agg_errs,
                by_stream,
                last_exit_code,
                stderr_tail,
                ts_ms,
            ) = _aggregate_stream_telemetry(streams)
            if self._state in ("IDLE", "STOPPING", "CRASHED") and not pids:
                engine_state = self._state if self._state != "IDLE" or not streams else agg_state
            else:
                engine_state = agg_state

        vm_health = self.sys_monitor.get_vm_health(engine_pids=pids, iface=iface)
        return {
            "ts_ms": ts_ms,
            "engine_state": engine_state,
            "active_run_id": run_id,
            "exit_code": last_exit_code,
            "stats": agg_stats,
            "latency_us": agg_lat,
            "tls_breakdown": agg_brk,
            "errors": agg_errs,
            "by_stream": by_stream,
            "recent_stderr": stderr_tail,
            "vm_health": vm_health,
        }


def make_handler(service: AgentService) -> type[BaseHTTPRequestHandler]:
    """Bind AgentService instance to a ThreadingHTTPServer request handler."""

    class AgentRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("%s - %s", self.address_string(), format % args)

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            if not raw:
                return {}
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON request body must be an object.")
            return data

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)
            try:
                if path == "/health":
                    self._send_json(HTTPStatus.OK, service.get_health())
                elif path == "/interfaces":
                    self._send_json(HTTPStatus.OK, service.get_interfaces())
                elif path == "/ports/listening":
                    self._send_json(HTTPStatus.OK, service.get_ports_listening())
                elif path == "/capabilities":
                    refresh = query.get("refresh", ["0"])[0] in ("1", "true", "yes")
                    self._send_json(HTTPStatus.OK, service.get_capabilities(refresh=refresh))
                elif path == "/telemetry":
                    self._send_json(HTTPStatus.OK, service.get_telemetry())
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            except Exception as exc:
                logger.exception("GET %s failed", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON body: {exc}"})
                return

            try:
                if path == "/validate":
                    self._send_json(HTTPStatus.OK, service.validate(body))
                elif path == "/routes/setup":
                    self._send_json(HTTPStatus.OK, service.setup_routes(body))
                elif path == "/routes/cleanup":
                    self._send_json(HTTPStatus.OK, service.cleanup_routes())
                elif path == "/engine/start":
                    self._send_json(HTTPStatus.OK, service.start_engine(body))
                elif path == "/engine/stop":
                    raw_sid = body.get("stream_id")
                    sid = _validate_run_id(str(raw_sid)) if raw_sid is not None and str(raw_sid).strip() else None
                    res = service.stop_engine(
                        force=bool(body.get("force", False)),
                        drain_timeout_sec=float(body.get("drain_timeout_sec", 10.0)),
                        stream_id=sid,
                    )
                    self._send_json(HTTPStatus.OK, res)
                elif path == "/heartbeat":
                    self._send_json(HTTPStatus.OK, service.heartbeat(body.get("run_id")))
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})
            except NetConfigError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except RuntimeError as exc:
                status = HTTPStatus.CONFLICT if "already running" in str(exc) else HTTPStatus.INTERNAL_SERVER_ERROR
                self._send_json(status, {"error": str(exc)})
            except Exception as exc:
                logger.exception("POST %s failed", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    return AgentRequestHandler


def create_server(
    host: str = "0.0.0.0",
    port: int = 9101,
    role: str = "client",
    engine_bin: str | None = None,
    service: AgentService | None = None,
) -> tuple[ThreadingHTTPServer, AgentService]:
    """Create configured ThreadingHTTPServer and AgentService."""
    svc = service or AgentService(role=role, engine_bin=engine_bin)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = ReusableThreadingHTTPServer((host, port), make_handler(svc))
    return server, svc


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS Traffic Generator VM Control Agent")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("TLSGEN_AGENT_PORT", "9101")),
    )
    parser.add_argument(
        "--role",
        choices=("client", "server"),
        default=os.environ.get("TLSGEN_AGENT_ROLE", "client"),
    )
    parser.add_argument("--engine-bin", default=None)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    server, svc = create_server(
        host=args.host, port=args.port, role=args.role, engine_bin=args.engine_bin
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    logger.info("tlsgen-agent (%s) listening on %s:%d", args.role, args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down tlsgen-agent...")
    finally:
        server.shutdown()
        server.server_close()
        svc.shutdown()


if __name__ == "__main__":
    main()
