#!/usr/bin/env python3
"""Central Orchestrator FastAPI Control Plane (:9100) + Static Web UI."""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from orchestrator.exporter import (
    RunExporter,
    _safe_slug,
    default_run_config,
    normalize_imported_bundle,
    normalize_imported_profile,
)
from orchestrator.validator import (
    compute_capability_intersection,
    generate_ephemeral_pki,
    merge_side_tls,
    run_biopair_dryrun,
    validate_multi_profile_conflicts,
    validate_structural,
)

logger = logging.getLogger("tlsgen_orchestrator")


class RunState(str, Enum):
    IDLE = "IDLE"
    VALIDATING = "VALIDATING"
    SETTING_UP = "SETTING_UP"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    ERROR = "ERROR"


def _extract_host_ip(agent_url: str, iface_info: dict[str, Any] | None, resolved_iface: str | None) -> str:
    """Resolve the VM data-plane IPv4 from agent /interfaces or agent URL host."""
    if iface_info and resolved_iface:
        for iface in iface_info.get("interfaces", []):
            if iface.get("name") == resolved_iface and iface.get("ipv4_addrs"):
                return str(iface["ipv4_addrs"][0])
    parsed = urlparse(agent_url)
    return parsed.hostname or "127.0.0.1"


def _extract_profiles_payload(payload: Any) -> tuple[str, list[dict[str, Any]], bool]:
    """Normalize single-profile run_config or multi-profile bundle payload into stream specs."""
    if not isinstance(payload, dict):
        raise ValueError("Run payload must be a JSON object.")

    if "profiles" in payload and not ("network" in payload and "tls" in payload and "load" in payload and "run_config" not in payload):
        raw_profiles = payload.get("profiles")
        if not isinstance(raw_profiles, list) or not raw_profiles:
            raise ValueError("'profiles' must be a non-empty array of profile configurations.")
        run_name = str(payload.get("name") or payload.get("run_name") or "Multi-Profile Run").strip() or "Multi-Profile Run"
        specs: list[dict[str, Any]] = []
        used_ids: set[str] = set()
        for idx, entry in enumerate(raw_profiles):
            if not isinstance(entry, dict):
                raise ValueError(f"Profile entry at index {idx} must be a JSON object.")
            if entry.get("enabled", True) is False:
                continue
            cfg = copy.deepcopy(entry.get("config") if isinstance(entry.get("config"), dict) else entry)
            cfg.pop("enabled", None)
            prof_name = str(entry.get("profile_name") or entry.get("name") or cfg.get("name") or f"Profile {idx + 1}").strip()
            cfg["name"] = prof_name
            raw_sid = str(entry.get("stream_id") or "").strip()
            if not raw_sid:
                slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", prof_name).strip("_-")[:36] or "profile"
                raw_sid = f"p{idx}_{slug}"
            raw_sid = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_sid).strip("._-")[:72] or f"p{idx}"
            sid = raw_sid
            suffix = 1
            while sid in used_ids:
                sid = f"{raw_sid[:64]}_{suffix}"
                suffix += 1
            used_ids.add(sid)
            specs.append({"stream_id": sid, "profile_name": prof_name, "config": cfg})
        if not specs:
            raise ValueError("At least one enabled profile is required in 'profiles'.")
        return run_name, specs, True

    cfg = copy.deepcopy(payload.get("run_config", payload))
    if not isinstance(cfg, dict):
        raise ValueError("'run_config' must be a JSON object.")
    prof_name = str(cfg.get("name") or "default").strip() or "default"
    raw_sid = str(cfg.get("stream_id") or "default").strip() or "default"
    sid = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_sid).strip("._-")[:72] or "default"
    return prof_name, [{"stream_id": sid, "profile_name": prof_name, "config": cfg}], False


def _build_engine_side_config(
    run_config: dict[str, Any], side: str, resolved_iface: str, pki_bundle: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build per-role RunConfig preserving canonical tls schema for tlsgen-engine --run."""
    net = copy.deepcopy(run_config.get("network", {}))
    net["interface"] = resolved_iface
    net[f"{side}_interface"] = resolved_iface
    tls_raw = copy.deepcopy(run_config.get("tls", {}))
    if pki_bundle:
        pki_dst = tls_raw.setdefault("pki", {})
        for k in ("ca_pem", "server_cert_pem", "server_key_pem", "client_cert_pem", "client_key_pem", "ocsp_response_b64"):
            if pki_bundle.get(k):
                pki_dst[k] = pki_bundle[k]
        if not pki_dst.get("ocsp_response_b64") and pki_bundle.get("ocsp_staple_b64"):
            pki_dst["ocsp_response_b64"] = pki_bundle["ocsp_staple_b64"]
    return {
        "role": side,
        "name": run_config.get("name", ""),
        "allow_mismatch_negative_test": bool(run_config.get("allow_mismatch_negative_test", False)),
        "network": net,
        "load": copy.deepcopy(run_config.get("load", {})),
        "tls": tls_raw,
    }


def _normalize_agent_url(
    raw_url: str | None, host: str | None, port: Any, label: str
) -> str:
    """Validate and normalize a VM agent URL or host/port pair into http(s)://host:port."""
    if raw_url is not None and str(raw_url).strip():
        candidate = str(raw_url).strip()
        if any(ch.isspace() for ch in candidate):
            raise ValueError(f"{label} target must not contain whitespace.")
        if "://" not in candidate:
            candidate = f"http://{candidate}"
        parsed = urlparse(candidate)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"{label} URL scheme must be http or https.")
        if not parsed.hostname:
            raise ValueError(f"{label} host/IP is required.")
        try:
            p_num = parsed.port if parsed.port is not None else int(port or 9101)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} port must be an integer in 1..65535.") from exc
        if p_num < 1 or p_num > 65535:
            raise ValueError(f"{label} port must be in 1..65535.")
        h = parsed.hostname
        if ":" in h and not h.startswith("["):
            h = f"[{h}]"
        return f"{parsed.scheme}://{h}:{p_num}"

    h_str = str(host or "").strip()
    if not h_str or any(ch.isspace() for ch in h_str):
        raise ValueError(f"{label} host/IP is required.")
    if "://" in h_str:
        return _normalize_agent_url(h_str, None, port, label)
    try:
        p_num = int(port if port not in (None, "") else 9101)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} port must be an integer in 1..65535.") from exc
    if p_num < 1 or p_num > 65535:
        raise ValueError(f"{label} port must be in 1..65535.")
    if ":" in h_str and not h_str.startswith("["):
        # Check if host:port was passed in host field
        if h_str.count(":") == 1:
            part_h, part_p = h_str.split(":", 1)
            return _normalize_agent_url(None, part_h, part_p, label)
        h_str = f"[{h_str}]"
    return f"http://{h_str}:{p_num}"


class OrchestratorManager:
    """Coordinates Client/Server VM agents, strict state machine, heartbeat, and SSE telemetry."""

    def __init__(
        self,
        client_agent_url: str,
        server_agent_url: str,
        data_dir: str | Path | None = None,
        engine_bin: str | None = None,
        heartbeat_interval_sec: float = 5.0,
        telemetry_interval_sec: float = 1.0,
    ) -> None:
        self.default_client_agent_url = client_agent_url.rstrip("/")
        self.default_server_agent_url = server_agent_url.rstrip("/")
        self.client_agent_url = self.default_client_agent_url
        self.server_agent_url = self.default_server_agent_url
        self.exporter = RunExporter(data_dir)
        self.engine_bin = engine_bin
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self.telemetry_interval_sec = telemetry_interval_sec

        self._lock = asyncio.Lock()
        self.state: RunState = RunState.IDLE
        self.last_error: str | None = None
        self.routes_active: bool = False
        self.current_run: dict[str, Any] | None = None
        self.latest_snapshot: dict[str, Any] | None = None
        self.last_validation: dict[str, Any] | None = None

        self._http_session: aiohttp.ClientSession | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._telemetry_task: asyncio.Task[None] | None = None
        self._sse_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._prev_bytes: dict[str, tuple[float, int, int]] = {}

    async def startup(self) -> None:
        timeout = aiohttp.ClientTimeout(total=20, connect=5)
        self._http_session = aiohttp.ClientSession(timeout=timeout)

    async def shutdown(self) -> None:
        await self._cancel_background_tasks()
        if self._http_session is not None:
            await self._http_session.close()
            self._http_session = None

    async def _cancel_background_tasks(self) -> None:
        for attr in ("_heartbeat_task", "_telemetry_task"):
            task = getattr(self, attr)
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            setattr(self, attr, None)

    def _session(self) -> aiohttp.ClientSession:
        if self._http_session is None:
            raise RuntimeError("Orchestrator HTTP session is not initialized.")
        return self._http_session

    async def _agent_get(self, base_url: str, path: str) -> dict[str, Any]:
        url = f"{base_url}{path}"
        async with self._session().get(url) as resp:
            data = await resp.json(content_type=None)
            if resp.status >= 400:
                msg = data.get("error", f"HTTP {resp.status}") if isinstance(data, dict) else str(data)
                raise RuntimeError(f"Agent GET {url} failed ({resp.status}): {msg}")
            return data

    async def _agent_post(self, base_url: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{base_url}{path}"
        async with self._session().post(url, json=payload or {}) as resp:
            data = await resp.json(content_type=None)
            if resp.status >= 400:
                msg = data.get("error", f"HTTP {resp.status}") if isinstance(data, dict) else str(data)
                raise RuntimeError(f"Agent POST {url} failed ({resp.status}): {msg}")
            return data

    async def _safe_agent_get(self, base_url: str, path: str) -> tuple[dict[str, Any] | None, str | None]:
        try:
            return await self._agent_get(base_url, path), None
        except Exception as exc:
            return None, str(exc)

    async def get_cluster_status(self) -> dict[str, Any]:
        """Aggregate health, interfaces, listening ports, and capability intersection from both VMs."""
        (
            (c_health, c_h_err),
            (s_health, s_h_err),
            (c_ifaces, _),
            (s_ifaces, _),
            (c_ports, _),
            (s_ports, _),
            (c_caps, c_c_err),
            (s_caps, s_c_err),
        ) = await asyncio.gather(
            self._safe_agent_get(self.client_agent_url, "/health"),
            self._safe_agent_get(self.server_agent_url, "/health"),
            self._safe_agent_get(self.client_agent_url, "/interfaces"),
            self._safe_agent_get(self.server_agent_url, "/interfaces"),
            self._safe_agent_get(self.client_agent_url, "/ports/listening"),
            self._safe_agent_get(self.server_agent_url, "/ports/listening"),
            self._safe_agent_get(self.client_agent_url, "/capabilities"),
            self._safe_agent_get(self.server_agent_url, "/capabilities"),
        )

        capabilities_intersection: dict[str, Any] | None = None
        if c_caps and s_caps:
            capabilities_intersection = compute_capability_intersection(c_caps, s_caps)
        elif c_caps or s_caps:
            one = c_caps or s_caps
            capabilities_intersection = compute_capability_intersection(one, one)

        return {
            "state": self.state.value,
            "last_error": self.last_error,
            "routes_active": self.routes_active,
            "active_run_id": self.current_run.get("run_id") if self.current_run else None,
            "default_client_agent_url": self.default_client_agent_url,
            "default_server_agent_url": self.default_server_agent_url,
            "client": {
                "url": self.client_agent_url,
                "reachable": c_health is not None,
                "error": c_h_err,
                "health": c_health,
                "interfaces": c_ifaces,
                "ports": c_ports,
                "capabilities_error": c_c_err,
            },
            "server": {
                "url": self.server_agent_url,
                "reachable": s_health is not None,
                "error": s_h_err,
                "health": s_health,
                "interfaces": s_ifaces,
                "ports": s_ports,
                "capabilities_error": s_c_err,
            },
            "capabilities": capabilities_intersection,
            "default_config": default_run_config(),
        }

    async def update_targets(self, client_url: str, server_url: str) -> dict[str, Any]:
        async with self._lock:
            if self.state not in (RunState.IDLE, RunState.ERROR):
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot change VM targets while orchestrator state is {self.state.value}.",
                )
            self.client_agent_url = client_url.rstrip("/")
            self.server_agent_url = server_url.rstrip("/")
            self._prev_bytes.clear()
            self.last_validation = None
            self.last_error = None
        return await self.get_cluster_status()

    async def _run_full_validation(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute 3-stage validation across single or multiple profiles, VMs, and BIO_pair."""
        run_name, specs, is_multi = _extract_profiles_payload(payload)
        show_prefix = len(specs) > 1 or is_multi

        (
            (c_health, c_h_err),
            (s_health, s_h_err),
            (c_ifaces, c_i_err),
            (s_ifaces, s_i_err),
            (s_ports, _),
        ) = await asyncio.gather(
            self._safe_agent_get(self.client_agent_url, "/health"),
            self._safe_agent_get(self.server_agent_url, "/health"),
            self._safe_agent_get(self.client_agent_url, "/interfaces"),
            self._safe_agent_get(self.server_agent_url, "/interfaces"),
            self._safe_agent_get(self.server_agent_url, "/ports/listening"),
        )

        errors: list[str] = []
        warnings: list[str] = []

        if c_health is None:
            errors.append(f"Client VM agent unreachable ({self.client_agent_url}): {c_h_err}")
        if s_health is None:
            errors.append(f"Server VM agent unreachable ({self.server_agent_url}): {s_h_err}")
        if c_i_err:
            warnings.append(f"Client /interfaces warning: {c_i_err}")
        if s_i_err:
            warnings.append(f"Server /interfaces warning: {s_i_err}")

        listening_list = (s_ports or {}).get("listening", [])

        async def _validate_one(spec: dict[str, Any]) -> dict[str, Any]:
            prof_cfg = spec["config"]
            prof_label = spec["profile_name"]
            prefix = f"[{prof_label}] " if show_prefix else ""

            stage1 = validate_structural(
                run_config=prof_cfg,
                client_info=c_ifaces,
                server_info=s_ifaces,
                client_health=c_health,
                server_health=s_health,
                server_listening=listening_list,
            )
            local_errors = [f"{prefix}{e}" for e in stage1["errors"]]
            local_warnings = [f"{prefix}{w}" for w in stage1["warnings"]]

            cfg_for_agents = copy.deepcopy(prof_cfg)
            pki = cfg_for_agents.get("tls", {}).get("pki", {})
            if pki.get("mode", "auto_ephemeral") == "auto_ephemeral":
                sni_cfg = cfg_for_agents.get("tls", {}).get("sni", {})
                sni_hosts = []
                if sni_cfg.get("mode") == "fixed" and sni_cfg.get("value"):
                    sni_hosts.append(sni_cfg["value"])
                elif sni_cfg.get("mode") == "list" and sni_cfg.get("list"):
                    sni_hosts.extend(sni_cfg["list"][:8])
                if not sni_hosts:
                    sni_hosts = ["tls.lab.local"]
                server_tls_merged = merge_side_tls(cfg_for_agents.get("tls", {}), "server")
                want_ocsp_staple = bool(
                    (server_tls_merged.get("ocsp_stapling") or {}).get("server_staple", False)
                )
                gen_pki = await asyncio.to_thread(
                    generate_ephemeral_pki,
                    {
                        "key_type": pki.get("key_type", "ECDSA-P256"),
                        "server_cidr": cfg_for_agents.get("network", {}).get("server_cidr", "172.21.0.0/24"),
                        "sni_hosts": sni_hosts,
                        "generate_client_cert": True,
                        "generate_ocsp_staple": want_ocsp_staple,
                    },
                    engine_bin=self.engine_bin,
                )
                cfg_for_agents.setdefault("tls", {}).setdefault("pki", {}).update(gen_pki)

            c_val: dict[str, Any] | None = None
            s_val: dict[str, Any] | None = None
            if c_health is not None and s_health is not None:
                c_res, s_res = await asyncio.gather(
                    self._agent_post(
                        self.client_agent_url,
                        "/validate",
                        {"role": "client", "run_config": cfg_for_agents},
                    ),
                    self._agent_post(
                        self.server_agent_url,
                        "/validate",
                        {"role": "server", "run_config": cfg_for_agents},
                    ),
                    return_exceptions=True,
                )
                if isinstance(c_res, Exception):
                    local_errors.append(f"{prefix}Client VM validation call failed: {c_res}")
                else:
                    c_val = c_res
                    if not c_res.get("valid", False):
                        local_errors.extend([f"{prefix}[Client VM] {e}" for e in c_res.get("errors", [])])
                    local_warnings.extend([f"{prefix}[Client VM] {w}" for w in c_res.get("warnings", [])])

                if isinstance(s_res, Exception):
                    local_errors.append(f"{prefix}Server VM validation call failed: {s_res}")
                else:
                    s_val = s_res
                    if not s_res.get("valid", False):
                        local_errors.extend([f"{prefix}[Server VM] {e}" for e in s_res.get("errors", [])])
                    local_warnings.extend([f"{prefix}[Server VM] {w}" for w in s_res.get("warnings", [])])

            biopair = await asyncio.to_thread(
                run_biopair_dryrun, cfg_for_agents, engine_bin=self.engine_bin
            )
            if biopair.get("ran") and not biopair.get("valid", False):
                if cfg_for_agents.get("allow_mismatch_negative_test"):
                    local_warnings.extend(
                        [f"{prefix}[Negative Test BIO_pair] {e}" for e in biopair.get("errors", [])]
                    )
                else:
                    local_errors.extend([f"{prefix}[BIO_pair Dry-Run] {e}" for e in biopair.get("errors", [])])
            local_warnings.extend([f"{prefix}{w}" for w in biopair.get("warnings", [])])

            net_cfg = prof_cfg.get("network", {})
            c_iface_dict = (c_val or {}).get("interface_resolution") or stage1["interface_resolution"]["client"] or {}
            s_iface_dict = (s_val or {}).get("interface_resolution") or stage1["interface_resolution"]["server"] or {}
            c_res_iface = c_iface_dict.get("resolved_interface") or c_iface_dict.get("resolved") or str(net_cfg.get("client_interface", "eth0"))
            s_res_iface = s_iface_dict.get("resolved_interface") or s_iface_dict.get("resolved") or str(net_cfg.get("server_interface", "eth0"))

            return {
                "stream_id": spec["stream_id"],
                "profile_name": prof_label,
                "errors": local_errors,
                "warnings": local_warnings,
                "stage1": stage1,
                "biopair": biopair,
                "c_iface_dict": c_iface_dict,
                "s_iface_dict": s_iface_dict,
                "c_res_iface": c_res_iface,
                "s_res_iface": s_res_iface,
                "c_vm_ip": _extract_host_ip(self.client_agent_url, c_ifaces, c_res_iface),
                "s_vm_ip": _extract_host_ip(self.server_agent_url, s_ifaces, s_res_iface),
                "resolved_config": cfg_for_agents,
                "raw_config": prof_cfg,
                "pki_bundle": cfg_for_agents.get("tls", {}).get("pki", {}),
                "auto_cleanup": bool(net_cfg.get("auto_cleanup_routes", True)),
            }

        per_stream = await asyncio.gather(*(_validate_one(spec) for spec in specs))
        for item in per_stream:
            errors.extend(item["errors"])
            warnings.extend(item["warnings"])

        conflict_res: dict[str, Any] | None = None
        if len(specs) > 1:
            conflict_res = validate_multi_profile_conflicts(
                [dict(s["config"], profile_name=s["profile_name"]) for s in specs],
                client_health=c_health,
                server_health=s_health,
                server_listening=listening_list,
            )
            errors.extend(conflict_res["errors"])
            warnings.extend(conflict_res["warnings"])

        dedup_errors = list(dict.fromkeys(errors))
        dedup_warnings = list(dict.fromkeys(warnings))
        first = per_stream[0]
        scale_summary = dict(first["stage1"]["scale_estimate"])
        if conflict_res:
            scale_summary["total_estimated_ram_mb"] = conflict_res["total_estimated_ram_mb"]
            scale_summary["total_threads"] = conflict_res["total_threads"]

        return {
            "valid": len(dedup_errors) == 0,
            "errors": dedup_errors,
            "warnings": dedup_warnings,
            "run_name": run_name,
            "profile_count": len(specs),
            "scale_estimate": scale_summary,
            "interface_resolution": {
                "client": first["c_iface_dict"],
                "server": first["s_iface_dict"],
            },
            "biopair": first["biopair"],
            "conflicts": conflict_res,
            "_is_multi": is_multi or len(specs) > 1,
            "_client_interfaces": c_ifaces,
            "_server_interfaces": s_ifaces,
            "_resolved_pki": first["pki_bundle"],
            "_resolved_streams": per_stream,
        }

    async def validate_run(self, run_config: dict[str, Any]) -> dict[str, Any]:
        try:
            _extract_profiles_payload(run_config)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        async with self._lock:
            if self.state != RunState.IDLE:
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot validate while cluster state is {self.state.value}.",
                )
            self.state = RunState.VALIDATING
        try:
            res = await self._run_full_validation(run_config)
            public_res = {k: v for k, v in res.items() if not k.startswith("_")}
            self.last_validation = public_res
            return public_res
        finally:
            async with self._lock:
                if self.state == RunState.VALIDATING:
                    self.state = RunState.IDLE

    async def start_run(self, run_config: dict[str, Any]) -> dict[str, Any]:
        try:
            _extract_profiles_payload(run_config)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        async with self._lock:
            if self.state != RunState.IDLE:
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot start run while cluster state is {self.state.value}.",
                )
            self.state = RunState.VALIDATING
            self.last_error = None

        try:
            val_res = await self._run_full_validation(run_config)
        except Exception as exc:
            async with self._lock:
                self.state = RunState.IDLE
                self.last_error = str(exc)
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        public_val = {k: v for k, v in val_res.items() if not k.startswith("_")}
        self.last_validation = public_val
        if not val_res["valid"]:
            async with self._lock:
                self.state = RunState.IDLE
            return JSONResponse(status_code=400, content={"started": False, "validation": public_val})  # type: ignore[return-value]

        # Transition VALIDATING -> SETTING_UP
        async with self._lock:
            self.state = RunState.SETTING_UP

        run_id = f"run-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        streams: list[dict[str, Any]] = val_res.get("_resolved_streams") or []
        is_multi = bool(val_res.get("_is_multi")) or len(streams) > 1
        any_auto_cleanup = any(s["auto_cleanup"] for s in streams)

        server_started = False
        client_started = False
        routes_setup = False
        try:
            # 1. Setup AnyIP routes on both VMs (legacy flat body for single profile; batch for multi)
            if not is_multi and len(streams) == 1:
                s0 = streams[0]
                net0 = s0["raw_config"].get("network", {})
                s_route_payload: dict[str, Any] = {
                    "interface": s0["s_res_iface"],
                    "local_cidr": net0["server_cidr"],
                    "peer_cidr": net0["client_cidr"],
                    "peer_gateway_ip": s0["c_vm_ip"],
                    "auto_cleanup_on_disconnect": s0["auto_cleanup"],
                }
                c_route_payload: dict[str, Any] = {
                    "interface": s0["c_res_iface"],
                    "local_cidr": net0["client_cidr"],
                    "peer_cidr": net0["server_cidr"],
                    "peer_gateway_ip": s0["s_vm_ip"],
                    "auto_cleanup_on_disconnect": s0["auto_cleanup"],
                }
            else:
                s_route_payload = {
                    "auto_cleanup_on_disconnect": any_auto_cleanup,
                    "routes": [
                        {
                            "interface": s["s_res_iface"],
                            "local_cidr": s["raw_config"]["network"]["server_cidr"],
                            "peer_cidr": s["raw_config"]["network"]["client_cidr"],
                            "peer_gateway_ip": s["c_vm_ip"],
                            "auto_cleanup_on_disconnect": s["auto_cleanup"],
                        }
                        for s in streams
                    ],
                }
                c_route_payload = {
                    "auto_cleanup_on_disconnect": any_auto_cleanup,
                    "routes": [
                        {
                            "interface": s["c_res_iface"],
                            "local_cidr": s["raw_config"]["network"]["client_cidr"],
                            "peer_cidr": s["raw_config"]["network"]["server_cidr"],
                            "peer_gateway_ip": s["s_vm_ip"],
                            "auto_cleanup_on_disconnect": s["auto_cleanup"],
                        }
                        for s in streams
                    ],
                }

            await asyncio.gather(
                self._agent_post(self.server_agent_url, "/routes/setup", s_route_payload),
                self._agent_post(self.client_agent_url, "/routes/setup", c_route_payload),
            )
            routes_setup = True
            self.routes_active = True

            # 2. Start Server Engine(s) and wait for {"event": "ready"}
            if not is_multi and len(streams) == 1:
                s0 = streams[0]
                s_start_payload: dict[str, Any] = {
                    "run_id": run_id,
                    "stream_id": s0["stream_id"],
                    "profile_name": s0["profile_name"],
                    "role": "server",
                    "engine_config": _build_engine_side_config(
                        s0["resolved_config"], "server", s0["s_res_iface"], s0["pki_bundle"]
                    ),
                    "pki_bundle": s0["pki_bundle"],
                    "auto_cleanup_on_disconnect": s0["auto_cleanup"],
                }
            else:
                s_start_payload = {
                    "run_id": run_id,
                    "auto_cleanup_on_disconnect": any_auto_cleanup,
                    "streams": [
                        {
                            "stream_id": s["stream_id"],
                            "profile_name": s["profile_name"],
                            "role": "server",
                            "engine_config": _build_engine_side_config(
                                s["resolved_config"], "server", s["s_res_iface"], s["pki_bundle"]
                            ),
                            "pki_bundle": s["pki_bundle"],
                            "auto_cleanup_on_disconnect": s["auto_cleanup"],
                        }
                        for s in streams
                    ],
                }
            await self._agent_post(self.server_agent_url, "/engine/start", s_start_payload)
            server_started = True

            # 3. Start Client Engine(s) and wait for {"event": "ready"}
            if not is_multi and len(streams) == 1:
                s0 = streams[0]
                c_start_payload: dict[str, Any] = {
                    "run_id": run_id,
                    "stream_id": s0["stream_id"],
                    "profile_name": s0["profile_name"],
                    "role": "client",
                    "engine_config": _build_engine_side_config(
                        s0["resolved_config"], "client", s0["c_res_iface"], s0["pki_bundle"]
                    ),
                    "pki_bundle": s0["pki_bundle"],
                    "auto_cleanup_on_disconnect": s0["auto_cleanup"],
                }
            else:
                c_start_payload = {
                    "run_id": run_id,
                    "auto_cleanup_on_disconnect": any_auto_cleanup,
                    "streams": [
                        {
                            "stream_id": s["stream_id"],
                            "profile_name": s["profile_name"],
                            "role": "client",
                            "engine_config": _build_engine_side_config(
                                s["resolved_config"], "client", s["c_res_iface"], s["pki_bundle"]
                            ),
                            "pki_bundle": s["pki_bundle"],
                            "auto_cleanup_on_disconnect": s["auto_cleanup"],
                        }
                        for s in streams
                    ],
                }
            await self._agent_post(self.client_agent_url, "/engine/start", c_start_payload)
            client_started = True

        except Exception as exc:
            logger.error("Run setup failed (%s): %s; rolling back...", run_id, exc)
            if client_started:
                await asyncio.gather(
                    self._agent_post(self.client_agent_url, "/engine/stop", {"force": True}),
                    return_exceptions=True,
                )
            if server_started:
                await asyncio.gather(
                    self._agent_post(self.server_agent_url, "/engine/stop", {"force": True}),
                    return_exceptions=True,
                )
            if routes_setup:
                await asyncio.gather(
                    self._agent_post(self.client_agent_url, "/routes/cleanup"),
                    self._agent_post(self.server_agent_url, "/routes/cleanup"),
                    return_exceptions=True,
                )
            self.routes_active = False
            async with self._lock:
                self.state = RunState.ERROR
                self.last_error = f"Setup failed: {exc}"
            raise HTTPException(status_code=500, detail=f"Setup failed (rolled back): {exc}") from exc

        # Transition SETTING_UP -> RUNNING
        now_ms = int(time.time() * 1000)
        self._prev_bytes.clear()
        run_record = {
            "run_id": run_id,
            "run_name": val_res.get("run_name", "Run"),
            "status": "RUNNING",
            "started_at": now_ms,
            "ended_at": None,
            "profile_order": [
                {"stream_id": s["stream_id"], "profile_name": s["profile_name"]} for s in streams
            ],
            "config": copy.deepcopy(run_config),
            "validation": public_val,
            "timeseries": [],
            "summary": {},
        }
        async with self._lock:
            self.current_run = run_record
            self.latest_snapshot = None
            self.state = RunState.RUNNING
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop(run_id))
            self._telemetry_task = asyncio.create_task(self._telemetry_poll_loop(run_id))

        return {
            "started": True,
            "run_id": run_id,
            "run_name": val_res.get("run_name", "Run"),
            "state": self.state.value,
            "profile_count": len(streams),
            "validation": public_val,
        }

    async def _heartbeat_loop(self, run_id: str) -> None:
        try:
            while self.state == RunState.RUNNING:
                await asyncio.gather(
                    self._agent_post(self.client_agent_url, "/heartbeat", {"run_id": run_id}),
                    self._agent_post(self.server_agent_url, "/heartbeat", {"run_id": run_id}),
                    return_exceptions=True,
                )
                await asyncio.sleep(self.heartbeat_interval_sec)
        except asyncio.CancelledError:
            return

    def _merge_telemetry(self, c_tel: dict[str, Any], s_tel: dict[str, Any], started_at_ms: int) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        now_mono = time.monotonic()
        elapsed_sec = round(max(0.0, (now_ms - started_at_ms) / 1000.0), 2)

        c_stats = c_tel.get("stats") or {}
        s_stats = s_tel.get("stats") or {}

        completed_total = int(c_stats.get("tls_handshakes_ok", c_stats.get("completed_total", 0)) or 0)
        failed_total = int(c_stats.get("tls_handshakes_err", c_stats.get("failed_total", 0)) or 0)
        resumed_total = int(c_stats.get("resumed_sessions", 0) or 0)
        resumption_hit_pct = float(
            c_stats.get(
                "resumption_hit_pct",
                round((resumed_total / completed_total) * 100.0, 2) if completed_total > 0 else 0.0,
            )
        )

        # Compute bps from stats if provided, or delta bytes_tx / bytes_rx
        bytes_tx = int(c_stats.get("bytes_tx", 0) or 0)
        bytes_rx = int(c_stats.get("bytes_rx", 0) or 0)
        tx_bps = float(
            c_stats.get("tx_bps")
            or (float(c_stats["tx_mbps"]) * 1e6 if c_stats.get("tx_mbps") is not None else 0.0)
            or (float(c_stats["tx_bytes_per_sec"]) * 8.0 if c_stats.get("tx_bytes_per_sec") is not None else 0.0)
        )
        rx_bps = float(
            c_stats.get("rx_bps")
            or (float(c_stats["rx_mbps"]) * 1e6 if c_stats.get("rx_mbps") is not None else 0.0)
            or (float(c_stats["rx_bytes_per_sec"]) * 8.0 if c_stats.get("rx_bytes_per_sec") is not None else 0.0)
        )
        prev = self._prev_bytes.get("client")
        self._prev_bytes["client"] = (now_mono, bytes_tx, bytes_rx)
        if prev is not None and tx_bps == 0.0 and rx_bps == 0.0:
            dt = now_mono - prev[0]
            if dt > 0:
                tx_bps = max(0.0, ((bytes_tx - prev[1]) * 8.0) / dt)
                rx_bps = max(0.0, ((bytes_rx - prev[2]) * 8.0) / dt)

        c_lat = c_tel.get("latency_us") or {}
        c_brk = c_tel.get("tls_breakdown") or {}
        s_brk = s_tel.get("tls_breakdown") or {}
        breakdown = {
            "by_tls_version": c_brk.get("by_tls_version") or c_brk.get("by_version") or s_brk.get("by_tls_version") or s_brk.get("by_version") or {},
            "by_cipher": c_brk.get("by_cipher") or s_brk.get("by_cipher") or {},
            "by_alpn": c_brk.get("by_alpn") or s_brk.get("by_alpn") or {},
        }

        c_err = c_tel.get("errors") or {}
        s_err = s_tel.get("errors") or {}
        merged_cats: dict[str, int] = {}
        for src in (c_err.get("by_category") or c_err.get("categories") or {}, s_err.get("by_category") or s_err.get("categories") or {}):
            if isinstance(src, dict):
                for k, v in src.items():
                    merged_cats[k] = merged_cats.get(k, 0) + int(v or 0)

        recent_errors: list[str] = []
        for tag, src in (("client", c_err), ("server", s_err)):
            for msg in src.get("recent_openssl_errors") or src.get("samples") or src.get("recent") or []:
                recent_errors.append(f"[{tag}] {msg}")

        combined = {
            "active_conns": int(c_stats.get("active_conns", 0) or 0),
            "server_active_conns": int(s_stats.get("active_conns", 0) or 0),
            "attempted_cps": float(c_stats.get("attempted_cps", 0.0) or 0.0),
            "succeeded_cps": float(c_stats.get("succeeded_cps", 0.0) or 0.0),
            "failed_cps": float(c_stats.get("failed_cps", 0.0) or 0.0),
            "completed_total": completed_total,
            "failed_total": failed_total,
            "resumed_total": resumed_total,
            "resumption_hit_pct": resumption_hit_pct,
            "unique_4tuples": int(c_stats.get("unique_4tuples", 0) or 0),
            "bytes_tx": bytes_tx,
            "bytes_rx": bytes_rx,
            "tx_bps": round(tx_bps, 2),
            "rx_bps": round(rx_bps, 2),
            "latency_us": {
                "min": float(c_lat.get("min", 0.0) or 0.0),
                "p50": float(c_lat.get("p50", 0.0) or 0.0),
                "p95": float(c_lat.get("p95", 0.0) or 0.0),
                "p99": float(c_lat.get("p99", 0.0) or 0.0),
                "max": float(c_lat.get("max", 0.0) or 0.0),
            },
            "tls_breakdown": breakdown,
            "errors": {
                "by_category": merged_cats,
                "recent_openssl_errors": recent_errors[-20:],
            },
        }

        c_by_stream = c_tel.get("by_stream") if isinstance(c_tel.get("by_stream"), dict) else {}
        s_by_stream = s_tel.get("by_stream") if isinstance(s_tel.get("by_stream"), dict) else {}
        profile_order = (self.current_run or {}).get("profile_order") or []
        name_map = {item["stream_id"]: item["profile_name"] for item in profile_order}
        ordered_ids = [item["stream_id"] for item in profile_order]
        for sid in list(c_by_stream.keys()) + list(s_by_stream.keys()):
            if sid not in ordered_ids:
                ordered_ids.append(sid)

        profiles_telemetry: list[dict[str, Any]] = []
        if c_by_stream or s_by_stream:
            for sid in ordered_ids:
                cs = c_by_stream.get(sid) or {}
                ss = s_by_stream.get(sid) or {}
                cs_stats = cs.get("stats") or {}
                ss_stats = ss.get("stats") or {}
                cs_lat = cs.get("latency_us") or {}
                cs_err = cs.get("errors") or {}
                ss_err = ss.get("errors") or {}

                ok_p = int(cs_stats.get("tls_handshakes_ok", cs_stats.get("completed_total", 0)) or 0)
                fail_p = int(cs_stats.get("tls_handshakes_err", cs_stats.get("failed_total", 0)) or 0)
                res_p = int(cs_stats.get("resumed_sessions", 0) or 0)
                b_tx_p = int(cs_stats.get("bytes_tx", 0) or 0)
                b_rx_p = int(cs_stats.get("bytes_rx", 0) or 0)
                tx_bps_p = float(
                    cs_stats.get("tx_bps")
                    or (float(cs_stats["tx_mbps"]) * 1e6 if cs_stats.get("tx_mbps") is not None else 0.0)
                    or (float(cs_stats["tx_bytes_per_sec"]) * 8.0 if cs_stats.get("tx_bytes_per_sec") is not None else 0.0)
                )
                rx_bps_p = float(
                    cs_stats.get("rx_bps")
                    or (float(cs_stats["rx_mbps"]) * 1e6 if cs_stats.get("rx_mbps") is not None else 0.0)
                    or (float(cs_stats["rx_bytes_per_sec"]) * 8.0 if cs_stats.get("rx_bytes_per_sec") is not None else 0.0)
                )
                prev_p = self._prev_bytes.get(f"stream:{sid}")
                self._prev_bytes[f"stream:{sid}"] = (now_mono, b_tx_p, b_rx_p)
                if prev_p is not None and tx_bps_p == 0.0 and rx_bps_p == 0.0:
                    dt_p = now_mono - prev_p[0]
                    if dt_p > 0:
                        tx_bps_p = max(0.0, ((b_tx_p - prev_p[1]) * 8.0) / dt_p)
                        rx_bps_p = max(0.0, ((b_rx_p - prev_p[2]) * 8.0) / dt_p)

                cat_sum = 0
                for err_obj in (cs_err, ss_err):
                    cats = err_obj.get("by_category") or err_obj.get("categories") or {}
                    if isinstance(cats, dict):
                        cat_sum += sum(int(v or 0) for v in cats.values())

                profiles_telemetry.append(
                    {
                        "stream_id": sid,
                        "profile_name": cs.get("profile_name") or ss.get("profile_name") or name_map.get(sid, sid),
                        "engine_state": cs.get("engine_state") or "IDLE",
                        "server_state": ss.get("engine_state") or "IDLE",
                        "elapsed_sec": float(cs.get("elapsed_sec", elapsed_sec) or elapsed_sec),
                        "active_conns": int(cs_stats.get("active_conns", 0) or 0),
                        "server_active_conns": int(ss_stats.get("active_conns", 0) or 0),
                        "attempted_cps": float(cs_stats.get("attempted_cps", 0.0) or 0.0),
                        "succeeded_cps": float(cs_stats.get("succeeded_cps", 0.0) or 0.0),
                        "failed_cps": float(cs_stats.get("failed_cps", 0.0) or 0.0),
                        "completed_total": ok_p,
                        "failed_total": fail_p,
                        "resumed_total": res_p,
                        "bytes_tx": b_tx_p,
                        "bytes_rx": b_rx_p,
                        "tx_bps": round(tx_bps_p, 2),
                        "rx_bps": round(rx_bps_p, 2),
                        "p50_us": float(cs_lat.get("p50", 0.0) or 0.0),
                        "p95_us": float(cs_lat.get("p95", 0.0) or 0.0),
                        "p99_us": float(cs_lat.get("p99", 0.0) or 0.0),
                        "errors_total": max(fail_p, cat_sum),
                        "latency_us": {
                            "min": float(cs_lat.get("min", 0.0) or 0.0),
                            "p50": float(cs_lat.get("p50", 0.0) or 0.0),
                            "p95": float(cs_lat.get("p95", 0.0) or 0.0),
                            "p99": float(cs_lat.get("p99", 0.0) or 0.0),
                            "max": float(cs_lat.get("max", 0.0) or 0.0),
                        },
                        "tls_breakdown": cs.get("tls_breakdown") or {},
                    }
                )
        elif ordered_ids:
            sid = ordered_ids[0]
            profiles_telemetry.append(
                {
                    "stream_id": sid,
                    "profile_name": name_map.get(sid, sid),
                    "engine_state": str(c_tel.get("engine_state", "IDLE")),
                    "server_state": str(s_tel.get("engine_state", "IDLE")),
                    "elapsed_sec": elapsed_sec,
                    "active_conns": combined["active_conns"],
                    "server_active_conns": combined["server_active_conns"],
                    "attempted_cps": combined["attempted_cps"],
                    "succeeded_cps": combined["succeeded_cps"],
                    "failed_cps": combined["failed_cps"],
                    "completed_total": completed_total,
                    "failed_total": failed_total,
                    "resumed_total": resumed_total,
                    "bytes_tx": bytes_tx,
                    "bytes_rx": bytes_rx,
                    "tx_bps": combined["tx_bps"],
                    "rx_bps": combined["rx_bps"],
                    "p50_us": combined["latency_us"]["p50"],
                    "p95_us": combined["latency_us"]["p95"],
                    "p99_us": combined["latency_us"]["p99"],
                    "errors_total": failed_total,
                    "latency_us": combined["latency_us"],
                    "tls_breakdown": breakdown,
                }
            )

        return {
            "ts_ms": now_ms,
            "elapsed_sec": elapsed_sec,
            "run_id": (self.current_run or {}).get("run_id"),
            "run_name": (self.current_run or {}).get("run_name"),
            "state": self.state.value,
            "combined": combined,
            "profiles": profiles_telemetry,
            "client": c_tel,
            "server": s_tel,
        }

    def _broadcast_sse(self, snapshot: dict[str, Any]) -> None:
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for q in self._sse_subscribers:
            try:
                if q.full():
                    q.get_nowait()
                q.put_nowait(snapshot)
            except Exception:
                dead.append(q)
        for q in dead:
            self._sse_subscribers.discard(q)

    async def _telemetry_poll_loop(self, run_id: str) -> None:
        try:
            while self.state == RunState.RUNNING:
                c_res, s_res = await asyncio.gather(
                    self._safe_agent_get(self.client_agent_url, "/telemetry"),
                    self._safe_agent_get(self.server_agent_url, "/telemetry"),
                )
                c_tel = c_res[0] or {"engine_state": "UNREACHABLE", "error": c_res[1]}
                s_tel = s_res[0] or {"engine_state": "UNREACHABLE", "error": s_res[1]}

                if self.current_run and self.current_run.get("run_id") == run_id:
                    snap = self._merge_telemetry(c_tel, s_tel, self.current_run["started_at"])
                    self.latest_snapshot = snap
                    self.current_run["timeseries"].append(snap)
                    self._broadcast_sse(snap)

                c_state = str(c_tel.get("engine_state", ""))
                s_state = str(s_tel.get("engine_state", ""))
                if c_state == "CRASHED" or s_state == "CRASHED":
                    logger.error(
                        "Engine crash detected (client=%s, server=%s); aborting run %s.",
                        c_state,
                        s_state,
                        run_id,
                    )
                    asyncio.create_task(self._handle_unexpected_crash(c_state, s_state))
                    return
                if c_state in ("STOPPED", "EXITED", "IDLE") and self.state == RunState.RUNNING:
                    logger.info("Client engine completed run %s (state=%s); stopping cleanly.", run_id, c_state)
                    asyncio.create_task(self.stop_run(auto_triggered=True))
                    return

                await asyncio.sleep(self.telemetry_interval_sec)
        except asyncio.CancelledError:
            return

    async def _handle_unexpected_crash(self, c_state: str, s_state: str) -> None:
        async with self._lock:
            if self.state != RunState.RUNNING:
                return
            self.state = RunState.STOPPING
        await self._cancel_background_tasks()
        await asyncio.gather(
            self._agent_post(self.client_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.server_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.client_agent_url, "/routes/cleanup"),
            self._agent_post(self.server_agent_url, "/routes/cleanup"),
            return_exceptions=True,
        )
        self.routes_active = False
        self._finalize_current_run("ERROR")
        async with self._lock:
            self.state = RunState.ERROR
            self.last_error = f"Engine crashed during run (client={c_state}, server={s_state})."

    def _finalize_current_run(self, status: str) -> None:
        if not self.current_run:
            return
        self.current_run["status"] = status
        self.current_run["ended_at"] = int(time.time() * 1000)
        if self.latest_snapshot:
            self.current_run["summary"] = self.latest_snapshot.get("combined", {})
        self.exporter.save_run(self.current_run)

    async def stop_run(self, auto_triggered: bool = False) -> dict[str, Any]:
        async with self._lock:
            if self.state not in (RunState.RUNNING, RunState.SETTING_UP):
                if auto_triggered:
                    return {"stopped": False, "state": self.state.value}
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot stop run when state is {self.state.value}.",
                )
            self.state = RunState.STOPPING

        await self._cancel_background_tasks()

        # Ordered graceful stop: Client drains first, then Server stops, then routes cleaned up
        errors: list[str] = []
        c_stop = None
        s_stop = None
        try:
            c_stop = await self._agent_post(self.client_agent_url, "/engine/stop", {"force": False})
        except Exception as exc:
            errors.append(f"client stop: {exc}")
        try:
            s_stop = await self._agent_post(self.server_agent_url, "/engine/stop", {"force": False})
        except Exception as exc:
            errors.append(f"server stop: {exc}")

        # Capture final snapshot from stop responses if available
        final_snap: dict[str, Any] | None = None
        if self.current_run and (c_stop or s_stop):
            c_tel = (c_stop or {}).get("final_telemetry") or {}
            s_tel = (s_stop or {}).get("final_telemetry") or {}
            if c_tel or s_tel:
                final_snap = self._merge_telemetry(c_tel, s_tel, self.current_run["started_at"])
                final_snap["state"] = RunState.IDLE.value
                self.latest_snapshot = final_snap
                self.current_run["timeseries"].append(final_snap)

        auto_cleanup = bool(
            (self.current_run or {}).get("config", {}).get("network", {}).get("auto_cleanup_routes", True)
        )
        if auto_cleanup:
            cleanup_res = await asyncio.gather(
                self._agent_post(self.client_agent_url, "/routes/cleanup"),
                self._agent_post(self.server_agent_url, "/routes/cleanup"),
                return_exceptions=True,
            )
            for idx, r in enumerate(cleanup_res):
                if isinstance(r, Exception):
                    errors.append(f"route cleanup {idx}: {r}")
            self.routes_active = False

        self._finalize_current_run("COMPLETED" if not errors else "COMPLETED_WITH_WARNINGS")
        async with self._lock:
            self.state = RunState.IDLE
            if errors:
                self.last_error = "; ".join(errors)

        if final_snap is not None:
            self._broadcast_sse(final_snap)

        return {
            "stopped": True,
            "state": self.state.value,
            "run_id": self.current_run.get("run_id") if self.current_run else None,
            "errors": errors,
        }

    async def abort_run(self) -> dict[str, Any]:
        async with self._lock:
            if self.state == RunState.IDLE:
                return {"aborted": True, "state": self.state.value}
            self.state = RunState.STOPPING

        await self._cancel_background_tasks()
        results = await asyncio.gather(
            self._agent_post(self.client_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.server_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.client_agent_url, "/routes/cleanup"),
            self._agent_post(self.server_agent_url, "/routes/cleanup"),
            return_exceptions=True,
        )
        errors = [str(r) for r in results if isinstance(r, Exception)]
        self.routes_active = False
        self._finalize_current_run("ABORTED")
        async with self._lock:
            self.state = RunState.IDLE
            self.last_error = "; ".join(errors) if errors else None
        return {
            "aborted": True,
            "state": self.state.value,
            "run_id": self.current_run.get("run_id") if self.current_run else None,
            "errors": errors,
        }

    async def reset_cluster(self) -> dict[str, Any]:
        await self._cancel_background_tasks()
        results = await asyncio.gather(
            self._agent_post(self.client_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.server_agent_url, "/engine/stop", {"force": True}),
            self._agent_post(self.client_agent_url, "/routes/cleanup"),
            self._agent_post(self.server_agent_url, "/routes/cleanup"),
            return_exceptions=True,
        )
        errors = [str(r) for r in results if isinstance(r, Exception)]
        self.routes_active = False
        async with self._lock:
            self.state = RunState.IDLE
            self.last_error = None
        return {"reset": True, "state": self.state.value, "errors": errors}

    def get_current_run(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "last_error": self.last_error,
            "routes_active": self.routes_active,
            "validation": self.last_validation,
            "run": self.current_run,
            "latest_snapshot": self.latest_snapshot,
        }

    def subscribe_sse(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
        self._sse_subscribers.add(q)
        return q

    def unsubscribe_sse(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._sse_subscribers.discard(q)


def create_app(
    client_agent_url: str | None = None,
    server_agent_url: str | None = None,
    data_dir: str | Path | None = None,
    engine_bin: str | None = None,
) -> FastAPI:
    """Create configured FastAPI application."""
    c_url = client_agent_url or os.environ.get("TLSGEN_CLIENT_AGENT", "http://10.204.138.16:9101")
    s_url = server_agent_url or os.environ.get("TLSGEN_SERVER_AGENT", "http://10.204.138.54:9101")
    d_dir = data_dir or os.environ.get("TLSGEN_DATA_DIR", "./data")
    e_bin = engine_bin or os.environ.get("TLSGEN_ENGINE_BIN")

    manager = OrchestratorManager(
        client_agent_url=c_url,
        server_agent_url=s_url,
        data_dir=d_dir,
        engine_bin=e_bin,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await manager.startup()
        try:
            yield
        finally:
            await manager.shutdown()

    app = FastAPI(title="TLS Traffic Generator Orchestrator", version="1.0.0", lifespan=lifespan)
    app.state.manager = manager

    @app.get("/api/cluster/status")
    async def cluster_status() -> dict[str, Any]:
        return await manager.get_cluster_status()

    @app.post("/api/cluster/targets")
    async def cluster_targets(request: Request) -> dict[str, Any]:
        body = await request.json()
        try:
            c_url = _normalize_agent_url(
                body.get("client_agent_url"),
                body.get("client_ip"),
                body.get("client_port", 9101),
                "Client VM",
            )
            s_url = _normalize_agent_url(
                body.get("server_agent_url"),
                body.get("server_ip"),
                body.get("server_port", 9101),
                "Server VM",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return await manager.update_targets(c_url, s_url)

    @app.post("/api/pki/generate")
    async def pki_generate(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await asyncio.to_thread(generate_ephemeral_pki, body, engine_bin=manager.engine_bin)

    @app.post("/api/runs/validate")
    async def runs_validate(request: Request) -> dict[str, Any]:
        body = await request.json()
        return await manager.validate_run(body)

    @app.post("/api/runs/start")
    async def runs_start(request: Request) -> Any:
        body = await request.json()
        return await manager.start_run(body)

    @app.post("/api/runs/stop")
    async def runs_stop() -> dict[str, Any]:
        return await manager.stop_run()

    @app.post("/api/runs/abort")
    async def runs_abort() -> dict[str, Any]:
        return await manager.abort_run()

    @app.post("/api/cluster/reset")
    async def cluster_reset() -> dict[str, Any]:
        return await manager.reset_cluster()

    @app.get("/api/runs/current")
    async def runs_current() -> dict[str, Any]:
        return manager.get_current_run()

    @app.get("/api/runs/current/stream")
    async def runs_current_stream(request: Request) -> StreamingResponse:
        queue = manager.subscribe_sse()

        async def event_gen():
            try:
                initial = manager.latest_snapshot or {
                    "ts_ms": int(time.time() * 1000),
                    "elapsed_sec": 0,
                    "state": manager.state.value,
                    "run_id": (manager.current_run or {}).get("run_id"),
                    "run_name": (manager.current_run or {}).get("run_name"),
                    "combined": {},
                }
                yield f"event: telemetry\ndata: {json.dumps(initial)}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        snap = await asyncio.wait_for(queue.get(), timeout=2.0)
                        yield f"event: telemetry\ndata: {json.dumps(snap)}\n\n"
                    except asyncio.TimeoutError:
                        heartbeat = {
                            "ts_ms": int(time.time() * 1000),
                            "state": manager.state.value,
                            "run_id": (manager.current_run or {}).get("run_id"),
                        }
                        yield f"event: status\ndata: {json.dumps(heartbeat)}\n\n"
            finally:
                manager.unsubscribe_sse(queue)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/runs")
    async def runs_list() -> dict[str, Any]:
        return {"runs": manager.exporter.list_runs()}

    @app.get("/api/runs/{run_id}/export")
    async def runs_export(run_id: str, format: str = Query("json", pattern="^(json|csv)$")) -> Response:
        try:
            if format == "csv":
                content = manager.exporter.export_run_csv(run_id)
                return Response(
                    content=content,
                    media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{run_id}.csv"'},
                )
            content = manager.exporter.export_run_json(run_id)
            return Response(
                content=content,
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{run_id}.json"'},
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/profiles")
    async def profiles_list() -> dict[str, Any]:
        return {"profiles": manager.exporter.list_profiles()}

    @app.post("/api/profiles")
    async def profiles_save(request: Request) -> dict[str, Any]:
        body = await request.json()
        name = str(body.get("name") or body.get("config", {}).get("name") or "").strip()
        config = body.get("config", body)
        if not name:
            raise HTTPException(status_code=400, detail="Profile name is required.")
        try:
            return manager.exporter.save_profile(name, config)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/profiles/{name}/export")
    async def profiles_export(name: str) -> Response:
        try:
            prof = manager.exporter.get_profile(name)
            slug = _safe_slug(name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if prof is None:
            raise HTTPException(status_code=404, detail=f"Profile '{name}' not found.")
        content = json.dumps(prof["config"], indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{slug}.json"'},
        )

    @app.post("/api/profiles/import")
    async def profiles_import(request: Request) -> dict[str, Any]:
        body = await request.json()
        raw_payload = body.get("payload", body) if isinstance(body, dict) and "payload" in body else body
        if isinstance(raw_payload, dict) and (
            raw_payload.get("kind") == "tlsgen-run-bundle/v1"
            or isinstance(raw_payload.get("profiles"), list)
        ):
            try:
                bundle = normalize_imported_bundle(raw_payload)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return {
                "kind": "tlsgen-run-bundle/v1",
                "name": bundle["name"],
                "profiles": bundle["profiles"],
                "saved": False,
            }

        fallback_name = str(body.get("name") or "Imported Profile") if isinstance(body, dict) else "Imported Profile"
        save = bool(body.get("save", True)) if isinstance(body, dict) and "payload" in body else True
        try:
            name, cfg = normalize_imported_profile(raw_payload, fallback_name=fallback_name)
            if isinstance(body, dict) and body.get("name"):
                name = str(body["name"]).strip() or name
                _safe_slug(name)
                cfg["name"] = name
            if save:
                manager.exporter.save_profile(name, cfg)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"name": name, "config": cfg, "saved": save}

    @app.delete("/api/profiles/{name}")
    async def profiles_delete(name: str) -> dict[str, Any]:
        try:
            deleted = manager.exporter.delete_profile(name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Profile '{name}' not found.")
        return {"deleted": True, "name": name}

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.exists():
        @app.middleware("http")
        async def no_cache_static_middleware(request: Request, call_next):
            response = await call_next(request)
            if request.url.path == "/" or request.url.path.startswith("/static/"):
                response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
                response.headers["Pragma"] = "no-cache"
            return response

        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/")
        async def serve_index() -> Response:
            index_file = static_dir / "index.html"
            return Response(
                content=index_file.read_text(encoding="utf-8"),
                media_type="text/html",
                headers={"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"},
            )

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS Traffic Generator Central Orchestrator")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("TLSGEN_UI_PORT", "9100"))
    )
    parser.add_argument(
        "--client-agent",
        default=os.environ.get("TLSGEN_CLIENT_AGENT", "http://10.204.138.16:9101"),
    )
    parser.add_argument(
        "--server-agent",
        default=os.environ.get("TLSGEN_SERVER_AGENT", "http://10.204.138.54:9101"),
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("TLSGEN_DATA_DIR", "./data"),
    )
    parser.add_argument("--engine-bin", default=os.environ.get("TLSGEN_ENGINE_BIN"))
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    app = create_app(
        client_agent_url=args.client_agent,
        server_agent_url=args.server_agent,
        data_dir=args.data_dir,
        engine_bin=args.engine_bin,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level.lower())


if __name__ == "__main__":
    main()
