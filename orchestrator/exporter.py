"""Run history persistence, named profile storage, and JSON/CSV exporters."""

from __future__ import annotations

import copy
import csv
import io
import json
import os
import re
from pathlib import Path
from typing import Any


def _safe_slug(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    cleaned = cleaned.strip("._-")
    if not cleaned:
        raise ValueError("Name must contain at least one alphanumeric character.")
    return cleaned


def default_run_config(name: str = "TLS 1.3 Modern") -> dict[str, Any]:
    """Return canonical RunConfig matching ARCHITECTURE.md Section 6.4."""
    return {
        "name": name,
        "allow_mismatch_negative_test": False,
        "network": {
            "client_interface": "eth0",
            "server_interface": "eth0",
            "client_cidr": "172.20.0.0/16",
            "server_cidr": "172.21.0.0/20",
            "server_ports": [443],
            "tuple_distribution": "round_robin",
            "auto_cleanup_routes": True,
        },
        "load": {
            "mode": "cps",
            "worker_threads": 12,
            "target_cps": 25000,
            "max_concurrent": 10000,
            "ramp_up_sec": 5,
            "ramp_down_sec": 3,
            "stop_condition": {
                "type": "duration",
                "duration_sec": 30,
                "total_connections": 1000000,
                "total_bytes": 0,
            },
            "close_mode": "graceful_fin",
            "payload_direction": "bidirectional",
            "io_chunk_bytes": 4096,
            "payload_bytes": 0,
            "request_bytes": 64,
            "response_bytes": 64,
            "requests_per_conn": 0,
            "think_time_ms": 0,
        },
        "tls": {
            "shared": {
                "seclevel": 2,
                "min_version": "TLSv1.2",
                "max_version": "TLSv1.3",
                "cipher_list": (
                    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
                ),
                "ciphersuites": (
                    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
                ),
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


def builtin_presets() -> dict[str, dict[str, Any]]:
    """Return built-in TLS test profile presets."""
    p_modern = default_run_config("TLS 1.3 Modern")
    p_modern["tls"]["shared"]["min_version"] = "TLSv1.3"
    p_modern["tls"]["shared"]["max_version"] = "TLSv1.3"

    p_tls12 = default_run_config("TLS 1.2 Strong")
    p_tls12["tls"]["shared"]["min_version"] = "TLSv1.2"
    p_tls12["tls"]["shared"]["max_version"] = "TLSv1.2"

    p_legacy = default_run_config("Legacy Compat @SECLEVEL=0")
    p_legacy["tls"]["shared"]["seclevel"] = 0
    p_legacy["tls"]["shared"]["min_version"] = "TLSv1"
    p_legacy["tls"]["shared"]["max_version"] = "TLSv1.2"
    p_legacy["tls"]["shared"]["cipher_list"] = "ALL:@SECLEVEL=0"
    p_legacy["tls"]["pki"]["key_type"] = "RSA-2048"

    p_mtls = default_run_config("mTLS Strict")
    p_mtls["tls"]["shared"]["mtls_verify"] = "required"
    p_mtls["tls"]["shared"]["verify_hostname"] = True

    return {
        "TLS 1.3 Modern": p_modern,
        "TLS 1.2 Strong": p_tls12,
        "Legacy Compat @SECLEVEL=0": p_legacy,
        "mTLS Strict": p_mtls,
    }


def normalize_imported_bundle(payload: Any) -> dict[str, Any]:
    """Normalize a tlsgen-run-bundle/v1 JSON object into validated profile configs."""
    if not isinstance(payload, dict):
        raise ValueError("Run bundle payload must be a JSON object.")

    raw_profiles = payload.get("profiles")
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise ValueError("Run bundle must contain a non-empty 'profiles' array.")

    bundle_name = str(payload.get("name") or payload.get("run_name") or "Imported Multi-Profile Bundle").strip()
    if not bundle_name:
        bundle_name = "Imported Multi-Profile Bundle"

    normalized_profiles: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_profiles):
        if not isinstance(item, dict):
            raise ValueError(f"Profile entry at index {idx} must be a JSON object.")
        enabled = bool(item.get("enabled", True))
        prof_name, cfg = normalize_imported_profile(item, fallback_name=f"Profile {idx + 1}")
        cfg["name"] = prof_name
        cfg["enabled"] = enabled
        normalized_profiles.append(cfg)

    return {
        "kind": "tlsgen-run-bundle/v1",
        "name": bundle_name,
        "profiles": normalized_profiles,
    }


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def deep_merge_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Merge partial/older RunConfig onto canonical defaults."""
    name = str(raw.get("name") or "TLS 1.3 Modern")
    base = default_run_config(name)
    merged = _deep_merge(base, raw)
    merged["name"] = name
    return merged


def normalize_imported_profile(
    payload: Any, fallback_name: str = "Imported Profile"
) -> tuple[str, dict[str, Any]]:
    """Normalize RunConfig, {name, config}, or exported run report into (name, canonical_config)."""
    if not isinstance(payload, dict):
        raise ValueError("Imported profile JSON must be an object.")

    if isinstance(payload.get("config"), dict):
        raw_cfg = payload["config"]
        candidate_name = str(payload.get("name") or raw_cfg.get("name") or fallback_name).strip()
    else:
        raw_cfg = payload
        candidate_name = str(raw_cfg.get("name") or fallback_name).strip()

    for section in ("network", "load", "tls"):
        if not isinstance(raw_cfg.get(section), dict):
            raise ValueError(f"Invalid profile JSON: missing '{section}' object.")

    name = candidate_name or fallback_name
    _safe_slug(name)
    cfg = deep_merge_config(raw_cfg)
    cfg["name"] = name
    return name, cfg


class RunExporter:
    """Manages persistent run history, named profiles, and JSON/CSV export."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        base = data_dir or os.environ.get("TLSGEN_DATA_DIR") or "./data"
        self.base_dir = Path(base)
        self.runs_dir = self.base_dir / "runs"
        self.profiles_dir = self.base_dir / "profiles"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.profiles_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _redact_secrets(obj: Any) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if k in ("server_key_pem", "client_key_pem") and isinstance(v, str) and v.strip():
                    out[k] = "[REDACTED]"
                else:
                    out[k] = RunExporter._redact_secrets(v)
            return out
        if isinstance(obj, list):
            return [RunExporter._redact_secrets(item) for item in obj]
        return obj

    @staticmethod
    def _atomic_write_json(target: Path, data: Any, mode: int = 0o600) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".json.tmp")
        raw = json.dumps(data, indent=2).encode("utf-8")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
        os.chmod(tmp, mode)
        os.replace(tmp, target)

    def save_run(self, run_record: dict[str, Any]) -> Path:
        run_id = _safe_slug(str(run_record.get("run_id", "")))
        path = self.runs_dir / f"{run_id}.json"
        redacted = self._redact_secrets(run_record)
        self._atomic_write_json(path, redacted, mode=0o600)
        return path

    def load_run(self, run_id: str) -> dict[str, Any] | None:
        safe_id = _safe_slug(run_id)
        path = self.runs_dir / f"{safe_id}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        files = sorted(self.runs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for path in files[:limit]:
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
                items.append(
                    {
                        "run_id": rec.get("run_id", path.stem),
                        "name": rec.get("run_name") or rec.get("config", {}).get("name", ""),
                        "status": rec.get("status", "UNKNOWN"),
                        "started_at": rec.get("started_at"),
                        "ended_at": rec.get("ended_at"),
                        "summary": rec.get("summary", {}),
                    }
                )
            except Exception:
                continue
        return items

    def export_run_json(self, run_id: str) -> str:
        rec = self.load_run(run_id)
        if rec is None:
            raise FileNotFoundError(f"Run '{run_id}' not found.")
        return json.dumps(rec, indent=2)

    def export_run_csv(self, run_id: str) -> str:
        rec = self.load_run(run_id)
        if rec is None:
            raise FileNotFoundError(f"Run '{run_id}' not found.")

        buf = io.StringIO()
        fieldnames = [
            "ts_ms",
            "elapsed_sec",
            "active_conns",
            "attempted_cps",
            "succeeded_cps",
            "failed_cps",
            "completed_total",
            "failed_total",
            "unique_4tuples",
            "tx_bps",
            "rx_bps",
            "latency_p50_us",
            "latency_p95_us",
            "latency_p99_us",
            "resumption_hit_pct",
            "client_cpu_pct",
            "server_cpu_pct",
            "client_mem_avail_mb",
            "server_mem_avail_mb",
            "client_open_fds",
            "server_open_fds",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for snap in rec.get("timeseries", []):
            combined = snap.get("combined", snap)
            lat = combined.get("latency_us", {})
            c_vm = (snap.get("client") or {}).get("vm_health", {})
            s_vm = (snap.get("server") or {}).get("vm_health", {})
            writer.writerow(
                {
                    "ts_ms": snap.get("ts_ms", 0),
                    "elapsed_sec": snap.get("elapsed_sec", 0),
                    "active_conns": combined.get("active_conns", 0),
                    "attempted_cps": combined.get("attempted_cps", 0),
                    "succeeded_cps": combined.get("succeeded_cps", 0),
                    "failed_cps": combined.get("failed_cps", 0),
                    "completed_total": combined.get("completed_total", 0),
                    "failed_total": combined.get("failed_total", 0),
                    "unique_4tuples": combined.get("unique_4tuples", 0),
                    "tx_bps": combined.get("tx_bps", 0),
                    "rx_bps": combined.get("rx_bps", 0),
                    "latency_p50_us": lat.get("p50", 0),
                    "latency_p95_us": lat.get("p95", 0),
                    "latency_p99_us": lat.get("p99", 0),
                    "resumption_hit_pct": combined.get("resumption_hit_pct", 0.0),
                    "client_cpu_pct": c_vm.get("cpu_pct", 0.0),
                    "server_cpu_pct": s_vm.get("cpu_pct", 0.0),
                    "client_mem_avail_mb": c_vm.get("mem_avail_mb", 0.0),
                    "server_mem_avail_mb": s_vm.get("mem_avail_mb", 0.0),
                    "client_open_fds": c_vm.get("open_fds", 0),
                    "server_open_fds": s_vm.get("open_fds", 0),
                }
            )
        return buf.getvalue()

    def list_profiles(self) -> list[dict[str, Any]]:
        profiles: list[dict[str, Any]] = []
        presets = builtin_presets()
        custom_names: set[str] = set()

        for path in sorted(self.profiles_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                name = str(data.get("name", path.stem))
                custom_names.add(name)
                profiles.append({"name": name, "builtin": False, "config": data})
            except Exception:
                continue

        for name, cfg in presets.items():
            if name not in custom_names:
                profiles.append({"name": name, "builtin": True, "config": copy.deepcopy(cfg)})
        return profiles

    def get_profile(self, name: str) -> dict[str, Any] | None:
        slug = _safe_slug(name)
        path = self.profiles_dir / f"{slug}.json"
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            return {"name": str(data.get("name", name)), "builtin": False, "config": data}
        for candidate in self.profiles_dir.glob("*.json"):
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if data.get("name") == name:
                    return {"name": name, "builtin": False, "config": data}
            except Exception:
                continue
        presets = builtin_presets()
        if name in presets:
            return {"name": name, "builtin": True, "config": copy.deepcopy(presets[name])}
        for pname, pcfg in presets.items():
            try:
                if _safe_slug(pname) == slug:
                    return {"name": pname, "builtin": True, "config": copy.deepcopy(pcfg)}
            except ValueError:
                continue
        return None

    def save_profile(self, name: str, config: dict[str, Any]) -> dict[str, Any]:
        slug = _safe_slug(name)
        stored = copy.deepcopy(config)
        stored["name"] = name
        path = self.profiles_dir / f"{slug}.json"
        self._atomic_write_json(path, stored)
        return {"name": name, "slug": slug, "saved": True}

    def delete_profile(self, name: str) -> bool:
        slug = _safe_slug(name)
        path = self.profiles_dir / f"{slug}.json"
        if path.exists():
            path.unlink()
            return True
        # Also allow matching by stored profile name
        for candidate in self.profiles_dir.glob("*.json"):
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if data.get("name") == name:
                    candidate.unlink()
                    return True
            except Exception:
                continue
        return False
