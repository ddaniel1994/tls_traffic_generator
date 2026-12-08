"""Pre-flight validation, capability intersection, scale/RAM estimator, and PKI/BIO_pair helper."""

from __future__ import annotations

import base64
import copy
import datetime
import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TLS_VERSION_ORDER: dict[str, int] = {
    "TLSv1": 1,
    "TLSv1.0": 1,
    "TLSv1.1": 2,
    "TLSv1.2": 3,
    "TLSv1.3": 4,
}

RESERVED_PORTS: frozenset[int] = frozenset({2001, 2002, 8000, 8001, 8002, 8080})
RESERVED_PORT_RANGE: tuple[int, int] = (30000, 31099)
STATIC_PROTECTED_SUBNETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8", strict=False),
    ipaddress.ip_network("127.0.0.0/8", strict=False),
    ipaddress.ip_network("169.254.0.0/16", strict=False),
    ipaddress.ip_network("224.0.0.0/4", strict=False),
    ipaddress.ip_network("10.204.138.0/21", strict=False),
)

EPHEMERAL_PORT_COUNT = 60999 - 32768 + 1  # 28,232


def resolve_engine_bin(explicit_path: str | None = None) -> str | None:
    if explicit_path and Path(explicit_path).exists():
        return explicit_path
    env_bin = os.environ.get("TLSGEN_ENGINE_BIN")
    if env_bin and Path(env_bin).exists():
        return env_bin
    opt_bin = Path("/opt/tlsgen/bin/tlsgen-engine")
    if opt_bin.exists() and os.access(opt_bin, os.X_OK):
        return str(opt_bin)
    local_bin = Path(__file__).resolve().parent.parent / "engine" / "build" / "tlsgen-engine"
    if local_bin.exists() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return None


def _deep_merge(base: dict[str, Any], override: dict[str, Any] | None) -> dict[str, Any]:
    result = copy.deepcopy(base)
    if not override:
        return result
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        elif v is not None:
            result[k] = copy.deepcopy(v)
    return result


def merge_side_tls(tls_cfg: dict[str, Any], side: str) -> dict[str, Any]:
    """Merge shared TLS config with optional client_overrides or server_overrides."""
    shared = tls_cfg.get("shared") or {}
    overrides = tls_cfg.get(f"{side}_overrides")
    return _deep_merge(shared, overrides)


def _norm_item_name(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("name", ""))
    return str(item)


def _extract_max_seclevel(obj: dict[str, Any]) -> int | None:
    """Return max @SECLEVEL permitting this capability, supporting legacy min_seclevel."""
    for key in ("max_seclevel", "max_supported_seclevel", "min_seclevel"):
        if key in obj and obj[key] is not None:
            try:
                return int(obj[key])
            except (TypeError, ValueError):
                pass
    return None


def _intersect_cap_items(
    c_items: list[Any], s_items: list[Any], default_seclevel: int
) -> tuple[list[Any], dict[str, list[str]]]:
    """Intersect client/server capability lists, taking min() of max_seclevel."""
    c_map: dict[str, Any] = {}
    c_order: list[str] = []
    for item in c_items:
        name = _norm_item_name(item)
        if name and name not in c_map:
            c_map[name] = item
            c_order.append(name)

    s_map: dict[str, Any] = {}
    s_order: list[str] = []
    for item in s_items:
        name = _norm_item_name(item)
        if name and name not in s_map:
            s_map[name] = item
            s_order.append(name)

    common: list[Any] = []
    for name in c_order:
        if name not in s_map:
            continue
        c_obj = c_map[name]
        s_obj = s_map[name]
        if isinstance(c_obj, dict) and isinstance(s_obj, dict):
            merged = dict(c_obj)
            c_lvl = _extract_max_seclevel(c_obj)
            s_lvl = _extract_max_seclevel(s_obj)
            if c_lvl is not None and s_lvl is not None:
                common_lvl = min(c_lvl, s_lvl)
            else:
                common_lvl = c_lvl if c_lvl is not None else s_lvl
            if common_lvl is not None:
                merged["max_seclevel"] = common_lvl
                if "min_seclevel" in c_obj or "min_seclevel" in s_obj:
                    merged["min_seclevel"] = common_lvl
                if "max_supported_seclevel" in c_obj or "max_supported_seclevel" in s_obj:
                    merged["max_supported_seclevel"] = common_lvl
                if "allowed_at_default" in c_obj or "allowed_at_default" in s_obj:
                    merged["allowed_at_default"] = common_lvl >= default_seclevel
            for flag in ("supported_seclevel0", "supported_seclevel2"):
                if flag in c_obj or flag in s_obj:
                    merged[flag] = bool(c_obj.get(flag, False)) and bool(s_obj.get(flag, False))
            common.append(merged)
        else:
            common.append(c_obj)

    s_set = set(s_order)
    c_set = set(c_order)
    mismatch = {
        "client_only": [n for n in c_order if n not in s_set],
        "server_only": [n for n in s_order if n not in c_set],
    }
    return common, mismatch


def compute_capability_intersection(
    client_caps: dict[str, Any], server_caps: dict[str, Any]
) -> dict[str, Any]:
    """Compute common OpenSSL capabilities and surface any Client vs Server mismatches."""
    c_ver = str(client_caps.get("openssl_version", "unknown"))
    s_ver = str(server_caps.get("openssl_version", "unknown"))
    default_seclevel = max(
        int(client_caps.get("default_seclevel", 2)),
        int(server_caps.get("default_seclevel", 2)),
    )

    common_protos, mis_protos = _intersect_cap_items(
        client_caps.get("protocols", []), server_caps.get("protocols", []), default_seclevel
    )
    common_12, mis_12 = _intersect_cap_items(
        client_caps.get("tls12_ciphers", []), server_caps.get("tls12_ciphers", []), default_seclevel
    )
    common_13, mis_13 = _intersect_cap_items(
        client_caps.get("tls13_ciphersuites", []),
        server_caps.get("tls13_ciphersuites", []),
        default_seclevel,
    )
    common_groups, mis_groups = _intersect_cap_items(
        client_caps.get("groups", []), server_caps.get("groups", []), default_seclevel
    )
    common_sigalgs, mis_sigalgs = _intersect_cap_items(
        client_caps.get("sigalgs", []), server_caps.get("sigalgs", []), default_seclevel
    )

    mismatches = {
        "openssl_version": None if c_ver == s_ver else {"client": c_ver, "server": s_ver},
        "protocols": mis_protos,
        "tls12_ciphers": mis_12,
        "tls13_ciphersuites": mis_13,
        "groups": mis_groups,
        "sigalgs": mis_sigalgs,
    }
    has_mismatch = bool(
        mismatches["openssl_version"]
        or any(
            mismatches[k]["client_only"] or mismatches[k]["server_only"]
            for k in ("protocols", "tls12_ciphers", "tls13_ciphersuites", "groups", "sigalgs")
        )
    )

    return {
        "openssl_version": c_ver if c_ver == s_ver else f"{c_ver} / {s_ver}",
        "default_seclevel": default_seclevel,
        "protocols": common_protos,
        "tls12_ciphers": common_12,
        "tls13_ciphersuites": common_13,
        "groups": common_groups,
        "sigalgs": common_sigalgs,
        "has_mismatches": has_mismatch,
        "mismatches": mismatches,
    }


def estimate_scale_and_ram(
    run_config: dict[str, Any],
    client_health: dict[str, Any] | None = None,
    server_health: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Calculate 4-tuple space, TIME_WAIT headroom, and estimated RAM per VM."""
    network = run_config.get("network", {})
    load = run_config.get("load", {})
    warnings: list[str] = []
    errors: list[str] = []

    try:
        c_net = ipaddress.ip_network(str(network.get("client_cidr", "172.20.0.0/24")), strict=False)
        c_ips = c_net.num_addresses
    except ValueError:
        c_ips = 0
    try:
        s_net = ipaddress.ip_network(str(network.get("server_cidr", "172.21.0.0/24")), strict=False)
        s_ips = s_net.num_addresses
    except ValueError:
        s_ips = 0

    server_ports = network.get("server_ports") or []
    n_ports = len(server_ports) if isinstance(server_ports, list) else 0
    ip_pair_space = c_ips * s_ips * n_ports
    total_tuple_space = ip_pair_space * EPHEMERAL_PORT_COUNT

    max_concurrent = max(1, int(load.get("max_concurrent", 1000) or 1000))
    target_cps = int(load.get("target_cps", 0) or 0)
    mode = str(load.get("mode", "cps"))
    close_mode = str(load.get("close_mode", "graceful_fin"))
    io_chunk_bytes = int(load.get("io_chunk_bytes", 4096) or 4096)
    stop_cond = load.get("stop_condition") or {}
    total_conns = int(stop_cond.get("total_connections", 0) or 0)

    # SSL_MODE_RELEASE_BUFFERS keeps idle SSL* around ~6-8 KB + socket/slot overhead
    per_conn_kb = 8.0 + (io_chunk_bytes / 1024.0 if mode in ("bulk", "keepalive") else 0.5)
    estimated_ram_mb = round((max_concurrent * per_conn_kb) / 1024.0 + 64.0, 2)

    for label, health in (("Client", client_health), ("Server", server_health)):
        if health and float(health.get("mem_avail_mb", 0) or 0) > 0:
            avail = float(health["mem_avail_mb"])
            if estimated_ram_mb > avail * 0.75:
                errors.append(
                    f"{label} VM estimated RAM ({estimated_ram_mb:.1f} MB) exceeds 75% of "
                    f"available RAM ({avail:.1f} MB)."
                )
            elif estimated_ram_mb > avail * 0.55:
                warnings.append(
                    f"{label} VM estimated RAM ({estimated_ram_mb:.1f} MB) is >55% of available RAM ({avail:.1f} MB)."
                )

    if mode == "cps" and close_mode == "graceful_fin" and total_tuple_space > 0:
        sustainable_cps = total_tuple_space / 60.0
        if target_cps > sustainable_cps:
            warnings.append(
                f"Target CPS ({target_cps}/s) with graceful_fin may exhaust TIME_WAIT 4-tuple space "
                f"({ip_pair_space:,} IP-port pairs -> ~{int(sustainable_cps):,}/s sustainable). "
                f"Expand CIDRs or enable fast_rst."
            )
        elif ip_pair_space == 1 and (target_cps == 0 or target_cps > 400):
            warnings.append(
                "Single IP-port pair with graceful_fin is limited by ~28k ephemeral ports in TIME_WAIT; "
                "use a larger CIDR pool or fast_rst for high CPS."
            )

    if total_conns > 0 and total_tuple_space > 0 and total_conns > total_tuple_space and close_mode == "graceful_fin":
        warnings.append(
            f"Requested total_connections ({total_conns:,}) exceeds single-pass 4-tuple space "
            f"({total_tuple_space:,}); 4-tuples will wrap."
        )

    return {
        "client_ips": c_ips,
        "server_ips": s_ips,
        "server_ports": n_ports,
        "ip_pair_space": ip_pair_space,
        "ephemeral_ports_per_tuple": EPHEMERAL_PORT_COUNT,
        "total_tuple_space": total_tuple_space,
        "estimated_ram_mb": estimated_ram_mb,
        "warnings": warnings,
        "errors": errors,
    }


def _validate_custom_pem_pair(
    cert_pem: str, key_pem: str, label: str, errors: list[str]
) -> None:
    if not cert_pem.strip() or not key_pem.strip():
        return
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    except Exception as exc:
        errors.append(f"Invalid {label} certificate PEM: {exc}")
        return
    try:
        key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    except Exception as exc:
        errors.append(f"Invalid {label} private key PEM: {exc}")
        return

    cert_pub = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key_pub = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if cert_pub != key_pub:
        errors.append(f"{label} certificate does not match {label} private key.")


def _check_interface_status(
    req_iface: str, info: dict[str, Any] | None, side: str, errors: list[str]
) -> dict[str, Any] | None:
    if not info or not info.get("interfaces"):
        return None
    ifaces = {i["name"]: i for i in info["interfaces"]}
    req = (req_iface or "").strip()
    if req in ifaces:
        target = ifaces[req]
        if str(target.get("operstate", "")).upper() != "UP":
            errors.append(f"{side} interface '{req}' is {target.get('operstate', 'DOWN')} (must be UP).")
            return None
        return {"requested": req, "resolved": req, "auto_mapped": False}
    if req in ("", "auto", "eth0"):
        default_iface = info.get("default_data_interface")
        if default_iface and default_iface in ifaces and str(ifaces[default_iface].get("operstate", "")).upper() == "UP":
            return {"requested": req or "auto", "resolved": default_iface, "auto_mapped": default_iface != req}
        errors.append(f"{side} interface '{req or 'auto'}' could not resolve to an UP interface.")
        return None
    errors.append(f"{side} interface '{req}' does not exist.")
    return None


def validate_structural(
    run_config: dict[str, Any],
    client_info: dict[str, Any] | None = None,
    server_info: dict[str, Any] | None = None,
    client_health: dict[str, Any] | None = None,
    server_health: dict[str, Any] | None = None,
    server_listening: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Perform Stage 1 structural, network, port, RAM, and TLS matrix validation."""
    errors: list[str] = []
    warnings: list[str] = []
    allow_negative = bool(run_config.get("allow_mismatch_negative_test", False))

    network = run_config.get("network", {})
    tls_cfg = run_config.get("tls", {})

    # 1. Interface checks
    c_iface_res = _check_interface_status(
        str(network.get("client_interface", "eth0")), client_info, "Client", errors
    )
    s_iface_res = _check_interface_status(
        str(network.get("server_interface", "eth0")), server_info, "Server", errors
    )

    # 2. Protected subnets + CIDR checks
    protected: list[tuple[ipaddress.IPv4Network, str]] = [
        (net, f"protected {net}") for net in STATIC_PROTECTED_SUBNETS
    ]
    for side_label, info in (("Client VM", client_info), ("Server VM", server_info)):
        if info:
            for iface in info.get("interfaces", []):
                for cidr in iface.get("ipv4_cidrs", []):
                    try:
                        net = ipaddress.ip_network(cidr, strict=False)
                        if isinstance(net, ipaddress.IPv4Network):
                            protected.append((net, f"{side_label} {iface.get('name')} ({net})"))
                    except ValueError:
                        pass

    def _check_cidr(raw: str, label: str) -> ipaddress.IPv4Network | None:
        if not raw:
            errors.append(f"Missing {label} CIDR.")
            return None
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            errors.append(f"Invalid {label} CIDR '{raw}': {exc}")
            return None
        if not isinstance(net, ipaddress.IPv4Network):
            errors.append(f"{label} CIDR '{raw}' must be IPv4.")
            return None
        if net.prefixlen < 8:
            errors.append(f"{label} CIDR '{net}' prefix /{net.prefixlen} is too broad (min /8).")
            return None
        for pnet, desc in protected:
            if net.overlaps(pnet):
                errors.append(f"{label} CIDR '{net}' overlaps {desc}.")
                break
        return net

    c_net = _check_cidr(str(network.get("client_cidr", "")), "Client")
    s_net = _check_cidr(str(network.get("server_cidr", "")), "Server")
    if c_net and s_net and c_net.overlaps(s_net):
        errors.append(f"Client CIDR '{c_net}' overlaps Server CIDR '{s_net}'.")

    # 3. Port checks
    ports = network.get("server_ports") or []
    if not isinstance(ports, list) or not ports:
        errors.append("At least one server port must be configured.")
    else:
        bound_ports = {int(item["port"]) for item in (server_listening or []) if "port" in item}
        for raw_p in ports:
            try:
                p = int(raw_p)
            except (TypeError, ValueError):
                errors.append(f"Invalid server port: {raw_p!r}")
                continue
            if p < 1 or p > 65535:
                errors.append(f"Server port {p} out of range (1..65535).")
            elif p in RESERVED_PORTS or (RESERVED_PORT_RANGE[0] <= p <= RESERVED_PORT_RANGE[1]):
                errors.append(
                    f"Server port {p} conflicts with reserved non-interference ports "
                    f"(2001, 2002, 8000-8002, 8080, 30000-31099)."
                )
            elif p in bound_ports:
                errors.append(f"Server port {p} is already bound on the Server VM.")

    # 4. Scale, RAM & stop_condition limits
    load_cfg = run_config.get("load") or {}
    stop_cond = load_cfg.get("stop_condition") or {}
    stop_type = str(stop_cond.get("type", "duration"))
    stop_limit_fields = {
        "duration": ("duration_sec", float),
        "total_connections": ("total_connections", int),
        "total_bytes": ("total_bytes", int),
    }
    if stop_type in stop_limit_fields:
        field_name, num_cls = stop_limit_fields[stop_type]
        try:
            limit_val = num_cls(stop_cond.get(field_name, 0) or 0)
        except (TypeError, ValueError):
            limit_val = 0
        if limit_val <= 0:
            errors.append(
                f"stop_condition.{field_name} must be > 0 when stop_condition.type is '{stop_type}'."
            )
    elif stop_type != "manual":
        errors.append(f"Unknown stop_condition.type '{stop_type}'.")

    scale = estimate_scale_and_ram(run_config, client_health, server_health)
    errors.extend(scale["errors"])
    warnings.extend(scale["warnings"])

    # 5. Per-side TLS validation
    client_tls = merge_side_tls(tls_cfg, "client")
    server_tls = merge_side_tls(tls_cfg, "server")

    side_ranges: dict[str, tuple[int, int]] = {}
    for side_name, side_cfg in (("Client", client_tls), ("Server", server_tls)):
        min_v = str(side_cfg.get("min_version", "TLSv1.2"))
        max_v = str(side_cfg.get("max_version", "TLSv1.3"))
        seclevel = int(side_cfg.get("seclevel", 2))
        cipher_list = str(side_cfg.get("cipher_list", "")).strip()
        ciphersuites = str(side_cfg.get("ciphersuites", "")).strip()

        if min_v not in TLS_VERSION_ORDER or max_v not in TLS_VERSION_ORDER:
            errors.append(f"{side_name} has unknown TLS version ({min_v}..{max_v}).")
            continue
        min_ord = TLS_VERSION_ORDER[min_v]
        max_ord = TLS_VERSION_ORDER[max_v]
        side_ranges[side_name] = (min_ord, max_ord)

        if min_ord > max_ord:
            errors.append(f"{side_name} min_version ({min_v}) cannot exceed max_version ({max_v}).")

        if min_ord == 4 and max_ord == 4 and not ciphersuites:
            errors.append(f"{side_name} uses TLSv1.3 exclusively but TLS 1.3 ciphersuites is empty.")
        elif max_ord == 4 and not ciphersuites:
            warnings.append(f"{side_name} includes TLSv1.3 in version range with empty TLS 1.3 ciphersuites.")

        if min_ord <= 3 and not cipher_list:
            errors.append(f"{side_name} allows TLS <= 1.2 ({min_v}) but TLS <= 1.2 cipher_list is empty.")

        if min_ord <= 2 and seclevel >= 2:
            errors.append(
                f"{side_name} requests {min_v} while @SECLEVEL={seclevel}; Ubuntu OpenSSL 3.0.13 disables "
                f"TLS 1.0/1.1 at @SECLEVEL>=2. Lower @SECLEVEL to 0 or 1, or set min_version >= TLSv1.2."
            )
        if seclevel < 2:
            warnings.append(
                f"{side_name} @SECLEVEL={seclevel} lowers OpenSSL security policy below Ubuntu default (2)."
            )

    # 6. Cross-side compatibility checks (downgraded to warnings when allow_mismatch_negative_test=True)
    def _add_compat_issue(msg: str) -> None:
        if allow_negative:
            warnings.append(f"[Negative Test Override] {msg}")
        else:
            errors.append(msg)

    if "Client" in side_ranges and "Server" in side_ranges:
        c_min, c_max = side_ranges["Client"]
        s_min, s_max = side_ranges["Server"]
        if max(c_min, s_min) > min(c_max, s_max):
            _add_compat_issue(
                f"Client TLS version range ({client_tls.get('min_version')}..{client_tls.get('max_version')}) "
                f"is disjoint from Server ({server_tls.get('min_version')}..{server_tls.get('max_version')})."
            )

    # ALPN strict enforce mismatch check
    if server_tls.get("alpn_enforce"):
        c_alpn = set(client_tls.get("alpn") or [])
        s_alpn = set(server_tls.get("alpn") or [])
        if s_alpn and not (c_alpn & s_alpn):
            _add_compat_issue(
                f"Server alpn_enforce is enabled with {sorted(s_alpn)} but Client ALPN is {sorted(c_alpn)}."
            )

    # PKI & mTLS checks
    pki = tls_cfg.get("pki") or {}
    pki_mode = str(pki.get("mode", "auto_ephemeral"))
    mtls_verify = str(server_tls.get("mtls_verify", "none"))

    if pki_mode == "custom":
        if not str(pki.get("server_cert_pem", "")).strip() or not str(pki.get("server_key_pem", "")).strip():
            errors.append("Custom PKI mode requires server_cert_pem and server_key_pem.")
        _validate_custom_pem_pair(
            str(pki.get("server_cert_pem", "")),
            str(pki.get("server_key_pem", "")),
            "Server",
            errors,
        )
        _validate_custom_pem_pair(
            str(pki.get("client_cert_pem", "")),
            str(pki.get("client_key_pem", "")),
            "Client",
            errors,
        )
        if pki.get("ca_pem", "").strip():
            try:
                x509.load_pem_x509_certificate(str(pki["ca_pem"]).encode("utf-8"))
            except Exception as exc:
                errors.append(f"Invalid CA certificate PEM: {exc}")

        if mtls_verify == "required":
            if not str(pki.get("ca_pem", "")).strip():
                _add_compat_issue("mTLS required on server, but ca_pem trust store is missing.")
            if not str(pki.get("client_cert_pem", "")).strip() or not str(pki.get("client_key_pem", "")).strip():
                _add_compat_issue("mTLS required on server, but client certificate/key is missing.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "scale_estimate": scale,
        "interface_resolution": {
            "client": c_iface_res,
            "server": s_iface_res,
        },
    }


def validate_multi_profile_conflicts(
    profiles: list[dict[str, Any]],
    client_health: dict[str, Any] | None = None,
    server_health: dict[str, Any] | None = None,
    server_listening: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate cross-profile port/CIDR conflicts and aggregate VM RAM/CPU budgets."""
    errors: list[str] = []
    warnings: list[str] = []

    if not profiles:
        return {
            "valid": False,
            "errors": ["At least one profile must be enabled in the run queue."],
            "warnings": [],
            "total_estimated_ram_mb": 0.0,
            "total_threads": 0,
        }

    parsed: list[dict[str, Any]] = []
    total_ram_mb = 0.0
    total_threads = 0

    for idx, prof in enumerate(profiles):
        label = str(prof.get("profile_name") or f"Profile #{idx + 1}")
        net = prof.get("network") or {}
        load = prof.get("load") or {}

        c_net: ipaddress.IPv4Network | None = None
        s_net: ipaddress.IPv4Network | None = None
        try:
            c_net = ipaddress.ip_network(str(net.get("client_cidr", "")), strict=False)
        except ValueError:
            pass
        try:
            s_net = ipaddress.ip_network(str(net.get("server_cidr", "")), strict=False)
        except ValueError:
            pass

        ports: set[int] = set()
        for raw_p in net.get("server_ports") or []:
            try:
                ports.add(int(raw_p))
            except (TypeError, ValueError):
                pass

        s_ips = s_net.num_addresses if isinstance(s_net, ipaddress.IPv4Network) else 0
        endpoint_count = s_ips * len(ports)
        # Server engine binds wildcard 0.0.0.0:<port> whenever |server_ips| * |ports| > 256
        wildcard_bind = endpoint_count > 256 or s_ips == 0

        scale = estimate_scale_and_ram(prof, None, None)
        total_ram_mb += float(scale.get("estimated_ram_mb", 0.0))
        total_threads += max(1, int(load.get("threads", 1) or 1))

        parsed.append(
            {
                "label": label,
                "c_net": c_net,
                "s_net": s_net,
                "ports": ports,
                "wildcard_bind": wildcard_bind,
            }
        )

    for i in range(len(parsed)):
        a = parsed[i]
        for j in range(i + 1, len(parsed)):
            b = parsed[j]
            shared_ports = sorted(a["ports"] & b["ports"])
            if shared_ports:
                if a["wildcard_bind"] or b["wildcard_bind"]:
                    errors.append(
                        f"Profiles '{a['label']}' and '{b['label']}' share server port(s) {shared_ports}, "
                        f"which collides because >256 server IP:port endpoints bind wildcard 0.0.0.0."
                    )
                elif a["s_net"] and b["s_net"] and a["s_net"].overlaps(b["s_net"]):
                    errors.append(
                        f"Profiles '{a['label']}' and '{b['label']}' share server port(s) {shared_ports} "
                        f"on overlapping server CIDRs ({a['s_net']} vs {b['s_net']})."
                    )

            if a["c_net"] and b["s_net"] and a["c_net"].overlaps(b["s_net"]):
                errors.append(
                    f"Profile '{a['label']}' client CIDR ({a['c_net']}) overlaps "
                    f"Profile '{b['label']}' server CIDR ({b['s_net']})."
                )
            if a["s_net"] and b["c_net"] and a["s_net"].overlaps(b["c_net"]):
                errors.append(
                    f"Profile '{a['label']}' server CIDR ({a['s_net']}) overlaps "
                    f"Profile '{b['label']}' client CIDR ({b['c_net']})."
                )
            if a["c_net"] and b["c_net"] and a["c_net"] != b["c_net"] and a["c_net"].overlaps(b["c_net"]):
                errors.append(
                    f"Profiles '{a['label']}' and '{b['label']}' have partially overlapping "
                    f"client CIDRs ({a['c_net']} vs {b['c_net']}); use identical or disjoint client CIDRs."
                )
            if a["s_net"] and b["s_net"] and a["s_net"] != b["s_net"] and a["s_net"].overlaps(b["s_net"]):
                errors.append(
                    f"Profiles '{a['label']}' and '{b['label']}' have partially overlapping "
                    f"server CIDRs ({a['s_net']} vs {b['s_net']}); use identical or disjoint server CIDRs."
                )

    total_ram_mb = round(total_ram_mb, 2)
    for label, health in (("Client", client_health), ("Server", server_health)):
        if not health:
            continue
        avail_mb = float(health.get("mem_avail_mb", 0) or 0)
        if avail_mb > 0:
            if total_ram_mb > avail_mb * 0.75:
                errors.append(
                    f"Aggregate multi-profile estimated RAM ({total_ram_mb:.1f} MB across {len(profiles)} profiles) "
                    f"exceeds 75% of {label} VM available RAM ({avail_mb:.1f} MB)."
                )
            elif total_ram_mb > avail_mb * 0.55:
                warnings.append(
                    f"Aggregate multi-profile estimated RAM ({total_ram_mb:.1f} MB) exceeds 55% of "
                    f"{label} VM available RAM ({avail_mb:.1f} MB)."
                )
        cpus = int(health.get("cpu_count", 0) or 0)
        if cpus > 0 and total_threads > cpus * 2:
            warnings.append(
                f"Aggregate worker threads ({total_threads}) exceeds 2x {label} VM vCPUs ({cpus}); "
                f"consider reducing threads per profile to avoid context-switch overhead."
            )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "total_estimated_ram_mb": total_ram_mb,
        "total_threads": total_threads,
    }


def run_biopair_dryrun(
    run_config: dict[str, Any],
    pki_bundle: dict[str, Any] | None = None,
    engine_bin: str | None = None,
) -> dict[str, Any]:
    """Run local tlsgen-engine --validate (BIO_pair handshake) if binary is available."""
    resolved_bin = resolve_engine_bin(engine_bin)
    if not resolved_bin:
        return {
            "ran": False,
            "valid": True,
            "errors": [],
            "warnings": [],
            "note": "Local tlsgen-engine binary absent; authoritative validation delegated to VM agents.",
        }

    tmp_dir = Path(tempfile.mkdtemp(prefix="tlsgen-biopair-"))
    os.chmod(tmp_dir, 0o700)
    try:
        cfg_copy = copy.deepcopy(run_config)
        bundle = pki_bundle or cfg_copy.get("tls", {}).get("pki", {})
        pem_map = {
            "ca_pem": "ca.pem",
            "server_cert_pem": "server_cert.pem",
            "server_key_pem": "server_key.pem",
            "client_cert_pem": "client_cert.pem",
            "client_key_pem": "client_key.pem",
        }
        paths: dict[str, str] = {}
        for k, fname in pem_map.items():
            val = bundle.get(k)
            if isinstance(val, str) and val.strip():
                p = tmp_dir / fname
                p.write_text(val, encoding="utf-8")
                os.chmod(p, 0o600)
                paths[f"{k}_path"] = str(p)
        if paths:
            cfg_copy.setdefault("tls", {}).setdefault("pki", {}).update(paths)

        cfg_path = tmp_dir / "biopair_validate.json"
        cfg_path.write_text(json.dumps(cfg_copy), encoding="utf-8")
        os.chmod(cfg_path, 0o600)

        proc = subprocess.run(
            [resolved_bin, "--validate", "--config", str(cfg_path)],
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
                    "ran": True,
                    "valid": bool(parsed.get("valid", proc.returncode == 0)),
                    "errors": list(parsed.get("errors", [])),
                    "warnings": list(parsed.get("warnings", [])),
                }
            except json.JSONDecodeError:
                pass
        return {
            "ran": True,
            "valid": proc.returncode == 0,
            "errors": [] if proc.returncode == 0 else [raw or f"BIO_pair validate failed ({proc.returncode})"],
            "warnings": [],
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _gen_private_key(key_type: str) -> Any:
    kt = (key_type or "ECDSA-P256").upper()
    if kt == "RSA-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kt == "RSA-4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    if kt == "ECDSA-P384":
        return ec.generate_private_key(ec.SECP384R1())
    if kt == "ED25519":
        return ed25519.Ed25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


def _sign_hash(key: Any) -> hashes.HashAlgorithm | None:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return None
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP384R1):
        return hashes.SHA384()
    return hashes.SHA256()


def generate_ephemeral_pki(params: dict[str, Any], engine_bin: str | None = None) -> dict[str, Any]:
    """Generate CA + Server + Client PEMs (via tlsgen-engine --gen-pki or cryptography fallback)."""
    resolved_bin = resolve_engine_bin(engine_bin)
    if resolved_bin:
        tmp_dir = Path(tempfile.mkdtemp(prefix="tlsgen-pki-"))
        try:
            cfg_path = tmp_dir / "pki_req.json"
            sni_hosts = [str(h) for h in (params.get("sni_hosts") or ["tls.lab.local"]) if h]
            req_cfg = {
                "network": {"server_cidr": params.get("server_cidr", "172.21.0.0/24")},
                "tls": {
                    "pki": {"key_type": params.get("key_type", "ECDSA-P256")},
                    "sni": {"mode": "list", "value": sni_hosts[0] if sni_hosts else "", "list": sni_hosts},
                },
            }
            cfg_path.write_text(json.dumps(req_cfg), encoding="utf-8")
            proc = subprocess.run(
                [resolved_bin, "--gen-pki", "--config", str(cfg_path)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                try:
                    data = json.loads(proc.stdout)
                    if "ca_pem" in data and "server_cert_pem" in data:
                        data.setdefault("source", "tlsgen-engine")
                        b64 = data.get("ocsp_response_b64") or data.get("ocsp_staple_b64") or ""
                        data["ocsp_response_b64"] = b64
                        data["ocsp_staple_b64"] = b64
                        return data
                except json.JSONDecodeError:
                    pass
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # Pure Python cryptography fallback (matches OpenSSL 3.0.13 standards)
    key_type = str(params.get("key_type", "ECDSA-P256"))
    days = max(1, int(params.get("days", 30) or 30))
    sni_hosts = list(params.get("sni_hosts") or ["tls.lab.local"])
    server_cidr = str(params.get("server_cidr", "172.21.0.0/24"))
    gen_client = bool(params.get("generate_client_cert", True))

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = _gen_private_key(key_type)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TLSGen Ephemeral CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, _sign_hash(ca_key))
    )

    # Server Cert with SANs for SNIs and up to first 64 IPs in server_cidr
    srv_key = _gen_private_key(key_type)
    san_entries: list[x509.GeneralName] = []
    for host in sni_hosts:
        h = str(host).strip()
        if h:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(h)))
            except ValueError:
                san_entries.append(x509.DNSName(h))
    if not san_entries:
        san_entries.append(x509.DNSName("tls.lab.local"))

    try:
        s_net = ipaddress.ip_network(server_cidr, strict=False)
        for idx, ip_addr in enumerate(s_net):
            if idx >= 64:
                break
            san_entries.append(x509.IPAddress(ip_addr))
    except ValueError:
        pass

    srv_cn = str(sni_hosts[0]) if sni_hosts else "tls.lab.local"
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, srv_cn[:64])])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(ca_key, _sign_hash(ca_key))
    )

    client_cert_pem = ""
    client_key_pem = ""
    if gen_client:
        cli_key = _gen_private_key(key_type)
        cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tlsgen-client")])
        cli_cert = (
            x509.CertificateBuilder()
            .subject_name(cli_name)
            .issuer_name(ca_name)
            .public_key(cli_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
            )
            .sign(ca_key, _sign_hash(ca_key))
        )
        client_cert_pem = cli_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        client_key_pem = cli_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")

    ocsp_b64 = ""
    if params.get("generate_ocsp_staple"):
        try:
            from cryptography.x509 import ocsp

            builder = ocsp.OCSPResponseBuilder()
            builder = builder.add_response(
                cert=srv_cert,
                issuer=ca_cert,
                algorithm=hashes.SHA1(),
                cert_status=ocsp.OCSPCertStatus.GOOD,
                this_update=now,
                next_update=now + datetime.timedelta(days=days),
                revocation_time=None,
                revocation_reason=None,
            ).responder_id(ocsp.OCSPResponderEncoding.HASH, ca_cert)
            ocsp_resp = builder.sign(ca_key, _sign_hash(ca_key))
            ocsp_b64 = base64.b64encode(ocsp_resp.public_bytes(serialization.Encoding.DER)).decode("ascii")
        except Exception:
            ocsp_b64 = ""

    return {
        "source": "cryptography",
        "key_type": key_type,
        "ca_pem": ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        "server_cert_pem": srv_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
        "server_key_pem": srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8"),
        "client_cert_pem": client_cert_pem,
        "client_key_pem": client_key_pem,
        "ocsp_staple_b64": ocsp_b64,
        "ocsp_response_b64": ocsp_b64,
    }
