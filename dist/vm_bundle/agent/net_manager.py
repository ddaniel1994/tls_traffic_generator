"""AnyIP network manager, interface smart-resolver, and safety guards (stdlib only)."""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ROUTE_PROTO = "199"
RESERVED_PORTS: frozenset[int] = frozenset({2001, 2002, 8000, 8001, 8002, 8080})
RESERVED_PORT_RANGE: tuple[int, int] = (30000, 31099)

STATIC_PROTECTED_SUBNETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
)

DEFAULT_ROUTES_FILE = Path("/var/run/tlsgen-agent/routes.json")
FALLBACK_ROUTES_FILE = Path("/tmp/tlsgen-agent/routes.json")


class NetConfigError(ValueError):
    """Raised when network interface, CIDR, port, or route setup fails validation."""


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str = ""


CmdRunner = Callable[[list[str]], CmdResult]


def default_cmd_runner(cmd: list[str]) -> CmdResult:
    """Execute a system command via subprocess.run."""
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return CmdResult(proc.returncode, proc.stdout, proc.stderr)


@dataclass
class NetworkManager:
    """Manages NIC discovery, subnet/port guards, and AnyIP proto 199 routes."""

    cmd_runner: CmdRunner = default_cmd_runner
    routes_file: Path | None = None
    _resolved_routes_file: Path | None = field(default=None, init=False, repr=False)

    def _run(self, cmd: list[str]) -> CmdResult:
        return self.cmd_runner(cmd)

    def _get_routes_file(self) -> Path:
        if self.routes_file is not None:
            return self.routes_file
        if self._resolved_routes_file is not None:
            return self._resolved_routes_file
        for candidate in (DEFAULT_ROUTES_FILE, FALLBACK_ROUTES_FILE):
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                probe = candidate.parent / ".write_probe"
                probe.write_text("ok", encoding="utf-8")
                probe.unlink(missing_ok=True)
                self._resolved_routes_file = candidate
                return candidate
            except OSError:
                continue
        self._resolved_routes_file = FALLBACK_ROUTES_FILE
        return FALLBACK_ROUTES_FILE

    def _run_ip_json(self, args: list[str]) -> list[dict[str, Any]]:
        res = self._run(["ip", "-j", *args])
        if res.returncode != 0:
            raise NetConfigError(
                f"Command 'ip -j {' '.join(args)}' failed ({res.returncode}): {res.stderr.strip()}"
            )
        raw = res.stdout.strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise NetConfigError(f"Failed to parse JSON from ip -j {' '.join(args)}: {exc}") from exc
        if not isinstance(data, list):
            return []
        return data

    def discover_interfaces(self) -> dict[str, Any]:
        """Discover host network interfaces and default route interface via ip -j."""
        addrs = self._run_ip_json(["addr", "show"])
        default_routes = self._run_ip_json(["route", "show", "default"])

        default_by_dev: dict[str, str] = {}
        for rt in default_routes:
            dev = rt.get("dev")
            if dev:
                default_by_dev[str(dev)] = str(rt.get("gateway", ""))

        interfaces: list[dict[str, Any]] = []
        for entry in addrs:
            name = str(entry.get("ifname", ""))
            if not name:
                continue
            operstate = str(entry.get("operstate", "UNKNOWN")).upper()
            flags = [str(f) for f in entry.get("flags", [])]
            mtu = int(entry.get("mtu", 0) or 0)
            link_type = str(entry.get("link_type", ""))

            ipv4_cidrs: list[str] = []
            ipv4_addrs: list[str] = []
            for addr in entry.get("addr_info", []):
                if addr.get("family") == "inet" and addr.get("local") and addr.get("prefixlen") is not None:
                    ip_str = str(addr["local"])
                    prefix = int(addr["prefixlen"])
                    ipv4_addrs.append(ip_str)
                    ipv4_cidrs.append(f"{ip_str}/{prefix}")

            is_default = name in default_by_dev
            interfaces.append(
                {
                    "name": name,
                    "operstate": operstate,
                    "flags": flags,
                    "mtu": mtu,
                    "link_type": link_type,
                    "ipv4_cidrs": ipv4_cidrs,
                    "ipv4_addrs": ipv4_addrs,
                    "is_default_route": is_default,
                    "default_gateway": default_by_dev.get(name, ""),
                }
            )

        default_data_interface = self._pick_default_data_interface(interfaces)
        return {
            "interfaces": interfaces,
            "default_data_interface": default_data_interface,
        }

    @staticmethod
    def _is_interface_up(iface: dict[str, Any]) -> bool:
        return str(iface.get("operstate", "")).upper() == "UP"

    @classmethod
    def _pick_default_data_interface(cls, interfaces: list[dict[str, Any]]) -> str | None:
        # Prefer UP non-loopback interface carrying the default route.
        for iface in interfaces:
            if iface["name"] == "lo" or iface.get("link_type") == "loopback":
                continue
            if iface.get("is_default_route") and cls._is_interface_up(iface) and iface.get("ipv4_cidrs"):
                return str(iface["name"])
        # Fallback: first non-loopback UP interface with a global IPv4 address.
        for iface in interfaces:
            if iface["name"] == "lo" or iface.get("link_type") == "loopback":
                continue
            if cls._is_interface_up(iface) and iface.get("ipv4_cidrs"):
                return str(iface["name"])
        # Last resort: any non-loopback UP interface.
        for iface in interfaces:
            if iface["name"] == "lo" or iface.get("link_type") == "loopback":
                continue
            if cls._is_interface_up(iface):
                return str(iface["name"])
        return None

    def resolve_interface(
        self, requested_interface: str, interfaces_info: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Resolve requested interface name, smart-mapping eth0/auto/'' to active default NIC."""
        info = interfaces_info if interfaces_info is not None else self.discover_interfaces()
        interfaces: list[dict[str, Any]] = info.get("interfaces", [])
        by_name = {i["name"]: i for i in interfaces}
        req = (requested_interface or "").strip()

        # Exact match first if interface exists
        if req and req in by_name:
            target = by_name[req]
            if not self._is_interface_up(target):
                raise NetConfigError(
                    f"Interface '{req}' is {target.get('operstate', 'DOWN')} and cannot be used for traffic."
                )
            if req != "lo" and not target.get("ipv4_addrs"):
                raise NetConfigError(
                    f"Interface '{req}' has no IPv4 address configured and cannot carry AnyIP peer traffic."
                )
            return {
                "requested_interface": req,
                "resolved_interface": req,
                "auto_mapped": False,
                "operstate": target["operstate"],
                "ipv4_addrs": target.get("ipv4_addrs", []),
                "ipv4_cidrs": target.get("ipv4_cidrs", []),
            }

        # Smart fallback when eth0 (absent), "", or "auto" is requested
        if req in ("", "auto", "eth0"):
            default_iface = info.get("default_data_interface")
            if not default_iface or default_iface not in by_name:
                raise NetConfigError(
                    f"Requested interface '{req or 'auto'}' could not be resolved: no UP data interface found."
                )
            target = by_name[default_iface]
            if not self._is_interface_up(target):
                raise NetConfigError(
                    f"Default data interface '{default_iface}' is {target.get('operstate', 'DOWN')}."
                )
            return {
                "requested_interface": req or "auto",
                "resolved_interface": default_iface,
                "auto_mapped": default_iface != req,
                "operstate": target["operstate"],
                "ipv4_addrs": target.get("ipv4_addrs", []),
                "ipv4_cidrs": target.get("ipv4_cidrs", []),
            }

        raise NetConfigError(f"Requested interface '{req}' does not exist on this host.")

    def get_protected_subnets(
        self, interfaces_info: dict[str, Any] | None = None
    ) -> list[tuple[ipaddress.IPv4Network, str]]:
        """Collect dynamic protected subnets from active interfaces, main routes, + static reserved blocks."""
        protected: list[tuple[ipaddress.IPv4Network, str]] = [
            (net, f"reserved ({net})") for net in STATIC_PROTECTED_SUBNETS
        ]
        info = interfaces_info if interfaces_info is not None else self.discover_interfaces()
        for iface in info.get("interfaces", []):
            name = iface.get("name", "unknown")
            for cidr in iface.get("ipv4_cidrs", []):
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    if isinstance(net, ipaddress.IPv4Network):
                        protected.append((net, f"interface {name} ({net})"))
                except ValueError:
                    continue
            gw = iface.get("default_gateway")
            if gw:
                try:
                    gw_net = ipaddress.ip_network(f"{gw}/32", strict=False)
                    if isinstance(gw_net, ipaddress.IPv4Network):
                        protected.append((gw_net, f"default gateway on {name} ({gw_net})"))
                except ValueError:
                    continue

        # Also protect arbitrary non-default, non-proto-199 routed subnets in table main
        try:
            main_routes = self._run_ip_json(["route", "show", "table", "main"])
        except NetConfigError:
            main_routes = []
        for rt in main_routes:
            proto = str(rt.get("protocol", ""))
            if proto == ROUTE_PROTO:
                continue
            dst = str(rt.get("dst", "")).strip()
            if not dst or dst == "default":
                continue
            try:
                net = ipaddress.ip_network(dst, strict=False)
            except ValueError:
                continue
            if isinstance(net, ipaddress.IPv4Network) and net.prefixlen > 0:
                dev = rt.get("dev") or "main"
                protected.append((net, f"routed subnet on {dev} ({net})"))

        return protected

    def validate_cidrs(
        self,
        local_cidr: str,
        peer_cidr: str | None = None,
        interfaces_info: dict[str, Any] | None = None,
    ) -> list[str]:
        """Validate virtual CIDRs against protected host subnets and each other."""
        errors: list[str] = []
        protected = self.get_protected_subnets(interfaces_info)

        def _parse_and_check(cidr_str: str, label: str) -> ipaddress.IPv4Network | None:
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
            except ValueError as exc:
                errors.append(f"Invalid {label} CIDR '{cidr_str}': {exc}")
                return None
            if not isinstance(net, ipaddress.IPv4Network):
                errors.append(f"{label} CIDR '{cidr_str}' must be IPv4.")
                return None
            if net.prefixlen < 8:
                errors.append(
                    f"{label} CIDR '{net}' is too broad (prefix /{net.prefixlen}); minimum prefix is /8."
                )
                return None
            for prot_net, desc in protected:
                if net.overlaps(prot_net):
                    errors.append(
                        f"{label} CIDR '{net}' overlaps protected subnet {desc}."
                    )
            return net

        local_net = _parse_and_check(local_cidr, "local")
        peer_net = _parse_and_check(peer_cidr, "peer") if peer_cidr else None

        if local_net is not None and peer_net is not None and local_net.overlaps(peer_net):
            errors.append(
                f"Local CIDR '{local_net}' overlaps peer CIDR '{peer_net}'; virtual pools must be disjoint."
            )
        return errors

    @staticmethod
    def is_reserved_port(port: int) -> bool:
        """Return True if port falls in hardcoded protected host ports/ranges."""
        if port in RESERVED_PORTS:
            return True
        return RESERVED_PORT_RANGE[0] <= port <= RESERVED_PORT_RANGE[1]

    @classmethod
    def validate_ports(
        cls,
        ports: list[int],
        listening: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """Validate server ports against hardcoded reserved ports and active listening sockets."""
        errors: list[str] = []
        if not ports:
            errors.append("At least one server port must be specified.")
            return errors

        bound_ports: dict[int, list[str]] = {}
        for item in listening or []:
            try:
                p = int(item["port"])
            except (KeyError, TypeError, ValueError):
                continue
            bound_ports.setdefault(p, []).append(str(item.get("local_ip", "*")))

        for raw_port in ports:
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                errors.append(f"Invalid port value: {raw_port!r}")
                continue
            if port < 1 or port > 65535:
                errors.append(f"Port {port} is out of range (1..65535).")
                continue
            if cls.is_reserved_port(port):
                errors.append(
                    f"Port {port} is in the reserved non-interference list "
                    f"(2001, 2002, 8000-8002, 8080, 30000-31099)."
                )
            elif port in bound_ports:
                addrs = ", ".join(sorted(set(bound_ports[port])))
                errors.append(f"Port {port} is already bound on this VM ({addrs}).")
        return errors

    def _enable_ip_nonlocal_bind(self) -> None:
        proc_path = Path("/proc/sys/net/ipv4/ip_nonlocal_bind")
        try:
            if proc_path.exists():
                current = proc_path.read_text(encoding="utf-8").strip()
                if current == "1":
                    return
                proc_path.write_text("1\n", encoding="utf-8")
                return
        except OSError:
            pass
        res = self._run(["sysctl", "-w", "net.ipv4.ip_nonlocal_bind=1"])
        if res.returncode != 0:
            raise NetConfigError(
                f"Failed to set net.ipv4.ip_nonlocal_bind=1: {res.stderr.strip()}"
            )

    def _save_routes_state(self, state: dict[str, Any]) -> None:
        path = self._get_routes_file()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            # Fallback to /tmp if primary path failed dynamically
            FALLBACK_ROUTES_FILE.parent.mkdir(parents=True, exist_ok=True)
            tmp = FALLBACK_ROUTES_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
            os.replace(tmp, FALLBACK_ROUTES_FILE)

    def _clear_routes_state(self) -> None:
        for candidate in {self._get_routes_file(), DEFAULT_ROUTES_FILE, FALLBACK_ROUTES_FILE}:
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass

    def setup_routes(
        self,
        interface: str,
        local_cidr: str,
        peer_cidr: str,
        peer_gateway_ip: str,
    ) -> dict[str, Any]:
        """Atomically install AnyIP local + peer proto 199 routes with safety guards."""
        return self.setup_routes_batch(
            [
                {
                    "interface": interface,
                    "local_cidr": local_cidr,
                    "peer_cidr": peer_cidr,
                    "peer_gateway_ip": peer_gateway_ip,
                }
            ]
        )

    def setup_routes_batch(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        """Atomically install AnyIP local + peer proto 199 routes for 1..N profiles."""
        if not items:
            raise NetConfigError("At least one route specification is required.")

        info = self.discover_interfaces()
        normalized: list[tuple[str, str, str, str, bool]] = []
        seen_keys: set[tuple[str, str, str, str]] = set()
        local_nets: list[ipaddress.IPv4Network] = []
        peer_nets: list[ipaddress.IPv4Network] = []

        for item in items:
            interface = str(item.get("interface", "eth0"))
            local_cidr = str(item.get("local_cidr", ""))
            peer_cidr = str(item.get("peer_cidr", ""))
            peer_gateway_ip = str(item.get("peer_gateway_ip", ""))
            resolved = self.resolve_interface(interface, info)
            iface_name = resolved["resolved_interface"]

            cidr_errors = self.validate_cidrs(local_cidr, peer_cidr, info)
            if cidr_errors:
                raise NetConfigError("; ".join(cidr_errors))

            try:
                gw_ip = str(ipaddress.IPv4Address(peer_gateway_ip))
            except ipaddress.AddressValueError as exc:
                raise NetConfigError(f"Invalid peer_gateway_ip '{peer_gateway_ip}': {exc}") from exc

            l_net_obj = ipaddress.ip_network(local_cidr, strict=False)
            p_net_obj = ipaddress.ip_network(peer_cidr, strict=False)
            assert isinstance(l_net_obj, ipaddress.IPv4Network)
            assert isinstance(p_net_obj, ipaddress.IPv4Network)
            local_nets.append(l_net_obj)
            peer_nets.append(p_net_obj)

            key = (iface_name, str(l_net_obj), str(p_net_obj), gw_ip)
            if key not in seen_keys:
                seen_keys.add(key)
                normalized.append((iface_name, str(l_net_obj), str(p_net_obj), gw_ip, resolved["auto_mapped"]))

        for l_net in local_nets:
            for p_net in peer_nets:
                if l_net.overlaps(p_net):
                    raise NetConfigError(
                        f"Cross-profile CIDR overlap: local '{l_net}' overlaps peer '{p_net}'."
                    )

        self._enable_ip_nonlocal_bind()

        installed: list[dict[str, Any]] = []
        installed_locals: set[tuple[str, str]] = set()
        installed_peers: set[tuple[str, str]] = set()

        def _rollback() -> None:
            for iface_name, peer_net in installed_peers:
                self._run(["ip", "route", "del", peer_net, "dev", iface_name, "table", "main", "proto", ROUTE_PROTO])
            for iface_name, local_net in installed_locals:
                self._run(["ip", "route", "del", "local", local_net, "dev", iface_name, "table", "local", "proto", ROUTE_PROTO])

        for iface_name, local_net, peer_net, gw_ip, _auto in normalized:
            if (iface_name, local_net) not in installed_locals:
                local_cmd = [
                    "ip", "route", "replace", "local", local_net, "dev", iface_name, "proto", ROUTE_PROTO
                ]
                res_local = self._run(local_cmd)
                if res_local.returncode != 0:
                    _rollback()
                    raise NetConfigError(
                        f"Failed to install local AnyIP route '{' '.join(local_cmd)}': {res_local.stderr.strip()}"
                    )
                installed_locals.add((iface_name, local_net))
                installed.append(
                    {"table": "local", "type": "local", "dst": local_net, "dev": iface_name, "proto": ROUTE_PROTO}
                )

            if (iface_name, peer_net) not in installed_peers:
                peer_cmd = [
                    "ip", "route", "replace", peer_net, "via", gw_ip, "dev", iface_name, "proto", ROUTE_PROTO
                ]
                res_peer = self._run(peer_cmd)
                if res_peer.returncode != 0:
                    _rollback()
                    raise NetConfigError(
                        f"Failed to install peer route '{' '.join(peer_cmd)}': {res_peer.stderr.strip()}"
                    )
                installed_peers.add((iface_name, peer_net))
                installed.append(
                    {"table": "main", "type": "unicast", "dst": peer_net, "via": gw_ip, "dev": iface_name, "proto": ROUTE_PROTO}
                )

        self._save_routes_state({"routes": installed, "interface": normalized[0][0]})
        return {
            "resolved_interface": normalized[0][0],
            "auto_mapped": normalized[0][4],
            "installed_routes": installed,
        }

    def reap_orphaned_routes(self) -> dict[str, Any]:
        """Inspect main and local tables for proto 199 routes and remove ONLY proto 199 routes."""
        removed: list[dict[str, Any]] = []
        errors: list[str] = []

        for table in ("main", "local"):
            try:
                routes = self._run_ip_json(["route", "show", "table", table, "proto", ROUTE_PROTO])
            except NetConfigError as exc:
                errors.append(str(exc))
                continue

            for rt in routes:
                proto = str(rt.get("protocol", "") or "")
                # ip -j route show ... proto 199 omits "protocol" when filtered; if present, verify it is 199
                if proto and proto != ROUTE_PROTO:
                    continue
                dst = rt.get("dst")
                if not dst:
                    continue
                rt_type = str(rt.get("type", "unicast"))
                dev = rt.get("dev")
                cmd = ["ip", "route", "del"]
                if table == "local" or rt_type == "local":
                    cmd.append("local")
                cmd.append(str(dst))
                gw = rt.get("gateway") or rt.get("via")
                if gw:
                    cmd.extend(["via", str(gw)])
                if dev:
                    cmd.extend(["dev", str(dev)])
                cmd.extend(["table", table, "proto", ROUTE_PROTO])

                res = self._run(cmd)
                if res.returncode == 0:
                    removed.append(
                        {"table": table, "type": rt_type, "dst": dst, "dev": dev, "proto": ROUTE_PROTO}
                    )
                else:
                    errors.append(f"Failed deleting {' '.join(cmd)}: {res.stderr.strip()}")

        self._clear_routes_state()
        return {"removed_routes": removed, "errors": errors}
