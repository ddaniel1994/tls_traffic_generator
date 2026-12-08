"""Linux /proc, sysctl, and socket listener telemetry monitor (stdlib only)."""

from __future__ import annotations

import os
import re
import resource
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class SystemMonitor:
    """Collects VM CPU, RAM, conntrack, FD, RSS, NIC rates, and listening TCP ports."""

    proc_root: Path = Path("/proc")
    ss_runner: Callable[[list[str]], tuple[int, str]] | None = None
    _prev_cpu: tuple[int, int] | None = field(default=None, init=False, repr=False)
    _prev_net: dict[str, tuple[float, int, int, int, int]] = field(
        default_factory=dict, init=False, repr=False
    )

    def get_cpu_count(self) -> int:
        return os.cpu_count() or 1

    def get_cpu_percent(self) -> float:
        """Compute aggregate CPU utilization percentage from /proc/stat."""
        stat_path = self.proc_root / "stat"
        try:
            first_line = stat_path.read_text(encoding="utf-8").splitlines()[0]
        except (OSError, IndexError):
            return 0.0
        parts = first_line.split()
        if len(parts) < 5 or parts[0] != "cpu":
            return 0.0
        values = [int(v) for v in parts[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)

        prev = self._prev_cpu
        self._prev_cpu = (idle, total)
        if prev is None:
            return 0.0
        d_idle = idle - prev[0]
        d_total = total - prev[1]
        if d_total <= 0:
            return 0.0
        pct = 100.0 * (1.0 - (d_idle / d_total))
        return round(max(0.0, min(100.0, pct)), 2)

    def get_mem_info(self) -> dict[str, float]:
        """Parse /proc/meminfo into MB totals and utilization percentage."""
        meminfo_path = self.proc_root / "meminfo"
        parsed: dict[str, int] = {}
        try:
            for line in meminfo_path.read_text(encoding="utf-8").splitlines():
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                num_str = rest.strip().split()[0]
                parsed[key.strip()] = int(num_str)
        except (OSError, ValueError, IndexError):
            return {
                "mem_total_mb": 0.0,
                "mem_avail_mb": 0.0,
                "mem_free_mb": 0.0,
                "mem_used_mb": 0.0,
                "mem_used_pct": 0.0,
            }

        total_kb = parsed.get("MemTotal", 0)
        avail_kb = parsed.get("MemAvailable", parsed.get("MemFree", 0))
        free_kb = parsed.get("MemFree", 0)
        used_kb = max(0, total_kb - avail_kb)
        total_mb = round(total_kb / 1024.0, 2)
        avail_mb = round(avail_kb / 1024.0, 2)
        free_mb = round(free_kb / 1024.0, 2)
        used_mb = round(used_kb / 1024.0, 2)
        used_pct = round((used_kb / total_kb) * 100.0, 2) if total_kb > 0 else 0.0
        return {
            "mem_total_mb": total_mb,
            "mem_avail_mb": avail_mb,
            "mem_free_mb": free_mb,
            "mem_used_mb": used_mb,
            "mem_used_pct": used_pct,
        }

    def get_process_stats(self, pid: int | None) -> dict[str, Any]:
        """Read open FD count (/proc/<pid>/fd) and VmRSS (/proc/<pid>/status)."""
        if pid is None or pid <= 0:
            return {"pid": None, "open_fds": 0, "rss_mb": 0.0, "threads": 0}
        proc_dir = self.proc_root / str(pid)
        if not proc_dir.exists():
            return {"pid": pid, "open_fds": 0, "rss_mb": 0.0, "threads": 0}

        open_fds = 0
        try:
            open_fds = sum(1 for _ in (proc_dir / "fd").iterdir())
        except OSError:
            open_fds = 0

        rss_kb = 0
        threads = 0
        try:
            for line in (proc_dir / "status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                elif line.startswith("Threads:"):
                    threads = int(line.split()[1])
        except (OSError, ValueError, IndexError):
            pass

        return {
            "pid": pid,
            "open_fds": open_fds,
            "rss_mb": round(rss_kb / 1024.0, 2),
            "threads": threads,
        }

    def get_net_dev_rates(self, iface: str | None = None) -> dict[str, Any]:
        """Read /proc/net/dev and compute per-interface rx/tx bps & pps."""
        net_dev_path = self.proc_root / "net" / "dev"
        now = time.monotonic()
        result: dict[str, Any] = {}
        try:
            lines = net_dev_path.read_text(encoding="utf-8").splitlines()[2:]
        except (OSError, IndexError):
            return {}

        for line in lines:
            if ":" not in line:
                continue
            dev_name, rest = line.split(":", 1)
            dev_name = dev_name.strip()
            if iface and dev_name != iface:
                continue
            cols = rest.split()
            if len(cols) < 16:
                continue
            rx_bytes = int(cols[0])
            rx_pkts = int(cols[1])
            rx_errs = int(cols[2])
            rx_drop = int(cols[3])
            tx_bytes = int(cols[8])
            tx_pkts = int(cols[9])
            tx_errs = int(cols[10])
            tx_drop = int(cols[11])

            rx_bps = 0.0
            tx_bps = 0.0
            rx_pps = 0.0
            tx_pps = 0.0
            prev = self._prev_net.get(dev_name)
            self._prev_net[dev_name] = (now, rx_bytes, tx_bytes, rx_pkts, tx_pkts)
            if prev is not None:
                dt = now - prev[0]
                if dt > 0:
                    rx_bps = max(0.0, ((rx_bytes - prev[1]) * 8.0) / dt)
                    tx_bps = max(0.0, ((tx_bytes - prev[2]) * 8.0) / dt)
                    rx_pps = max(0.0, (rx_pkts - prev[3]) / dt)
                    tx_pps = max(0.0, (tx_pkts - prev[4]) / dt)

            result[dev_name] = {
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_packets": rx_pkts,
                "tx_packets": tx_pkts,
                "rx_errs": rx_errs,
                "tx_errs": tx_errs,
                "rx_drop": rx_drop,
                "tx_drop": tx_drop,
                "rx_bps": round(rx_bps, 2),
                "tx_bps": round(tx_bps, 2),
                "rx_pps": round(rx_pps, 2),
                "tx_pps": round(tx_pps, 2),
            }

        if iface:
            return result.get(iface, {})
        return result

    def get_conntrack_info(self) -> dict[str, int | None]:
        """Read nf_conntrack_count and nf_conntrack_max if netfilter conntrack is loaded."""
        base = self.proc_root / "sys" / "net" / "netfilter"
        count_val: int | None = None
        max_val: int | None = None
        try:
            p = base / "nf_conntrack_count"
            if p.exists():
                count_val = int(p.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            count_val = None
        try:
            p = base / "nf_conntrack_max"
            if p.exists():
                max_val = int(p.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            max_val = None
        return {
            "loaded": count_val is not None or max_val is not None,
            "count": count_val,
            "max": max_val,
        }

    def get_sysctl_info(self) -> dict[str, str]:
        """Read relevant networking sysctl values from /proc/sys/net."""
        keys = {
            "ip_local_port_range": self.proc_root / "sys" / "net" / "ipv4" / "ip_local_port_range",
            "ip_nonlocal_bind": self.proc_root / "sys" / "net" / "ipv4" / "ip_nonlocal_bind",
            "tcp_max_syn_backlog": self.proc_root / "sys" / "net" / "ipv4" / "tcp_max_syn_backlog",
            "tcp_tw_reuse": self.proc_root / "sys" / "net" / "ipv4" / "tcp_tw_reuse",
            "somaxconn": self.proc_root / "sys" / "net" / "core" / "somaxconn",
        }
        out: dict[str, str] = {}
        for name, path in keys.items():
            try:
                out[name] = " ".join(path.read_text(encoding="utf-8").split())
            except OSError:
                out[name] = ""
        return out

    @staticmethod
    def get_rlimit_nofile() -> list[int]:
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            return [int(soft), int(hard)]
        except (OSError, ValueError):
            return [0, 0]

    def get_listening_ports(self) -> list[dict[str, Any]]:
        """Inspect active listening TCP sockets via ss -H -tln, falling back to /proc/net/tcp."""
        if self.ss_runner is not None:
            rc, out = self.ss_runner(["ss", "-H", "-tln"])
            if rc == 0:
                return self._parse_ss_tln(out)
        else:
            try:
                proc = subprocess.run(
                    ["ss", "-H", "-tln"], capture_output=True, text=True, check=False
                )
                if proc.returncode == 0:
                    return self._parse_ss_tln(proc.stdout)
            except OSError:
                pass

        return self._parse_proc_net_tcp()

    @staticmethod
    def _parse_ss_tln(output: str) -> list[dict[str, Any]]:
        listeners: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        for line in output.splitlines():
            cols = line.split()
            if len(cols) < 4:
                continue
            local_addr = cols[3]
            # Handle [::]:443, [::1%lo]:8080, 0.0.0.0:2001, 127.0.0.53%lo:53, *:8000
            m = re.match(r"^(?:\[([^\]]+)\]|([^:]+)):(\d+)$", local_addr)
            if not m:
                continue
            ip_part = (m.group(1) or m.group(2) or "*").split("%", 1)[0]
            port = int(m.group(3))
            key = (ip_part, port)
            if key in seen:
                continue
            seen.add(key)
            listeners.append({"proto": "tcp", "local_ip": ip_part, "port": port})
        return listeners

    def _parse_proc_net_tcp(self) -> list[dict[str, Any]]:
        listeners: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        tcp_path = self.proc_root / "net" / "tcp"
        try:
            lines = tcp_path.read_text(encoding="utf-8").splitlines()[1:]
        except (OSError, IndexError):
            lines = []
        for line in lines:
            cols = line.split()
            if len(cols) < 4:
                continue
            # st == "0A" means TCP_LISTEN
            if cols[3].upper() != "0A":
                continue
            addr_hex, port_hex = cols[1].split(":", 1)
            port = int(port_hex, 16)
            raw_ip = bytes.fromhex(addr_hex)
            ip_str = socket.inet_ntop(socket.AF_INET, struct.pack("<I", int.from_bytes(raw_ip, "big")))
            key = (ip_str, port)
            if key not in seen:
                seen.add(key)
                listeners.append({"proto": "tcp", "local_ip": ip_str, "port": port})
        return listeners

    def get_vm_health(
        self,
        engine_pid: int | None = None,
        iface: str | None = None,
        engine_pids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Collect combined VM health snapshot across 0..N engine PIDs."""
        mem = self.get_mem_info()
        pids = list(engine_pids) if engine_pids is not None else ([engine_pid] if engine_pid is not None else [])
        total_fds = 0
        total_rss = 0.0
        total_threads = 0
        primary_pid: int | None = None
        for p in pids:
            ps = self.get_process_stats(p)
            if ps["pid"] is not None:
                if primary_pid is None:
                    primary_pid = ps["pid"]
                total_fds += int(ps["open_fds"] or 0)
                total_rss += float(ps["rss_mb"] or 0.0)
                total_threads += int(ps["threads"] or 0)
        net_rates = self.get_net_dev_rates(iface)
        return {
            "cpu_pct": self.get_cpu_percent(),
            "cpu_count": self.get_cpu_count(),
            **mem,
            "engine_pid": primary_pid,
            "engine_pids": [p for p in pids if p is not None],
            "open_fds": total_fds,
            "engine_rss_mb": round(total_rss, 2),
            "engine_threads": total_threads,
            "conntrack": self.get_conntrack_info(),
            "nic": net_rates,
        }
