#!/usr/bin/env python3
"""
Multithreaded TCP port scanner with banner grabbing.

For each port it tries a full TCP connection (a "connect scan"):
  - connection accepted  -> OPEN
  - connection refused   -> CLOSED (the host replied with a RST packet)
  - no answer in time    -> FILTERED (probably dropped by a firewall)

For open ports it then reads the first thing the service says (its
"banner"), which often reveals the software and version, e.g.
"SSH-2.0-OpenSSH_9.6".

Only scan machines you own or have written permission to test.
Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from typing import Optional

# Ports most worth checking first. Used when no --ports are given.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 9200, 27017,
]

# Services where the client must speak first; we send a harmless probe so
# the server answers with something we can show.
HTTP_PORTS = {80, 8000, 8008, 8080, 8888}

# Services that are risky to leave reachable. Shown as a warning.
RISKY = {
    21: "FTP sends passwords in plain text",
    23: "Telnet sends everything in plain text",
    445: "SMB exposed to the network (target of WannaCry-style worms)",
    3389: "RDP is a common brute-force and ransomware entry point",
    5900: "VNC often runs with weak or no authentication",
    6379: "Redis has no authentication by default",
    9200: "Elasticsearch has no authentication by default",
    27017: "MongoDB has no authentication by default on old versions",
}


@dataclass
class PortResult:
    port: int
    state: str  # open, closed, filtered
    service: str
    banner: str = ""
    warning: str = ""


def parse_ports(spec: str) -> list[int]:
    """Turn "22,80,8000-8010" into a sorted list of unique port numbers."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
        else:
            lo = hi = int(part)
        if lo < 1 or hi > 65535:
            raise ValueError(f"port out of range 1-65535: {part}")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def clean_banner(raw: bytes, limit: int = 80) -> str:
    """Make a banner safe and short enough to print on one line."""
    text = raw.decode("utf-8", errors="replace")
    # For HTTP, the useful part is the status line and the Server header.
    if text.startswith("HTTP/"):
        lines = text.splitlines()
        server = next((l for l in lines if l.lower().startswith("server:")), "")
        text = lines[0] + (" | " + server if server else "")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    return text[:limit] + ("..." if len(text) > limit else "")


def identify(banner: str) -> str:
    """Guess the real service from its banner. Services often run on
    non-standard ports (SSH on 2222), so the banner beats the port number."""
    checks = [("SSH-", "ssh"), ("HTTP/", "http"), ("220 ", "ftp/smtp"),
              ("+OK", "pop3"), ("* OK", "imap"), ("-ERR", "redis")]
    for prefix, name in checks:
        if banner.startswith(prefix):
            return name
    return ""


def scan_port(host: str, port: int, timeout: float, grab_banner: bool = True) -> PortResult:
    result = PortResult(port=port, state="filtered", service=service_name(port))
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result.state = "open"
            result.warning = RISKY.get(port, "")
            if grab_banner:
                result.banner = grab(sock, host, port, timeout)
                result.service = identify(result.banner) or result.service
    except ConnectionRefusedError:
        result.state = "closed"
    except (socket.timeout, TimeoutError):
        result.state = "filtered"
    except OSError:
        # e.g. "network unreachable": treat as filtered.
        result.state = "filtered"
    return result


def grab(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        if port in HTTP_PORTS:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        data = sock.recv(1024)
        if not data and port not in HTTP_PORTS:
            return ""
        return clean_banner(data)
    except OSError:
        return ""


def scan(host: str, ports: list[int], timeout: float = 1.0, workers: int = 100,
         grab_banner: bool = True) -> list[PortResult]:
    """Scan all ports in parallel threads and return results sorted by port."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(host, p, timeout, grab_banner), ports))
    return sorted(results, key=lambda r: r.port)


def resolve(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def to_text(target: str, ip: str, results: list[PortResult], seconds: float, show_closed: bool) -> str:
    open_ports = [r for r in results if r.state == "open"]
    shown = results if show_closed else open_ports
    counts = {s: sum(r.state == s for r in results) for s in ("open", "closed", "filtered")}
    out = [f"Scan report for {target} ({ip})",
           f"{len(results)} ports scanned in {seconds:.1f}s: "
           f"{counts['open']} open, {counts['closed']} closed, {counts['filtered']} filtered",
           ""]
    if not shown:
        out.append("No open ports found.")
        return "\n".join(out)
    out.append(f"{'PORT':<9}{'STATE':<10}{'SERVICE':<14}BANNER")
    for r in shown:
        out.append(f"{str(r.port) + '/tcp':<9}{r.state:<10}{r.service:<14}{r.banner}")
    warnings = [r for r in open_ports if r.warning]
    if warnings:
        out.append("")
        out.append("Warnings:")
        for r in warnings:
            out.append(f"  ! {r.port}/tcp ({r.service}): {r.warning}")
    return "\n".join(out)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Multithreaded TCP port scanner with banner grabbing. "
                    "Only scan hosts you own or are allowed to test.")
    p.add_argument("target", help="hostname or IP address")
    p.add_argument("-p", "--ports", help='ports to scan, e.g. "22,80,443" or "1-1024" '
                                         "(default: 30 common ports)")
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="seconds per port (default 1.0)")
    p.add_argument("-w", "--workers", type=int, default=100, help="parallel threads (default 100)")
    p.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    p.add_argument("--show-closed", action="store_true", help="also list closed and filtered ports")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    args = p.parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else TOP_PORTS
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    ip = resolve(args.target)
    if ip is None:
        print(f"error: cannot resolve {args.target}", file=sys.stderr)
        return 2

    start = time.monotonic()
    results = scan(ip, ports, args.timeout, max(1, args.workers), not args.no_banner)
    seconds = time.monotonic() - start

    if args.json:
        print(json.dumps({"target": args.target, "ip": ip, "seconds": round(seconds, 2),
                          "results": [asdict(r) for r in results
                                      if args.show_closed or r.state == "open"]}, indent=2))
    else:
        print(to_text(args.target, ip, results, seconds, args.show_closed))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nScan cancelled.", file=sys.stderr)
        sys.exit(130)
