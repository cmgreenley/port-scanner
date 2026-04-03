#!/usr/bin/env python3
"""
Port Scanner - Cross-platform (Windows PowerShell & Linux)
Supports IPv4, IPv6, and hostnames.
Scans for open ports and identifies common transmission protocols.
Usage: python port_scanner.py <target> [options]
"""

import socket
import argparse
import sys
import concurrent.futures
import ipaddress
from datetime import datetime

# ─────────────────────────────────────────────
# Known port → protocol/service mapping
# ─────────────────────────────────────────────
PORT_PROTOCOLS = {
    20:   ("FTP",          "TCP",     "File Transfer Protocol (Data)"),
    21:   ("FTP",          "TCP",     "File Transfer Protocol (Control)"),
    22:   ("SSH",          "TCP",     "Secure Shell"),
    23:   ("Telnet",       "TCP",     "Telnet"),
    25:   ("SMTP",         "TCP",     "Simple Mail Transfer Protocol"),
    53:   ("DNS",          "UDP/TCP", "Domain Name System"),
    67:   ("DHCP",         "UDP",     "Dynamic Host Configuration Protocol (Server)"),
    68:   ("DHCP",         "UDP",     "Dynamic Host Configuration Protocol (Client)"),
    69:   ("TFTP",         "UDP",     "Trivial File Transfer Protocol"),
    80:   ("HTTP",         "TCP",     "Hypertext Transfer Protocol"),
    110:  ("POP3",         "TCP",     "Post Office Protocol v3"),
    119:  ("NNTP",         "TCP",     "Network News Transfer Protocol"),
    123:  ("NTP",          "UDP",     "Network Time Protocol"),
    135:  ("RPC",          "TCP",     "Microsoft RPC"),
    137:  ("NetBIOS",      "UDP",     "NetBIOS Name Service"),
    138:  ("NetBIOS",      "UDP",     "NetBIOS Datagram Service"),
    139:  ("NetBIOS",      "TCP",     "NetBIOS Session Service"),
    143:  ("IMAP",         "TCP",     "Internet Message Access Protocol"),
    161:  ("SNMP",         "UDP",     "Simple Network Management Protocol"),
    162:  ("SNMP-Trap",    "UDP",     "SNMP Trap"),
    179:  ("BGP",          "TCP",     "Border Gateway Protocol"),
    194:  ("IRC",          "TCP",     "Internet Relay Chat"),
    389:  ("LDAP",         "TCP",     "Lightweight Directory Access Protocol"),
    443:  ("HTTPS",        "TCP",     "HTTP Secure (TLS/SSL)"),
    445:  ("SMB",          "TCP",     "Server Message Block"),
    465:  ("SMTPS",        "TCP",     "SMTP over TLS"),
    500:  ("IKE",          "UDP",     "Internet Key Exchange (IPsec)"),
    514:  ("Syslog",       "UDP",     "System Logging Protocol"),
    515:  ("LPD",          "TCP",     "Line Printer Daemon"),
    520:  ("RIP",          "UDP",     "Routing Information Protocol"),
    546:  ("DHCPv6",       "UDP",     "DHCPv6 Client"),
    547:  ("DHCPv6",       "UDP",     "DHCPv6 Server"),
    587:  ("SMTP",         "TCP",     "SMTP (Mail Submission)"),
    631:  ("IPP",          "TCP",     "Internet Printing Protocol"),
    636:  ("LDAPS",        "TCP",     "LDAP over TLS"),
    993:  ("IMAPS",        "TCP",     "IMAP over TLS"),
    995:  ("POP3S",        "TCP",     "POP3 over TLS"),
    1194: ("OpenVPN",      "UDP",     "OpenVPN"),
    1433: ("MSSQL",        "TCP",     "Microsoft SQL Server"),
    1521: ("Oracle-DB",    "TCP",     "Oracle Database"),
    1723: ("PPTP",         "TCP",     "Point-to-Point Tunneling Protocol"),
    2049: ("NFS",          "TCP/UDP", "Network File System"),
    3306: ("MySQL",        "TCP",     "MySQL Database"),
    3389: ("RDP",          "TCP",     "Remote Desktop Protocol"),
    4500: ("IKEv2",        "UDP",     "IKEv2 NAT Traversal (IPsec)"),
    5060: ("SIP",          "UDP/TCP", "Session Initiation Protocol"),
    5432: ("PostgreSQL",   "TCP",     "PostgreSQL Database"),
    5900: ("VNC",          "TCP",     "Virtual Network Computing"),
    5985: ("WinRM",        "TCP",     "Windows Remote Management (HTTP)"),
    5986: ("WinRM",        "TCP",     "Windows Remote Management (HTTPS)"),
    6379: ("Redis",        "TCP",     "Redis In-Memory Database"),
    6881: ("BitTorrent",   "TCP/UDP", "BitTorrent"),
    8080: ("HTTP-Alt",     "TCP",     "HTTP Alternate / Proxy"),
    8443: ("HTTPS-Alt",    "TCP",     "HTTPS Alternate"),
    8888: ("HTTP-Dev",     "TCP",     "HTTP Development Server"),
    9200: ("Elasticsearch","TCP",     "Elasticsearch REST API"),
    27017:("MongoDB",      "TCP",     "MongoDB Database"),
}

PORT_RANGES = {
    "common":     list(PORT_PROTOCOLS.keys()),
    "well-known": list(range(1, 1024)),
    "extended":   list(range(1, 10001)),
    "full":       list(range(1, 65536)),
}

UDP_PORTS = {53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 546, 547, 1194, 4500, 5060}


# ─────────────────────────────────────────────
# Detect IP version
# ─────────────────────────────────────────────
def get_ip_version(addr: str) -> int:
    try:
        return ipaddress.ip_address(addr).version
    except ValueError:
        return 4


# ─────────────────────────────────────────────
# Resolve target (IPv4 + IPv6 aware)
# ─────────────────────────────────────────────
def resolve_target(target: str) -> tuple[str, int]:
    """
    Resolve target to IP. Returns (ip_string, ip_version).
    Strips brackets from IPv6 addresses like [::1].
    """
    clean = target.strip("[]")

    try:
        obj = ipaddress.ip_address(clean)
        return str(obj), obj.version
    except ValueError:
        try:
            results = socket.getaddrinfo(clean, None)
            for res in results:
                family, _, _, _, sockaddr = res
                ip = sockaddr[0]
                version = 6 if family == socket.AF_INET6 else 4
                print(f"  Resolved {target} → {ip} (IPv{version})")
                return ip, version
        except socket.gaierror as e:
            print(f"[ERROR] Cannot resolve host '{target}': {e}")
            sys.exit(1)


# ─────────────────────────────────────────────
# TCP scan (IPv4 + IPv6)
# ─────────────────────────────────────────────
def scan_tcp_port(host: str, port: int, timeout: float, ip_version: int) -> dict | None:
    family = socket.AF_INET6 if ip_version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            addr = (host, port, 0, 0) if ip_version == 6 else (host, port)
            result = s.connect_ex(addr)
            if result == 0:
                banner = ""
                try:
                    s.settimeout(1)
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(256).decode(errors="replace").strip()[:80]
                except Exception:
                    pass
                proto_info = PORT_PROTOCOLS.get(port, ("Unknown", "TCP", "Unknown service"))
                return {
                    "port":     port,
                    "state":    "OPEN",
                    "protocol": proto_info[1],
                    "service":  proto_info[0],
                    "desc":     proto_info[2],
                    "banner":   banner,
                }
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass
    return None


# ─────────────────────────────────────────────
# UDP scan (IPv4 + IPv6)
# ─────────────────────────────────────────────
def scan_udp_port(host: str, port: int, timeout: float, ip_version: int) -> dict | None:
    family = socket.AF_INET6 if ip_version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            addr = (host, port, 0, 0) if ip_version == 6 else (host, port)
            s.sendto(b"\x00", addr)
            try:
                s.recvfrom(512)
                proto_info = PORT_PROTOCOLS.get(port, ("Unknown", "UDP", "Unknown service"))
                return {
                    "port":     port,
                    "state":    "OPEN|FILTERED",
                    "protocol": proto_info[1],
                    "service":  proto_info[0],
                    "desc":     proto_info[2],
                    "banner":   "",
                }
            except socket.timeout:
                return None
    except OSError:
        return None


# ─────────────────────────────────────────────
# Main scanner
# ─────────────────────────────────────────────
def run_scan(
    target: str,
    ip_version: int,
    ports: list[int],
    timeout: float,
    threads: int,
    udp: bool,
    verbose: bool,
) -> list[dict]:
    open_ports: list[dict] = []

    def tcp_task(port):
        r = scan_tcp_port(target, port, timeout, ip_version)
        if r:
            if verbose:
                print(f"  [TCP OPEN] {port:>5}  {r['service']:<14} {r['desc']}")
            return r
        return None

    def udp_task(port):
        r = scan_udp_port(target, port, timeout, ip_version)
        if r:
            if verbose:
                print(f"  [UDP OPEN] {port:>5}  {r['service']:<14} {r['desc']}")
            return r
        return None

    print(f"\n  Scanning {len(ports)} TCP port(s) with {threads} thread(s)...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for result in ex.map(tcp_task, ports):
            if result:
                open_ports.append(result)

    if udp:
        udp_ports_to_scan = [p for p in ports if p in UDP_PORTS]
        if udp_ports_to_scan:
            print(f"\n  Scanning {len(udp_ports_to_scan)} UDP port(s)...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
                for result in ex.map(udp_task, udp_ports_to_scan):
                    if result:
                        open_ports.append(result)

    return sorted(open_ports, key=lambda x: x["port"])


# ─────────────────────────────────────────────
# Report
# ─────────────────────────────────────────────
def print_report(target: str, ip: str, ip_version: int, results: list[dict], elapsed: float):
    sep = "─" * 78
    print(f"\n{sep}")
    print(f"  SCAN RESULTS  ·  Target: {target}  ({ip})  [IPv{ip_version}]")
    print(f"  Completed in {elapsed:.2f}s  ·  {len(results)} open port(s) found")
    print(sep)

    if not results:
        print("  No open ports detected.\n")
        return

    print(f"  {'PORT':<7} {'PROTO':<9} {'SERVICE':<14} {'STATE':<15} {'DESCRIPTION'}")
    print(f"  {'----':<7} {'-----':<9} {'-------':<14} {'-----':<15} {'----------'}")
    for r in results:
        print(
            f"  {r['port']:<7} {r['protocol']:<9} {r['service']:<14} "
            f"{r['state']:<15} {r['desc']}"
        )
        if r.get("banner"):
            print(f"  {'':7} {'':9} {'':14} {'Banner:':<15} {r['banner']}")

    proto_summary: dict[str, list[int]] = {}
    for r in results:
        proto_summary.setdefault(r["protocol"], []).append(r["port"])
    print(f"\n  Protocol Summary:")
    for proto, ports_found in sorted(proto_summary.items()):
        print(f"    {proto:<10} → ports: {', '.join(map(str, ports_found))}")
    print(sep + "\n")


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────
def parse_ports(port_arg: str) -> list[int]:
    if port_arg in PORT_RANGES:
        return PORT_RANGES[port_arg]
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def main():
    parser = argparse.ArgumentParser(
        description="Cross-platform Port Scanner — IPv4, IPv6, TCP/UDP",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  # IPv4
  python3 port_scanner.py 192.168.1.1
  python3 port_scanner.py 192.168.1.1 -p common -v

  # IPv6 localhost
  python3 port_scanner.py ::1
  python3 port_scanner.py ::1 -p 22,80,443 -v

  # IPv6 address (wrap in quotes if shell complains)
  python3 port_scanner.py "2001:db8::1" -p common
  python3 port_scanner.py "[fe80::1]" -p well-known

  # Hostname (auto-detects IPv4 or IPv6)
  python3 port_scanner.py scanme.nmap.org -p common --udp

Port presets:
  common      → ~50 well-known service ports (default)
  well-known  → ports 1-1023
  extended    → ports 1-10000
  full        → ports 1-65535 (slow!)

IPv6 tips:
  - Wrap addresses in quotes to avoid shell issues: "2001:db8::1"
  - Use brackets for link-local: "[fe80::1%eth0]"
  - Test IPv6 localhost: python3 port_scanner.py ::1
        """,
    )
    parser.add_argument("target", help="Target IPv4, IPv6 address, or hostname")
    parser.add_argument("-p", "--ports", default="common",
                        help="Ports to scan (preset, range, or comma-separated)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5,
                        help="Timeout per port in seconds (default: 0.5)")
    parser.add_argument("--threads", type=int, default=100,
                        help="Concurrent threads (default: 100)")
    parser.add_argument("--udp", action="store_true",
                        help="Also probe common UDP ports")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Print open ports as discovered")

    args = parser.parse_args()

    print("=" * 78)
    print("  PORT SCANNER  ·  IPv4 & IPv6  ·  TCP/UDP  ·  Cross-platform")
    print("=" * 78)
    print(f"  Target  : {args.target}")
    print(f"  Ports   : {args.ports}")
    print(f"  Timeout : {args.timeout}s per port")
    print(f"  Threads : {args.threads}")
    print(f"  UDP scan: {'Yes' if args.udp else 'No'}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    ports = parse_ports(args.ports)
    ip, ip_version = resolve_target(args.target)

    print(f"  IP ver  : IPv{ip_version}")

    start = datetime.now()
    results = run_scan(ip, ip_version, ports, args.timeout, args.threads, args.udp, args.verbose)
    elapsed = (datetime.now() - start).total_seconds()

    print_report(args.target, ip, ip_version, results, elapsed)


if __name__ == "__main__":
    main()
