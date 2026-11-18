#!/usr/bin/env python3
"""
=============================================================================
port_scanner.py — Script #07 in Python Security Toolkit
Phase 2: Network Scanning
=============================================================================
High-performance, multi-threaded TCP Port Scanner and Service Identifier.
Supports full TCP connect scanning, SYN half-open stealth scanning (Scapy),
flexible port specifications (ranges, lists, top-port profiles), banner grabbing,
and structured JSON output.

Concepts Covered:
    • TCP 3-way handshake analysis (SYN, SYN-ACK, ACK / RST)
    • Full TCP Connect scanning via standard BSD socket APIs
    • Raw packet TCP SYN (half-open) stealth scanning via Scapy
    • Common port profiling (Top 20, Top 100, Top 1000, Custom ranges)
    • Active service identification and protocol banner probing
    • High-throughput concurrent worker scheduling via ThreadPoolExecutor
    • Structured JSON export and professional ANSI-formatted CLI reporting

Usage:
    python scanning/port_scanner.py 127.0.0.1
    python scanning/port_scanner.py 192.168.1.1 -p 1-1024 --threads 150
    python scanning/port_scanner.py scanme.nmap.org --top-ports 20 -sV
    python scanning/port_scanner.py 10.0.0.1 -sS -p 22,80,443,3306
    python scanning/port_scanner.py 127.0.0.1 -p 80,443,8080 --json
=============================================================================
"""

import argparse
import datetime
import errno
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set, Tuple

# Ensure UTF-8 output encoding across Windows terminals
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Optional Scapy import for SYN half-open scanning
SCAPY_AVAILABLE = False
try:
    from scapy.all import IP, TCP, sr1, conf  # type: ignore
    conf.verb = 0
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


# ── ANSI Colors ──────────────────────────────────────────────────────────────
class Colors:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    MAGENTA = "\033[95m"
    RESET = "\033[0m"


# ── Well-Known Port Profiles ──────────────────────────────────────────────────
TOP_20_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080
]

TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
    5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090, 9100,
    9999, 10000, 32768, 49152, 49153, 49154
]

TOP_1000_PORTS = sorted(list(set(TOP_100_PORTS + [
    1, 3, 4, 6, 17, 19, 20, 30, 32, 42, 49, 69, 70, 82, 83, 84, 85, 89, 90, 99, 100,
    102, 104, 109, 115, 120, 123, 137, 138, 146, 150, 153, 161, 162, 163, 175, 199,
    201, 211, 212, 220, 222, 256, 264, 280, 311, 366, 369, 387, 407, 416, 417, 425,
    441, 464, 497, 500, 512, 520, 524, 541, 545, 547, 555, 563, 581, 591, 593, 617,
    625, 636, 666, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783,
    787, 800, 801, 808, 843, 888, 898, 901, 902, 903, 911, 912, 981, 987, 992,
    1002, 1024, 1030, 1031, 1032, 1080, 1100, 1109, 1155, 1199, 1211, 1234, 1248,
    1311, 1344, 1352, 1414, 1434, 1494, 1503, 1521, 1524, 1533, 1556, 1581, 1590,
    1604, 1666, 1700, 1717, 1718, 1719, 1761, 1782, 1783, 1801, 1812, 1813, 1863,
    1935, 1971, 1972, 1974, 1984, 1998, 2002, 2003, 2005, 2006, 2007, 2008, 2010,
    2013, 2020, 2022, 2030, 2038, 2045, 2046, 2047, 2048, 2065, 2068, 2099, 2100,
    2103, 2105, 2106, 2161, 2179, 2181, 2190, 2222, 2251, 2301, 2369, 2375, 2376,
    2379, 2380, 2381, 2382, 2383, 2399, 2401, 2492, 2500, 2522, 2525, 2557, 2601,
    2602, 2604, 2605, 2607, 2608, 2710, 2725, 2770, 2809, 2811, 2869, 2967, 3001,
    3005, 3017, 3030, 3031, 3052, 3077, 3101, 3268, 3269, 3283, 3333, 3351, 3366,
    3367, 3372, 3404, 3476, 3493, 3517, 3527, 3546, 3551, 3580, 3659, 3689, 3690,
    3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826, 3827, 3828, 3851, 3869,
    3871, 3878, 3880, 3889, 3905, 3914, 3918, 3920, 3945, 3971, 3995, 3998, 4000,
    4001, 4002, 4003, 4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224, 4242,
    4279, 4321, 4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4894,
    4998, 5001, 5002, 5003, 5004, 5050, 5080, 5120, 5150, 5190, 5222, 5269, 5280,
    5351, 5353, 5355, 5405, 5433, 5500, 5555, 5632, 5672, 5678, 5683, 5722, 5850,
    5859, 5862, 5877, 5901, 5902, 5903, 5910, 5920, 5950, 5952, 5959, 5960, 5961,
    5962, 5963, 5984, 5985, 5986, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025,
    6059, 6100, 6101, 6106, 6112, 6123, 6129, 6156, 6346, 6379, 6380, 6502, 6510,
    6543, 6547, 6565, 6566, 6567, 6580, 6666, 6667, 6668, 6669, 6679, 6697, 6699,
    6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001, 7002, 7004, 7007,
    7019, 7025, 7070, 7100, 7103, 7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512,
    7625, 7627, 7676, 7741, 7777, 7778, 7800, 7911, 7920, 7921, 7937, 7938, 7999,
    8001, 8007, 8010, 8011, 8020, 8021, 8031, 8042, 8045, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8091, 8092, 8099, 8100, 8180, 8181, 8222, 8254,
    8291, 8292, 8300, 8332, 8333, 8400, 8402, 8500, 8501, 8600, 8649, 8651, 8652,
    8701, 8787, 8800, 8866, 8873, 8880, 8889, 8899, 8989, 9001, 9002, 9010, 9020,
    9042, 9050, 9080, 9091, 9092, 9101, 9102, 9110, 9111, 9152, 9200, 9207, 9300,
    9306, 9418, 9443, 9485, 9500, 9502, 9535, 9536, 9600, 9618, 9666, 9800, 9876,
    9898, 9900, 9917, 9929, 9943, 9944, 9968, 9998, 10001, 10008, 10024, 10025,
    10050, 10051, 10161, 10162, 10243, 10566, 10616, 10617, 10621, 10626, 10628,
    10629, 10630, 11110, 11111, 11371, 11720, 11723, 12000, 12174, 12265, 12345,
    13456, 13722, 13782, 13783, 14000, 14238, 14441, 14442, 15000, 15002, 15003,
    15004, 15660, 16000, 16001, 16012, 16016, 16018, 16080, 16113, 16992, 16993,
    17877, 17988, 18040, 18101, 18988, 19101, 19283, 19315, 19350, 19780, 19801,
    19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571, 22939, 23502, 24444,
    24800, 25734, 25735, 26214, 27000, 27015, 27017, 27018, 27019, 27374, 27665,
    27888, 28017, 28282, 28747, 29000, 29112, 29665, 29878, 30000, 30718, 31023,
    31457, 32400, 32769, 32770, 32771, 32772, 32773, 32774, 32775, 32776, 32777,
    33224, 33226, 33354, 34571, 35500, 38292, 40193, 40911, 41511, 42510, 44176,
    44442, 44443, 44501, 45100, 48080, 49155, 49156, 49157, 50000, 50001, 50002,
    50003, 50006, 50300, 50500, 50636, 50800, 51103, 51493, 52673, 52822, 52848,
    52869, 54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294, 57797,
    58080, 60020, 60443, 61532, 62078, 63331, 64623, 64680, 65000, 65129, 65389
])))

# Well-known services map
PORT_SERVICES: Dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-ssl",
    3000: "http-alt",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "http-alt",
    5060: "sip",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5985: "wsman-http",
    5986: "wsman-https",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "sonar/fastcgi",
    9092: "kafka",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}


def print_banner() -> None:
    """Print ASCII tool banner."""
    banner = f"""{Colors.CYAN}{Colors.BOLD}
  ____            _     ____                                  
 |  _ \\ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __ 
 | |_) / _ \\| '__| __| \\___ \\ / __/ _` | '_ \\| '_ \\ / _ \\ '__|
 |  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |   
 |_|   \\___/|_|   \\__| |____/ \\___\\__,_|_| |_|_| |_|\\___|_|   
{Colors.DIM}  Python Security Toolkit • Script #07 • Phase 2: Scanning{Colors.RESET}
"""
    print(banner)


def parse_ports_arg(ports_str: Optional[str], top_ports: Optional[int]) -> List[int]:
    """
    Parse user port arguments into a sorted, unique list of integers.
    Supports:
        • Comma-separated: 80,443,8080
        • Ranges: 1-1024, 8000-8080
        • Combined: 22,80-90,443,8000-8010
        • Top ports: 20, 100, 1000
    """
    if top_ports is not None:
        if top_ports == 20:
            return sorted(TOP_20_PORTS)
        elif top_ports == 1000:
            return sorted(TOP_1000_PORTS)
        else:
            return sorted(TOP_100_PORTS)

    if not ports_str:
        # Default to top 100 ports if nothing specified
        return sorted(TOP_100_PORTS)

    ports: Set[int] = set()
    parts = ports_str.split(",")
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            range_split = part.split("-", 1)
            try:
                start_p = int(range_split[0].strip())
                end_p = int(range_split[1].strip())
                if start_p < 1 or end_p > 65535 or start_p > end_p:
                    raise ValueError(f"Port range '{part}' is out of bounds (1-65535)")
                for p in range(start_p, end_p + 1):
                    ports.add(p)
            except ValueError as err:
                raise ValueError(f"Invalid port range expression '{part}': {err}")
        else:
            try:
                p = int(part)
                if not (1 <= p <= 65535):
                    raise ValueError(f"Port {p} out of range (1-65535)")
                ports.add(p)
            except ValueError as err:
                raise ValueError(f"Invalid port number '{part}': {err}")

    if not ports:
        raise ValueError("No valid ports specified to scan")

    return sorted(list(ports))


def get_service_name(port: int) -> str:
    """Resolve a friendly service name for a given TCP port."""
    if port in PORT_SERVICES:
        return PORT_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except Exception:
        return "unknown"


def grab_banner(target_ip: str, port: int, timeout_sec: float = 0.8) -> Optional[str]:
    """
    Attempt active protocol banner grabbing from an open TCP port.
    Sends standard probe payloads tailored to HTTP, HTTPS, SSH, FTP, SMTP, etc.
    """
    # Skip known binary-only protocols that require complex handshakes
    if port in (135, 137, 138, 139, 445):
        return None

    is_tls = port in (443, 8443, 993, 995, 465)
    probe_timeout = max(0.2, min(timeout_sec, 0.8))

    # 1. Plain TCP Probe
    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(probe_timeout)

        if is_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(raw_sock, server_hostname=target_ip)
        else:
            sock = raw_sock

        sock.connect((target_ip, port))

        # Check for immediate initial banner (SSH, FTP, SMTP, Telnet, VNC emit upon connect)
        banner_bytes = b""
        try:
            sock.settimeout(probe_timeout)
            banner_bytes = sock.recv(1024)
        except (socket.timeout, socket.error):
            pass

        # If no immediate greeting, send protocol-specific probe
        if not banner_bytes:
            if port in (80, 443, 8080, 8443, 8000, 3000, 5000):
                probe = f"HEAD / HTTP/1.0\r\nHost: {target_ip}\r\nUser-Agent: SecurityToolkit/1.0\r\n\r\n".encode("utf-8")
            elif port in (6379,):
                probe = b"PING\r\n"
            else:
                probe = b"\r\n\r\n"

            try:
                sock.sendall(probe)
                sock.settimeout(probe_timeout)
                banner_bytes = sock.recv(1024)
            except Exception:
                pass

        sock.close()

        if banner_bytes:
            # Decode string cleanly
            banner_text = banner_bytes.decode("utf-8", errors="replace").strip()
            # Clean up multi-line headers (e.g. Server: header from HTTP response)
            lines = [line.strip() for line in banner_text.splitlines() if line.strip()]
            if not lines:
                return None

            # Look for Server: or version headers
            for line in lines:
                if line.lower().startswith("server:"):
                    return line
                if line.startswith("SSH-"):
                    return line
                if line.startswith("220 "):
                    return line
                if line.startswith("+OK") or line.startswith("* OK"):
                    return line
                if line.startswith("RFB"):
                    return f"VNC protocol ({line})"

            # Default to sanitized first line
            first_line = lines[0]
            if len(first_line) > 60:
                first_line = first_line[:57] + "..."
            return first_line
    except Exception:
        pass

    return None


def scan_port_connect(target_ip: str, port: int, timeout_sec: float) -> Tuple[int, str, Optional[float]]:
    """
    Perform full 3-way TCP Connect scan against a single port.
    Returns (port, state, latency_ms) where state in ('open', 'closed', 'filtered').
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    start_time = time.time()
    try:
        res = sock.connect_ex((target_ip, port))
        elapsed_ms = (time.time() - start_time) * 1000.0
        sock.close()

        if res == 0:
            return port, "open", round(elapsed_ms, 2)
        elif res in (errno.ECONNREFUSED, 10061, 111):
            return port, "closed", None
        elif res in (errno.ETIMEDOUT, 10060, 110):
            return port, "filtered", None
        else:
            return port, "filtered", None
    except socket.timeout:
        sock.close()
        return port, "filtered", None
    except Exception:
        sock.close()
        return port, "filtered", None


def scan_port_syn(target_ip: str, port: int, timeout_sec: float) -> Tuple[int, str, Optional[float]]:
    """
    Perform TCP SYN stealth scan (half-open) using Scapy.
    Returns (port, state, latency_ms).
    """
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is not installed. Fallback to TCP connect scan.")

    start_time = time.time()
    src_port = 54321
    # Craft TCP SYN packet
    syn_pkt = IP(dst=target_ip) / TCP(sport=src_port, dport=port, flags="S")

    try:
        resp = sr1(syn_pkt, timeout=timeout_sec, verbose=0)
        elapsed_ms = (time.time() - start_time) * 1000.0

        if resp is None:
            return port, "filtered", None

        if resp.haslayer(TCP):
            tcp_layer = resp.getlayer(TCP)
            # SYN-ACK (0x12) -> port is open
            if tcp_layer.flags == 0x12:
                # Send RST to tear down half-open connection cleanly
                rst_pkt = IP(dst=target_ip) / TCP(sport=src_port, dport=port, flags="R")
                try:
                    sr1(rst_pkt, timeout=0.2, verbose=0)
                except Exception:
                    pass
                return port, "open", round(elapsed_ms, 2)
            # RST-ACK (0x14) or RST (0x04) -> port is closed
            elif tcp_layer.flags in (0x14, 0x04):
                return port, "closed", None

        return port, "filtered", None
    except PermissionError:
        raise PermissionError("Raw socket creation requires administrative / root privileges.")
    except Exception as err:
        return port, "filtered", None


def run_port_scan(
    target_host: str,
    target_ip: str,
    ports: List[int],
    method: str = "connect",
    threads: int = 100,
    timeout_sec: float = 1.0,
    detect_service: bool = True,
    verbose: bool = False,
) -> Dict[str, Any]:
    """
    Orchestrate multi-threaded port scanning across target ports.
    """
    open_ports: List[Dict[str, Any]] = []
    closed_count = 0
    filtered_count = 0
    start_ts = time.time()

    scan_fn = scan_port_connect
    if method == "syn":
        if not SCAPY_AVAILABLE:
            if verbose:
                print(f"{Colors.YELLOW}[!] Warning: Scapy not available. Falling back to TCP connect scan.{Colors.RESET}")
            scan_fn = scan_port_connect
            method = "connect"
        else:
            scan_fn = scan_port_syn

    # Multithreaded port probe execution
    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        future_map = {executor.submit(scan_fn, target_ip, port, timeout_sec): port for port in ports}

        for future in as_completed(future_map):
            port = future_map[future]
            try:
                p, state, latency = future.result()
            except PermissionError:
                if verbose:
                    print(f"{Colors.YELLOW}[!] Permission denied for SYN scan. Falling back to TCP connect scan.{Colors.RESET}")
                # Fallback to connect for remaining
                scan_fn = scan_port_connect
                p, state, latency = scan_port_connect(target_ip, port, timeout_sec)
            except Exception:
                state = "filtered"
                latency = None

            if state == "open":
                service = get_service_name(port)
                banner = None
                if detect_service:
                    banner = grab_banner(target_ip, port, timeout_sec=min(timeout_sec * 1.5, 2.5))

                port_data = {
                    "port": port,
                    "state": "open",
                    "protocol": "tcp",
                    "service": service,
                    "latency_ms": latency,
                    "banner": banner,
                }
                open_ports.append(port_data)

                if verbose:
                    serv_str = f"({service})" if service != "unknown" else ""
                    banner_str = f" — {banner}" if banner else ""
                    lat_str = f"[{latency}ms]" if latency is not None else ""
                    print(f"  {Colors.GREEN}[+] Port {port:<5}/tcp OPEN{Colors.RESET} {serv_str:<18} {lat_str:<10} {banner_str}")

            elif state == "closed":
                closed_count += 1
            else:
                filtered_count += 1

    # Sort open ports numerically
    open_ports.sort(key=lambda item: item["port"])
    duration = round(time.time() - start_ts, 2)

    return {
        "target": target_host,
        "ip": target_ip,
        "method": method.upper(),
        "total_ports_scanned": len(ports),
        "open_count": len(open_ports),
        "closed_count": closed_count,
        "filtered_count": filtered_count,
        "duration_sec": duration,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "open_ports": open_ports,
    }


def display_results(results: Dict[str, Any]) -> None:
    """Print beautifully styled terminal table of scan findings."""
    print(f"\n{Colors.CYAN}{Colors.BOLD}SCAN RESULTS{Colors.RESET}")
    print(f"{Colors.DIM}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Colors.RESET}")
    print(f"  {Colors.BOLD}Target Host{Colors.RESET}      : {results['target']} ({results['ip']})")
    print(f"  {Colors.BOLD}Scan Technique{Colors.RESET}   : TCP {results['method']}")
    print(f"  {Colors.BOLD}Ports Scanned{Colors.RESET}    : {results['total_ports_scanned']}")
    print(f"  {Colors.BOLD}Scan Duration{Colors.RESET}    : {results['duration_sec']}s")
    print(f"  {Colors.BOLD}Port Breakdown{Colors.RESET}   : {Colors.GREEN}{results['open_count']} open{Colors.RESET}, "
          f"{Colors.DIM}{results['closed_count']} closed{Colors.RESET}, "
          f"{Colors.YELLOW}{results['filtered_count']} filtered{Colors.RESET}")
    print(f"{Colors.DIM}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Colors.RESET}")

    open_ports = results.get("open_ports", [])
    if open_ports:
        print(f"\n  {Colors.BOLD}{'PORT':<10} {'STATE':<10} {'SERVICE':<18} {'VERSION / BANNER'}{Colors.RESET}")
        print(f"  {'-'*8:<10} {'-'*8:<10} {'-'*16:<18} {'-'*30}")
        for p in open_ports:
            port_str = f"{p['port']}/tcp"
            state_str = f"{Colors.GREEN}{p['state']}{Colors.RESET}"
            service_str = p['service']
            banner_str = p.get('banner') or (f"{Colors.DIM}None detected{Colors.RESET}")
            print(f"  {port_str:<10} {state_str:<19} {service_str:<18} {banner_str}")
    else:
        print(f"\n  {Colors.YELLOW}[!] No open TCP ports detected among specified ports.{Colors.RESET}")

    print(f"\n{Colors.DIM}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{Colors.RESET}")


def resolve_target(target: str) -> Tuple[str, str]:
    """
    Resolve target hostname/IP string into (hostname, ipv4_address).
    """
    target = target.strip()
    try:
        ip = socket.gethostbyname(target)
        return target, ip
    except socket.gaierror as err:
        raise ValueError(f"Could not resolve host '{target}': {err}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner & Service Detector (Script #07 in Python Security Toolkit)",
        epilog="Examples:\n"
               "  python scanning/port_scanner.py 127.0.0.1\n"
               "  python scanning/port_scanner.py scanme.nmap.org --top-ports 20 -sV\n"
               "  python scanning/port_scanner.py 192.168.1.1 -p 1-1024 --threads 150\n"
               "  python scanning/port_scanner.py 10.0.0.1 -sS -p 22,80,443,3306\n"
               "  python scanning/port_scanner.py 127.0.0.1 -p 80,443,8080 --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="Target hostname or IP address (e.g. 192.168.1.1, scanme.nmap.org)")
    parser.add_argument("-p", "--ports", help="Port range or comma-separated list (e.g. 1-1024, 22,80,443)")
    parser.add_argument("--top-ports", type=int, choices=[20, 100, 1000],
                        help="Scan top common ports (20, 100, or 1000 - default: 100)")
    parser.add_argument("-sT", "--connect", action="store_true", default=True,
                        help="Full TCP Connect scan (default, non-root)")
    parser.add_argument("-sS", "--syn", action="store_true",
                        help="TCP SYN stealth scan (requires Scapy and privileges)")
    parser.add_argument("-sV", "--detect-service", action="store_true", default=True,
                        help="Probe open ports for service version and banner (default: enabled)")
    parser.add_argument("--no-banner", action="store_true",
                        help="Disable active banner grabbing on open ports")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of concurrent worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout per port in seconds (default: 1.0)")
    parser.add_argument("-j", "--json", action="store_true",
                        help="Output results in structured JSON format")

    args = parser.parse_args()

    # Determine scan method
    method = "syn" if args.syn else "connect"
    detect_service = not args.no_banner

    # Resolve target
    try:
        host, ip = resolve_target(args.target)
    except ValueError as err:
        print(f"{Colors.RED}[!] Target Error: {err}{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    # Parse ports
    try:
        ports = parse_ports_arg(args.ports, args.top_ports)
    except ValueError as err:
        print(f"{Colors.RED}[!] Port Error: {err}{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    if not args.json:
        print_banner()
        print(f"{Colors.DIM}[*] Target Host    : {host} ({ip}){Colors.RESET}")
        print(f"{Colors.DIM}[*] Technique      : TCP {'SYN' if method == 'syn' else 'CONNECT'}{Colors.RESET}")
        print(f"{Colors.DIM}[*] Ports to Scan  : {len(ports)} ports{Colors.RESET}")
        print(f"{Colors.DIM}[*] Threads        : {args.threads}{Colors.RESET}")
        print(f"{Colors.DIM}[*] Timeout        : {args.timeout}s{Colors.RESET}")
        print(f"{Colors.DIM}[*] Service Detect : {'Enabled' if detect_service else 'Disabled'}{Colors.RESET}")
        print(f"{Colors.DIM}[*] Scanning started...{Colors.RESET}\n")

    results = run_port_scan(
        target_host=host,
        target_ip=ip,
        ports=ports,
        method=method,
        threads=args.threads,
        timeout_sec=args.timeout,
        detect_service=detect_service,
        verbose=not args.json,
    )

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        display_results(results)


if __name__ == "__main__":
    main()
