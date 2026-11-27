#!/usr/bin/env python3
"""
=============================================================================
banner_grabber.py — Script #08 in Python Security Toolkit
Phase 2: Network Scanning
=============================================================================
Dedicated multi-protocol Banner Grabber and Service Fingerprinter.

Concepts Covered:
    • Socket-level banner grabbing via raw TCP connections
    • Protocol-specific probes (HTTP, HTTPS, SSH, FTP, SMTP, POP3, IMAP,
      Telnet, Redis, Memcached, MySQL, VNC, RTSP, SIP, IRC, LDAP)
    • TLS/SSL certificate metadata extraction (subject, issuer, expiry, SANs)
    • Service fingerprinting via regex pattern matching against banner responses
    • Concurrent multi-host / multi-port scanning via ThreadPoolExecutor
    • Structured JSON output for SIEM / automation pipelines
    • ANSI-coloured CLI reporting with verbose and quiet modes

Usage:
    python scanning/banner_grabber.py 192.168.1.1
    python scanning/banner_grabber.py 192.168.1.1 -p 22,80,443,3306
    python scanning/banner_grabber.py 192.168.1.1 -p 1-1024 --threads 150
    python scanning/banner_grabber.py 192.168.1.1 --json
    python scanning/banner_grabber.py 192.168.1.1 -p 443 --tls-info
=============================================================================
"""

import argparse
import datetime
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set, Tuple


# ── Windows terminal UTF-8 fix ────────────────────────────────────────────────
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


# ── ANSI Colors ───────────────────────────────────────────────────────────────
class Colors:
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"


# ── Well-known service port map ───────────────────────────────────────────────
PORT_SERVICES: Dict[int, str] = {
    21:   "ftp",        22:   "ssh",        23:   "telnet",
    25:   "smtp",       53:   "dns",        69:   "tftp",
    80:   "http",       110:  "pop3",       143:  "imap",
    389:  "ldap",       443:  "https",      465:  "smtps",
    514:  "syslog",     587:  "smtp-sub",   636:  "ldaps",
    873:  "rsync",      993:  "imaps",      995:  "pop3s",
    1433: "ms-sql",     1521: "oracle",     3306: "mysql",
    3389: "rdp",        5432: "postgresql", 5672: "amqp",
    5900: "vnc",        6379: "redis",      8080: "http-proxy",
    8443: "https-alt",  11211:"memcached",  27017:"mongodb",
    554:  "rtsp",       5060: "sip",        6667: "irc",
}

# Ports that use TLS natively
TLS_PORTS: Set[int] = {443, 465, 636, 993, 995, 8443, 25565}

# Ports requiring special probes (sent immediately after connect)
PROBE_MAP: Dict[int, bytes] = {
    80:    b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    8080:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    8000:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    8888:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    3000:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    5000:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    443:   b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    8443:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: BannerGrabber/1.0\r\n\r\n",
    6379:  b"PING\r\n",
    11211: b"version\r\n",
    9200:  b"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n",
}

# Service fingerprint patterns: (regex, friendly label)
FINGERPRINTS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"SSH-(\d+\.\d+)-([^\s\r\n]+)", re.I),                   "SSH"),
    (re.compile(r"HTTP/[\d.]+ \d{3}",            re.I),                   "HTTP"),
    (re.compile(r"Server:\s*([^\r\n]+)",         re.I),                   "HTTP Server"),
    (re.compile(r"220[\s\-].*(ftp|vsftpd|pure-ftpd|proftpd)", re.I),     "FTP"),
    (re.compile(r"220[\s\-].*smtp",              re.I),                   "SMTP"),
    (re.compile(r"220[\s\-].*ESMTP",             re.I),                   "SMTP/ESMTP"),
    (re.compile(r"\+OK\s+.*POP3",               re.I),                   "POP3"),
    (re.compile(r"\* OK.*IMAP",                  re.I),                   "IMAP"),
    (re.compile(r"RFB \d+\.\d+",                re.I),                   "VNC"),
    (re.compile(r"\+PONG",                       re.I),                   "Redis"),
    (re.compile(r"VERSION 1\.",                  re.I),                   "Memcached"),
    (re.compile(r"J\x00\x00\x00\n",             re.S),                   "MySQL"),
    (re.compile(r"RTSP/[\d.]+",                 re.I),                   "RTSP"),
    (re.compile(r"SIP/[\d.]+",                  re.I),                   "SIP"),
    (re.compile(r":\d+ [^ ]+ ?\d+ :",           re.I),                   "IRC"),
]


# ─────────────────────────────────────────────────────────────────────────────
# Banner Grabbing Core
# ─────────────────────────────────────────────────────────────────────────────

def get_tls_cert_info(host: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
    """
    Connect via TLS and extract certificate metadata.
    Returns a dict with subject, issuer, expiry, SANs, and cipher info.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw, server_hostname=host)
        tls_sock.connect((host, port))

        cert = tls_sock.getpeercert()
        cipher = tls_sock.cipher()
        tls_sock.close()

        if not cert:
            return {"tls": True, "note": "No certificate data returned"}

        # Subject / Issuer
        def rdn_to_dict(rdn_seq):
            return {k: v for rdn in rdn_seq for k, v in rdn} if rdn_seq else {}

        subject = rdn_to_dict(cert.get("subject", ()))
        issuer  = rdn_to_dict(cert.get("issuer",  ()))

        # SANs
        san_list = [
            v for kind, v in cert.get("subjectAltName", ())
            if kind.lower() == "dns"
        ]

        # Expiry
        not_after = cert.get("notAfter", "")
        expiry_dt = None
        days_left  = None
        if not_after:
            try:
                expiry_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry_dt - datetime.datetime.utcnow()).days
            except ValueError:
                pass

        return {
            "tls":        True,
            "subject_cn": subject.get("commonName", ""),
            "issuer_cn":  issuer.get("commonName",  ""),
            "san_dns":    san_list[:5],           # cap at 5
            "not_after":  not_after,
            "days_left":  days_left,
            "cipher":     cipher[0] if cipher else "",
            "tls_version": cipher[1] if cipher else "",
        }
    except Exception as err:
        return {"tls": True, "error": str(err)}


def fingerprint_banner(raw_banner: bytes) -> Optional[str]:
    """
    Match raw banner bytes against known fingerprint patterns.
    Returns the first matched service label, or None.
    """
    text = raw_banner.decode("utf-8", errors="replace")
    for pattern, label in FINGERPRINTS:
        m = pattern.search(text)
        if m:
            # Capture group if present for richer label
            if m.lastindex and m.lastindex >= 1:
                extra = m.group(1).strip()
                if extra and len(extra) < 60:
                    return f"{label}: {extra}"
            return label
    return None


def grab_banner(
    host: str,
    ip: str,
    port: int,
    timeout: float = 2.0,
    tls_info: bool = False,
) -> Dict[str, Any]:
    """
    Grab the banner from a single (host, port) target.

    Returns a result dict with keys:
        port, state, service, raw_banner, fingerprint, tls, error
    """
    result: Dict[str, Any] = {
        "port":        port,
        "service":     PORT_SERVICES.get(port, "unknown"),
        "state":       "closed",
        "raw_banner":  None,
        "fingerprint": None,
        "tls":         None,
        "error":       None,
    }

    use_tls = port in TLS_PORTS
    probe   = PROBE_MAP.get(port, b"")

    # Format host-specific probes
    if b"{host}" in probe:
        probe = probe.replace(b"{host}", host.encode())

    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)

        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        sock.connect((ip, port))
        result["state"] = "open"

        # --- Read initial banner (services that emit on connect) ---
        raw_bytes = b""
        try:
            sock.settimeout(timeout)
            raw_bytes = sock.recv(4096)
        except (socket.timeout, ConnectionResetError):
            pass

        # --- Send probe if no greeting received or port needs it ---
        if (not raw_bytes or port in PROBE_MAP) and probe:
            try:
                sock.sendall(probe)
                sock.settimeout(timeout)
                more = sock.recv(4096)
                raw_bytes = raw_bytes + more if raw_bytes else more
            except Exception:
                pass

        sock.close()

        if raw_bytes:
            # Sanitise — printable ASCII + common whitespace
            clean = raw_bytes.decode("utf-8", errors="replace")
            clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", clean).strip()
            result["raw_banner"]  = clean[:512]           # cap stored banner
            result["fingerprint"] = fingerprint_banner(raw_bytes)

        # --- TLS certificate info ---
        if tls_info and (use_tls or result["raw_banner"]):
            cert = get_tls_cert_info(host, port, timeout)
            result["tls"] = cert

    except ConnectionRefusedError:
        result["state"] = "closed"
    except socket.timeout:
        result["state"] = "filtered"
    except ssl.SSLError as e:
        result["state"] = "open"      # TLS negotiated but cert issue
        result["error"] = f"SSL error: {e}"
    except Exception as e:
        result["state"] = "filtered"
        result["error"] = str(e)

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Multi-port Orchestration
# ─────────────────────────────────────────────────────────────────────────────

def scan_host(
    host: str,
    ip: str,
    ports: List[int],
    timeout: float = 2.0,
    threads: int = 50,
    tls_info: bool = False,
    verbose: bool = True,
) -> Dict[str, Any]:
    """
    Run banner grabbing across all specified ports concurrently.
    """
    results: List[Dict[str, Any]] = []
    start = time.time()

    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as ex:
        futures = {
            ex.submit(grab_banner, host, ip, port, timeout, tls_info): port
            for port in ports
        }

        for future in as_completed(futures):
            port = futures[future]
            try:
                res = future.result()
            except Exception as exc:
                res = {
                    "port": port, "state": "error",
                    "service": PORT_SERVICES.get(port, "unknown"),
                    "raw_banner": None, "fingerprint": None,
                    "tls": None, "error": str(exc),
                }

            results.append(res)

            if verbose and res["state"] == "open":
                _print_live(res)

    results.sort(key=lambda r: r["port"])
    duration = round(time.time() - start, 2)

    open_ports    = [r for r in results if r["state"] == "open"]
    closed_ports  = [r for r in results if r["state"] == "closed"]
    filtered_ports= [r for r in results if r["state"] == "filtered"]

    return {
        "target":           host,
        "ip":               ip,
        "timestamp":        datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "duration_sec":     duration,
        "ports_probed":     len(ports),
        "open_count":       len(open_ports),
        "closed_count":     len(closed_ports),
        "filtered_count":   len(filtered_ports),
        "results":          results,
    }


def _print_live(res: Dict[str, Any]) -> None:
    """Print a single open-port result line in real time."""
    port_str = f"{res['port']}/tcp"
    svc      = res["service"]
    fp       = res.get("fingerprint") or ""
    banner   = (res.get("raw_banner") or "").splitlines()[0][:80] if res.get("raw_banner") else ""
    tls      = res.get("tls")

    tls_tag = ""
    if tls and isinstance(tls, dict) and tls.get("tls"):
        cn       = tls.get("subject_cn", "")
        days     = tls.get("days_left")
        tls_tag  = f" {Colors.MAGENTA}[TLS"
        if cn:
            tls_tag += f" CN={cn}"
        if days is not None:
            tls_tag += f" exp={days}d"
        tls_tag += f"]{Colors.RESET}"

    fp_tag  = f" {Colors.CYAN}({fp}){Colors.RESET}" if fp else ""
    banner_tag = f" {Colors.DIM}→ {banner}{Colors.RESET}" if banner and not fp else ""

    print(f"  {Colors.GREEN}[+]{Colors.RESET} {Colors.BOLD}{port_str:<12}{Colors.RESET}"
          f"{Colors.YELLOW}{svc:<16}{Colors.RESET}"
          f"{fp_tag}{tls_tag}{banner_tag}")


# ─────────────────────────────────────────────────────────────────────────────
# Output Rendering
# ─────────────────────────────────────────────────────────────────────────────

def print_banner_art() -> None:
    art = f"""{Colors.CYAN}{Colors.BOLD}
  ____                             ____           _     _
 | __ )  __ _ _ __  _ __   ___ _ |  _ \\ __ _ ___| |__ | |__   ___ _ __
 |  _ \\ / _` | '_ \\| '_ \\ / _ \\ '__| |_) / _` | '__| '_ \\| '_ \\ / _ \\ '__|
 | |_) | (_| | | | | | | |  __/ |  |  _ < (_| | |  | |_) | |_) |  __/ |
 |____/ \\__,_|_| |_|_| |_|\\___|_|  |_| \\_\\__,_|_|  |_.__/|_.__/ \\___|_|
{Colors.DIM}  Python Security Toolkit • Script #08 • Phase 2: Scanning{Colors.RESET}
"""
    print(art)


def display_summary(scan: Dict[str, Any], tls_info: bool = False) -> None:
    """Print the full structured scan report to the terminal."""
    divider = f"{Colors.DIM}{'─'*72}{Colors.RESET}"

    print(f"\n{Colors.BOLD}{Colors.CYAN}BANNER GRAB RESULTS{Colors.RESET}")
    print(divider)
    print(f"  {Colors.BOLD}Target{Colors.RESET}          : {scan['target']} ({scan['ip']})")
    print(f"  {Colors.BOLD}Timestamp{Colors.RESET}       : {scan['timestamp']}")
    print(f"  {Colors.BOLD}Duration{Colors.RESET}        : {scan['duration_sec']}s")
    print(f"  {Colors.BOLD}Ports Probed{Colors.RESET}    : {scan['ports_probed']}")
    print(f"  {Colors.BOLD}Open / Filtered{Colors.RESET} : "
          f"{Colors.GREEN}{scan['open_count']} open{Colors.RESET}, "
          f"{Colors.YELLOW}{scan['filtered_count']} filtered{Colors.RESET}, "
          f"{Colors.DIM}{scan['closed_count']} closed{Colors.RESET}")
    print(divider)

    open_results = [r for r in scan["results"] if r["state"] == "open"]
    if not open_results:
        print(f"\n  {Colors.YELLOW}[!] No open ports responded with banners.{Colors.RESET}\n")
        return

    for res in open_results:
        port_str = f"{res['port']}/tcp"
        fp       = res.get("fingerprint") or Colors.DIM + "No match" + Colors.RESET
        banner   = res.get("raw_banner") or ""
        svc      = res.get("service", "unknown")
        tls      = res.get("tls")

        print(f"\n  {Colors.BOLD}{Colors.GREEN}{port_str}{Colors.RESET}"
              f" {Colors.YELLOW}({svc}){Colors.RESET}")
        print(f"    Fingerprint  : {Colors.CYAN}{fp}{Colors.RESET}")

        if banner:
            # Print first 3 lines of banner
            lines = [l for l in banner.splitlines() if l.strip()][:3]
            for i, line in enumerate(lines):
                prefix = "    Banner      :" if i == 0 else "               :"
                print(f"{prefix} {Colors.DIM}{line[:100]}{Colors.RESET}")

        if tls_info and tls and isinstance(tls, dict) and tls.get("tls"):
            print(f"    TLS Subject  : {Colors.MAGENTA}{tls.get('subject_cn','')}{Colors.RESET}")
            print(f"    TLS Issuer   : {Colors.DIM}{tls.get('issuer_cn','')}{Colors.RESET}")
            days = tls.get("days_left")
            if days is not None:
                colour = Colors.GREEN if days > 30 else (Colors.YELLOW if days > 7 else Colors.RED)
                print(f"    Cert Expiry  : {colour}{days} days remaining{Colors.RESET}")
            sans = tls.get("san_dns", [])
            if sans:
                print(f"    SANs         : {Colors.DIM}{', '.join(sans)}{Colors.RESET}")
            cipher = tls.get("cipher", "")
            tls_ver= tls.get("tls_version", "")
            if cipher:
                print(f"    Cipher       : {Colors.DIM}{tls_ver} {cipher}{Colors.RESET}")
            if tls.get("error"):
                print(f"    TLS Error    : {Colors.RED}{tls['error']}{Colors.RESET}")

        if res.get("error"):
            print(f"    Error        : {Colors.RED}{res['error']}{Colors.RESET}")

    print(f"\n{divider}\n")


# ─────────────────────────────────────────────────────────────────────────────
# Port Parsing
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 3306, 3389,
    5432, 5900, 6379, 8080, 8443, 11211, 27017,
]


def parse_ports(ports_str: Optional[str]) -> List[int]:
    """Parse port spec: single, comma-list, or range (e.g. 80,443,8000-8010)."""
    if not ports_str:
        return sorted(DEFAULT_PORTS)

    ports: Set[int] = set()
    for part in ports_str.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            try:
                ports.update(range(int(lo.strip()), int(hi.strip()) + 1))
            except ValueError:
                raise ValueError(f"Invalid range: '{part}'")
        else:
            try:
                ports.add(int(part))
            except ValueError:
                raise ValueError(f"Invalid port: '{part}'")

    invalid = [p for p in ports if not (1 <= p <= 65535)]
    if invalid:
        raise ValueError(f"Out-of-range ports: {invalid}")

    return sorted(ports)


# ─────────────────────────────────────────────────────────────────────────────
# Entrypoint
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-protocol Banner Grabber & Service Fingerprinter (Script #08)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python scanning/banner_grabber.py 192.168.1.1\n"
            "  python scanning/banner_grabber.py 192.168.1.1 -p 22,80,443\n"
            "  python scanning/banner_grabber.py 192.168.1.1 -p 1-1024 --threads 100\n"
            "  python scanning/banner_grabber.py 192.168.1.1 -p 443 --tls-info\n"
            "  python scanning/banner_grabber.py 192.168.1.1 --json\n"
        ),
    )
    parser.add_argument("target",
        help="Target hostname or IP address")
    parser.add_argument("-p", "--ports", default=None,
        help="Ports to probe: 22,80,443 or 1-1024 (default: common service ports)")
    parser.add_argument("--timeout", type=float, default=2.0,
        help="Per-port connection timeout in seconds (default: 2.0)")
    parser.add_argument("--threads", type=int, default=50,
        help="Concurrent worker threads (default: 50)")
    parser.add_argument("--tls-info", action="store_true",
        help="Extract TLS certificate details from TLS-capable ports")
    parser.add_argument("-j", "--json", action="store_true",
        help="Output results as structured JSON")
    parser.add_argument("-q", "--quiet", action="store_true",
        help="Suppress live per-port output (show summary only)")

    args = parser.parse_args()

    # ── Resolve target ────────────────────────────────────────────────────────
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror as err:
        print(f"{Colors.RED}[!] Could not resolve '{args.target}': {err}{Colors.RESET}",
              file=sys.stderr)
        sys.exit(1)

    # ── Parse ports ───────────────────────────────────────────────────────────
    try:
        ports = parse_ports(args.ports)
    except ValueError as err:
        print(f"{Colors.RED}[!] Port error: {err}{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    verbose = not args.json and not args.quiet

    if not args.json:
        print_banner_art()
        print(f"  {Colors.DIM}[*] Target   : {args.target} ({ip}){Colors.RESET}")
        print(f"  {Colors.DIM}[*] Ports    : {len(ports)} ports to probe{Colors.RESET}")
        print(f"  {Colors.DIM}[*] Timeout  : {args.timeout}s{Colors.RESET}")
        print(f"  {Colors.DIM}[*] Threads  : {args.threads}{Colors.RESET}")
        print(f"  {Colors.DIM}[*] TLS Info : {'enabled' if args.tls_info else 'disabled'}{Colors.RESET}")
        print(f"  {Colors.DIM}{'─'*60}{Colors.RESET}\n")

    # ── Run scan ──────────────────────────────────────────────────────────────
    scan_result = scan_host(
        host=args.target,
        ip=ip,
        ports=ports,
        timeout=args.timeout,
        threads=args.threads,
        tls_info=args.tls_info,
        verbose=verbose,
    )

    # ── Output ────────────────────────────────────────────────────────────────
    if args.json:
        print(json.dumps(scan_result, indent=2, ensure_ascii=False))
    else:
        display_summary(scan_result, tls_info=args.tls_info)


if __name__ == "__main__":
    main()
