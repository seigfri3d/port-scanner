"""
Network Port Scanner
A simple, multithreaded TCP port scanner for educational/portfolio use.
Usage: python port_scanner.py <target> [options]
"""

import socket
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Common ports and their typical services
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

def resolve_target(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"[ERROR] Could not resolve hostname: {target}")
        sys.exit(1)

def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict:
    """
    Attempt a TCP connection to a single port.
    Returns a dict with port, status, service, and optional banner.
    """
    result = {"port": port, "status": "closed", "service": None, "banner": None}

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            connection = sock.connect_ex((ip, port))

            if connection == 0:
                result["status"] = "open"
                result["service"] = COMMON_SERVICES.get(port, "unknown")

                # Attempt banner grab on common banner-broadcasting ports
                if port in (21, 22, 25, 110, 143):
                    try:
                        sock.settimeout(2.0)
                        banner = sock.recv(1024).decode(errors="replace").strip()
                        result["banner"] = banner[:80] if banner else None
                    except (socket.timeout, OSError):
                        pass

    except (socket.timeout, OSError):
        pass

    return result

def parse_port_range(port_range: str) -> list[int]:
    """
    Parse port range string into a list of integers.
    Supports: "80", "80,443", "1-1024", "22,80,443,8000-8080"
    """
    ports = []
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))

    # Validate port numbers
    for p in ports:
        if not (1 <= p <= 65535):
            raise ValueError(f"Port {p} is out of valid range (1-65535)")

    return sorted(set(ports))  # deduplicate and sort

def print_result(result: dict) -> None:
    """Print a single scan result in a formatted way."""
    if result["status"] == "open":
        service = result["service"] or "unknown"
        banner_str = f"  ← {result['banner']}" if result["banner"] else ""
        print(f"  [OPEN]  Port {result['port']:<6} {service:<16}{banner_str}")

def run_scan(
    target: str,
    ports: list[int],
    timeout: float,
    threads: int,
    show_closed: bool
) -> None:
    """Run the full port scan with a thread pool."""
    ip = resolve_target(target)

    print("\n" + "=" * 60)
    print(f"  Target   : {target} ({ip})")
    print(f"  Ports    : {len(ports)} port(s) to scan")
    print(f"  Threads  : {threads}")
    print(f"  Timeout  : {timeout}s per port")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

    open_ports = []
    scanned = 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}

        for future in as_completed(futures):
            result = future.result()
            scanned += 1
            if result["status"] == "open":
                open_ports.append(result)
                print_result(result)
            elif show_closed:
                print(f"  [closed] Port {result['port']}")

            # Show progress every 100 ports (useful for large scans)
            if scanned % 100 == 0 and len(ports) > 100:
                print(f"  ... {scanned}/{len(ports)} ports scanned")

    # Summary
    print("\n" + "=" * 60)
    print(f"  Scan complete. {len(open_ports)} open port(s) found out of {scanned} scanned.")
    print(f"  Finished  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60 + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="Simple multithreaded TCP port scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py localhost
  python port_scanner.py 127.0.0.1 -p 22,80,443
  python port_scanner.py scanme.nmap.org -p 1-1024 --threads 100
  python port_scanner.py 192.168.1.1 -p 1-65535 --threads 200 --timeout 0.5
        """
    )
    parser.add_argument("target", help="Target hostname or IP address")
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        help="Ports to scan. E.g. '80', '22,80,443', '1-1024' (default: 1-1024)"
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        help="Number of concurrent threads (default: 50)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="Also print closed ports (verbose)"
    )

    args = parser.parse_args()

    try:
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"[ERROR] Invalid port specification: {e}")
        sys.exit(1)

    if args.threads < 1 or args.threads > 500:
        print("[ERROR] Thread count must be between 1 and 500")
        sys.exit(1)

    run_scan(
        target=args.target,
        ports=ports,
        timeout=args.timeout,
        threads=args.threads,
        show_closed=args.show_closed
    )

if __name__ == "__main__":
    main()