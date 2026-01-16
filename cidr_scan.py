import socket
import argparse
import time
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """
    Try to connect to (host, port) using TCP.
    Return True if port seems open, False otherwise.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        sock.connect((host, port))
        return True
    except:
        return False
    finally:
        sock.close()


def scan_host(host: str, start_port: int, end_port: int, timeout: float, thread_count: int):
    """
    Scan a single host for open ports in the given range using threads.
    Returns a list of open ports.
    """
    open_ports = []

    with ThreadPoolExecutor(max_workers=thread_count) as executor:
        futures = {
            executor.submit(check_port, host, port, timeout): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(futures):
            port = futures[future]
            if future.result():
                open_ports.append(port)

    return sorted(open_ports)


def main():
    parser = argparse.ArgumentParser(description="CIDR Network TCP Port Scanner")

    parser.add_argument("--network", required=True,
                        help="Target network in CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--start", type=int, default=1, help="Start port")
    parser.add_argument("--end", type=int, default=1024, help="End port")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout")
    parser.add_argument("--threads", type=int, default=100, help="Threads per host")
    parser.add_argument("--outfile", help="Save full scan results to a file")

    args = parser.parse_args()

    network_str = args.network
    start_port = args.start
    end_port = args.end
    timeout = args.timeout
    thread_count = args.threads

    if start_port < 1 or end_port > 65535 or start_port > end_port:
        print("[!] Invalid port range.")
        return

    # Parse CIDR network
    try:
        net = ipaddress.ip_network(network_str, strict=False)
    except ValueError:
        print("[!] Invalid CIDR network. Example: 192.168.1.0/24")
        return

    hosts = list(net.hosts())  # all usable host addresses (skips network/broadcast)

    print(f"\n=== CIDR Scan of {network_str} ===")
    print(f"Hosts to scan: {len(hosts)}")
    print(f"Port range: {start_port}-{end_port}")
    print(f"Threads per host: {thread_count}\n")

    start_time = time.time()
    all_results = {}  # host_ip -> list of open ports

    # Scan each host one by one (ports inside host are threaded)
    for host_ip in hosts:
        host_str = str(host_ip)
        print(f"\n--- Scanning host {host_str} ---")
        open_ports = scan_host(host_str, start_port, end_port, timeout, thread_count)

        if open_ports:
            print(f"[+] Host {host_str} has {len(open_ports)} open ports:")
            for p in open_ports:
                print(f"    {p}")
            all_results[host_str] = open_ports
        else:
            print(f"[-] No open ports found on {host_str}")

    duration = time.time() - start_time
    print(f"\n[*] Network scan complete in {duration:.2f} seconds")

    if all_results:
        print(f"\nSummary of hosts with open ports:\n")
        for host_str, ports in all_results.items():
            ports_str = ", ".join(str(p) for p in ports)
            print(f"{host_str}: {ports_str}")

        if args.outfile:
            with open(args.outfile, "w") as f:
                for host_str, ports in all_results.items():
                    ports_str = ", ".join(str(p) for p in ports)
                    f.write(f"{host_str}: {ports_str}\n")
            print(f"\n[+] Results saved to {args.outfile}")
    else:
        print("\n[!] No open ports found on any host in the network.")


if __name__ == "__main__":
    main()
