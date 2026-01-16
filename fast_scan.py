import socket
import argparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


def get_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except:
        return "unknown"


def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except:
        return False
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(
        description="Fast Multithreaded TCP Port Scanner with Service Detection"
    )

    parser.add_argument("--host", required=True, help="Target host/IP")
    parser.add_argument("--start", type=int, default=1, help="Start port")
    parser.add_argument("--end", type=int, default=1024, help="End port")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout")
    parser.add_argument("--threads", type=int, default=100, help="Number of threads")

    args = parser.parse_args()

    host = args.host
    start_port = args.start
    end_port = args.end
    timeout = args.timeout
    threads = args.threads

    print(f"\n=== Fast Scan of {host} ({start_port}-{end_port}) with {threads} threads ===\n")

    open_ports = []
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(check_port, host, port, timeout): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(futures):
            port = futures[future]
            if future.result():
                service = get_service_name(port)
                print(f"{port} OPEN ({service})")
                open_ports.append(port)

    duration = time.time() - start_time

    print(f"\n[*] Scan complete in {duration:.2f} seconds")

    if open_ports:
        print(f"\nFound {len(open_ports)} open ports:\n")
        for port in sorted(open_ports):
            service = get_service_name(port)
            print(f"{port} ({service})")
    else:
        print("\n[!] No open ports found.")


if __name__ == "__main__":
    main()

