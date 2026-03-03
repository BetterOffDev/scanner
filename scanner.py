import socket
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

parser = argparse.ArgumentParser(description="Welcome to Scanner!")

parser.add_argument("--target", type=str, help="Enter the IP address of the target.", required=True)
parser.add_argument("--ports", type=str, help="Enter port range to scan. Ex: 1-100", default="1-1024")
parser.add_argument("--timeout", type=float, help="Enter the timeout duration. Ex: 0.5", default=0.5)
parser.add_argument("--output", type=str, help="Enter a filename to save results to.", default=None)

args = parser.parse_args()

# Parse port range
start, end = map(int, args.ports.split("-"))
ports = range(start, end + 1)


def grab_banner(ip, port, sock):
    try:
        banner = sock.recv(1024).decode("utf-8").strip()
        if not banner:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n" )
            banner = sock.recv(1024).decode("utf-8").strip()
        return banner
    except Exception:
        return None

def scan_port(ip, port, timeout):
    """
    Attempts a TCP connection to ip:port.
    Returns True if the port is open, False otherwise.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)  # Critical — without this, closed ports hang
    try:
        result = sock.connect_ex((ip, port))
        banner = grab_banner(ip, port, sock) if result == 0 else None
        return banner, result == 0  # 0 means connection succeeded
    finally:
        sock.close()



with ThreadPoolExecutor(max_workers=100) as executor:
    results = executor.map(lambda port: scan_port(args.target, port, args.timeout), ports)
    if args.output:
        with open(args.output, "a") as f:
            f.write(f"====== Scan Results ======\nTarget: {args.target}\nPorts: {args.ports}\nTime: {timestamp}\n==========================\n")
            for port, (banner, is_open) in zip(ports, results):
                if is_open:
                    print(f"[+] Port {port}: OPEN | Banner: {banner}")
                    f.write(f"[+] Port {port}: OPEN | Banner: {banner}\n")
    else:
        for port, (banner, is_open) in zip(ports, results):
            if is_open:
                print(f"[+] Port {port}: OPEN | Banner: {banner}")

                
                    
