import socket
from concurrent.futures import ThreadPoolExecutor

target_ip = input("Enter target IP address: ")
ports_input = input("Enter port range (e.g. 1-80): ")

# Parse port range
start, end = map(int, ports_input.split("-"))
ports = range(start, end + 1)

def scan_port(ip, port, timeout=0.5):
    """
    Attempts a TCP connection to ip:port.
    Returns True if the port is open, False otherwise.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)  # Critical — without this, closed ports hang
    try:
        result = sock.connect_ex((ip, port))
        return result == 0  # 0 means connection succeeded
    finally:
        sock.close()


with ThreadPoolExecutor(max_workers=100) as executor:
    results = executor.map(lambda port: scan_port(target_ip, port), ports)
    for port, is_open in zip(ports, results):
        if is_open:
            print(f"[+] Port {port}: OPEN")