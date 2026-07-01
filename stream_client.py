import socket
import time

HOST = "localhost"
PORT = 9999
LOG_FILE = "network_logs.txt"
DELAY_SECONDS = 1  # pause between lines to simulate a live feed

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    with open(LOG_FILE, "r") as f:
        for line in f:
            if line.strip():
                print(f"Sending: {line.strip()}")
                s.sendall(line.encode("utf-8"))
                time.sleep(DELAY_SECONDS)