import os
import socket
import sys
import time
from pathlib import Path

# Generate a binary payload exceeding the original 80-byte snaplen.
payload = os.urandom(192)

Path(sys.argv[1]).write_text(payload.hex() + "\n")

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(5)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for _ in range(3):
            sender.sendto(payload, receiver.getsockname())

            received, _ = receiver.recvfrom(4096)

            if received != payload:
                raise SystemExit("UDP payload mismatch")

            time.sleep(1)

print(f"Successfully transmitted {len(payload)} bytes over UDP")
