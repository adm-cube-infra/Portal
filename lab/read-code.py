"""Consume a verification code from the isolated test inbox on M."""
import re
import socket
import sys

if len(sys.argv) != 2 or not re.fullmatch(r"[a-z0-9._+-]+@[a-z0-9.-]+[.]test", sys.argv[1]):
    raise SystemExit("usage: sudo python3 read-code.py name@campus.test")

with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(3)
    client.connect("/run/cube-inbox/read")
    client.sendall(sys.argv[1].encode())
    result = client.recv(32).decode()
    if not re.fullmatch("[0-9]{8}", result):
        raise SystemExit("No current code")
    print(result)
