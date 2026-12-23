"""Forced SSH command. The local socket authenticates this account via SO_PEERCRED."""

import os, select, socket

with socket.socket(socket.AF_UNIX) as peer:
    peer.connect("/run/cube-push/bus")
    while True:
        ready, _, _ = select.select([0, peer], [], [], 45)
        if not ready:
            break
        if peer in ready:
            data = peer.recv(128)
            if not data:
                break
            os.write(1, data)
        if 0 in ready:
            data = os.read(0, 128)
            if not data:
                break
            peer.sendall(data)
