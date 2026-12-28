"""Coalesce committed API writes. No user, role or command data goes over the link."""

import asyncio as aio
import json
import os
import pwd
import secrets
import socket
import struct
import time
from pathlib import Path

directory = Path("/run/cube-push")
import sys

sys.path.insert(0, "/usr/local/lib/cube-policy")
import engine as e

nodes = {}
for n in e.WATCH:
    try:
        nodes[pwd.getpwnam("cube-watch" + n).pw_uid] = n
    except KeyError:
        print("unprovisioned watcher", n, flush=True)
proofs = {}
revision = 0
projection_run = None
management = "pending"
web = "pending"
callbacks_status = {}
marker = Path("/var/lib/cube-roles/applied.json")


def desired():
    try:
        import storage

        return storage.scalar("SELECT revision FROM ready_policy")
    except Exception as err:
        print("policy unavailable", type(err).__name__, flush=True)
        return None


def receipt():
    try:
        return json.loads(marker.read_text())
    except (ValueError, OSError):
        return {}


clients = {}
changed = aio.Event()
notify = aio.Event()
generation = ""
projection = "pending"
status = {
    n: dict(
        id=k,
        title=e.BY_ID[k]["title"],
        online=False,
        last_ok=0,
        result="offline",
        revision=0,
    )
    for n, k in e.WATCH.items()
}


def now():
    return int(time.time())


def snapshot():
    tmp = directory / "report.tmp"
    tmp.write_text(
        json.dumps(
            dict(
                at=now(),
                roles=projection,
                nodes=status,
                revision=revision,
                projection_run=projection_run,
                event=generation,
                management=management,
                web=web,
                callbacks=callbacks_status,
            )
        )
    )
    tmp.chmod(0o644)
    tmp.replace(directory / "report" / "status.json")


session_refresh = aio.Event()


async def send_refresh():
    while True:
        await session_refresh.wait()
        session_refresh.clear()
        try:
            async with aio.timeout(3):
                reader, writer = await aio.open_unix_connection(
                    "/var/lib/cube-check/slo.sock"
                )
                try:
                    writer.write(b"POST /_refresh HTTP/1.0\r\n\r\n")
                    await writer.drain()
                    if b" 202 " not in await reader.readline():
                        session_refresh.set()
                finally:
                    writer.close()
        except (TimeoutError, OSError):
            session_refresh.set()
        await aio.sleep(0.15)


class Events(aio.DatagramProtocol):
    def datagram_received(self, data, addr):
        if data.rstrip().endswith(b"session-change"):
            session_refresh.set()
        if data.rstrip().endswith(b"identity-change"):
            changed.set()


async def run(unit):
    try:
        proc = await aio.create_subprocess_exec("/usr/bin/systemctl", "start", unit)
        return await proc.wait() == 0
    except OSError:
        return False


async def callback(name, unit, version):
    while desired() == version:
        target = directory / "report" / (name + ".revision")
        tmp = target.with_suffix(".tmp")
        tmp.write_text(str(version))
        tmp.chmod(0o644)
        tmp.replace(target)
        success = await run(unit)
        callbacks_status[name] = dict(
            revision=version, result="ok" if success else "failed"
        )
        snapshot()
        if success or notify.is_set():
            return
        await aio.sleep(4)


async def callbacks():
    while True:
        await notify.wait()
        notify.clear()
        version = desired()
        if version:
            await aio.gather(*(callback(k, v, version) for k, v in e.CALLBACKS.items()))


async def replicated(version, run, instances):
    targets = Path("/etc/cube-policy/web-sites")
    sites = targets.read_text().split() if targets.exists() else []
    sites.extend(i["id"] for i in instances)
    if not sites:
        return not e.WEB
    for _ in range(30):
        try:
            if all(
                json.loads((Path("/run/cube-delivery") / site).read_bytes())[:2]
                == [version, run]
                for site in sites
            ):
                return True
        except (OSError, ValueError):
            pass
        await aio.sleep(0.15)
    return False


def web_payload(receipt):
    return json.dumps(
        dict(
            {k: receipt[k] for k in ("web", "principals", "revision", "run")},
            instances=receipt.get("instances", []),
            token_history={site: {k: record[k] for k in ("through", "reasons") if k in record}
                           for site, record in receipt.get("token_history", {}).items()},
        )
    ).encode()


async def web_ready(version, receipt):
    payload = web_payload(receipt)
    try:
        async with aio.timeout(5):
            reader, writer = await aio.open_unix_connection(
                "/var/lib/cube-check/status.sock"
            )
            try:
                writer.write(
                    b"POST /_apply HTTP/1.0\r\nContent-Length: "
                    + str(len(payload)).encode()
                    + b"\r\n\r\n"
                    + payload
                )
                await writer.drain()
                if b" 200 " not in await reader.readline():
                    return False
            finally:
                writer.close()
    except (OSError, TimeoutError):
        return False

    try:
        if not await replicated(version, receipt["run"], receipt.get("instances", [])):
            return False
        async with aio.timeout(4):
            reader, writer = await aio.open_unix_connection(
                "/var/lib/cube-check/status.sock"
            )
            try:
                writer.write(b"GET /_revision HTTP/1.0\r\n\r\n")
                await writer.drain()
                headers = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
                return (
                    b" 200 " in headers[0]
                    and f"X-Cube-Revision: {version}".encode() in headers
                )
            finally:
                writer.close()
    except (TimeoutError, OSError, aio.IncompleteReadError):
        return False


async def project():
    global proofs, generation, projection, revision, management, web, projection_run
    while True:
        await changed.wait()
        await aio.sleep(0.12)
        changed.clear()
        version = desired()
        if version is None:
            await aio.sleep(1)
            changed.set()
            continue
        start = time.monotonic()
        generation = ""
        projection = management = "pending"
        callbacks_status.clear()
        snapshot()
        before = receipt()
        ok = await run("cube-roles.service")
        after = receipt()
        if (
            not ok
            or before == after
            or set(after.get("proofs", {})) != set(e.NODES)
            or after.get("revision") != version
            or desired() != version
        ):
            projection = "failed"
            snapshot()
            await aio.sleep(2)
            changed.set()
            continue
        revision = version
        projection_run = after["run"]
        projection = "ok"
        web = "ok" if await web_ready(version, after) else "failed"
        if web == "ok":
            notify.set()
            session_refresh.set()
        proofs = after["proofs"]
        generation = secrets.token_hex(8)
        print(
            "refresh",
            generation,
            "roles",
            projection,
            "elapsed_ms",
            round(1000 * (time.monotonic() - start)),
            flush=True,
        )
        for n, wake in list(clients.items()):
            status[n].update(result="pending", verified=False)
            wake.set()
        snapshot()
        while True:
            local = Path("/run/cube-local-proof.json")
            prior = local.read_bytes() if local.exists() else None
            local_ok = await run("cube-local-proof.service")
            management = "failed"
            if local_ok:
                try:
                    raw = local.read_bytes()
                    if raw != prior and json.loads(raw)["proof"] == proofs["m"]:
                        result = json.loads(raw)["result"]
                        if result in ("ok", "draining", "conditional"):
                            management = result
                except (ValueError, KeyError, OSError):
                    pass
            snapshot()
            if management not in ("draining", "conditional") or changed.is_set():
                break
            try:
                await aio.wait_for(changed.wait(), timeout=3)
                break
            except TimeoutError:
                pass
        if management == "failed" or web != "ok":
            await aio.sleep(4)
            changed.set()


async def serve(reader, writer):
    uid = struct.unpack(
        "3i",
        writer.get_extra_info("socket").getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, 12
        ),
    )[1]
    n = nodes.get(uid)
    wake = aio.Event()
    try:
        if not n:
            return
        prior = clients.get(n)
        clients[n] = wake
        if prior:
            prior.set()
        info = status[n]
        info.update(online=True, result="pending", verified=False)
        print("connected", n, flush=True)
        changed.set()
        while clients.get(n) is wake:
            try:
                await aio.wait_for(wake.wait(), 5)
                wake.clear()
                serial = generation
                if not serial:
                    continue
                receipt_id = f"{serial} {revision}".encode()
                expected = proofs[e.WATCH[n]].encode()
                msg = b"CHECK " + receipt_id
            except TimeoutError:
                serial = None
                msg = b"PING"
            if clients.get(n) is not wake:
                return
            writer.write(msg + b"\n")
            await writer.drain()
            reply = await aio.wait_for(reader.readline(), 60 if serial else 10)
            if not reply or clients.get(n) is not wake:
                return
            if serial:
                label, _, body = reply.partition(b" ")
                if label not in (b"OK", b"DRAINING", b"CONDITIONAL", b"FAIL"):
                    return
                if body != receipt_id + b"\n" and not body.startswith(
                    receipt_id + b" "
                ):
                    return
                success = (
                    label != b"FAIL" and body == receipt_id + b" " + expected + b"\n"
                )
                result = label.decode().lower() if success else "failed"
                if not success and serial == generation:
                    print(
                        "readback mismatch or incomplete audit", n, revision, flush=True
                    )
                info.update(
                    result=result if serial == generation else "pending",
                    event=serial,
                    verified=False,
                )
                if (
                    success
                    and serial == generation
                    and revision == desired()
                    and projection == "ok"
                ):
                    info.update(
                        last_ok=now(), revision=revision, ack=serial, verified=True
                    )
                elif success:
                    info["result"] = "pending"
                print("ack", n, serial, info["result"], flush=True)
                if result != "ok":
                    info["seen"] = now()
                    snapshot()
                    await aio.sleep(3)
                    wake.set()
            elif reply != b"PONG\n":
                return
            info["seen"] = now()
            snapshot()
    except (TimeoutError, ConnectionError, ValueError):
        pass
    finally:
        if clients.get(n) is wake:
            del clients[n]
            status[n].update(online=False, result="offline")
            print("disconnected", n, flush=True)
            snapshot()
        writer.close()


async def main():
    os.chdir(directory)
    (directory / "report").mkdir(exist_ok=True)
    Path("bus").unlink(missing_ok=True)
    if (
        os.getenv("LISTEN_FDS") != "1"
        or int(os.getenv("LISTEN_PID", "0")) != os.getpid()
    ):
        raise RuntimeError("systemd notification socket required")
    _transport, _ = await aio.get_running_loop().create_datagram_endpoint(
        Events, sock=socket.socket(fileno=3)
    )
    server = await aio.start_unix_server(serve, path="bus", limit=128)
    os.chmod("bus", 0o666)
    changed.set()

    async def tick():
        while True:
            snapshot()
            if projection != "pending" and desired() != revision:
                changed.set()
            await aio.sleep(2)

    await aio.gather(
        project(), send_refresh(), callbacks(), server.serve_forever(), tick()
    )


if __name__ == "__main__":
    aio.run(main())
