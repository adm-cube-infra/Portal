"""Lab-only non-forwarding SMTP inbox. RAM only. Local Unix socket for the UI runner."""

from aiosmtpd.controller import Controller
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
import html, socket, os, time, re

inbox = {}


class Sink:
    async def handle_DATA(self, server, session, envelope):
        mail = BytesParser(policy=default).parsebytes(envelope.content)
        if str(mail["Subject"]).startswith("Cube ID 内部证书"):
            print("Certificate reminder received", flush=True)
            return "250 Captured"
        if str(mail["Subject"]) == "Cube ID 密码重置":
            body = mail.get_body(preferencelist=("html", "plain"))
            match = re.search(r'https://[^<>"\s]+flow_token=[^<>"\s]+', body.get_content())
            if not match:
                return "550 Missing reset link"
            inbox[envelope.rcpt_tos[0]] = (time.time(), html.unescape(match.group()))
            return "250 Captured"
        code = re.search(r"\b[0-9]{8}\b", mail.get_content())
        if not code:
            return "550 Bad test message"
        inbox[envelope.rcpt_tos[0]] = (time.time(), code.group())
        return "250 Captured"


server = Controller(Sink(), hostname="127.0.0.1", port=10259)
server.start()
# Test mode only. The host loopback listener remains private. Accept
# authentik mail on its own bridge, restricted by the systemd IP filter.
if gateway := os.environ.get("CUBE_INBOX_BRIDGE"):
    bridge = Controller(Sink(), hostname=gateway, port=10259)
    bridge.start()
os.umask(0o077)
path = Path("/run/cube-inbox/read")
path.unlink(missing_ok=True)
with socket.socket(socket.AF_UNIX) as listener:
    listener.bind(str(path))
    listener.listen()
    while True:
        client, _ = listener.accept()
        with client:
            client.settimeout(3)
            try:
                at, code = inbox.pop(client.recv(300).decode(), (0, ""))
                if time.time() - at < 600:
                    client.sendall(code.encode())
            except (OSError, UnicodeError):
                pass
