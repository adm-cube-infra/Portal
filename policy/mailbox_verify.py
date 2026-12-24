"""Email ownership proof bound to the administrator, target and new address."""

from email.message import EmailMessage
import hashlib, hmac, json, re, secrets, smtplib, ssl, os
from pathlib import Path
import storage


def address(raw):
    value = raw.strip().lower()
    if (
        len(value) > 254
        or not re.fullmatch(
            r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}",
            value,
        )
        or value.startswith(".")
        or ".." in value
        or ".@" in value
    ):
        raise ValueError("请填写有效邮箱。")
    return value


def secret(name):
    return (Path(os.environ["CREDENTIALS_DIRECTORY"]) / name).read_text().strip()


def proof(actor, target, email, code):
    return hmac.new(
        secret("mail-key").encode(),
        json.dumps([actor, target, email, code]).encode(),
        hashlib.sha256,
    ).hexdigest()


def send(actor, target, email):
    code = f"{secrets.randbelow(10**8):08}"
    with storage.connect() as db:
        db.execute("DELETE FROM email_challenge WHERE sent<now()-interval '10 minutes'")
        db.execute("SELECT pg_advisory_xact_lock(71932,8)")
        if (
            db.execute(
                """SELECT count(*) FROM email_challenge WHERE actor=%s OR address=%s""",
                (actor, email),
            ).fetchone()[0]
            >= 12
            or db.execute(
                """SELECT 1 FROM email_challenge WHERE sent>now()-interval '60 seconds' AND (address=%s OR (actor=%s AND target=%s))""",
                (email, actor, target),
            ).fetchone()
        ):
            raise ValueError("发送过于频繁，请稍后重试。")
        db.execute(
            """INSERT INTO email_challenge VALUES(%s,%s,%s,%s,now(),0) ON CONFLICT(actor,target) DO UPDATE SET address=excluded.address,proof=excluded.proof,sent=now(),attempts=0""",
            (actor, target, email, proof(actor, target, email, code)),
        )
    cfg = json.loads(secret("smtp"))
    msg = EmailMessage()
    msg["From"] = cfg["sender"]
    msg["To"] = email
    msg["Subject"] = "Cube ID 邮箱验证"
    msg.set_content(
        f"正在为 {target} 验证邮箱。验证码为 {code}，10 分钟内有效。如非本人确认，请忽略。"
    )
    try:
        deliver(cfg, msg)
    except (OSError, smtplib.SMTPException):
        with storage.connect() as db:
            db.execute(
                "DELETE FROM email_challenge WHERE actor=%s AND target=%s AND proof=%s",
                (actor, target, proof(actor, target, email, code)),
            )
        raise ValueError("邮件发送失败，请检查邮件服务。") from None


def consume(actor, target, email, code):
    ok = False
    with storage.connect() as db:
        row = db.execute(
            """UPDATE email_challenge SET attempts=attempts+1 WHERE actor=%s AND target=%s AND address=%s AND sent>now()-interval '10 minutes' AND attempts<5 RETURNING proof""",
            (actor, target, email),
        ).fetchone()
        if row and hmac.compare_digest(row[0], proof(actor, target, email, code)):
            db.execute(
                "DELETE FROM email_challenge WHERE actor=%s AND target=%s",
                (actor, target),
            )
            ok = True
    if not ok:
        raise ValueError("验证码无效或已过期，请核对邮箱与验证码。")


def deliver(cfg, msg):
    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=8) as smtp:
        if cfg.get("mode") != "sink" or cfg["host"] != "127.0.0.1":
            smtp.starttls(context=ssl.create_default_context())
            if cfg.get("user"):
                smtp.login(cfg["user"], cfg["password"])
        smtp.send_message(msg)
