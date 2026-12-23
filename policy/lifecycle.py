"""Only the policy service may request a change through the local account socket."""

import json
import os
import re
import socket
import storage, mailbox_verify
import time
from contextlib import closing
import engine as e
import operations as ops
import threading

key_lock = storage.Lock(2)


def actions(config, person, root, actor):
    uid = person["uuid"]
    if (
        uid == actor
        or e.pinned(person)
        or person.get("native")
        or person.get("archived")
        or person.get("directory_locked")
    ):
        return []
    # Check dormant grants as well, even when a disabled account has no effective rights.
    assignment = config["users"].get(uid, {})
    protected = e.PROTECTED
    if not root:
        if e.admin_reserved(config, uid) or e.reserved_ssh(config, uid):
            return []
        if any(
            assignment.get("rules", {}).get(k) or config["defaults"].get(k)
            for k in protected
        ):
            return []
        if protected & e.role_keys(config, assignment.get("roles", [])):
            return []
        if person.get("protected_groups"):
            return []
    return ["disable" if person["is_active"] else "enable", "archive"]


def change(data, actor, people, config, allowed, commit):
    op = data["action"]
    payload = dict(action=op, actor=actor["pk"], root=actor["is_superuser"])
    if op == "create":
        if set(data) != {
            "version",
            "action",
            "username",
            "name",
            "password",
            "email",
            "code",
        }:
            raise ValueError("创建字段无效")
        username = data["username"]
        name = data["name"].strip() or username
        password = data["password"]
        if not re.fullmatch("[a-z][a-z0-9_-]{2,30}", username):
            raise ValueError(
                "用户名须以小写字母开头，由 3 至 31 位小写字母、数字、下划线或短横线组成。"
            )
        if len(name) > 64 or not name.isprintable():
            raise ValueError("请填写有效姓名。")
        if (
            not isinstance(password, str)
            or not 12 <= len(password) <= 128
            or password.strip() != password
            or not password.isprintable()
            or username.casefold() == password.casefold()
        ):
            raise ValueError("初始密码需为 12 至 128 位可见字符，首尾不能有空格。")
        if any(config["defaults"].get(k) for k in e.PROTECTED):
            raise ValueError("全局默认包含受保护权限，请先由超级管理员调整。")
        if username.startswith(("cube-", "authentik-")):
            raise ValueError("该用户名已被系统保留。")
        payload.update(username=username, name=name, password=password)
    else:
        required = {"version", "action", "id", "confirm"}
        if op == "email":
            required.update({"email", "code"})
        if op == "restore":
            required.add("password")
        if set(data) != required or op not in allowed.get(data.get("id"), []):
            raise PermissionError()
        person = people[data["id"]]
        username = person["username"]
        if data["confirm"] != username:
            raise ValueError("账号名称不匹配。")
        if op == "restore":
            if not actor["is_superuser"]:
                raise PermissionError()
            password = data["password"]
            if (
                not isinstance(password, str)
                or not 12 <= len(password) <= 128
                or password.strip() != password
                or not password.isprintable()
            ):
                raise ValueError("请设置 12 至 128 位新密码。")
            payload["password"] = password
        payload.update(uuid=data["id"], username=username, active=person["is_active"])
    if op in {"email", "create"}:
        address = mailbox_verify.address(data["email"])
        target = "new:" + username if op == "create" else data["id"]
        mailbox_verify.consume(actor["uuid"], target, address, data["code"])
        payload["email"] = address
        if op == "email":
            payload["previous"] = person["email"]
    ident = ops.begin(op, actor["username"], username, config["revision"] + 1)
    if op == "email" and os.environ.get("CUBE_ACCESS_SYNC") == "1":
        with storage.connect() as db:
            db.execute(
                "INSERT INTO access_cleanup(operation,subject,previous) VALUES(%s,%s,%s)",
                (
                    ident,
                    target,
                    "akadmin@example.test"
                    if e.pinned(person) and person["email"] == "root@example.com"
                    else person["email"],
                ),
            )
    try:
        reply = directory(dict(payload, operation=ident))
    except (PermissionError, ValueError):
        ops.mark(ident, "cancelled")
        raise
    except Exception:
        return dict(operation=ident, pending=True)
    try:
        return finish(
            ident, op, username, actor["username"], reply["uuid"], config, commit
        )
    except Exception as err:
        print("account pending", ident, type(err).__name__, flush=True)
        return dict(operation=ident, pending=True)


def recover(commit):
    for row in ops.records(True):
        cfg = e.read()
        ident = row["id"]
        published = cfg.get("operation") == ident
        if row["action"] == "policy":
            ops.mark(ident, "saved" if published else "cancelled")
            continue
        if cfg["revision"] != row["revision"] - int(not published):
            raise RuntimeError("journal revision conflict")
        uid = directory(dict(action="probe", operation=ident, username=row["subject"]))[
            "uuid"
        ]
        if not uid:
            if published:
                raise RuntimeError("missing directory receipt")
            ops.mark(ident, "cancelled")
            continue
        finish(ident, row["action"], row["subject"], row["actor"], uid, cfg, commit)


def finish(ident, op, username, actor, uid, config, commit):
    if config.get("operation") != ident:
        ops.mark(ident, "directory")
        publish(ident, op, username, actor, uid, config, commit)
    if op == "create":
        ops.mark(ident, "activating")
        directory(dict(action="activate", username=username, uuid=uid, operation=ident))
    ops.mark(ident, "saved")
    return dict(id=uid, username=username, revision=config["revision"], operation=ident)


def publish(ident, op, username, actor, uid, config, commit):
    if op in ("create", "restore"):
        rules = {k: False for k in e.ACCESS if config["defaults"].get(k)}
        config["users"][uid] = {"rules": {**rules, "iam": True}, "roles": []}
    if op == "archive":
        config["users"].pop(uid, None)
    if op in ("archive", "restore"):
        with key_lock, storage.connect() as db:
            db.execute("DELETE FROM keys WHERE subject=%s", (uid,))
    config["revision"] += 1
    config["account_event"] = dict(
        action=op,
        uuid=uid,
        username=username,
        at=int(time.time()),
        actor=actor,
    )
    commit(config, actor, ident)


def directory(payload):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(40)
        sock.connect("/run/cube-directory.sock")
        sock.sendall(json.dumps(payload).encode() + b"\n")
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as reader:
            try:
                reply = json.loads(reader.readline(4096))
            except ValueError:
                raise RuntimeError("directory reply unavailable") from None
    if reply.get("denied"):
        raise PermissionError()
    if reply.get("error"):
        raise ValueError(reply["error"])
    return reply


# These fields never enter policy hashes, directory attributes or OIDC claims.
def avatar(uid):
    with storage.connect() as db:
        row = db.execute("SELECT avatar FROM profiles WHERE uuid=%s", (uid,)).fetchone()
        return row[0] if row else ""


def set_avatar(uid, value):
    import base64

    # Fixed-size RGB pixels only. No URL, executable file or metadata is stored.
    if not isinstance(value, str) or (
        value
        and (
            len(value) != 112 * 112 * 4
            or len(base64.b64decode(value, validate=True)) != 112 * 112 * 3
        )
    ):
        raise ValueError("头像格式无效")
    with storage.connect() as db:
        db.execute(
            """INSERT INTO profiles(uuid,avatar) VALUES(%s,%s)
            ON CONFLICT(uuid) DO UPDATE SET avatar=excluded.avatar""",
            (uid, value),
        )


def admin_directory(names):
    with storage.connect() as db:
        for uid, note, rev in db.execute("SELECT uuid,note,revision FROM profiles"):
            if uid in names:
                names[uid].update(note=note, revision=rev)
    return names


def update_note(uid, data, actor):
    note = data.get("note")
    if not isinstance(note, str) or len(note) > 256 or not note.isprintable():
        raise ValueError("备注最多 256 个可见字符")
    rev = data.get("revision")
    if type(rev) is not int or rev < 0:
        raise ValueError("请重新载入备注")
    with storage.connect() as db:
        db.execute(
            "INSERT INTO profiles(uuid) VALUES(%s) ON CONFLICT DO NOTHING", (uid,)
        )
        result = db.execute(
            """UPDATE profiles SET note=%s, revision=revision+1,
            editor=%s,updated_at=%s WHERE uuid=%s AND revision=%s""",
            (note.strip(), actor, int(time.time()), uid, rev),
        )
        if not result.rowcount:
            return None
        db.commit()
        return dict(note=note.strip(), revision=rev + 1)


def workbook(names):
    from io import BytesIO
    from zipfile import ZipFile, ZIP_DEFLATED
    from xml.sax.saxutils import escape
    from base64 import b64encode

    rows = [("名称", "用户名", "备注")]
    for u in sorted(names.values(), key=lambda x: x["username"]):
        rows.append((u["name"], u["username"], u["note"]))

    def cell(col, n, text):
        # Inline text keeps formula-looking values literal even in Excel.
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", text)
        return f'<c r="{col}{n}" t="inlineStr"><is><t xml:space="preserve">{escape(text)}</t></is></c>'

    buf = BytesIO()
    ns = "http://schemas.openxmlformats.org"
    rel = ns + "/officeDocument/2006/relationships"
    main = ns + "/spreadsheetml/2006/main"
    mime = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    with ZipFile(buf, "w", ZIP_DEFLATED) as book:
        book.writestr(
            "[Content_Types].xml",
            f'<Types xmlns="{ns}/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            f'<Override PartName="/xl/workbook.xml" ContentType="{mime}sheet.main+xml"/>'
            f'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="{mime}worksheet+xml"/></Types>',
        )
        for path, kind, target in [
            ("_rels/.rels", "officeDocument", "xl/workbook.xml"),
            ("xl/_rels/workbook.xml.rels", "worksheet", "worksheets/sheet1.xml"),
        ]:
            book.writestr(
                path,
                f'<Relationships xmlns="{ns}/package/2006/relationships">'
                f'<Relationship Id="rId1" Type="{rel}/{kind}" Target="{target}"/></Relationships>',
            )
        book.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns="{main}" xmlns:r="{rel}">'
            '<sheets><sheet name="Cube ID" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        content = "".join(
            f'<row r="{n}">'
            + "".join(cell(c, n, v) for c, v in zip("ABC", row))
            + "</row>"
            for n, row in enumerate(rows, 1)
        )
        book.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{main}">'
            '<cols><col min="1" max="2" width="26" customWidth="1"/>'
            '<col min="3" max="3" width="52" customWidth="1"/></cols>'
            f'<sheetData>{content}</sheetData><autoFilter ref="A1:C{len(rows)}"/></worksheet>',
        )
    return b64encode(buf.getvalue()).decode()
