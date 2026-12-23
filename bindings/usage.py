"""Runs with the Usage web service's database credentials."""

import json, sys
from adm_accounting import auth
from adm_accounting.cube import ISSUER, connect


def perform(d, cur):
    uid = d["uid"]
    op = d["op"]
    cur.execute("""SELECT name,issuer,subject,enabled,generation,role FROM portal_account
                ORDER BY name FOR UPDATE""")
    accounts = cur.fetchall()
    target = next((x[0] for x in accounts if x[1] == ISSUER and x[2] == uid), None)
    if d["app"] == "usage":
        rows = []
        for name, issuer, sub, enabled, version, role in accounts:
            if name == "admin" or role != "user":
                continue
            if issuer == ISSUER and sub == uid:
                state = "bound"
            elif issuer == "cube:held":
                state = "frozen"
            elif not issuer and enabled:
                state = "free"
            else:
                continue
            rows.append(dict(id=name, label=name, state=state, version=version))
        if op == "list":
            return dict(rows=rows)
        name = d["id"]
        if d["expected"] not in rows or (op == "bind" and target):
            return dict(error="台账身份已变更")
        cur.execute("SELECT count(*) FROM portal_session WHERE account=%s", (name,))
        sessions = cur.fetchone()[0]
        cur.execute(
            "SELECT node_id,identity_id FROM portal_grant WHERE account=%s ORDER BY node_id,identity_id FOR UPDATE",
            (name,),
        )
        grants = cur.fetchall()
        plan = [
            f"清理 {sessions} 个台账会话",
            f"{'保留' if op == 'bind' else '移除'} {len(grants)} 项记录查询授权。保留采集数据和历史归属。",
        ]
        if name.startswith("oidc:") and op != "bind":
            plan.append("将分配新的独立登录名。")
        if d["preview"]:
            return dict(plan=plan)
        if plan != d.get("plan"):
            return dict(error="会话或授权已变化，请重新预览")
        issuer = {"bind": ISSUER, "freeze": "cube:held", "restore": None}[op]
        hashed = auth.PASSWORDS.hash(d["password"]) if op == "restore" else "!"
        login = name
        if name.startswith("oidc:") and op != "bind":
            import secrets

            login = "usage-" + secrets.token_hex(6)
        cur.execute("DELETE FROM portal_session WHERE account=%s", (name,))
        # A newly independent identity must not inherit access to Cube records.
        if op != "bind":
            cur.execute("DELETE FROM portal_grant WHERE account=%s", (name,))
        cur.execute(
            """UPDATE portal_account SET name=%s,issuer=%s,subject=%s,display_name=%s,
                    password_hash=%s,enabled=%s,generation=generation+1 WHERE name=%s""",
            (
                login,
                issuer,
                uid if op == "bind" else None,
                d["name"] if op == "bind" else None,
                hashed,
                int(op != "freeze"),
                name,
            ),
        )
        return dict(ok=True, login=login)
    node = d["app"].split("-")[1]
    if not target:
        return dict(error="请先关联 Usage 账号，或使用 Cube ID 首次登录 Usage")
    cur.execute(
        """SELECT i.id,i.uid,i.name,i.state,i.first_us,i.last_us,o.subject,g.account
        FROM node_identity i LEFT JOIN identity_owner o ON o.node_id=i.node_id AND o.identity_id=i.id
        LEFT JOIN portal_grant g ON g.node_id=i.node_id AND g.identity_id=i.id AND g.account=%s
        WHERE i.node_id=%s ORDER BY i.uid,i.id""",
        (target, node),
    )
    rows = []
    for key, number, name, status, first, last, owner, grant in cur.fetchall():
        if owner and owner != uid:
            continue
        state = "record" if owner and grant else "past" if owner else "free"
        rows.append(
            dict(
                id=key,
                label=f"{name} · UID {number} · {status} · {key}",
                state=state,
                first=int(first or 0) // 1000000,
                last=int(last or 0) // 1000000,
            )
        )
    if op == "list":
        return dict(rows=rows)
    row = d["expected"]
    if not any(dict(x, last=None) == dict(row, last=None) for x in rows):
        return dict(error="记录已更新")
    plan = [
        f"台账账户 {target}",
        "仅停止此记录的查询共享，保留历史归属。"
        if op == "release"
        else "关联整条历史记录并开放查询。停止共享后仍会保留历史归属。",
    ]
    if d["preview"]:
        return dict(plan=plan)
    if plan != d.get("plan"):
        return dict(error="台账账户已变化，请重新预览")
    if op == "bind":
        if row["state"] == "free":
            cur.execute(
                "INSERT INTO identity_owner(node_id,identity_id,subject) VALUES(%s,%s,%s)",
                (node, d["id"], uid),
            )
        cur.execute(
            "INSERT IGNORE INTO portal_grant(node_id,account,identity_id) VALUES(%s,%s,%s)",
            (node, target, d["id"]),
        )
    elif op == "release":
        cur.execute(
            "DELETE FROM portal_grant WHERE node_id=%s AND account=%s AND identity_id=%s",
            (node, target, d["id"]),
        )
    else:
        return dict(error="无效操作")
    return dict(ok=True)


with connect("portal") as db, db.cursor() as cur:
    result = perform(json.load(sys.stdin), cur)
    if result.get("ok"):
        db.commit()
    else:
        db.rollback()
    print(json.dumps(result))
