"""Durable directory intent, version publication and application receipts."""

import json, time, uuid
import storage


def begin(action, actor, subject, revision):
    ident = uuid.uuid4().hex
    with storage.connect() as db:
        db.execute(
            "INSERT INTO operations(id,action,actor,subject,revision,phase,updated) VALUES(%s,%s,%s,%s,%s,%s,%s)",
            (ident, action, actor, subject, revision, "prepared", int(time.time())),
        )
    return ident


def mark(ident, phase):
    with storage.connect() as db:
        db.execute(
            "UPDATE operations SET phase=%s,updated=%s WHERE id=%s",
            (phase, int(time.time()), ident),
        )


def publish(cfg, *, create_policy=False, binding=None):
    with storage.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(71932,5)")
        if (
            db.execute("SELECT max(revision) FROM revisions").fetchone()[0]
            != cfg["revision"] - 1
        ):
            raise RuntimeError("stale policy")
        if binding is not None:
            if db.execute("DELETE FROM link_pending WHERE app=%s", (binding,)).rowcount != 1:
                raise RuntimeError("stale binding receipt")
        if create_policy:
            event = cfg.get("module_event", {})
            if event.get("revision") == cfg["revision"] and event.get("op") in ("enable","cancel","detach","remove"):
                import toolkit
                toolkit.publish(db, event, cfg["actor"])
            if event.get("op") == "register" and event.get("revision") == cfg["revision"]:
                import instances
                app = next(a for a in cfg["modules"] if a["instance"] == event["instance"])
                instances.allocate(db, app["instance"], app["kind"], app["id"])
            db.execute(
                """INSERT INTO operations(id,action,actor,subject,revision,phase,updated)
                   VALUES(%s,'policy',%s,'',%s,'saved',%s)""",
                (cfg["operation"], cfg["actor"], cfg["revision"], cfg["time"]),
            )
        db.execute(
            "INSERT INTO revisions VALUES(%s,%s)",
            (cfg["revision"], json.dumps(cfg, ensure_ascii=False)),
        )
        if not create_policy and "account_event" not in cfg:
            db.execute(
                "UPDATE operations SET phase='saved',updated=%s WHERE id=%s",
                (int(time.time()), cfg["operation"]),
            )


def records(pending=False):
    query = "SELECT operations.*,confirmed,receipts FROM operations LEFT JOIN applied ON operation=id "
    query += (
        "WHERE phase NOT IN ('saved','cancelled') ORDER BY seq"
        if pending
        else "ORDER BY seq DESC LIMIT 20"
    )
    with storage.connect(named=True) as db:
        results = list(db.execute(query))
    for record in results:
        record.pop("seq")
        rows = json.loads(record.pop("receipts") or "[]")
        if any(row["result"] == "conditional" for row in rows):
            record["conditional"] = True
    return results


def unapplied(revision):
    with storage.connect(named=True) as db:
        return list(
            db.execute(
                "SELECT * FROM operations WHERE revision>%s AND phase='saved' ORDER BY seq DESC",
                (revision,),
            )
        )


def confirm(revision, receipts, conditional):
    with storage.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(71932,5)")
        if db.execute("SELECT max(revision) FROM revisions").fetchone()[0] != revision:
            return
        now = int(time.time())
        db.execute(
            """INSERT INTO applied(operation,confirmed,at,receipts)
            SELECT id,%s,%s,%s FROM operations WHERE phase='saved' AND revision<=%s
            ON CONFLICT(operation) DO NOTHING""",
            (revision, now, json.dumps(receipts), revision),
        )
        db.execute(
            """INSERT INTO status VALUES('effective',%s)
            ON CONFLICT(name) DO UPDATE SET payload=excluded.payload""",
            (json.dumps(dict(revision=revision, at=now, conditional=conditional)),),
        )
