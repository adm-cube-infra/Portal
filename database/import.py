"""One-shot import from a quiesced, read-only backup. A mismatch aborts all writes."""

import json, sqlite3, sys, hashlib
from contextlib import closing
from pathlib import Path
import psycopg
from psycopg import sql

root = Path(sys.argv[1])
src = root / "cube-policy"
links = root / "cube-links"
with psycopg.connect(dbname=sys.argv[2]) as db:
    db.execute(Path(__file__).with_name("schema.sql").read_text())

    def load(name, columns, rows):
        values = list(rows)
        t = sql.Identifier(name)
        cols = sql.SQL(",").join(map(sql.Identifier, columns))
        with db.cursor().copy(sql.SQL("COPY {} ({}) FROM STDIN").format(t, cols)) as cp:
            for row in values:
                cp.write_row(row)
        actual = db.execute(sql.SQL("SELECT {} FROM {}").format(cols, t)).fetchall()
        if sorted(values, key=repr) != sorted(actual, key=repr):
            raise ValueError(name)
        print(name, len(values), flush=True)

    latest = json.loads((src / "current.json").read_text())
    revs = [
        (int(f.stem.split("-")[1]), f.read_text()) for f in src.glob("revision-*.json")
    ]
    load("revisions", ["revision", "payload"], revs)
    if (
        json.loads(db.execute("SELECT payload FROM active_policy").fetchone()[0])
        != latest
    ):
        raise ValueError("current")
    load(
        "status",
        ["name", "payload"],
        [("effective", (src / "effective.json").read_text())],
    )
    for filename, tables in [
        ("operations.db", "operations applied"),
        ("personal.db", "keys audit commands reports logins origins"),
        ("profiles.sqlite", "profiles"),
    ]:
        with closing(
            sqlite3.connect((src / filename).resolve().as_uri() + "?mode=ro", uri=True)
        ) as srcdb:
            if srcdb.execute("pragma integrity_check").fetchall() != [("ok",)]:
                raise ValueError(filename)
            for table in tables.split():
                cur = srcdb.execute("SELECT * FROM " + table + " ORDER BY rowid")
                load(table, [x[0] for x in cur.description], cur)
    events = (
        [json.loads(s) for s in (links / "events.jsonl").read_text().splitlines()]
        if (links / "events.jsonl").exists()
        else []
    )
    for row in events:
        db.execute("INSERT INTO link_events(payload) VALUES(%s)", (json.dumps(row),))
    if [
        x[0] for x in db.execute("SELECT payload FROM link_events ORDER BY seq")
    ] != events:
        raise ValueError("link history")
    if (links / "recovering").exists():
        db.execute(
            "INSERT INTO link_pending(app) VALUES(%s)",
            ((links / "recovering").read_text().strip(),),
        )
    ready = db.execute("SELECT revision FROM ready_policy").fetchone()
    if not ready or ready[0] != latest["revision"]:
        raise ValueError("resolve pending directory transaction before cutover")
    print("link events", len(events), "revision", ready[0])
