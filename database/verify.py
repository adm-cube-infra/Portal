"""Run against a restored, disposable database as cube-policy."""

import sys, os, json, concurrent.futures
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "policy"))
import engine as e, lifecycle as life, operations as ops, storage, rollout

assert os.environ["CUBE_PORTAL_DSN"].startswith("dbname=rehearsal_")
c = e.read()
assert not ops.records(True)
assert ops.records() and rollout.watermark() <= c["revision"]
assert rollout.snapshot(c["revision"])["operation"] == c["operation"]


def update(n):
    return life.update_note(
        "migration-probe", {"note": str(n), "revision": 0}, "fixture"
    )


with concurrent.futures.ThreadPoolExecutor(8) as pool:
    assert sum(bool(r) for r in pool.map(update, range(24))) == 1
assert life.admin_directory({"migration-probe": {}})["migration-probe"]["revision"] == 1
with storage.Lock(1):
    with storage.connect() as db:
        assert not db.execute("select pg_try_advisory_xact_lock(71932,1)").fetchone()[0]
    c["revision"] += 1
    c.pop("account_event", None)
    c["operation"] = ops.begin("policy", "fixture", "", c["revision"])
    ops.publish(c)
    try:
        ops.publish(c)
    except RuntimeError:
        pass
    else:
        raise AssertionError()
    assert storage.scalar("SELECT revision FROM ready_policy") == c["revision"]
    ops.confirm(c["revision"], [], [])
    assert rollout.watermark() == c["revision"]
print("PG concurrency, immutable version, publication and receipt checks passed")
