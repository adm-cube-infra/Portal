"""Process confirmed email changes. Never touch WARP or a shared identity."""

import json, os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import storage, requests


def clean(call, idp, address):
    users = []
    for i in range(1, 101):
        batch = call(f"users?per_page=50&page={i}")
        if not batch:
            break
        users.extend(batch)
    else:
        raise RuntimeError("pagination")
    rows = [u for u in users if u.get("email", "").lower() == address.lower()]
    if not rows:
        return "done"
    if len(rows) != 1:
        return "review"
    u = rows[0]
    if u["gateway_seat"] or any(
        v["id"] != u["id"] and v["seat_uid"] == u["seat_uid"] for v in users
    ):
        return "review"
    root = "users/" + u["id"]
    identity = call(root + "/last_seen_identity")
    if (
        identity.get("idp", {}).get("id") != idp
        or identity.get("user_uuid") != u["id"]
        or identity.get("email") != address
        or identity.get("is_warp")
        or identity.get("is_gateway")
    ):
        return "review"
    if call(root + "/active_sessions"):
        call(
            "organizations/revoke_user",
            "POST",
            dict(
                email=address,
                user_uid=u["id"],
                devices=False,
                warp_session_reauth=False,
            ),
        )

    if u["access_seat"]:
        call(
            "seats",
            "PATCH",
            [dict(seat_uid=u["seat_uid"], access_seat=False, gateway_seat=False)],
        )
        return "retry"
    return "retry" if call(root + "/active_sessions") else "done"


def main():
    cfg = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "access").read_text())

    def call(path, method="GET", data=None):
        r = requests.request(
            method,
            "https://api.cloudflare.com/client/v4/accounts/"
            + cfg["account"]
            + "/access/"
            + path,
            headers={"Authorization": "Bearer " + cfg["token"]},
            json=data,
            timeout=12,
            allow_redirects=False,
        )
        if not r.ok or not r.json()["success"]:
            raise RuntimeError(r.status_code)
        return r.json()["result"]

    with storage.connect() as db:
        row = db.execute(
            """SELECT a.operation,a.previous FROM access_cleanup a JOIN operations o ON a.operation=o.id WHERE o.phase='saved' AND a.status IN ('pending','retry') AND a.retry<=now() ORDER BY a.retry LIMIT 1 FOR UPDATE OF a SKIP LOCKED"""
        ).fetchone()
        if not row:
            return
        op, previous = row
        try:
            status = clean(call, cfg["idp"], previous) if previous else "done"
        except Exception as exc:
            print(
                "Access synchronization retry",
                type(exc).__name__,
                getattr(exc, "response", None),
                flush=True,
            )
            status = "retry"
        db.execute(
            """UPDATE access_cleanup SET attempts=attempts+1,status=%s,retry=now()+least(300,5*(attempts+1))*interval '1 second' WHERE operation=%s""",
            (status, op),
        )
        print("Access cleanup", op, status, flush=True)


if __name__ == "__main__":
    main()
