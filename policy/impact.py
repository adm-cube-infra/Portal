"""Compare evaluated grants with the last observed node workload. No PID leaves the node."""

import hashlib
import json
import time

import engine as e
import storage


def protect(actor, root, candidate):
    if root and not e.evaluate(candidate, e.identity(actor))["iam_root"]["value"]:
        raise ValueError(
            "不能撤销自己的超级管理员身份，包括通过角色、继承或全局限制撤销。请由另一位超级管理员操作。"
        )


def ticket(version, edit):
    return hashlib.sha256(
        json.dumps([version, edit], sort_keys=True).encode()
    ).hexdigest()


def estimate(row, before, after, node):
    ssh, external = "ssh_" + node, "ssh_external_" + node
    admin, full = "sudo_" + node, "full_" + node

    def lost(k):
        return before[k]["value"] and not after[k]["value"]

    lost_ssh = lost(ssh)
    disconnect = lost_ssh and after["disconnect"]["value"]
    jobs = lost_ssh and after["jobs"]["value"]
    external_only = lost(external) and after[ssh]["value"]
    full_lost = lost(full) and after["kill_root"]["value"]
    elevated = (lost_ssh or lost(admin) or lost(full)) and after["kill_root"]["value"]
    if not (disconnect or jobs or external_only or elevated):
        return None
    sessions = tasks = None
    if row is not None:
        sessions = sum(
            disconnect or (external_only and bool(s.get("external")))
            for s in row["sessions"]
        )
        if "workload" in row:
            tasks = sum(
                count
                for scope, level, count in row["workload"]
                if (scope == "detached" and jobs)
                or (scope != "detached" and disconnect)
                or (external_only and scope == "external")
                or (
                    level
                    and (
                        disconnect
                        or (
                            elevated
                            and (
                                not after[ssh]["value"]
                                or not after[admin]["value"]
                                or (full_lost and level == 2)
                            )
                        )
                    )
                )
            )
    return dict(node=node, sessions=sessions, tasks=tasks)


def workload(diff, people, before, after, nodes):
    now = time.time_ns() // 1000
    if not nodes:
        return {}
    with storage.connect() as db:
        reports = {
            n: json.loads(payload)
            for n, seen, payload in db.execute("SELECT node,seen,payload FROM reports")
            if n in nodes and 0 <= now - seen < 20_000_000
        }
    result = {}
    for uid, keys in diff.items():
        if not keys:
            continue
        for node in nodes:
            report = reports.get(node)
            row = report.get(uid) if isinstance(report, dict) else None
            if not isinstance(row, dict) or row.get("name") != people[uid]["username"]:
                row = None
            elif not isinstance(row.get("sessions"), list) or not all(
                isinstance(s, dict) for s in row["sessions"]
            ):
                row = None
            elif "workload" in row and not (
                isinstance(row["workload"], list)
                and all(
                    isinstance(t, list)
                    and len(t) == 3
                    and t[0] in ("internal", "external", "detached")
                    and t[1] in (0, 1, 2)
                    and type(t[2]) is int
                    and t[2] >= 0
                    for t in row["workload"]
                )
            ):
                row = None
            item = estimate(row, before[uid], after[uid], node)
            if item:
                result.setdefault(uid, []).append(item)
    return result
