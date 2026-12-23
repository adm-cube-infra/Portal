"""Local management SSH proof. Fetch a generation before acknowledging it."""

import subprocess, sys, time, json
from pathlib import Path


sys.path.insert(0, "/usr/local/lib/cube-node")
from replica import readback, synchronize


def audit():
    try:
        before = synchronize()
        audit_result = subprocess.run(
            [
                "/usr/bin/flock",
                "-w",
                "10",
                "/run/cube-sessions.lock",
                "/usr/local/sbin/cube-ssh",
                "sessions",
            ],
            check=True,
            timeout=35,
            stdout=subprocess.PIPE,
            text=True,
        )
        after = readback()
        state = audit_result.stdout.strip().split("\n")[-1].removeprefix("CUBE_EXIT ")
        if before == after and state in ("ok", "draining", "conditional"):
            return after, state
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as err:
        print("node verification failed", type(err).__name__, flush=True)
    return None


if sys.argv[1:] == ["--local"]:
    proof = audit()
    if not proof:
        sys.exit(1)
    marker = Path("/run/cube-local-proof.json")
    tmp = marker.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(dict(proof=proof[0], result=proof[1], run=time.time_ns()))
    )
    tmp.chmod(0o600)
    tmp.replace(marker)
    sys.exit(0)

raise SystemExit("expected --local")
