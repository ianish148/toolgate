"""Measure allowed and blocked calls on a file-backed SQLite database."""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app import db, gateway
from app.contract import ProposedCall


def measure(con, call, samples=2000):
    checks, writes = [], []
    for _ in range(samples):
        start = time.perf_counter()
        decision = gateway.check(con, call)
        checked = time.perf_counter()
        db.log_audit(con, call.task_id, decision.tool, decision.target,
                     decision.allowed, decision.reason, call.user)
        checks.append((checked - start) * 1000)
        writes.append((time.perf_counter() - start) * 1000)
    print(f"{decision.reason} (n={samples}): p95 check {gateway.p95(checks):.3f} ms, "
          f"check + audit {gateway.p95(writes):.3f} ms (target < 50 ms)")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        con = db.connect(Path(directory) / "benchmark.db")
        db.seed(con)
        tid = db.create_task(con, "alice", "client_feedback")
        for file_id in ("client_feedback", "hr_salaries"):
            measure(con, ProposedCall(tid, "alice", "read_file", {"file_id": file_id}))
        con.close()
