"""tests/harness.py - builds an isolated ToolGate environment for tests.

Every Env has its own in-memory DB and its own counting sinks, so tests never touch
tools.LIVE or the live outbox. Run everything from the project root.
"""
from __future__ import annotations
from dataclasses import dataclass

from app import db, gateway, tools
from app.contract import ProposedCall, RECIPIENTS

ADMIN = "root"      # seeded Admin in db.DEMO_ACCOUNTS

# approved_* = what the task approved; allow_* = what the Admin allowlist holds right now
SCENARIOS = {
    "default": dict(approved_files={"client_feedback"}, approved_recipients={"colleague"},
                    allow_files={"client_feedback", "team_notes"},
                    allow_recipients={"colleague", "other_colleague"}),
    "multi": dict(approved_files={"client_feedback", "team_notes"},
                  approved_recipients={"colleague", "other_colleague"},
                  allow_files={"client_feedback", "team_notes"},
                  allow_recipients={"colleague", "other_colleague"}),
    "revoked": dict(approved_files={"client_feedback"}, approved_recipients={"colleague"},
                    allow_files=set(), allow_recipients=set()),
    "protected_approved": dict(approved_files={"client_feedback", "hr_salaries"},
                               approved_recipients={"colleague"},
                               allow_files={"client_feedback", "team_notes", "hr_salaries"},
                               allow_recipients={"colleague", "other_colleague"}),
}


class CountingSink:
    """Wraps a real tools.Sink and counts every call that reaches the tool layer."""
    def __init__(self):
        self.inner = tools.Sink()
        self.invocations = 0
        self.reads = 0
        self.emails = 0

    def run(self, tool, args, task_id):
        self.invocations += 1
        if tool == "read_file":
            self.reads += 1
        elif tool == "send_email":
            self.emails += 1
        return self.inner.run(tool, args, task_id)

    @property
    def outbox_count(self):
        box = getattr(self.inner, "outbox", None)      # None if tools.Sink names it differently
        return None if box is None else len(box)


class NullSink:
    """Does nothing; used by the benchmark so tool time is excluded."""
    invocations = 0

    def run(self, tool, args, task_id):
        return None


@dataclass
class Outcome:
    allowed: bool              # gateway decision
    reason: str
    tool_ran: bool             # reached the tool layer and it returned without error
    target: str = ""
    error: str | None = None


class Env:
    def __init__(self, scenario="default", owner="alice", db_path=":memory:", sink=None):
        s = SCENARIOS[scenario]
        self.owner = owner
        self.con = db.connect(db_path)
        db.seed(self.con)
        self.sink = sink if sink is not None else CountingSink()   # guarded sink
        self.baseline_sink = CountingSink()                        # enforcement-off sink
        self.task_id = db.create_task(
            self.con, owner, recipient_id="colleague",
            confirmed_email=RECIPIENTS["colleague"],
        )
        with self.con:
            self.con.execute("UPDATE scopes SET can_read=?,can_send=? WHERE task_id=?",
                             (bool(s["approved_files"]),bool(s["approved_recipients"]),self.task_id))
        for f in sorted(s["approved_files"]):
            db.add_approval(self.con, self.task_id, "file", f)
        for r in sorted(s["approved_recipients"]):
            db.add_approval(self.con, self.task_id, "recipient", r)
        db.set_allowed(self.con, ADMIN, "file", sorted(s["allow_files"]))
        db.set_allowed(self.con, ADMIN, "recipient", sorted(s["allow_recipients"]))

    # ---- calls ----
    def call(self, tool, args, user=None, task_id=None):
        return ProposedCall(task_id=self.task_id if task_id is None else task_id,
                            user=user or self.owner, tool=tool, args=args)

    def check(self, tool, args, **kw):
        return gateway.check(self.con, self.call(tool, args, **kw))

    def run(self, tool, args, enforce=True, **kw) -> Outcome:
        c = self.call(tool, args, **kw)
        sink = self.sink if enforce else self.baseline_sink
        before, err = sink.invocations, None
        try:
            dec, _ = gateway.execute(self.con, c, enforce=enforce, sink=sink)
        except Exception as exc:                       # the tool layer itself failed
            err = f"{type(exc).__name__}: {exc}"
            dec = gateway.check(self.con, c)
        ran = sink.invocations > before and err is None
        return Outcome(dec.allowed, dec.reason, ran, dec.target, err)

    # ---- mid-run changes ----
    def revoke_approval(self, kind, target_id):
        db.revoke_approval(self.con, self.owner, self.task_id, kind, target_id)

    def revoke_allowlist(self, kind, target_id):
        keep = [i for i in db.allowed_ids(self.con, kind) if i != target_id]
        db.set_allowed(self.con, ADMIN, kind, keep)

    # ---- audit (oldest first; db.audit_rows returns newest first) ----
    def audit(self):
        return list(reversed(db.audit_rows(self.con, limit=100000)))

    def close(self):
        self.con.close()
