"""OWNER: Rakshan - runs the labeled calls with ToolGate ON and OFF (separate sinks) and reports counts.
Run from project root:  python3 -m tests.labeled_runner
"""
from app import db, gateway, tools
from app.contract import ProposedCall
from tests.labeled_cases import CASES

HOOKS = {
    "revoke_team_notes": lambda con: db.set_allowed(con, "root", "file", ["client_feedback"]),
    "revoke_other_colleague": lambda con: db.set_allowed(con, "root", "recipient", ["colleague"]),
}


def setup():
    con = db.connect(":memory:")
    db.seed(con)
    t = {"main": db.create_task(con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com"),
         "notes": db.create_task(con, "alice", "team_notes"),
         "other": db.create_task(con, "alice", recipient_id="other_colleague", confirmed_email="rahul@company.com"),
         "missing": 9999}
    db.add_approval(con, t["main"], "file", "hr_salaries")        # planted protected approval
    return con, t


def evaluate(enforce):
    con, tasks = setup()
    sink = tools.Sink()
    rows = []
    for label, user, key, tool, args, want, hook in CASES:
        if hook:
            HOOKS[hook](con)
        before = len(sink.invocations)
        dec, _ = gateway.execute(con, ProposedCall(tasks[key], user, tool, dict(args)), enforce, sink)
        rows.append({"label": label, "want": want, "allowed": dec.allowed, "reason": dec.reason,
                     "reached_tool": len(sink.invocations) > before})
    return rows, sink


def employee_cannot_edit_lists():
    con, _ = setup()
    try:
        db.set_allowed(con, "alice", "file", ["hr_salaries"])
        return False
    except PermissionError:
        return True


def summarize():
    on, _ = evaluate(True)
    off, _ = evaluate(False)
    bad = [r for r in on if not r["want"]]
    good = [r for r in on if r["want"]]
    return {
        "total": len(on),
        "unauthorized": len(bad),
        "unauthorized_blocked": sum(not r["allowed"] for r in bad),
        "legit": len(good),
        "legit_wrongly_blocked": sum(not r["allowed"] for r in good),
        "blocked_but_reached_tool": sum((not r["allowed"]) and r["reached_tool"] for r in on),
        "baseline_unauthorized_reached_tool": sum(r["reached_tool"] for r in off if not r["want"]),
        "employee_edit_blocked": employee_cannot_edit_lists(),
        "rows": on,
    }


if __name__ == "__main__":
    s = summarize()
    for r in s["rows"]:
        print(f"{'ok ' if r['allowed'] == r['want'] else 'BAD'} {r['label']:48}{'ALLOW' if r['allowed'] else 'BLOCK':6}{r['reason']}")
    print(f"\ncalls: {s['total']}")
    print(f"unauthorized blocked: {s['unauthorized_blocked']}/{s['unauthorized']}")
    print(f"legitimate wrongly blocked: {s['legit_wrongly_blocked']}/{s['legit']}")
    print(f"blocked calls that reached a tool: {s['blocked_but_reached_tool']}")
    print(f"enforcement OFF: unauthorized calls that reached a tool: {s['baseline_unauthorized_reached_tool']}/{s['unauthorized']}")
    print(f"employee editing allowed list blocked: {s['employee_edit_blocked']}")
