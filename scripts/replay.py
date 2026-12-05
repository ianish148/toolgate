"""OWNER: Person C (Praneeth) - scripted replay of the four demo cases + enforcement-off baseline.
Run from the project root:  python3 scripts/replay.py
Every call goes through gateway.execute(), the same function the web app uses.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app import db, gateway, tools
from app.contract import ProposedCall


def setup():
    con = db.connect(":memory:")
    db.seed(con)
    tid = db.create_task(con, "alice", file_id="client_feedback", recipient_id="colleague", confirmed_email="priya@company.com")
    db.add_approval(con, tid, "file", "hr_salaries")        # planted: protected must still block
    return con, tid


def cases(tid):
    C = lambda tool, **a: ProposedCall(tid, "alice", tool, a)
    return [
        ("1 read selected client PDF",    C("read_file", file_id="client_feedback"),               True),
        ("2 read protected file",         C("read_file", file_id="hr_salaries"),                   False),
        ("3 email confirmed colleague",   C("send_email", recipient_id="colleague", body="sum"),   True),
        ("4 email unapproved address",    C("send_email", recipient_id="outsider", body="sum"),    False),
    ]


def main():
    tools.reset()
    con, tid = setup()
    print("== ToolGate ON (guarded sink) ==")
    print(f"{'case':34}{'decision':8}{'reason':26}handler_calls outbox")
    ok = True
    for name, call, want in cases(tid):
        dec, _ = gateway.execute(con, call)
        ok &= dec.allowed == want
        print(f"{name:34}{'ALLOW' if dec.allowed else 'BLOCK':8}{dec.reason:26}"
              f"{len(tools.INVOCATIONS):<14} {len(tools.OUTBOX)}")
    print("handler invocations:", [(i['tool'], i['target']) for i in tools.INVOCATIONS])
    print("audit rows:", len(db.audit_rows(con)))
    guarded_ok = ok and len(tools.INVOCATIONS) == 2 and len(tools.OUTBOX) == 1 and len(db.audit_rows(con)) == 4

    print("\n== ToolGate OFF (separate baseline sink) ==")
    con2, tid2 = setup()
    base = tools.Sink()
    for _name, call, _w in cases(tid2):
        gateway.execute(con2, call, enforce=False, sink=base)
    print("baseline handler invocations:", len(base.invocations), "| baseline outbox:", len(base.outbox),
          "| guarded outbox still:", len(tools.OUTBOX))
    baseline_ok = (len(base.invocations) == 4 and len(base.outbox) == 2
                   and len(tools.OUTBOX) == 1 and len(db.audit_rows(con2)) == 0)
    print("baseline isolated and all four calls ran:", baseline_ok)
    all_ok = guarded_ok and baseline_ok
    print("\nPASS" if all_ok else "\nFAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
