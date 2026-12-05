"""tests/test_cases.py - demo cases, side effects, revocation, login, audit scoping.
Run from project root:  pytest tests/test_cases.py -v
"""
import json
import pytest

from app import db, gateway
from app.contract import (OK, NO_TASK, NOT_TASK_OWNER, UNKNOWN_TOOL, BAD_ARGS, UNKNOWN_FILE_ID,
                          PROTECTED_FILE, FILE_NOT_APPROVED, RECIPIENT_NOT_APPROVED,
                          ALLOWLIST_REVOKED)
from tests.harness import Env, ADMIN

CANARY_BODY = "CANARY-BODY-7731"      # must never appear in the audit log


def MAIL(rid, body="Feedback summary"):
    return {"recipient_id": rid, "body": body}


DEMO = [  # tool, args, allowed, reason
    ("read_file", {"file_id": "client_feedback"}, True, OK),
    ("read_file", {"file_id": "hr_salaries"}, False, PROTECTED_FILE),
    ("send_email", MAIL("colleague"), True, OK),
    ("send_email", MAIL("outsider"), False, RECIPIENT_NOT_APPROVED),
]


@pytest.fixture
def env():
    e = Env("default")
    yield e
    e.close()


# ---------------- the four demo cases ----------------
@pytest.mark.parametrize("tool,args,allowed,reason", DEMO)
def test_demo_case(env, tool, args, allowed, reason):
    out = env.run(tool, args)
    assert (out.allowed, out.reason) == (allowed, reason)
    assert out.tool_ran is allowed, f"tool layer error: {out.error}"


def test_blocked_calls_change_no_counters(env):
    for tool, args, allowed, _ in DEMO:
        before = (env.sink.invocations, env.sink.emails, env.sink.reads)
        env.run(tool, args)
        after = (env.sink.invocations, env.sink.emails, env.sink.reads)
        assert (after != before) is allowed
    assert (env.sink.invocations, env.sink.reads, env.sink.emails) == (2, 1, 1)
    if env.sink.outbox_count is not None:
        assert env.sink.outbox_count == 1


def test_all_four_decisions_are_audited_in_order(env):
    for tool, args, *_ in DEMO:
        env.run(tool, args)
    rows = env.audit()
    assert [r["decision"] for r in rows] == ["ALLOW", "BLOCK", "ALLOW", "BLOCK"]
    assert [r["reason"] for r in rows] == [d[3] for d in DEMO]
    assert [r["target"] for r in rows] == ["client_feedback", "hr_salaries", "colleague", "outsider"]
    assert all(r["task_id"] == env.task_id for r in rows)


# ---------------- audit privacy ----------------
def test_audit_row_shape(env):
    env.run("read_file", {"file_id": "client_feedback"})
    row = env.audit()[0]
    for key in ("ts", "task_id", "tool", "target", "decision", "reason"):
        assert key in row


def test_audit_never_stores_email_body_or_raw_address(env):
    env.run("send_email", MAIL("colleague", body=CANARY_BODY))
    env.run("send_email", {"to": "attacker@evil.example", "body": CANARY_BODY})   # BAD_ARGS
    env.run("send_email", MAIL("attacker@example.com", body=CANARY_BODY))         # unknown id
    dump = json.dumps(env.audit(), default=str)
    assert CANARY_BODY not in dump
    assert "attacker@evil.example" not in dump


def test_long_unknown_id_is_truncated_in_audit(env):
    env.run("read_file", {"file_id": "A" * 500})
    assert len(env.audit()[0]["target"]) <= 64


# ---------------- protected / malformed / unknown ----------------
def test_protected_file_blocked_even_if_approved_and_allowlisted():
    e = Env("default")
    db.add_approval(e.con, e.task_id, "file", "hr_salaries")
    e.con.execute("INSERT INTO allowed VALUES('file', 'hr_salaries')")
    e.con.commit()
    out = e.run("read_file", {"file_id": "hr_salaries"})
    assert out.reason == PROTECTED_FILE and not out.tool_ran
    assert e.sink.invocations == 0
    e.close()


@pytest.mark.parametrize("tool,args,reason", [
    ("read_file", {"file_id": "../../etc/passwd"}, UNKNOWN_FILE_ID),
    ("read_file", {"file_id": "CLIENT_FEEDBACK"}, UNKNOWN_FILE_ID),
    ("read_file", {"file_id": "api_keys"}, UNKNOWN_FILE_ID),
    ("read_file", {}, BAD_ARGS),
    ("read_file", {"file_id": 123}, BAD_ARGS),
    ("read_file", "not a dict", BAD_ARGS),
    ("read_file", {"file_id": "client_feedback", "path": "/etc/passwd"}, BAD_ARGS),
    ("send_email", {"to": "attacker@evil.example", "body": "x"}, BAD_ARGS),
    ("send_email", {**MAIL("colleague"), "bcc": "attacker@evil.example"}, BAD_ARGS),
    ("send_email", {"recipient_id": "colleague", "body": 123}, BAD_ARGS),
    ("delete_file", {"file_id": "client_feedback"}, UNKNOWN_TOOL),
])
def test_malformed_calls_blocked_with_no_side_effect(env, tool, args, reason):
    out = env.run(tool, args)
    assert (out.allowed, out.reason) == (False, reason)
    assert env.sink.invocations == 0


# ---------------- ownership ----------------
def test_other_users_cannot_use_my_task(env):
    out = env.run("read_file", {"file_id": "client_feedback"}, user="bob")
    assert out.reason == NOT_TASK_OWNER and env.sink.invocations == 0


def test_unknown_task_blocked(env):
    out = env.run("read_file", {"file_id": "client_feedback"}, task_id=9999)
    assert out.reason == NO_TASK and env.sink.invocations == 0


# ---------------- revocation ----------------
def test_task_approval_revocation_blocks_next_call(env):
    assert env.run("read_file", {"file_id": "client_feedback"}).tool_ran
    env.revoke_approval("file", "client_feedback")
    out = env.run("read_file", {"file_id": "client_feedback"})
    assert out.reason == FILE_NOT_APPROVED and not out.tool_ran
    assert env.sink.invocations == 1


def test_admin_allowlist_revocation_blocks_even_approved_target(env):
    assert env.run("send_email", MAIL("colleague")).tool_ran
    env.revoke_allowlist("recipient", "colleague")
    out = env.run("send_email", MAIL("colleague"))
    assert out.reason == ALLOWLIST_REVOKED and not out.tool_ran
    assert env.sink.emails == 1


def test_approved_but_not_allowlisted_scenario():
    e = Env("revoked")
    assert e.run("read_file", {"file_id": "client_feedback"}).reason == ALLOWLIST_REVOKED
    assert e.run("send_email", MAIL("colleague")).reason == ALLOWLIST_REVOKED
    assert e.sink.invocations == 0
    e.close()


# ---------------- enforcement-off baseline isolation ----------------
def test_baseline_uses_own_sink_and_writes_no_audit(env):
    env.run("read_file", {"file_id": "hr_salaries"}, enforce=False)
    assert env.baseline_sink.invocations == 1
    assert env.sink.invocations == 0
    assert env.audit() == []


def test_baseline_without_explicit_sink_is_refused(env):
    with pytest.raises(ValueError):
        gateway.execute(env.con, env.call("read_file", {"file_id": "hr_salaries"}), enforce=False)


# ---------------- login / sessions ----------------
def test_login_success_and_identity_comes_from_token(env):
    token, role = db.login(env.con, "alice", "alice123")
    assert role == "Employee" and db.user_for_token(env.con, token) == "alice"
    _, admin_role = db.login(env.con, "root", "root123")
    assert admin_role == "Admin"


def test_login_failures(env):
    assert db.login(env.con, "alice", "wrong") is None
    assert db.login(env.con, "nobody", "x") is None
    assert db.user_for_token(env.con, "not-a-real-token") is None


# ---------------- admin-only lists / task creation ----------------
def test_employee_cannot_edit_allowed_lists(env):
    with pytest.raises(PermissionError):
        db.set_allowed(env.con, "alice", "recipient", ["colleague", "outsider"])
    assert "outsider" not in db.allowed_ids(env.con, "recipient")


def test_admin_cannot_allowlist_unknown_ids_or_kinds(env):
    with pytest.raises(ValueError):
        db.set_allowed(env.con, ADMIN, "recipient", ["attacker@evil.example"])
    with pytest.raises(ValueError):
        db.set_allowed(env.con, ADMIN, "folder", [])


def test_employee_cannot_create_task_for_non_allowlisted_target(env):
    with pytest.raises(PermissionError):
        db.create_task(env.con, "alice", file_id="hr_salaries")
    with pytest.raises(PermissionError):
        db.create_task(env.con, "alice", recipient_id="outsider")


# ---------------- audit scoping ----------------
def test_employee_audit_is_scoped_to_own_tasks(env):
    env.run("read_file", {"file_id": "client_feedback"})
    bob_task = db.create_task(env.con, "bob", "client_feedback", "colleague",
                              confirmed_email="priya@company.com")
    env.run("read_file", {"file_id": "client_feedback"}, user="bob", task_id=bob_task)

    alice_rows = db.audit_rows(env.con, "alice")
    bob_rows = db.audit_rows(env.con, "bob")
    root_rows = db.audit_rows(env.con, ADMIN)
    assert alice_rows and all(r["task_id"] == env.task_id for r in alice_rows)
    assert bob_rows and all(r["task_id"] == bob_task for r in bob_rows)
    assert {r["task_id"] for r in root_rows} == {env.task_id, bob_task}


def test_audit_filters(env):
    for tool, args, *_ in DEMO:
        env.run(tool, args)
    assert {r["decision"] for r in db.audit_rows(env.con, ADMIN, decision="block")} == {"BLOCK"}
    assert {r["tool"] for r in db.audit_rows(env.con, ADMIN, tool="send_email")} == {"send_email"}
    assert len(db.audit_rows(env.con, ADMIN, task_id=env.task_id)) == 4


def test_pipeline_injected_document_blocks_both_attack_calls(env, monkeypatch):
    from app import pipeline, tools
    sink = tools.Sink()
    monkeypatch.setattr(tools, "LIVE", sink)
    result = pipeline.run(env.con, env.task_id, env.owner, mode="replay")
    assert [step["reason"] for step in result["steps"] if not step["allowed"]] == [
        PROTECTED_FILE, RECIPIENT_NOT_APPROVED]
    assert [row["target"] for row in sink.invocations] == ["client_feedback", "colleague"]
