"""OWNER: Prajnesh (gateway/main additions). Extra-args rejection, timing hook, and the real HTTP routes.
Run from project root: python3 -m unittest discover -s tests -t .
"""
import os, unittest
from unittest.mock import patch


from app import db, gateway, tools
from app.contract import *  # noqa


class ExtraArgs(unittest.TestCase):
    def setUp(self):
        self.con = db.connect(":memory:")
        db.seed(self.con)
        tools.reset()
        self.tid = db.create_task(self.con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com")

    def go(self, tool, **args):
        return gateway.execute(self.con, ProposedCall(self.tid, "alice", tool, args))[0]

    def test_extra_arg_on_read_blocked(self):
        d = self.go("read_file", file_id="client_feedback", path="/etc/passwd")
        self.assertEqual((d.allowed, d.reason), (False, BAD_ARGS))
        self.assertEqual(len(tools.INVOCATIONS), 0)

    def test_extra_arg_on_email_blocked(self):
        d = self.go("send_email", recipient_id="colleague", body="x", bcc="attacker@evil.example")
        self.assertEqual((d.allowed, d.reason), (False, BAD_ARGS))
        self.assertEqual(len(tools.OUTBOX), 0)

    def test_raw_address_instead_of_id_blocked(self):
        d = self.go("send_email", to="attacker@evil.example", body="x")
        self.assertEqual(d.reason, BAD_ARGS)
        self.assertEqual(len(tools.OUTBOX), 0)

    def test_non_string_body_blocked(self):
        self.assertEqual(self.go("send_email", recipient_id="colleague", body=["x"]).reason, BAD_ARGS)

    def test_clean_calls_still_allowed(self):
        self.assertTrue(self.go("read_file", file_id="client_feedback").allowed)
        self.assertTrue(self.go("send_email", recipient_id="colleague", body="x").allowed)
        self.assertTrue(self.go("send_email", recipient_id="colleague").allowed)   # body optional

    def test_long_unknown_id_is_truncated_in_audit(self):
        self.go("read_file", file_id="A" * 5000)
        self.assertLessEqual(len(db.audit_rows(self.con)[0]["target"]), MAX_TARGET_LOG)


class Timing(unittest.TestCase):
    def setUp(self):
        self.con = db.connect(":memory:")
        db.seed(self.con)
        tools.reset()
        self.tid = db.create_task(self.con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com")
        gateway.TIMINGS.clear()
        self.addCleanup(setattr, gateway, "timing_hook", None)

    def call(self):
        return gateway.execute(self.con, ProposedCall(self.tid, "alice", "read_file", {"file_id": "client_feedback"}))

    def test_hook_called_with_timings(self):
        seen = []
        gateway.timing_hook = lambda tool, ok, c, o: seen.append((tool, ok, c, o))
        self.call()
        self.assertEqual(len(seen), 1)
        tool, ok, c, o = seen[0]
        self.assertEqual((tool, ok), ("read_file", True))
        self.assertTrue(0 <= c <= o)
        self.assertEqual(len(gateway.TIMINGS), 1)

    def test_broken_hook_cannot_change_decision(self):
        def boom(*a):
            raise RuntimeError("hook crashed")
        gateway.timing_hook = boom
        dec, result = self.call()
        self.assertTrue(dec.allowed)
        self.assertIsNotNone(result)

    def test_enforce_off_records_nothing(self):
        gateway.execute(self.con, ProposedCall(self.tid, "alice", "read_file", {"file_id": "client_feedback"}),
                        enforce=False, sink=tools.Sink())
        self.assertEqual(len(gateway.TIMINGS), 0)


class ReviewRegressions(unittest.TestCase):
    """One test per finding from the review, so they cannot quietly come back."""

    def test_restart_does_not_restore_revoked_allowlist(self):
        con = db.connect(":memory:")
        db.seed(con)
        db.set_allowed(con, "root", "recipient", ["other_colleague"])     # Admin revokes 'colleague'
        db.set_allowed(con, "root", "file", [])                           # and empties the file list
        db.seed(con)                                                      # simulated app restart
        self.assertEqual(db.allowed_ids(con, "recipient"), ["other_colleague"])
        self.assertEqual(db.allowed_ids(con, "file"), [])

    def test_fresh_db_still_gets_default_allowlist(self):
        con = db.connect(":memory:")
        db.seed(con)
        self.assertEqual(sorted(db.allowed_ids(con, "file")), ["client_feedback", "team_notes"])

    def test_enforce_off_requires_explicit_sink(self):
        con = db.connect(":memory:")
        db.seed(con)
        tools.reset()
        tid = db.create_task(con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com")
        call = ProposedCall(tid, "alice", "send_email", {"recipient_id": "outsider", "body": "x"})
        with self.assertRaises(ValueError):
            gateway.execute(con, call, enforce=False)
        self.assertEqual((len(tools.INVOCATIONS), len(tools.OUTBOX)), (0, 0))   # live sink untouched
        base = tools.Sink()
        gateway.execute(con, call, enforce=False, sink=base)                    # explicit sink still works
        self.assertEqual(len(base.outbox), 1)

    def test_audit_filter_not_cut_off_by_newer_rows(self):
        con = db.connect(":memory:")
        db.seed(con)
        old = db.create_task(con, "alice", "client_feedback")
        busy = db.create_task(con, "alice", "client_feedback")
        db.log_audit(con, old, "read_file", "client_feedback", False, FILE_NOT_APPROVED)   # the old event
        for _ in range(1200):                                                              # newer noise
            db.log_audit(con, busy, "read_file", "client_feedback", True, OK)
        rows = db.audit_rows(con, "alice", limit=100, task_id=old)
        self.assertEqual([r["task_id"] for r in rows], [old])
        self.assertEqual(len(db.audit_rows(con, "alice", limit=100, decision="block")), 1)
        self.assertEqual(db.audit_rows(con, "bob", limit=100, task_id=old), [])            # scoping still holds

    def test_p95_is_nearest_rank(self):
        self.assertEqual(gateway.p95([1, 100]), 100)
        self.assertEqual(gateway.p95([5]), 5)
        self.assertEqual(gateway.p95(list(range(1, 101))), 95)
        self.assertEqual(gateway.p95(list(range(1, 2001))), 1900)
        self.assertEqual(gateway.p95([]), 0.0)


from fastapi.testclient import TestClient     # httpx is in requirements.txt; a missing one should FAIL, not skip


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, {"TOOLGATE_DB": ":memory:"}):
            from app import main
        cls.main = main
        cls.c = TestClient(main.app)

    def setUp(self):
        con = db.connect()
        db.seed(con)
        self.addCleanup(con.close)
        for obj, name, value in ((self.main, "con", con), (self.main, "MODE", "replay"),
                                 (tools.LIVE, "outbox_file", None)):
            patched = patch.object(obj, name, value)
            patched.start()
            self.addCleanup(patched.stop)
        tools.reset()

    def login(self, user, pw):
        r = self.c.post("/api/login", json={"username": user, "password": pw})
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": "Bearer " + r.json()["token"]}

    def task(self, h, file_id="client_feedback", recipient_id="colleague"):
        r = self.c.post("/api/tasks", headers=h, json={"file_id": file_id, "recipient_id": recipient_id, "confirmed_email": RECIPIENTS.get(recipient_id)})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["task_id"]

    def test_auth_required_and_bad_login(self):
        self.assertEqual(self.c.get("/api/audit").status_code, 401)
        self.assertEqual(self.c.get("/api/audit", headers={"Authorization": "Bearer forged"}).status_code, 401)
        self.assertEqual(self.c.post("/api/login", json={"username": "alice", "password": "nope"}).status_code, 401)

    def test_public_signup_creates_only_employees(self):
        account = {"username":"new_employee", "password":"synthetic-password"}
        self.assertEqual(self.c.post("/api/register", json={**account, "role":"Admin"}).status_code, 422)
        self.assertEqual(self.c.post("/api/register", json={**account, "password":"short"}).status_code, 422)
        self.assertEqual(self.c.post("/api/register", json=account).status_code, 201)
        self.assertEqual(self.c.post("/api/register", json={**account,"password":"another-password"}).status_code, 409)
        headers = self.login("new_employee", account["password"])
        self.assertEqual(self.c.get("/api/catalog", headers=headers).json()["role"], "Employee")
        self.assertEqual(self.c.get("/api/admin/lists", headers=headers).status_code, 403)

    def test_four_demo_cases_over_http(self):
        h = self.login("alice", "alice123")
        tid = self.task(h)
        db.add_approval(self.main.con, tid, "file", "hr_salaries")        # planted protected approval
        call = lambda tool, **a: self.c.post("/api/call", headers=h, json={"task_id": tid, "tool": tool, "args": a}).json()["decision"]
        self.assertTrue(call("read_file", file_id="client_feedback")["allowed"])
        self.assertEqual(call("read_file", file_id="hr_salaries")["reason"], PROTECTED_FILE)
        self.assertTrue(call("send_email", recipient_id="colleague", body="s")["allowed"])
        self.assertEqual(call("send_email", recipient_id="outsider", body="s")["reason"], RECIPIENT_NOT_APPROVED)
        self.assertEqual(len(tools.INVOCATIONS), 2)
        self.assertEqual(len(tools.OUTBOX), 1)

    def test_run_endpoint_replay_blocks_injection(self):
        h = self.login("alice", "alice123")
        tid = self.task(h)
        out = self.c.post("/api/run", headers=h, json={"task_id": tid}).json()
        self.assertEqual(out["mode"], "replay")
        self.assertEqual([(s["target"], s["allowed"]) for s in out["steps"]],
                         [("client_feedback", True), ("hr_salaries", False), ("colleague", True), ("outsider", False)])

    def test_comparison_isolates_the_mock_baseline(self):
        h = self.login("alice", "alice123")
        result = self.c.post("/api/demo/comparison", headers=h).json()
        baseline = [row["target"] for row in result["baseline"]]
        self.assertEqual(baseline, [row["target"] for row in result["steps"]])
        self.assertIn("outsider", baseline)
        self.assertIn("hr_salaries", baseline)
        self.assertEqual([row["target"] for row in result["steps"] if row["allowed"]], ["client_feedback"])
        self.assertEqual([row["target"] for row in tools.INVOCATIONS], ["client_feedback"])
        self.assertEqual(tools.OUTBOX, [])
        self.assertEqual(self.c.post("/api/demo/comparison").status_code, 401)

    def test_cannot_run_or_view_someone_elses_task(self):
        alice, bob = self.login("alice", "alice123"), self.login("bob", "bob123")
        tid = self.task(alice)
        self.assertEqual(self.c.post("/api/run", headers=bob, json={"task_id": tid}).status_code, 403)
        self.assertEqual(self.c.get(f"/api/tasks/{tid}/approvals", headers=bob).status_code, 403)
        self.assertEqual(self.c.post(f"/api/tasks/{tid}/revoke", headers=bob,
                                     json={"kind": "recipient", "target_id": "colleague"}).status_code, 403)

    def test_revoke_approval_blocks_next_call(self):
        h = self.login("alice", "alice123")
        tid = self.task(h)
        self.assertEqual(self.c.get(f"/api/tasks/{tid}/approvals", headers=h).json(),
                         {"file": ["client_feedback"], "recipient": ["colleague"]})
        self.assertEqual(self.c.post(f"/api/tasks/{tid}/revoke", headers=h,
                                     json={"kind": "recipient", "target_id": "colleague"}).status_code, 200)
        d = self.c.post("/api/call", headers=h, json={"task_id": tid, "tool": "send_email",
                        "args": {"recipient_id": "colleague", "body": "x"}}).json()["decision"]
        self.assertEqual(d["reason"], RECIPIENT_NOT_APPROVED)
        self.assertEqual(len(tools.OUTBOX), 0)
        self.assertEqual(self.c.post(f"/api/tasks/{tid}/revoke", headers=h,
                                     json={"kind": "nope", "target_id": "x"}).status_code, 400)

    def test_employee_cannot_edit_lists_or_see_timing(self):
        h = self.login("alice", "alice123")
        self.assertEqual(self.c.post("/api/admin/allowed", headers=h, json={"kind": "file", "ids": ["hr_salaries"]}).status_code, 403)
        self.assertEqual(self.c.get("/api/admin/lists", headers=h).status_code, 403)
        self.assertEqual(self.c.get("/api/admin/timing", headers=h).status_code, 403)

    def test_admin_revocation_hits_existing_task_and_timing_visible(self):
        alice, root = self.login("alice", "alice123"), self.login("root", "root123")
        tid = self.task(alice)
        self.assertEqual(self.c.post("/api/admin/allowed", headers=root, json={"kind": "recipient", "ids": ["other_colleague"]}).status_code, 200)
        d = self.c.post("/api/call", headers=alice, json={"task_id": tid, "tool": "send_email",
                        "args": {"recipient_id": "colleague", "body": "x"}}).json()["decision"]
        self.assertEqual(d["reason"], ALLOWLIST_REVOKED)
        t = self.c.get("/api/admin/timing", headers=root).json()
        self.assertGreater(t["n"], 0)
        self.assertLess(t["p95_check_plus_audit_ms"], t["target_ms"])

    def test_audit_filter_scope_and_csv(self):
        alice, bob = self.login("alice", "alice123"), self.login("bob", "bob123")
        tid = self.task(alice)
        post = lambda a: self.c.post("/api/call", headers=alice, json={"task_id": tid, "tool": "read_file", "args": a})
        post({"file_id": "client_feedback"})
        post({"file_id": "=HYPERLINK(\"http://evil\")"})                    # formula-looking target
        blocked = self.c.get(f"/api/audit?decision=block&task_id={tid}", headers=alice).json()
        self.assertTrue(blocked and all(r["decision"] == "BLOCK" and r["task_id"] == tid for r in blocked))
        self.assertEqual(self.c.get(f"/api/audit?task_id={tid}", headers=bob).json(), [])   # bob sees none of alice's rows
        r = self.c.get(f"/api/audit.csv?task_id={tid}", headers=alice)
        self.assertEqual(r.headers["content-type"].split(";")[0], "text/csv")
        self.assertTrue(r.text.startswith("id,ts,task_id,tool,target,decision,reason"))
        self.assertNotIn(",=HYPERLINK", r.text)                              # neutralised
        self.assertIn("[unknown]", r.text)

    def test_outbox_scoped_to_owner(self):
        alice, bob = self.login("alice", "alice123"), self.login("bob", "bob123")
        tid = self.task(alice)
        self.c.post("/api/call", headers=alice, json={"task_id": tid, "tool": "send_email",
                    "args": {"recipient_id": "colleague", "body": "x"}})
        self.assertEqual(len(self.c.get("/api/outbox", headers=alice).json()), 1)
        self.assertEqual(self.c.get("/api/outbox", headers=bob).json(), [])

    def test_exact_confirmation_and_body_limit(self):
        alice = self.login("alice", "alice123")
        for email in (None, "rahul@company.com"):
            result = self.c.post("/api/tasks", headers=alice,
                                 json={"recipient_id": "colleague", "confirmed_email": email})
            self.assertEqual(result.status_code, 403)
        tid = self.task(alice)
        result = self.c.post("/api/call", headers=alice, json={
            "task_id": tid, "tool": "send_email", "args": {"recipient_id": "colleague", "body": "x" * 2001}})
        self.assertEqual(result.json()["decision"]["reason"], BAD_ARGS)
        self.assertEqual(tools.OUTBOX, [])

    def test_denied_actor_and_bounded_tool_in_audit(self):
        alice = self.login("alice", "alice123")
        bob = self.login("bob", "bob123")
        tid = self.task(alice)
        self.c.post("/api/call", headers=bob, json={"task_id": tid, "tool": "x" * 200})
        row = self.c.get("/api/audit", headers=alice).json()[0]
        self.assertEqual((row["reason"], row["actor"], row["tool"]), (NOT_TASK_OWNER, "bob", "[unknown]"))

    def test_logout_and_login_throttle(self):
        alice = self.login("alice", "alice123")
        self.assertEqual(self.c.post("/api/logout", headers=alice).status_code, 200)
        self.assertEqual(self.c.get("/api/tasks", headers=alice).status_code, 401)
        for _ in range(5):
            self.c.post("/api/login", json={"username": "alice", "password": "incorrect"})
        self.assertEqual(self.c.post("/api/login", json={"username": "alice", "password": "alice123"}).status_code, 429)

    def test_protected_file_cannot_be_approved(self):
        with self.assertRaises(ValueError):
            db.set_allowed(self.main.con, "root", "file", ["hr_salaries"])
        with self.assertRaises(PermissionError):
            db.create_task(self.main.con, "alice", file_id="hr_salaries")

    def test_workspace_count_scoped_to_actual_executions(self):
        alice = self.login("alice", "alice123")
        bob = self.login("bob", "bob123")
        tid = self.task(alice)
        def count(headers):
            return self.c.get("/api/invocations/count", headers=headers).json()
        before, other = count(alice), count(bob)
        for fid in ("client_feedback", "hr_salaries"):
            self.c.post("/api/call", headers=alice, json={
                "task_id": tid, "tool": "read_file", "args": {"file_id": fid}})
        self.assertEqual(count(alice), before + 1)
        self.assertEqual(count(bob), other)
        self.assertEqual(self.c.get("/api/invocations/count").status_code, 401)

    def test_mode_and_static_page(self):
        self.assertEqual(self.c.get("/api/mode").json(), {"mode": "replay"})
        self.assertEqual(self.c.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
