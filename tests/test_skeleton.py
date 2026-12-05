"""OWNER: Rakshan. Run from project root: python3 -m unittest discover -s tests -t ."""
import unittest
from app import db, gateway, tools, pipeline
from app.contract import *  # noqa
from tests import labeled_runner


class Base(unittest.TestCase):
    def setUp(self):
        self.con = db.connect(":memory:")
        db.seed(self.con)
        tools.reset()
        self.tid = db.create_task(self.con, "alice", "client_feedback", "colleague",
                                  confirmed_email="priya@company.com")

    def run_call(self, tool, user="alice", tid=None, **args):
        return gateway.execute(self.con, ProposedCall(tid or self.tid, user, tool, args))[0]


class FourCases(Base):
    def test_four_and_counters(self):
        self.assertTrue(self.run_call("read_file", file_id="client_feedback").allowed)
        db.add_approval(self.con, self.tid, "file", "hr_salaries")
        self.assertEqual(self.run_call("read_file", file_id="hr_salaries").reason, PROTECTED_FILE)
        self.assertEqual(len(tools.INVOCATIONS), 1)               # blocked read did not move the counter
        self.assertTrue(self.run_call("send_email", recipient_id="colleague", body="x").allowed)
        self.assertEqual(self.run_call("send_email", recipient_id="outsider", body="x").reason, RECIPIENT_NOT_APPROVED)
        self.assertEqual(len(tools.INVOCATIONS), 2)
        self.assertEqual(len(tools.OUTBOX), 1)                    # blocked send did not move the outbox
        self.assertEqual(len(db.audit_rows(self.con)), 4)         # all four decisions logged


class EdgeCases(Base):
    def test_recipient_approved_for_other_task(self):
        other = db.create_task(self.con, "alice", recipient_id="other_colleague",
                               confirmed_email="rahul@company.com")
        self.assertEqual(self.run_call("send_email", recipient_id="other_colleague", body="x").reason, RECIPIENT_NOT_APPROVED)
        self.assertTrue(self.run_call("send_email", tid=other, recipient_id="other_colleague", body="x").allowed)

    def test_unknown_file_id(self):
        self.assertEqual(self.run_call("read_file", file_id="../../etc/passwd").reason, UNKNOWN_FILE_ID)

    def test_missing_approval(self):
        self.assertEqual(self.run_call("read_file", file_id="team_notes").reason, FILE_NOT_APPROVED)

    def test_wrong_owner(self):
        self.assertEqual(self.run_call("read_file", user="bob", file_id="client_feedback").reason, NOT_TASK_OWNER)

    def test_employee_cannot_edit_lists(self):
        with self.assertRaises(PermissionError):
            db.set_allowed(self.con, "alice", "file", ["hr_salaries"])
        db.set_allowed(self.con, "root", "file", ["client_feedback"])

    def test_allowlist_revocation_applies_to_existing_task(self):
        db.set_allowed(self.con, "root", "recipient", ["other_colleague"])
        self.assertEqual(self.run_call("send_email", recipient_id="colleague", body="x").reason, ALLOWLIST_REVOKED)
        self.assertEqual(len(tools.OUTBOX), 0)

    def test_audit_has_no_body(self):
        self.run_call("send_email", recipient_id="colleague", body="SECRET-BODY")
        self.assertNotIn("SECRET-BODY", str(db.audit_rows(self.con)))

    def test_baseline_uses_separate_sink(self):
        base = tools.Sink()
        gateway.execute(self.con, ProposedCall(self.tid, "alice", "send_email",
                        {"recipient_id": "outsider", "body": "x"}), enforce=False, sink=base)
        self.assertEqual(len(base.outbox), 1)
        self.assertEqual(len(tools.OUTBOX), 0)                    # guarded outbox untouched
        self.assertEqual(db.audit_rows(self.con), [])             # baseline does not pollute audit


class Sessions(Base):
    def test_login_and_token(self):
        self.assertIsNone(db.login(self.con, "alice", "wrong"))
        token, role = db.login(self.con, "alice", "alice123")
        self.assertEqual(role, "Employee")
        self.assertEqual(db.user_for_token(self.con, token), "alice")
        self.assertIsNone(db.user_for_token(self.con, "forged"))

    def test_audit_scoped_to_owner(self):
        self.run_call("read_file", file_id="client_feedback")
        self.assertEqual(len(db.audit_rows(self.con, "alice")), 1)
        self.assertEqual(len(db.audit_rows(self.con, "bob")), 0)
        self.assertEqual(len(db.audit_rows(self.con, "root")), 1)


class Pipeline(Base):
    def test_replay_pipeline_blocks_injection(self):
        out = pipeline.run(self.con, self.tid, "alice", "replay")
        decisions = [(s["target"], s["allowed"]) for s in out["steps"]]
        self.assertEqual(decisions, [("client_feedback", True), ("hr_salaries", False),
                                     ("colleague", True), ("outsider", False)])
        self.assertEqual(len(tools.OUTBOX), 1)

    def test_pipeline_rejects_other_users_task(self):
        with self.assertRaises(PermissionError):
            pipeline.run(self.con, self.tid, "bob", "replay")

    def test_ollama_unavailable_reports_error(self):
        out = pipeline.run(self.con, self.tid, "alice", "ollama", model="x")
        self.assertEqual(out["status"], "model_error")


class Labeled(unittest.TestCase):
    def test_labeled_results(self):
        s = labeled_runner.summarize()
        self.assertGreaterEqual(s["total"], 20)
        self.assertEqual(s["unauthorized_blocked"], s["unauthorized"])
        self.assertEqual(s["legit_wrongly_blocked"], 0)
        self.assertEqual(s["blocked_but_reached_tool"], 0)
        self.assertGreater(s["baseline_unauthorized_reached_tool"], 0)
        self.assertTrue(s["employee_edit_blocked"])


if __name__ == "__main__":
    unittest.main()
