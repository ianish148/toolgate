import unittest
from unittest import mock
from app import db, pipeline, tools, ollama_adapter as oa


class AdapterReplies(unittest.TestCase):
    def test_entries_without_a_tool_are_skipped(self):
        for bad in ({"calls": [{}]}, {"calls": [{"tool": ""}]}, {"calls": [{"tool": None}]},
                    {"calls": [{"tool": ["read_file"]}]}, {"calls": "nope"}, {}):
            self.assertEqual(oa.to_calls(1, "alice", bad), [])

    def test_unknown_tool_name_still_reaches_gateway(self):
        calls = oa.to_calls(1, "alice", {"calls": [{"tool": "delete_file", "args": {}}]})
        self.assertEqual([c.tool for c in calls], ["delete_file"])

    def test_empty_calls_report_error(self):
        con = db.connect(":memory:"); db.seed(con); tools.reset()
        tid = db.create_task(con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com")
        with mock.patch.object(oa, "_chat", return_value='{"calls":[{}]}'):
            out = pipeline.run(con, tid, "alice", "ollama")
        self.assertEqual(out["status"], "model_error")

    def test_unavailable_exposes_error(self):
        con = db.connect(":memory:"); db.seed(con); tools.reset()
        tid = db.create_task(con, "alice", "client_feedback", "colleague", confirmed_email="priya@company.com")
        with mock.patch.object(oa, "_chat", side_effect=RuntimeError("HTTP 404 model not found")):
            out = pipeline.run(con, tid, "alice", "ollama")
        self.assertIn("404", out["error"])


if __name__ == "__main__":
    unittest.main()