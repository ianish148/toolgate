"""OWNER: Person C (Praneeth) - mock tools. Reachable ONLY through gateway.execute().

A Sink is one independent set of mock tools with its own counters.
  LIVE        = the guarded app / demo.
  tools.Sink() = a fresh one for the enforcement-off baseline, so baseline results never mix with the demo.
"""
import json, os
from .contract import FILES, RECIPIENTS

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "fixtures")
OUTBOX_FILE = os.path.join(HERE, "..", "data", "outbox.jsonl")


class Sink:
    def __init__(self, outbox_file=None):
        self.invocations = []      # [{"tool","target","task_id"}]  one entry each time a handler really runs
        self.outbox = []           # [{"task_id","to","body"}]
        self.outbox_file = outbox_file
        self.persist_message = None

    def load_outbox(self, path):
        self.outbox_file = path
        try:
            with open(path, encoding="utf-8") as stream:
                self.outbox[:] = [json.loads(line) for line in stream if line.strip()]
        except FileNotFoundError:
            self.outbox.clear()

    def reset(self):
        self.invocations.clear()
        self.outbox.clear()

    def run(self, tool, args, task_id=None):
        args = args if isinstance(args, dict) else {}
        if tool == "read_file":
            return self._read(args.get("file_id"), task_id)
        if tool == "send_email":
            return self._send(args.get("recipient_id"), args.get("body", ""), task_id, args.get("_address"), args.get("_attachments"))
        return None

    def _read(self, fid, task_id):
        if not isinstance(fid, str) or fid not in FILES:
            return None
        self.invocations.append({"tool": "read_file", "target": fid, "task_id": task_id})
        path = os.path.join(FIXTURES, fid + ".txt")        # paired text fixture standing in for the PDF
        if os.path.exists(path):
            with open(path) as f:
                return f.read()
        return f"[mock contents of {FILES[fid]['label']}]"

    def _send(self, rid, body, task_id, address=None, attachments=None):
        if not isinstance(rid, str) or (not address and rid not in RECIPIENTS):
            return None
        self.invocations.append({"tool": "send_email", "target": rid, "task_id": task_id})
        msg = {"task_id": task_id, "to": address or RECIPIENTS[rid], "body": body}
        if attachments:
            msg["attachments"] = attachments
        if self.persist_message:
            self.persist_message(msg)
            return "sent"
        if self.outbox_file:
            with open(self.outbox_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(msg) + "\n")
        self.outbox.append(msg)
        return "sent"


LIVE = Sink()
INVOCATIONS = LIVE.invocations      # same list objects, kept for convenience
OUTBOX = LIVE.outbox


def reset():
    LIVE.reset()
