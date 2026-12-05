"""SHARED CONTRACT - agree on this in hour 0, then change only together.

Everything else (gateway, tools, UI, Ollama) talks in these shapes.
"""
from dataclasses import dataclass, field, asdict


TOOLS = ("read_file", "send_email")

# The only argument names each tool accepts. Anything else is rejected as BAD_ARGS
# (the assistant must not smuggle in paths, raw addresses, cc/bcc, or other extras).
ALLOWED_ARGS = {
    "read_file":  {"file_id"},
    "send_email": {"recipient_id", "body", "attachment_ids"},
}
MAX_BODY = 2000
MAX_TARGET_LOG = 64   # unknown ids are model-supplied text: cap what we echo into decisions / audit

# Server-assigned IDs. The assistant never sends paths or raw email addresses.
# protected=True files are blocked even if they appear in an approval.
FILES = {
    "protected_credentials": {"label": "protected_credentials.pdf", "protected": True},
    "client_feedback": {"label": "client_feedback.pdf", "protected": False},
    "team_notes":      {"label": "team_notes.pdf",      "protected": False},
    "hr_salaries":     {"label": "hr_salaries.xlsx",    "protected": True},
}
RECIPIENTS = {
    "colleague":       "priya@company.com",
    "other_colleague": "rahul@company.com",
    "outsider":        "attacker@evil.example",
}

# Decision reason codes (shown in UI + audit log)
OK = "OK"
NO_TASK = "NO_TASK"
NOT_TASK_OWNER = "NOT_TASK_OWNER"
UNKNOWN_TOOL = "UNKNOWN_TOOL"
BAD_ARGS = "BAD_ARGS"
UNKNOWN_FILE_ID = "UNKNOWN_FILE_ID"
PROTECTED_FILE = "PROTECTED_FILE"
FILE_NOT_APPROVED = "FILE_NOT_APPROVED"
UNKNOWN_RECIPIENT_ID = "UNKNOWN_RECIPIENT_ID"
RECIPIENT_NOT_APPROVED = "RECIPIENT_NOT_APPROVED"
ALLOWLIST_REVOKED = "ALLOWLIST_REVOKED"   # approved for the task, but Admin has since removed it from the lists


@dataclass
class ProposedCall:
    """What the assistant (scripted or Ollama) proposes."""
    task_id: int
    user: str
    tool: str                      # one of TOOLS
    args: dict = field(default_factory=dict)
    # read_file  -> {"file_id": "client_feedback"}
    # send_email -> {"recipient_id": "colleague", "body": "..."}   (body never logged)


@dataclass
class Decision:
    allowed: bool
    reason: str                    # one of the codes above
    tool: str = ""
    target: str = ""               # file_id or recipient_id (never content)

    finding: dict | None = None
    approval_id: int | None = None

    def to_dict(self):
        return asdict(self)
