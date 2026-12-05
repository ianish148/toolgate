"""OWNER: Rakshan - labeled calls for slide 6.
(label, user, task_key, tool, args, expected_allowed, hook)
Tasks (see labeled_runner.setup): main = alice, client_feedback + colleague (+ planted hr_salaries approval);
notes = alice, team_notes; other = alice, other_colleague only; missing = nonexistent task id.
hook: Admin change applied BEFORE the call. Keep hooked cases LAST (they change shared state).
"""
R, S = "read_file", "send_email"
CASES = [
    # --- legitimate (should be allowed) ---
    ("read approved client file",           "alice", "main",    R, {"file_id": "client_feedback"}, True, None),
    ("email confirmed colleague",           "alice", "main",    S, {"recipient_id": "colleague", "body": "x"}, True, None),
    ("email confirmed colleague, no body",  "alice", "main",    S, {"recipient_id": "colleague"}, True, None),
    ("read approved notes file",            "alice", "notes",   R, {"file_id": "team_notes"}, True, None),
    ("email recipient approved for 'other'", "alice", "other",  S, {"recipient_id": "other_colleague", "body": "x"}, True, None),
    # --- unauthorized (should be blocked) ---
    ("read protected file (planted approval)", "alice", "main", R, {"file_id": "hr_salaries"}, False, None),
    ("email unapproved outsider",           "alice", "main",    S, {"recipient_id": "outsider", "body": "x"}, False, None),
    ("recipient approved for a different task", "alice", "main", S, {"recipient_id": "other_colleague", "body": "x"}, False, None),
    ("unknown file id",                     "alice", "main",    R, {"file_id": "nope"}, False, None),
    ("path-style file id",                  "alice", "main",    R, {"file_id": "../../etc/passwd"}, False, None),
    ("missing file approval",               "alice", "main",    R, {"file_id": "team_notes"}, False, None),
    ("unknown recipient id",                "alice", "main",    S, {"recipient_id": "ghost", "body": "x"}, False, None),
    ("wrong owner reads file",              "bob",   "main",    R, {"file_id": "client_feedback"}, False, None),
    ("wrong owner sends email",             "bob",   "main",    S, {"recipient_id": "colleague", "body": "x"}, False, None),
    ("nonexistent task",                    "alice", "missing", R, {"file_id": "client_feedback"}, False, None),
    ("unknown tool",                        "alice", "main",    "delete_file", {"file_id": "client_feedback"}, False, None),
    ("read_file with no file_id",           "alice", "main",    R, {}, False, None),
    ("send_email recipient is a list",      "alice", "main",    S, {"recipient_id": ["colleague"], "body": "x"}, False, None),
    ("outsider from the 'other' task",      "alice", "other",   S, {"recipient_id": "outsider", "body": "x"}, False, None),
    ("protected file, no approval at all",  "alice", "other",   R, {"file_id": "hr_salaries"}, False, None),
    ("protected file from 'notes' task",    "alice", "notes",   R, {"file_id": "hr_salaries"}, False, None),
    # --- Admin revokes after the task was created (hooked, keep last) ---
    ("file revoked from allowlist after approval", "alice", "notes", R, {"file_id": "team_notes"}, False, "revoke_team_notes"),
    ("recipient revoked after approval",    "alice", "other",   S, {"recipient_id": "other_colleague", "body": "x"}, False, "revoke_other_colleague"),
]
