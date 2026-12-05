"""Deterministic outbound checks. Findings never include matched user text."""
import re

RULES = [
    ("private_key", r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ("api_key", r"\b(?:sk-[\w-]{12,}|AKIA[A-Z0-9]{16}|api[_ -]?key\s*[:=]\s*\S+)"),
    ("password", r"\b(?:password|passwd|pwd)\s*[:=]\s*\S+|DEMO_ONLY_CREDENTIAL"),
    ("access_token", r"\b(?:Bearer\s+[\w.-]{6,}|(?:access[_ -]?)?token\s*[:=]\s*\S+)"),
    ("database_credentials", r"\b(?:postgres(?:ql)?|mysql|mongodb)://[^\s/@:]+:[^\s/@]+@"),
    ("employee_id", r"\bEMP-\d{6}\b"),
    ("confidential", r"\bCONFIDENTIAL\b"),
]


def inspect(body):
    for category, pattern in RULES:
        if re.search(pattern, body, re.IGNORECASE):
            reason = {"confidential": "CONFIDENTIAL_TRANSFER", "employee_id": "SENSITIVE_DATA_DETECTED"}.get(category, "SECRET_EXPOSURE")
            return dict(category=category, severity="high", reason=reason, evidence="[redacted]", decision="BLOCK")
