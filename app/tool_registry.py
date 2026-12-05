"""Only built-in operations have trusted handlers. External code is never imported."""
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class Tool:
    version: str
    arguments: frozenset
    permission: str
    risk: str
    handler: str
    output: str


REGISTRY = MappingProxyType({
    "read_file": Tool("1", frozenset({"file_id"}), "can_read", "low", "document read", "document text"),
    "send_email": Tool("1", frozenset({"recipient_id", "body", "attachment_ids"}), "can_send", "transfer", "mock outbox", "sent"),
})
