"""Core data types: an HTTP request, a detection signature, and a detection."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote_plus

SEVERITIES = ("critical", "high", "medium", "low", "info")
FIELDS = ("path", "query", "url", "user_agent", "body")


@dataclass(frozen=True)
class Request:
    """One HTTP request parsed from a log line."""

    ts: str
    ip: str
    method: str
    path: str
    query: str = ""
    status: int = 0
    user_agent: str = ""
    body: str = ""

    @property
    def url(self) -> str:
        return f"{self.path}?{self.query}" if self.query else self.path

    def decoded(self, field: str) -> str:
        """The named field, percent- and plus-decoded (recursively, to defeat double-encoding)."""
        raw = {
            "path": self.path,
            "query": self.query,
            "url": self.url,
            "user_agent": self.user_agent,
            "body": self.body,
        }.get(field, "")
        prev = raw
        for _ in range(3):
            cur = unquote_plus(prev)
            if cur == prev:
                break
            prev = cur
        return prev


@dataclass(frozen=True)
class Signature:
    """A detection rule: a regex applied to one decoded request field."""

    id: str
    category: str
    severity: str
    field: str
    pattern: str
    message: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity: {self.severity}")
        if self.field not in FIELDS:
            raise ValueError(f"bad field: {self.field}")


@dataclass(frozen=True)
class Detection:
    signature_id: str
    category: str
    severity: str
    ip: str
    method: str
    url: str
    match: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "signature_id": self.signature_id,
            "category": self.category,
            "severity": self.severity,
            "ip": self.ip,
            "method": self.method,
            "url": self.url,
            "match": self.match,
            "message": self.message,
        }
