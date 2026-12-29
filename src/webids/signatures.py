"""The default signature set and a YAML signature loader."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from webids.model import Signature

# Standard, defensive detection signatures. Patterns are matched case-insensitively against the
# percent-decoded request field, so encoded payloads are caught too.
DEFAULT_SIGNATURES: tuple[Signature, ...] = (
    # SQL injection
    Signature("sqli-union", "sqli", "high", "url", r"union\s+(all\s+)?select", "SQL UNION SELECT"),
    Signature(
        "sqli-tautology",
        "sqli",
        "high",
        "url",
        r"(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
        "SQL tautology (e.g. OR 1=1)",
    ),
    Signature("sqli-comment", "sqli", "medium", "url", r"(--|#|/\*)\s*$", "SQL comment terminator"),
    Signature(
        "sqli-timing", "sqli", "high", "url", r"(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", "SQL timing function"
    ),
    # Cross-site scripting
    Signature("xss-script", "xss", "high", "url", r"<\s*script\b", "XSS <script> tag"),
    Signature("xss-event", "xss", "medium", "url", r"on(error|load|mouseover|click)\s*=", "XSS inline event handler"),
    Signature("xss-js-uri", "xss", "medium", "url", r"javascript:\s*\S", "XSS javascript: URI"),
    Signature("xss-img", "xss", "medium", "url", r"<\s*img\b[^>]*\bon\w+\s*=", "XSS <img> with event handler"),
    # Path traversal / local file include
    Signature("trav-dotdot", "path_traversal", "high", "url", r"\.\.[\\/]", "directory traversal (../)"),
    Signature(
        "trav-sysfile",
        "path_traversal",
        "high",
        "url",
        r"/(etc/passwd|etc/shadow|proc/self/environ|windows/win\.ini)",
        "access to a sensitive system file",
    ),
    # OS command injection
    Signature(
        "cmd-chain",
        "cmd_injection",
        "high",
        "url",
        r"[;|`]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|ping)\b",
        "shell command chaining",
    ),
    Signature("cmd-subshell", "cmd_injection", "high", "url", r"\$\(|`[^`]+`", "shell command substitution"),
    # Known scanners / attack tools by user agent
    Signature(
        "scanner-ua",
        "scanner",
        "medium",
        "user_agent",
        r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wpscan)",
        "known scanning tool in User-Agent",
    ),
)


def _sig_from(item: dict[str, Any]) -> Signature:
    return Signature(
        id=str(item["id"]),
        category=str(item.get("category", "custom")),
        severity=str(item.get("severity", "medium")),
        field=str(item.get("field", "url")),
        pattern=str(item["pattern"]),
        message=str(item.get("message", item["id"])),
    )


def load_signatures(path: str | Path) -> tuple[Signature, ...]:
    """Load signatures from a YAML file; falls back to the defaults when it has no ``signatures``."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    items = data.get("signatures")
    if not items:
        return DEFAULT_SIGNATURES
    return tuple(_sig_from(i) for i in items)
