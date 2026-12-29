"""Shared fixtures: an access log with benign and malicious requests."""

from __future__ import annotations

from pathlib import Path

import pytest

LOG_LINES = [
    '10.0.0.9 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 531 "-" "Mozilla/5.0"',
    '45.9.1.7 - - [10/Oct/2026:13:56:01 +0000] "GET /p?id=1%20union%20select%20pw HTTP/1.1" 200 12 "-" "curl/8"',
    '77.2.3.4 - - [10/Oct/2026:13:56:20 +0000] "GET /dl?file=../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8"',
    '88.8.8.8 - - [10/Oct/2026:13:56:45 +0000] "GET / HTTP/1.1" 200 531 "-" "sqlmap/1.7"',
]


@pytest.fixture
def access_log(tmp_path: Path) -> Path:
    p = tmp_path / "access.log"
    p.write_text("\n".join(LOG_LINES) + "\n", encoding="utf-8")
    return p
