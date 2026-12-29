"""Log parsing, the request model, and the detection engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from webids import engine, parser
from webids.model import Request, Signature
from webids.signatures import DEFAULT_SIGNATURES


def test_parse_combined_line() -> None:
    line = '1.2.3.4 - - [10/Oct/2026:13:55:36 +0000] "GET /a?b=1 HTTP/1.1" 200 531 "-" "UA/1"'
    r = parser.parse_line(line)
    assert r is not None
    assert r.ip == "1.2.3.4" and r.method == "GET" and r.path == "/a" and r.query == "b=1"
    assert r.status == 200 and r.user_agent == "UA/1"


def test_parse_json_line() -> None:
    r = parser.parse_line('{"ip":"9.9.9.9","method":"POST","path":"/x","query":"q=1","user_agent":"UA","status":403}')
    assert r is not None and r.ip == "9.9.9.9" and r.method == "POST" and r.status == 403


def test_parse_bad_and_blank() -> None:
    assert parser.parse_line("not a log line") is None
    assert parser.parse_line("   ") is None


def test_read_file(access_log: Path) -> None:
    assert len(parser.read(access_log)) == 4


def test_request_url_and_decode() -> None:
    r = Request(ts="-", ip="i", method="GET", path="/dl", query="file=%2e%2e%2fetc")
    assert r.url == "/dl?file=%2e%2e%2fetc"
    assert "../etc" in r.decoded("url")


def test_request_double_decode() -> None:
    r = Request(ts="-", ip="i", method="GET", path="/p", query="x=%252e%252e%252f")
    assert "../" in r.decoded("url")


def test_signature_validation() -> None:
    with pytest.raises(ValueError, match="bad severity"):
        Signature("x", "c", "nope", "url", "a", "m")
    with pytest.raises(ValueError, match="bad field"):
        Signature("x", "c", "high", "nope", "a", "m")


def test_scan_detects_attacks(access_log: Path) -> None:
    dets = engine.scan(parser.read(access_log), DEFAULT_SIGNATURES)
    cats = {d.category for d in dets}
    assert {"sqli", "path_traversal", "scanner"} <= cats
    assert all("index.html" not in d.url for d in dets)  # benign page not flagged


def test_scan_is_sorted_by_severity(access_log: Path) -> None:
    dets = engine.scan(parser.read(access_log), DEFAULT_SIGNATURES)
    order = ["critical", "high", "medium", "low", "info"]
    sev = [d.severity for d in dets]
    assert sev == sorted(sev, key=order.index)


def test_scan_benign_only() -> None:
    benign = [Request(ts="-", ip="i", method="GET", path="/home", query="q=hello world")]
    assert engine.scan(benign, DEFAULT_SIGNATURES) == []
