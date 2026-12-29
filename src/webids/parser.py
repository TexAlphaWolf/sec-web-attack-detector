"""Parse access logs: the Apache/nginx combined format, or JSON lines."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from webids.model import Request

# host - - [time] "METHOD path?query HTTP/x" status size "referer" "user-agent"
_COMBINED = re.compile(
    r"(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<target>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


def _request_from_target(ip: str, ts: str, method: str, target: str, status: int, ua: str) -> Request:
    path, _, query = target.partition("?")
    return Request(ts=ts, ip=ip, method=method, path=path, query=query, status=status, user_agent=ua)


def parse_line(line: str) -> Request | None:
    """Parse one log line (combined format or a JSON object); return None if it is not a request."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        doc = json.loads(line)
        target = str(doc.get("path", doc.get("url", "")))
        path, _, q = target.partition("?")
        return Request(
            ts=str(doc.get("ts", "")),
            ip=str(doc.get("ip", "")),
            method=str(doc.get("method", "GET")),
            path=path,
            query=str(doc.get("query", q)),
            status=int(doc.get("status", 0)),
            user_agent=str(doc.get("user_agent", "")),
            body=str(doc.get("body", "")),
        )
    m = _COMBINED.match(line)
    if not m:
        return None
    return _request_from_target(m["ip"], m["ts"], m["method"], m["target"], int(m["status"]), m["ua"])


def read_lines(lines: Iterable[str]) -> Iterator[Request]:
    for line in lines:
        req = parse_line(line)
        if req is not None:
            yield req


def read(path: str | Path) -> list[Request]:
    with open(path, encoding="utf-8") as fh:
        return list(read_lines(fh))
