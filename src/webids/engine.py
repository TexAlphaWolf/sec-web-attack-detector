"""Apply signatures to requests to produce detections."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from webids.model import Detection, Request, Signature

_SEV_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}


@dataclass
class _Compiled:
    sig: Signature
    rx: re.Pattern[str]


def compile_signatures(signatures: Iterable[Signature]) -> list[_Compiled]:
    return [_Compiled(s, re.compile(s.pattern, re.IGNORECASE)) for s in signatures]


def scan_request(request: Request, compiled: Iterable[_Compiled]) -> list[Detection]:
    """Every signature that matches ``request`` yields one detection."""
    out: list[Detection] = []
    for c in compiled:
        m = c.rx.search(request.decoded(c.sig.field))
        if m:
            out.append(
                Detection(
                    signature_id=c.sig.id,
                    category=c.sig.category,
                    severity=c.sig.severity,
                    ip=request.ip,
                    method=request.method,
                    url=request.url,
                    match=m.group(0)[:120],
                    message=c.sig.message,
                )
            )
    return out


def scan(requests: Iterable[Request], signatures: Iterable[Signature]) -> list[Detection]:
    """Scan every request against every signature, sorted by severity."""
    compiled = compile_signatures(signatures)
    detections: list[Detection] = []
    for request in requests:
        detections.extend(scan_request(request, compiled))
    detections.sort(key=lambda d: (_SEV_ORDER.get(d.severity, 99), d.category, d.signature_id))
    return detections
