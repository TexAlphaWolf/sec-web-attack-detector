"""The ``webids`` command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from webids import __version__, engine, parser, report
from webids.model import SEVERITIES, Signature
from webids.signatures import DEFAULT_SIGNATURES, load_signatures

_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _signatures(args: argparse.Namespace) -> tuple[Signature, ...]:
    return load_signatures(args.signatures) if getattr(args, "signatures", None) else DEFAULT_SIGNATURES


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        requests = parser.read(args.log)
    except FileNotFoundError:
        sys.stderr.write(f"no such file: {args.log}\n")
        return 2
    detections = engine.scan(requests, _signatures(args))
    _emit(report.render(detections, args.format), args.out)
    if args.fail_on != "none":
        limit = _SEV_ORDER[args.fail_on]
        if any(_SEV_ORDER.get(d.severity, 99) <= limit for d in detections):
            return 1
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    try:
        requests = parser.read(args.log)
    except FileNotFoundError:
        sys.stderr.write(f"no such file: {args.log}\n")
        return 2
    detections = engine.scan(requests, _signatures(args))
    Path(args.out).write_text(report.dashboard_html(detections, title=args.title), encoding="utf-8")
    sys.stdout.write(f"wrote {args.out}\n")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    sigs = _signatures(args)
    if args.format == "json":
        sys.stdout.write(
            json.dumps(
                [{"id": s.id, "category": s.category, "severity": s.severity, "field": s.field} for s in sigs],
                indent=2,
            )
            + "\n"
        )
    else:
        sys.stdout.write(f"{len(sigs)} signatures\n")
        for s in sigs:
            sys.stdout.write(f"  {s.severity.upper():8} {s.id:16} [{s.category}/{s.field}] {s.message}\n")
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    from webids import measure

    data = measure.measure(Path(args.bench))
    measure.write(data, Path(args.out), make_figure=not args.no_figure)
    sys.stdout.write(measure.headline(data) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="webids", description="Detect web attacks in HTTP access logs.")
    p.add_argument("--version", action="version", version=f"webids {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan an access log for attacks")
    s.add_argument("log", help="access log (combined format or JSON lines)")
    s.add_argument("--signatures", help="YAML signature file (defaults to the built-in set)")
    s.add_argument("-f", "--format", choices=["text", "json", "csv", "markdown"], default="text")
    s.add_argument("-o", "--out")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"], default="high")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("dashboard", help="write an HTML dashboard")
    d.add_argument("log")
    d.add_argument("--signatures")
    d.add_argument("-o", "--out", required=True)
    d.add_argument("--title", default="Web attack scan")
    d.set_defaults(func=cmd_dashboard)

    r = sub.add_parser("rules", help="show the active signatures")
    r.add_argument("--signatures")
    r.add_argument("-f", "--format", choices=["text", "json"], default="text")
    r.set_defaults(func=cmd_rules)

    m = sub.add_parser("measure", help="run the reproducible measurement")
    m.add_argument("--bench", default="bench")
    m.add_argument("--out", default="docs/results")
    m.add_argument("--no-figure", action="store_true")
    m.set_defaults(func=cmd_measure)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
