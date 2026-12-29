"""Signature loading, report renderers, the dashboard, and the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from webids import cli, engine, parser, report
from webids.cli import main
from webids.signatures import DEFAULT_SIGNATURES, load_signatures


def _dets(access_log: Path):  # type: ignore[no-untyped-def]
    return engine.scan(parser.read(access_log), DEFAULT_SIGNATURES)


def test_load_signatures_custom(tmp_path: Path) -> None:
    p = tmp_path / "sigs.yaml"
    p.write_text(
        "signatures:\n"
        "  - id: my-rule\n"
        "    category: custom\n"
        "    severity: critical\n"
        "    field: query\n"
        "    pattern: evil\n"
        "    message: bad\n",
        encoding="utf-8",
    )
    sigs = load_signatures(p)
    assert len(sigs) == 1 and sigs[0].severity == "critical" and sigs[0].field == "query"


def test_load_signatures_defaults(tmp_path: Path) -> None:
    p = tmp_path / "e.yaml"
    p.write_text("signatures: []\n", encoding="utf-8")
    assert load_signatures(p) == DEFAULT_SIGNATURES


def test_render_formats(access_log: Path) -> None:
    dets = _dets(access_log)
    assert "detections" in report.render(dets, "text")
    assert json.loads(report.render(dets, "json"))["summary"]["detections"] == len(dets)
    assert report.render(dets, "csv").startswith("severity,category,")
    assert report.render(dets, "markdown").startswith("# Web attack scan")


def test_render_empty() -> None:
    assert "No attacks" in report.render([], "markdown")
    assert "0 detections" in report.render([], "text")


def test_dashboard(access_log: Path) -> None:
    html = report.dashboard_html(_dets(access_log), title="IDS")
    assert html.startswith("<!doctype html>") and "IDS" in html and "sqli" in html


def test_dashboard_empty() -> None:
    assert "No attacks detected." in report.dashboard_html([])


def test_cli_scan(access_log: Path, tmp_path: Path) -> None:
    out = tmp_path / "s.json"
    assert main(["scan", str(access_log), "-f", "json", "-o", str(out), "--fail-on", "none"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["detections"] >= 3


def test_cli_scan_fail_on(access_log: Path) -> None:
    assert main(["scan", str(access_log), "--fail-on", "high"]) == 1  # sqli/traversal are high
    assert main(["scan", str(access_log), "--fail-on", "critical"]) == 0  # nothing critical


def test_cli_scan_missing(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "nope.log")]) == 2


def test_cli_dashboard(access_log: Path, tmp_path: Path) -> None:
    out = tmp_path / "d.html"
    assert main(["dashboard", str(access_log), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["dashboard", str(tmp_path / "nope.log"), "-o", str(tmp_path / "x.html")]) == 2


def test_cli_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert "signatures" in capsys.readouterr().out
    assert main(["rules", "-f", "json"]) == 0
    assert '"category"' in capsys.readouterr().out


def test_cli_rules_custom(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("signatures:\n  - {id: r, pattern: x}\n", encoding="utf-8")
    assert main(["rules", "--signatures", str(p)]) == 0


def test_cli_measure(tmp_path: Path) -> None:
    assert main(["measure", "--bench", str(tmp_path / "b"), "--out", str(tmp_path / "r"), "--no-figure"]) == 0
    assert (tmp_path / "r" / "measure.json").exists()


def test_emit_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    cli._emit("x\n", None)
    assert capsys.readouterr().out == "x\n"
