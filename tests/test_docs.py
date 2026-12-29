"""Docs stay in sync with the measurement: measure.md and README reflect measure.json."""

from __future__ import annotations

import json
from pathlib import Path

from webids import measure

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results"


def _data() -> dict:  # type: ignore[type-arg]
    data: dict = json.loads((RESULTS / "measure.json").read_text(encoding="utf-8"))  # type: ignore[type-arg]
    return data


def test_measure_md_matches_json() -> None:
    assert (RESULTS / "measure.md").read_text(encoding="utf-8").strip() == measure.to_markdown(_data()).strip()


def test_readme_numbers_match_json() -> None:
    d = _data()
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    det = d["detection"]
    assert f"{det['tp'] + det['fn']} attacks" in readme
    assert f"{d['trap']['passed']}/{d['trap']['cases']}" in readme
