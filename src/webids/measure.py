"""A reproducible measurement of the detector: detection accuracy and a regression trap.

Deterministic (crafted requests, no live server), so the numbers reproduce on any machine; only the
recorded hardware line in ``machine.txt`` differs between runs."""

from __future__ import annotations

import json
from pathlib import Path

from webids import __version__, engine
from webids.model import Request
from webids.signatures import DEFAULT_SIGNATURES


def _req(path: str, query: str = "", ua: str = "Mozilla/5.0", ip: str = "10.0.0.9") -> Request:
    return Request(ts="-", ip=ip, method="GET", path=path, query=query, status=200, user_agent=ua)


# (request, is_attack)
_LABELLED: tuple[tuple[Request, bool], ...] = (
    (_req("/products", "id=1 union select password from users"), True),
    (_req("/login", "user=admin' or '1'='1"), True),
    (_req("/search", "q=<script>alert(1)</script>"), True),
    (_req("/download", "file=../../../../etc/passwd"), True),
    (_req("/ping", "host=127.0.0.1;cat /etc/passwd"), True),
    (_req("/", ua="sqlmap/1.7.2#stable"), True),
    (_req("/index.html"), False),
    (_req("/search", "q=selection of good books"), False),
    (_req("/api/users", "page=2&sort=name"), False),
    (_req("/articles/how-to-use-union-types"), False),
)


def detection() -> dict[str, object]:
    sigs = DEFAULT_SIGNATURES
    compiled = engine.compile_signatures(sigs)
    tp = fp = fn = tn = 0
    for req, is_attack in _LABELLED:
        flagged = bool(engine.scan_request(req, compiled))
        tp += flagged and is_attack
        fp += flagged and not is_attack
        fn += (not flagged) and is_attack
        tn += (not flagged) and not is_attack
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {
        "total": len(_LABELLED),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "ok": fp == 0 and fn == 0,
    }


def trap() -> dict[str, object]:
    compiled = engine.compile_signatures(DEFAULT_SIGNATURES)

    def fires(req: Request) -> bool:
        return bool(engine.scan_request(req, compiled))

    cases: dict[str, bool] = {
        # percent-encoded traversal is decoded and caught
        "encoded_traversal": fires(_req("/dl", "file=%2e%2e%2f%2e%2e%2fetc%2fpasswd")),
        # double-encoded traversal is caught by recursive decoding
        "double_encoded": fires(_req("/dl", "file=%252e%252e%252fetc%252fpasswd")),
        # matching is case-insensitive
        "case_insensitive": fires(_req("/p", "id=1 UnIoN SeLeCt 1")),
        # a benign path containing the word "union" is not flagged
        "benign_union_word": not fires(_req("/community-union-news")),
        # a scanner is detected from the User-Agent, not the URL
        "scanner_ua": fires(_req("/", ua="Nikto/2.1.6")),
    }
    return {"cases": len(cases), "passed": sum(cases.values()), "ok": all(cases.values()), "detail": cases}


_BENCH_LOG = [
    '10.0.0.9 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 531 "-" "Mozilla/5.0"',
    '10.0.0.9 - - [10/Oct/2026:13:55:40 +0000] "GET /api/users?page=2&sort=name HTTP/1.1" 200 882 "-" "Mozilla/5.0"',
    '45.9.1.7 - - [10/Oct/2026:13:56:01 +0000] "GET /products?id=1%20union%20select%20pass%20from%20users HTTP/1.1" 200 12 "-" "curl/8.4"',  # noqa: E501
    '45.9.1.7 - - [10/Oct/2026:13:56:05 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8.4"',  # noqa: E501
    '77.2.3.4 - - [10/Oct/2026:13:56:20 +0000] "GET /login?user=admin%27%20or%20%271%27=%271 HTTP/1.1" 200 44 "-" "Mozilla/5.0"',  # noqa: E501
    '88.8.8.8 - - [10/Oct/2026:13:56:45 +0000] "GET / HTTP/1.1" 200 531 "-" "sqlmap/1.7.2#stable"',
]


def write_bench(bench_dir: Path) -> None:
    bench_dir.mkdir(parents=True, exist_ok=True)
    (bench_dir / "access.log").write_text("\n".join(_BENCH_LOG) + "\n", encoding="utf-8")


def measure(bench_dir: Path | None = None) -> dict[str, object]:
    if bench_dir is not None:
        write_bench(bench_dir)
    return {"webids": __version__, "detection": detection(), "trap": trap()}


def headline(data: dict[str, object]) -> str:
    d = data["detection"]
    t = data["trap"]
    return (
        f"detection {'ok' if d['ok'] else 'FAIL'} "  # type: ignore[index]
        f"(P={d['precision'] * 100:.0f}% R={d['recall'] * 100:.0f}%, {d['tp']}/{d['tp'] + d['fn']} attacks, "  # type: ignore[index]
        f"{d['fp']} false positives); trap {t['passed']}/{t['cases']}"  # type: ignore[index]
    )


def to_markdown(data: dict[str, object]) -> str:
    d = data["detection"]
    t = data["trap"]
    return "\n".join(
        [
            "# Measurement",
            "",
            f"webids {data['webids']}.",
            "",
            "## Detection accuracy",
            "",
            f"Over {d['total']} labelled requests ({d['tp'] + d['fn']} attacks, {d['tn'] + d['fp']} benign) "  # type: ignore[index]
            f"the detector has precision **{d['precision'] * 100:.0f}%** and recall "  # type: ignore[index]
            f"**{d['recall'] * 100:.0f}%** with **{d['fp']}** false positives.",  # type: ignore[index]
            "",
            "## Regression trap",
            "",
            f"**{t['passed']}/{t['cases']}** edge cases pass: percent-encoded traversal decoded and "  # type: ignore[index]
            f"caught, double-encoded traversal caught, matching is case-insensitive, a benign path "
            f'containing "union" is not flagged, scanner detected from the User-Agent.',
            "",
        ]
    )


def figure(data: dict[str, object], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    compiled = engine.compile_signatures(DEFAULT_SIGNATURES)
    by_cat: dict[str, int] = {}
    for req, is_attack in _LABELLED:
        if is_attack:
            for det in engine.scan_request(req, compiled):
                by_cat[det.category] = by_cat.get(det.category, 0) + 1
    trap_detail = data["trap"]["detail"]  # type: ignore[index]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))

    cats = list(by_cat)
    ax1.bar(cats, [by_cat[c] for c in cats], color="#b91c1c")
    ax1.set_title("Detections by category (attack set)")
    ax1.set_ylabel("count")
    ax1.tick_params(axis="x", labelrotation=30, labelsize=8)

    keys = list(trap_detail)
    ax2.barh(
        range(len(keys)),
        [1 if trap_detail[k] else 0 for k in keys],
        color=["#15803d" if trap_detail[k] else "#b91c1c" for k in keys],
    )
    ax2.set_yticks(range(len(keys)))
    ax2.set_yticklabels(keys, fontsize=8)
    ax2.set_xlim(0, 1.1)
    ax2.set_title(f"Trap cases ({sum(trap_detail.values())}/{len(trap_detail)})")
    ax2.invert_yaxis()

    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


def write(data: dict[str, object], out_dir: Path, make_figure: bool = True) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "measure.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (out_dir / "measure.md").write_text(to_markdown(data), encoding="utf-8")
    if make_figure:
        figure(data, out_dir / "measure.png")
