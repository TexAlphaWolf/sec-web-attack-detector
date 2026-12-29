# sec-web-attack-detector

`webids` scans HTTP access logs for web attacks. It parses each request, decodes it (defeating
percent- and double-encoding), and matches it against a set of signatures — SQL injection, XSS, path
traversal, OS command injection and known scanners — emitting detections with a severity, category
and the exact matched string. The scan runs on recorded logs, so it is fully deterministic and
unit-tested without a live server.

```
webids scan access.log                 # text report; exit 1 if any detection is >= high
webids scan access.log -f json --fail-on none
webids dashboard access.log -o ids.html
webids rules                           # show the active signatures
```

Logs can be the Apache/nginx **combined** format or **JSON lines**.

## What it does

- **Parse → decode → match.** Each request's URL, query, body and User-Agent are percent/plus-decoded
  (up to three passes, to catch double-encoding) and matched case-insensitively against the
  signatures.
- **Five attack classes out of the box.** SQLi (UNION SELECT, tautologies, comment terminators, timing
  functions), XSS (`<script>`, event handlers, `javascript:` URIs), path traversal (`../`, sensitive
  system files), OS command injection (chaining, substitution), and known scanning tools by
  User-Agent. A YAML file with `--signatures` replaces the set.
- **A gate for CI/cron.** `scan` exits non-zero when a detection meets `--fail-on` (default `high`), so
  it fits a log-watch job. Reports render as text, JSON, CSV, Markdown or an HTML dashboard with a
  per-severity and per-category breakdown and the source IPs.

## Measured behaviour

Reproduce with `webids measure` (see [docs/results](docs/results/measure.md)):

- **Detection accuracy:** over 10 labelled requests (6 attacks, 4 benign) the detector reaches
  precision **100%** and recall **100%** with **0** false positives.
- **Regression trap:** **5/5** edge cases hold (percent-encoded traversal decoded and caught,
  double-encoded traversal caught, matching case-insensitive, a benign path containing "union" not
  flagged, scanner detected from the User-Agent).

![measurement](docs/results/measure.png)

## Install

```
pip install -e .             # core
pip install -e ".[measure]"  # + matplotlib, for the figure
```

## Lab

[`lab/`](lab/) builds a container that runs a real HTTP server, fires a mix of benign and malicious
requests at it (encoded SQLi, traversal, XSS, a sqlmap User-Agent), then scans the server's own access
log with `webids` and asserts every attack class is detected while the benign requests stay clean. See
[`lab/run_lab.sh`](lab/run_lab.sh).

## Documentation

- [Method](docs/method.md) — the log formats, decoding, signatures and how detection is measured.
- [Architecture](docs/architecture.md) — modules and data flow.
- [Limitations](docs/limitations.md) — scope and caveats.

## License

MIT — see [LICENSE](LICENSE).
