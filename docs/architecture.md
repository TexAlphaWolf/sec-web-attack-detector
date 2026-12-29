# Architecture

```
     access.log (combined / JSON lines)
                 |
                 v
           parser.read  --->  [Request]        model.py: Request (with field decoding),
                 |                               Signature, Detection
                 |              signatures.py: DEFAULT_SIGNATURES / load_signatures (YAML)
                 v                               |
           engine.scan  <--------- compile_signatures
                 |
                 v
            [Detection]
                 |
       +---------+-----------------------------+
       v                       v                v
   report.render        report.dashboard_html   cli (--fail-on exit codes)
 text/json/csv/md           HTML dashboard
```

## Modules

- **`model.py`** — `Request` (with per-field recursive URL decoding), `Signature` (a regex rule bound
  to a field, with validation), and `Detection`.
- **`parser.py`** — parse the combined format (one regex) or JSON lines into `Request`s, skipping
  unparseable lines.
- **`signatures.py`** — the built-in signature set and a YAML loader.
- **`engine.py`** — compile the signatures once, then match each request's decoded fields; detections
  come back sorted by severity.
- **`report.py`** — render detections as text/JSON/CSV/Markdown or a standalone HTML dashboard.
- **`cli.py`** — the `webids` command: `scan`, `dashboard`, `rules`, `measure`.
- **`measure.py`** — the reproducible measurement behind `docs/results`.

## Why scan logs

Scanning the access log is deployment-agnostic: it works behind any server or CDN, after the fact or
in a tail-and-alert loop, and needs no inline proxy or agent. The detector is a pure function of the
log, so it is fully deterministic and unit-testable; compiling each signature once keeps a scan of a
large log fast. The lab proves the same code against logs produced by a real server under real
(simulated-attacker) traffic.
