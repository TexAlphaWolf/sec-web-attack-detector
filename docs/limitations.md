# Limitations

- **Signature-based, not behavioural.** `webids` matches known attack patterns. A novel payload that
  dodges every signature is not detected, and a crafted benign string that looks like an attack can be
  a false positive. It complements, not replaces, input validation and a WAF.
- **What's in the log.** Detection is limited to the fields the log records. The default combined
  format has no request body, so body-borne attacks (e.g. POST payloads) need a log that captures the
  body and a `body` signature.
- **No cross-request correlation.** Each request is judged on its own; brute-force, scraping or slow
  scans spread across many requests are not aggregated into a single finding.
- **GET-oriented parsing.** The combined-format parser reads the method and target; it does not
  reconstruct POST bodies unless they are in a JSON-line log.
- **Regex, not a parser.** Signatures are regular expressions over decoded text; they do not tokenize
  SQL or HTML, so evasion via unusual syntax is possible. Tune the YAML signatures for your traffic.
- **The lab is a simulator.** It proves the pipeline against a local server and synthetic traffic, not
  against a specific production log's quirks or volume.
