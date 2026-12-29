# Security Policy

## Reporting

Please report security issues privately via GitHub's "Report a vulnerability" (Security tab) rather
than opening a public issue. I aim to respond within a few days.

## Notes on scope

- **Read-only, no network.** `webids` reads a local access-log file and writes a report. It makes no
  network connection and runs no external process; the lab runs a local HTTP server for its own test
  traffic only.
- **Untrusted input.** Log lines and the YAML signature file are parsed with the standard library and
  `yaml.safe_load`. Every signature regex is a fixed pattern; user-supplied patterns from a YAML file
  are your own. All strings rendered into the HTML dashboard are HTML-escaped, and matched substrings
  are truncated.
- **Defensive tool.** This project detects attack patterns in logs. It contains no exploit code; the
  lab's "attack" requests are harmless encoded strings sent to a throwaway local server to exercise
  the detector.

## Supported versions

Fixes land on the latest `1.x` release.
