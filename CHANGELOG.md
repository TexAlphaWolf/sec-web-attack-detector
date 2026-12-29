# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

### Added

- Parse Apache/nginx combined-format and JSON-line access logs into requests.
- Recursive percent/plus decoding and case-insensitive matching to defeat encoded payloads.
- Built-in signatures for SQL injection, XSS, path traversal, OS command injection and known scanners,
  with a YAML override.
- Detections as text, JSON, CSV, Markdown or a standalone HTML dashboard; `scan --fail-on` gate with
  CI exit codes.
- Reproducible measurement (`webids measure`) and `docs/results`.
- A self-contained traffic lab (real server + mixed requests -> log scan) and Docker image.
