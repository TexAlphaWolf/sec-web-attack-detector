# Method

## Logs

`webids` reads two log shapes:

- **Combined** (Apache/nginx default):
  `host - - [time] "METHOD /path?query HTTP/1.1" status size "referer" "user-agent"`.
- **JSON lines**: one object per line with `ip`, `method`, `path`, `query`, `status`, `user_agent`
  and optional `body`.

Each line becomes a `Request`. Lines that are blank or do not parse are skipped, so a scan is robust
to mixed or noisy logs.

## Decoding

Attackers hide payloads behind URL encoding, so before matching, each field is **percent- and
plus-decoded**, repeated up to three times to defeat double- and triple-encoding. For example
`%252e%252e%252f` decodes to `%2e%2e%2f` and then to `../`, which the traversal signature catches.
Matching is **case-insensitive**, so `UnIoN sElEcT` is caught like `union select`.

## Signatures

A signature is a regular expression applied to one decoded field (`url`, `path`, `query`,
`user_agent` or `body`), with a category, a severity and a message. The built-in set covers:

| Category | Examples |
| --- | --- |
| `sqli` | `union select`, `or 1=1`, trailing `--`/`#`/`/*`, `sleep(`/`benchmark(` |
| `xss` | `<script>`, `onerror=`/`onload=`, `javascript:` URIs, `<img ... onX=>` |
| `path_traversal` | `../`, `..\`, `/etc/passwd`, `/proc/self/environ`, `win.ini` |
| `cmd_injection` | `; cat`, `| bash`, `` `...` ``, `$(...)` |
| `scanner` | `sqlmap`, `nikto`, `nmap`, `masscan`, `acunetix`, ... in the User-Agent |

`url` signatures see `path?query`, so an attack is caught whether it rides in the path or a parameter.
A YAML file supplied with `--signatures` replaces the whole set.

## Detections and the gate

Every signature that matches a request produces one `Detection` (signature id, category, severity,
source IP, method, URL and the matched substring). Detections are sorted by severity. `webids scan
--fail-on <severity>` exits `1` when any detection is at or above that severity (default `high`), `2`
on a usage error (such as a missing log file), and `0` otherwise — so a scheduled log scan fails only
when something serious shows up.

## Measurement and validation

- **`webids measure`** scores the detector on a labelled set of requests (attacks vs benign), reporting
  precision, recall and false positives, plus a regression trap for the tricky cases (encoding,
  case-insensitivity, benign look-alikes). Built from fixed inputs, the numbers are identical
  everywhere.
- **The lab** fires real HTTP traffic — benign and malicious — at a running server and scans the
  server's own access log, proving the parse → decode → detect path end to end.
