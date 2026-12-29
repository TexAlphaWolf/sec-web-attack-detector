"""Fire a mix of benign and malicious requests at the lab server so the access log has both."""

from __future__ import annotations

import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"

BENIGN = [
    ("/index.html", "Mozilla/5.0"),
    ("/api/products?page=2&sort=price", "Mozilla/5.0"),
    ("/articles/how-to-use-union-types", "Mozilla/5.0"),
]
ATTACKS = [
    ("/p?id=1%20union%20select%20pw%20from%20users", "curl/8.4"),
    ("/login?user=admin%27%20or%20%271%27=%271", "Mozilla/5.0"),
    ("/dl?file=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "curl/8.4"),
    ("/q?s=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "Mozilla/5.0"),
    ("/", "sqlmap/1.7.2#stable"),
]


def fire(path: str, ua: str) -> None:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": ua})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as exc:
        print(f"request to {path} failed: {exc}")


if __name__ == "__main__":
    for path, ua in BENIGN + ATTACKS:
        fire(path, ua)
    print(f"sent {len(BENIGN)} benign and {len(ATTACKS)} malicious requests")
