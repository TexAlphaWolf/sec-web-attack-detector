"""A tiny HTTP server that writes an Apache/nginx-style combined access log, for the lab."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG = os.environ.get("LOG", "/out/run1/access.log")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        ua = self.headers.get("User-Agent", "-")
        ts = datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")
        line = f'{self.client_address[0]} - - [{ts}] "GET {self.path} HTTP/1.1" 200 12 "-" "{ua}"\n'
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(line)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: object) -> None:
        pass  # keep stdout clean; we write our own access log


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
