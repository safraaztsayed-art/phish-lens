#!/usr/bin/env python3
"""Local-only browser interface for PhishLens."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 8765


class Handler(BaseHTTPRequestHandler):
    server_version = "PhishLens/1.0"

    def do_GET(self) -> None:
        route = urlsplit(self.path).path
        if route == "/LICENSE":
            page = (ROOT / "LICENSE").read_bytes()
            content_type = "text/plain; charset=utf-8"
        elif route == "/privacy.html":
            page = (ROOT / "privacy.html").read_bytes()
            content_type = "text/html; charset=utf-8"
        elif route in {"/", "/index.html"}:
            page = (ROOT / "index.html").read_bytes()
            content_type = "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(page)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format: str, *args: object) -> None:
        # Keep pasted message contents out of server logs.
        super().log_message(format, *args)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"PhishLens is running at http://{HOST}:{PORT}")
    print("Local only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPhishLens stopped.")
    finally:
        server.server_close()
