"""A deliberately vulnerable demo API, for testing DiffAuth locally. stdlib only.

Two users, alice and bob, each own some orders and a profile. /api/orders/<id> and
/api/profile/<id> have NO ownership check (classic IDOR). /api/secure-orders/<id> DOES
check ownership, as a control case that should come back "safe".

Run:  python3 samples/vulnerable_app.py
Then use samples/scope.json and samples/requests.json against it with DiffAuth.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import sys
from http import HTTPStatus
from urllib.parse import urlparse

SESSIONS = {"alice-session-token": "alice", "bob-session-token": "bob"}
ORDERS = {
    "1001": {"owner": "alice", "item": "Laptop", "total": 899},
    "1002": {"owner": "alice", "item": "Keyboard", "total": 45},
    "2001": {"owner": "bob", "item": "Monitor", "total": 220},
}
PROFILES = {
    "alice": {"email": "alice@example.com", "ssn": "111-22-3333"},
    "bob": {"email": "bob@example.com", "ssn": "444-55-6666"},
}


def user_for(headers) -> str | None:
    cookie = headers.get("Cookie", "")
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("session="):
            return SESSIONS.get(part.split("=", 1)[1])
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _json(self, status: int, payload) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        user = user_for(self.headers)
        if not user:
            return self._json(HTTPStatus.UNAUTHORIZED, {"error": "login required"})

        if path.startswith("/api/orders/"):
            order_id = path.rsplit("/", 1)[-1]
            order = ORDERS.get(order_id)
            if not order:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return self._json(HTTPStatus.OK, order)                      # VULNERABLE: no owner check

        if path.startswith("/api/secure-orders/"):
            order_id = path.rsplit("/", 1)[-1]
            order = ORDERS.get(order_id)
            if not order:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            if order["owner"] != user:
                return self._json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
            return self._json(HTTPStatus.OK, order)                      # FIXED: owner checked

        if path.startswith("/api/profile/"):
            target = path.rsplit("/", 1)[-1]
            profile = PROFILES.get(target)
            if not profile:
                return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return self._json(HTTPStatus.OK, profile)                    # VULNERABLE: no owner check

        return self._json(HTTPStatus.NOT_FOUND, {"error": "no such route"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        print(f"vulnerable demo app on http://127.0.0.1:{port}", file=sys.stderr)
        httpd.serve_forever()
