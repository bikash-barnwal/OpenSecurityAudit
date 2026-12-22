"""A tiny shop that runs on this machine only, for the live checks. `flawed` switches the mistakes on."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"Bearer anna-token": "anna", "Bearer ben-token": "ben"}
ORDERS = {"/orders/17": ("anna", '{"id": 17, "note": "for-anna-only"}')}


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status: int, body: str, kind: str = "application/json", **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body.encode())

    def do_GET(self) -> None:
        self.server.seen.append((self.command, self.path))
        flawed, who = self.server.flawed, USERS.get(self.headers.get("Authorization", ""))
        if self.path == "/":
            extra = {"Set_Cookie": "session=abc; Path=/"} if flawed else {"Set_Cookie": "session=abc; HttpOnly; SameSite=Lax", "Content_Security_Policy": "default-src 'self'; frame-ancestors 'none'", "X_Content_Type_Options": "nosniff"}
            if flawed and self.headers.get("Origin"):
                extra |= {"Access_Control_Allow_Origin": self.headers["Origin"], "Access_Control_Allow_Credentials": "true"}
            self.answer(200, "<html>shop</html>", "text/html", **extra)
        elif self.path in ORDERS:
            owner, body = ORDERS[self.path]
            self.answer(200, body) if who == owner or who and flawed else self.answer(404 if who else 401, "{}")
        elif self.path == "/.env" and flawed:
            self.answer(200, "DB_PASSWORD=canary-live-value\n", "text/plain")
        elif self.path == "/away":
            self.answer(302, "", Location="http://127.0.0.1:1/other")
        elif self.path == "/broken":
            self.answer(500, "Traceback (most recent call last):")
        elif self.path == "/huge":
            self.answer(200, "x" * 3_000_000, "text/plain")
        else:
            self.answer(404, "Traceback (most recent call last):\n secret internals" if flawed else "not found", "text/plain")


@contextmanager
def shop(flawed: bool):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    server.flawed, server.seen = flawed, []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
