"""A deliberately vulnerable site and a careful one, for tests and demos.

Run `python tests/demo_site.py` and scan http://127.0.0.1:8765. Local use only.
All keys are fake and assembled at runtime so secret scanners do not flag this repo.
"""

from __future__ import annotations

import json
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

FAKE_STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
FAKE_OPENAI = "sk-" + "proj-" + "aB3dE5gH7jK9mN1pQ3sT5vW7"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def reply(self, status: int, body: str, kind: str = "text/html", **headers: str) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(data)


class VulnerableSite(_Handler):
    visited: list[str] = []

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.visited.append(parts.path)
        origin = self.headers.get("Origin")
        cors = {"Access_Control_Allow_Origin": origin, "Access_Control_Allow_Credentials": "true"} if origin else {}
        if parts.path == "/":
            self.reply(200, '<!doctype html><script src="/assets/app.js"></script><a href="/search?q=hi">s</a>'
                            '<a href="/login?next=/">l</a><a href="/logout">out</a><a href="/files/">f</a>',
                       Set_Cookie="session=abc; Path=/", X_Powered_By="Express/4.17.1", **cors)
        elif parts.path == "/assets/app.js":
            self.reply(200, f'const k="{FAKE_STRIPE}";import("./chunk.js");fetch("/api/users");fetch("/api/delete-all")\n'
                            '//# sourceMappingURL=app.js.map', "text/javascript")
        elif parts.path == "/assets/chunk.js":
            self.reply(200, f'const o="{FAKE_OPENAI}"', "text/javascript")
        elif parts.path == "/assets/app.js.map":
            self.reply(200, '{"version":3,"mappings":"AAAA"}', "application/json")
        elif parts.path == "/search":
            self.reply(200, f"<!doctype html><p>Results for {query.get('q', '')}</p>")
        elif parts.path == "/login":
            if query.get("next", "/") != "/":
                self.reply(302, "", Location=query["next"])
            else:
                self.reply(200, '<!doctype html><form><input name="p" type="password"></form>')
        elif parts.path == "/files/":
            self.reply(200, "<!doctype html><title>Index of /files</title>")
        elif parts.path == "/.env":
            self.reply(200, "DATABASE_PASSWORD=hunter2\n", "text/plain")
        elif parts.path == "/.git/HEAD":
            self.reply(200, "ref: refs/heads/main\n", "text/plain")
        elif parts.path == "/admin":
            self.reply(200, "<!doctype html><h1>Admin dashboard</h1><table></table>")
        elif parts.path == "/api/users":
            self.reply(200, json.dumps([{"id": 1, "email": "ann@example.com"}]), "application/json")
        else:
            self.reply(500, "Traceback (most recent call last):\n  File app.py")

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/graphql":
            self.reply(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "application/json")
        else:
            self.reply(404, "")


class SafeSite(_Handler):
    """Behaves like a typical single-page app: unknown paths return index.html with status 200."""

    def version_string(self) -> str:
        return "web"

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        secure = {
            "Content_Security_Policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
            "X_Content_Type_Options": "nosniff", "Referrer_Policy": "same-origin", "Permissions_Policy": "camera=()"}
        if parts.path == "/assets/app.js":
            self.reply(200, 'fetch("/api/posts")', "text/javascript", **secure)
        elif parts.path == "/admin":
            self.reply(200, '<!doctype html><title>Admin</title><h1>Sign in</h1><input type="password">', **secure)
        elif parts.path == "/api/admin":
            self.reply(200, '{"error": "Not allowed"}', "application/json", **secure)
        elif parts.path == "/api/posts":
            self.reply(200, json.dumps([{"id": 1, "title": "Hello", "email": None}]), "application/json", **secure)
        else:
            q = escape(parse_qs(parts.query).get("q", [""])[0])
            self.reply(200, f'<!doctype html><script src="/assets/app.js"></script><a href="/?q=a">x</a>{q}'
                            '<form method="post"><input type="password"></form>',
                       Set_Cookie="session=abc; HttpOnly; Secure; SameSite=Lax", **secure)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(404, "")


def serve(handler: type[_Handler], port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


if __name__ == "__main__":
    print("Vulnerable demo site on http://127.0.0.1:8765 (Ctrl+C to stop)")
    serve(VulnerableSite, 8765).serve_forever()
