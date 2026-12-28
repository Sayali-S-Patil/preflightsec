"""Scan a running website.

Default checks only send ordinary GET requests. Checks that probe for access or
injection live in the `_active_*` methods and run only with --active. Nothing here
writes data, guesses passwords, or sends load.
"""

from __future__ import annotations

import json
import re
import secrets as token
import socket
import ssl
import time
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from .http import Client, FetchError, Response
from .platforms import adapt, detect
from .rules import ScanResult
from .secrets import find_secrets, find_supabase

MAX_SCRIPTS = 60
_ENV_FILE = re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S", re.M)

# path -> (what real content looks like, severity). Many apps answer every path with
# index.html and status 200, so matching the content is what prevents false alarms.
EXPOSED: dict[str, tuple[re.Pattern[str], str]] = {
    "/.env": (_ENV_FILE, "critical"),
    "/.env.local": (_ENV_FILE, "critical"),
    "/.env.production": (_ENV_FILE, "critical"),
    "/.git/HEAD": (re.compile(r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"), "critical"),
    "/.npmrc": (re.compile(r"_authToken\s*="), "critical"),
    "/backup.sql": (re.compile(r"CREATE TABLE|INSERT INTO", re.I), "critical"),
    "/dump.sql": (re.compile(r"CREATE TABLE|INSERT INTO", re.I), "critical"),
    "/database.sqlite": (re.compile(r"\ASQLite format 3"), "critical"),
    "/db.sqlite3": (re.compile(r"\ASQLite format 3"), "critical"),
    "/wp-config.php.bak": (re.compile(r"DB_PASSWORD"), "critical"),
    "/docker-compose.yml": (re.compile(r"^services:", re.M), "medium"),
    "/phpinfo.php": (re.compile(r"<title>.*phpinfo\(\)", re.I), "high"),
    "/server-status": (re.compile(r"Apache Server Status"), "medium"),
    "/actuator/env": (re.compile(r'"propertySources"'), "high"),
    "/debug/pprof/": (re.compile(r"/debug/pprof/"), "medium"),
    "/openapi.json": (re.compile(r'"openapi"\s*:'), "info"),
    "/.DS_Store": (re.compile(r"\A\x00\x00\x00\x01Bud1"), "low"),
}
_HTML_EXPECTED = {"/phpinfo.php", "/server-status", "/debug/pprof/"}

_STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|You're seeing this error because you have <code>DEBUG = True"
    r"|\bat [\w.<>]+ \((?:/|[A-Z]:\\|file:)[^)]+:\d+:\d+\)|Whoops, looks like something went wrong"
    r"|Fatal error</b>:.* on line <b>|Werkzeug Debugger")
# Following these could change something, even with a GET.
_UNSAFE_PATH = re.compile(
    r"log-?out|sign-?out|delete|remove|destroy|cancel|unsubscribe|purge|reset|revoke|cron|webhook|send|charge|pay\b", re.I)
_PRIVATE_FIELD = re.compile(
    r"^(?:e_?mail(?:_?address)?|phone(?:_?number)?|password(?:_?hash)?|passwd|address|street|birth_?date|date_?of_?birth|dob|ssn"
    r"|(?:access|refresh|reset|api|auth)_?(?:token|key)|secret|stripe_?customer_?id|ip_?address|iban)$", re.I)
_REDIRECT_PARAM = re.compile(r"^(?:next|url|redirect(?:_?(?:to|url|uri))?|return(?:_?(?:to|url))?|continue|callback_?url|dest(?:ination)?)$", re.I)
_ADMIN_PATHS = ("/admin", "/admin/dashboard", "/admin/users", "/api/admin", "/api/admin/users")
_LOGIN_WORDS = re.compile(r"type=[\"']?password|log ?in|sign ?in|unauthori[sz]ed|forbidden|access denied", re.I)
_SESSION_COOKIE = re.compile(r"sess|auth|token|jwt|sid\b", re.I)


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href") and (a.get("rel") == "modulepreload" or a.get("as") == "script"):
            self.scripts.append(a["href"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "").lower(), "password": False})
        elif tag == "input" and a.get("type", "").lower() == "password" and self.forms:
            self.forms[-1]["password"] = True


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").removeprefix("www.")


def private_fields(value: object, depth: int = 0) -> set[str]:
    """Names of private-looking JSON fields that actually hold a value."""
    found: set[str] = set()
    if depth > 6:
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if _PRIVATE_FIELD.match(str(key)) and isinstance(item, (str, int)) and not isinstance(item, bool) and item:
                found.add(str(key))
            found |= private_fields(item, depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            found |= private_fields(item, depth + 1)
    return found


class WebScanner:
    def __init__(self, url: str, *, active: bool = False, max_pages: int = 20, client: Client | None = None,
                 log: Callable[[str], None] = lambda message: None) -> None:
        self.start = url if "://" in url else f"https://{url}"
        self.active = active
        self.max_pages = max_pages
        self.client = client or Client()
        self.log = log
        self.result = ScanResult()
        self.origin = ""
        self.pages: list[Response] = []
        self.links: set[str] = set()
        self.scripts: dict[str, str] = {}

    # ---- helpers -----------------------------------------------------------
    def _get(self, url: str, **headers: str) -> Response | None:
        try:
            return self.client.fetch(url, headers=headers)
        except FetchError as exc:
            self._failed.append(str(exc))
            return None

    def _same_site(self, url: str) -> bool:
        return url.startswith(("http://", "https://")) and urlsplit(url).netloc == urlsplit(self.origin).netloc

    def _open(self, url: str) -> Response:
        """Follow redirects, but only within the site the user asked for."""
        for _ in range(6):
            response = self.client.fetch(url)
            target = response.headers.get("Location")
            if response.status not in (301, 302, 303, 307, 308) or not target:
                return response
            target = urljoin(url, target)
            if _host(target) != _host(self.start):
                raise FetchError(f"{url} redirects to another site ({_host(target)}). "
                                 "If you own that site too, scan it directly.")
            url = target
        raise FetchError(f"{self.start}: too many redirects")

    # ---- entry point -------------------------------------------------------
    def run(self) -> ScanResult:
        self._failed: list[str] = []
        home = self._open(self.start)
        parts = urlsplit(home.url)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        if home.status in (401, 403, 429, 503):
            self.result.not_checked.append(
                f"The home page answered HTTP {home.status}, so a login or bot protection may have hidden "
                "most of the site from this scan.")

        if home.status < 400:
            self.result.scopes.add("web")
        steps: list[tuple[str, Callable[[], None]]] = [
            ("HTTPS and certificate", self._check_transport),
            ("Security headers", lambda: self._check_headers(home)),
            ("Cross-origin access (CORS)", self._check_cors),
            ("Pages, links and forms", lambda: self._crawl(home)),
            ("Secrets and source maps in JavaScript", self._check_scripts),
            ("Exposed private files", self._check_exposed),
            ("Error pages", self._check_errors),
        ]
        if self.active:
            self.result.scopes.add("active")
            steps += [
                ("Anonymous database access", self._active_database),
                ("API endpoints without login", self._active_api),
                ("Admin pages without login", self._active_admin),
                ("Unescaped input and open redirects", self._active_params),
            ]
        else:
            self.result.not_checked.append(
                "Anonymous database access, API endpoints without login, XSS and open redirects "
                "(run again with --active on a site you own).")
        for name, step in steps:
            self.log(name)
            before = len(self._failed)
            step()
            failures = len(self._failed) - before
            self.result.checked.append(name + (f" ({failures} request(s) failed)" if failures else ""))

        platform = detect(home.headers)
        if platform:
            adapt(self.result, platform)
        self.result.checked.append(
            f"{self.client.requests_sent} requests, {len(self.pages)} page(s), {len(self.scripts)} script file(s)")
        self.result.not_checked.append(
            "Anything behind a login, whether one user can open another user's data, password rate limits, "
            "and business logic such as price checks. These need a person or a test account.")
        return self.result

    # ---- default checks ----------------------------------------------------
    def _check_transport(self) -> None:
        parts = urlsplit(self.origin)
        if parts.hostname in ("localhost", "127.0.0.1", "::1"):
            self.result.not_checked.append("HTTPS, because this is a local address.")
            return
        self.result.scopes.add("https")
        if parts.scheme == "http":
            self.result.add("no-https", self.origin)
            return
        if self.client.certificate_error:
            self.result.add("bad-certificate", self.origin, self.client.certificate_error)
        else:
            try:
                context = ssl.create_default_context()
                with socket.create_connection((parts.hostname, parts.port or 443), timeout=10) as sock, \
                        context.wrap_socket(sock, server_hostname=parts.hostname) as tls:
                    expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                days = int((expires - time.time()) / 86400)
                if days < 14:
                    self.result.add("cert-expiring", self.origin, f"{days} day(s) left")
            except (OSError, KeyError) as exc:
                self._failed.append(str(exc))
        if parts.port in (None, 443):
            try:
                plain = self.client.fetch(f"http://{parts.hostname}/")
            except FetchError:
                return  # port 80 closed: nothing is served over HTTP
            if not (300 <= plain.status < 400 and plain.headers.get("Location", "").startswith("https://")) \
                    and plain.status < 400:
                self.result.add("no-https-redirect", f"http://{parts.hostname}/", f"HTTP {plain.status}")

    def _check_headers(self, home: Response) -> None:
        h, url = home.headers, home.url
        csp = ", ".join(h.get_all("Content-Security-Policy") or [])
        if not csp and not re.search(r"<meta[^>]+http-equiv=[\"']?content-security-policy", home.text, re.I):
            self.result.add("no-csp", url)
        elif csp:
            match = re.search(r"script-src(?:-elem)?\s+([^;,]*)", csp) or re.search(r"default-src\s+([^;,]*)", csp)
            sources = match.group(1).split() if match else ["*"]
            strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")) for s in sources)
            weak = [s for s in sources if s in ("*", "http:", "https:", "'unsafe-eval'")
                    or (s == "'unsafe-inline'" and not strict)]
            if weak:
                self.result.add("weak-csp", url, "scripts allowed from: " + " ".join(weak))
        if "frame-ancestors" not in csp and not h.get("X-Frame-Options"):
            self.result.add("clickjacking", url)
        if h.get("X-Content-Type-Options", "").lower() != "nosniff":
            self.result.add("no-nosniff", url)
        if url.startswith("https://") and not h.get("Strict-Transport-Security"):
            self.result.add("no-hsts", url)
        extra = [name for name in ("Referrer-Policy", "Permissions-Policy") if not h.get(name)]
        if extra:
            self.result.add("extra-headers", url, ", ".join(extra))
        for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
            if re.search(r"\d+\.\d+", h.get(name, "")):
                self.result.add("version-leak", url, f"{name}: {h[name]}")

    def _check_cookies(self, page: Response) -> None:
        for cookie in page.headers.get_all("Set-Cookie") or []:
            name = cookie.split("=", 1)[0].strip()
            flags = {part.strip().split("=")[0].lower() for part in cookie.split(";")[1:]}
            wanted = ["HttpOnly", "SameSite"] + (["Secure"] if page.url.startswith("https://") else [])
            missing = [flag for flag in wanted if flag.lower() not in flags]
            if missing:
                login = bool(_SESSION_COOKIE.search(name)) and not re.search(r"csrf|xsrf", name, re.I)
                serious = login and ("HttpOnly" in missing or "Secure" in missing)
                self.result.add("cookie-flags", self.origin, f"{name}: missing {', '.join(missing)}",
                                severity="medium" if serious else "low")

    def _check_cors(self) -> None:
        evil = "https://preflightsec-test.example"
        for path in ("/", "/api"):
            response = self._get(self.origin + path, Origin=evil)
            if response and response.headers.get("Access-Control-Allow-Origin") == evil \
                    and response.headers.get("Access-Control-Allow-Credentials", "").lower() == "true":
                self.result.add("cors-any", response.url, f"Access-Control-Allow-Origin: {evil}")

    def _crawl(self, home: Response) -> None:
        queue, seen = [home.url], {home.url}
        script_urls: list[str] = []
        while queue and len(self.pages) < self.max_pages:
            url = queue.pop(0)
            page = home if url == home.url else self._get(url)
            if page is None:
                continue
            if page.status in (301, 302, 303, 307, 308):
                target = urljoin(url, page.headers.get("Location", "")).split("#")[0]
                if self._same_site(target) and target not in seen and not _UNSAFE_PATH.search(target):
                    seen.add(target)
                    queue.append(target)
                self._check_cookies(page)
                continue
            self._check_cookies(page)
            if not page.is_html:
                continue
            self.pages.append(page)
            self._scan_text(page.text, url)
            if re.search(r"<title>\s*(?:Index of /|Directory listing for)", page.text, re.I):
                self.result.add("directory-listing", url)
            parsed = _Page()
            parsed.feed(page.text)
            for src in parsed.scripts:
                full = urljoin(url, src)
                if full.startswith("http://") and url.startswith("https://"):
                    self.result.add("mixed-content", url, full)
                script_urls.append(full)
            for form in parsed.forms:
                action = urljoin(url, form["action"])
                if action.startswith("http://") and url.startswith("https://"):
                    self.result.add("insecure-form", url, action)
                # Without a method, a form is GET, but on pages with scripts JavaScript usually handles it.
                if form["password"] and (form["method"] == "get" or (not form["method"] and not parsed.scripts)):
                    self.result.add("password-get", url)
            for href in parsed.links:
                try:
                    full = urljoin(url, href).split("#")[0]
                except ValueError:
                    continue
                if self._same_site(full) and not _UNSAFE_PATH.search(full):
                    self.links.add(full)
                    if full not in seen and not re.search(r"\.(?:png|jpe?g|gif|svg|webp|pdf|zip|mp4|css|ico)$", full, re.I):
                        seen.add(full)
                        queue.append(full)
        if queue:
            self.result.not_checked.append(
                f"{len(queue)} more page(s) beyond the {self.max_pages}-page limit (raise it with --max-pages).")
        self._script_queue = list(dict.fromkeys(script_urls))

    def _scan_text(self, text: str, location: str) -> None:
        for secret in find_secrets(text):
            self.result.add("secret-in-page", location, f"{secret.name}: {secret.redacted}", severity=secret.severity)

    def _check_scripts(self) -> None:
        queue, seen, external = self._script_queue, set(self._script_queue), set()
        while queue and len(self.scripts) < MAX_SCRIPTS:
            url = queue.pop(0)
            if not self._same_site(url):
                external.add(urlsplit(url).netloc)
                continue
            response = self._get(url)
            if response is None or response.status != 200 or response.is_html:
                continue
            text = self.scripts[url] = response.text
            self._scan_text(text, url)
            # Lazy-loaded chunks are only named inside other scripts.
            for path in re.findall(r"[\"'`]((?:\./|/)?(?:[\w@.-]+/)*[\w@.~-]+\.m?js)[\"'`]", text):
                if path.startswith("static/chunks/"):
                    path = "/_next/" + path
                elif path.startswith("assets/"):
                    path = "/" + path
                elif not path.startswith(("/", "./")):
                    continue
                full = urljoin(url, path)
                if full not in seen and self._same_site(full):
                    seen.add(full)
                    queue.append(full)
            match = re.search(r"//[#@]\s*sourceMappingURL=(\S+)\s*\Z", text)
            if match and not match.group(1).startswith("data:"):
                map_url = urljoin(url, match.group(1))
                source_map = self._get(map_url) if self._same_site(map_url) else None
                if source_map and source_map.status == 200 and '"mappings"' in source_map.text:
                    self.result.add("source-map", map_url)
                    self._scan_text(source_map.text, map_url)
        if queue:
            self.result.not_checked.append(f"{len(queue)} script file(s) beyond the limit of {MAX_SCRIPTS}.")
        if external:
            self.result.not_checked.append("Scripts hosted on other domains: " + ", ".join(sorted(external)) + ".")

    def _check_exposed(self) -> None:
        for path, (pattern, severity) in EXPOSED.items():
            response = self._get(self.origin + path)
            if response is None or response.status != 200 or (response.is_html and path not in _HTML_EXPECTED):
                continue
            if pattern.search(response.text):
                if path == "/openapi.json":
                    self.result.add("exposed-file", response.url, "API documentation is public", severity=severity,
                                    title="API documentation is public",
                                    fix="Fine if intended. Otherwise turn off docs in production, and check every listed endpoint needs login.")
                else:
                    self.result.add("exposed-file", response.url, f"{len(response.body)} bytes returned", severity=severity)

    def _check_errors(self) -> None:
        for path in (f"/preflightsec-{token.token_hex(6)}", "/%E0%A4%A"):
            response = self._get(self.origin + path)
            if response:
                match = _STACK_TRACE.search(response.text)
                if match:
                    self.result.add("debug-error", response.url, match.group()[:120])

    # ---- active checks (site owner only) ------------------------------------
    def _all_text(self) -> str:
        return "\n".join([*(p.text for p in self.pages), *self.scripts.values()])

    def _active_database(self) -> None:
        text = self._all_text()
        supabase = find_supabase(text)
        if supabase:
            base, key = supabase
            auth = {"apikey": key, **({"Authorization": f"Bearer {key}"} if key.startswith("eyJ") else {})}
            tables = sorted(set(re.findall(r"\.from\(\s*[\"'`]([A-Za-z_]\w*)[\"'`]\s*\)", text)))
            if not tables:
                self.result.not_checked.append("Supabase was found, but no table names were visible to test.")
            for table in tables[:50]:
                self.result.scopes.add("database")
                response = self._get(f"{base}/rest/v1/{quote(table)}?select=*&limit=1", **auth)
                try:
                    rows = json.loads(response.text) if response and response.status == 200 else None
                except ValueError:
                    rows = None
                if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                    private = private_fields(rows[0])
                    self.result.add("open-table", f"{base} table '{table}'",
                                    "columns: " + ", ".join(list(rows[0])[:12]),
                                    severity="critical" if private else "medium")
        for base in sorted(set(re.findall(
                r"https://[a-z0-9-]+(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)", text)))[:3]:
            response = self._get(f"{base}/.json?shallow=true")
            self.result.scopes.add("database")
            if response and response.status == 200 and response.text.strip() not in ("", "null"):
                self.result.add("open-firebase", base)

    def _active_api(self) -> None:
        paths = set(re.findall(r"[\"'`](/api/[A-Za-z0-9_\-/]+)[\"'`?]", self._all_text()))
        for path in sorted(p for p in paths if not _UNSAFE_PATH.search(p))[:50]:
            response = self._get(self.origin + path, Accept="application/json")
            if not response or response.status != 200 or "json" not in response.content_type:
                continue
            try:
                fields = private_fields(json.loads(response.text))
            except ValueError:
                continue
            if fields:
                self.result.add("open-api", response.url, "fields: " + ", ".join(sorted(fields)))
        query = json.dumps({"query": "{__schema{queryType{name}}}"}).encode()
        for path in ("/graphql", "/api/graphql"):
            try:
                response = self.client.fetch(self.origin + path, {"Content-Type": "application/json"}, query)
            except FetchError as exc:
                self._failed.append(str(exc))
                continue
            if response.status == 200 and '"queryType"' in response.text and "json" in response.content_type:
                self.result.add("graphql-introspection", response.url)

    def _active_admin(self) -> None:
        # Single-page apps answer every path with the same shell; that is not an open admin page.
        shell = self._get(f"{self.origin}/preflightsec-{token.token_hex(6)}")
        for path in _ADMIN_PATHS:
            response = self._get(self.origin + path)
            if not response or response.status != 200 or (shell and response.body == shell.body):
                continue
            if "json" in response.content_type:
                try:
                    data = json.loads(response.text)
                except ValueError:
                    continue
                if isinstance(data, dict) and {k.lower() for k in data} & {"error", "message", "errors"}:
                    continue
                opened = bool(data)
            else:
                heading = re.search(r"<(title|h1)\b[^>]*>[^<]*(?:admin|dashboard)", response.text, re.I)
                opened = bool(heading) and not _LOGIN_WORDS.search(response.text)
            if opened:
                self.result.add("open-admin", response.url)

    def _active_params(self) -> None:
        targets: dict[tuple[str, str], str] = {}
        for url in sorted(self.links | {p.url for p in self.pages}):
            parts = urlsplit(url)
            for name, _ in parse_qsl(parts.query, keep_blank_values=True):
                targets.setdefault((parts.path, name), url)
        for name in ("q", "search", "error", "message"):
            targets.setdefault(("/", name), self.origin + "/")
        for path in {urlsplit(p.url).path for p in self.pages if re.search(r"log-?in|sign-?in|auth", p.url, re.I)}:
            for name in ("next", "redirect", "returnTo", "callbackUrl"):
                targets.setdefault((path, name), self.origin + path)

        if len(targets) > 80:
            self.result.not_checked.append(f"{len(targets) - 80} URL parameter(s) beyond the limit of 80.")
        for (_, name), url in list(targets.items())[:80]:
            parts = urlsplit(url)
            others = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]

            def with_value(value: str) -> str:
                return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode([*others, (name, value)]), ""))

            mark = "pf" + token.token_hex(4)
            response = self._get(with_value(f"{mark}<i>\"'"))
            if response and response.is_html and f"{mark}<i>" in response.text:
                self.result.add("reflected-input", urlunsplit((*parts[:3], "", "")), f"parameter: {name}")
            if _REDIRECT_PARAM.match(name):
                response = self._get(with_value("https://example.com/preflightsec"))
                location = response.headers.get("Location", "") if response else ""
                if urlsplit(location).hostname == "example.com":
                    self.result.add("open-redirect", urlunsplit((*parts[:3], "", "")), f"parameter: {name}")
