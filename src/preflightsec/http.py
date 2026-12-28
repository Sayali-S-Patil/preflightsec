"""Small HTTP client: never follows redirects on its own, caps body size, paces requests."""

from __future__ import annotations

import http.client
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message

from . import __version__

MAX_BODY = 8 * 1024 * 1024
USER_AGENT = f"preflightsec/{__version__} (security scan run by the site owner)"


class FetchError(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: Message
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "").lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type or self.body[:200].lstrip().lower().startswith((b"<!doctype", b"<html"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, timeout: float = 10, delay: float = 0.05) -> None:
        self.timeout = timeout
        self.delay = delay
        self.requests_sent = 0
        self.certificate_error = ""
        self._opener = self._build(ssl.create_default_context())

    @staticmethod
    def _build(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))

    def fetch(self, url: str, headers: dict[str, str] | None = None, data: bytes | None = None) -> Response:
        try:
            return self._fetch(url, headers, data)
        except FetchError as exc:
            if self.certificate_error or not isinstance(exc.__cause__, ssl.SSLCertVerificationError):
                raise
            # Remember the problem (it becomes a finding) and carry on so the other checks still run.
            self.certificate_error = exc.__cause__.verify_message
            self._opener = self._build(ssl._create_unverified_context())
            return self._fetch(url, headers, data)

    def _fetch(self, url: str, headers: dict[str, str] | None, data: bytes | None) -> Response:
        time.sleep(self.delay)
        self.requests_sent += 1
        try:
            request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, **(headers or {})})
            try:
                raw = self._opener.open(request, timeout=self.timeout)
            except urllib.error.HTTPError as error:
                raw = error  # 3xx/4xx/5xx are normal answers here
            with raw:
                return Response(url, raw.status, raw.headers, raw.read(MAX_BODY))
        except urllib.error.URLError as exc:
            cause = exc.reason if isinstance(exc.reason, Exception) else exc
            raise FetchError(f"{url}: {exc.reason}") from cause
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise FetchError(f"{url}: {exc}") from exc
