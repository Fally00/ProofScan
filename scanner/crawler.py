# M4(Haneen)
"""The only way the scanner sends requests: scoped, IP-pinned and rate limited."""

import socket
import ssl
import threading
import time
from dataclasses import dataclass, field, replace
from email.message import Message
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit
from urllib.request import Request as CookieRequest

import httpx

from scanner.scope import Scope, ValidatedTarget

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
REDIRECT_CODES = {301, 302, 303, 307, 308}
SECRET_HEADERS = {"cookie", "authorization", "proxy-authorization", "x-api-key"}
SECRET_WORDS = ("pass", "pwd", "token", "secret", "session", "sid", "auth", "key", "csrf", "code")
REDACTED = "[REDACTED]"


class HttpClientError(Exception):
    """A request could not be completed."""


@dataclass(frozen=True)
class HttpResponse:
    """Raw response for detectors. Pass sanitized() to the Evidence module."""

    method: str
    url: str
    status: int
    headers: list[tuple[str, str]] = field(repr=False)
    body: bytes = field(repr=False)
    truncated: bool
    request_headers: dict[str, str] = field(repr=False)
    request_body: bytes = field(repr=False)
    redirects: tuple[str, ...] = ()

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    def sanitized(self) -> "HttpResponse":
        headers = []
        for name, value in self.headers:
            if name.lower() == "set-cookie":
                first, sep, attrs = value.partition(";")
                value = f"{first.partition('=')[0]}={REDACTED}{sep}{attrs}"
            elif name.lower() == "location":
                value = _redact_url(value)
            elif name.lower() in SECRET_HEADERS:
                value = REDACTED
            headers.append((name, value))
        return replace(
            self,
            url=_redact_url(self.url),
            redirects=tuple(_redact_url(u) for u in self.redirects),
            headers=headers,
            request_headers={
                k: REDACTED if k.lower() in SECRET_HEADERS else v
                for k, v in self.request_headers.items()
            },
            request_body=_redact_pairs(self.request_body.decode(errors="replace")).encode(),
        )

    @property
    def text(self) -> str:
        charset = (self.header("content-type") or "").partition("charset=")[2]
        charset = charset.split(";")[0].strip(" \"'") or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


def _redact_pairs(encoded: str) -> str:
    pairs = parse_qsl(encoded, keep_blank_values=True)
    return urlencode([
        (k, REDACTED if any(w in k.lower() for w in SECRET_WORDS) else v)
        for k, v in pairs
    ], safe="[]")


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    return parts._replace(query=_redact_pairs(parts.query), fragment="").geturl()


class _CookieResponse:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self.message = Message()
        for name, value in pairs:
            self.message[name] = value

    def info(self) -> Message:
        return self.message


class _Deadline:
    def __init__(self, at: float) -> None:
        self.at = at
        self.expired = False
        self._sock = None
        self._timer = threading.Timer(self.remaining(), self._expire)
        self._timer.daemon = True
        self._timer.start()

    def remaining(self) -> float:
        return max(self.at - time.monotonic(), 0.001)

    def trace(self, event: str, info: dict) -> None:
        if event in ("connection.connect_tcp.complete", "connection.start_tls.complete"):
            self._sock = info["return_value"].get_extra_info("socket")
            if self.expired:
                self._shutdown()

    def _expire(self) -> None:
        self.expired = True
        self._shutdown()

    def _shutdown(self) -> None:
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cancel(self) -> None:
        self._timer.cancel()


class HttpClient:
    def __init__(
        self,
        scope: Scope,
        timeout: float = 10.0,
        requests_per_second: float = 5.0,
        max_redirects: int = 5,
        max_body_bytes: int = 2_000_000,
        allow_post: bool = False,
        transport: "httpx.BaseTransport | None" = None,
        total_timeout: float = 30.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        if ssl_context and not (
            ssl_context.check_hostname and ssl_context.verify_mode == ssl.CERT_REQUIRED
        ):
            raise ValueError("ssl_context must verify certificates and hostnames")
        self.total_timeout = total_timeout
        self._lock = threading.Lock()
        self.scope = scope
        self.max_redirects = max_redirects
        self.max_body_bytes = max_body_bytes
        self.timeout = timeout
        self.methods = SAFE_METHODS | ({"POST"} if allow_post else set())
        self._interval = 1 / requests_per_second
        self._next_slot = float("-inf")
        self._jar = CookieJar(DefaultCookiePolicy(
            strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain,
        ))
        options = dict(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            verify=ssl_context or True,
            cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
            limits=httpx.Limits(max_keepalive_connections=0),
        )
        if transport is not None:
            options["transport"] = transport
        self._client = httpx.Client(**options)

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def get(
        self,
        url: str,
        params: dict | None = None,
        redirect_filter: Callable[[str], bool] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, params=params, redirect_filter=redirect_filter)

    def request(
        self,
        method: str,
        url: str,
        params: dict | None = None,
        data: dict | None = None,
        headers: dict[str, str] | None = None,
        redirect_filter: Callable[[str], bool] | None = None,
    ) -> HttpResponse:
        method = method.upper()
        if method not in self.methods:
            raise HttpClientError(f"Method not allowed: {method}")
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        if "host" in headers:
            raise HttpClientError("The Host header cannot be overridden")
        if params:
            base = url.split("#")[0]
            url = f"{base}{'&' if '?' in base else '?'}{urlencode(params, doseq=True)}"
        body = b""
        if data is not None:
            body = urlencode(data, doseq=True).encode()
            headers["content-type"] = "application/x-www-form-urlencoded"

        history: list[str] = []
        deadline = time.monotonic() + self.total_timeout
        while True:
            response = self._send(method, url, headers, body, deadline)
            location = response.header("location")
            if response.status not in REDIRECT_CODES or not location:
                return replace(response, redirects=tuple(history))
            if len(history) >= self.max_redirects:
                raise HttpClientError("Too many redirects")
            next_url = self.scope.validate_redirect(url, location)
            if redirect_filter is not None and not redirect_filter(next_url):
                raise HttpClientError(f"Redirect blocked by filter: {next_url}")
            if self._origin(next_url) != self._origin(url):
                headers = {k: v for k, v in headers.items() if k not in SECRET_HEADERS}
            if response.status in (301, 302, 303) and method == "POST":
                method, body = "GET", b""
                headers.pop("content-type", None)
            elif body and self._origin(next_url) != self._origin(url):
                raise HttpClientError("Refusing to resend a request body to another origin")
            history.append(url)
            url = next_url

    @staticmethod
    def _origin(url: str) -> tuple:
        parts = urlsplit(url)
        default = 443 if parts.scheme.lower() == "https" else 80
        return parts.scheme.lower(), parts.hostname, parts.port or default

    def _wait(self, deadline: float) -> None:
        with self._lock:
            slot = max(time.monotonic(), self._next_slot)
            if slot >= deadline:
                raise HttpClientError("Total timeout exceeded")
            self._next_slot = slot + self._interval
        time.sleep(max(slot - time.monotonic(), 0))

    def _send(
        self, method: str, url: str, headers: dict, body: bytes, deadline: float
    ) -> HttpResponse:
        target = self.scope.resolve(url)
        sent = {"user-agent": "ProofScan/0.1", "accept-encoding": "identity", **headers}
        if "cookie" not in sent:
            probe = CookieRequest(url)
            self._jar.add_cookie_header(probe)
            if probe.has_header("Cookie"):
                sent["cookie"] = probe.get_header("Cookie")
        sent["host"] = target.host_header

        error: Exception | None = None
        for address in target.addresses:
            self._wait(deadline)
            watch = _Deadline(deadline)
            try:
                return self._send_to(address, target, method, url, sent, body, watch)
            except (httpx.HTTPError, OSError) as exc:
                if watch.expired or time.monotonic() >= deadline:
                    raise HttpClientError("Total timeout exceeded") from exc
                if not isinstance(exc, httpx.ConnectError):
                    raise HttpClientError(f"Request failed: {exc}") from exc
                error = exc
            finally:
                watch.cancel()
        raise HttpClientError(f"Cannot connect to {target.host}: {error}")

    def _send_to(
        self, address: str, target: ValidatedTarget, method: str, url: str,
        sent: dict, body: bytes, watch: _Deadline,
    ) -> HttpResponse:
        request = self._client.build_request(
            method, target.pinned_url(address), headers=sent, content=body or None,
            extensions={"sni_hostname": target.host, "trace": watch.trace},
            timeout=min(self.timeout, watch.remaining()),
        )
        response = self._client.send(request, stream=True)
        try:
            content = bytearray()
            for chunk in response.iter_bytes():
                content += chunk
                if len(content) > self.max_body_bytes:
                    break
                if time.monotonic() >= watch.at:
                    raise HttpClientError("Total timeout exceeded")
            pairs = list(response.headers.multi_items())
        finally:
            response.close()
        if watch.expired:
            raise HttpClientError("Total timeout exceeded")
        self._jar.extract_cookies(_CookieResponse(pairs), CookieRequest(url))
        return HttpResponse(
            method, url, response.status_code, pairs,
            bytes(content[: self.max_body_bytes]), len(content) > self.max_body_bytes,
            dict(sent), body,
        )