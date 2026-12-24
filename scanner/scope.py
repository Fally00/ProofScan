# M4(Haneen)
"""Scope enforcement: decides whether a URL may be scanned (with SSRF protection)."""

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import SplitResult, unquote, urljoin, urlsplit

Resolver = Callable[[str, int], list[str]]

DEFAULT_PORTS = {"http": 80, "https": 443}

METADATA_IPS = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254",
    "100.100.100.200", "168.63.129.16", "192.0.0.192",
))
METADATA_HOSTS = frozenset({"metadata", "metadata.google.internal", "metadata.goog"})

TRANSITION_NETS = tuple(ipaddress.ip_network(n) for n in (
    "2002::/16", "2001::/32", "64:ff9b::/96", "64:ff9b:1::/48", "::/96",
))
LAB_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7",
))
LABEL = re.compile(r"[a-z0-9_-]{1,63}")
NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")


class ScopeError(ValueError):
    """Raised when a URL is outside the authorized scope."""


@dataclass(frozen=True)
class ValidatedTarget:
    """A URL that passed validation, with the addresses that were checked."""

    url: str
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]

    @property
    def host_header(self) -> str:
        """Value for the Host header (original hostname, not the IP)."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    def pinned_url(self, address: str | None = None) -> str:
        """The URL with its hostname replaced by a validated IP address."""
        address = address or self.addresses[0]
        if address not in self.addresses:
            raise ScopeError(f"Address was not validated: {address}")
        netloc = f"[{address}]" if ":" in address else address
        parts = urlsplit(self.url)
        return parts._replace(netloc=f"{netloc}:{self.port}", fragment="").geturl()


def _resolve(host: str, port: int) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def _check_characters(url: str) -> None:
    if "\\" in url or any(c.isspace() or not c.isprintable() for c in url):
        raise ScopeError("URL contains forbidden characters")


def _normalize_host(host: str) -> str:
    """Lowercase, strip the trailing dot and reject ambiguous host spellings."""
    if not host.isascii():
        raise ScopeError("Non-ASCII hostname: use its punycode (xn--) form")
    host = host.lower().removesuffix(".")
    if ":" in host:
        if "%" in host:
            raise ScopeError("IPv6 zone identifiers are not allowed")
        try:
            return ipaddress.IPv6Address(host).compressed
        except ValueError as exc:
            raise ScopeError(f"Invalid IPv6 address: {host}") from exc
    labels = host.split(".")
    if not all(LABEL.fullmatch(label) for label in labels):
        raise ScopeError(f"Invalid hostname: {host!r}")
    if NUMERIC_LABEL.fullmatch(labels[-1]):
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError as exc:
            raise ScopeError(f"Ambiguous numeric host: {host}") from exc
    return host


def _parse(url: str) -> tuple[SplitResult, str, str, int]:
    """Return (parts, scheme, host, port) or raise ScopeError."""
    _check_characters(url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"Invalid URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ScopeError("Only http and https are allowed")
    if "@" in parts.netloc:
        raise ScopeError("Credentials inside the URL are not allowed")
    if not parts.hostname:
        raise ScopeError("URL has no host")
    if port == 0:
        raise ScopeError("Port 0 is not allowed")
    host = _normalize_host(parts.hostname)
    return parts, scheme, host, DEFAULT_PORTS[scheme] if port is None else port


def _normalize_path(path: str) -> str:
    """Canonical form used to compare a path with the exclusion list."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        raise ScopeError("Path is encoded too many times")
    segments = [s.split(";")[0] for s in path.replace("\\", "/").split("/")]
    if any(s in (".", "..") for s in segments):
        raise ScopeError("Dot segments are not allowed in the path")
    return "/" + "/".join(s for s in segments if s).lower()


class Scope:
    """The authorized scan scope: allowed origins minus excluded paths."""

    def __init__(
        self,
        allowed_urls: list[str],
        allow_private: bool = False,
        resolver: Resolver = _resolve,
        excluded_paths: Iterable[str] = (),
    ) -> None:
        self.allowed = {_parse(u)[1:] for u in allowed_urls}
        self.allow_private = allow_private
        self.resolver = resolver
        if isinstance(excluded_paths, str):
            raise ScopeError("excluded_paths must be a list, not a string")
        self.excluded: set[str] = set()
        for path in excluded_paths:
            if not path.startswith("/") or "?" in path or "#" in path:
                raise ScopeError(f"Excluded path must be a plain path starting with '/': {path}")
            self.excluded.add(_normalize_path(path))

    def resolve(self, url: str) -> ValidatedTarget:
        """Validate a URL and return it with the checked IP addresses."""
        parts, scheme, host, port = _parse(url)
        if (scheme, host, port) not in self.allowed:
            raise ScopeError(f"Out of scope: {scheme}://{host}:{port}")
        if host in METADATA_HOSTS:
            raise ScopeError(f"Blocked metadata hostname: {host}")
        path = _normalize_path(parts.path)
        for excluded in self.excluded:
            if path == excluded or path.startswith(excluded.rstrip("/") + "/"):
                raise ScopeError(f"Excluded path: {excluded}")
        try:
            addresses = self.resolver(host, port)
        except (OSError, UnicodeError) as exc:
            raise ScopeError(f"Cannot resolve host: {host}") from exc
        if not addresses:
            raise ScopeError(f"Cannot resolve host: {host}")
        checked = tuple(dict.fromkeys(self._check_ip(a) for a in addresses))
        return ValidatedTarget(url, scheme, host, port, checked)

    def validate(self, url: str) -> str:
        """Return the URL if it is in scope, otherwise raise ScopeError."""
        return self.resolve(url).url

    def is_allowed(self, url: str) -> bool:
        """Boolean form of validate()."""
        try:
            self.validate(url)
            return True
        except ScopeError:
            return False

    def validate_redirect(self, current_url: str, location: str) -> str:
        """Check a redirect target (may be relative) before following it."""
        if not location:
            raise ScopeError("Redirect has no Location")
        _check_characters(location)
        try:
            target = urljoin(current_url, location)
        except ValueError as exc:
            raise ScopeError(f"Invalid redirect: {exc}") from exc
        return self.validate(target)

    def _check_ip(self, address: str) -> str:
        """Return the canonical address if connecting to it is permitted."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ScopeError(f"Invalid address from resolver: {address}") from exc
        if ip.version == 6 and "%" in address:
            raise ScopeError(f"Blocked scoped address: {address}")
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip in METADATA_IPS:
            raise ScopeError(f"Blocked metadata address: {ip}")
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or getattr(ip, "is_site_local", False):
            raise ScopeError(f"Blocked address: {ip}")
        if any(ip in net for net in LAB_NETS):
            if self.allow_private:
                return str(ip)
            raise ScopeError(f"Private address (lab mode is off): {ip}")
        if any(ip in net for net in TRANSITION_NETS):
            raise ScopeError(f"Blocked IPv6 transition address: {ip}")
        if ip.is_global and not ip.is_reserved:
            return str(ip)
        raise ScopeError(f"Non-public address: {ip}")