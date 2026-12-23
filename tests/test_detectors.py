# M4(Haneen)
import html
import ssl
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from scanner.crawler import CrawlResult
from scanner.detectors import (ActiveDetector, _targets, check_cookies, check_disclosure,
                               check_headers, check_tls, run_detectors)
from scanner.http_client import HttpClient, HttpResponse
from scanner.scope import Scope, ScopeError

URL = "https://example.com/search"


def page(url=URL, body="", headers=()):
    return HttpResponse("GET", url, 200, [("content-type", "text/html"), *headers],
                        body.encode(), False, {}, b"")


class FakeClient:
    def __init__(self, render):
        self.render = render
        self.requested = []

    def get(self, url, redirect_filter=None):
        self.requested.append(url)
        value = parse_qs(urlsplit(url).query)["q"][0]
        return page(url, self.render(value))


def scan(render):
    crawl = CrawlResult(params={URL: {"q"}})
    return run_detectors(crawl, FakeClient(render))


def test_vulnerable():
    found = scan(lambda v: v + (" You have an error in your SQL syntax" if v.endswith("1'") else ""))
    assert sorted(f.type for f in found) == ["sqli", "xss"]


def test_safe_page():
    assert scan(html.escape) == []


def test_passive():
    weak = page(headers=[("set-cookie", "sid=SECRET")])
    assert len(check_headers(weak)) == 5
    finding = check_cookies(weak)[0]
    assert finding.parameter == "sid" and "SECRET" not in str(finding)


def test_plain_http():
    scope = Scope(["http://example.com"], resolver=lambda h, p: ["93.184.216.34"])
    assert check_tls("http://example.com/", scope)[0].type == "tls"


def test_snippet_and_url_are_redacted():
    body = ('password=SECRET1 {"api_key": "SECRET2"} admin@example.com '
            '<input name="x" value="SECRET3"> Traceback (most recent call last)')
    found = check_disclosure(page(URL + "?q=bob@example.com", body))
    text = str(found)
    assert "SECRET" not in text and "@example.com" not in text and "Traceback" in text


def test_sensitive_params_never_sent():
    client = FakeClient(html.escape)
    detector = ActiveDetector(client)
    detector.test(URL, {"q": "1", "csrf_token": "SECRET", "apiKey": "SECRET", "sid": "SECRET"})
    assert client.requested and "SECRET" not in str(client.requested)
    assert detector.skipped == {"csrf_token", "apiKey", "sid"}


def test_samples_stay_with_their_endpoint():
    a, b = "https://example.com/a", "https://example.com/b"
    crawl = CrawlResult(pages=[page(a + "?q=apple"), page(b + "?q=banana")],
                        params={a: {"q"}, b: {"q"}})
    assert _targets(crawl) == {a: {"q": "apple"}, b: {"q": "banana"}}


def test_error_without_quote_is_not_reported():
    found = scan(lambda v: "" if v == "1" else "You have an error in your SQL syntax")
    assert [f for f in found if f.type == "sqli"] == []


@pytest.mark.parametrize("cookie", [
    "a=1; HttpOnly; Secure; SameSite=Wrong", "a=1; HttpOnly; SameSite=None",
])
def test_bad_samesite(cookie):
    assert "SameSite" in check_cookies(page(headers=[("set-cookie", cookie)]))[0].detail


@pytest.mark.parametrize("value,weak", [("DENY", False), ("sameorigin", False),
                                        ("ALLOWALL", True), ("DENY, ALLOWALL", True)])
def test_frame_options(value, weak):
    found = check_headers(page(headers=[("x-frame-options", value)]))
    assert any(f.parameter == "X-Frame-Options" for f in found) is weak


@pytest.mark.parametrize("budget", [0, 1, 2, 5])
def test_budget_never_exceeded(budget):
    client = FakeClient(html.escape)
    ActiveDetector(client, budget).test(URL, {"q": "1", "r": "2", "s": "3"})
    assert len(client.requested) <= budget


@pytest.mark.parametrize("bad", [-1, 1.5, True])
def test_bad_budget(bad):
    with pytest.raises(ValueError):
        ActiveDetector(FakeClient(str), bad)


@pytest.mark.parametrize("location,budget,calls", [
    ("/logout", 10, 1), ("https://evil.com/", 10, 1), ("/next", 1, 1), ("/next", 3, 3),
])
def test_real_client_redirects(location, budget, calls):
    """Real HttpClient and Scope, only the transport is mocked."""
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": location})

    scope = Scope(["https://example.com"], resolver=lambda h, p: ["93.184.216.34"])
    client = HttpClient(scope, transport=httpx.MockTransport(handler), requests_per_second=1000)
    detector = ActiveDetector(client, budget)
    detector.test(URL, {"q": "1"})
    assert len(seen) == calls <= budget


TLS_SCOPE = Scope(["https://example.com"], resolver=lambda h, p: ["93.184.216.34"])


@pytest.mark.parametrize("days,found", [(3, True), (60, False)])
def test_tls_expiry(days, found):
    probe = lambda *args: time.time() + days * 86400 + 60
    assert bool(check_tls("https://example.com/", TLS_SCOPE, probe=probe)) is found


def test_tls_expired_certificate():
    def probe(*args):
        error = ssl.SSLCertVerificationError()
        error.verify_message = "certificate has expired"
        raise error

    assert "expired" in check_tls("https://example.com/", TLS_SCOPE, probe=probe)[0].detail


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_tls_bad_timeout(timeout):
    with pytest.raises(ValueError):
        check_tls("https://example.com/", TLS_SCOPE, timeout=timeout)


def test_tls_dns_failure():
    def broken(host, port):
        raise OSError("no such host")

    with pytest.raises(ScopeError):
        check_tls("https://example.com/", Scope(["https://example.com"], resolver=broken))