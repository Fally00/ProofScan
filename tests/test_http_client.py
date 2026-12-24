# M4(Haneen)
import shutil
import socket
import ssl
import subprocess
import threading
import time

import httpx
import pytest

from scanner.http_client import HttpClient, HttpClientError
from scanner.scope import Scope, ScopeError

IP = "93.184.216.34"


def make(handler, **kwargs):
    scope = Scope(["https://example.com"], resolver=lambda h, p: [IP])
    return HttpClient(scope, transport=httpx.MockTransport(handler), requests_per_second=1000, **kwargs)


def test_connects_to_validated_ip():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    response = make(handler).get("https://example.com/a", params={"q": "1"})
    assert seen[0].url.host == IP
    assert seen[0].headers["host"] == "example.com"
    assert seen[0].extensions["sni_hostname"] == "example.com"
    assert response.url == "https://example.com/a?q=1"
    assert response.text == "ok"


def test_redirect_out_of_scope_is_not_followed():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"location": "https://evil.com/"})

    with pytest.raises(ScopeError):
        make(handler).get("https://example.com/")
    assert len(calls) == 1


def test_redirect_limit():
    client = make(lambda r: httpx.Response(302, headers={"location": "/again"}), max_redirects=2)
    with pytest.raises(HttpClientError):
        client.get("https://example.com/")


def test_cookies_follow_the_hostname():
    seen = []

    def handler(request):
        seen.append(request.headers.get("cookie"))
        return httpx.Response(200, headers={"set-cookie": "sid=abc; HttpOnly"})

    client = make(handler)
    client.get("https://example.com/")
    client.get("https://example.com/")
    assert seen == [None, "sid=abc"]


def test_post_is_off_by_default():
    with pytest.raises(HttpClientError):
        make(lambda r: httpx.Response(200)).request("POST", "https://example.com/")


def test_body_is_capped():
    client = make(lambda r: httpx.Response(200, content=b"x" * 100), max_body_bytes=10)
    response = client.get("https://example.com/")
    assert response.body == b"x" * 10 and response.truncated


def cookies_sent(set_cookie, first, second):
    seen = []

    def handler(request):
        seen.append(request.headers.get("cookie"))
        return httpx.Response(200, headers={"set-cookie": set_cookie} if len(seen) == 1 else {})

    scope = Scope(
        ["https://example.com", "http://example.com", "https://a.example.com"],
        resolver=lambda h, p: [IP],
    )
    client = HttpClient(scope, transport=httpx.MockTransport(handler), requests_per_second=1000)
    client.get(first)
    client.get(second)
    return seen[1]


def test_cookie_path():
    assert cookies_sent("a=1; Path=/x", "https://example.com/x", "https://example.com/y") is None


def test_cookie_secure():
    assert cookies_sent("a=1; Secure", "https://example.com/", "http://example.com/") is None


def test_cookie_host_only_and_domain():
    sub = "https://a.example.com/"
    assert cookies_sent("a=1", "https://example.com/", sub) is None
    assert cookies_sent("a=1; Domain=example.com", "https://example.com/", sub) == "a=1"
    assert cookies_sent("a=1; Domain=evil.com", "https://example.com/", "https://example.com/") is None


def test_cookie_expiry():
    past = "a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    assert cookies_sent(past, "https://example.com/", "https://example.com/") is None


def test_cross_origin_redirect_drops_credentials():
    seen = []

    def handler(request):
        seen.append(dict(request.headers))
        if len(seen) == 1:
            return httpx.Response(302, headers={"location": "https://a.example.com/"})
        return httpx.Response(200)

    scope = Scope(["https://example.com", "https://a.example.com"], resolver=lambda h, p: [IP])
    HttpClient(scope, transport=httpx.MockTransport(handler)).request(
        "GET", "https://example.com/", headers={"Authorization": "Bearer x", "Cookie": "a=1"}
    )
    assert "authorization" not in seen[1] and "cookie" not in seen[1]


def test_sanitized_and_duplicate_headers():
    pairs = [("set-cookie", "a=SECRET1; HttpOnly"), ("set-cookie", "b=SECRET2; Secure")]

    class Headers(dict):
        def multi_items(self):
            return pairs

    def handler(request):
        response = httpx.Response(200, headers=pairs)
        if not hasattr(response.headers, "multi_items"):
            response.headers = Headers()
        return response

    raw = make(handler).request(
        "GET", "https://example.com/?token=SECRET3&q=ok", headers={"Authorization": "SECRET4"}
    )
    safe = raw.sanitized()
    assert len([k for k, v in safe.headers if k == "set-cookie"]) == 2
    assert "HttpOnly" in safe.headers[0][1]
    everything = str((safe.url, safe.headers, safe.request_headers, safe.request_body))
    assert "SECRET" not in everything and "q=ok" in safe.url


def test_rate_limit_is_thread_safe():
    times = []

    def handler(request):
        times.append(time.monotonic())
        return httpx.Response(200)

    scope = Scope(["https://example.com"], resolver=lambda h, p: [IP])
    client = HttpClient(scope, transport=httpx.MockTransport(handler), requests_per_second=20)
    threads = [threading.Thread(target=client.get, args=("https://example.com/",)) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert max(times) - min(times) >= 0.18


def test_rejects_unverified_tls():
    context = ssl.create_default_context()
    context.check_hostname = False
    with pytest.raises(ValueError):
        HttpClient(Scope([]), ssl_context=context)


def serve(handle):
    server = socket.create_server(("127.0.0.1", 0))

    def run():
        try:
            connection, _ = server.accept()
            handle(connection)
        except OSError:
            pass

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


def lab(url, **kwargs):
    return HttpClient(Scope([url], allow_private=True, resolver=lambda h, p: ["127.0.0.1"]), **kwargs)


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")
@pytest.mark.parametrize("cert_name", ["lab.test", "other.test"])
def test_tls_checks_original_hostname(tmp_path, cert_name):
    cert, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", key, "-out", cert, "-subj", f"/CN={cert_name}",
         "-addext", f"subjectAltName=DNS:{cert_name}"],
        check=True, capture_output=True,
    )
    server_tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_tls.load_cert_chain(cert, key)

    def handle(connection):
        with server_tls.wrap_socket(connection, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    url = f"https://lab.test:{serve(handle)}/"
    client = lab(url, ssl_context=ssl.create_default_context(cafile=cert))
    if cert_name == "lab.test":
        assert client.get(url).text == "ok"
    else:
        with pytest.raises(HttpClientError):
            client.get(url)


def test_total_timeout_stops_slow_headers():
    def handle(connection):
        for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n":
            connection.sendall(bytes([byte]))
            time.sleep(0.2)

    url = f"http://lab.test:{serve(handle)}/"
    started = time.monotonic()
    with pytest.raises(HttpClientError):
        lab(url, total_timeout=1).get(url)
    assert time.monotonic() - started < 3