# M4(Haneen)
import httpx
import pytest

from scanner.crawler import Crawler, canonicalize, is_dangerous
from scanner.http_client import HttpClient, HttpResponse
from scanner.scope import Scope, ScopeError

BASE = "https://example.com"


class FakeClient:
    def __init__(self, pages):
        self.pages = pages
        self.requested = []

    def get(self, url, redirect_filter=None):
        self.requested.append(url)
        html = self.pages.get(url, "").encode()
        return HttpResponse("GET", url, 200, [("content-type", "text/html")], html, False, {}, b"")


def crawl(pages, **kwargs):
    scope = Scope([BASE], resolver=lambda h, p: ["93.184.216.34"])
    client = FakeClient(pages)
    return client, Crawler(client, scope, **kwargs).crawl(BASE + "/")


HOME = """
<a href="/search?q=1#top">s</a> <a href="/search?q=1">again</a>
<a href="https://evil.com/">out</a> <a href="/logout">bye</a>
<a href="/item?action=delete">x</a> <a href="mailto:a@b.com">m</a>
<form action="/login" method="post"><input name="user"><input type="password" name="pw"></form>
<form action="https://evil.com/steal"><input name="x"></form>
"""


def crawl_from(url):
    scope = Scope([BASE], resolver=lambda h, p: ["93.184.216.34"])
    return Crawler(FakeClient({}), scope).crawl(url)


def test_discovery():
    client, result = crawl({BASE + "/": HOME})
    assert client.requested == [BASE + "/", BASE + "/search?q=1"]
    assert result.params == {BASE + "/search": {"q"}}
    assert [(f.action, f.method) for f in result.forms] == [(BASE + "/login", "POST")]
    assert [i.type for i in result.forms[0].inputs] == ["text", "password"]
    assert BASE + "/logout" in result.skipped and "https://evil.com/" in result.skipped


def test_max_depth():
    pages = {BASE + "/": '<a href="/a">a</a>', BASE + "/a": '<a href="/b">b</a>'}
    client, _ = crawl(pages, max_depth=1)
    assert client.requested == [BASE + "/", BASE + "/a"]


def test_max_urls():
    pages = {BASE + "/": "".join(f'<a href="/p{i}">x</a>' for i in range(20))}
    client, result = crawl(pages, max_urls=5)
    assert len(client.requested) == 5 and result.limit_reached


def test_query_trap():
    pages = {BASE + "/": "".join(f'<a href="/c?d={i}">x</a>' for i in range(50))}
    client, _ = crawl(pages)
    assert len(client.requested) == 11


def test_start_out_of_scope():
    scope = Scope([BASE], resolver=lambda h, p: ["93.184.216.34"])
    with pytest.raises(ScopeError):
        Crawler(FakeClient({}), scope).crawl("https://evil.com/")


@pytest.mark.parametrize("path", [
    "/logout", "/log-out", "/deleteUser", "/a/%6Cogout", "/x?action=delete", "/x?do=sign_out",
])
def test_dangerous(path):
    assert is_dangerous(BASE + path)


@pytest.mark.parametrize("path", ["/search?q=delete", "/deleted-items", "/help?topic=reset", "/preset"])
def test_not_dangerous(path):
    assert not is_dangerous(BASE + path)


def test_dangerous_start_and_form():
    with pytest.raises(ScopeError):
        crawl_from(BASE + "/logout")
    _, result = crawl({BASE + "/": '<form action="/delete"><input name="id"></form>'})
    assert result.forms[0].dangerous


def test_form_values():
    html = """<form><textarea name="bio">hi</textarea>
    <select name="c"><option value="1">a</option><option value="2" selected>b</option></select>
    <input type="hidden" name="h" value="SECRET"><input name="api_key" value="SECRET"></form>"""
    _, result = crawl({BASE + "/": html})
    assert [i.value for i in result.forms[0].inputs] == ["hi", "2", "", ""]


@pytest.mark.parametrize("kwargs", [{"max_depth": -1}, {"max_urls": 0}, {"max_queued": 0}, {"max_urls": 1.5}])
def test_bad_limits(kwargs):
    with pytest.raises(ValueError):
        crawl({}, **kwargs)


def test_queue_limit():
    pages = {BASE + "/": "".join(f'<a href="/p{i}">x</a>' for i in range(500))}
    client, result = crawl(pages, max_queued=10)
    assert result.limit_reached and len(client.requested) == 10


def test_canonical_duplicates():
    html = '<a href="HTTPS://EXAMPLE.COM:443/%61">1</a><a href="/a#x">2</a>'
    client, _ = crawl({BASE + "/": html})
    assert client.requested == [BASE + "/", BASE + "/a"]
    assert canonicalize(BASE + "/a?b=2&a=1") != canonicalize(BASE + "/a?a=1&b=2")


@pytest.mark.parametrize("target", ["/logout", "https://evil.com/", "http://127.0.0.1/"])
def test_real_client_blocks_redirect(target):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"location": target})

    scope = Scope([BASE], resolver=lambda h, p: ["93.184.216.34"])
    client = HttpClient(scope, transport=httpx.MockTransport(handler))
    result = Crawler(client, scope).crawl(BASE + "/")
    assert len(calls) == 1 and result.errors