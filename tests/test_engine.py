# M4(Haneen)
import httpx
import pytest

from scanner.engine import scan
from scanner.scope import ScopeError

URL = "http://example.com/"


def public(host, port):
    return ["93.184.216.34"]


def site(handler):
    return {"transport": httpx.MockTransport(handler), "resolver": public}


def home(request):
    return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<p>hi</p>")


def test_pipeline():
    result = scan(URL, {"requests_per_second": 1000}, **site(home))
    assert result.status == "completed" and result.pages_scanned == 1
    assert {"tls", "security_header"} <= {f.type for f in result.findings}


def test_unreachable_is_failed_not_clean():
    def down(request):
        raise httpx.ConnectError("refused")

    result = scan(URL, **site(down))
    assert result.status == "failed" and result.errors


def test_out_of_scope_target():
    with pytest.raises(ScopeError):
        scan(URL, {"allowed_urls": ["http://other.com"]}, **site(home))


@pytest.mark.parametrize("config", [{"max_urls": 0}, {"max_requests": -1}, {"requests_per_second": 0}])
def test_bad_config(config):
    with pytest.raises(ValueError):
        scan(URL, config, **site(home))