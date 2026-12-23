# M4(Haneen)
import pytest

from scanner.scope import Scope, ScopeError

PUBLIC = "93.184.216.34"


def fake(*ips):
    return lambda host, port: list(ips)


def public_scope(**kwargs):
    return Scope(["https://example.com"], resolver=fake(PUBLIC), **kwargs)


@pytest.mark.parametrize("url", [
    "https://example.com", "https://example.com:443/a?q=1#x",
    "HTTPS://EXAMPLE.COM./", "https://example.com/logout-help",
])
def test_valid_urls(url):
    assert public_scope(excluded_paths=["/logout"]).validate(url) == url


@pytest.mark.parametrize("url", [
    "https://evil.com/", "https://example.com.evil.com/", "http://example.com/",
    "https://sub.example.com/", "https://example.com:8443/",
    "https://example.com:0/", "https://example.com:99999/", "https://example.com:abc/",
    "https://user:pw@example.com/", "https://@example.com/",
    "https://evil.com\\@example.com/", "https://exa mple.com/", "https://exa\tmple.com/",
    "ftp://example.com/", "file:///etc/passwd", "gopher://example.com/",
    "//example.com/", "https:///x", "https://[::1/", "https://ex%61mple.com/",
    "https://ex\u00e4mple.com/", "https://example.com../", "",
])
def test_rejected_urls(url):
    assert not public_scope().is_allowed(url)


@pytest.mark.parametrize("path", [
    "/logout", "/logout/", "/logout/now", "/LOGOUT", "/%6Cogout", "/%256Cogout",
    "//logout", "/logout;x=1", "/a/../logout", "/a/%2e%2e/logout", "/logout?next=/",
])
def test_excluded_paths(path):
    assert not public_scope(excluded_paths=["/logout"]).is_allowed("https://example.com" + path)


@pytest.mark.parametrize("bad", ["/logout", ["logout"], ["/x?a=1"]])
def test_bad_exclusion_config(bad):
    with pytest.raises(ScopeError):
        public_scope(excluded_paths=bad)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "::1", "fd12::1",
    "::ffff:127.0.0.1", "0.0.0.0", "::", "100.64.0.1", "224.0.0.1", "240.0.0.1",
    "fe80::1", "fec0::1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "::127.0.0.1",
    "fe80::1%eth0", "not-an-ip",
])
def test_non_public_blocked_by_default(ip):
    scope = Scope(["http://target.test"], resolver=fake(ip))
    assert not scope.is_allowed("http://target.test/")


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.0.0.5", "172.18.0.2", "192.168.1.10", "fd12::1"])
def test_lab_mode(ip):
    scope = Scope(["http://lab.test:3000"], allow_private=True, resolver=fake(ip))
    assert scope.is_allowed("http://lab.test:3000/")


@pytest.mark.parametrize("ip", [
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200",
    "168.63.129.16", "::ffff:169.254.169.254", "fe80::1", "0.0.0.0",
])
def test_dangerous_blocked_in_lab_mode(ip):
    scope = Scope(["http://lab.test"], allow_private=True, resolver=fake(ip))
    assert not scope.is_allowed("http://lab.test/")


def test_metadata_hostname_blocked():
    scope = Scope(["http://metadata.google.internal"], resolver=fake(PUBLIC))
    assert not scope.is_allowed("http://metadata.google.internal/")


@pytest.mark.parametrize("host", ["127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1"])
def test_numeric_host_tricks(host):
    with pytest.raises(ScopeError):
        Scope([f"http://{host}"], allow_private=True)


def test_ipv6_literal_is_normalized():
    scope = Scope(["http://[0:0:0:0:0:0:0:1]:3000"], allow_private=True, resolver=fake("::1"))
    target = scope.resolve("http://[::1]:3000/a")
    assert target.pinned_url() == "http://[::1]:3000/a"
    assert target.host_header == "[::1]:3000"


@pytest.mark.parametrize("ips", [(PUBLIC, "127.0.0.1"), ("127.0.0.1", PUBLIC), (PUBLIC, "fd00:ec2::254")])
def test_mixed_dns_results(ips):
    scope = Scope(["https://example.com"], resolver=fake(*ips))
    assert not scope.is_allowed("https://example.com/")


def test_dns_failures():
    def broken(host, port):
        raise OSError("no such host")

    for resolver in (broken, fake()):
        with pytest.raises(ScopeError):
            Scope(["https://example.com"], resolver=resolver).validate("https://example.com/")


def test_rebinding_pinned_target_keeps_checked_ip():
    answers = iter([[PUBLIC], ["127.0.0.1"]])
    scope = Scope(["https://example.com"], resolver=lambda h, p: next(answers))
    target = scope.resolve("https://example.com/a?q=1#frag")
    assert target.pinned_url() == f"https://{PUBLIC}:443/a?q=1"
    assert target.host_header == "example.com"
    with pytest.raises(ScopeError):
        target.pinned_url("127.0.0.1")
    assert not scope.is_allowed("https://example.com/")


def test_valid_redirect():
    result = public_scope().validate_redirect("https://example.com/a", "/b")
    assert result == "https://example.com/b"


@pytest.mark.parametrize("location", [
    "//evil.com/x", "https://evil.com/", "http://example.com/", "file:///etc/passwd",
    "http://169.254.169.254/", "/logout", "/\t/evil.com", " https://evil.com",
    "\\\\evil.com", "",
])
def test_rejected_redirects(location):
    with pytest.raises(ScopeError):
        public_scope(excluded_paths=["/logout"]).validate_redirect("https://example.com/a", location)