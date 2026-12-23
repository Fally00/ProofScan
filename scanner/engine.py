# M4(Haneen)
"""Scan pipeline: scope -> TLS -> crawl -> detectors."""
from collections.abc import Callable
from dataclasses import dataclass, field

from scanner.crawler import Crawler
from scanner.detectors import ActiveDetector, Finding, check_tls, redact, run_detectors
from scanner.http_client import HttpClient, HttpClientError
from scanner.scope import Scope, ScopeError


class ScanError(Exception):
    """The site could not be scanned, so an empty result would be misleading."""


@dataclass
class ScanConfig:
    allowed_urls: list[str] | None = None
    excluded_paths: list[str] = field(default_factory=list)
    allow_private: bool = False
    active: bool = True
    max_depth: int = 2
    max_urls: int = 100
    max_requests: int = 200
    requests_per_second: float = 5.0


@dataclass
class ScanResult:
    status: str
    findings: list[Finding]
    pages_scanned: int
    errors: dict[str, str]
    skipped_urls: list[str]
    skipped_params: list[str]
    warnings: list[str]


def scan(target_url: str, config: ScanConfig | dict | None = None, *,
         transport=None, resolver: Callable | None = None) -> ScanResult:
    """Run a full scan. Raises ScopeError or ValueError for a bad target or config.

    transport and resolver exist for tests.
    """
    if isinstance(config, dict):
        config = ScanConfig(**config)
    config = config or ScanConfig()
    options = {"resolver": resolver} if resolver else {}
    scope = Scope(
        config.allowed_urls or [target_url],
        allow_private=config.allow_private,
        excluded_paths=config.excluded_paths,
        **options,
    )
    scope.validate(target_url)

    with HttpClient(scope, requests_per_second=config.requests_per_second,
                    transport=transport) as client:
        crawler = Crawler(client, scope, config.max_depth, config.max_urls)
        detector = ActiveDetector(client, config.max_requests if config.active else 0)

        errors: dict[str, str] = {}
        findings: list[Finding] = []
        try:
            findings += check_tls(target_url, scope)
        except (ScopeError, HttpClientError) as exc:
            errors["tls"] = redact(str(exc))

        crawl = crawler.crawl(target_url)
        findings += run_detectors(crawl, client, detector=detector)

    errors.update({redact(u): redact(e) for u, e in crawl.errors.items()})
    errors.update(detector.errors)
    warnings = []
    if crawl.limit_reached:
        warnings.append("Crawl limit reached: some URLs were not visited")
    if not config.active:
        warnings.append("Active checks were disabled")
    elif detector.budget_exhausted:
        warnings.append("Request budget exhausted: active checks are incomplete")

    if not crawl.pages:
        status = "failed"
    elif errors or crawl.limit_reached or (config.active and detector.budget_exhausted):
        status = "partial"
    else:
        status = "completed"
    return ScanResult(
        status, findings, len(crawl.pages), errors,
        sorted(redact(u) for u in crawl.skipped), sorted(detector.skipped), warnings,
    )


def run_scan(target_url: str, config: ScanConfig | dict | None = None) -> list[Finding]:
    """The team contract: candidate findings only. Use scan() for status and errors."""
    result = scan(target_url, config)
    if result.status == "failed" and not result.findings:
        raise ScanError("; ".join(result.errors.values()) or "No page could be scanned")
    return result.findings