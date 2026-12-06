"""CertSpotter (Certificate Transparency) source - no API key required."""

from __future__ import annotations

import requests

from subscout.models import SourceError

URL = "https://api.certspotter.com/v1/issuances"
MAX_PAGES = 50


def belongs_to(name: str, domain: str) -> bool:
    """True if *name* is *domain* or a real subdomain of it (not just a substring match)."""
    return name == domain or name.endswith("." + domain)


def clean(name: str) -> str:
    name = name.strip().lower()
    while name.startswith("*."):
        name = name[2:]
    return name


def fetch(domain: str, session: requests.Session | None = None, timeout: float = 30) -> set[str]:
    get = (session or requests).get
    found: set[str] = set()
    after = None
    for _ in range(MAX_PAGES):
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        try:
            resp = get(URL, params=params, timeout=timeout)
        except requests.RequestException as exc:
            raise SourceError(f"CertSpotter request failed: {exc}") from exc
        if resp.status_code == 429:
            raise SourceError("CertSpotter rate limit hit (unauthenticated limit). Try again later.")
        if resp.status_code != 200:
            raise SourceError(f"CertSpotter error {resp.status_code}: {resp.text[:200]}")
        page = resp.json()
        if not page:
            break
        for item in page:
            for dns_name in item.get("dns_names", []):
                name = clean(dns_name)
                if belongs_to(name, domain):
                    found.add(name)
        after = page[-1].get("id")
        if not after:
            break
    return found
