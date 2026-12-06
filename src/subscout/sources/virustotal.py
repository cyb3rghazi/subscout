"""VirusTotal passive-DNS source (API key required)."""

from __future__ import annotations

import requests

from subscout.models import SourceError

URL = "https://www.virustotal.com/api/v3/domains/{domain}/subdomains"


def fetch(domain: str, api_key: str, session: requests.Session | None = None,
          timeout: float = 30) -> set[str]:
    get = (session or requests).get
    url: str | None = URL.format(domain=domain) + "?limit=40"
    found: set[str] = set()
    while url:
        try:
            resp = get(url, headers={"x-apikey": api_key}, timeout=timeout)
        except requests.RequestException as exc:
            raise SourceError(f"VirusTotal request failed: {exc}") from exc
        if resp.status_code == 401:
            raise SourceError("VirusTotal rejected the API key.")
        if resp.status_code != 200:
            raise SourceError(f"VirusTotal error {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
        found.update(item["id"].lower() for item in data.get("data", []))
        url = data.get("links", {}).get("next")
    return found
