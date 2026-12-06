"""Shodan lookup for public IPs: open ports and known CVEs."""

from __future__ import annotations

import time

from subscout import ui
from subscout.models import SourceError


def lookup(ips: list[str], api_key: str, delay: float = 1.0) -> dict[str, dict[str, list]]:
    """Query Shodan for each IP. ``delay`` keeps us under the free-tier 1 request/second limit."""
    try:
        import shodan
    except ImportError as exc:
        raise SourceError("Shodan support not installed. Run: pip install 'subscout[shodan]'") from exc

    api = shodan.Shodan(api_key)
    results: dict[str, dict[str, list]] = {}
    for n, ip in enumerate(ips):
        if n and delay:
            time.sleep(delay)
        try:
            host = api.host(ip)
        except shodan.APIError as exc:
            msg = str(exc)
            if "invalid api key" in msg.lower():
                raise SourceError(f"Shodan: {msg}") from exc
            ui.warn(f"Shodan {ip}: {msg}")
            continue
        ports = sorted(host.get("ports") or [])
        vulns = sorted(host.get("vulns") or [])
        results[ip] = {"ports": ports, "vulns": vulns}
        ui.found(f"{ip} - {len(ports)} open port(s): {', '.join(map(str, ports)) or '-'}")
        for v in vulns:
            ui.warn(f"  {v}")
    return results


def to_rows(results: dict[str, dict[str, list]]) -> list[list[str]]:
    return [[ip, ";".join(map(str, d["ports"])), ";".join(d["vulns"])] for ip, d in results.items()]
