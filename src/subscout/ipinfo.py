"""IP classification and shared-origin analysis."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from typing import Callable

from subscout import dns, ui


def classify_ip(ip: str) -> str:
    """Return ``"Public"``, ``"Private"`` (private, loopback, link-local, CGNAT, reserved) or ``"Unknown"``."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "Unknown"
    return "Public" if addr.is_global else "Private"


def extract_ips(
    subdomains: Iterable[str], resolver: Callable[[str], str | None] | None = None
) -> tuple[list[tuple[str, str, str]], dict[str, list[str]]]:
    """Resolve and classify subdomains.

    Returns ``(rows, ip_to_subdomains)`` where each row is ``(subdomain, ip, type)``.
    """
    resolver = resolver or dns.resolve
    rows: list[tuple[str, str, str]] = []
    by_ip: dict[str, list[str]] = defaultdict(list)
    for sub in subdomains:
        ip = resolver(sub)
        if ip is None:
            ui.miss(f"Could not resolve {sub}")
            continue
        kind = classify_ip(ip)
        by_ip[ip].append(sub)
        rows.append((sub, ip, kind))
        ui.found(f"{sub:<40} {ip:<39} ({kind})")
    return rows, by_ip


def shared_rows(
    rows: list[tuple[str, str, str]], by_ip: dict[str, list[str]]
) -> list[tuple[str, str, str, str]]:
    """Add the ``Shared_With`` column (other subdomains on the same IP)."""
    return [(s, ip, k, ";".join(o for o in by_ip[ip] if o != s)) for s, ip, k in rows]
