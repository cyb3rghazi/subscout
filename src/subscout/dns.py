"""DNS helpers shared by brute-forcing and IP extraction."""

from __future__ import annotations

import socket
import uuid


def resolve(host: str) -> str | None:
    """Resolve *host* to a single IP (IPv4 preferred). Returns ``None`` if it doesn't resolve."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return None
    addrs = [i[4][0] for i in infos]
    v4 = [a for a in addrs if ":" not in a]
    return (v4 or addrs or [None])[0]


def wildcard_ip(domain: str) -> str | None:
    """Return the IP a random, certainly-nonexistent label resolves to (wildcard DNS), else ``None``."""
    return resolve(f"{uuid.uuid4().hex[:16]}.{domain}")
