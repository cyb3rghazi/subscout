"""Shared data types."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """A discovered subdomain, the sources that reported it and (optionally) its IP."""

    subdomain: str
    ip: str = ""
    sources: set[str] = field(default_factory=set)


class SourceError(RuntimeError):
    """A data source (API) failed in a way the user should be told about."""
