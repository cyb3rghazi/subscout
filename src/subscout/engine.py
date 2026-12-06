"""Orchestrates the discovery sources and merges their results."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from subscout import dns, ui
from subscout.models import Finding, SourceError
from subscout.sources import brute, certspotter, virustotal

METHODS = ("brute", "certspotter", "virustotal", "both", "all")


def merge(*groups: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for group in groups:
        for f in group:
            cur = merged.setdefault(f.subdomain, Finding(f.subdomain))
            cur.sources |= f.sources
            cur.ip = cur.ip or f.ip
    return list(merged.values())


def _resolve_missing(findings: list[Finding], threads: int) -> None:
    pending = [f for f in findings if not f.ip]
    if not pending:
        return
    ui.info(f"Resolving {len(pending)} subdomain(s) found via passive sources...")
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for f, ip in zip(pending, pool.map(lambda x: dns.resolve(x.subdomain), pending),
                          strict=True):
            f.ip = ip or ""


def enumerate_domain(domain: str, method: str, words: list[str], *, threads: int = 20,
                     verbose: bool = False, api_key: str | None = None,
                     filter_wildcard: bool = True) -> list[Finding]:
    domain = domain.strip().lower().rstrip(".")
    groups: list[list[Finding]] = []

    if method in ("brute", "both", "all"):
        ui.info(f"Brute-forcing {len(words)} names against {domain}...")
        groups.append(brute.bruteforce(domain, words, threads, verbose, filter_wildcard))

    if method in ("certspotter", "both", "all"):
        ui.info("Querying CertSpotter...")
        try:
            groups.append([Finding(s, sources={"certspotter"}) for s in certspotter.fetch(domain)])
        except SourceError as exc:
            ui.error(str(exc))

    if method in ("virustotal", "all"):
        if not api_key:
            if method == "virustotal":
                raise SourceError("VirusTotal needs an API key (-k/--apikey or VT_API_KEY).")
            ui.warn("Skipping VirusTotal: no API key given.")
        else:
            ui.info("Querying VirusTotal...")
            try:
                groups.append([Finding(s, sources={"virustotal"}) for s in virustotal.fetch(domain, api_key)])
            except SourceError as exc:
                ui.error(str(exc))

    findings = merge(*groups)
    _resolve_missing(findings, threads)
    return sorted(findings, key=lambda f: f.subdomain)
