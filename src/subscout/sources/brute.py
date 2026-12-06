"""Wordlist brute-force enumeration over DNS."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from tqdm import tqdm

from subscout import dns, ui
from subscout.models import Finding


def bruteforce(domain: str, words: list[str], threads: int = 20, verbose: bool = False,
               filter_wildcard: bool = True) -> list[Finding]:
    wildcard = dns.wildcard_ip(domain) if filter_wildcard else None
    if wildcard:
        ui.warn(f"Wildcard DNS detected for {domain} (*.{domain} -> {wildcard}); "
                "filtering results that resolve to it")

    def work(word: str) -> Finding | None:
        host = f"{word}.{domain}"
        ip = dns.resolve(host)
        if ip is None:
            if verbose:
                ui.miss(f"{host} -> not found")
            return None
        if wildcard and ip == wildcard:
            return None
        return Finding(host, ip, {"brute"})

    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(tqdm(pool.map(work, words), total=len(words), desc="Bruteforcing", unit="sub"))
    return [r for r in results if r]
