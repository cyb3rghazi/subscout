"""Live (HTTP/HTTPS) subdomain identification."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import requests
from tqdm import tqdm

from subscout import ui


def check_live(subdomain: str, timeout: float = 3, verbose: bool = False,
               session: requests.Session | None = None) -> str | None:
    """Return the first URL (https preferred) answering with a status < 400, else ``None``."""
    get = (session or requests).get
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        try:
            resp = get(url, timeout=timeout, allow_redirects=True, stream=True)
            code = resp.status_code
            resp.close()
            if code < 400:
                ui.found(f"[LIVE] {url} ({code})")
                return url
            if verbose:
                ui.miss(f"[DEAD] {url} -> HTTP {code}")
        except requests.RequestException as exc:
            if verbose:
                ui.miss(f"[DEAD] {url} -> {exc.__class__.__name__}")
    return None


def filter_live(subdomains: list[str], threads: int = 20, timeout: float = 3,
                verbose: bool = False) -> list[str]:
    """Return the subset of *subdomains* that are live, in input order."""
    with requests.Session() as session, ThreadPoolExecutor(max_workers=threads) as pool:
        flags = pool.map(lambda s: check_live(s, timeout, verbose, session) is not None, subdomains)
        return [s for s, ok in zip(subdomains, tqdm(flags, total=len(subdomains), desc="Checking",
                                                    unit="host")) if ok]
