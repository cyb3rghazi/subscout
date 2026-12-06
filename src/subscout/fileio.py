"""Reading and writing the tool's input/output files in one place.

* Path ``-`` means stdin (inputs) or stdout (outputs), so steps can be piped.
* Tabular results can be written as ``csv``, ``json`` (one array) or ``jsonl`` (one object per line).
* Inputs may be a plain list, any of those formats, or the output of a previous step.
"""

from __future__ import annotations

import contextlib
import csv
import json
import sys
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import TextIO

from subscout.models import Finding

FORMATS = ("csv", "json", "jsonl")

ENUM_HEADER = ["Subdomain", "IP", "Sources"]
IP_HEADER = ["Subdomain", "IP", "Type", "Shared_With"]
SHODAN_HEADER = ["IP", "Open Ports", "CVEs"]

STDIO = "-"


def detect_format(path: str | Path | None, fmt: str | None) -> str:
    """Explicit ``fmt`` wins; otherwise infer from the extension; default csv."""
    if fmt:
        return fmt
    suffix = Path(str(path)).suffix.lower() if path and str(path) != STDIO else ""
    return {".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl"}.get(suffix, "csv")


@contextlib.contextmanager
def _open_out(path: str | Path, newline: str | None = "") -> Iterator[TextIO]:
    if str(path) == STDIO:
        yield sys.stdout
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", newline=newline, encoding="utf-8") as fh:
        yield fh


def _read_text(path: str | Path) -> str:
    if str(path) == STDIO:
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def _key(name: str) -> str:
    return name.strip().lower().replace(" ", "_")


# ------------------------------------------------------------------ reading
def _records(text: str) -> list[dict[str, object]]:
    """Parse csv / json / jsonl text into dicts with lower-case keys."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        return [{_key(k): v for k, v in d.items()} for d in data if isinstance(d, dict)]
    if stripped.startswith("{"):
        return [{_key(k): v for k, v in json.loads(line).items()}
                for line in stripped.splitlines() if line.strip()]
    return [{_key(k): v for k, v in row.items()} for row in csv.DictReader(text.splitlines())]


def read_subdomains(path: str | Path) -> list[str]:
    """Subdomains from a plain list (one per line) or a csv/json/jsonl results file.

    Header rows, blank lines and ``#`` comments are skipped; duplicates are removed
    while keeping the original order.
    """
    text = _read_text(path)
    stripped = text.lstrip()
    seen: dict[str, None] = {}

    def add(value: object) -> None:
        v = str(value).strip().lower()
        if v:
            seen.setdefault(v, None)

    if stripped.startswith(("[", "{")):
        raw = json.loads(stripped) if stripped.startswith("[") else [
            json.loads(line) for line in stripped.splitlines() if line.strip()]
        for item in raw:
            add(item.get("subdomain", "") if isinstance(item, dict) else item)
    else:
        for row in csv.reader(text.splitlines()):
            if not row or not row[0].strip() or row[0].lstrip().startswith("#"):
                continue
            if row[0].strip().lower() == "subdomain":  # header
                continue
            add(row[0])
    return list(seen)


def read_wordlist(path: str | Path) -> list[str]:
    seen: dict[str, None] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            word = line.strip().lower()
            if word and not word.startswith("#"):
                seen.setdefault(word, None)
    return list(seen)


def read_public_ips(path: str | Path) -> list[str]:
    """Unique public IPs from the results of ``subscout resolve`` (any format)."""
    ips: set[str] = set()
    for rec in _records(_read_text(path)):
        if str(rec.get("type", "")).strip().lower() == "public":
            ip = str(rec.get("ip", "")).strip()
            if ip:
                ips.add(ip)
    return sorted(ips)


# ------------------------------------------------------------------ writing
def write_table(header: Sequence[str], rows: Iterable[Sequence[object]], path: str | Path,
                fmt: str = "csv", list_cols: Sequence[str] = ()) -> None:
    """Write rows as csv/json/jsonl. Columns in ``list_cols`` hold ``;``-joined values and become
    real lists in the JSON formats."""
    keys = [_key(h) for h in header]
    lists = {_key(c) for c in list_cols}

    def as_obj(row: Sequence[object]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in zip(keys, row, strict=True):
            obj[k] = [x for x in str(v).split(";") if x] if k in lists else v
        return obj

    with _open_out(path) as fh:
        if fmt == "csv":
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
        elif fmt == "json":
            json.dump([as_obj(r) for r in rows], fh, indent=2)
            fh.write("\n")
        elif fmt == "jsonl":
            for r in rows:
                fh.write(json.dumps(as_obj(r)) + "\n")
        else:
            raise ValueError(f"unknown format: {fmt}")


def write_findings(findings: Iterable[Finding], path: str | Path, fmt: str = "csv") -> None:
    rows = [[f.subdomain, f.ip, ";".join(sorted(f.sources))]
            for f in sorted(findings, key=lambda x: x.subdomain)]
    write_table(ENUM_HEADER, rows, path, fmt, list_cols=["Sources"])


def write_lines(lines: Iterable[str], path: str | Path, fmt: str = "csv") -> None:
    """One subdomain per line (``csv``/txt), or ``json``/``jsonl`` for machine use."""
    items = list(lines)
    with _open_out(path, newline=None) as fh:
        if fmt == "json":
            json.dump(items, fh, indent=2)
            fh.write("\n")
        elif fmt == "jsonl":
            for s in items:
                fh.write(json.dumps({"subdomain": s}) + "\n")
        else:
            for s in items:
                fh.write(s + "\n")
