# Changelog

## 1.0.3
- Fixed README links on PyPI; added project links.

## 1.0.2
- Lint fixes; releases now run tests before publishing.

## 1.0.1
- Require Python 3.10+ (3.9 is end-of-life and no longer available on GitHub's runners).
- CI: updated actions; releases now run lint and tests before publishing.

## 1.0.0
First public release.

**New**
- Installable package with one `subscout` CLI: `enum`, `live`, `resolve`, `shodan`, `scan` (full pipeline).
- `csv` / `json` / `jsonl` output; `-i -` / `-o -` for stdin/stdout; status messages on stderr.
- Wildcard-DNS filtering, IPv6 support, source tagging, API keys via `VT_API_KEY` / `SHODAN_API_KEY`.
- Offline test suite, CI, Dockerfile, PyPI release workflow, docs.

**Fixed**
- Live check treated the CSV header as a hostname.
- `both` mode discarded IPs, so its output couldn't feed later steps.
- CertSpotter substring matching (`evil-example.com` matched `example.com`); `lstrip("*.")` mangling names.
- Crash on bare output filenames (`-o results.csv`).
- `classify_ip` crashed on bad input and misclassified link-local, CGNAT and IPv6 addresses.
- `Shared_With` produced malformed CSV.
- README / default output filename mismatch.
