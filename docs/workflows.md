# Workflow recipes

Status output goes to **stderr**; results go to wherever `-o` points (`-o -` = stdout). Every output format
(`csv`, `json`, `jsonl`) can be read back as input, and `-i -` reads stdin.

## One command, everything

```bash
subscout scan -d example.com -O out/                 # CSV
subscout scan -d example.com -O out/ -f json         # JSON
SHODAN_API_KEY=... subscout scan -d example.com --shodan-key "$SHODAN_API_KEY"
```

## Pipe it

```bash
# live hosts only, straight into another tool
subscout enum -d example.com -o - -f jsonl -q | jq -r .subdomain \
  | subscout live -i - -o - -q | httpx -silent

# public IPs that share an origin
subscout resolve -i out/live_subdomains.txt -o - -f json -q \
  | jq '[.[] | select(.type=="Public" and (.shared_with|length>0))]'

# open ports + CVEs for public IPs, as a table
subscout shodan -i out/ip_results.json -o - -f json -q | jq -r '.[] | [.ip, (.open_ports|join(",")), (.cves|join(","))] | @tsv'
```

## Monitor for new subdomains (cron / CI)

```bash
#!/usr/bin/env bash
set -euo pipefail
d=example.com; prev=state/$d.txt; mkdir -p state
subscout enum -d "$d" -o - -f jsonl -q | jq -r .subdomain | sort -u > "$prev.new"
[ -f "$prev" ] && comm -13 "$prev" "$prev.new"      # new since last run -> alert / Slack / issue
mv "$prev.new" "$prev"
```

## GitHub Actions

```yaml
- run: pip install subscout
- run: subscout scan -d example.com -O out/ -f json -q
  env: { VT_API_KEY: "${{ secrets.VT_API_KEY }}" }
- uses: actions/upload-artifact@v4
  with: { name: recon, path: out/ }
```

## Docker

```bash
docker build -t subscout .
docker run --rm -v "$PWD:/data" subscout scan -d example.com -O out/
```

## Use as a library

```python
from subscout.engine import enumerate_domain
from subscout.fileio import read_wordlist
from subscout.cli import default_wordlist

for f in enumerate_domain("example.com", "both", read_wordlist(default_wordlist())):
    print(f.subdomain, f.ip, sorted(f.sources))
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success (including "nothing found") |
| 1 | runtime error: missing file, API failure, bad key |
| 2 | usage error (bad arguments) |
| 130 | interrupted |
