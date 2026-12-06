# subscout

**Subdomain recon in one pipeline:** discover → check what's live → analyse IPs → look up exposure on Shodan.
Use it as a single command, as individual steps, or as a Python library. Output is CSV or JSON, so it slots into
`jq`, `httpx`, cron jobs and CI.

> **Use responsibly.** subscout actively probes DNS and HTTP. Only scan domains you own or are authorised to test.

```console
$ subscout scan -d example.com -O out/
[*] Brute-forcing 1000 names against example.com...
[+] www.example.com        93.184.216.34   [brute,certspotter]
[+] api.example.com        93.184.216.35   [certspotter]
[*] Checking 2 subdomain(s) for liveness...
[✔] 2 live subdomain(s) saved to out/live_subdomains.txt
[✔] IP results saved to out/ip_results.csv
```

## Why subscout

- **Multiple sources, merged** – wordlist brute-force, CertSpotter (no key), VirusTotal; results de-duplicated, each tagged with the source(s) that found it.
- **Accurate** – wildcard-DNS detection removes catch-all noise; CertSpotter results are matched on real domain boundaries.
- **Pipeline-friendly** – `-i -` / `-o -` for stdin/stdout, `csv`/`json`/`jsonl` output (all readable back as input), status output on stderr, documented exit codes.
- **Useful analysis** – live check, Public/Private IP classification (IPv4 + IPv6), shared-origin detection, Shodan ports & CVEs.
- **Easy to run anywhere** – `pip`, Docker, GitHub Actions; Python 3.10+; works offline-tested.

## Install

```bash
pip install subscout            # core
pip install "subscout[shodan]"  # + Shodan support
# or from source
pip install .
```

Docker: `docker build -t subscout . && docker run --rm -v "$PWD:/data" subscout scan -d example.com`

## Usage

```text
subscout enum     discover subdomains
subscout live     keep only subdomains that answer over HTTP/HTTPS
subscout resolve  resolve IPs, classify them, find shared origins
subscout shodan   look up public IPs on Shodan
subscout scan     run the full pipeline
```

```bash
subscout enum -d example.com                              # brute-force + CertSpotter (default)
subscout enum -d example.com -m all -k "$VT_API_KEY"      # + VirusTotal
subscout enum -d example.com -m brute -w words.txt -t 50  # custom wordlist, 50 threads

subscout live    -i output/results.csv                    # step by step...
subscout resolve -i output/live_subdomains.txt
subscout shodan  -i output/ip_results.csv

subscout scan -d example.com -O out/ -f json              # ...or all at once, as JSON
```

Run `subscout <command> -h` for every option. More recipes (piping, monitoring for new subdomains, CI, Docker,
library use) are in **[docs/workflows.md](https://github.com/cyb3rghazi/subscout/blob/main/docs/workflows.md)**.

### API keys

Set environment variables rather than passing `-k`, so keys stay out of shell history:

| Service    | Variable         |
|------------|------------------|
| VirusTotal | `VT_API_KEY`     |
| Shodan     | `SHODAN_API_KEY` |

### Output

Default location is `output/`. Choose a format with `-f csv|json|jsonl` (or by `-o` extension); `-o -` writes to stdout.

| Step      | File                  | Fields                                                    |
|-----------|-----------------------|-----------------------------------------------------------|
| `enum`    | `results.<fmt>`       | `subdomain`, `ip`, `sources`                              |
| `live`    | `live_subdomains.txt` | one subdomain per line (`.json`/`.jsonl` with `-f`)       |
| `resolve` | `ip_results.<fmt>`    | `subdomain`, `ip`, `type` (Public/Private), `shared_with` |
| `shodan`  | `shodan_results.<fmt>`| `ip`, `open_ports`, `cves`                                |

In CSV, multi-value fields are `;`-separated; in JSON they are real arrays.

## Project layout

```text
src/subscout/
  cli.py            commands and argument parsing
  engine.py         runs sources and merges results
  sources/          brute · certspotter · virustotal   (add new sources here)
  livecheck.py      HTTP/HTTPS liveness
  ipinfo.py         IP classification, shared-origin analysis
  shodan_lookup.py  Shodan integration
  dns.py · fileio.py · models.py · ui.py
  data/             bundled top-1000 wordlist
tests/              offline unit tests (DNS and HTTP mocked)
docs/workflows.md   recipes
```

## Contributing

See [CONTRIBUTING.md](https://github.com/cyb3rghazi/subscout/blob/main/CONTRIBUTING.md). Security issues: [SECURITY.md](https://github.com/cyb3rghazi/subscout/blob/main/SECURITY.md). History: [https://github.com/cyb3rghazi/subscout/blob/main/CHANGELOG.md](CHANGELOG.md).

## Author

Created and maintained by **Waqas Ikram**.

Licensed under the [MIT License](https://github.com/cyb3rghazi/subscout/blob/main/LICENSE).
