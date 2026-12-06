"""Command-line interface: ``subscout {enum,live,resolve,shodan,scan}``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from subscout import __version__, fileio, ipinfo, livecheck, shodan_lookup, ui
from subscout.engine import METHODS, enumerate_domain
from subscout.models import SourceError

DEFAULT_OUT = Path("output")
EXT = {"csv": "csv", "json": "json", "jsonl": "jsonl"}


def default_wordlist() -> Path:
    return Path(str(resources.files("subscout") / "data" / "top1000subdomains.txt"))


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-t", "--threads", type=int, default=20, help="worker threads (default: 20)")
    p.add_argument("-v", "--verbose", action="store_true", help="also show failed attempts")


def _fmt(p: argparse.ArgumentParser) -> None:
    p.add_argument("-f", "--format", choices=fileio.FORMATS,
                   help="output format (default: from the -o extension, else csv)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="subscout",
        description="Subdomain recon pipeline: discover -> live check -> IP analysis -> Shodan. "
                    "Only scan domains you own or are authorised to test.",
        epilog="Use '-' as the input/output path to read stdin / write stdout. "
               "Status messages always go to stderr, so pipes stay clean.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    # Global flags are accepted both before and after the subcommand.
    glob = argparse.ArgumentParser(add_help=False)
    for target, default in ((parser, False), (glob, argparse.SUPPRESS)):
        target.add_argument("--no-banner", action="store_true", default=default,
                            help="don't print the banner")
        target.add_argument("--no-color", action="store_true", default=default,
                            help="disable coloured output")
        target.add_argument("-q", "--quiet", action="store_true", default=default,
                            help="only print results and errors")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    p = sub.add_parser("enum", parents=[glob], help="discover subdomains (brute-force / CertSpotter / VirusTotal)")
    p.add_argument("-d", "--domain", required=True, help="target domain, e.g. example.com")
    p.add_argument("-m", "--method", choices=METHODS, default="both",
                   help="brute | certspotter | virustotal | both (brute+certspotter, default) | all")
    p.add_argument("-w", "--wordlist", type=Path, help="wordlist for brute-force (default: bundled top-1000)")
    p.add_argument("-o", "--output", type=Path, help="output file or '-' (default: output/results.<fmt>)")
    p.add_argument("-k", "--apikey", default=os.environ.get("VT_API_KEY"),
                   help="VirusTotal API key (or set VT_API_KEY)")
    p.add_argument("--no-wildcard-filter", action="store_true", help="keep wildcard-DNS results")
    _fmt(p)
    _common(p)
    p.set_defaults(func=cmd_enum)

    p = sub.add_parser("live", parents=[glob], help="keep only subdomains that answer over HTTP/HTTPS")
    p.add_argument("-i", "--input", required=True, type=Path, help="subdomain list / results file / '-' for stdin")
    p.add_argument("-o", "--output", type=Path, help="output file or '-' (default: output/live_subdomains.txt)")
    p.add_argument("--timeout", type=float, default=3, help="request timeout in seconds (default: 3)")
    _fmt(p)
    _common(p)
    p.set_defaults(func=cmd_live)

    p = sub.add_parser("resolve", parents=[glob], help="resolve IPs, classify Public/Private, find shared origins")
    p.add_argument("-i", "--input", required=True, type=Path, help="subdomain list / results file / '-' for stdin")
    p.add_argument("-o", "--output", type=Path, help="output file or '-' (default: output/ip_results.<fmt>)")
    _fmt(p)
    p.set_defaults(func=cmd_resolve)

    p = sub.add_parser("shodan", parents=[glob], help="look up public IPs on Shodan (open ports, CVEs)")
    p.add_argument("-i", "--input", required=True, type=Path, help="output of 'resolve' / '-' for stdin")
    p.add_argument("-o", "--output", type=Path, help="output file or '-' (default: output/shodan_results.<fmt>)")
    p.add_argument("-k", "--apikey", default=os.environ.get("SHODAN_API_KEY"),
                   help="Shodan API key (or set SHODAN_API_KEY)")
    _fmt(p)
    p.set_defaults(func=cmd_shodan)

    p = sub.add_parser("scan", parents=[glob], help="run the full pipeline: enum -> live -> resolve [-> shodan]")
    p.add_argument("-d", "--domain", required=True)
    p.add_argument("-m", "--method", choices=METHODS, default="both")
    p.add_argument("-w", "--wordlist", type=Path)
    p.add_argument("-O", "--outdir", type=Path, default=DEFAULT_OUT, help="output directory (default: output/)")
    p.add_argument("-k", "--apikey", default=os.environ.get("VT_API_KEY"), help="VirusTotal API key")
    p.add_argument("--shodan-key", default=os.environ.get("SHODAN_API_KEY"),
                   help="Shodan API key; enables the Shodan step")
    p.add_argument("--timeout", type=float, default=3)
    p.add_argument("--no-wildcard-filter", action="store_true")
    _fmt(p)
    _common(p)
    p.set_defaults(func=cmd_scan)
    return parser


# ------------------------------------------------------------------ helpers
def _target(output: Path | None, default_name: str, fmt: str | None) -> tuple[Path, str]:
    """Resolve (path, format) for an output; ``default_name`` is like 'results' (extension added)."""
    f = fileio.detect_format(output, fmt)
    return (output if output else DEFAULT_OUT / f"{default_name}.{EXT[f]}"), f


def _saved(what: str, path: Path) -> None:
    if str(path) != fileio.STDIO:
        ui.done(f"{what} saved to {path}")


def _live_name(fmt: str) -> str:
    return "live_subdomains.txt" if fmt == "csv" else f"live_subdomains.{EXT[fmt]}"


def _live_target(output: Path | None, fmt: str | None) -> tuple[Path, str]:
    f = fileio.detect_format(output, fmt)
    return (output if output else DEFAULT_OUT / _live_name(f)), f


# ----------------------------------------------------------------- commands
def _enum(args: argparse.Namespace, output: Path, fmt: str):
    wl = args.wordlist or default_wordlist()
    words = fileio.read_wordlist(wl) if args.method in ("brute", "both", "all") else []
    findings = enumerate_domain(
        args.domain, args.method, words, threads=args.threads, verbose=args.verbose,
        api_key=args.apikey, filter_wildcard=not args.no_wildcard_filter,
    )
    for f in findings:
        ui.found(f"{f.subdomain:<45} {f.ip or '(unresolved)':<39} [{','.join(sorted(f.sources))}]")
    fileio.write_findings(findings, output, fmt)
    _saved(f"{len(findings)} subdomain(s)", output)
    return findings


def cmd_enum(args: argparse.Namespace) -> int:
    out, fmt = _target(args.output, "results", args.format)
    _enum(args, out, fmt)
    return 0


def _live(subs: list[str], args: argparse.Namespace, output: Path, fmt: str) -> list[str]:
    ui.info(f"Checking {len(subs)} subdomain(s) for liveness...")
    live = livecheck.filter_live(subs, args.threads, args.timeout, args.verbose)
    fileio.write_lines(live, output, fmt)
    _saved(f"{len(live)} live subdomain(s)", output)
    return live


def cmd_live(args: argparse.Namespace) -> int:
    out, fmt = _live_target(args.output, args.format)
    _live(fileio.read_subdomains(args.input), args, out, fmt)
    return 0


def _resolve(subs: list[str], output: Path, fmt: str) -> None:
    rows, by_ip = ipinfo.extract_ips(subs)
    fileio.write_table(fileio.IP_HEADER, ipinfo.shared_rows(rows, by_ip), output, fmt,
                       list_cols=["Shared_With"])
    _saved("IP results", output)


def cmd_resolve(args: argparse.Namespace) -> int:
    out, fmt = _target(args.output, "ip_results", args.format)
    _resolve(fileio.read_subdomains(args.input), out, fmt)
    return 0


def _shodan(ip_file: Path, key: str | None, output: Path, fmt: str) -> int:
    if not key:
        ui.error("Shodan needs an API key (-k/--apikey or SHODAN_API_KEY).")
        return 1
    ips = fileio.read_public_ips(ip_file)
    if not ips:
        ui.warn("No public IPs to look up.")
        return 0
    results = shodan_lookup.lookup(ips, key)
    fileio.write_table(fileio.SHODAN_HEADER, shodan_lookup.to_rows(results), output, fmt,
                       list_cols=["Open Ports", "CVEs"])
    _saved("Shodan results", output)
    return 0


def cmd_shodan(args: argparse.Namespace) -> int:
    out, fmt = _target(args.output, "shodan_results", args.format)
    return _shodan(args.input, args.apikey, out, fmt)


def cmd_scan(args: argparse.Namespace) -> int:
    d: Path = args.outdir
    fmt = args.format or "csv"
    findings = _enum(args, d / f"results.{EXT[fmt]}", fmt)
    if not findings:
        ui.warn("Nothing found; stopping.")
        return 0
    live = _live([f.subdomain for f in findings], args, d / _live_name(fmt), fmt)
    if not live:
        ui.warn("No live subdomains; stopping.")
        return 0
    ip_path = d / f"ip_results.{EXT[fmt]}"
    _resolve(live, ip_path, fmt)
    if args.shodan_key:
        return _shodan(ip_path, args.shodan_key, d / f"shodan_results.{EXT[fmt]}", fmt)
    return 0


# --------------------------------------------------------------------- main
def main(argv: Sequence[str] | None = None) -> int:
    """Exit codes: 0 ok, 1 runtime error (bad input, API failure), 2 usage error, 130 interrupted."""
    args = build_parser().parse_args(argv)
    ui.setup(no_color=args.no_color, quiet=args.quiet)
    if not args.no_banner and sys.stderr.isatty():
        ui.banner()
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        ui.error(f"File not found: {exc.filename}")
        return 1
    except (SourceError, ValueError) as exc:
        ui.error(str(exc))
        return 1
    except KeyboardInterrupt:
        ui.error("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
