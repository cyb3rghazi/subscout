from types import SimpleNamespace

import pytest
import requests

from subscout import dns, fileio, ipinfo, livecheck
from subscout.cli import build_parser, default_wordlist, main
from subscout.engine import merge
from subscout.models import Finding, SourceError
from subscout.sources import brute, certspotter, virustotal


# ---------------------------------------------------------------- classify
@pytest.mark.parametrize("ip,expected", [
    ("8.8.8.8", "Public"), ("10.0.0.1", "Private"), ("172.16.5.5", "Private"),
    ("172.32.0.1", "Public"), ("192.168.1.1", "Private"), ("127.0.0.1", "Private"),
    ("169.254.1.1", "Private"), ("100.64.0.1", "Private"), ("::1", "Private"),
    ("2606:4700::1111", "Public"), ("300.1.1.1", "Unknown"), ("nope", "Unknown"),
])
def test_classify_ip(ip, expected):
    assert ipinfo.classify_ip(ip) == expected


def test_shared_origin():
    ips = {"a.x.com": "1.1.1.1", "b.x.com": "1.1.1.1", "c.x.com": "10.0.0.1"}
    rows, by_ip = ipinfo.extract_ips(ips, resolver=ips.get)
    out = ipinfo.shared_rows(rows, by_ip)
    assert ("a.x.com", "1.1.1.1", "Public", "b.x.com") in out
    assert ("c.x.com", "10.0.0.1", "Private", "") in out


# --------------------------------------------------------------- file I/O
def test_read_subdomains_handles_csv_header_and_plain(tmp_path):
    f = tmp_path / "in.csv"
    f.write_text("Subdomain,IP,Sources\nWWW.x.com,1.1.1.1,brute\n\n# c\nwww.x.com,,\nmail.x.com,,\n")
    assert fileio.read_subdomains(f) == ["www.x.com", "mail.x.com"]


def test_write_to_bare_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fileio.write_findings([Finding("a.x.com", "1.1.1.1", {"brute"})], "results.csv")
    assert (tmp_path / "results.csv").read_text().splitlines()[1] == "a.x.com,1.1.1.1,brute"


def test_shared_with_is_valid_csv(tmp_path):
    p = tmp_path / "o.csv"
    fileio.write_table(fileio.IP_HEADER, [("a", "1.1.1.1", "Public", "b;c")], p)
    import csv
    assert list(csv.reader(p.open()))[1] == ["a", "1.1.1.1", "Public", "b;c"]


def test_read_public_ips(tmp_path):
    p = tmp_path / "ip.csv"
    p.write_text("Subdomain,IP,Type,Shared_With\na,1.1.1.1,Public,\nb,10.0.0.1,Private,\nc,1.1.1.1,Public,\n")
    assert fileio.read_public_ips(p) == ["1.1.1.1"]


def test_bundled_wordlist():
    words = fileio.read_wordlist(default_wordlist())
    assert len(words) >= 900 and "www" in words


# ------------------------------------------------------------------ brute
def test_bruteforce_filters_wildcard(monkeypatch):
    table = {"www.x.com": "1.1.1.1", "junk.x.com": "9.9.9.9", "api.x.com": "2.2.2.2"}

    def fake(host):
        if host.endswith(".x.com") and host not in table:
            return "9.9.9.9"          # wildcard answer
        return table.get(host)

    monkeypatch.setattr(dns, "resolve", fake)
    res = brute.bruteforce("x.com", ["www", "junk", "api", "nothing"], threads=2)
    assert sorted(f.subdomain for f in res) == ["api.x.com", "www.x.com"]


# --------------------------------------------------------------- certspotter
class FakeResp:
    def __init__(self, data, code=200):
        self._d, self.status_code, self.text = data, code, str(data)

    def json(self):
        return self._d


class FakeSession:
    def __init__(self, *resps):
        self.resps, self.calls = list(resps), []

    def get(self, url, **kw):
        self.calls.append(kw)
        return self.resps.pop(0)


def test_certspotter_suffix_match_wildcards_and_pagination():
    s = FakeSession(
        FakeResp([{"id": "1", "dns_names": ["*.x.com", "evil-x.com", "a.x.com", "x.com.evil.io"]}]),
        FakeResp([{"id": "2", "dns_names": ["B.X.com"]}]),
        FakeResp([]),
    )
    assert certspotter.fetch("x.com", session=s) == {"x.com", "a.x.com", "b.x.com"}
    assert s.calls[1]["params"]["after"] == "1"


def test_certspotter_errors():
    with pytest.raises(SourceError, match="rate limit"):
        certspotter.fetch("x.com", session=FakeSession(FakeResp({}, 429)))


def test_virustotal_pagination_and_bad_key():
    s = FakeSession(
        FakeResp({"data": [{"id": "a.x.com"}], "links": {"next": "https://next"}}),
        FakeResp({"data": [{"id": "B.x.com"}], "links": {}}),
    )
    assert virustotal.fetch("x.com", "k", session=s) == {"a.x.com", "b.x.com"}
    with pytest.raises(SourceError, match="API key"):
        virustotal.fetch("x.com", "bad", session=FakeSession(FakeResp({}, 401)))


def test_merge_combines_sources_and_keeps_ip():
    m = merge([Finding("a.x.com", "1.1.1.1", {"brute"})], [Finding("a.x.com", "", {"certspotter"})])
    assert len(m) == 1 and m[0].ip == "1.1.1.1" and m[0].sources == {"brute", "certspotter"}


# --------------------------------------------------------------------- live
def test_check_live_prefers_https_and_handles_errors():
    class S:
        def get(self, url, **kw):
            if url.startswith("https"):
                raise requests.ConnectionError()
            return SimpleNamespace(status_code=200, close=lambda: None)

    assert livecheck.check_live("a.x.com", session=S()) == "http://a.x.com"

    class Dead:
        def get(self, url, **kw):
            return SimpleNamespace(status_code=503, close=lambda: None)

    assert livecheck.check_live("a.x.com", session=Dead()) is None


# ---------------------------------------------------------------------- CLI
def test_cli_pipeline_enum_live_resolve(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(dns, "resolve", lambda h: {"www.x.com": "1.1.1.1", "api.x.com": "1.1.1.1"}.get(h))
    monkeypatch.setattr(dns, "wildcard_ip", lambda d: None)
    monkeypatch.setattr(livecheck, "check_live", lambda s, *a, **k: "http://" + s if s == "www.x.com" else None)
    wl = tmp_path / "wl.txt"
    wl.write_text("www\napi\nnope\n")
    out = tmp_path / "out"
    rc = main(["--no-banner", "--no-color", "scan", "-d", "x.com", "-m", "brute", "-w", str(wl),
               "-O", str(out)])
    assert rc == 0
    assert fileio.read_subdomains(out / "results.csv") == ["api.x.com", "www.x.com"]
    assert (out / "live_subdomains.txt").read_text() == "www.x.com\n"
    assert (out / "ip_results.csv").read_text().splitlines()[1] == "www.x.com,1.1.1.1,Public,"


def test_cli_missing_input_is_clean_error(tmp_path):
    assert main(["--no-banner", "live", "-i", str(tmp_path / "nope.txt")]) == 1


def test_cli_requires_vt_key():
    assert main(["--no-banner", "enum", "-d", "x.com", "-m", "virustotal", "-k", ""]) == 1


def test_parser_shows_help():
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--help"])


def test_global_flags_work_after_subcommand(tmp_path):
    assert main(["live", "-i", str(tmp_path / "nope.txt"), "--no-banner", "--no-color", "-q"]) == 1


# ------------------------------------------------------- formats & piping
def test_json_output_has_real_lists(tmp_path):
    import json
    p = tmp_path / "r.json"
    fileio.write_findings([Finding("a.x.com", "1.1.1.1", {"brute", "certspotter"})], p, "json")
    assert json.loads(p.read_text()) == [
        {"subdomain": "a.x.com", "ip": "1.1.1.1", "sources": ["brute", "certspotter"]}]


def test_format_detection():
    assert fileio.detect_format("a.json", None) == "json"
    assert fileio.detect_format("a.jsonl", None) == "jsonl"
    assert fileio.detect_format("a.csv", None) == "csv"
    assert fileio.detect_format("a.json", "csv") == "csv"
    assert fileio.detect_format("-", None) == "csv"


@pytest.mark.parametrize("fmt", ["csv", "json", "jsonl"])
def test_every_output_format_is_readable_as_input(tmp_path, fmt):
    p = tmp_path / f"r.{fmt}"
    fileio.write_findings([Finding("b.x.com", "1.1.1.1", {"brute"}), Finding("a.x.com")], p, fmt)
    assert fileio.read_subdomains(p) == ["a.x.com", "b.x.com"]


def test_public_ips_from_json(tmp_path):
    p = tmp_path / "ip.json"
    fileio.write_table(fileio.IP_HEADER, [("a", "1.1.1.1", "Public", ""), ("b", "10.0.0.1", "Private", "")],
                       p, "json", list_cols=["Shared_With"])
    assert fileio.read_public_ips(p) == ["1.1.1.1"]


def test_stdin_to_stdout_pipeline(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("a.x.com\nb.x.com\n"))
    monkeypatch.setattr(dns, "resolve", lambda h: "8.8.8.8")
    rc = main(["resolve", "-i", "-", "-o", "-", "-f", "jsonl", "--no-banner"])
    cap = capsys.readouterr()
    assert rc == 0
    import json
    rows = [json.loads(line) for line in cap.out.splitlines()]
    assert [r["subdomain"] for r in rows] == ["a.x.com", "b.x.com"]
    assert rows[0]["shared_with"] == ["b.x.com"]
    assert "[+]" not in cap.out          # status lines never pollute stdout
    assert "saved to" not in cap.err     # nothing to report when writing to stdout


def test_scan_json_filenames(tmp_path, monkeypatch):
    monkeypatch.setattr(dns, "resolve", lambda h: "1.1.1.1" if h == "www.x.com" else None)
    monkeypatch.setattr(dns, "wildcard_ip", lambda d: None)
    monkeypatch.setattr(livecheck, "check_live", lambda s, *a, **k: "http://" + s)
    wl = tmp_path / "w.txt"
    wl.write_text("www\n")
    assert main(["scan", "-d", "x.com", "-m", "brute", "-w", str(wl), "-O", str(tmp_path / "o"),
                 "-f", "json", "--no-banner"]) == 0
    assert sorted(p.name for p in (tmp_path / "o").iterdir()) == [
        "ip_results.json", "live_subdomains.json", "results.json"]
