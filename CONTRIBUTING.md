# Contributing

```bash
git clone https://github.com/<your-username>/subscout.git && cd subscout
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,shodan]"
ruff check . && pytest
```

- Tests are offline: mock DNS (`subscout.dns.resolve`) and HTTP, never hit real services.
- **New discovery source?** Add `src/subscout/sources/<name>.py` with a `fetch(domain, ...) -> set[str]` that raises `SourceError` on failure, wire it into `engine.py`, add tests.
- Status messages go through `subscout.ui` (stderr); only results go to stdout.
- Add a line to `CHANGELOG.md` for user-visible changes.
