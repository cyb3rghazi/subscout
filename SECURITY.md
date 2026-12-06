# Security policy

**Responsible use:** subscout performs active DNS and HTTP probing. Only run it against assets you own or are explicitly authorised to test.

**Reporting a vulnerability in subscout itself:** please open a private security advisory on GitHub (Security tab -> "Report a vulnerability") rather than a public issue. Expect an acknowledgement within a few days.

API keys: prefer the `VT_API_KEY` / `SHODAN_API_KEY` environment variables over `-k` so keys don't land in shell history or process listings.
