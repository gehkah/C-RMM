# Contributing

1. Open an issue before larger changes. Contributions are accepted under AGPL-3.0 (see [LICENSE](LICENSE)).
2. Never commit `.env`, `data/`, `secrets/`, real host names, customer names or addresses. Use `example.com` and the ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
3. Templates in `webroot/` and `agents/` contain placeholders such as `__RMM_BASE_URL__`; keep installation-specific values out of the code.
4. Agents must keep working with Python 3.8 and the standard library only.

| Part | Check |
| --- | --- |
| Server, Windows agent | `docker compose build` |
| WindowsStager | `cd stager && docker build -t stager . && docker run --rm --entrypoint python3 stager tests/verify_stager.py` |
| CVE scanner | `cd cve-scanner && pip install -r requirements.txt -r requirements-dev.txt && pytest` |
| Whole stack | Acceptance test in [docs/INSTALL.md](docs/INSTALL.md) on a disposable VM |
