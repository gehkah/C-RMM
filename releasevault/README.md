# ReleaseVault module

Optional module of C'RMM: versions own projects, shows diffs and change notes, and rolls a release out to target systems on commit, with health check and automatic rollback. Served at `https://<RMM_DOMAIN>/rv/`.

Switch on: `sudo ./rmmctl releasevault`. Manual: [HANDBOOK.md](HANDBOOK.md), German: [HANDBUCH.md](HANDBUCH.md).

| Folder | Content |
| --- | --- |
| `server/` | Web app and API (Go, SQLite) |
| `web/` | Interface (React), built for the path in `RV_BASE_PATH` |
| `agent/` | Agent for target systems (Linux, Windows) |
| `cli/` | Upload scripts for PowerShell 7 and Python, `rvcli` |
| `pkg/` | Shared code |

Tests: `docker build --target test releasevault`

Differences from the standalone version: login only through the reverse proxy (`RV_PROXY_AUTH`), served below a path, one stored token per server, no tray app.
