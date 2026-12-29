# Third-party components

C'RMM itself is licensed under AGPL-3.0. Nothing below is bundled in this repository. Images and packages are downloaded during installation and keep their own licences.

| Component | Use | Licence |
| --- | --- | --- |
| Caddy | Reverse proxy | Apache-2.0 |
| caddy-crowdsec-bouncer | CrowdSec in the reverse proxy | Apache-2.0 |
| CrowdSec and its rules | Bans, web application firewall | MIT |
| NPMplus (optional) | Edge proxy with web interface | AGPL-3.0 / MIT |
| Authelia | Login | Apache-2.0 |
| BaGetter | Package feed | MIT |
| .NET, ASP.NET Core, PowerShell | Runtime | MIT |
| System.Data.SQLite, SQLite | Database | Public domain |
| Android SDK (optional, after accepting the licence) | Build of the Android app | Android SDK License |
| Eclipse Temurin (optional) | Build of the Android app | GPL-2.0 with Classpath Exception |
| RustDesk server and client (optional) | Remote control | AGPL-3.0 |
| noVNC | Screen in the browser | MPL-2.0 |
| TigerVNC, Openbox | Desktop of the browser session | GPL-2.0-or-later |
| aiohttp | Server of the browser client | Apache-2.0 |
| dnsmasq, Samba, wimtools, hivex, 7-Zip (stager) | Network installation | GPL-2.0/3.0, LGPL |
| FastAPI, Uvicorn, HTTPX (stager) | Admin interface | MIT, BSD-3-Clause |
| Windows (stager, supplied by the operator) | Installation media | Microsoft licence terms |
| Go, golang.org/x/crypto and x/sys, google/uuid, modernc.org/sqlite (vault) | Server and agent of C'RMM Vault | BSD-3-Clause |
| gorilla/websocket, pkg/sftp (vault) | Agent connection, SSH rollout | BSD-2-Clause |
| React, Vite, Tailwind CSS (vault) | Interface of C'RMM Vault | MIT |
| Lucide (vault) | Icons | ISC |
| Leaflet (loaded from unpkg.com) | Map in the dashboard | BSD-2-Clause |
| OpenStreetMap, Nominatim | Map data and address search (the browser sends the typed address) | see provider |
| Python packages of the CVE scanner | see `cve-scanner/requirements.txt` | various |

Chocolatey, RustDesk, Proxmox, Synology, Zabbix and other names are trademarks of their owners. This project is not affiliated with them.
