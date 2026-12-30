<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/wordmark-dark.svg">
    <img src="docs/brand/wordmark-light.svg" alt="C'RMM" width="420">
  </picture>
</p>

# C'RMM – Community RMM (pre-release)

*C'mon, manage it yourself.*

Self-hosted remote monitoring and management for Windows, Linux, Proxmox VE, Hyper-V and Synology. One Linux VM, one installer, no cloud service.

| I want to … | English | Deutsch |
| --- | --- | --- |
| see what it does and what I need | [Overview](docs/OVERVIEW.md) | [Überblick](docs/OVERVIEW.de.md) |
| install it | [Installation](docs/INSTALL.md) | [Installation](docs/INSTALL.de.md) |
| set it up and use it | [Admin guide](docs/ADMIN.md) | [Admin-Handbuch](docs/ADMIN.de.md) |
| look up commands and settings | [Operations](docs/OPERATIONS.md) | [Betrieb](docs/OPERATIONS.de.md) |
| install PCs over the network | [WindowsStager](docs/STAGER.md) | [WindowsStager](docs/STAGER.de.md) |

## What it does

- Software deployment and updates through an internal Chocolatey feed (Windows) and APT (Linux), with job history per device
- Package repository that looks after itself: imports the most downloaded community packages with their dependencies, keeps them up to date and deletes old versions. Upload your own `.nupkg` files in the dashboard
- Mandatory software per location, installed automatically on new devices
- Jobs wait for devices that are switched off and can be cancelled until then
- Optional button on the Windows desktop with which users request remote support
- Proxmox VE: guests, LXC and Docker stack updates, with a mandatory backup before community-scripts containers are updated
- Docker stacks and APT updates in Linux VMs without an own agent, through the QEMU guest agent
- CVE scanning of installed software, servers, firewalls and hypervisors
- New devices stay in quarantine until an administrator approves them
- One-click repair of missing or outdated community-scripts update entry points
- Remote control in the browser through a self-hosted RustDesk server; the RustDesk client for your devices is packaged with your server settings
- Root terminal in the browser for Linux, Proxmox VE and Synology
- Only port 443 is open, remote control included; CrowdSec bans attackers and filters requests (web application firewall)
- Edge proxy of your choice: built-in Caddy, bundled NPMplus with Cloudflare DNS, or your existing reverse proxy
- Login with a second factor (Authelia), optional Zabbix alerts
- Rollout to a whole Active Directory domain with one script
- Optional offline packages: vendor installers are stored in your own feed, clients need no internet access
- Optional [C'RMM Vault](docs/OPERATIONS.md#crmm-vault): versions your own projects, shows diffs and change notes, and rolls a release out to target systems with health check and automatic rollback
- Optional [WindowsStager](docs/STAGER.md) on a separate VM: unattended Windows 11 and Server 2022 installation over the network with Secure Boot
- Optional Android app for on-call work, compiled and signed for your domain

The user interfaces are available in English and German. The dashboard, C'RMM Vault and WindowsStager start in English and can be switched to German in the browser; messages and logs follow this choice. The Android app follows the language of the phone, the kiosk the language of Windows. Mails are in English or German for the whole installation (`MAIL_LANG` in `.env`). Only the administration page and the mails of the CVE scanner are still in German.

## Screenshots

All devices, addresses and values shown are invented demo data.

![Dashboard with locations, devices and a new device waiting for approval](docs/images/dashboard.png)

| CVE cockpit | Proxmox VE cockpit | Docker cockpit |
|---|---|---|
| [![CVE cockpit](docs/images/cve-cockpit.png)](docs/images/cve-cockpit.png) | [![Proxmox VE cockpit](docs/images/proxmox-cockpit.png)](docs/images/proxmox-cockpit.png) | [![Docker cockpit](docs/images/docker-cockpit.png)](docs/images/docker-cockpit.png) |

## Quick start

Debian 12/13 or Ubuntu 22.04/24.04, 2 CPU cores, 4 GB RAM, 30 GB disk, three DNS names pointing to the VM (`rmm.`, `auth.`, `remote.`), port 443 TCP reachable.

```bash
git clone https://github.com/gehkah/C-RMM.git crmm && cd crmm
sudo ./install.sh --rmm-domain rmm.example.com --auth-domain auth.example.com --email you@example.com
sudo ./rmmctl otp       # one-time code for registering the second factor at first login
sudo ./rmmctl enroll    # commands that connect your first clients
```

For a test network without public DNS add `--tls internal`. `--edge npmplus` uses NPMplus with a Cloudflare DNS certificate, `--edge external` your existing proxy.

## Components

| Service | Purpose |
| --- | --- |
| `proxy` (Caddy) | TLS and routing; by default the only service with a public port |
| `crowdsec` | Bans attackers, web application firewall |
| `npmplus` | Optional edge proxy with web interface |
| `authelia` | Login and second factor |
| `rmm` | Agent API, jobs, dashboard (ASP.NET Core, SQLite) |
| `worker` | Generates dashboard and catalogue, imports requested packages |
| `feed` (BaGetter) | Internal NuGet/Chocolatey feed |
| `agent-builder` | Compiles the Windows agent for your domain, then exits |
| `android-builder` | Optional: compiles and signs the Android app, then exits |
| `cve-scanner` | Vulnerability scanner with its own interface |
| `rustdesk-id`, `rustdesk-relay`, `rustdesk-net` | RustDesk server and its common network |
| `rustdesk-gateway` | Lets RustDesk devices register over port 443 |
| `remote-web` | RustDesk client in the browser, one isolated session per person |
| `releasevault` | Optional: C'RMM Vault, own projects with versions, diffs and rollout |
| `stager/` | Optional, separate installation: WindowsStager |

## Limits of this release

- Windows clients need Chocolatey 2 or newer; the installer script upgrades older versions.
- The Windows agent is not code-signed.
- No audio and no file download in the browser session; no terminal for Windows.
- One server per installation, no high availability.
- Synology packages and the Android app are built automatically, but not yet tested on real devices in this edition. The same applies to network installation with the WindowsStager.

## Licence

[GNU Affero General Public License v3.0](LICENSE) only. If you offer a modified version as a service, its users must be able to get your source code: set `RMM_SOURCE_URL` in `.env`, the dashboard then shows the link.

See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [THIRD_PARTY.md](THIRD_PARTY.md).
