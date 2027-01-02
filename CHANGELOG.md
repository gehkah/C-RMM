# Changelog

## Unreleased

- Security: a request from 127.0.0.1 or ::1 without `X-Forwarded-For` only counts as an administrator when it carries the local token from `App_Data/rmm_local.token` (`X-Rmm-Local-Token`). Before, any local process in the container acted as `localhost.admin`. `rmmctl enroll` and `rmmctl ad-rollout` send the token; local scripts that call `register.aspx` directly need the same header
- Fixed: new RustDesk credentials are now mailed automatically after every password change if an address is stored for the device or its location. Before, a hidden setting that nothing ever set blocked this. The switch is "Automatic e-mails on RustDesk password rotation active" in the SMTP settings
- Security: requests to the CVE scanner no longer follow redirects, so the scanner cannot steer them to internal addresses. If the stored address redirects (for example from http to https), enter the final address

## 0.1.2 (2026-12-30)

- Update hold for devices and locations with reason and optional end date: package jobs, system, Docker and guest updates, mandatory packages, the kiosk and the weekly upgrade are blocked, waiting jobs are held back. Kiosk and weekly upgrade need Windows agent 3.3
- C'RMM Vault is available in English and German: interface, manual, command line tools and mails. It starts in English and shares the language choice with the dashboard
- Dashboard: dialogs, tooltips, messages and logs of server and agents are now also in English if English is selected
- Kiosk, remote control in the browser and WindowsStager are available in English and German. The kiosk follows the language of Windows, remote control the dashboard, WindowsStager has its own button. `STAGER_LANG` in the `.env` of the stager sets the language of the screens during the installation
- CVE scanner: administration page, reports, mails, push messages and guide are available in English and German
- Mails to customers and technicians are now in English. Set `MAIL_LANG=de` in `.env` to keep German mails
- Android app 1.1.0 is available in English and German. It follows the language of the phone, the choice can be changed in the app

## 0.1.1 (2026-12-29)

- Fixed: the package import identifies itself as `CRMM`; the community repository answers the default user agent of PowerShell with HTTP 403, so no updates arrived. The reason of a refusal is now in the worker log
- Dashboard warns if the daily package cycle has not finished for more than 36 hours

## 0.1.0 (first public pre-release, 2026-12-29)

- Security: names of packages reported by an agent can no longer run code in the dashboard; the server only accepts real package names
- Security: after a reset of the host secret a device has to be approved again, before the first caller with its name was trusted
- New optional module C'RMM Vault (`./rmmctl releasevault`): own projects with versions, diffs and change notes below `/rv/`, rollout to target systems on commit with automatic rollback
- C'RMM Vault, agent 1.1.8: every new `docker_compose` target gets its own stack name. Before, all of them were called `current`, and a rollout removed the containers of other Vault projects on the same host. Existing targets keep their name; a rollout stops before it touches another stack of that name. Update the Vault and replace older agents if you use `docker_compose`
- C'RMM Vault: output of commands over SSH could get lost
- C'RMM Vault, agent 1.1.7: on Windows targets `symlink` and `docker_compose` failed from the second rollout on, and commands with quotes were passed on wrongly. Replace older agents on Windows targets
- `./rmmctl backup --no-feed` leaves out the package feed; a backup no longer fills the disk through the container log
- CVE popup: packages left over from an older Debian or Proxmox release (no active APT source any more) are no longer offered an APT upgrade that cannot fix them. Instead they get "🧹 Remove leftover" per row and one button for all leftovers of the host. The Linux agent (1.8.1) removes a package only if it is not on the protection list, ships no service, is not loaded by a running process and the APT dry run removes nothing else; `apt autoremove` runs only if it would remove leftovers alone. Leftovers that fail these checks are marked for manual review
- Runs completely on Linux with Docker Compose; IIS and Chocolatey.Server are no longer needed
- Installer, administration tool, backup and restore
- Windows agent is compiled for the configured domain during installation
- Accepts the current community-scripts update entry point, code sources stay limited to GitHub
- Chocolatey checksum verification is active
- Synology packages for DSM 5.2 to 7 are built on the server; root activation on DSM 7 works again
- Android app is compiled and signed for the configured domain (`./rmmctl android`)
- One-click repair of `/usr/bin/update` in community-scripts containers
- Remote control in the browser (RustDesk) with one-time tickets and one isolated session per person
- `./rmmctl rustdesk-client` packages the newest RustDesk client with the own server settings
- WindowsStager as an optional module: unattended Windows installation over the network
- Only port 443 is open: certificates over TLS-ALPN, RustDesk over WebSocket
- CrowdSec with web application firewall; `./rmmctl bans`, `ban`, `unban`, `allow`
- Edge proxy selectable: Caddy, NPMplus with Cloudflare DNS, or an existing reverse proxy
- Active Directory rollout (`./rmmctl ad-rollout`)
- Dashboard starts in English, German stays one click away (choice is kept per browser)
- New colour scheme: blue `#01A0E2` for normal views and controls, orange for warnings and pending or critical states, red stays for errors and offline (dashboard, catalog, kiosk, remote web, stager, Android app)
- Dashboard has a light and a dark theme; it follows the device setting, the ☀️/🌙 button switches and the choice is kept per browser
- Imported packages are hardened for installation as SYSTEM (`chocolateyBeforeModify.ps1`, exit codes 3010/1641, Chrome/Edge MSI, dependency fixes)
- Daily package cycle: the N most downloaded community packages (`--top-packages`, `TOP_PACKAGES`), own list and blacklist; configurable throttling with automatic pause after a block; `./rmmctl packages`
- Offline packages with vendor installers (`./rmmctl package ID --offline`), daily refresh of imported packages
- Package import also loads the dependency versions a package is limited to
- Own packages: `./rmmctl push` takes several files and `--harden`, `./rmmctl delete ID VERSION` removes a version; own packages are never replaced by the community package with the same id
- Own packages can be uploaded in the dashboard (package import dialog, several files, up to 2 GB each)
- Jobs for packages, updates and scans wait up to `JOB_WAIT_DAYS` (14) for a device that is switched off, are repeated once if the device drops out, and can be cancelled in the list of open jobs
- Weekly upgrade of Windows clients on Fridays at 12:00 with a warning ten minutes earlier, missed runs are caught up; Windows servers are no longer upgraded on their own
- Outdated checksums of Google Chrome and TeamViewer no longer block updates: the Windows agent checks the signature of the vendor instead
- Windows agent: users without administrator rights can reach the agent again (help button, kiosk)
- `crmm-desktop-help`: device information and help button on the Windows desktop
- `KEEP_VERSIONS`: only the newest versions of every package stay in the feed; `./rmmctl prune [COUNT] [--dry-run]`
- Missing dependencies are found and imported automatically, for own packages as well; failed imports are tried again and show the reason
- Fixed: the daily cycle read only 40 of every 100 most downloaded packages
- Browser remote control works with an external RustDesk server that only offers port 443
- Address search for the map works worldwide (OpenStreetMap)
- New name and logo, licence AGPL-3.0
- Linux VMs on Proxmox without an own agent: Docker stacks, container names and APT updates through the QEMU guest agent, APT upgrade with a mandatory backup
- Proxmox VMs are matched to their device entries by SMBIOS UUID and MAC address
- Docker cockpit shows the container names of every stack; Docker jobs of a host wait in a queue (up to 15) instead of being refused
- Windows agent reads the RustDesk ID only from RustDesk's own configuration, so a reinstalled client reports its new ID instead of an old cached one
