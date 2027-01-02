# Operations guide

[Deutsch](OPERATIONS.de.md)

Reference for commands and settings. Setting up and using the dashboard: [Admin guide](ADMIN.md).

Run all commands as root in the installation folder. `./rmmctl` without arguments shows an overview.

## Daily tasks

| Task | Command or place |
| --- | --- |
| Check the state | `./rmmctl status`, `./rmmctl logs [SERVICE]` |
| Approve new devices | Dashboard, quarantine section |
| Get a community package into the internal feed | Dashboard, **📦 Package import** |
| Provide a new RustDesk client | `./rmmctl rustdesk-client` |
| Get a community package including the vendor installer | `./rmmctl package ID --offline` |
| State of the daily package cycle | `./rmmctl packages` |
| Roll out the agent in a Windows domain | `./rmmctl ad-rollout` |
| Show and lift bans | `./rmmctl bans`, `./rmmctl unban ADDRESS` |
| Publish your own package, see [Own packages](#own-packages) | Dashboard, **📦 Package import**, or `./rmmctl push package.1.0.0.nupkg` |
| Delete old package versions | automatically with `KEEP_VERSIONS`, at once with `./rmmctl prune [COUNT] [--dry-run]` |
| Create a login, change its password, remove it | `./rmmctl user add NAME EMAIL`, `user password NAME`, `user remove NAME` |

## Community packages

**Hardening for SYSTEM.** Every imported package is adapted before it goes into the feed, so that installation and upgrade work unattended as SYSTEM:

- `tools/chocolateyBeforeModify.ps1` is added. Chocolatey runs it before every upgrade and uninstall. It stops updater services and processes that keep files of the program open, ends programs that run from its installation folder and waits until no other Windows Installer setup is running (MSI 1618/1603). A script of the package itself runs afterwards. The agent (`CrmmAgent`, `CrmmKiosk`) and RustDesk are never stopped.
- `chocolateyInstall.ps1` calls this script as well. Chocolatey runs the script of the installed, older package on an upgrade, so without this the protection would only work from the second upgrade on.
- Exit codes 3010 and 1641 (restart required) count as success. Chrome and Edge: the enterprise MSI is also installed if the browser has already updated itself.
- In the package description: `<license>` is removed, `vcredist2015` becomes `vcredist140`, `dotnet4.0` is dropped, and fixed version ranges of dependencies become minimum versions.

Chocolatey itself is not changed. `PACKAGE_HARDENING=false` switches the hardening off.

**Daily cycle.** Right after the installation and then every day from 03:00 (`PACKAGE_REFRESH_HOUR`), the worker:

1. reads the `TOP_PACKAGES` most downloaded packages of the community repository (0 = off),
2. adds `data/package-lists/include.txt`, your own list,
3. imports what is missing and updates what is outdated, together with the dependencies.

Packages imported earlier are checked as well. With `PACKAGE_REFRESH_HOUR` empty, nothing is updated, only missing packages are imported. Packages in `data/package-lists/blacklist.txt` and ids containing `unofficial`, `deprecated` or `retired` are skipped. A failed package is tried again daily, after 5 attempts weekly; the package import window shows the reason. Afterwards the worker checks that every package in the feed (own ones included) finds all its dependencies in a fitting version, and imports missing ones. Both lists take one id per line, `#` starts a comment, and changes apply without a restart.

The cycle runs alongside the dashboard and requests from the dashboard. If it is interrupted, it continues where it stopped. A new version reaches the devices through a job, a location policy that keeps the package up to date, or at the latest through the weekly task on the Windows clients ([Fridays at 12:00](ADMIN.md#windows-clients-update-themselves-on-fridays)). `./rmmctl packages` shows progress, pauses and failed packages. If no cycle finishes for more than 36 hours, a warning appears at the top of the dashboard.

**Throttling.** The community repository blocks addresses that send too many requests. All requests are therefore spaced out:

| Variable | Default | Meaning |
| --- | --- | --- |
| `CHOCO_API_DELAY_MS` | 600 | At least this long between two requests |
| `CHOCO_BATCH_DELAY_MS` | 1200 | Additionally after each package of the daily cycle |
| `CHOCO_NUPKG_DELAY_SEC` | 6 | Additionally before each package download |
| `CHOCO_INSTALLER_DELAY_SEC` | 3 | Before each download from a vendor (offline packages) |
| `CHOCO_BLOCK_PAUSE_MIN` | 60 | Pause after a block |

After HTTP 429 the server waits 65 seconds, then 180 seconds, or longer if the repository asks for it. If the repository still answers 429 or 403 after that, all imports pause for `CHOCO_BLOCK_PAUSE_MIN` minutes, so the block does not get longer. Requests from the dashboard stay in the queue and start after the pause.

**Plan disk space and time.** As a guide: the 3000 most downloaded packages took about 12 hours with these values on the first run, and 5000 packages as offline packages need about 300 GB. The worker deletes old versions, see below.

**Old versions.** With `KEEP_VERSIONS=2` in `.env` the two newest versions of every package stay in the feed, own packages included. The worker deletes older ones every 6 hours, but never during a cycle. 0 keeps everything. Older versions stay as long as another package needs exactly them or an open job asks for them. `./rmmctl prune 2 --dry-run` only shows what would be deleted, `./rmmctl prune 2` deletes at once.

## Own packages

Own `.nupkg` packages (line-of-business applications, licensed software, scripts) go into the internal feed through the dashboard (**📦 Package import** → **Upload own packages**, up to 2 GB per file) or with `rmmctl push`. They then appear in the catalog of the dashboard and are deployed like any other package.

1. Build the package on a Windows computer: `choco new mypackage` creates a template, `choco pack` in the package folder creates the `.nupkg`.
2. Upload it in the dashboard, the worker publishes it shortly afterwards. Or copy the file to the VM, e.g. `scp mypackage.1.0.0.nupkg YOURUSER@VM:/tmp/`.
3. Only without the dashboard: publish it on the VM in the folder `/opt/crmm`:

```bash
sudo ./rmmctl push /tmp/mypackage.1.0.0.nupkg
sudo ./rmmctl push --harden /tmp/mypackage.1.0.0.nupkg   # with chocolateyBeforeModify.ps1 like community packages
sudo ./rmmctl push /tmp/packages/*.nupkg                  # several at once
```

| Good to know | |
| --- | --- |
| New version | Every version can be published once. For a change, raise the version in the `.nuspec`; clients then update it like any other package |
| Remove a version | `sudo ./rmmctl delete mypackage 1.0.0`, e.g. after a mistake. The same version can be published again afterwards |
| Same id as a community package | Allowed. An own package is never replaced by the community package, neither by the daily cycle nor as a dependency. Once its last version is removed, the import may take the id over again |
| `--harden` | Adds the same changes as for imported packages: `chocolateyBeforeModify.ps1`, exit codes 3010/1641, dependency fixes. An own `chocolateyBeforeModify.ps1` in the package is kept and runs afterwards |
| Pushing directly from Windows | Not possible with `choco push`, from outside the feed accepts only reads. Upload the package in the dashboard instead (login with second factor) |
| No secrets in packages | The feed is readable without login so that clients can use it. Licence keys and passwords do not belong in packages |

## Offline packages

Many community packages download the actual program from the vendor during installation, so every client needs internet access. An offline package contains the installer itself, and the client gets everything from your own server.

```bash
./rmmctl package 7zip --offline     # convert one package, stops with a reason if that is not possible
./rmmctl package 7zip --online      # use the unmodified package again
./rmmctl package chocolatey         # Chocolatey itself, so that even the first installation works without internet
```

With `OFFLINE_PACKAGES=true` in `.env` (or `--offline-packages` during installation) this happens with every import. If a package cannot be converted, it is used unmodified; `./rmmctl logs worker` shows the reason.

- The package script is only read, never executed. Every file must match a checksum given in the package. The client checks it again.
- Packages cannot be converted if their download address is only determined on the client (e.g. depending on the language) or if they have no checksum.
- At most 2000 MB per file (`OFFLINE_MAX_MB`). Plan for disk space on the VM: packages stay in the feed until `KEEP_VERSIONS` removes older versions.
- **Licence:** many vendors do not allow you to redistribute their installers. The feed can be read without a login. Check the terms of each program before you use it for customers.

## AD rollout

Distributes the agent to all Windows devices of a domain with PowerShell remoting (WinRM). `./rmmctl ad-rollout` shows the complete commands including the token. Run them on a domain controller or management server with the `ActiveDirectory` module, using an account with administrator rights on the target devices.

**Requirement:** WinRM can be reached on the target devices. This is the default on servers. On Windows 10/11 enable it by group policy: *Windows Remote Management (WinRM) → WinRM Service → Allow remote server management through WinRM*, set the *WinRM* service to start automatically, and allow the predefined firewall rule *Windows Remote Management* for the domain profile. If you use your own certificate authority (`--tls internal`), distribute the root certificate by policy as well.

| Option | Effect |
| --- | --- |
| `-WhatIf` | Only shows the affected devices |
| `-SearchBase "OU=..."` | Only this organisational unit |
| `-IncludeServers`, `-ServersOnly` | Servers as well, or servers only (default: clients only) |
| `-ComputerName PC1,PC2` | Individual devices, without an AD query |
| `-InactiveDays 60` | Skips devices that have not logged on for longer than this |
| `-Force` | Also devices where the agent is already running |
| `-InstallTask -TaskCredential (Get-Credential)` | Hourly task until all devices are covered, including new ones |

One run handles at most 50 devices, because the server accepts at most 60 waiting devices. Approve them in the dashboard, then start again. Devices that could not be reached are tried again in the next run. Log and state are stored in `C:\ProgramData\CRMM-Rollout`, readable by administrators only. The agent removes other Chocolatey sources from the device.

## Protection against attacks

Only port 443 is open. CrowdSec reads the access log of the edge proxy and bans attackers for 4 hours. Its web application firewall rejects known attack patterns immediately.

| What | Behaviour |
| --- | --- |
| Vulnerability scanning, known exploits | The address is banned |
| More than 8 wrong passwords or codes | The address is banned, and Authelia locks the account for 15 minutes |
| Package requests, agents that are not approved | Never lead to a ban, so that no customer network is cut off |
| CrowdSec fails | The RMM keeps running, existing bans stay active |

```bash
./rmmctl bans                    # banned and allowed addresses
./rmmctl unban 203.0.113.7
./rmmctl ban 203.0.113.7 72h
./rmmctl allow 203.0.113.0/29    # your own office: never ban, never check
```

**Add your own office address with `allow` right after the installation.** If you lock yourself out, you can still get in over SSH from the management network.

**CrowdSec community:** by default CrowdSec receives a shared blocklist and in return reports attackers (address, type and time of the attack) to CrowdSec in France. Mention this in your privacy policy or switch it off with `CROWDSEC_OFFLINE=true` in `.env`.

**IPv6:** port 443 listens on IPv4 only. Otherwise Docker would show all IPv6 clients with a single internal address. Do not create AAAA records.

**Logs:** the access log of the built-in proxy contains client addresses and is deleted after 7 days; long values in addresses are removed beforehand. NPMplus logs complete addresses in `data/npmplus/nginx/logs`.

### Change the proxy variant

Create a backup, adjust the lines in `.env` and run `./install.sh`. The names stay the same, the agents do not notice the change.

| Variable | `caddy` | `npmplus` | `external` |
| --- | --- | --- | --- |
| `EDGE` | `caddy` | `npmplus` | `external` |
| `PROXY_PUBLISH` | `0.0.0.0:443:443` | `127.0.0.1:8080:80` | `0.0.0.0:8080:80` |
| `SITE_SCHEME` | empty | `http://` | `http://` |
| `TRUSTED_PROXY` | empty | `172.30.250.3/32` | address of the proxy |
| `CADDY_TLS` | empty or `"tls internal"` | empty | empty |
| `COMPOSE_PROFILES` | without `npmplus` | with `npmplus` added | without `npmplus` |

## Backup and restore

```bash
./rmmctl backup /mnt/backup       # stops the services while the backup is running
./rmmctl restore ARCHIVE.tar.gz   # only into an empty installation
```

Daily at 02:00: `0 2 * * * root cd /opt/crmm && ./rmmctl backup /mnt/backup` in `/etc/cron.d/crmm`. Old archives are not deleted.

`./rmmctl backup --no-feed` leaves out the internal package feed, which is often the largest part. After a restore the feed is empty: import community packages again and publish your own packages (`.nupkg`) with `./rmmctl push`. Keep a separate copy of your own packages.

**The archive contains all secrets**, including the key of the encrypted database fields. Store it encrypted and separate from the server. Practise the restore on a test VM at least every six months.

## Updates

```bash
./rmmctl backup && ./rmmctl update
```

If the source code of the Windows agent has changed, `agent-builder` builds a new package version and publishes it in the feed. Distribute it in the dashboard with the button for updating the kiosk and agent, on a pilot device first. Keep the operating system of the VM up to date separately.

## Configuration

The settings are in `.env`. Run `docker compose up -d` after a change.

| Variable | Meaning |
| --- | --- |
| `RMM_BRAND_NAME`, `TZ` | Displayed name, time zone |
| `DASHBOARD_INTERVAL` | Seconds between two dashboard runs (default 60) |
| `NVD_API_KEY` | Optional NIST key for faster CVE queries |
| `EDGE`, `PROXY_PUBLISH`, `SITE_SCHEME`, `TRUSTED_PROXY`, `CROWDSEC_*` | Edge proxy and protection, see [Protection against attacks](#protection-against-attacks) |
| `JOB_WAIT_DAYS` | Days a job for packages, updates or scans waits for a device that is switched off (1 to 60, default 14) |
| `OFFLINE_PACKAGES`, `OFFLINE_MAX_MB`, `PACKAGE_REFRESH_HOUR`, `PACKAGE_HARDENING`, `TOP_PACKAGES`, `KEEP_VERSIONS`, `CHOCO_*` | Import of community packages, see [Community packages](#community-packages) |
| `COMPOSE_PROFILES`, `REMOTE_*`, `RMM_RUSTDESK_*` | Remote control, see below. Empty = off |
| `REMOTE_TICKET_KEY` | Key of the connection tickets |
| `ZABBIX_TOKEN` | Token for Zabbix alerts |
| `RMM_SOURCE_URL` | Link to the source code in the dashboard. Mandatory if others use a modified version (AGPL) |

SMTP for notifications is configured in the dashboard under **Locations**. If automatic sending is active there, the new credentials are mailed after every RustDesk password change to the address stored for the device, otherwise to the one of its location. Without an address nothing is sent. The login (Authelia) has its own configuration in `config/authelia.yml`.

Changing the domain affects every agent, because the address is built into the agent. Keep the old domain running until all devices have been reinstalled.

### Zabbix

Webhook by POST to `https://rmm.example.com/register.aspx?zabbix=1` with the header `X-Zabbix-Token` and the JSON fields `event_id`, `event_name`, `event_nseverity`, `event_severity`, `event_time`, `event_value`, `host_name`, `host_ip`, `site`.

### CVE scanner

`./rmmctl cve-login` shows the login and address. The interface can only be reached through a tunnel: `ssh -L 8443:127.0.0.1:8443 root@VM`. Connecting hypervisors, firewalls and KeePassXC: [cve-scanner/README.md](../cve-scanner/README.md).

### Proxmox and community-scripts

Containers with the tag `community-script` can be updated from the dashboard. A vzdump backup is always created first. Only scripts from GitHub in the organisation `community-scripts` are executed. If `/usr/bin/update` is missing or points to a foreign or discontinued source, a repair button (**Reparieren**) appears at the container. Check the suggested app name and confirm it: the agent creates the official file again and keeps the old one as `/root/update.<time>.bak`. This does not start an update. A valid file is never replaced. An unknown version is normal for apps whose script uses several sources, APT or fixed versions.

**Linux VMs without their own agent:** on running Linux VMs with the QEMU guest agent enabled (VM option *QEMU Guest Agent* and the package `qemu-guest-agent` in the VM), the Proxmox agent finds Docker stacks, container names and pending APT updates through `qm guest exec`. Nothing needs to be installed in the VM. Stack updates and APT upgrades start from the Proxmox cockpit; an APT upgrade always creates a vzdump backup first. VMs that run their own C'RMM agent are only linked to their device entry and are managed there. Docker jobs of a host run one after another, at most 15 can wait in the queue.

### Remote control (RustDesk)

A click on the RustDesk icon of a device opens its screen in the browser. Nothing has to be installed on your own PC. This also works with servers without a monitor, provided RustDesk is running there. ID and password are passed on in an encrypted one-time ticket that is valid for 3 minutes and only for your own login.

- Menu at the bottom left: full screen, clipboard, on-screen keyboard, end session.
- Every logged-in person has their own separate session of about 300 MB. The memory limit of 3 GB (`REMOTE_MEMORY` in `.env`) is enough for about ten at the same time, 20 is the maximum. Without a browser window a session ends after 15 minutes (`REMOTE_IDLE_MINUTES` in `.env`).
- Keyboard layout: `REMOTE_KEYBOARD` in `.env`, e.g. `de`, `us`, `ch` or `ch:fr`. It should match your own PC.
- Limits: no sound. Files transferred with RustDesk only end up in the session on the server and are deleted with it.

**Build the RustDesk client for the devices**

```bash
./rmmctl rustdesk-client          # latest version
./rmmctl rustdesk-client 1.5.5    # specific version
```

The tool downloads the official client from GitHub, verifies the checksum, adds your server and key and publishes it as the package `rustdesk-managed` in the feed. This happens automatically once during installation, afterwards only on command. Update Windows devices in the dashboard, starting with a pilot device. Linux agents adopt the version within an hour if no session is running. For Windows the highest version in the feed always applies; an older one is only used if the feed contains no newer one.

**Port 443 only:** RustDesk connects over `wss://remote.example.com/ws/...` through the proxy. All screen data therefore passes through the server, and there are no direct connections between two devices. RustDesk additionally encrypts the data itself. If you use an installed RustDesk client to control devices, enable **Use WebSocket** under *Network* and enter `https://remote.example.com` as the API server. For direct connections use `--rustdesk-direct` during installation (or `RUSTDESK_BIND=0.0.0.0` and `RMM_RUSTDESK_WEBSOCKET=N`); ports 21115–21117 TCP and 21116 UDP must then also be open.

**Server:** `hbbs` and `hbbr` run on the same VM. To enable them later, set `COMPOSE_PROFILES=rustdesk` in `.env`, `REMOTE_DOMAIN` and `RMM_RUSTDESK_HOST` to `remote.example.com`, `RMM_RUSTDESK_WEB_URL` to `https://remote.example.com` and `RMM_RUSTDESK_WEBSOCKET=Y`, leave `RMM_RUSTDESK_KEY` empty, then run `./install.sh`.

**Existing RustDesk server:** `COMPOSE_PROFILES=remote-web`, plus `RMM_RUSTDESK_HOST` and `RMM_RUSTDESK_KEY` of the existing server and `REMOTE_DOMAIN` and `RMM_RUSTDESK_WEB_URL` for the browser client. If this server can only be reached on port 443, also set `RMM_RUSTDESK_WEBSOCKET=Y`, otherwise `N`. Then run `docker compose up -d --build`.

### Windows agent on the client

| What | Place |
| --- | --- |
| Programs | `C:\Program Files\CRMM` (`CrmmAgent.exe`, `CrmmKiosk.exe`) |
| Data and logs, administrators only | `C:\ProgramData\CRMM` |
| Settings and secret | `HKLM\SOFTWARE\CRMM` |
| Service, package, scheduled task | `CrmmAgent`, `crmm-agent`, `CRMM-WeeklyUpgrade` (clients only) |
| Help button (optional) | Package `crmm-desktop-help`, task `CRMM-DesktopHelp`, `C:\Program Files\CRMM Desktop Help` |
| Catalogue cache of the kiosk | `%LocalAppData%\CRMM` |

### Terminal

Linux, Proxmox and Synology devices have a terminal with `root` rights directly in the browser. The agent establishes the connection, no port is open on the device. Opening and closing are recorded in the history. There is no terminal for Windows; use remote control there.

### Android app

The app is in German on phones set to German, otherwise in English; the choice can be changed in the app under **Terminal & app**. `./rmmctl android` rebuilds the app. After that, every `./rmmctl update` does this automatically if something has changed. The signing key is in the volume `android_keys` and is part of the backup. **If it is lost, the app must be reinstalled on every phone.**

### C'RMM Vault

`sudo ./rmmctl releasevault` switches the module on. It is then available at `https://rmm.example.com/rv/` and in the dashboard through **📦 Vault**. It versions your own projects, shows diff and change note, and puts a release on a target system on **commit**. The interface starts in English and can be switched to German. Manual: [HANDBOOK.md](../releasevault/HANDBOOK.md).

- People sign in through Authelia. New accounts get the role in `RV_DEFAULT_ROLE` in `.env` (default `admin`; `viewer`, `editor` and `releaser` are possible).
- Target systems need their own agent, the interface shows the command.
- Mails of C'RMM, C'RMM Vault and the CVE scanner are written in English. For German mails set `MAIL_LANG=de` in `.env` and run `docker compose up -d`.
- Never change `RV_SECRET_KEY`, stored credentials would be lost.
- With the bundled NPMplus nothing else is needed: the command excludes only the upload address from its web application firewall (`data/npmplus/custom_nginx/server_proxy.conf`).
- Your own proxy (`EDGE=external`) must pass WebSockets and allow uploads up to 1 GB.

### Logo

Your own logo: replace `webroot/logo.svg`, `webroot/favicon.ico` and `webroot/icon-*.png`, and `config/authelia-assets/` for the login page. Then run `docker compose up -d --build`.

## Renew secrets

| Secret | Procedure |
| --- | --- |
| Login password | `./rmmctl user password NAME` |
| Cloudflare token (`npmplus`) | Create a new one at Cloudflare, run `./rmmctl npmplus-setup`, then delete the old one |
| NPMplus password | Change it in the web interface and enter it in `.env` as `NPMPLUS_ADMIN_PASSWORD` |
| `FEED_API_KEY`, `CVE_API_TOKEN`, `ZABBIX_TOKEN`, `REMOTE_TICKET_KEY` | Replace it in `.env`, `docker compose up -d` |
| CVE scanner password | Change it in the scanner's interface |
| Lost second factor | `docker compose exec authelia authelia storage user totp delete NAME --config /config/configuration.yml` |
| Compromised device | Remove or block it in the dashboard, reinstall the device and connect it again |
| `App_Data/rmm_master.key` | **Do not delete it.** Without it the encrypted fields are lost |

## Security in daily use

- Anyone who can log in to the dashboard can run programs with system rights on all devices. Give out logins sparingly. This also applies to remote control and the terminal.
- Allow SSH to the VM only with a key and only from the management network.
- Put another reverse proxy in front only with `EDGE=external`. Otherwise all devices appear to have the same address, and one ban affects all of them.
- The internal feed can be read without a login so that clients can use it. Do not put licence keys or passwords into packages.

## Uninstall

`docker compose down -v` deletes the services **and all data**. Agent on Windows: `choco uninstall crmm-agent`. Linux: the installation command with `| sudo bash -s -- --uninstall`.
