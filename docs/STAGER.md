# WindowsStager (optional)

[Deutsch](STAGER.de.md)

Installs Windows 11 and Windows Server 2022 over the network (PXE), also with Secure Boot enabled. Afterwards it sets up the RMM agent, RustDesk and the selected packages. The finished device appears in the quarantine of the dashboard.

The web interface starts in English; the **🌐** button at the top switches to German.

## 1. Requirements

| What | Requirement |
| --- | --- |
| VM | A **separate** VM with Debian 12/13 or Ubuntu 22.04/24.04, 2 cores, 4 GB RAM, 60 GB disk |
| Network | In the same LAN segment (VLAN) as the PCs, with a static IP address. Do not install it on the RMM VM |
| Ports in the LAN | UDP 67, 69, 4011 · TCP 443, 445, 8080 |
| DHCP | The existing DHCP server stays unchanged. The stager only adds the network boot information (ProxyDHCP) |
| Windows | Original ISO from Microsoft and valid licences. Neither is included |
| RMM | Already running and reachable from the PCs over HTTPS |

The stager belongs in the internal network only. Never make it reachable from the internet.

## 2. Install

Copy the `stager` folder to the VM, e.g. to `/opt/stager`, then:

```bash
cd /opt/stager && chmod +x install.sh
sudo ./install.sh --rmm-url https://rmm.example.com
```

If the RMM uses its own certificate authority (`--tls internal`), run `./rmmctl ca > rmm-ca.crt` on the RMM server, copy the file to the stager VM and add `--rmm-ca rmm-ca.crt`. Newly installed PCs then trust it automatically.

The script installs Docker, builds everything and shows the address and password at the end. The web interface is only available over HTTPS, with its own certificate: the browser shows a warning on the first visit.

## 3. Set up

1. Copy the **Windows ISO** to `data/isos` (e.g. with `scp`) and import it in the web interface under *ISOs & drivers*.
2. Enter the **bootstrap token**: `./rmmctl enroll` on the RMM server shows the commands, and the value after `X-Bootstrap-Token:` is the token. Save it in the web interface with the RMM server. Without a token the RMM accepts only a few new devices per location.
3. Adjust the **profile** (*Staging profiles*): edition, language, time zone, local administrator password, packages. The catalogue comes from the RMM feed. `crmm-agent` is always included.
4. `data/config/initial_profile_passwords.txt` contains the initial passwords of the two sample profiles. Set your own and delete the file.
5. If necessary, upload **drivers** for WinPE (network, storage) as a ZIP file. It must contain the `.inf`, `.sys` and `.cat` files, not setup programs.

## 4. Install a PC

> **The installation erases the PC's disk completely.**

1. Start the PC from the network (usually F12, *IPv4 PXE*). On a running Windows you can also use the helper program at `https://STAGER-IP/pxe`.
2. The PC reports to the stager and waits. Nothing happens without approval.
3. Select a name and profile in the web interface and **approve** the PC.
4. Windows, agent, RustDesk and packages are installed. The web interface shows the progress.
5. Approve the new device in the quarantine of the RMM dashboard.

**Same name as before?** The RMM rejects a known device with a new secret. Either remove the old device in the dashboard, or first enter the value `Secret` from `HKLM\SOFTWARE\CRMM` for the host.

## 5. Operation

| Task | Command (in `/opt/stager`) |
| --- | --- |
| State | `docker compose ps` |
| Log | `docker compose logs -f stager` |
| Update | Copy the new files over the old ones, then run `./install.sh` |
| Backup | `docker compose stop`, save the `data` folder (without `isos`, `smb`, `tftp`) and `.env`, `docker compose start` |
| Change the password | `STAGER_ADMIN_PASSWORD` in `.env`, then `docker compose up -d` |
| Language of the installation screens | `STAGER_LANG=en` or `de` in `.env`, `docker compose up -d`, then activate the ISO for PXE again |
| Address changed | `STAGER_SERVER_IP` in `.env`, `docker compose up -d`, then activate the ISO for PXE again |

## 6. Security

- Boot files and the answer file travel through the LAN unencrypted, because WinPE does not know any certificate yet. The answer file contains the local administrator password. It is protected by a one-time token and locked after one download. Still, use a separate VLAN for installations if possible.
- The password of the file share is part of the boot image and is not a secret. The share is read-only and contains ISO contents and drivers.
- `data/` and `.env` contain passwords. Do not pass them on.

## 7. Troubleshooting

| Symptom | Cause and solution |
| --- | --- |
| The PC does not find a network boot server | Different VLAN, or DHCP snooping/port security blocks it. Set the switch port of the stager VM to trusted |
| The DHCP server has options 66/67 | Remove them, or switch off ProxyDHCP in the settings |
| *ProxyDHCP* is red | `docker compose logs stager`: usually another service occupies UDP 67 or 69 |
| The PC starts but has no network | The network driver for WinPE is missing, see step 3.5 |
| The catalogue stays at 2 packages | The feed does not contain more yet, or the connection to the RMM fails (check the log) |
| The device does not appear in the dashboard | Look at `C:\ProgramData\CRMM\staging_provision.log` and `staging_agent.log` on the PC |
