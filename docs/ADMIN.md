# Admin guide: set up and use

[Deutsch](ADMIN.de.md)

Requirement: the [installation](INSTALL.md) is finished and you are logged in to the dashboard. Run commands as root in the folder `/opt/crmm`.

## Part 1: Initial setup

The order matters: with locations and kiosk password in place before the devices, nothing has to be corrected later.

### 1. Secure your own access

```bash
sudo ./rmmctl allow 203.0.113.0/29               # your office address: is never banned
sudo ./rmmctl user add anna anna@example.com     # an own login for every person, prints the password
sudo ./rmmctl backup /mnt/backup                 # first backup
```

- **Every login can do everything**, including starting programs with system rights on all devices. Create logins only where needed and do not share them: the history shows who triggered what.
- Set up a daily backup as a cron job, see [Backup](OPERATIONS.md#backup-and-restore). The archive contains all secrets.

### 2. Create locations

**📍 Locations** → *Add New Location*. A location is, for example, a customer or a branch. New devices are assigned in this order:

| Rank | Rule | Example |
| --- | --- | --- |
| 1 | Set by hand on the device | |
| 2 | Host name starts with a prefix, the longest one wins | `MUC-` |
| 3 | Host name contains a text | `GW` |
| 4 | Public IP address, wildcards allowed | `198.51.100.*` |

Set the **automatic CVE scan** in the same form, e.g. weekly. The default is *off*.

### 3. Set the kiosk password

**🔑 Kiosk Password**. The kiosk is the program on the Windows devices with which a technician on site installs packages and Windows updates. Without a password the protected area stays locked.

### 4. Fill the package repository

**📦 Package import**. There are three ways, and you can combine them:

| Way | When |
| --- | --- |
| Search for a package and import it | You need only certain programs. A good start |
| Set *Most downloaded packages* to e.g. 500 and start the cycle | You want a wide choice that keeps itself up to date. Takes hours and needs disk space |
| Upload your own `.nupkg` | Line-of-business applications and internal software |

You can close the window, the import continues on the server. Only while your own packages are being uploaded does the browser tab have to stay open.

### 5. Connect the first device

1. Open **⚙️ Location Generator**, choose location and system, copy the command. `sudo ./rmmctl enroll` shows it as well.
2. Run the command on the **test device** as administrator or root.
3. The device appears in the **quarantine**. Check name and address, then **✅ Approve**. Refuse unknown devices with **🚫 Reject & Block**.
4. Install a small package and check that the job succeeds.

Then connect the other devices. For a whole Windows domain there is the [AD rollout](OPERATIONS.md#ad-rollout).

### 6. Define mandatory software

Open **📌 Dependencies** on the location, choose package and target group, e.g. Windows clients only:

- **Mandatory installation:** the package must be present.
- **Install + always keep up to date:** new versions in the repository are distributed automatically as well.

The rule applies to all devices of the location, including those approved later. If you delete it, the package stays installed.

### 7. Optional

| What | Where |
| --- | --- |
| Sending e-mail | **📍 Locations** → *SMTP* |
| Android app | `sudo ./rmmctl android --accept-sdk-license` |
| Version and roll out your own projects | `sudo ./rmmctl releasevault`, see [operations guide](OPERATIONS.md#crmm-vault) |
| Zabbix alerts | [Operations guide](OPERATIONS.md#zabbix) |
| Scan servers, firewalls and hypervisors | [CVE scanner](../cve-scanner/README.md) |

Finally go through the [acceptance test](INSTALL.md#7-acceptance-test).

## Part 2: Using the dashboard

### Reading the dashboard

| Area | Content |
| --- | --- |
| Header | Language, mobile view, CVE cockpit, statistics |
| Quarantine | New devices waiting for approval |
| Remote support requests | Users who asked for help |
| Toolbar | Actions for **all** devices |
| Location block | Actions for **one location** and its patch status |
| Device card | State of and actions for **one device** |
| Fleet feed | Running jobs, updates and history |

> **Before every click, check where the button is.** The same action affects all devices in the toolbar, one location in the location block and one device on the card.

### How jobs work

An action creates a job. The agent fetches it, runs it and reports the result to the fleet feed. If the device is switched off, the job waits:

| Job | Waits for the device |
| --- | --- |
| Packages, Windows and APT updates, CVE scan | 14 days (`JOB_WAIT_DAYS` in `.env`) |
| Restart | 2 to 4 hours |
| Proxmox, Hyper-V, Docker, Synology upgrades | 4 to 8 hours |

Restarts and actions on VMs expire quickly on purpose, so that they do not run days later at the wrong time.

- **Switched off in the middle of a job:** if the device stops reporting, the server starts package and update jobs a second time after 1 to 2 hours.
- **Overview:** click the number of open jobs at the top of the dashboard, or **📜 History** → **⏳ Open jobs**. Jobs that have not been fetched yet can be cancelled there.
- **Several devices:** the buttons for all devices and for a location only reach devices that are switched on. The **⚙️ Location Generator** has the option *Include devices that are switched off*.
- **Permanently:** mandatory software on the location also applies to devices that are added later.

### Hold updates

For devices and locations where nothing may be changed: **🔓 Hold updates** on the device card, on the location or in the location manager. A reason is required, an end date is optional. The hold includes that day.

- **Device:** *Same as location*, *On hold* or *Always allowed*. The setting of the device takes precedence.
- **On hold are** installing, updating and removing packages, Windows, APT and DSM updates, Docker and guest updates, mandatory software, the kiosk and the upgrade on Fridays. The agent itself is not updated either.
- **Still possible are** inventory, update scan, CVE scan, remote control and restart.
- **Waiting jobs** are held back and run after the hold is lifted, unless they have expired by then. Jobs that are already running are not stopped.
- **There are no exceptions for single jobs.** Lift the hold to update. The history shows who set and lifted it.
- **Not affected** are updates the device starts itself: Windows Update, `unattended-upgrades`, the automatic updates of DSM.
- **Update the agent first:** the kiosk and the upgrade on Fridays respect the hold from Windows agent 3.3 on. The dialog lists devices with an older agent.

### Common tasks

| I want to … | How |
| --- | --- |
| install a program on one device | Device card → search package → add to queue → install |
| install a program at a whole location | Location → **📌 Dependencies** |
| update all programs | **🚀 Upgrade All** on the card or the location, for all devices in the toolbar |
| install Windows updates | First *scan for updates*, then *updates*. The restart is a separate step |
| update Linux or Synology | *Updates (Linux / APT)* or *Updates (Synology)* |
| see the screen of a device | **🖥️ RustDesk** on the card |
| open a root console | **>_ Terminal** on the card (Linux, Proxmox, Synology) |
| control or migrate VMs | **🟧 Proxmox & VMs** on the card of the host |
| prevent updates on a device or location | **🔓 Hold updates** on the card or the location |
| update Docker stacks | **Docker** on the card. Mark important stacks as critical or lock them first |
| move a device to another location | *Location* on the card |
| reconnect a reinstalled device | *Location* on the card → reset the secret, then approve it again in the quarantine after its next heartbeat |

### Windows clients update themselves on Fridays

The agent creates the task `CRMM-WeeklyUpgrade` on Windows clients. It runs **on Fridays at 12:00** (local time of the device) and brings all Chocolatey packages, the agent included, to the newest version in your repository. A device that was switched off catches up after it is switched on.

- **Windows servers are excluded.** Start updates there yourself, e.g. with **🚀 Upgrade All** on the card.
- **Programs may be closed** while they are being updated. Ten minutes earlier a message therefore asks users to save their work. It only appears if there are updates, and also for runs that are caught up.
- Whatever you import or upload reaches all clients that have the package this way. Check new versions on a test device first.
- To hold a package on a device, run `choco pin add -n PACKAGE` there.

### Wrong checksum with Chrome and TeamViewer

These vendors replace the installer behind the same address. The checksum in the package then no longer matches (`hashes do not match`). In this case the agent checks the digital signature of the downloaded file and only installs it if the signature is valid and belongs to the expected vendor. The log shows this as `[SIGNATUR]`.

Add further packages to `$publishers` in `agents/windows/tools/choco-vendor-signed.ps1` and rebuild the agent (`docker compose up -d --build agent-builder`). `Get-AuthenticodeSignature FILE` shows the name of the vendor after `CN=`.

### Help button for users

The package `crmm-desktop-help` shows computer name, user, IP address, RustDesk ID and the button **Request remote support** at the bottom right of the Windows desktop. It is built automatically during installation and is in the repository.

1. Update the agent on the devices to version 3.2 or newer.
2. Install `crmm-desktop-help`, most easily as mandatory software on the location.
3. A request appears at the top of the dashboard with the comment of the user. **🖥️ RustDesk** connects, the resolve button closes it. The user sees both on the button.

### Closing vulnerabilities

1. Open **🛡️ CVE-Cockpit**. Without an automatic scan, click **🔍 Scan Online Hosts Now** first.
2. Start with **CISA KEV**: these vulnerabilities are already being exploited. Then *Critical*.
3. **Patch** updates the affected package. If it is missing in the repository, the server fetches it first.
4. *Manual* means there is no matching package, update it by hand.

### Proxmox maintenance

1. Check in the Proxmox cockpit that cluster and backups are fine.
2. In a cluster: **🚀 Evacuate Node** moves the running guests to another node.
3. Install the updates of the host.
4. **Ordered PVE Maintenance Reboot** shuts down the remaining guests in the right order and restarts the host.

## Part 3: Regular tasks

| Rhythm | Task |
| --- | --- |
| Daily | Look at quarantine, support requests and failed jobs |
| Weekly | CVE cockpit: KEV and critical vulnerabilities. `sudo ./rmmctl packages`: failed imports |
| Monthly | Windows updates on test devices first, then everywhere. Update the operating system of the VM. `sudo ./rmmctl backup && sudo ./rmmctl update`. Check free space with `df -h` |
| Twice a year | Practise the restore on a test VM. Review logins and remove those no longer needed |

## If something does not work

| Problem | First step |
| --- | --- |
| Dashboard unreachable or 403 | Connect to the VM over SSH: `sudo ./rmmctl status`, then `sudo ./rmmctl bans` |
| Device is offline | Is the service `CrmmAgent` running (Windows)? Does the device reach `https://rmm.example.com`? |
| Job failed | Open the job in the history, the log states the reason |
| Package missing in the catalog | **📦 Package import** → *failed* shows the reason |
| Web terminal breaks off while updating the server | Normal, it runs through the service that restarts. Update the VM over SSH |

More cases: [Troubleshooting](INSTALL.md#troubleshooting). All settings: [Operations guide](OPERATIONS.md).
