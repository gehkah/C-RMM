# C'RMM at a glance

[Deutsch](OVERVIEW.de.md)

C'RMM manages Windows, Linux, Proxmox VE, Hyper-V and Synology from one dashboard. Everything runs on a Linux VM of your own: dashboard, package repository, remote control and CVE scanner. There is no cloud service and no licence per device.

![Dashboard with locations, devices and a new device waiting for approval](images/dashboard.png)

*All devices, addresses and values shown are invented demo data.*

## Who it is for

| Good fit | Not a fit |
| --- | --- |
| IT service providers and in-house IT with several locations | Teams without anyone to look after Linux and Docker |
| Mixed environments with Windows, Linux and Proxmox | High availability: there is exactly one server |
| Anyone who wants to keep data and remote control in-house | Roles with limited rights: every login can do everything |

**Pre-release:** try it with a few test devices first. The [README](../README.md#limits-of-this-release) lists what has not been tested on real devices yet.

## What it does

| Area | Functions |
| --- | --- |
| **Software** | Install, update and remove packages on one device, per location or on all devices. Mandatory software per location that installs itself on new devices |
| **Package repository** | Your own Chocolatey feed. On request it imports the most downloaded community packages with their dependencies, keeps them up to date and adapts them for unattended installation. Upload your own `.nupkg` files |
| **System updates** | Find and install Windows Update, APT and Synology packages, trigger restarts |
| **Security** | CVE scan of installed software, rated by CVSS, EPSS and CISA KEV. Update affected packages with one click. Defender status |
| **Proxmox VE** | Control, migrate and back up VMs and containers, evacuate a node, ordered maintenance reboot. Updates for community-scripts containers and Docker stacks in guests |
| **Hyper-V** | Control VMs, checkpoints, ordered maintenance reboot |
| **Docker** | Show and update Compose stacks. Important stacks can be marked as critical or locked |
| **Remote control** | Screen in the browser through your own RustDesk server, `root` terminal for Linux, Proxmox and Synology |
| **For users** | Button on the Windows desktop to request remote support |
| **On site** | Software kiosk on Windows devices: technicians install packages and Windows updates directly at the PC, protected by a password |
| **On the go** | Mobile view, optional Android app with on-call mode |
| **New PCs** | Optional [WindowsStager](STAGER.md): unattended installation of Windows 11 and Server 2022 over the network |

| CVE cockpit | Proxmox cockpit | Docker cockpit |
| --- | --- | --- |
| [![CVE cockpit](images/cve-cockpit.png)](images/cve-cockpit.png) | [![Proxmox cockpit](images/proxmox-cockpit.png)](images/proxmox-cockpit.png) | [![Docker cockpit](images/docker-cockpit.png)](images/docker-cockpit.png) |

## How it is built

```mermaid
flowchart LR
    A[Admin in the browser] -->|443| P
    C[Windows, Linux, Proxmox, Synology] -->|443| P
    subgraph VM[One Linux VM with Docker]
        P[Proxy + CrowdSec]
        P --> L[Authelia: login with second factor]
        P --> R[rmm: dashboard, jobs, agents]
        P --> F[feed: package repository]
        P --> W[RustDesk: remote control]
        K[worker: generates dashboard, imports packages] --> F
        R --- K
        R --> S[cve-scanner]
    end
    K -->|Import| I[Community repository]
```

- **The agents open the connection.** No port has to be open on the devices, and only 443 on the VM.
- **New devices go into quarantine** and accept jobs only after approval.
- **The Windows agent is built on your VM**, fixed to your domain.

[SECURITY.md](../SECURITY.md) describes the security model and its limits.

## What you need

- [ ] **A VM** with Debian 12/13 or Ubuntu 22.04/24.04, not an LXC container
- [ ] **A domain** with three names pointing to the IP address of the VM, e.g. `rmm.`, `auth.` and `remote.example.com`
- [ ] **Port 443 (TCP)** open to the VM, SSH only from your own management network
- [ ] **Internet access** of the VM for Docker images, CVE data and packages
- [ ] **An authenticator app** for the second factor
- [ ] **A place for backups** outside the VM
- [ ] **A test device** for each operating system you want to manage

Without a public domain it works in a test network with its own certificate authority (`--tls internal`).

**How big should the VM be?**

| Use | Cores | RAM | Disk |
| --- | --- | --- | --- |
| Minimum | 2 | 4 GB | 30 GB |
| Per simultaneous remote control session in the browser | | + 300 MB | |
| Per 1000 offline packages in the feed | | | + 60 GB |

There are no measurements yet for the maximum number of devices. Start small and watch load and disk space.

## The way to a working system

1. **[Install](INSTALL.md):** get the files and start `install.sh`. The script installs Docker, creates the secrets, builds everything and shows the first login.
2. **[Set up](ADMIN.md#part-1-initial-setup):** secure the access, create locations, connect the first device.
3. **[Use](ADMIN.md#part-2-using-the-dashboard):** distribute software, updates, vulnerabilities, remote control.
4. **[Operate](OPERATIONS.md):** backups, updates and all settings in detail.
