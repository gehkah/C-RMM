# Installation guide

[Deutsch](INSTALL.de.md)

## 1. Requirements

| What | Requirement |
| --- | --- |
| VM | Debian 12/13 or Ubuntu 22.04/24.04, 2 cores, 4 GB RAM, 30 GB disk (with `--top-packages` far more: plan about 60 GB per 1000 offline packages). About 300 MB more RAM for each simultaneous remote control session in the browser |
| DNS | Three names below the same parent domain, e.g. `rmm.example.com`, `auth.example.com` and `remote.example.com` (remote control), all pointing to the IP address of the VM |
| Inbound ports | **Only 443 (TCP)**, remote control included. SSH (22) only from your own management network |
| Internet access | For Docker images, CVE data and community packages |

Use a real VM, not a system container (LXC).

## 2. Copy the files to the VM

```bash
sudo apt-get update && sudo apt-get install -y git
sudo git clone https://github.com/gehkah/C-RMM.git /opt/crmm
cd /opt/crmm
```

If you copied the folder in another way, run `chmod +x install.sh rmmctl` once.

## 3. Who answers on port 443?

All services run in an internal Docker network. Only the edge proxy can be reached from outside. There are three variants, selected with `--edge`:

| | `caddy` (default) | `npmplus` | `external` |
| --- | --- | --- | --- |
| Suitable for | A VM used only for the RMM | More web services of your own behind the same proxy, managed in a web interface | You already have a reverse proxy on another machine |
| Certificate | Let's Encrypt directly over port 443, no action needed | Let's Encrypt over Cloudflare DNS (API token), as a wildcard | Handled by the existing proxy |
| VM reachable from the internet | Required | Not required, purely internal use is possible | No |
| CrowdSec with firewall | Yes | Yes | Yes, in addition to the one of the existing proxy |

The rules for login, package feed and agents are the same in all variants.

## 4. Install

### Variant `caddy`

```bash
sudo ./install.sh --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

In a test network without a public domain, with its own certificate authority:

```bash
sudo ./install.sh --rmm-domain rmm.lab.example --auth-domain auth.lab.example --email admin@lab.example --tls internal
```

### Variant `npmplus` with Cloudflare

**Move the domain to Cloudflare** (skip this if it is already there; the free plan is sufficient):

1. Write down all DNS records at your current provider, especially MX, SPF, DKIM and DMARC. If DNSSEC is active, switch it off there and wait one day. Otherwise the domain cannot be reached after the move.
2. Add the domain in the Cloudflare dashboard and compare the records it found with your list. Add the missing ones.
3. At your registrar, enter the two name servers given by Cloudflare. The change takes between a few minutes and one day.
4. Create A records for `rmm`, `auth` and `remote` pointing to the IP address of the VM, proxy status **"DNS only" (grey cloud)**. With the orange cloud all traffic passes through Cloudflare: CrowdSec then only sees Cloudflare addresses and would ban them.

**Create the API token:** Profile → API Tokens → template **"Edit zone DNS"**, and select only this domain under zone resources. Do not use the global API key. The token is shown only once.

```bash
sudo ./install.sh --edge npmplus --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

The script asks for the token without displaying it. Without a prompt: `--cloudflare-token-file FILE`. It sets up NPMplus with the three hosts, the certificate `*.example.com` and CrowdSec. Afterwards the token is stored only in NPMplus, which needs it for renewals.

Web interface of NPMplus: `sudo ./rmmctl npmplus` shows the address and login. It can only be reached through an SSH tunnel. You can add more hosts of your own there. Do not change the three RMM hosts by hand, and in particular do not add `ssl_*` lines under "Advanced"; `sudo ./rmmctl npmplus-setup` restores them.

### Variant `external`

```bash
sudo ./install.sh --edge external --trusted-proxy 10.0.0.5 --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

`--trusted-proxy` is the internal address of the existing proxy. Only this proxy may connect, everyone else is rejected. Create a host for each of the three names in the proxy:

| Setting | Value |
| --- | --- |
| Target | `http://IP-OF-THE-VM:8080` (can be changed with `--listen`) |
| Host header | pass on unchanged |
| `X-Forwarded-For` | **only** the real client address, overwrite any value sent by the client |
| `X-Forwarded-Proto` | `https` |
| WebSocket | on |
| Response buffering | off, otherwise large packages are written to disk first |
| Own login (Authelia etc.) | off, it is already included |
| CrowdSec AppSec or another WAF | off for `/chocolatey` |

With NPMplus also set `NGINX_TRUST_SMALL_CURVES=true` and `NGINX_TRUST_RSA_PKCS1=true`. Otherwise Windows 10 and Server 2016 and 2019 cannot connect.

### For all variants

Without options the script asks for everything. `./install.sh --help` lists more options, for example `--brand` for the displayed name and `--remote-domain` for the remote control name (default: `remote.` in front of the common domain). `--keyboard de` sets the keyboard layout for remote control in the browser, `--no-remote` leaves remote control out, `--offline-packages` stores vendor installers in your own feed ([operations guide](OPERATIONS.md#offline-packages)), `--top-packages 3000` imports the 3000 most downloaded community packages and keeps them up to date ([community packages](OPERATIONS.md#community-packages)), and `--no-community` switches off the exchange with CrowdSec.

The script installs Docker, generates all secrets, builds the images and starts the services. At the end it shows the address, the user name and, **only once**, the password.

In a test network without a DNS server, all three names must be in the `hosts` file of the admin PC and the clients. Every device must trust the root certificate from `sudo ./rmmctl ca` **before** the agent is installed:

- Windows: save it as `rmm-ca.crt`, then run `certutil -addstore Root rmm-ca.crt`
- Debian/Ubuntu: copy it to `/usr/local/share/ca-certificates/rmm-ca.crt`, then run `update-ca-certificates`

## 5. First login

1. Open `https://rmm.example.com` and log in with the user name and password.
2. When you register the second factor, the page asks for a one-time code. Show it on the VM: `sudo ./rmmctl otp`
3. Scan the QR code with an authenticator app.

The dashboard appears. It is empty until the first client is approved. It starts in English; the **EN ▸ DE** button at the top switches to German. Light or dark follows the setting of your device; the ☀️/🌙 button next to it switches.

## 6. Connect clients

All agents are built for your domain automatically during installation. `sudo ./rmmctl enroll` shows the complete commands for Windows, Linux/Proxmox and Synology. The dashboard has the same commands under **Location Generator**, there also with a fixed location and for LXC containers.

Every new device starts in quarantine. **Approve** it in the dashboard; only then does it accept jobs.

The installation command for Windows also sets up RustDesk. On Linux devices a button in the dashboard does this.

For Windows, first set a password under **Kiosk Password** in the dashboard. Until then the protected area of the kiosk stays locked.

**Many Windows devices of a domain at once:** `sudo ./rmmctl ad-rollout`, see the [operations guide](OPERATIONS.md#ad-rollout).

**Synology through Package Center:** download the `.spk` for DSM 7 or DSM 5/6 in the Location Generator and install it manually. On DSM 7, then run this once as `root` in Task Scheduler: `/var/packages/crmm/target/bin/enable-root.sh`. Without this step the NAS only reports its state and does not install updates.

**Android app (optional):**

```bash
sudo ./rmmctl android --accept-sdk-license
```

The build downloads the Android SDK from Google. Read the [licence](https://developer.android.com/studio/terms) first. Then click **Android App** in the dashboard and scan the QR code. The app only works with a certificate that the phone trusts, so Let's Encrypt is the easiest choice. The app itself is in German.

**Install new PCs over the network (optional):** see [WindowsStager](STAGER.md).

## 7. Acceptance test

| Step | Expected result |
| --- | --- |
| `sudo ./rmmctl status` | All services are `Up`, only `agent-builder` (and `android-builder`) is `Exited (0)` |
| Port scan of the VM from outside | Only 443 is open |
| `sudo ./rmmctl bans` | Answers without an error, your own address is not listed |
| Open the dashboard in a private browser window | Redirect to the login page |
| `https://rmm.example.com/App_Data/rmm.db` | 404 |
| Connect and approve one Linux and one Windows client | Both appear as online after about a minute |
| Install a small package on each client | The job succeeds and is listed in the history |
| Click the RustDesk icon of the Windows client | After a few seconds its screen appears in the browser, without a password prompt |
| Open the terminal of the Linux client | Prompt as `root` |
| Install the Synology package, if you have a NAS | The NAS appears in quarantine |
| Build the Android app and log in (optional) | The app shows the devices |
| Test the connection in the CVE Cockpit | The connection succeeds |
| `sudo ./rmmctl backup`, then `restore` on an empty VM | Login and devices are back |
| Restart the VM | All services come back on their own |

**Continue with the [admin guide](ADMIN.md):** initial setup and daily use.

## Troubleshooting

Some messages are in German; they are quoted here as they appear.

| Symptom | Cause and solution |
| --- | --- |
| Certificate error in the browser | `caddy`: DNS or port 443 cannot be reached, `sudo ./rmmctl logs proxy`. `npmplus`: repeat `sudo ./rmmctl npmplus-setup` with a valid token |
| "NPMplus does not answer" | At the first start NPMplus registers with Let's Encrypt and waits if that fails. Check the internet access of the VM and `sudo ./rmmctl logs npmplus`, then run `sudo docker compose restart npmplus` and `sudo ./rmmctl npmplus-setup` |
| The page answers with 403, or suddenly nothing works | Your address is banned: `sudo ./rmmctl bans`, then `unban ADDRESS`, and `allow ADDRESS` for your own office |
| All devices have the same IP address | The existing proxy does not pass on `X-Forwarded-For` correctly |
| "The dashboard is being generated" does not go away | `sudo ./rmmctl logs worker` |
| `crmm-agent` is not found | `sudo ./rmmctl logs agent-builder`, then `sudo docker compose up -d agent-builder` |
| The installation reports an overlapping network | Change `DOCKER_NET_PREFIX` in `.env`, e.g. to `172.31.99` (with `npmplus` also `TRUSTED_PROXY`, in this example `172.31.99.3/32`), then run `sudo docker compose down` and `sudo ./install.sh` |
| A client gets 404 when downloading | The bootstrap token is wrong or outdated, get a new command with `rmmctl enroll` |
| Remote control: "RustDesk-Client antwortet nicht" or a black picture | `sudo ./rmmctl logs remote-web`; end the session in the menu at the bottom left and open it again |
| Remote control: device cannot be reached | Update RustDesk on the device. The device must be able to reach `https://remote.example.com` |
| Login locked after failed attempts | Wait 15 minutes |
