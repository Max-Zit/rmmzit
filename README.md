# RMMZit — open-source, self-hosted RMM

[![Latest release](https://img.shields.io/github/v/release/Max-Zit/rmmzit?label=release)](https://github.com/Max-Zit/rmmzit/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue)](LICENSE)
[![Security scan](https://github.com/Max-Zit/rmmzit/actions/workflows/security.yml/badge.svg)](https://github.com/Max-Zit/rmmzit/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Max-Zit/rmmzit/badge)](https://scorecard.dev/viewer/?uri=github.com/Max-Zit/rmmzit)
[![Downloads](https://img.shields.io/github/downloads/Max-Zit/rmmzit/total)](https://github.com/Max-Zit/rmmzit/releases)
[![Website](https://img.shields.io/badge/website-rmmzit.com-4f46e5)](https://rmmzit.com/)
[![Docker image](https://github.com/Max-Zit/rmmzit/actions/workflows/docker.yml/badge.svg)](https://github.com/Max-Zit/rmmzit/pkgs/container/rmmzit)
[![Go Report Card](https://goreportcard.com/badge/github.com/max-zit/rmmzit)](https://goreportcard.com/report/github.com/max-zit/rmmzit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18233/badge)](https://www.bestpractices.dev/projects/18233)

**Remote monitoring and management for Windows and Linux computers, from one web console on your own server.** A free, open-source alternative to commercial RMM tools for IT departments and service providers.

RMMZit keeps an inventory of every computer, watches it and raises alerts, lets technicians work on it remotely (remote desktop, terminal, files, processes, services), runs scripts on one or many devices, installs Windows updates and software on a schedule, and sends each customer a report.

- **Your own server, your own network.** No cloud service; the console never has to be reachable from the internet. Agents connect outbound, so managed computers need no open ports.
- **Free and open source** under the AGPLv3. [MaxZit](https://maxzit.com/) offers [commercial support](https://rmmzit.com/support/).
- **14 languages**: English, German, French, Spanish, Italian, Portuguese, Dutch, Polish, Czech, Serbian, Turkish, Russian, Chinese and Japanese — the console and its built-in user guide.

**Website:** [rmmzit.com](https://rmmzit.com/) · **Download:** [latest release](https://github.com/Max-Zit/rmmzit/releases/latest) · **Install:** [quick start](#quick-start) · **Step-by-step guides:** [rmmzit.com/guides](https://rmmzit.com/guides/) · **Questions:** [Discussions](https://github.com/Max-Zit/rmmzit/discussions)

[![A Windows computer in the RMMZit console: remote desktop, terminal, files, live load and inventory](.github/readme/2-device.jpg)](.github/readme/2-device.jpg)

| | | |
|---|---|---|
| [![Device list](.github/readme/1-devices.jpg)](.github/readme/1-devices.jpg) | [![History of CPU, memory and network](.github/readme/3-history.jpg)](.github/readme/3-history.jpg) | [![Vulnerabilities of installed programs](.github/readme/4-vulnerabilities.jpg)](.github/readme/4-vulnerabilities.jpg) |
| Devices of all customers and sites | History of CPU, memory and network | Vulnerabilities of installed programs |

## Quick start

The server runs on a small Linux VM (2 vCPU, 2–4 GB RAM, 16 GB disk). The fastest ways:

- **VM image:** import [rmmzit-appliance.ova](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance.ova) (VMware), [.qcow2](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance.qcow2) (Proxmox/KVM) or [.vhdx](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance-vhdx.zip) (Hyper-V) and start it; its screen shows the address and a setup token.
- **Existing Linux server** (Debian, Ubuntu, AlmaLinux, Rocky Linux):
  ```
  curl -fsSL https://github.com/Max-Zit/rmmzit/releases/latest/download/install.sh | sudo sh
  ```
- **Docker:** see [Docker](#5-docker).
- **TrueNAS SCALE:** see [TrueNAS SCALE](#6-truenas-scale).

Then open `https://<address>:8443`, enter the setup token, create the first administrator, add a customer and a site, and install agents with the site's enrollment code — [Installing agents](#installing-agents). The [step-by-step guide](https://rmmzit.com/guides/install-self-hosted-rmm/) walks through it.

---

## Contents

- [Quick start](#quick-start)
- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Installing agents](#installing-agents)
- [Supported systems](#supported-systems)
- [Updating](#updating)
- [Security](#security)
- [How it compares](#how-it-compares)
- [FAQ](#faq)
- [Guides](#guides)
- [Project status and limits](#project-status-and-limits)
- [Community and support](#community-and-support)
- [Development](#development) · [License](#license)

## Features

| Area | What you get |
|---|---|
| **Inventory** | hardware, operating system, disks, network, Defender, firewall and BitLocker state, installed software, listening ports, stopped automatic services, recent users |
| **Monitoring and alerts** | CPU, memory, disk space, offline devices (can be switched off per policy), stopped services (named ones or every automatic service), Defender and firewall off, pending restarts, disk health (SMART, RAID), network checks (ping, TCP, web and certificates) from the devices, Windows event log and process monitors; history (24 hours to 90 days) with a disk-full forecast; alerts by email, Slack, Microsoft Teams or signed webhooks |
| **Remote desktop** | in the browser, with an optional notice on the remote screen. A policy can make the signed-in user allow each session first (workstations), while servers stay unattended. A view-only mode shows the screen without mouse or keyboard (also for read-only users, if allowed). Windows: sign-in and UAC screens, choice of monitor, text clipboard both ways (can be switched off), file copy with Ctrl+C / Ctrl+V. Linux (X11): screen, keyboard and mouse |
| **Terminal and files** | a terminal in the browser (PowerShell as SYSTEM on Windows, a root shell on Linux); a file manager with upload, download and ZIP, permissions and owner (Linux, macOS); processes and services; registry editor and scheduled tasks on Windows; restart and shutdown |
| **Scripts** | PowerShell, cmd, bash and sh on one device, many at once (also by tag) or on a schedule, from a script library; results per device (also as CSV), run again where a job failed, and an alert when a script fails; through the API optionally as the signed-in Windows user (off by default, never elevated) |
| **Updates and software** | missing Windows updates and Linux packages (apt, dnf), installed by hand or on a schedule, with one overview of missing updates, missing security updates, pending restarts and failed or outdated searches for all devices (cards on the overview, a device list filter, CSV export); programs through winget and optionally Chocolatey; your own MSI/EXE library deployed silently to many devices; every installed program listed (and silently uninstalled on Windows); Windows event logs |
| **Reports** | per customer: devices, updates, alerts and technician work; printable or emailed every week or month |
| **Policies** | Windows Update, required software (installed automatically when missing), blocked programs, program updates with update rings, restarts with a deadline, maintenance windows, network checks, alert rules, event log and process monitors, script checks (a script of your own every few minutes, its exit code as OK, warning or critical), automations and BitLocker per customer, site, device or tag; every new customer gets a *Default* policy; the most specific assignment wins |
| **Activity** | every action on a device is a task: running, waiting (offline devices) and history, with cancel and stop; installs and scripts keep running when the connection drops and report when the device is back |
| **BitLocker** | recovery keys collected and kept encrypted on the server, shown to administrators after a password check, also after a device was removed; switched on by policy |
| **Vulnerabilities** | installed programs checked against NVD (common Windows programs) and OSV (Debian, Ubuntu packages); per device and fleet-wide, known exploited ones (CISA KEV) marked, alerts for critical ones |
| **Custom fields** | your own fields for devices and customers (asset number, warranty, contract), also through the API |
| **Devices, tags and groups** | display names (in the console, the API or at installation) next to the hostname, a mark for devices that report the same hostname, moving and removing many devices at once, a lock that protects a device against removal, moves, renames and policy changes, the device list sortable and as CSV; tags on devices, with scripts and policies by tag; dynamic groups (saved searches of the device list); Wake-on-LAN through another device of the site |
| **Isolation** | isolate a computer from the network (for example on signs of ransomware) while the RMMZit channel, remote desktop and terminal keep working; stays after a restart until it is released (Windows and Linux) |
| **Active Directory** | on a domain controller: find, create, disable, enable and unlock accounts, new password, remove from groups, move; never on administrative or service accounts, switched on per domain controller |
| **API** | REST API with personal tokens (role no higher than the user's), vulnerabilities with CVSS vectors and KEV, Windows Update reports, service control with protected services, script output, idempotent requests and feature flags for central consoles; one-click connection to FullZit; risky requests on domain controllers wait for an administrator, tokens tied to IP addresses, time-limited network passages to one device (off by default, approved), trusted API clients whose wrong tokens never block their address, documented in the console |
| **Users** | roles (administrator, technician, read-only) and per-customer access; two-factor sign-in with up to five authenticator apps, security keys and passkeys, and single-use recovery codes; two-factor sign-in required for everyone, only outside trusted networks (for example a VPN) or off; Active Directory / LDAP and single sign-on (OpenID Connect, SAML) |
| **Server** | Let's Encrypt or your own certificate, trusted reverse proxies (PROXY protocol, X-Forwarded-For, X-Real-IP) for the real client address, signed self-update (official or testing channel) with a notice for administrators when a new version is out, daily console backup (optionally encrypted, copied over SFTP) with restore, network and time zone from the console, diagnostics without secrets, tamper-evident audit log |
| **Deployment** | MSI with an enrollment code; a ready Group Policy startup script and Microsoft Intune Win32 app settings on every site page; deleting a device in the console uninstalls its agent |

## How it works

```
                    ┌──────────────────────────────┐
   your browser ───►│  RMMZit server               │  console (8443): web interface, API
   (HTTPS 8443)     │  (Linux VM + PostgreSQL)     │  only from your own networks
                    └──────────────▲───────────────┘
                                   │ agents connect outbound (HTTPS 8444)
        ┌──────────────────────────┼──────────────────────────┐
   ┌────┴─────┐              ┌─────┴─────┐              ┌──────┴──────┐
   │ Windows  │              │  Linux    │              │   …         │
   │ agent    │              │  agent    │              │             │
   └──────────┘              └───────────┘              └─────────────┘
```

- **The server** is a Linux machine, usually a small VM (2 vCPU, 2–4 GB RAM, 16 GB disk). It has two ports: the **console** (8443), which accepts connections only from allowed networks, and the **agent endpoint** (8444), which can be opened to the internet for remote sites.
- **Agents** run as a service on every managed computer (Windows MSI, Linux x86-64 and ARM64). They connect to the agent port, pin the server certificate by its fingerprint, and run only commands signed by the server.
- **Small footprint:** in a load test, a server with 2 vCPU and 1 GB RAM handled 1,000 agents with about 200 MB of memory and 3 % CPU; after a restart all of them were back within 8 seconds.

## Installation

| Way | Best for | Needs |
|---|---|---|
| **1. Ready-made VM image** (OVA, qcow2, VHDX) | import, start, sign in, in a few minutes | VMware, Proxmox/KVM or Hyper-V |
| **2. Appliance ISO** | a new VM or a physical server, unattended | internet access during installation |
| **3. Install script** | an existing Debian, Ubuntu, AlmaLinux or Rocky Linux server | root and internet access |
| **4. Packages by hand** | your own PostgreSQL, configuration management | the deb or rpm package of the release |
| **5. Docker** | an existing Docker host, NAS or home lab | Docker with the Compose plugin |
| **6. TrueNAS SCALE** (app catalog) | a TrueNAS SCALE NAS you already run | TrueNAS SCALE with Apps |
| **7. Windows Server** | a native Windows Server installation | Windows Server 2019 or newer and PostgreSQL 13+ |

### Downloads

These links always point to the newest release:

| File | What |
|---|---|
| [rmmzit-appliance.ova](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance.ova) | VM image for VMware ESXi, Workstation, VirtualBox |
| [rmmzit-appliance.qcow2](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance.qcow2) | VM image for Proxmox VE and KVM |
| [rmmzit-appliance-vhdx.zip](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance-vhdx.zip) | VM image for Hyper-V (generation 1) |
| [rmmzit-appliance.iso](https://github.com/Max-Zit/rmmzit/releases/latest/download/rmmzit-appliance.iso) | appliance installer ISO |
| [install.sh](https://github.com/Max-Zit/rmmzit/releases/latest/download/install.sh) | install script for an existing Linux server |

The server packages (deb, rpm), the agent installers and the signed manifest are on the [release page](https://github.com/Max-Zit/rmmzit/releases/latest).

### 1. VM image

1. Import the image (VMware: *Deploy a virtual machine from an OVF or OVA file*; Proxmox: `qm importdisk <vmid> rmmzit-appliance.qcow2 local-lvm`; Hyper-V: a generation 1 VM with the VHDX).
2. Start the VM. Its screen shows **the console address and a setup token**.
3. Open `https://<address>:8443`, enter the token and create the first administrator with two-factor sign-in.

The appliance uses DHCP. For a fixed address, the server name or the time zone, sign in on the VM's screen as `rzadmin` — the screen shows its first password (random, different on every appliance, must be changed; SSH accepts a password only after that) — and a setup menu opens.

The appliance is hardened (SSH without root sign-in and forwarding, strong ciphers only, kernel hardening, unused network protocols off, automatic Debian security updates), and every release image is checked before it is published: Trivy over its packages, a Lynis audit, testssl.sh and Nuclei — see [SECURITY.md](SECURITY.md#how-rmmzit-is-tested).

### 2. Appliance ISO

Boot a VM or server from `rmmzit-appliance.iso`: after 5 seconds it **erases the first disk** and installs Debian, PostgreSQL and RMMZit (10–20 minutes, needs internet access). Then continue as with the VM image.

### 3. Install script

```
curl -fsSL https://github.com/Max-Zit/rmmzit/releases/latest/download/install.sh | sudo sh
```

The script installs PostgreSQL, downloads the newest release, **verifies its signature**, creates the database and starts the service. Run it again to update. Options: `--version X`, `--db postgres://…`, `--no-auto-updates`.

### 4. Packages

```
sudo apt install ./rmmzit-server_X_amd64.deb      # Debian, Ubuntu
sudo dnf install ./rmmzit-server-X-1.x86_64.rpm   # AlmaLinux, Rocky Linux
```

Set `RMMZIT_DB` in `/etc/rmmzit/server.env`, then `systemctl enable --now rmmzit-server`. The setup token is in `/var/lib/rmmzit/setup-token.txt`.

### 5. Docker

The server is also a container image, `ghcr.io/max-zit/rmmzit`, built from the same signed package. Put [docker-compose.yml and .env.example](packaging/docker) into a folder, copy `.env.example` to `.env` and set a database password, then:

```
docker compose up -d
docker compose exec rmmzit rmmzit-server -setup-token
```

Ports: 8443 (console), 8444 (agents). Update with `docker compose pull && docker compose up -d`; the server backs up its database before a new version changes it. The tag `latest` follows official releases, `testing` release candidates.

### 6. TrueNAS SCALE

RMMZit is in the TrueNAS community app catalog: *Apps → Discover Apps*, search for **RMMZit** and install it. Set a database password; the app brings its own PostgreSQL 18 and keeps the data and the database in the app's storage. The console listens on port **30634** and the agent endpoint on **30635** (both published on the host; changeable under *Network* of the app). Get the setup token in the shell of the `rmmzit` container (*Apps → RMMZit → Shell*): `rmmzit-server -setup-token`, then open `https://<TrueNAS address>:30634`. Agents connect to port 30635. Updates come through TrueNAS (*Apps → Update*).

### 7. Windows Server

The native Windows Server package installs RMMZit as `RMMZitServer`, with data
under `C:\ProgramData\RMMZit`. PostgreSQL must already exist and be reachable
from the server:

```
msiexec /i rmmzit-server-x64.msi /qn RMMZITDB="postgres://rmmzit:PASSWORD@db-host:5432/rmmzit?sslmode=require"
```

Open `https://<address>:8443` and enter the setup token:

```
& "$env:ProgramFiles\RMMZit Server\rmmzit-server.exe" -setup-token
```

Use Windows services for start, stop and restart: `Start-Service RMMZitServer`.
The service runs as `LocalSystem`; keep PostgreSQL credentials out of shell
history and deployment logs where possible. Windows Server 2019 and newer are
supported; the server package is 64-bit.

## Installing agents

In the console, add a customer and a site and create an **enrollment code** on the site. Then:

```
msiexec /i rmmzit-agent-x64.msi /qn ENROLLCODE="RZ1-…"                 # Windows (GPO, Intune, scripts)
sudo ./rmmzit-agent-linux-amd64 install --code "RZ1-…"                  # Linux (systemd)
```

The site page offers the downloads and the exact commands. Agents update themselves to the server's version.

## Supported systems

| Component | Systems |
|---|---|
| Server | Debian 12+, Ubuntu 22.04+, AlmaLinux / Rocky Linux 9+ (x86-64), Windows Server 2019+ (x64), PostgreSQL 13+; or the ready-made appliance; or Docker |
| Windows agent | Windows 10, 11, Windows Server 2016 and newer (64-bit); the terminal needs Windows 10 1809 / Server 2019 or later |
| Linux agent | distributions with systemd, x86-64 or ARM64 (also Raspberry Pi); updates through apt or dnf |
| Remote desktop | Windows; Linux with an X11 (Xorg) session |
| Browsers | current Chrome, Edge, Firefox, Safari |

## Updating

*Settings → RMMZit updates* checks GitHub for new releases and installs them (optionally automatically). Only releases signed with the RMMZit release key are installed; the server backs up its database first and rolls back if the new version does not start. The *Testing* update channel offers release candidates for a test console before they become official.

*Settings → Console backup* keeps daily backups of the database, keys and certificates; `rmmzit-server -restore FILE` (or the appliance setup menu) restores them on a new machine.

## Security

- The console and the agent endpoint are separate ports; the console accepts only allowed networks, checked before TLS.
- Agents connect outbound, pin the server certificate and run only commands signed by the server.
- Two-factor sign-in (authenticator apps, security keys, passkeys), required for every account by default, argon2id passwords, CSRF protection, a strict Content Security Policy, a hash-chained audit log.
- Root actions of the console go through a separate helper with a fixed set of validated requests.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## How it compares

RMMZit is meant for IT departments and service providers who want an RMM on their own server, without a price per device. A short, honest comparison:

| | RMMZit | NinjaOne, Datto RMM, N-able | Tactical RMM | MeshCentral |
|---|---|---|---|---|
| Where it runs | your own server | the vendor's cloud | your own server | your own server |
| Price | free (AGPLv3), no limit on devices | per device, by subscription | free to self-host | free (Apache 2.0) |
| Focus | inventory, alerts, remote desktop, scripts, patching, policies, reports in one console | complete commercial RMM and PSA suites | RMM with scripts and patching; remote control through MeshCentral | remote access and control |
| Maturity | young project (first release October 2026) | established for many years, vendor support | established community project | established for many years |

Where the others are the better choice:
- **A commercial RMM** if you need macOS agents, a PSA or ticketing system, a large integration catalog or vendor support with SLAs, and prefer not to run a server.
- **Tactical RMM** if you want a project with a longer history and a large community today.
- **MeshCentral** if you only need remote access.

Where RMMZit fits: Windows and Linux fleets managed from one self-hosted console, with built-in remote desktop and terminal, Windows patching with update rings, policies per customer and site, vulnerability checks, BitLocker keys and customer reports — and a console in 14 languages.

## FAQ

**Is RMMZit free?**
Yes. It is free and open source under the GNU AGPLv3, with no limit on devices, customers or technicians. [MaxZit](https://maxzit.com/) offers optional [commercial support](https://rmmzit.com/support/).

**How many devices can one server manage?**
In a load test, a server with 2 vCPU and 1 GB RAM handled 1,000 agents with about 200 MB of memory and 3 % CPU.

**Do managed computers need open ports or a VPN?**
No. Agents connect outbound to the server's agent port (8444). For computers outside your network, open only that port to the internet; the console (8443) stays reachable only from your own networks.

**Does it have remote desktop?**
Yes, built in and in the browser. On Windows it includes the sign-in and UAC screens, choice of monitor, clipboard and file copy. On Linux with X11 you get the screen, keyboard and mouse; clipboard, file copy and choosing a monitor are Windows only. No separate remote-access product is needed.

**Can it install Windows updates?**
Yes: missing updates by hand or on a schedule, through policies with update rings, maintenance windows and restarts with a deadline. Programs are installed and updated through winget and optionally Chocolatey.

**Does it support macOS?**
Not yet. Agents exist for Windows and Linux (x86-64 and ARM64).

**Does it need the cloud or internet access?**
No. The server runs in your own network. Internet access is needed only for updates and for computers outside your network.

## Guides

Step-by-step guides on [rmmzit.com/guides](https://rmmzit.com/guides/), each in all 14 languages:

- [Install a self-hosted RMM and enroll the first computers](https://rmmzit.com/guides/install-self-hosted-rmm/)
- [Free Windows patch management with a self-hosted RMM](https://rmmzit.com/guides/windows-patch-management/)
- [Self-hosted remote desktop and terminal for IT support](https://rmmzit.com/guides/self-hosted-remote-desktop/)

The complete reference is the guide built into the console (*Documentation*).

## Project status and limits

RMMZit is a young project: the first release was in October 2026, and new versions come out often. Every release is tested in a lab with Windows and Linux computers before it is published; release candidates are offered on the *Testing* update channel first. Please [report](https://github.com/Max-Zit/rmmzit/issues/new/choose) anything that does not work for you.

Not supported yet:
- macOS — agents exist for Windows and Linux only.
- Remote desktop on Linux needs an X11 (Xorg) session; Wayland does not allow it (use the terminal there).
- The Windows terminal needs agent 0.12 or newer and Windows 10 1809 / Server 2019 or later.

## Community and support

- **Questions and ideas:** [GitHub Discussions](https://github.com/Max-Zit/rmmzit/discussions).
- **Bugs:** [open an issue](https://github.com/Max-Zit/rmmzit/issues/new/choose) — the console's *Report a bug* link fills in the version for you.
- **Security problems:** report them privately, see [SECURITY.md](SECURITY.md).
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Commercial support** (in English): [plans](https://rmmzit.com/support/).

If RMMZit is useful to you, a ⭐ on GitHub helps other administrators find it.

## Development

```
go test ./...                       # needs no installed PostgreSQL (embedded)
go build -o bin/rmmzit-server ./cmd/rmmzit-server
bin/rmmzit-server --dev-embedded-db --data-dir .devdata \
  --mgmt-listen 127.0.0.1:18443 --agent-listen 127.0.0.1:18444 --dev-http 127.0.0.1:8095
```

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

RMMZit is free software under the [GNU Affero General Public License v3](LICENSE). The licenses of the libraries it uses are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
