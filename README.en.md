# PVE Advanced Tools

[简体中文](README.md) | **English**

An all-in-one management platform for **Proxmox VE** hypervisors, built for VPS operators.
One web console to manage many PVE hosts: **abuse detection + network control + performance tuning + resource QoS + inspection & alerts** — replacing scattered shell scripts with a single auditable system.

- **Backend**: Rust + Axum + SQLite (single binary, frontend embedded)
- **Frontend**: Vue 3 + Vite
- **Node-side execution** uses the SSH job runner for host operations and the standalone QoS service for explicitly enabled nodes.

## Highlight: AI Assistant

The built-in **AI Assistant** (sidebar → *AI 助手* / AI Assistant) helps troubleshoot PVE hosts and VMs and verify abuse findings. It is read-only by default; every write goes through an approval card in the chat.

- **Chat diagnosis**: sessions are saved and survive page reloads and server restarts. Pick the model, scope (single host / selected hosts / all hosts), optional VMID and IP-masking mode right on the chat page. A turn keeps running in the background if you lock the screen or switch away.
- **One-click AI analysis on scan results**: VM rows under *Pending*, *New* and *Persistent* all have an "AI analysis" button. Pending rows use a triage prompt; New / Persistent rows send the matched evidence so the AI verifies each item, rules out false positives and suggests an action.
- **Autonomous disk scans and offline forensics**: for stopped VMs the AI can run a read-only disk scan and do offline forensics in the helper VM (container creation time, key file/log mtimes, autostart entries) with no guest agent or tenant ticket. It can also make a rate-limited copy of a guest disk as evidence (running VMs are unaffected). Reports include a deployment timeline.
- **Two execution modes, switchable at any time in the chat**:
  - 🔒 **Ask for approval** (default): every write action (QGA repair, SSH change, rescue ISO, multi-host rollout) shows an approval card above the input box; nothing runs until you approve.
  - ⚡ **No approval**: writes run automatically after audit logging. The safety rails below still apply. Super admins can disable this mode globally.
- **Multiple AI keys and model import**: add several keys (OpenAI-compatible, Anthropic, third-party relays, or an internal Ollama/vLLM). *Fetch model list* pulls the provider's models, all selected by default; untick the ones you do not want. Pick the active model per session. Personal keys (BYOK) are encrypted with AES-GCM and visible only to their owner; super admins manage shared keys and decide which roles or users may use them.
- **Zero-leak gateway**: passwords, private keys and tokens never reach the model. Tool output goes through a five-layer redaction pipeline; IPs are replaced by reversible pseudonyms (`198.18.x.y`) or fully masked, and restored only in the page you see. Upstream error text is redacted too.
- **PVE Skills**: runbooks (`SKILL.md` + `references/` + `scripts/`) the assistant follows. Two built-in Skills ship in Chinese: `pve-high-density-ops` (full-stack diagnosis for 400–1000+ VM nodes) and `pve-api-timeout-opt` (API/QMP timeout tuning). You can import more from a ZIP or a GitHub repository. Imported scripts start as *unclassified* and cannot run; an admin reviews and classifies them, and the classification is locked to the script's SHA-256, so editing the file revokes it. Scripts that change the system are always blocked for the AI.
- **Safe changes**: QGA commands run once with a guest-side timeout and a blocklist for dangerous commands; rescue-ISO mounting refuses to touch a disk already on `ide3`; multi-host actions use a canary host first, then wait for your go-ahead for the rest, with health probes and a one-click abort. Tenant data (QGA, VGA screenshots) needs a time-limited authorization (30 minutes) and can be limited to self-hosted models.
- **Audit and limits**: approvals, executions and rollouts are logged; per-user daily token limits, per-turn step limits and per-session SSH limits are configurable on the *Models & Access* page (模型与授权).

The assistant has had three independent security reviews; all findings were fixed before release.

> The web UI is currently in Chinese; this document gives the Chinese label in parentheses where it helps.

## Features

### Detection (inherited from the Noqjj base)
- Checks running VMs from inside through the guest agent: VPS splitting and reselling (Incus / LXD / NodeHatch (hatch-agent panel) / Runman / bulk Podman containers), bandwidth-selling programs (Honeygain, EarnApp, Pawns, Grass, URnetwork and similar; one is enough, and only program names and where they were found are stored), custom signatures
- When abuse is found, the report includes a deployment timeline (container creation time, key file mtimes, install command history with tokens masked) to show who deployed it and when
- The detection script is pushed by the panel over SSH: on startup it checks every host's version, and again before each scan, and reinstalls if outdated — independent of GitHub Releases
- Scheduled scans (Beijing time: every few hours, daily or weekly), change history, Telegram / WeCom alerts
- Disk scans are for stopped VMs only: the disk is attached read-only to a throwaway helper VM, so the host never mounts a customer's filesystem and needs no extra software
- Waits while a host is busy and checks at most 4 VMs at a time; a VM that could not be fully checked is never shown as clean
- Cannot check: running VMs without a working guest agent, Windows, encrypted disks. Root inside a VM can hide or fake traces

### Network Control
- **Egress firewall (netguard)**: per-host port/domain blocking, switched over in one atomic iptables transaction; VMID whitelist; sending through Gmail (465/587 to Google's own address ranges) stays open; takes over hosts that run PVE-shell's vm-netguard
- **ARP noise reduction (arpfilter)**: passive / static modes, atomic single-job mode switching, per-host whitelist and static mappings; lists already in use on a node are imported first

### Performance Tuning
- One-click initialization (no-subscription repos, subscription nag removal)
- Kernel/sysctl/THP/KSM/IO-scheduler/ZFS-ARC tuning with manifest-based backup and rollback

### QoS
- A dedicated node binary tracks network, CPU and disk credits separately and adjusts limits as usage changes.
- The external VM list supplies each VM’s network, CPU and disk allocations. Each host applies its own thresholds and stage percentages or inherits the global rule. Network, CPU and disk can be switched independently on each host. A blank list URL leaves enforcement idle.
- Choose **Select nodes to install** (选择安装节点) to select the PVE hosts for installation. Each successful job enables its host immediately. [Rules and node setup](docs/qos.md)
- Each installed host has its own service switch and uninstall action in **Node enrollment** (节点接入). Stopping or uninstalling first restores the VM limits that QoS changed on that host. Uninstall asks you to confirm the host.

### Platform Foundation
- **SSH job runner**: HMAC-SHA256 signed task packages, per-step checkpoints, per-host serial execution, fail-open / fail-closed failure policies, queue TTL, boot-time reconciliation, step-level rollback
- **SSH host-key pinning (TOFU)**: fingerprint confirmation workflow, platform-managed `known_hosts`, `StrictHostKeyChecking=yes` after confirmation
- **Stable VM identity**: SMBIOS UUID first, node+VMID fallback, automatic rebind with audit trail
- **Inspection & alerts**: periodic host inspection (disk / memory / load / VM count / component liveness), Telegram & WeCom notifications, deduplicated alert engine
- **Audit log**: every sensitive operation recorded and searchable
- **Online update**: GitHub Releases check, SHA256SUMS verification (fail-closed), atomic binary swap (the web UI is built into the binary and updates with it), automatic SQLite & binary backup, boot self-check with `.bak` rollback
- **Auth**: password + TOTP, or a passkey alone; one of the two must be bound during setup; login rate limiting; first-run admin via the web setup (open until the first admin exists) or `INITIAL_ADMIN_*` env bootstrap

## Requirements

| Component | Requirement |
|---|---|
| Management host | Prebuilt binary: Linux x86_64 with glibc 2.36 or newer (Debian 12+); Docker image: any x86_64 Docker host; other platforms: build from source. ~50 MB RAM |
| Managed nodes | Proxmox VE 7 / 8 / 9, root SSH access |
| Node tools | `curl`, `sha256sum`, `iptables`, `python3` (arpfilter), `systemd` |

## Deployment

### Option A — Prebuilt binary (recommended)

Download from [Releases](https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases) and verify:

```bash
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/pve-advanced-tools-linux-x86_64
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/SHA256SUMS
grep pve-advanced-tools-linux-x86_64 SHA256SUMS | sha256sum -c -

# install as a service (below) from a checkout of this repository
git clone https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools.git
install -m 755 pve-advanced-tools-linux-x86_64 PVE-Advanced-Tools/pve-advanced-tools
sudo bash PVE-Advanced-Tools/deploy/install.sh
```

The web UI and database migrations are built into the binary; nothing else needs copying.

### Option B — Build from source

```bash
# Frontend first: its output (backend/static) is built into the binary
cd frontend && npm install && npm run build   # outputs to backend/static

# Backend
cd ../backend && cargo build --release        # target/release/pve-advanced-tools-backend
```

### Install as a service

```bash
sudo bash deploy/install.sh [port]   # default port 3210
```

The installer:
- copies the binary to `/opt/pve-advanced-tools` (the web UI is built into it)
- **generates and persists `MASTER_KEY`** in `/opt/pve-advanced-tools/env` (mode 600) — reused on reinstall
- registers and starts the `pve-advanced-tools` systemd unit

**Create the admin account** (either way):

1. **Environment bootstrap (recommended for headless servers)**: set `INITIAL_ADMIN_USERNAME=admin` and
   `INITIAL_ADMIN_PASSWORD=<strong-password>` before first start (with install.sh, append them to
   `/opt/pve-advanced-tools/env`). The account is created on first boot — **remove both variables and restart afterwards**.
   That admin must bind TOTP or a passkey at its first sign-in.
2. **Web setup**: open `http://<server or domain>:3210`. The page asks for a username and password, then requires binding TOTP or a passkey.
   Anyone can reach the setup page until the first admin exists; finish it right after deployment.
   To use a tunnel instead: `ssh -L 3210:127.0.0.1:3210 root@server`, then open `http://127.0.0.1:3210`.

After initialization, everyday access through your reverse-proxied domain is unrestricted. TOTP or a passkey is bound during setup (one of the two); the other can be added later in Settings as a backup.

### Docker

The image is attached to each release as a file (there is no registry to pull from):

```bash
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/pve-advanced-tools-docker-linux-x86_64.tar.gz
curl -fSLO https://github.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/releases/latest/download/SHA256SUMS
grep pve-advanced-tools-docker-linux-x86_64.tar.gz SHA256SUMS | sha256sum -c -
docker load -i pve-advanced-tools-docker-linux-x86_64.tar.gz   # tags pve-advanced-tools:<version> and :latest

curl -fSLO https://raw.githubusercontent.com/MOSSDATA-NETWORK/PVE-Advanced-Tools/main/deploy/docker/docker-compose.yml
docker compose up -d
# or: docker run -d --name pve-advanced-tools --init --restart unless-stopped \
#       -p 3210:3210 -v pve-advanced-tools-data:/data pve-advanced-tools:latest
```

- Data (database, `master.key`, `known_hosts`) lives in the `pve-advanced-tools-data` volume. The first start generates `MASTER_KEY` into `/data/master.key`; back it up together with the volume. If the database is there but `master.key` is missing, the container refuses to start instead of creating a new key that cannot read the stored credentials.
- To keep the data in a host directory instead, `chown 10001:10001` that directory first (the container runs as user 10001).
- Behind an HTTPS reverse proxy, set `BEHIND_TLS_PROXY=1` (and optionally `RP_ORIGIN`) in the compose file so passkeys work.
- Create the admin account as described above (web setup or `INITIAL_ADMIN_*` variables).

### Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `MASTER_KEY` | auto-generated (printed once) | **Required in production.** 64-char hex key encrypting stored credentials. Losing or changing it makes stored credentials unreadable (fail-closed). |
| `DATABASE_URL` | `sqlite:pve-advanced-tools.db?mode=rwc` | SQLite path |
| `PORT` / `HOST` | `3210` / `0.0.0.0` | Listen address |
| `TLS_CERT` / `TLS_KEY` | — | Direct TLS; or set `BEHIND_TLS_PROXY=1` behind an HTTPS reverse proxy |
| `RP_ORIGIN` | the address the browser uses | Optional. Pins the only panel address accepted for passkeys, e.g. `https://pve.example.com` |
| `RP_ID` | the panel's domain | Optional. Passkey domain; must equal the panel's domain or a parent domain, e.g. `example.com` |
| `STATIC_DIR` | `static` | Web UI directory; only read by binaries built without the web UI (release binaries have it built in) |
| `DATA_DIR` | `data` | Runtime files (managed `known_hosts`) |
| `DEPLOY_MODE` | — | Set to `docker` by the Docker image: the in-app update is refused there (update by loading a new image) |
| `INITIAL_ADMIN_USERNAME` / `INITIAL_ADMIN_PASSWORD` | — | Bootstrap admin on first boot (only when no admin exists); remove after creation |
| `UPDATE_GITHUB_REPO` | `MOSSDATA-NETWORK/PVE-Advanced-Tools` | Update source |

### Passkey

Passkeys need the panel opened through a domain over HTTPS (or `http://localhost` on the same machine) — IP addresses and plain HTTP do not work. Behind a reverse proxy, the browser's `Origin` header must reach the backend unchanged (the provided nginx config does). Each passkey is bound to the exact address (scheme, domain, port) it was registered on — after changing that address, sign in with password + TOTP and register again, so keeping TOTP as a backup is recommended.

## Quick start

1. **Hosts** → add a PVE node (SSH credentials) → confirm the SSH fingerprint (TOFU)
2. Component tabs (**Egress control / ARP noise reduction / Host tuning**: 出网管控 / ARP 降噪 / 母机优化) → install / configure per host; every action runs as an auditable, rollback-capable job (**Jobs** page (任务))
3. **QoS** → open **Node enrollment** (节点接入), select the hosts to install, then configure the VM-list URL and any host-specific rules. [Node setup](docs/qos.md)
4. **Abuse detection** (滥用检测): add a daily or weekly scan under *Scheduled scans* (定时扫描); findings appear under *Results* (检测结果), where each row has an AI analysis button
5. **Alerts & inspection** (告警与巡检): configure Telegram / WeCom channels, tune inspection interval and alert rules
6. **AI Assistant** (AI 助手) → *Models & Access* (模型与授权): add an AI key and fetch its model list (super admins can add shared keys and grant them to roles or members), then open *Chat diagnosis* (对话诊断) and describe the problem

## Update & rollback

**Upgrade notes:** since v0.1.0 the database migrations for the AI Assistant (013–015) run automatically on first start, and existing data is untouched. The assistant needs at least one AI key before it can answer; until then the rest of the panel behaves as before. Upgrading from a build older than v0.0.1 signs everyone out once; accounts without TOTP or a passkey must then bind one at the next sign-in. Panels installed from the first v0.0.1 build (since replaced by the current v0.0.1) cannot update themselves: reinstall once with Option A. Findings stored by v0.0.1 do not say which VM they belong to, so the first scan after upgrading reports VMs that are still affected once more.

- **Panel**: Settings → check for updates → one-click update. The panel downloads the binary from the latest GitHub Release, checks it against the release's `SHA256SUMS`, swaps it (the web UI comes with it) and restarts the systemd service. The server must reach `api.github.com` and `github.com`. Behind your own reverse proxy, allow up to 15 minutes for `/api/version/update` (the provided nginx config does).
- **Docker**: back up the data volume, load the new image (Docker steps above), then run `docker compose up -d` again (or remove and re-create the container). The in-app update button refuses to run in Docker.
- **Rollback**: restore `<binary>.bak` and `<db>.bak` (both written next to the originals before every update), then restart the service. Restore both files together: do not run an older binary on a newer database. Docker: restore the volume backup and run the previous image tag.

## Security notes

- SSH host keys are pinned after explicit fingerprint confirmation; address changes invalidate the confirmation
- Credentials are encrypted with AES-256-GCM; decryption failure is fail-closed
- Each QoS node has a separate pairing credential. The panel uses its hash for authentication. During installation, delivery credentials are encrypted temporarily and sent over pinned SSH. The service reads its Proxmox API credential on the host.
- In-app updates check the binary against the release's `SHA256SUMS`. This catches broken or incomplete downloads, but there is no separate signing key: anyone who can publish releases in this GitHub repository can ship an update, so protect access to the repository

## Attribution

Copyright © MOSSDATA. Maintained by **mossdata**.

Integrates components from: Noqjj (detection base), PVE-shell (ops script collection).

## License

Unless a LICENSE file states otherwise, all rights reserved by the repository owner. Contact MOSSDATA before commercial reuse.
