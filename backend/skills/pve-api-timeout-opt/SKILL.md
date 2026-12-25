---
name: pve-api-timeout-opt
description: >-
  Use when diagnosing or optimizing Proxmox VE 9 high-density hypervisors with
  slow APIs, pvestatd QMP storms, closing with write buffer warnings, degraded
  status/current responses, FD_SETSIZE exhaustion, qemu-server upgrade regressions,
  intermittent QMP failures during bulk VM lifecycle tasks, root-disk I/O stalls,
  journald/sysctl issues, or 8006/22 scan noise.
---

# High-Density Proxmox VE 9 API Timeout Optimization

Use this runbook to diagnose and resolve PVE 9 API latency/timeout problems on high-density nodes (400–1,000+ VMs) without reducing VM density.

## Safety & Authorization Guardrails

1. **Diagnose read-only first**: Always run [scripts/diagnose_pve_api.py](./scripts/diagnose_pve_api.py) before proposing changes. Never modify production files, firewall rules, or VM disk limits without explicit user approval.
2. **Check AutoBalloon safety before restoring QMP**: Verify how many VMs explicitly configure `balloon:` > 0 (`grep -l '^balloon:' /etc/pve/qemu-server/*.conf | wc -l`). Restoring previously-timed-out QMP balloon metrics is safe when 0 VMs use dynamic ballooning; if any VMs use it, warn the user first.
3. **Backup & rollback first**: Back up every modified file under `/root/pve-opt-backups/<YYYYMMDD>/` with a `README.txt` containing exact rollback and post-`apt upgrade qemu-server` re-apply commands.
4. **Never echo secrets or tenant PII**: Never print root passwords, API tokens, or customer account/email/order metadata from VM configs in responses or saved artifacts.

---

## Step 1: Read-Only Triage

Run the diagnostic script on the target PVE node (read-only, zero credentials inside script):

```bash
ssh root@<PVE_HOST> 'python3 -' < ./scripts/diagnose_pve_api.py
```

Classify the bottleneck from the diagnostic output using the 4-layer matrix:

| Layer | Key Diagnostic Signals | Root Cause | Action |
| :--- | :--- | :--- | :--- |
| **1. PVE 9 High-Density QMP & `vmstatus()` Bug** (universal at >400–500 running VMs) | `/config` fast (`6–20ms`), IO PSI `~0%`, **but** `vmstatus(ALL, 1)` QMP success is low (`0–50%`), `pvestatd` logs tens/hundreds of thousands of `closing with write buffer` warnings, `status/current` shows `7–18%` degraded `<650B` responses (3s QMP timeout). Above ~900 VMs, `pvestatd` approaches POSIX `select()`'s `FD_SETSIZE=1024` limit. | `PVE::QemuServer::vmstatus()` always runs full `vzlist()` + `read_proc_net_dev()` even for single-VM queries, and `pvestatd` opens all running VMs' QMP sockets in one `IO::Multiplex` batch (`O(N^2)` queue scan + 3s timeout), holding QMP sockets continuously. | Apply **Fix A** (`QemuServer.pm` single-VM fast path + batch=40 QMP) + **Fix B** (RAM-backed `journald`). |
| **2. Root Disk I/O Starvation** (consumer SATA `/` or overloaded root LV) | Even `/qemu/{id}/config` spikes from `~10ms` to `1–3s`; IO PSI `>10%`; `pveproxy` workers stall in `D` state (`jbd2` / `ext4_buffered_write_iter`). Often paired with broken `/etc/sysctl.conf` (`vm.dirty_bytes=52428800` on 512G+ RAM) or noisy swap-thrashing VMs. | `pveproxy` synchronously calls `syswrite()` to `/var/log/pveproxy/access.log` *before* sending the HTTP response (`PVE/APIServer/AnyEvent.pm`). Root-disk flush stalls freeze API responses directly. | Apply **Fix B** (volatile `journald`), **Fix C** (fix/clean `dirty_bytes` sysctl), **Fix D** (relocate `/var/log/pveproxy` & `/var/lib/rrdcached` to NVMe via bind mount), and audit noisy VMs via `/proc/<pid>/fd/`. |
| **3. Panel / API Caller Inefficiencies** | High `401` volume from panel IPs, massive per-VM `status/current` polling, `500` errors on `/agent/exec`, or wrong node name routed to host. | Ticket expiry triggers 3s PVE anti-bruteforce delay per 401; per-VM polling multiplies load vs `/cluster/resources?type=vm`. | Report concrete panel-side recommendations to the user's dev team (see [references/root-causes-and-tuning.md](./references/root-causes-and-tuning.md)). |
| **4. 8006 / 22 Scan & Brute-Force Noise** | External IPs sending thousands of `POST /api2/json/access/ticket` (`401`) or `GET /api2/json/access/ticket?username=...` (`200`, bypasses `fail2ban`), or local VMs hitting `:8006` over IPv6 `fe80::`. | Unprotected host `INPUT` on `:8006` / `:22` / `:111` / `:3128` consumes PAM/worker cycles (3s per auth failure) and exposes host to co-located VM L2 bridges. | Consult [references/host-security-hardening.md](./references/host-security-hardening.md) and confirm scope before deploying `nftables` `INPUT` rules. |

### Package-upgrade and lifecycle checks

- `apt upgrade qemu-server` replaces `/usr/share/perl5/PVE/QemuServer.pm`. If the patch markers disappear and QMP warnings return after an upgrade, compare the package version and saved patch, then dry-run before re-applying.
- Correlate `got timeout` / `Connection refused` with active or recent `qmstart`, `qmreboot`, `qmstop` tasks and changes in the running-VM count. QMP endpoints can disappear or reject connections while VMs start, reboot, or stop. Treat incomplete verification during this activity as **inconclusive**, then verify in a quiet window instead of tuning timeouts against a moving VM set.
- A stale `/run/qemu-server/*.pid` file is not proof of a running VM. Select single-VM samples from `vzlist()` and require a live process old enough to avoid startup transitions.

---

## Step 2: Present Plan & Request Confirmation

Before executing changes, present the user with:
1. Exact verified baseline numbers (`vmstatus(ALL,1)` time & core QMP completeness, `pvestatd` open FDs & warning count, `status/current` degraded 3s-timeout %, `/config` latency, IO PSI, `dirty_bytes` status, AutoBalloon VM count).
2. Which fixes apply: Layer 1 when >400 VMs and the patch is missing after an upgrade or QMP failures persist in a quiet window. Recent lifecycle activity makes incomplete results inconclusive until re-verified. Layer 2 items apply only to confirmed root-disk I/O/sysctl issues.
3. Explicit maintenance caveat: `apt upgrade qemu-server` will overwrite `/usr/share/perl5/PVE/QemuServer.pm` and require re-applying the saved patch.

---

## Step 3: Execute Optimization (After User Approval)

### Standard Automated Execution (Fix A + Fix B, optional Fix C)

1. Dry-run first to confirm patch anchors and sysfs parity:
   ```bash
   ssh root@<PVE_HOST> 'bash -s -- --dry-run' < ./scripts/apply_pve_api_opt.sh
   ```
2. Apply (add `--with-volatile-journal` for Fix B; add `--fix-dirty-sysctl` only if diagnostic confirmed broken small `dirty_bytes`):
   ```bash
   ssh root@<PVE_HOST> 'bash -s -- --apply --with-volatile-journal' < ./scripts/apply_pve_api_opt.sh
   ```
   - The script backs up originals to `/root/pve-opt-backups/<YYYYMMDD>/`, checks `sysfs` vs `/proc/net/dev` parity, patches `/usr/share/perl5/PVE/QemuServer.pm`, runs `perl -c` (auto-rolls back on failure), restarts `pvestatd`, gracefully reloads `pvedaemon`, waits 5s for workers to drain, and runs built-in verification.
   - Verification returns `0` for pass, `10` for inconclusive lifecycle activity, unavailable lifecycle/journal data, a changed running-VM set, or no stable sample, and `1` for a real verification failure. Only QMP completeness, connection/timeout errors, and latency can be downgraded by lifecycle activity. Inactive services, current/recent write-buffer warnings, and unknown QMP errors always return `1`; independent hard failures take precedence over inconclusive conditions.
   - `PASS scope=qmp_health` requires active services, complete core QMP fields, no non-balloon QMP errors, no current/recent write-buffer warnings, a stable running-VM set, single-VM median `<=50ms`, and full `vmstatus` `<=10s`. External `status/current` and FD targets remain separate checklist items.
3. Re-run verification in a quiet window without patching or restarting services:
   ```bash
   ssh root@<PVE_HOST> 'bash -s -- --verify-only' < ./scripts/apply_pve_api_opt.sh
   ```
   - For the exact reference diff on `qemu-server 9.2.18`, see [references/QemuServer.pm.9.2.18.patch](./references/QemuServer.pm.9.2.18.patch).

### Conditional Manual Fixes (Only When Layer 2 Triggers)

- **Fix D (Relocate `pveproxy` logs & `rrdcached` from slow SATA `/` to NVMe)**:
  Read the exact safe bind-mount + `/etc/fstab` (`x-systemd.requires-mounts-for=...,nofail`) procedure in [references/root-causes-and-tuning.md](./references/root-causes-and-tuning.md#fix-d-relocate-pveproxy-logs-and-rrdcached-to-nvme).
- **Noisy-Neighbor VM Audit**:
  Never trust `/proc/<pid>/cmdline` for disk paths after live disk migration (`qm move-disk`); always inspect `/proc/<pid>/fd/`. See [references/root-causes-and-tuning.md](./references/root-causes-and-tuning.md#noisy-neighbor-vm-storage-and-swap-audit).

---

## Step 4: Post-Optimization Verification Checklist

Wait at least **5 seconds** after `systemctl reload pvedaemon` (high `MAX_WORKERS`, e.g., 32, takes 3–4s to drain old workers), then verify and report before/after metrics:

- [ ] `systemctl is-active pvestatd pvedaemon pveproxy systemd-journald` -> all `active`.
- [ ] `vmstatus(ALL, 1)` completes near the node-specific baseline and within the script's conservative `10s` sanity limit, with **100% core QMP fields** (`running-machine`, `running-qemu`, `proxmox-support`), no non-balloon QMP errors, and **0** current/recent `closing with write buffer` warnings. `qmpstatus` alone is not proof because `vmstatus()` fills it from process status after QMP failures.
- [ ] Report `blockstat` and `ballooninfo` separately. `blockstat` can be absent for a diskless VM; `ballooninfo` is optional when QEMU reports `No balloon device has been activated`.
- [ ] New `pvestatd` open FDs (`ls /proc/$(pgrep -x pvestatd)/fd | wc -l`) is tiny (`~15–60`), eliminating the `1024 FD_SETSIZE` cliff.
- [ ] Single-VM `vmstatus(<vmid>, 1)` drops from `300–900ms+` down to `~15–50ms` with core QMP data, using a live, stable VM sample.
- [ ] Compare write-buffer warnings over the last 1m, last 5m, and since restart. `status update time` is logged only when the full `update_status()` cycle exceeds **5 seconds**; missing lines do not prove that cycles stopped.
- [ ] Local & external `GET /api2/json/nodes/<node>/qemu/<vmid>/status/current` returns full QMP JSON (`>1,500B`, 0% degraded `<650B`) with server-side latency `~10–50ms`.
- [ ] Remind user of backup location `/root/pve-opt-backups/<YYYYMMDD>/README.txt` and `apt upgrade qemu-server` re-apply step.

## Reference Files

- [references/root-causes-and-tuning.md](./references/root-causes-and-tuning.md): Deep technical root causes, lifecycle-aware verification, package-upgrade recovery, Fix C/D procedures, panel-side optimization, and production benchmarks.
- [references/QemuServer.pm.9.2.18.patch](./references/QemuServer.pm.9.2.18.patch): Verified unified diff for PVE 9 (`qemu-server 9.2.18`).
- [references/host-security-hardening.md](./references/host-security-hardening.md): Independent `nftables` `INPUT` blocklist (`fe80::` bridge isolation + scanner blocking) and Cloudflare Tunnel/Access + IP allowlist architecture.
