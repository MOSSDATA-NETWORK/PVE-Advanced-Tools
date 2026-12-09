---
name: pve-high-density-ops
description: >-
  高密度 Proxmox VE 9（单节点 400–1000+ VM）全方位排障与调优手册。适用于排查
  PVE API 慢或 QMP 超时、1024 文件描述符上限、周期性 IO 卡顿或消费级 SSD TRIM
  冻结、网桥广播风暴与 CPU0 软中断倾斜、宿主机 8006/22/111/3128 端口安全隔离，
  以及 QGA 扫描抖动与异常高 IO 虚拟机治理。
---

# High-Density Proxmox VE 9 Host Diagnostics & Optimization

Full-stack operational runbook distilled from production PVE 9 (`qemu-server 9.2.18`) hosts running 575–960+ small KVM VMs (`qcow2 + cache=writeback + discard=on`). Covers 5 domains: API/QMP, storage/I/O, L2 bridge/softirq networking, host security isolation, and external job/tenant governance.

## Non-Negotiable Safety Guardrails

1. **Read-only triage first, write outputs to `/dev/shm` (tmpfs)**: Never write diagnostic artifacts to a suspect/slow root disk. Never alter kernel parameters, filesystems, bridges, firewall tables, or VM limits without explicit user approval.
2. **Backup & rollback before any write**: Store originals and exact rollback + post-`apt upgrade` re-apply commands in `/root/pve-opt-backups/<YYYYMMDD>/README.txt`.
3. **Never run `nft flush ruleset`**: Host security rules MUST live in an isolated `table inet` on `hook input priority -10` only — never touch `FORWARD` or existing bridge ARP/VM firewall tables.
4. **Never rely on `/proc/<pid>/cmdline` for VM disk location**: Online `qm move-disk` leaves stale paths in `cmdline`; always inspect `/proc/<pid>/fd/`.
5. **Never delete an unused VLAN bridge while a private bridge is still bound to the physical Trunk port**: Detach the physical port (`nomaster`) *first*, then remove idle VLANs/bridges, or leaked VLAN broadcasts will explode across all VM ports.
6. **Check AutoBalloon (`balloon > 0`) before restoring QMP**: Confirm count of VMs with explicit `balloon > 0` before patching QMP polling; warn the user if non-zero.
7. **Zero secrets or tenant PII**: Never print credentials, API tokens, or customer metadata into outputs or saved files.

---

## Step 1: Read-Only Triage (Pick by Symptom)

Run the relevant read-only script over SSH via stdin (no files written to slow disks):

```bash
# API / QMP / dirty_bytes / journald / access.log triage
ssh root@<PVE_HOST> 'python3 -' < ./scripts/diagnose_pve_api.py

# Full host triage (outputs to /dev/shm/pvediag): static | net | pvestatd | history | watch | capture
ssh root@<PVE_HOST> 'bash -s -- static' < ./scripts/pve_high_density_diag.sh
ssh root@<PVE_HOST> 'bash -s -- net'    < ./scripts/pve_high_density_diag.sh
```

---

## Step 2: 5-Domain Symptom-to-Action Routing Matrix

| Domain | Observable Symptoms | Verified Root Cause | Load Reference |
| :--- | :--- | :--- | :--- |
| **1. API & QMP** | `status/current` 400–3800ms, 7–18% degraded `<650B` JSON, `pvestatd` floods `closing with write buffer`, open FDs nearing `1024`, `/config` still fast (`<20ms`) | Single-VM `vmstatus()` still scans full `vzlist()` + `/proc/net/dev`; unbatched `pvestatd` QMP saturates 3s `IO::Multiplex` (`select()` `FD_SETSIZE=1024`) and locks single-client QMP sockets | [01-api-qmp-and-panel.md](./references/01-api-qmp-and-panel.md) |
| **2. Storage & I/O** | Periodic 4–10 min `iowait` / IO PSI spikes, `/config` stalls `1–3s`, `D`-state threads in `jbd2__journal_start <- ext4_dirty_inode`, whole-disk freeze during `fstrim`, or slow disk regression after VM reinstall | `pveproxy` sync `syswrite()` to slow `/` log; tiny `vm.dirty_bytes` (e.g. 50 MiB); `relatime` metadata journaling; non-queued TRIM SATA SSD full-disk `fstrim`; noisy swap/journald VM; panel reinstall sends migrated VM back to slow disk | [02-storage-io-and-trim.md](./references/02-storage-io-and-trim.md) |
| **3. Network & Bridge** | Idle VMs receive ~200+ KB/s after another VM gets `link_down=1` or shuts down; `CPU0` `time_squeeze` spikes or VM latency jitter after reboot; leaked external VLAN frames on private bridge; ICMP OK but TCP/SSH drops | Bridge FDB (300s) ages out faster than upstream ARP (20–25 min) -> unknown-unicast flood across all `flood on` VM ports; private bridge bound to Trunk raw NIC bypasses `rx-vlan-filter`; stale `netdev_budget_usecs=8000` in `/etc/sysctl.d/`; residual `firewall=1` inflating `fwbr/fwpr` count | [03-network-bridge-and-softirq.md](./references/03-network-bridge-and-softirq.md) |
| **4. Host Security** | Heavy `:8006`/`:22` brute-force bypassing `fail2ban`; co-located VMs probing host over IPv6 `fe80::`; public `UDP/TCP 111` or `TCP 3128` exposed | `GET /api2/json/access/ticket?password=...` returns HTTP 200 with zero auth error logs; L2 bridge lets VMs reach host `fe80::`; `rpcbind` UDP 111 amplification risk | [04-host-security-and-isolation.md](./references/04-host-security-and-isolation.md) |
| **5. External Jobs & Tenants** | Periodic host CPU spikes from batch QGA checks; dozens of guests stuck at 100% single-core for hours; 512M VM wearing 10 TBW/40d; new node onboarding | High QGA `PARALLEL` without `nice/ionice` and missing in-guest `timeout`; swap thrashing (`/swapfile`) or debug `journald` inside guest; `ps -C kvm -o pss` scanning 700+ `/proc/*/smaps` | [05-external-jobs-and-baseline.md](./references/05-external-jobs-and-baseline.md) |

---

## High-Risk Mistakes & Anti-Patterns (STOP & Check)

| Common Mistake / Tempting Shortcut | Why It Fails or Causes an Outage | Required Practice |
| :--- | :--- | :--- |
| **Delete unused VLAN bridge (`vmbrX` / `nic.vlan`) *before* detaching physical Trunk port from private bridge** | The idle VLAN bridge acts as a sink; deleting it first lets external VLAN broadcasts leak through the promiscuous Trunk NIC into the 960-port private bridge, triggering a ~250k pps broadcast storm. | **Strictly detach physical port first** (`ip link set <nic> nomaster`), verify zero traffic impact, *then* delete idle VLAN subinterface and empty bridge. |
| **Set `bridge link set flood off` on VM ports *without* static FDB sync** | Silent/newly booted VMs or aged-out idle VMs will silently drop inbound unicast traffic until they transmit first; `link_down=1` VMs retain stale FDB until timeout. | Pair `flood off` (VM ports only, **never** uplink!) with an event-driven daemon (`ip -o monitor link` + `.conf` `mtime` reconciliation) writing `master static` FDB for active VMs and deleting FDB on `link_down=1`. |
| **Raise `net.core.netdev_budget_usecs=8000` to silence `time_squeeze`** | `time_squeeze` with `dropped=0` is healthy NAPI yielding; 8ms softirq slices starve QEMU vCPUs on that core and cause severe VM latency jitter. | Keep `netdev_budget=300` & `netdev_budget_usecs=2000` (check `/etc/sysctl.d/` for stale overrides); fix actual IRQ/RSS skew or bridge flood instead. |
| **Mount `/` ext4 with `commit=15` to reduce `jbd2` stalls** | Under KVM `fsync` load, `jbd2` transactions flush every ~350ms anyway; `commit=15` gives near-zero benefit while tripling power-loss metadata risk. | Use `noatime,lazytime` (keeps timestamp updates in RAM, eliminates `ext4_dirty_inode` lockups) and keep default `commit=5`. |
| **Only disable `fstrim.timer` forever on consumer SATA SSD** | Disabling full-disk TRIM prevents freezes, but without periodic reclamation free blocks exhaust and GC stalls steadily worsen. | Disable `fstrim.timer` AND deploy off-peak **2 GiB chunked TRIM** (`-m 64K`, 3s sleep, IO PSI `>= 15` backoff + resume cursor). |
| **Assume `qm move-disk` permanently moved a noisy VM off slow storage** | Control panel OS reinstalls often recreate disks on the old storage pool stored in panel DB, immediately reverting slow-disk gains. | Always update panel storage binding alongside host disk migration. |
| **Use `nft flush ruleset` or stop `rpcbind`/`spiceproxy` services** | `flush ruleset` wipes bridge ARP suppression and VM `FORWARD` filters; stopping services turns PVE panel status red and breaks socket expectations. | Isolate rules in `table inet pve_scan_block` (`INPUT` only), drop `111/3128` at `INPUT`, restart `rpcbind` to sever existing external sessions, keep units `active`. |

---

## Step 3: Post-Change Verification Checklist

Before declaring any domain fixed, verify with measured before/after numbers:

- [ ] **API/QMP**: `pvestatd`/`pvedaemon`/`pveproxy`/`systemd-journald` all `active`; `vmstatus(ALL, 1)` `<4.5s` with **100% QMP OK** and `0` `closing with write buffer` warnings; `pvestatd` open FDs `~15–60`; single-VM `status/current` `~10–55ms` with `0%` degraded `<650B` responses.
- [ ] **Storage/I/O**: `findmnt` confirms `noatime,lazytime` and NVMe bind mounts; `sysctl vm.dirty_bytes` sane (`>= 256M/1G` or kernel default); chunked TRIM dry-run/log shows zero freeze; IO PSI / `iowait` / `pvestatd >= 10s` count improved.
- [ ] **Network/Bridge**: `ifquery --check` clean; physical Trunk NIC promisc count minimal; `bridge -d link show` confirms VM ports `flood off` (`bcast_flood on`, `learning on`) and uplink untouched (`flood on`); inbound unicast hits FDB 100% and cut-off VM capture shows `0` leaked unicast frames; `/etc/sysctl.d/` has no stale `netdev_budget_usecs`.
- [ ] **Security**: `nft -c -f` & `nft list table inet pve_scan_block` verified; existing bridge/VM `FORWARD` tables untouched; external probe confirms `111`/`3128` `DROPPED`; `fe80::/10` blocked to mgmt ports while IPv6 NDP works; panel allowlist still connects cleanly.
- [ ] **Maintenance handoff**: Remind user of `/root/pve-opt-backups/<YYYYMMDD>/README.txt`, `apt upgrade qemu-server` re-patch requirement, and any upstream script/panel sync items.

---

## Reference & Script Index

- **Domain 1 (API, QMP & Panel)**: [references/01-api-qmp-and-panel.md](./references/01-api-qmp-and-panel.md) + [scripts/diagnose_pve_api.py](./scripts/diagnose_pve_api.py) + [scripts/apply_pve_api_opt.sh](./scripts/apply_pve_api_opt.sh)
- **Domain 2 (Storage, ext4, TRIM & Noisy VMs)**: [references/02-storage-io-and-trim.md](./references/02-storage-io-and-trim.md) + [scripts/pve_high_density_diag.sh](./scripts/pve_high_density_diag.sh)
- **Domain 3 (Bridge Flooding, Trunk Safety, Softirq & IPv6)**: [references/03-network-bridge-and-softirq.md](./references/03-network-bridge-and-softirq.md)
- **Domain 4 (Host `nftables`, `fe80::` & Port Isolation)**: [references/04-host-security-and-isolation.md](./references/04-host-security-and-isolation.md)
- **Domain 5 (QGA Throttling, New Node Baseline & KPIs)**: [references/05-external-jobs-and-baseline.md](./references/05-external-jobs-and-baseline.md)
