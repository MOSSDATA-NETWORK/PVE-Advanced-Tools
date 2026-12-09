# Domain 1: High-Density PVE 9 API, QMP Storm & Panel Integration

## 1. Root Causes at >400–1,000 Running VMs (`qemu-server 9.2.18`)

1. **Full-Node Enumeration on Every Single-VM Query**:
   - Control panels poll `GET /api2/json/nodes/{node}/qemu/{vmid}/status/current` tens/hundreds of thousands of times per day.
   - Stock `PVE::QemuServer::vmstatus($opt_vmid, $full)` unconditionally executes full `vzlist()` (scanning 600–1,000+ `.conf` & `.pid` files, `300–510ms`) AND parses the entire `/proc/net/dev` (2,500–4,600+ tap/fwbr/fwln interfaces, `40–120ms`).
2. **Unbatched QMP Fan-Out & Single-Client Lock Contention**:
   - Every 10s, `pvestatd` runs `vmstatus(undef, 1)`, pushing all running VMs into a single `PVE::QMPClient` (`IO::Multiplex` -> POSIX `select()`, hardcoded 3s timeout, `O(N^2)` queue scan per reply).
   - Above ~500 VMs, a single 3s pass cannot finish: 95–100% of QMP sockets time out, emitting 350k–520k `closing with write buffer at /usr/share/perl5/IO/Multiplex.pm line 928` warnings per 2 hours.
   - Because QEMU allows only **1 QMP client per VM**, `pvestatd` holding/retrying sockets causes 7.6–17.5% of live `status/current` calls to hit 3s timeouts and degrade into `<650B` partial JSON.
3. **`FD_SETSIZE=1024` Hard Crash Cliff**:
   - Around ~950+ running VMs, opening all QMP sockets simultaneously approaches POSIX `select()`'s `1024` FD ceiling (~55 VMs of headroom at 958 VMs).

---

## 2. Verified Fix A: `QemuServer.pm` Single-VM Fast Path + QMP Batch=40

### Pre-Flight Safety Checks
1. **AutoBalloon check**:
   ```bash
   grep -l '^balloon:' /etc/pve/qemu-server/*.conf 2>/dev/null | xargs -r grep -E '^balloon:\s*[1-9]' | wc -l
   ```
   When `0`, restoring QMP balloon replies cannot trigger unexpected `PVE::AutoBalloon` memory reclamation. If `> 0`, warn the user before applying.
2. **Sysfs parity check**: Confirm `/sys/class/net/tap<vmid>i*/statistics/{rx,tx}_bytes` matches `/proc/net/dev` columns (done automatically by `scripts/apply_pve_api_opt.sh`).

### Execution (Automated, Idempotent, Backup-First)
```bash
# 1. Dry-run first
ssh root@<PVE_HOST> 'bash -s -- --dry-run' < ./scripts/apply_pve_api_opt.sh

# 2. Apply after user approval (add --fix-dirty-sysctl ONLY if tiny vm.dirty_bytes detected)
ssh root@<PVE_HOST> 'bash -s -- --apply --with-volatile-journal' < ./scripts/apply_pve_api_opt.sh
```

### Patch Summary (`qemu-server 9.2.18`, 100% API Backward-Compatible)
- **Hunk 1**: When `$opt_vmid` is set, skip `vzlist()`; use `config_list()` + `check_running($opt_vmid, 1)`.
- **Hunk 2**: When `$opt_vmid` is set, skip `read_proc_net_dev()`; glob `/sys/class/net/tap${opt_vmid}i*` and read `statistics/{rx,tx}_bytes`.
- **Hunk 3**: Chunk `queue_execute(undef, 2)` into batches of `$qmp_batch_size = 40` (~140ms/batch, immediately releasing QMP sockets and shrinking `pvestatd` open FDs to ~15).

### Maintenance & Packaging Rule
- `apt upgrade qemu-server` overwrites `/usr/share/perl5/PVE/QemuServer.pm`.
- Always preserve `/root/pve-opt-backups/<YYYYMMDD>/QemuServer.pm.patch` and `README.txt` with exact `patch -p0` + `perl -c` + `systemctl restart pvestatd && systemctl reload pvedaemon` instructions.
- Wait **at least 5 seconds** after `systemctl reload pvedaemon` before benchmarking so high-worker pools drain cleanly.
- **Long-term hardening**: Automate re-patching via `APT::Post-Invoke` hook (verify patch cleanly + `perl -c`, auto-rollback and alert on hunk mismatch).

---

## 3. Verified Fix B: RAM-Backed `systemd-journald` (`volatile`)

Eliminates continuous sync log writes on high-density hosts:

```ini
# /etc/systemd/journald.conf.d/99-volatile.conf
[Journal]
Storage=volatile
RuntimeMaxUse=200M
```
Apply: `systemctl restart systemd-journald`.
*Tradeoff*: Logs only persist for the current boot; pair with remote syslog/log shipping if audit retention is required.

---

## 4. Production Verified Benchmarks (3 High-Density PVE 9 Nodes)

| Node Profile | Metric | Before | After |
| :--- | :--- | :--- | :--- |
| **Node A** (80T / 512G / SATA `/` + NVMe / ~770 VMs) | Local `status/current` P50 / P95 | `863.6ms` / `3,817ms` (`15.3–17.5%` QMP timeout) | **`34.8ms` / `53.5ms` (`0.0%` timeout)** |
| | `pvestatd` QMP warnings (2h) | `424,515` | **`0`** (100% QMP OK) |
| **Node B** (80T / 512G / Dual NVMe / ~575 VMs, 4,600+ netdevs) | Local `status/current` P50 / P90 | `553.7ms` / `3,469ms` | **`45.9ms` / `55.2ms`** |
| | `vmstatus(ALL, 1)` | `6.84s` (97% fail, 365k warns/2h) | **`4.26s` (100% OK, 0 warns)** |
| **Node C** (256T / 768G / Dual NVMe / ~958 VMs) | `vmstatus(ALL, 1)` | `5.47s` (100% fail, 520k warns/2h) | **`2.96s` (100% OK, 0 warns)** |
| | `pvestatd` open FDs | Near `1,024` cliff | **`15` FDs** |
| | External `status/current` server latency | `~370–470ms` (`7.6–9.0%` timeout) | **`~11–40ms` (`0%` timeout)** |

---

## 5. Management Panel & Caller-Side 4-Point Action List

Share with panel developers to multiply host-side gains:

1. **Switch from Ticket (`PVEAuthCookie`) to PVE API Tokens (`PVEAPIToken=...`)**: Tickets expire every 2h; concurrent workers hitting expired tickets trigger `401` bursts, and PVE enforces a **3-second anti-bruteforce sleep** per failed auth.
2. **Replace fleet polling of `/qemu/{id}/status/current` with `GET /api2/json/cluster/resources?type=vm`**: Reads `pmxcfs` in-memory table for all 950+ VMs in **40–70ms** in one request; reserve `status/current` strictly for on-demand single-VM detail views.
3. **Update storage pool binding in panel DB after disk migrations**: Otherwise customer OS reinstalls recreate VM disks back onto the old slow storage pool.
4. **Stop running `ps -C kvm -o pss` in external monitors**: Forces scanning 700+ `/proc/*/smaps` files per cycle and triggers CPU/load spikes. Use `/proc/<pid>/statm` or cgroup v2 `memory.current`.
5. **Future PVE source-level R&D (for >1,000 VMs/node)**:
   - Decouple or relax `pvestatd` poll interval (`10s` -> `15–20s`) / lighten `/proc` + `sysfs` loop;
   - Make `PVE/APIServer/AnyEvent.pm` `access.log` writes non-blocking (in-memory buffer or `tmpfs` + periodic flush) to permanently decouple API latency from root-disk I/O.
