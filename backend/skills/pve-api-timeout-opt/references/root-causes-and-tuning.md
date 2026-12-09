# Root Causes, Tuning Procedures & Verified Benchmarks

## 1. Layer 1: PVE 9 High-Density `vmstatus()` & QMP Storm (>400–500 Running VMs)

### Root Cause
In Proxmox VE 9 (`qemu-server 9.2.18`), `PVE::QemuServer::vmstatus($opt_vmid, $full)` has two severe scalability defects:

1. **Unconditional Full-Node Enumeration on Single-VM API Queries**:
   - Every `GET /api2/json/nodes/{node}/qemu/{vmid}/status/current` calls `vmstatus($vmid, 1)`.
   - Even when `$opt_vmid` is provided, `vmstatus()` runs full `vzlist()` (scanning all 600–1,000+ `.conf` and `.pid` files, costing `300–510ms`) AND `PVE::ProcFSTools::read_proc_net_dev()` (parsing 2,300–4,600+ tap/fwbr/fwln interfaces, costing `40–120ms`).
2. **Unbatched QMP Fan-Out in `pvestatd` + `FD_SETSIZE=1024` Cliff**:
   - Every 10 seconds, `pvestatd` invokes `vmstatus(undef, 1)` which queues `query-status` across **all** running VMs into a single `PVE::QMPClient` (`IO::Multiplex` -> `select()` loop, hardcoded 3s timeout, `O(N^2)` `$check_queue` scan per reply).
   - Above ~500 running VMs, the loop cannot drain within 3 seconds: 95%–100% of QMP sockets hit the 3s timeout, emitting `closing with write buffer at /usr/share/perl5/IO/Multiplex.pm line 928` hundreds of thousands of times every 2 hours.
   - Because QEMU allows only **one** QMP client per VM at a time and `pvestatd` continuously holds/retries QMP sockets, live API `status/current` calls collide with `pvestatd` and hit the 3s QMP timeout (`7.6%–17.5%` of production requests degrade to `<650B` JSON missing QMP fields).
   - **Hard 1,024 FD Cliff**: Above ~1,015 running VMs, opening all QMP sockets simultaneously exceeds POSIX `select()`'s `FD_SETSIZE=1024` limit.

### Fix Summary
- Single-VM fast path when `$opt_vmid` is set: replace `vzlist()` with `config_list()` + `check_running($opt_vmid, 1)`, and read `/sys/class/net/tap${opt_vmid}i*/statistics/{rx,tx}_bytes` instead of `/proc/net/dev`.
- Chunk QMP `queue_execute(undef, 2)` into batches of **40 VMs** (`$qmp_batch_size = 40`).
- Verify `PVE::AutoBalloon::compute_alg1` safety before applying (VMs without explicit `balloon:` > 0 are skipped by AutoBalloon).

---

## 2. Layer 2: Root-Disk I/O Contention Freezing `pveproxy`

### Why Root-Disk I/O Freezes Even Lightweight API Calls (`/config`)
In `PVE/APIServer/AnyEvent.pm`, `pveproxy` calls synchronous `syswrite()` to `/var/log/pveproxy/access.log` **before** completing the HTTP response. When `/` (e.g., consumer SATA SSD shared with VM disks, swap, `journald`, and `rrdcached`) stalls in `jbd2` / `ext4_buffered_write_iter`, `pveproxy` workers freeze in `D` state, spiking `~10ms` `/config` calls to `1.2–2.8s`.

### Fix C: Sysctl Dirty-Page Misconfiguration Check
Watch out for `/etc/sysctl.conf` containing tiny global dirty caps such as:
```ini
vm.dirty_bytes = 52428800            # 50 MiB cap on 512 GiB RAM + 700 writeback VM disks!
vm.dirty_background_ratio = 0        # trailing ratio=0 zeroes out dirty_background_bytes!
```
On 512 GiB+ hosts with hundreds of `cache=writeback` VM disks, a 50 MiB global dirty limit forces constant synchronous writeback stalls across the entire host.
- Replace with sensible caps (`vm.dirty_background_bytes = 268435456` / 256 MiB, `vm.dirty_bytes = 1073741824` / 1 GiB) or remove the broken block so kernel defaults apply.

### Fix D: Relocate `pveproxy` Logs and `rrdcached` to NVMe
Only needed when `/` is on a slow/saturated disk (e.g., consumer SATA SSD) and a fast NVMe mount (e.g., `/mnt/pve/nvme-data`) is available:

```bash
NVME_BASE="/mnt/pve/nvme-data/.pve-system"
mkdir -p "${NVME_BASE}/pveproxy" "${NVME_BASE}/rrdcached"

# 1. Relocate rrdcached
systemctl stop rrdcached
rsync -a /var/lib/rrdcached/ "${NVME_BASE}/rrdcached/"
mount --bind "${NVME_BASE}/rrdcached" /var/lib/rrdcached
systemctl start rrdcached

# 2. Relocate pveproxy access logs
systemctl stop pveproxy
rsync -a /var/log/pveproxy/ "${NVME_BASE}/pveproxy/"
mount --bind "${NVME_BASE}/pveproxy" /var/log/pveproxy
systemctl start pveproxy

# 3. Persist in /etc/fstab (append after backing up /etc/fstab!)
# /mnt/pve/nvme-data/.pve-system/rrdcached /var/lib/rrdcached none bind,x-systemd.requires-mounts-for=/mnt/pve/nvme-data,nofail 0 0
# /mnt/pve/nvme-data/.pve-system/pveproxy  /var/log/pveproxy  none bind,x-systemd.requires-mounts-for=/mnt/pve/nvme-data,nofail 0 0
```

### Noisy-Neighbor VM Storage and Swap Audit
- **Critical pitfall**: Do NOT rely on `/proc/<pid>/cmdline` to find which storage pool a VM disk lives on. VMs that underwent online disk migration (`qm move-disk`) still show the old disk path in `cmdline`!
- **Correct method**: Inspect real open file descriptors in `/proc/<pid>/fd/` (filter `.qcow2` / `.raw` / block devices) and measure per-PID write rates via `/proc/<pid>/io` (`write_bytes`, `syscw`) over a 10–30s window.
- When inspecting inside a throttled/heavily-loaded guest via QEMU Guest Agent (`qm guest exec <vmid> --timeout 30 -- ...`), avoid heavy commands like `docker stats` or `python3`; use lightweight POSIX `sh` + `grep`/`df`/`free` and check guest swap thrashing (`/swapfile`) or runaway `journald` inside the guest.
- Live disk throttling (only after explicit user approval):
  ```bash
  qm set <vmid> --scsi0 <current_vol>,cache=writeback,discard=on,iops_rd=150,iops_rd_max=300,iops_wr=80,iops_wr_max=150,mbps_rd=20,mbps_rd_max=40,mbps_wr=5,mbps_wr_max=10
  ```

---

## 3. Layer 3: Panel / API Caller-Side Recommendations

Share these with the user's management-panel engineering team for multiplicative gains:

1. **Migrate from Ticket auth (`PVEAuthCookie`) to PVE API Tokens (`PVEAPIToken=...`)**:
   - Tickets expire every 2 hours; concurrent workers hitting expired tickets trigger bursts of `401` responses, and PVE enforces a **3-second anti-bruteforce delay** on each auth failure.
2. **Replace per-VM `status/current` polling with `GET /api2/json/cluster/resources?type=vm`**:
   - Reads `pvestatd`'s in-memory `pmxcfs` status table in **~40–50ms** for all 950+ VMs in a single call instead of hundreds of per-VM QMP round-trips.
   - Reserve `GET /qemu/{id}/status/current` only for on-demand single-VM detail pages.
3. **Audit cross-node routing & QGA exec calls**:
   - Fix panel routing bugs sending Node A's requests to Node B's IP (`596` / `404` / proxy errors).
   - Bound concurrency and add timeouts/backoff on `POST /agent/exec` for VMs with dead/unresponsive QEMU Guest Agents.

---

## 4. Production Before/After Benchmarks (3 High-Density PVE 9 Nodes)

| Node Profile | Metric | Before | After |
| :--- | :--- | :--- | :--- |
| **Node A** (80T / 503G / SATA `/` + NVMe / **772 running VMs**) | `status/current` local P50 / P95 | `863.6ms` / `3,817ms` (`15.3–17.5%` QMP timeout) | **`34.8ms` / `53.5ms` (`0.0%` QMP timeout)** |
| | `/config` local P95 | `2,315ms` (SATA `jbd2` stalls) | **`28.5ms`** |
| | Host Load / IO PSI / `pvestatd` warns (2h) | `103.66` / `66.29%` / `424,515` | **`34.34` / `0.53%` / `0`** (`767/767` QMP OK) |
| **Node B** (80T / 503G / Dual NVMe / **575 running VMs**, 4,606 netdevs) | `status/current` local P50 / P90 | `553.7ms` / `3,469ms` (`8.8%` QMP timeout) | **`45.9ms` / `55.2ms` (`0%` QMP timeout)** |
| | `vmstatus(ALL, 1)` & QMP OK | `6.84s` (`17/575` OK, `364,953` warns/2h) | **`4.26s` (`576/576` = 100% OK, `0` warns)** |
| **Node C** (256T / 755G / Dual NVMe / **958 running VMs**) | `vmstatus(ALL, 1)` & QMP OK | `5.47s` (`0/957` OK, `520,141` warns/2h) | **`2.96s` (`957/957` = 100% OK, `0` warns)** |
| | `pvestatd` open FDs | Approaching `1,024 FD_SETSIZE` cliff | **`15` FDs** |
| | External `status/current` server-side time | `~370–470ms` (`7.6–9.0%` 3s timeout) | **`~11–40ms` (`0%` timeout)** |
