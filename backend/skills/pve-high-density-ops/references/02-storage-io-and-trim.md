# Domain 2: Storage, ext4 Journaling, Chunked TRIM & Noisy-VM Governance

## 1. Diagnosing Periodic I/O Spikes Without Making Them Worse

Use `scripts/pve_high_density_diag.sh` (all output goes to `/dev/shm`, never touching a stalling slow disk):

```bash
# 1. Static audit (disks, SMART, mount opts, dirty_bytes, TRIM capability, real VM disk map)
ssh root@<PVE_HOST> 'bash -s -- static' < ./scripts/pve_high_density_diag.sh

# 2. Historical RRD spike vs baseline VM write/CPU ranking
ssh root@<PVE_HOST> 'SPIKE="2026-12-06 20:02,2026-12-06 20:11" BASE="2026-12-06 19:50,2026-12-06 20:01" bash -s -- history' < ./scripts/pve_high_density_diag.sh

# 3. Non-intrusive pvestatd syscall sampling (no ptrace)
ssh root@<PVE_HOST> 'bash -s -- pvestatd' < ./scripts/pve_high_density_diag.sh

# 4. Auto-capture live spike when IO PSI some avg10 >= 25 (run via tmpfs)
ssh root@<PVE_HOST> 'mkdir -p /dev/shm/pvediag && cat > /dev/shm/pvediag/diag.sh' < ./scripts/pve_high_density_diag.sh
ssh root@<PVE_HOST> 'nohup bash /dev/shm/pvediag/diag.sh watch > /dev/shm/pvediag/watch.log 2>&1 &'
```

### Critical Diagnostic Pitfall: Real VM Storage Attribution
- **NEVER trust `/proc/<pid>/cmdline`**: After live `qm move-disk`, QEMU's command line still shows the original disk path.
- **Always inspect `/proc/<pid>/fd/`** (`ls -l /proc/<pid>/fd`) to map each running VM to its real backing storage path, and use **cgroup v2 `/sys/fs/cgroup/qemu.slice/<vmid>.scope/io.stat`** deltas to rank real writes per physical block device (`maj:min`).

---

## 2. Decouple `pveproxy` & `rrdcached` from Slow Root Disk

### Why `/config` Stalls on Slow `/`
`PVE/APIServer/AnyEvent.pm` executes synchronous `syswrite()` to `/var/log/pveproxy/access.log` **before** returning the HTTP response. When `/` (e.g., consumer SATA SSD shared with VM disks) stalls in `jbd2`, `pveproxy` workers freeze in `D` state, spiking `~13ms` `/config` requests to `1.2–2.8s`.

### Bind-Mount Relocation Procedure (To NVMe)
```bash
NVME_MNT="/mnt/pve/nvme-data"          # adjust to target host's NVMe mount
NVME_BASE="${NVME_MNT}/.pve-system"
mkdir -p "${NVME_BASE}/pveproxy" "${NVME_BASE}/rrdcached"

# 1. rrdcached
systemctl stop rrdcached
rsync -a /var/lib/rrdcached/ "${NVME_BASE}/rrdcached/"
mount --bind "${NVME_BASE}/rrdcached" /var/lib/rrdcached
systemctl start rrdcached

# 2. pveproxy
systemctl stop pveproxy
rsync -a /var/log/pveproxy/ "${NVME_BASE}/pveproxy/"
mount --bind "${NVME_BASE}/pveproxy" /var/log/pveproxy
systemctl start pveproxy
```

Back up `/etc/fstab` first, then append safe systemd-ordered bind mounts (`nofail` prevents boot hangs):
```fstab
/mnt/pve/nvme-data/.pve-system/rrdcached /var/lib/rrdcached none bind,x-systemd.requires-mounts-for=/mnt/pve/nvme-data,nofail 0 0
/mnt/pve/nvme-data/.pve-system/pveproxy  /var/log/pveproxy  none bind,x-systemd.requires-mounts-for=/mnt/pve/nvme-data,nofail 0 0
```
*Production result*: `/config` P95 dropped from **`2,315ms` -> `28.5ms`**.

---

## 3. Fix Broken Global Dirty-Page Caps (`/etc/sysctl.conf`)

Check both live `/proc/sys/vm/dirty_*` AND persisted `/etc/sysctl.conf` / `/etc/sysctl.d/*` (a dormant bad line can silently reactivate on reboot!).
- **Known bad pattern**: `vm.dirty_bytes = 52428800` (50 MiB) + conflicting `vm.dirty_background_ratio = 0` on 512 GiB RAM hosts running hundreds of `cache=writeback` VMs — forces constant synchronous writeback throttling.
- **Fix**: Comment out conflicting `dirty_*` lines and set sane caps (or let kernel defaults apply):
  ```ini
  vm.dirty_background_bytes = 268435456   # 256 MiB
  vm.dirty_bytes = 1073741824             # 1 GiB
  ```
- Combined with volatile `journald` + NVMe log relocation, host IO PSI dropped from **`66.29%` -> `0.53%`** in steady state.

---

## 4. ext4 Mount Options: Use `noatime,lazytime`, Explicitly Reject `commit=15`

### Kernel Stack Evidence
During consumer DRAM-less SATA SSD GC storms, `pmxcfs` and dozens of QEMU IO threads block in:
`wait_transaction_locked <- jbd2__journal_start <- ext4_dirty_inode`

### Engineering Decision
- **Adopt `noatime,lazytime`**: Continuous `qcow2` writes advance `mtime`, making default `relatime` still dirty inodes on nearly every read. Adding `lazytime` keeps timestamp-only updates in memory without requesting a `jbd2` handle, breaking the `ext4_dirty_inode` lock chain.
- **Explicitly reject `commit=15`**: Under heavy KVM `fsync` traffic, measured `jbd2` transactions already average only ~`356ms` before being forced to commit. Extending the 5s periodic timer to 15s provides near-zero gain while tripling power-loss metadata exposure.
- **Ensure `discard` is NOT in ext4 mount options** (online discard freezes non-queued TRIM drives).

### Online Apply & Persist
```bash
# Back up /etc/fstab first, preserve errors=remount-ro
mount -o remount,noatime,lazytime /
# Update /etc/fstab options for / (and any VM ext4 mounts) to include noatime,lazytime
findmnt -no SOURCE,TARGET,FSTYPE,OPTIONS /
```

---

## 5. Non-Queued TRIM Consumer SSDs: Replace `fstrim.timer` with IO-PSI-Aware Chunked TRIM

### Root Cause
Consumer DRAM-less SATA SSDs often do **not** support queued TRIM (e.g., max 8 ranges per DSM TRIM command, flushing and stalling the entire NCQ queue).
- Running default weekly full-disk `fstrim.timer` freezes the entire disk for 10+ minutes.
- Simply disabling `fstrim.timer` permanently causes free-block exhaustion after VM reinstalls/deletes, steadily accelerating GC pauses.

### Production Solution: Off-Peak 2 GiB Chunked TRIM with IO PSI Backoff
1. Disable native timer: `systemctl disable --now fstrim.timer`
2. Deploy a daily off-peak systemd timer + script (`/usr/local/sbin/pve-chunked-fstrim.sh`) with:
   - **Chunk size**: `2 GiB` (`--offset <off> --length 2147483648 --minimum 65536`)
   - **Inter-chunk sleep**: `3s`
   - **IO PSI backoff**: Before each chunk, read `/proc/pressure/io` `some avg10`; if `>= 15`, pause and retry (up to 15 min max wait), persisting current byte offset to a state file for resume across runs.
   - **Shared `flock`**: Coordinate with other maintenance tasks so two heavy disk jobs never overlap.
3. *Production result*: Reclaimed `314.6 GiB` and `163.4 GiB` across full-disk passes with **zero disk freezes**.

### Reference Chunked TRIM Loop Pattern
```bash
#!/usr/bin/env bash
set -euo pipefail
TARGET_MNT="${1:-/}"
STATE_FILE="/var/lib/pve-chunked-fstrim.offset"
LOCK_FILE="/run/pve-maintenance-disk.lock"
CHUNK_BYTES=$((2 * 1024 * 1024 * 1024))   # 2 GiB
MIN_EXTENT=65536                          # 64 KiB
SLEEP_SEC=3
PSI_LIMIT=15
MAX_WAIT_SEC=900

exec 9>"$LOCK_FILE"
flock -n 9 || { echo "Another maintenance job holds lock; exiting."; exit 0; }

DEV=$(findmnt -no SOURCE "$TARGET_MNT")
TOTAL_BYTES=$(blockdev --getsize64 "$DEV")
OFFSET=$(cat "$STATE_FILE" 2>/dev/null || echo 0)
[ "$OFFSET" -ge "$TOTAL_BYTES" ] && OFFSET=0

wait_for_io_psi() {
  local waited=0 psi
  while :; do
    psi=$(awk '/^some/{split($2,a,"="); print a[2]}' /proc/pressure/io)
    if awk -v p="$psi" -v lim="$PSI_LIMIT" 'BEGIN{exit !(p < lim)}'; then return 0; fi
    [ "$waited" -ge "$MAX_WAIT_SEC" ] && return 1
    sleep 15; waited=$((waited + 15))
  done
}

while [ "$OFFSET" -lt "$TOTAL_BYTES" ]; do
  if ! wait_for_io_psi; then
    echo "$OFFSET" > "$STATE_FILE"
    echo "IO PSI stayed >= $PSI_LIMIT; saved resume offset $OFFSET"
    exit 0
  fi
  fstrim -o "$OFFSET" -l "$CHUNK_BYTES" -m "$MIN_EXTENT" "$TARGET_MNT" || true
  OFFSET=$((OFFSET + CHUNK_BYTES))
  echo "$OFFSET" > "$STATE_FILE"
  sleep "$SLEEP_SEC"
done
echo 0 > "$STATE_FILE"
```

---

## 6. Noisy-Neighbor VM Audit, Online Throttling & Migration Pitfall

### Two Classic "SSD Killers" on Small High-Density VMs
1. **Swap thrashing**: 512 MiB RAM VM running Docker + multiple proxy/bandwidth-sharing workloads -> 99% of disk writes hit `/swapfile` (single VM can burn **10 TBW in 40 days**).
2. **Debug journald flood**: Proxy/forwarding daemon with verbose debug logs filling guest `systemd-journald` (single VM writing **50–80 GB/day**).

### Safe In-Guest Inspection (Via QGA)
Avoid heavy commands (`docker stats`, `python3`) inside an already-stalled guest. Use lightweight POSIX `sh` via `qm guest exec <vmid> --timeout 30 -- sh -c '...'` to check `free -m`, `swapon --show`, `du -sh /var/log/journal`, and `/proc/*/io`.

### Live Disk Throttling (Zero Reboot, After User Approval)
```bash
qm set <vmid> --scsi0 <current_vol>,cache=writeback,discard=on,iops_rd=150,iops_rd_max=300,iops_wr=80,iops_wr_max=150,mbps_rd=20,mbps_rd_max=40,mbps_wr=5,mbps_wr_max=10
```

### Targeted Live Migration + Panel Reinstall Trap
- Rank slow-disk VMs by 24h RRD real write volume, keep `>300 GiB` free headroom on target NVMe, migrate Top-N writers serially (`qm move-disk`), then run one chunked TRIM pass.
- Combined with `noatime,lazytime` + chunked TRIM, production results over 12.5h: `pvestatd >= 10s` stalls **73 -> 17 (-77%)**, avg `iowait` **6.82% -> 3.91% (-43%)**, GC spike duration **~10 min -> 4–7 min**.
- **CRITICAL TRAP**: After migrating a top writer to NVMe, if the customer reinstalls via the control panel and the panel DB still points to the old slow pool, the panel recreates the disk right back on the slow SSD! **Always sync panel DB storage assignment** and **physically replace DRAM-less consumer SSDs** with enterprise PLP + DRAM SSDs to eliminate residual 4–7 min hardware GC spikes.
