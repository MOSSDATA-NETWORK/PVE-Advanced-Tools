# Domain 5: External Batch Jobs, New-Node Baseline & Core KPIs

## 1. Throttling External QGA Batch-Inspection Scripts

### Failure Pattern
External management platforms often push host-side batch scripts that run `qm guest exec` across 700+ VMs in parallel (e.g., `PARALLEL=20`):
- Creates sharp host CPU spikes every scan cycle;
- Wrapping `qm guest exec` with host-side `timeout 12` ONLY stops the host from waiting — **the command inside the guest keeps running**. On overloaded guests, dozens of orphaned in-guest processes can peg 100% single-core CPU for hours.

### Safe Patching Pattern (Preserve Version String & JSON Output Contract)
1. **Calculate safe concurrency from upstream deadline**: e.g., with a 900s upstream scan timeout and ~750 VMs, cut `PARALLEL` from `20` -> `10`.
2. **Deprioritize host workers**: Wrap `xargs` worker execution in `nice -n 10 ionice -c 3`.
3. **Add GNU/BusyBox-compatible in-guest timeout fallback**:
   ```sh
   # Inside the guest shell command passed to qm guest exec:
   run_with_timeout() {
     if command -v timeout >/dev/null 2>&1; then
       timeout 25 "$@" 2>/dev/null || timeout -t 25 "$@"
     else
       "$@"
     fi
   }
   ```
4. **Upstream sync reminder**: Local host patches will be overwritten the next time the platform auto-deploys the script — always report the patch back to upstream source control.

---

## 2. New High-Density PVE 9 Node Onboarding Baseline Checklist

Apply before opening a new 400–1,000+ VM node to production:

### Hardware & Storage Redlines
- [ ] Physically separate OS root disk from VM data storage.
- [ ] **Forbid DRAM-less / non-PLP consumer SSDs** for high-density VM images; use enterprise NVMe/SSD with PLP + DRAM cache.
- [ ] Mount VM ext4/xfs volumes with `noatime,lazytime` (never online `discard` on non-queued TRIM disks; never `commit=15`).
- [ ] Match TRIM strategy to hardware: queued-TRIM enterprise drives use off-peak TRIM; non-queued drives disable `fstrim.timer` and deploy 2 GiB IO-PSI-aware chunked TRIM.

### PVE Core, Kernel & Logging Baseline
- [ ] Apply `QemuServer.pm` single-VM fast path + QMP batch=40 patch (with `/root/pve-opt-backups/` + `APT::Post-Invoke` version check).
- [ ] Enable `systemd-journald` `Storage=volatile` (`RuntimeMaxUse=200M`) + optional remote syslog.
- [ ] Verify `/etc/sysctl.conf` & `/etc/sysctl.d/*` contain NO tiny `vm.dirty_bytes` (use `256 MiB / 1 GiB` or kernel default) and NO stale `net.core.netdev_budget_usecs > 2000`.
- [ ] Set `vm.swappiness=1`, `net.core.netdev_max_backlog=131072`, `net.ipv4.tcp_congestion_control=bbr`.
- [ ] Align panel provisioning template: disable per-VM `firewall=1` when using host-level centralized filtering (cuts virtual interfaces by ~75%).

### L2 Bridge "Three-Piece" Suite
- [ ] **Clean physical topology**: Public traffic on dedicated VLAN subinterface; private bridge on isolated NIC/VLAN or `bridge-ports none` — **never** bind private bridge to a public Trunk raw NIC.
- [ ] **ARP broadcast suppression**: Known MACs unicast-converted, unknown targets rate-limited.
- [ ] **Unknown-unicast flood guard**: `vmbr0-uuf-guard` deployed (`flood off` on VM ports only + event-driven `ip monitor link` static FDB sync + `link_down=1` FDB cleanup + `rollback` mode).

### Host Security & Tenant Disk Guardrails
- [ ] Deploy isolated `table inet pve_scan_block` (`INPUT` only): allow `lo` + panel/admin allowlist, drop `111` (TCP/UDP) & `3128` (TCP), drop `fe80::/10` -> `{22,111,3128,8006}` (preserve ICMPv6 NDP), lock `:8006` to panel allowlist + zero-trust tunnel for humans, `:22` to key-only + allowlist.
- [ ] Tier VM disk IOPS/bandwidth limits by plan size (do not give 512 MiB plans `3000 IOPS / 200 MB/s`); cap guest template default swap size and guest `journald` (`SystemMaxUse=50M`).

---

## 3. Six High-Signal Observability KPIs (Lightweight, No `smaps` Scanning)

Strictly avoid `ps -C kvm -o pss` (full `/proc/*/smaps` scan). Track these 6 signals instead:
1. **Host IO PSI** (`/proc/pressure/io` `some/full avg10`)
2. **Per-disk `w_await` & `flush_await`** (`/proc/diskstats` deltas)
3. **`pvestatd` cycle time & QMP timeout / `closing with write buffer` count** (and open FD count vs `1024`)
4. **NIC & `/proc/net/softnet_stat` live drop / `time_squeeze` deltas** (never raw boot totals)
5. **Public & private bridge egress flood packet rate (pps)**
6. **Top-N 24h VM write volume** (RRD / cgroup v2 `io.stat`, mapped via `/proc/<pid>/fd/`)
