# Domain 3: High-Density L2 Bridge Flooding, Trunk Topology, Softirq & IPv6

## 1. `netdev_budget` / `softnet` Audit (Do NOT Blindly Raise `usecs`)

### Diagnostic Reality Check
- Check `/proc/net/softnet_stat` **live delta** (over 10–30s), NOT cumulative boot counters! A counter showing 185M `dropped` since boot may have `0/s` live drops (historical artifact).
- Moderate `time_squeeze` (~5–15/s) with **`dropped = 0/s`** is normal NAPI budget yielding, **not packet loss**.

### Anti-Pattern & Reboot Regression Trap
- Raising `net.core.netdev_budget_usecs` to `8000` (8ms) lets `NET_RX_SOFTIRQ` monopolize a CPU core for 8ms per cycle, causing severe QEMU vCPU latency jitter.
- **Audit `/etc/sysctl.d/*` and `/etc/sysctl.conf`**: Even if live runtime values were reverted to `300 / 2000`, stale `600 / 8000` lines in persisted sysctl files will silently re-trigger VM jitter on the next reboot!
- **Recommended network sysctl baseline**:
  ```ini
  # Keep kernel defaults: netdev_budget=300, netdev_budget_usecs=2000 (comment out overrides)
  vm.swappiness = 1
  net.core.netdev_max_backlog = 131072
  net.ipv4.tcp_congestion_control = bbr
  ```
- Verify with `sysctl -p` / `sysctl --system` and inspect actual root cause of `CPU0` skew (bridge flooding, NIC RSS/IRQ affinity via `/proc/interrupts` & `ethtool -l`).

---

## 2. Private Bridge Bound to Public Trunk Raw NIC (Broadcast Storm Prevention)

### Root Cause
Binding a private VM bridge (e.g., `vmbr1` holding 960 VM `net1` ports) directly to the physical Trunk NIC (e.g., `ens1f0` carrying multiple public VLANs):
1. Forces the physical NIC into promiscuous mode, **bypassing hardware `rx-vlan-filter`**.
2. External public VLAN ARP broadcasts without a local subinterface leak straight into the private bridge and get amplified **N×** (e.g., 960×) to every VM.
3. **HIDDEN LANDMINE**: If an idle VLAN subinterface + empty bridge (e.g., `ens1f0.99` on `vmbr99`) exists on that same Trunk NIC, it acts as a blackhole sink for that VLAN. **Deleting that empty bridge/VLAN BEFORE detaching the physical Trunk NIC from `vmbr1` instantly leaks ~260 pps of broadcasts into the 960-port bridge -> ~250,000 pps L2 broadcast storm!**

### Strictly Enforced Safe Remediation Order (Zero Downtime)
1. **Step 1 — Detach physical Trunk NIC from private bridge FIRST**:
   ```bash
   ip link set <TRUNK_NIC> nomaster
   ```
   Verify `vmbr1` remains UP with all VM `tap*` ports intact and zero packet loss on public bridges.
2. **Step 2 — Remove idle VLAN subinterface & empty bridge ONLY AFTER Step 1**:
   ```bash
   ip link set <IDLE_BR> down && ip link del <IDLE_BR>
   ip link set <TRUNK_NIC>.<IDLE_VID> down && ip link del <TRUNK_NIC>.<IDLE_VID>
   ```
3. **Step 3 — Persist in `/etc/network/interfaces` and verify**:
   - Ensure private bridge uses `bridge-ports none` (or a dedicated isolated physical/VLAN interface).
   - Explicitly declare `iface <TRUNK_NIC> inet manual` so VLAN subinterfaces have a clean boot dependency chain.
   - Verify with `ifquery --check` (do NOT blindly run `ifreload -a` if dry-run shows it recreating a live 960-port bridge).

*Production result (960-VM host)*: Leaked external VLAN frames -> **`0`**; private bridge egress flood **`7,400 pps` -> `1,623 pps` (-78.1%)**; `CPU0` `time_squeeze` **`10.9/s` -> `4.5/s` (-58.7%)**; Trunk NIC promiscuity count **`3` -> `1`**, zero packet loss.

---

## 3. Public Bridge Unknown-Unicast Flooding Suppression (`flood off` + Static FDB)

### Root Cause
When an active VM is cut off for bandwidth overage (`link_down=1`) or shut down:
- Host Linux bridge FDB ages out in **300s** (default);
- Upstream router/gateway ARP cache persists **20–25 minutes** and keeps sending inbound packets for that VM's MAC;
- Because VM bridge ports default to `flood on`, the Linux bridge copies that inbound unicast stream to **every VM port on the bridge**, causing ~200+ KB/s mystery inbound traffic and spurious billing on idle VMs.

### Why `flood off` Alone Is Insufficient
Setting `flood off` without static FDB breaks silent/newly started VMs that receive inbound traffic before sending their first frame, and does not proactively clear FDB when a running VM flips to `link_down=1`.

### Production Architecture: `vmbr0-uuf-guard.py` + `vmbr0-uuf-guard.service`
Design requirements verified across **2,226 public VM ports** on 3 hosts (single and dual public bridges):

1. **Scope strictly to VM ports on configured public bridges**:
   - Match only `tap<vmid>i<idx>` and `fwpr<vmid>p<idx>` attached to target public bridges (e.g., `vmbr0`, `vmbr2`).
   - **NEVER touch uplink physical/bond/VLAN ports** (`ens*`, `eth*`, `bond*`, `*.vlan`) — uplinks MUST stay `flood on`.
2. **Fast batch convergence**:
   - Apply via `bridge -force -batch -` setting `flood off` on VM ports while preserving `bcast_flood on`, `mcast_flood on`, `learning on`. Converges ~950 ports in **~1 second**.
3. **Parse active `.conf` section only for static FDB**:
   - Read `/etc/pve/qemu-server/<vmid>.conf`, **stop at `[PENDING]` or snapshot sections (`[snapname]`)** so stale snapshot MACs are never injected.
   - Match each `net<idx>:` to the bridge configured (`bridge=<pub_br>`):
     - If `link_down=1` is NOT set and VM port is up: write `fdb replace <MAC> dev <port> master static`.
     - If `link_down=1` IS set: proactively delete any existing FDB entry for that MAC/port so residual inbound traffic is dropped immediately inside the kernel bridge!
4. **Event-driven + low-overhead reconciliation**:
   - Subscribe to `ip -o monitor link` for millisecond-level takeover on VM boot, reboot, reinstall, and migration.
   - Watch `/etc/pve/qemu-server/` config `mtime` changes (lightweight stat check) to catch live `link_down=1` toggles without restarting the VM.
   - Run a 5-minute full-reconcile safety sweep.
   - Support a `rollback` subcommand that batch-restores `flood on` and removes static FDB entries with **zero downtime**.

*Production result*: 11–22 MiB RAM, ~0% CPU, 100% inbound FDB hit rate (0 false drops), `0` leaked unicast frames on cut-off ports, instant automatic coverage on live reinstalls.

---

## 4. Residual `firewall=1` & "False Host-Network Fault" Triage

### Residual `firewall=1` Interface Bloat
If the host uses centralized host-level `nftables` instead of `pve-firewall`, audit `/etc/pve/qemu-server/*.conf` for newly provisioned VMs still carrying `firewall=1`:
- Each `firewall=1` NIC creates extra `fwbr`/`fwpr`/`fwln` bridges and veths (4× interface count), inflating softirq traversal and `vmstatus` enumeration overhead. Remove `firewall=1` from panel provisioning templates when unused.

### Diagnosing "ICMP Works, TCP/SSH Drops" (Avoid Blaming the Host)
1. Capture simultaneously on the **physical uplink** and the **VM `tap` port** (`tcpdump -ni <uplink>` & `tcpdump -ni tap<vmid>i0` in the same time window).
2. If SYN/ACK/data frames match 100% between uplink and `tap`, the host bridge is clean. Inspect:
   - Guest OS SSH rate-limiting / `sshd` anti-scan triggers (e.g., Debian 13 defaults);
   - Cross-border TCP transit interference;
   - Small-RAM (512 MiB) guest kernel `net.ipv4.tcp_max_tw_buckets=2048` overflow dropping new connections.

---

## 5. High-Density QEMU Dedicated `/64` IPv6 Quick Pattern

Before configuring IPv6 from an upstream `/44` (example RFC 3849 prefix `2001:db8:e100::/44`), verify upstream mode via `tcpdump -ni <pub_br> icmp6` while pinging an unconfigured IP inside the `/44`:
- **Direct `echo request` arrives -> Routed Mode (Best)**:
  - Host: `net.ipv6.conf.all.forwarding=1` (+ `accept_ra=2` on uplink if SLAAC); single internal bridge `vmbr1` (`bridge-ports none`, `2001:db8:e100::1/64`); static route per VM `ip -6 route replace 2001:db8:e100:1::/64 via 2001:db8:e100::101 dev vmbr1`.
  - Guest: `net.ipv6.ip_nonlocal_bind=1`, default route with `src 2001:db8:e100:1::1`, and `ip -6 route replace local 2001:db8:e100:1::/64 dev lo` (full `/64` AnyIP without blowing up host/upstream NDP tables).
- **`Neighbor Solicitation` arrives -> On-Link Mode**:
  - Prefer asking IDC to convert `/44` to static routed; otherwise keep the `vmbr1` routed layout and add host `ndppd` (`rule 2001:db8:e100::/44 { auto }`), warning that massive random IPv6 rotation can exhaust upstream gateway NDP limits.
- **Never globally drop ICMPv6**: NDP and PMTUD require ICMPv6.
