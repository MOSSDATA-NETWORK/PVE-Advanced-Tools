# Domain 4: Host Management Plane Security & L2 Isolation

## 1. Critical Production Security Gotchas on High-Density PVE 9

1. **`GET /api2/json/access/ticket?username=...&password=...` bypasses `fail2ban`**:
   - Certain brute-force scanners mistakenly send `GET` instead of `POST`. PVE returns `HTTP 200` (~13 bytes) without logging any `pvedaemon` auth error, so standard `fail2ban` jails watching `pvedaemon` failures miss them completely.
   - Check `pveproxy` `access.log` (automatically summarized by `scripts/diagnose_pve_api.py`).
2. **Co-located VMs can probe host `:8006` / `:22` via IPv6 link-local (`fe80::`)**:
   - Any VM sharing a public/private bridge with the host can reach the host's L2 `fe80::` address even if public IPv4 is allowlisted or behind a tunnel.
   - Always drop `ip6 saddr fe80::/10 tcp dport { 22, 111, 3128, 8006 } counter drop` in host `INPUT` — **never** drop ICMPv6/NDP so VM IPv6 stays healthy.
3. **Exposed `111` (`rpcbind`) & `3128` (`spiceproxy`)**:
   - On local-storage nodes (no NFS) with noVNC-only consoles (`0` SPICE VMs), public `UDP 111` creates a severe **DDoS reflection/amplification vector**, and external scanners often hold long-lived `TCP 111` sockets.
   - **Rule**: Block `TCP/UDP 111` and `TCP 3128` on public/bridge ingress, restart `rpcbind` to immediately terminate pre-existing external sessions, and **keep both systemd services `active`** so the PVE web UI service list stays green.
4. **NEVER run `nft flush ruleset` or enable default `/etc/nftables.conf`**:
   - High-density hosts often run bridge ARP-suppression tables and `iptables` VM `FORWARD` filters. Flushing rulesets breaks tenant isolation and anti-flood protections.

---

## 2. Tactical Deployment: Isolated `table inet pve_scan_block`

Write `/etc/pve-scan-block.nft` (strictly `INPUT` hook only, `priority -10`, `policy accept`, zero impact on `FORWARD` or bridge tables):

```nft
# Declare table first so `delete table` succeeds cleanly on first load
table inet pve_scan_block
delete table inet pve_scan_block

table inet pve_scan_block {
    set allow_v4 {
        type ipv4_addr
        flags interval
        elements = {
            # Control panel egress IPs + trusted admin IPs (ALWAYS placed before block/drop rules)
            <PANEL_IP_1>,
            <ADMIN_IP_1>,
        }
    }

    set blocked_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = {
            # High-frequency scanner CIDRs/IPs (omit if using strict allowlist mode)
            <SCANNER_CIDR>,
        }
    }

    chain input {
        type filter hook input priority -10; policy accept;

        # 1. Loopback & established local sessions
        iifname "lo" accept

        # 2. Trusted management/panel allowlist (protects against self-lockout)
        ip saddr @allow_v4 accept

        # 3. Block unused host ports on all non-allowlisted ingress (IPv4 & IPv6)
        tcp dport { 111, 3128 } counter drop
        udp dport 111 counter drop

        # 4. Block co-located tenant VMs reaching host management via IPv6 link-local (keeps ICMPv6/NDP intact)
        ip6 saddr fe80::/10 tcp dport { 22, 111, 3128, 8006 } counter drop

        # 5. Drop known brute-force/scanner sources
        ip saddr @blocked_v4 counter drop
    }
}
```

### Safe Validation, Rollback Timer & Persistence
```bash
# 1. Syntax check only
nft -c -f /etc/pve-scan-block.nft

# 2. Optional dead-man auto-rollback over SSH (auto-deletes table after 90s unless cancelled)
systemd-run --unit=nft-safety-rollback --on-active=90 /usr/sbin/nft delete table inet pve_scan_block

# 3. Atomic load
nft -f /etc/pve-scan-block.nft

# 4. Verify SSH & panel access, then cancel rollback timer
systemctl stop nft-safety-rollback.timer 2>/dev/null || true

# 5. Sever pre-existing external TCP 111 connections while keeping service green
systemctl restart rpcbind
```

Persist with a dedicated oneshot unit `/etc/systemd/system/pve-scan-block.service` (do NOT enable Debian's default `nftables.service` if it runs `flush ruleset`):
```ini
[Unit]
Description=Load isolated PVE host INPUT nftables guard
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/pve-scan-block.nft
ExecReload=/usr/sbin/nft -f /etc/pve-scan-block.nft

[Install]
WantedBy=multi-user.target
```
Enable: `systemctl daemon-reload && systemctl enable pve-scan-block.service`.

Verify from an external untrusted host that `TCP/UDP 111` and `TCP 3128` show `DROPPED` and `nft list table inet pve_scan_block` counters increment cleanly.

---

## 3. Recommended End-State: Human / Machine Split

Replace reactive scanner blacklists with strict default-deny on management ports:
- **Human WebUI / noVNC**: Run a local zero-trust tunnel (e.g., `cloudflared` -> `https://127.0.0.1:8006` with `noTLSVerify: true`) gated by identity SSO / OTP policy.
- **Control Panel API (`:8006`)**: Allow ONLY verified panel egress IPs in `@allow_v4` / `@allow_v6`; `drop` all other `:8006` ingress (IPv4 & IPv6).
- **SSH (`:22`)**: Key-only auth (`PasswordAuthentication no`) + admin IP allowlist.
