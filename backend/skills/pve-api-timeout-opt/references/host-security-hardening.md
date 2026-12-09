# PVE Host 8006 / 22 Scan Mitigation & Isolation Reference

Use this reference when diagnostic logs also show heavy external brute-force or scanning on `:8006` / `:22` (which triggers 3s PAM delays and floods logs) or local VMs probing the host over IPv6 link-local (`fe80::`).

## Important Gotchas on High-Density PVE 9 Hosts

1. **`GET /api2/json/access/ticket?username=...&password=...` evades standard `fail2ban`**:
   - Some brute-force scripts mistakenly use `GET` instead of `POST`. PVE responds `200` (13 bytes) without logging a `pvedaemon` authentication failure, so a `fail2ban` jail watching `pvedaemon` auth errors will miss it completely.
2. **Co-located VMs can reach host `:8006` / `:22` via IPv6 link-local (`fe80::`)**:
   - Any VM bridged on `vmbr0` can hit the hypervisor's `fe80::` address over L2 even if public IPv4 is whitelisted or behind Cloudflare Access.
   - Always drop `ip6 saddr fe80::/10 tcp dport { 22, 111, 3128, 8006 } drop` in host `INPUT` (never touch ICMPv6/NDP or `FORWARD`).
3. **Never run `nft flush ruleset` or enable default `/etc/nftables.conf`**:
   - Production PVE hosts often run custom `nftables` bridge tables (`pve-arpfilter`, `arpsup`) alongside legacy `iptables` `FORWARD` filters (`vm-netguard`). Always isolate host rules in a dedicated `table inet pve_scan_block` using `hook input priority -10; policy accept;`.

## Architecture Choices

### Option A: Long-Term Allowlist + Cloudflare Tunnel / Access (Recommended)
- **Human WebUI / noVNC**: Run `cloudflared` tunnel locally on the host pointing to `https://127.0.0.1:8006` (with `noTLSVerify: true`), protected by Cloudflare Access (email OTP / SSO / IP policy).
- **Management Panel API (`:8006`)**: Allow only verified panel egress IPs + admin IPs in host `INPUT`; drop all other public `:8006` traffic (both IPv4 & IPv6).
- **SSH (`:22`)**: Allowlist admin IPs, migrate to SSH key auth, and disable password auth.
- **Unused host ports (`:111` rpcbind, `:3128` spiceproxy)**: Block public ingress unless NFS/SPICE is explicitly required.

### Option B: Tactical Independent `nftables` Blocklist + `fe80::` Guard
Create `/etc/pve-scan-block.nft` (host `INPUT` only, zero impact on VM `FORWARD` traffic):

```nft
table inet pve_scan_block
delete table inet pve_scan_block

table inet pve_scan_block {
    set allow_v4 {
        type ipv4_addr
        elements = {
            <PANEL_IP_1>,
            <PANEL_IP_2>,
            <ADMIN_IP>,
        }
    }

    set blocked_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = {
            <ATTACKER_IP_OR_CIDR>,
        }
    }

    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        ip saddr @allow_v4 accept
        ip saddr @blocked_v4 counter drop
        ip6 saddr fe80::/10 tcp dport { 22, 111, 3128, 8006 } counter drop
    }
}
```

Validate with `nft -c -f /etc/pve-scan-block.nft`, apply atomically with `nft -f /etc/pve-scan-block.nft`, and persist with a standalone oneshot systemd unit (`pve-scan-block.service`) instead of enabling Debian's `nftables.service`.
