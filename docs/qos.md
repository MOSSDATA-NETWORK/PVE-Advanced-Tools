# QoS

The panel manages host installations and resource rules. The node checks in over GET and keeps VM usage and credit balances local. The separate Linux executable `pve-native-qos` measures and limits resources on one Proxmox VE host. It reads Linux counters and QEMU statistics directly and uses the local Proxmox HTTPS API for configuration changes.

## Rules

| Resource | Base rate and usage | Sustained-use threshold | Normal → stages 1, 2, 3 |
| --- | --- | --- | --- |
| Network | Separate balance for each managed `net0` or `net2`. Count the busier direction relative to that interface’s configured Mbps. | 4% | 100% → **40%, 10%, 2.5%**.  |
| CPU | Busy virtual CPU time divided by the configured number of cores. | 20% | 100% → **80%, 40%, 20%** |
| Disk | The largest fraction of the four configured limits for read/write IOPS and read/write MiB/s. | 10% | 100% → **40%, 20%, 10%** |

Each balance starts at 100 points, earns 100 points per day and can fall to −20. Network is sampled every second, CPU and disk every ten seconds. Sustained use is the 20th percentile of the last ten minutes, recalculated every 30 seconds. Sustained usage above the threshold costs four times its ordinary price for the excess portion. One second at the configured network rate costs 1/36 of a point before that surcharge. Network earns no refill while pushing at least 80% of a reduced cap.

Stages increase at **0, −10 and −20** points. Recovery happens in the opposite direction at **−17, −7 and +3**. Restarting the node service resets balances. Under **QoS → 资源规则**, a super administrator sets thresholds and three stage percentages for the global rule or a complete rule for one PVE host.

Recovery is not immediate. The sustained window must age out for ten minutes, and network refill pauses while usage is at least 80% of a reduced cap. Below that level, refilling 100 points per day takes about 43 minutes for each three-point hysteresis interval and about 5.5 hours from −20 to +3. CPU and disk use zero measured usage after a gap longer than 60 seconds. When a stage persists, compare current usage with the reduced cap before treating it as a scoring error.

Set each VM’s allocations on the inventory website. It supplies a base rate in Mbit/s for each managed `net0` or `net2`, a CPU core count and four disk allocations (read/write IOPS and read/write MiB/s). A zero rate skips that interface. An absent CPU allocation or incomplete disk allocation leaves that resource unmanaged for that VM. Two VMs on the same host with 200 and 50 Mbit/s on `net0` receive targets of 80 and 20 Mbit/s when each enters the 40% stage.

For CPU and disk, the node uses the website allocation to measure sustained use and calculate a reduced-stage target. On disk it preserves the device’s configured burst limits and any tighter administrator-set limits. Returning to the normal stage restores the settings that QoS changed.

## Connect a node

1. In **QoS → 节点接入**, choose **选择安装节点** and select the PVE hosts to manage. Each host needs saved SSH credentials and a confirmed SSH host key. The installer supports Linux x86-64 Proxmox hosts with Python 3, systemd, and root or noninteractive sudo access.
2. Review the selected hosts and enter the panel origin that each host can reach. Use HTTPS, or loopback HTTP for a panel on the same host. An optional local Proxmox API credential belongs to that host alone. Leaving it blank preserves its existing credential.
3. Submit the installation. Each host gets its own signed job. The panel validates the bundled executable, transfers it over pinned SSH and enables the host when the installer confirms the service is running. Follow each job separately and retry a failed host from the selection screen.
4. Choose the VM-list source. The built-in `/api/v1/native-qos/inventory` endpoint returns a complete v2 snapshot from `qos_policies`, including CPU and disk allocations, and authenticates with the global inventory Bearer token. A super administrator can import current PVE allocations through `POST /api/qos/policies/import`; unchanged records keep their service IDs, while missing records are removed atomically. An external inventory URL remains supported, with its optional Bearer token. An enabled host with an empty URL has no list to fetch and applies no limits. The panel origin used for check-in is a separate address.
The built-in import accepts the following payload. Unknown fields are rejected, and an empty `policies` array clears all policies for that host:

```json
{
  "host_id": 7,
  "policies": [{
    "vmid": "200",
    "origin": "domestic",
    "initial_mbps": 1000,
    "enabled": true,
    "cpu_cores": 4,
    "mbps_rd": 100,
    "mbps_wr": 80,
    "iops_rd": 2000,
    "iops_wr": 1000
  }]
}
```

5. Hosts inherit the global resource rule. Save a machine rule to replace that host’s thresholds and stage percentages. Restoring inheritance picks up current and future global changes. VM membership and allocations always follow the website’s snapshot for that host.

The node checks in approximately every 30 seconds. Clearing the list URL releases limits owned by QoS during reconciliation. A competing limiter or unavailable local Proxmox access is shown as an operational condition. Saving rules or opening the panel never queues an installation.

On upgrade, the panel removes its former VM plans table. Export any VM IDs needed for the website, or keep a database backup before upgrading. Hosts that used the panel-provided list can use the built-in inventory endpoint or an external URL. Publish a complete v2 response with allocations and update the node executable on the selected hosts. An older cache containing only VM IDs cannot supply allocations. The updated node waits for a valid inventory response before using those VMs. Previously saved host-wide base rates have no effect.

The service reads `/etc/pve-native-qos/node.json` and, by default, `/etc/pve-native-qos/pve.token`. The Proxmox token needs access to read the node and its managed VMs and to change their relevant network, CPU and disk configuration. The service connects to loopback port 8006 using the node name and `/etc/pve/pve-root-ca.pem` to verify TLS. Configuration keys `pve_node`, `pve_ca`, `pve_token_file` and `panel_ca` support custom installations. Follow the service log on that host for local diagnostics.

## Start, stop or uninstall

Each installed host has three independent resource switches for network, CPU and disk. Super administrators can change one while the service is running or save the choice while it is stopped. At its next successful check-in the node applies the selection to the VMs on its website list. Turning one resource off restores the limits QoS owns for that resource and keeps the other two under their current settings. New installations start with all three switches on. The upgrade carries forward the previous effective CPU and disk switches for existing nodes.

Super administrators can use the service switch on each installed host in **QoS → 节点接入**. Turning it off first restores each QoS-owned network, CPU and disk setting to its previous value, including unlimited where no limit existed. The host then stops the service and disables it at boot. Turning the switch on starts it again and enables it at boot.

Choose **卸载 QoS** and confirm the named host to run the same restoration before removing the executable and systemd unit. The panel revokes the node pairing token and retains its machine rule, resource selections and job history. The host retains its private configuration and restoration records.

The job link shows the current step. If restoration cannot be verified, the job stops before shutdown or removal. Correct the reported issue and retry from that host. If the installed node program predates verified restoration, use **更新节点程序** on its row, then retry. Enforcement stays suspended during that update.

## Building the panel and service

Release panels carry the matching node executable, including the panel binary used in the container image. For a local source build, run `cargo build --release --locked --manifest-path backend/Cargo.toml --bins` and keep both executables together. The installer reads the bundled or sibling executable and transfers it directly to the selected host over SSH.

## Managed-VM endpoint

Website developers can find the request headers, response schema and examples in the [VM-list GET integration specification (Chinese)](qos-vm-list.zh-CN.md).

The node sends a GET with `node_ip` and `Accept: application/json`. Return HTTP 200 with `schema_version: 2`, the matching `node_ip`, and the `domestic` and `international` sources. A complete source includes `complete: true`, `counts.services` and a `services` array. Each VM record requires `service_id`, `vmid`, `report_target` and `ports`. Network rates come from `ports[].initial_mbps`, CPU capacity from `cpu.cores` and disk capacity from `disk.iops_rd`, `iops_wr`, `mbps_rd` and `mbps_wr`. The node uses `report_target` to identify an order. The website receives only GET requests.

Complete data replaces that source’s last good list and allocations. A complete empty list removes its assignments. Partial responses preserve that source’s cached list for the same endpoint and node. Domestic takes precedence for duplicate VM IDs. A change of service ID or report target resets the balances for that VM. Updating the rates alone preserves the balances of resources that remain managed.

For an external VM list, enter the website's optional Bearer token beside the URL in the global resource rules. Both settings start empty. The panel encrypts the token and shows its saved status. Changing an existing URL clears the old token unless you supply a replacement. The node picks up changes at its next successful check-in. With no panel token, it can still use a local `source_token_file` bound to the exact `source_endpoint`. The pairing token is used only for panel check-in. HTTPS is required except for loopback testing.
