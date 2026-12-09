#!/usr/bin/env bash
# Safe, idempotent, backup-first optimizer for high-density Proxmox VE 9 API timeouts.
#
# Usage (run on target PVE 9 host as root):
#   bash apply_pve_api_opt.sh --dry-run
#   bash apply_pve_api_opt.sh --apply [--with-volatile-journal] [--fix-dirty-sysctl]
set -euo pipefail

MODE="dry-run"
WITH_VOLATILE_JOURNAL=0
FIX_DIRTY_SYSCTL=0

for arg in "$@"; do
    case "$arg" in
        --dry-run) MODE="dry-run" ;;
        --apply) MODE="apply" ;;
        --with-volatile-journal) WITH_VOLATILE_JOURNAL=1 ;;
        --fix-dirty-sysctl) FIX_DIRTY_SYSCTL=1 ;;
        -h|--help)
            echo "Usage: $0 [--dry-run | --apply] [--with-volatile-journal] [--fix-dirty-sysctl]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

HOST=$(hostname)
DATE_TAG=$(date +%Y%m%d)
BACKUP_DIR="/root/pve-opt-backups/${DATE_TAG}"
TARGET="/usr/share/perl5/PVE/QemuServer.pm"

echo "=== PVE 9 High-Density API Optimizer ($HOST, mode=$MODE) ==="

# 1. Verify sysfs vs /proc/net/dev parity on one active VM tap device
python3 - << 'PY'
import glob, re, sys
taps = sorted(glob.glob("/sys/class/net/tap*i*"))
if not taps:
    print("[INFO] No running tap*i* interfaces found; skipping sysfs parity check.")
    sys.exit(0)
sample = taps[0]
dev = sample.rsplit("/", 1)[-1]
with open(f"{sample}/statistics/rx_bytes") as f: s_rx = int(f.read().strip())
with open(f"{sample}/statistics/tx_bytes") as f: s_tx = int(f.read().strip())
p_rx = p_tx = None
with open("/proc/net/dev") as f:
    for line in f:
        if f"{dev}:" in line:
            cols = line.split(":", 1)[1].split()
            p_rx, p_tx = int(cols[0]), int(cols[8])
            break
if p_rx is None:
    print(f"[WARN] Could not locate {dev} in /proc/net/dev")
    sys.exit(1)
print(f"[CHECK] sysfs parity on {dev}: sysfs=({s_rx},{s_tx}) vs proc=({p_rx},{p_tx}) diff=({abs(s_rx-p_rx)},{abs(s_tx-p_tx)})")
PY

# 2. Check AutoBalloon safety
BALLOON_CNT=$(grep -l '^balloon:' /etc/pve/qemu-server/*.conf 2>/dev/null | xargs -r grep -E '^balloon:\s*[1-9]' 2>/dev/null | wc -l || true)
echo "[CHECK] VMs with explicit balloon > 0: ${BALLOON_CNT}"

# 3. Prepare patched QemuServer.pm in temp file and validate syntax with perl -c
TMP_FILE=$(mktemp /tmp/QemuServer.pm.XXXXXX)
trap 'rm -f "$TMP_FILE"' EXIT

python3 - "$TARGET" "$TMP_FILE" << 'PY'
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
with open(src_path, "r") as f:
    text = f.read()

if "$qmp_batch_size" in text and "/sys/class/net/tap${opt_vmid}i*" in text:
    print("[INFO] QemuServer.pm is already patched (idempotent skip).")
    with open(dst_path, "w") as f:
        f.write(text)
    sys.exit(0)

# Hunk 1: Single-VM fast path for vzlist()
hunk1_old = """    my $storecfg = PVE::Storage::config();

    my $list = vzlist();
    my $defaults = load_defaults();"""

hunk1_new = """    my $storecfg = PVE::Storage::config();

    my $list;
    if ($opt_vmid) {
        $list = {};
        my $cfglist = config_list();
        if (defined($cfglist->{$opt_vmid})) {
            $list->{$opt_vmid} = $cfglist->{$opt_vmid};
            if (my $pid = check_running($opt_vmid, 1)) {
                $list->{$opt_vmid}->{pid} = $pid;
            }
        }
    } else {
        $list = vzlist();
    }
    my $defaults = load_defaults();"""

# Hunk 2: Single-VM sysfs fast path for read_proc_net_dev()
hunk2_old = """    my $netdev = PVE::ProcFSTools::read_proc_net_dev();
    foreach my $dev (keys %$netdev) {
        next if $dev !~ m/^tap([1-9]\\d*)i/;
        my $vmid = $1;
        my $d = $res->{$vmid};
        next if !$d;

        $d->{netout} += $netdev->{$dev}->{receive};
        $d->{netin} += $netdev->{$dev}->{transmit};

        if ($full) {
            $d->{nics}->{$dev}->{netout} = int($netdev->{$dev}->{receive});
            $d->{nics}->{$dev}->{netin} = int($netdev->{$dev}->{transmit});
        }

    }"""

hunk2_new = """    if ($opt_vmid) {
        if (my $d = $res->{$opt_vmid}) {
            for my $path (glob("/sys/class/net/tap${opt_vmid}i*")) {
                my ($dev) = ($path =~ m|/([^/]+)$|);
                next if !$dev || $dev !~ m/^tap([1-9]\\d*)i/;
                my $rx = PVE::Tools::file_read_firstline("$path/statistics/rx_bytes");
                my $tx = PVE::Tools::file_read_firstline("$path/statistics/tx_bytes");
                next if !defined($rx) || !defined($tx);

                $d->{netout} += int($rx);
                $d->{netin} += int($tx);

                if ($full) {
                    $d->{nics}->{$dev}->{netout} = int($rx);
                    $d->{nics}->{$dev}->{netin} = int($tx);
                }
            }
        }
    } else {
        my $netdev = PVE::ProcFSTools::read_proc_net_dev();
        foreach my $dev (keys %$netdev) {
            next if $dev !~ m/^tap([1-9]\\d*)i/;
            my $vmid = $1;
            my $d = $res->{$vmid};
            next if !$d;

            $d->{netout} += $netdev->{$dev}->{receive};
            $d->{netin} += $netdev->{$dev}->{transmit};

            if ($full) {
                $d->{nics}->{$dev}->{netout} = int($netdev->{$dev}->{receive});
                $d->{nics}->{$dev}->{netin} = int($netdev->{$dev}->{transmit});
            }
        }
    }"""

# Hunk 3: Chunked QMP queue_execute (batch=40)
hunk3_old = """    foreach my $vmid (keys %$list) {
        next if $opt_vmid && ($vmid ne $opt_vmid);
        next if !$res->{$vmid}->{pid}; # not running
        $qmpclient->queue_cmd(vm_qmp_peer($vmid), $statuscb, 'query-status');
    }

    $qmpclient->queue_execute(undef, 2);"""

hunk3_new = """    my @qmp_vmids;
    foreach my $vmid (keys %$list) {
        next if $opt_vmid && ($vmid ne $opt_vmid);
        next if !$res->{$vmid}->{pid}; # not running
        push @qmp_vmids, $vmid;
    }

    my $qmp_batch_size = 40;
    for (my $i = 0; $i < scalar(@qmp_vmids); $i += $qmp_batch_size) {
        my $end = $i + $qmp_batch_size - 1;
        $end = $#qmp_vmids if $end > $#qmp_vmids;
        for my $vmid (@qmp_vmids[$i .. $end]) {
            $qmpclient->queue_cmd(vm_qmp_peer($vmid), $statuscb, 'query-status');
        }
        $qmpclient->queue_execute(undef, 2);
    }"""

for idx, (old, new) in enumerate([(hunk1_old, hunk1_new), (hunk2_old, hunk2_new), (hunk3_old, hunk3_new)], 1):
    cnt = text.count(old)
    if cnt != 1:
        print(f"[ERROR] Hunk {idx} matched {cnt} times (expected 1). Aborting without changes!", file=sys.stderr)
        sys.exit(1)
    text = text.replace(old, new, 1)

with open(dst_path, "w") as f:
    f.write(text)
print("[CHECK] All 3 QemuServer.pm hunks matched cleanly.")
PY

if ! perl -c "$TMP_FILE" 2>&1 | grep -v "Subroutine .* redefined"; then
    echo "[ERROR] perl -c syntax check FAILED on candidate QemuServer.pm!" >&2
    exit 1
fi
perl -c "$TMP_FILE" >/dev/null 2>&1
echo "[CHECK] perl -c syntax check PASSED on candidate QemuServer.pm."

if [ "$MODE" = "dry-run" ]; then
    echo "[DRY-RUN] Preview diff:"
    diff -u "$TARGET" "$TMP_FILE" || true
    echo "[DRY-RUN] Complete. Re-run with --apply to commit changes."
    exit 0
fi

# 4. Apply with full backup
mkdir -p "$BACKUP_DIR"
if [ ! -f "${BACKUP_DIR}/QemuServer.pm.orig" ]; then
    cp -a "$TARGET" "${BACKUP_DIR}/QemuServer.pm.orig"
fi

if ! cmp -s "$TARGET" "$TMP_FILE"; then
    cp "$TMP_FILE" "$TARGET"
    if ! perl -c "$TARGET"; then
        echo "[ERROR] perl -c failed after write! Rolling back immediately..." >&2
        cp -a "${BACKUP_DIR}/QemuServer.pm.orig" "$TARGET"
        exit 1
    fi
    diff -u "${BACKUP_DIR}/QemuServer.pm.orig" "$TARGET" > "${BACKUP_DIR}/QemuServer.pm.patch" || true
    echo "[APPLIED] Patched $TARGET and saved diff to ${BACKUP_DIR}/QemuServer.pm.patch"
else
    echo "[APPLIED] $TARGET already up to date."
fi

# 5. Optional: volatile journald
if [ "$WITH_VOLATILE_JOURNAL" -eq 1 ]; then
    mkdir -p /etc/systemd/journald.conf.d
    cat << 'EOF' > /etc/systemd/journald.conf.d/99-volatile.conf
[Journal]
Storage=volatile
RuntimeMaxUse=200M
EOF
    systemctl restart systemd-journald
    echo "[APPLIED] Enabled RAM-backed journald (/etc/systemd/journald.conf.d/99-volatile.conf)."
fi

# 6. Optional: fix tiny vm.dirty_bytes in /etc/sysctl.conf
if [ "$FIX_DIRTY_SYSCTL" -eq 1 ] && [ -f /etc/sysctl.conf ]; then
    if [ ! -f "${BACKUP_DIR}/sysctl.conf.orig" ]; then
        cp -a /etc/sysctl.conf "${BACKUP_DIR}/sysctl.conf.orig"
    fi
    python3 - << 'PY'
with open("/etc/sysctl.conf", "r") as f:
    lines = f.readlines()
out = []
for l in lines:
    s = l.strip()
    if s and not s.startswith("#") and any(s.startswith(k) for k in ("vm.dirty_bytes", "vm.dirty_background_bytes", "vm.dirty_ratio", "vm.dirty_background_ratio")):
        out.append("# [pve-api-opt replaced] " + l)
    else:
        out.append(l)
out.append("\n# [pve-api-opt] Safe dirty-page caps for high-RAM PVE node\n")
out.append("vm.dirty_background_bytes = 268435456\n")
out.append("vm.dirty_bytes = 1073741824\n")
with open("/etc/sysctl.conf", "w") as f:
    f.writelines(out)
PY
    sysctl -w vm.dirty_background_bytes=268435456 vm.dirty_bytes=1073741824
    echo "[APPLIED] Updated /etc/sysctl.conf dirty_background_bytes=256MiB, dirty_bytes=1GiB."
fi

# 7. Write README.txt for rollback & apt-upgrade maintenance
cat << EOF > "${BACKUP_DIR}/README.txt"
PVE 9 API Performance Optimization Backup & Rollback (${HOST}, ${DATE_TAG})
==========================================================================
1. /usr/share/perl5/PVE/QemuServer.pm:
   - Single-VM fast path in vmstatus(\$opt_vmid, \$full) (skip vzlist + /proc/net/dev)
   - Chunked QMP queue_execute (batch=40) in vmstatus(undef, 1) (eliminates 1024 FD_SETSIZE cliff)

   Rollback:
     cp ${BACKUP_DIR}/QemuServer.pm.orig /usr/share/perl5/PVE/QemuServer.pm
     systemctl restart pvestatd && systemctl reload pvedaemon

   Re-apply after 'apt upgrade qemu-server':
     patch -p0 /usr/share/perl5/PVE/QemuServer.pm < ${BACKUP_DIR}/QemuServer.pm.patch
     perl -c /usr/share/perl5/PVE/QemuServer.pm && systemctl restart pvestatd && systemctl reload pvedaemon

2. /etc/systemd/journald.conf.d/99-volatile.conf (if enabled):
   Rollback:
     rm -f /etc/systemd/journald.conf.d/99-volatile.conf && systemctl restart systemd-journald

3. /etc/sysctl.conf (if modified):
   Rollback:
     cp ${BACKUP_DIR}/sysctl.conf.orig /etc/sysctl.conf && sysctl --system
EOF

# 8. Restart pvestatd & gracefully reload pvedaemon
systemctl restart pvestatd
systemctl reload pvedaemon
echo "[WAIT] Sleeping 5s for pvedaemon workers to finish graceful reload..."
sleep 5

# 9. Post-apply verification
echo "=== POST-APPLY VERIFICATION ==="
for svc in systemd-journald pvestatd pvedaemon pveproxy; do
    echo "  $svc: $(systemctl is-active "$svc")"
done
PVESTATD_PID=$(pgrep -xo pvestatd || true)
if [ -n "$PVESTATD_PID" ]; then
    echo "  pvestatd pid=$PVESTATD_PID open_fds=$(ls "/proc/${PVESTATD_PID}/fd" | wc -l)"
fi

SAMPLE_VMID=$(ls /run/qemu-server/*.pid 2>/dev/null | head -n1 | grep -oE '[0-9]+' || true)
perl -e '
use strict; use warnings;
use Time::HiRes qw(gettimeofday tv_interval);
use PVE::Cluster;
use PVE::QemuServer;

PVE::Cluster::cfs_update();
my $vmid = $ARGV[0];
if ($vmid) {
    my @t; my $ok = 0;
    for (1..5) {
        my $t0 = [gettimeofday];
        my $r = PVE::QemuServer::vmstatus($vmid, 1);
        push @t, tv_interval($t0)*1000;
        $ok++ if $r->{$vmid} && defined($r->{$vmid}->{qmpstatus});
    }
    @t = sort { $a <=> $b } @t;
    printf "  [AFTER] vmstatus(%s, 1) x5 : min=%.1fms med=%.1fms max=%.1fms (qmp_ok=%d/5)\n", $vmid, $t[0], $t[2], $t[-1], $ok;
}
my $warns = 0;
local $SIG{__WARN__} = sub { $warns++ if $_[0] =~ /closing with write buffer/; };
my $t0 = [gettimeofday];
my $all = PVE::QemuServer::vmstatus(undef, 1);
my $dt = tv_interval($t0);
my ($run, $ok) = (0, 0);
for my $id (keys %$all) {
    if ($all->{$id}->{pid}) { $run++; $ok++ if defined($all->{$id}->{qmpstatus}); }
}
printf "  [AFTER] vmstatus(ALL, 1)    : %.3f s (running=%d, qmp_ok=%d/%d, write_buf_warns=%d)\n", $dt, $run, $ok, $run, $warns;
' "$SAMPLE_VMID"
