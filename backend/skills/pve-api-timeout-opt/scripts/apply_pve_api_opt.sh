#!/usr/bin/env bash
# Safe, idempotent, backup-first optimizer for high-density Proxmox VE 9 API timeouts.
#
# Usage (run on target PVE 9 host as root):
#   bash apply_pve_api_opt.sh --dry-run
#   bash apply_pve_api_opt.sh --apply [--with-volatile-journal] [--fix-dirty-sysctl]
#   bash apply_pve_api_opt.sh --verify-only
set -euo pipefail

MODE="dry-run"
WITH_VOLATILE_JOURNAL=0
FIX_DIRTY_SYSCTL=0

for arg in "$@"; do
    case "$arg" in
        --dry-run) MODE="dry-run" ;;
        --apply) MODE="apply" ;;
        --verify-only) MODE="verify-only" ;;
        --with-volatile-journal) WITH_VOLATILE_JOURNAL=1 ;;
        --fix-dirty-sysctl) FIX_DIRTY_SYSCTL=1 ;;
        -h|--help)
            echo "Usage: $0 [--dry-run | --apply | --verify-only] [--with-volatile-journal] [--fix-dirty-sysctl]"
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

perl_syntax_check() {
    local file=$1 log
    log=$(mktemp /tmp/pve-perl-c.XXXXXX)
    if perl -c "$file" >"$log" 2>&1; then
        grep -Ev 'Subroutine .* redefined| syntax OK$' "$log" || true
        rm -f "$log"
        return 0
    fi
    grep -v 'Subroutine .* redefined' "$log" >&2 || true
    rm -f "$log"
    return 1
}

if [ "$MODE" != "verify-only" ]; then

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

if ! perl_syntax_check "$TMP_FILE"; then
    echo "[ERROR] perl -c syntax check FAILED on candidate QemuServer.pm!" >&2
    exit 1
fi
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
    if ! perl_syntax_check "$TARGET"; then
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

   Verify without patching or restarting services:
     bash apply_pve_api_opt.sh --verify-only
   Exit 10 means inconclusive lifecycle/journal data, a changed running-VM set, or no stable sample; inspect reasons and rerun in a quiet window.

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

fi

# 9. Post-apply or standalone verification
echo "=== PVE API VERIFICATION ==="
for svc in systemd-journald pvestatd pvedaemon pveproxy; do
    echo "  $svc: $(systemctl is-active "$svc")"
done
PVESTATD_PID=$(pgrep -xo pvestatd || true)
if [ -n "$PVESTATD_PID" ]; then
    echo "  pvestatd pid=$PVESTATD_PID open_fds=$(ls "/proc/${PVESTATD_PID}/fd" | wc -l)"
    echo "  write_buf_warns_last_1m=$(journalctl -u pvestatd --since '-1 min' --no-pager -o cat | grep -c 'closing with write buffer' || true)"
    echo "  write_buf_warns_last_5m=$(journalctl -u pvestatd --since '-5 min' --no-pager -o cat | grep -c 'closing with write buffer' || true)"
    echo "  write_buf_warns_since_restart=$(journalctl _PID="$PVESTATD_PID" --no-pager -o cat | grep -c 'closing with write buffer' || true)"
fi

set +e
perl - <<'PL'
use strict;
use warnings;
use Time::HiRes qw(gettimeofday tv_interval);
use JSON::PP qw(decode_json);
use PVE::Cluster;
use PVE::INotify;
use PVE::QemuServer;
use PVE::QMPClient;

PVE::Cluster::cfs_update();
my $node = PVE::INotify::nodename();
my $task_json = qx{pvesh get /nodes/$node/tasks --limit 200 --output-format json 2>/dev/null};
my $tasks = eval { decode_json($task_json) };
my ($lifecycle_known, %lifecycle, $lifecycle_total) = (0);
if (ref($tasks) eq 'ARRAY') {
    $lifecycle_known = 1;
    my $now = time();
    for my $task (@$tasks) {
        my $type = $task->{type} // '';
        next if $type !~ /^(qmstart|qmreboot|qmstop)$/;
        next if $task->{endtime} && $task->{endtime} < $now - 300;
        $lifecycle{$type}++;
        $lifecycle_total++;
    }
    print '  lifecycle_tasks=' . (%lifecycle
        ? join(',', map { "$_:$lifecycle{$_}" } sort keys %lifecycle)
        : 'none') . " (active_or_last_5m)\n";
} else {
    print "  lifecycle_tasks=unavailable\n";
}

my @inactive_services;
for my $svc (qw(pvestatd pvedaemon pveproxy systemd-journald)) {
    system("systemctl is-active --quiet $svc");
    push @inactive_services, $svc if $? != 0;
}
print '  service_inactive=' . (@inactive_services ? join(',', @inactive_services) : 'none') . "\n";
my $recent_journal = qx{journalctl -u pvestatd --since '-5 min' --no-pager -o cat 2>/dev/null};
my $journal_rc = $? >> 8;
my $journal_unavailable = $journal_rc != 0;
my $recent_warns = () = $recent_journal =~ /closing with write buffer/g;
print '  recent_write_buffer_warnings_5m=' . ($journal_unavailable ? 'unavailable' : $recent_warns) . "\n";

my $vz = PVE::QemuServer::vzlist();
sub running_ids {
    my ($list) = @_;
    return join(',', sort { $a <=> $b } grep { $list->{$_}->{pid} } keys %$list);
}
my $before_ids = running_ids($vz);
my ($vmid, $sample_age);
for my $id (sort { $a <=> $b } keys %$vz) {
    next if !$vz->{$id}->{pid};
    my $age = qx{ps -p $vz->{$id}->{pid} -o etimes= 2>/dev/null};
    chomp($age);
    $age =~ s/\s+//g;
    next if $age !~ /^\d+$/ || $age < 300;
    ($vmid, $sample_age) = ($id, $age);
    last;
}
if ($vmid) {
    printf "  sample_vmid=%d process_age=%ds\n", $vmid, $sample_age;
} else {
    print "  sample_vmid=none (no VM with a live process older than 300s)\n";
}

sub has_core_qmp {
    my ($d) = @_;
    return $d
        && defined($d->{'running-machine'})
        && defined($d->{'running-qemu'})
        && defined($d->{'proxmox-support'});
}

my %qmp_errors;
my $original_queue_execute = \&PVE::QMPClient::queue_execute;
{
    no warnings 'redefine';
    *PVE::QMPClient::queue_execute = sub {
        my ($self, @args) = @_;
        my $saved = $self->{queue_info};
        my @ret = $original_queue_execute->($self, @args);
        for my $queue (values %$saved) {
            next if !defined($queue->{error});
            my $error = $queue->{error};
            my $kind = $error =~ /No balloon device has been activated/ ? 'balloon_unavailable'
                : $error =~ /timeout/i ? 'timeout'
                : $error =~ /Connection refused/i ? 'connection_refused'
                : 'other';
            $qmp_errors{$kind}++;
        }
        return @ret;
    };
}

my $warns = 0;
local $SIG{__WARN__} = sub { $warns++ if $_[0] =~ /closing with write buffer/; };
my $single_ok = 0;
my @times;
if ($vmid) {
    for (1..5) {
        my $t0 = [gettimeofday];
        my $r = PVE::QemuServer::vmstatus($vmid, 1);
        push @times, tv_interval($t0) * 1000;
        $single_ok++ if has_core_qmp($r->{$vmid});
    }
    @times = sort { $a <=> $b } @times;
    printf "  single_vmstatus_ms_min_med_max=%.1f/%.1f/%.1f full_qmp_ok=%d/5\n",
        $times[0], $times[2], $times[-1], $single_ok;
} else {
    print "  single_vmstatus=SKIP\n";
}

my $t0 = [gettimeofday];
my $all = PVE::QemuServer::vmstatus(undef, 1);
my $dt = tv_interval($t0);
my ($run, $core_ok, $blockstat_ok, $balloon_ok) = (0, 0, 0, 0);
for my $id (keys %$all) {
    next if !$all->{$id}->{pid};
    $run++;
    $core_ok++ if has_core_qmp($all->{$id});
    $blockstat_ok++ if defined($all->{$id}->{blockstat});
    $balloon_ok++ if defined($all->{$id}->{ballooninfo});
}
printf "  vmstatus_all=%.3fs running=%d core_qmp_ok=%d/%d blockstat=%d/%d ballooninfo=%d/%d write_buf_warns=%d\n",
    $dt, $run, $core_ok, $run, $blockstat_ok, $run, $balloon_ok, $run, $warns;
my $after_vz = PVE::QemuServer::vzlist();
my $running_set_changed = $before_ids ne running_ids($after_vz);
print '  running_set=' . ($running_set_changed ? 'changed' : 'stable') . "\n";
print '  qmp_errors=' . (%qmp_errors
    ? join(',', map { "$_:$qmp_errors{$_}" } sort keys %qmp_errors)
    : 'none') . "\n";

my $command_errors = ($qmp_errors{timeout} // 0)
    + ($qmp_errors{connection_refused} // 0) + ($qmp_errors{other} // 0);
my @reasons;
push @reasons, 'core_qmp_incomplete' if $core_ok != $run;
push @reasons, 'single_qmp_incomplete' if $vmid && $single_ok < 5;
push @reasons, 'qmp_command_errors' if $command_errors;
push @reasons, 'write_buffer_warnings' if $warns;
push @reasons, 'recent_write_buffer_warnings' if $recent_warns;
push @reasons, 'journal_unavailable' if $journal_unavailable;
push @reasons, 'service_inactive' if @inactive_services;
push @reasons, 'single_latency_high' if $vmid && $times[2] > 50;
push @reasons, 'full_latency_high' if $dt > 10;
push @reasons, 'running_set_changed' if $running_set_changed;
push @reasons, 'no_stable_sample' if !$vmid;
if (@reasons) {
    my $hard_failure = @inactive_services || $warns || $recent_warns || ($qmp_errors{other} // 0);
    my $transition_issue = $core_ok != $run || ($vmid && $single_ok < 5)
        || ($qmp_errors{timeout} // 0) || ($qmp_errors{connection_refused} // 0)
        || ($vmid && $times[2] > 50) || $dt > 10;
    my $inconclusive = !$hard_failure && ($journal_unavailable || !$vmid || $running_set_changed
        || (!$lifecycle_known && @reasons) || ($lifecycle_total && $transition_issue));
    my $result = $inconclusive ? 'INCONCLUSIVE' : 'FAIL';
    printf "  result=%s reasons=%s\n", $result, join(',', @reasons);
    exit($inconclusive ? 10 : 1);
}
print "  result=PASS scope=qmp_health\n";
PL
VERIFY_RC=$?
set -e
case "$VERIFY_RC" in
    0) echo "[VERIFY] QMP health checks passed; complete the external API and FD checks in the runbook." ;;
    10) echo "[VERIFY] Inconclusive; inspect reasons and rerun --verify-only with a stable VM set in a quiet window." ;;
    *) VERIFY_RC=1; echo "[VERIFY] Verification failed; inspect the QMP errors above." >&2 ;;
esac
exit "$VERIFY_RC"
