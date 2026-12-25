#!/usr/bin/env python3
"""
Read-only diagnostic script for high-density Proxmox VE 9 API timeout triage.
Run on the target PVE host:
    ssh root@<PVE_HOST> 'python3 -' < scripts/diagnose_pve_api.py
"""
import collections
import glob
import os
import re
import socket
import subprocess
import sys
import time


def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1


def read_text(path):
    try:
        with open(path, "r", errors="ignore") as f:
            return f.read().strip()
    except Exception:
        return ""


def main():
    host = socket.gethostname()
    print(f"================ PVE API DIAGNOSTIC: {host} ================")
    out, _, _ = run(["date", "-Is"])
    print(f"Timestamp : {out}")
    print(f"Uptime    : {run(['uptime'])[0]}")

    # 1. Versions & CPU/RAM/PSI
    pv, _, _ = run(["pveversion", "-v"])
    pkgs = [l for l in pv.splitlines() if re.match(r"^(proxmox-ve|pve-manager|qemu-server|libpve-common-perl|pve-kernel|proxmox-kernel)", l)]
    print("\n[1. PACKAGES & RESOURCES]")
    for p in pkgs[:8]:
        print(" ", p)
    print(f"  CPUs: {os.cpu_count()} | Memory:")
    for line in run(["free", "-h"])[0].splitlines():
        print("   ", line)
    for psi in ["cpu", "io", "memory"]:
        txt = read_text(f"/proc/pressure/{psi}")
        if txt:
            print(f"  PSI {psi:6s}: " + " | ".join(txt.splitlines()))

    # 2. Storage & Mounts & Sysctl dirty settings
    print("\n[2. STORAGE, JOURNALD & SYSCTL DIRTY]")
    for line in run(["df", "-hT", "/", "/var/log", "/var/lib/rrdcached"])[0].splitlines():
        print(" ", line)
    lsblk, _, _ = run(["lsblk", "-d", "-o", "NAME,ROTA,SIZE,MODEL,TRAN"])
    print("  Disks:")
    for line in lsblk.splitlines():
        print("   ", line)
    jconf_files = sorted(glob.glob("/etc/systemd/journald.conf.d/*.conf"))
    print(f"  journald drop-ins: {jconf_files}")
    for jf in jconf_files:
        print(f"    [{jf}] {read_text(jf).replace(chr(10), ' ; ')}")
    print("  Live /proc/sys/vm/dirty_*:")
    for k in ["dirty_background_bytes", "dirty_background_ratio", "dirty_bytes", "dirty_ratio", "dirty_expire_centisecs"]:
        print(f"    vm.{k} = {read_text(f'/proc/sys/vm/{k}')}")
    sysctl_dirty = [
        l.strip()
        for l in read_text("/etc/sysctl.conf").splitlines()
        if l.strip() and not l.strip().startswith("#") and "dirty" in l
    ]
    if sysctl_dirty:
        print("  /etc/sysctl.conf dirty lines:", sysctl_dirty)
        for l in sysctl_dirty:
            m = re.search(r"vm\.dirty_bytes\s*=\s*(\d+)", l)
            if m and int(m.group(1)) > 0 and int(m.group(1)) < 268435456:
                print("  [!] WARNING: vm.dirty_bytes is < 256 MiB — severe root-disk stall risk on high-RAM hosts!")

    # 3. VM Density, AutoBalloon Safety, /proc/net/dev & QemuServer.pm Patch Status
    print("\n[3. VM DENSITY, AUTOBALLOON & PATCH STATUS]")
    confs = glob.glob("/etc/pve/qemu-server/*.conf")
    pids = glob.glob("/run/qemu-server/*.pid")
    balloon_vms = []
    for cf in confs:
        txt = read_text(cf)
        m = re.search(r"^balloon:\s*(\d+)", txt, re.M)
        if m and int(m.group(1)) > 0:
            balloon_vms.append(os.path.basename(cf))
    netdev_lines = len(read_text("/proc/net/dev").splitlines())
    print(f"  VM configs: {len(confs)} | PID files (estimate): {len(pids)} | /proc/net/dev lines: {netdev_lines}")
    print(f"  VMs with explicit balloon > 0: {len(balloon_vms)} (AutoBalloon safe if 0)")
    if len(pids) >= 850:
        print(f"  [!] FD_SETSIZE CLIFF ALERT: {len(pids)} PID files (estimate) approaches POSIX select() 1024 FD limit if QMP is unbatched!")

    qs = read_text("/usr/share/perl5/PVE/QemuServer.pm")
    has_batch = "$qmp_batch_size" in qs
    has_fast = "/sys/class/net/tap${opt_vmid}i*" in qs
    print(f"  QemuServer.pm patched: single_vm_fastpath={has_fast}, qmp_batch={has_batch}")

    # Workers check
    for svc in ["pvestatd", "pvedaemon", "pveproxy", "systemd-journald"]:
        st, _, _ = run(["systemctl", "is-active", svc])
        print(f"  service {svc:18s}: {st}")
    pvestatd_pid, _, _ = run(["pgrep", "-xo", "pvestatd"])
    if pvestatd_pid:
        try:
            fds = len(os.listdir(f"/proc/{pvestatd_pid}/fd"))
        except Exception:
            fds = -1
        print(f"  pvestatd pid={pvestatd_pid} open_fds={fds}")
    pvedaemon_workers = len(run(["pgrep", "-f", "pvedaemon worker"])[0].splitlines())
    pveproxy_workers = len(run(["pgrep", "-f", "pveproxy worker"])[0].splitlines())
    print(f"  workers: pvedaemon={pvedaemon_workers}, pveproxy={pveproxy_workers}")

    # 4. pvestatd journal warnings (last 2 hours + current PID since restart)
    print("\n[4. PVESTATD RECENT JOURNAL (2h & CURRENT PID)]")
    print("  'status update time' threshold: full update_status() cycle >5 seconds")
    jout, _, _ = run(["journalctl", "-u", "pvestatd", "--since", "2 hours ago", "--no-pager"], timeout=30)
    wb_warns = sum(1 for l in jout.splitlines() if "closing with write buffer" in l)
    slow_lines = [l for l in jout.splitlines() if "status update time" in l]
    print(f"  'closing with write buffer' warnings (2h): {wb_warns:,}")
    print(f"  'status update time' slow cycles (2h)    : {len(slow_lines):,}")
    if pvestatd_pid:
        jcur, _, _ = run(["journalctl", f"_PID={pvestatd_pid}", "--no-pager"], timeout=20)
        cur_wb = sum(1 for l in jcur.splitlines() if "closing with write buffer" in l)
        cur_slow = sum(1 for l in jcur.splitlines() if "status update time" in l)
        print(f"  current pvestatd[{pvestatd_pid}] since start : write_buf_warns={cur_wb:,}, slow_cycles={cur_slow:,}")
    if slow_lines:
        print(f"    sample: {slow_lines[-1]}")

    # 5. Direct Perl micro-benchmark of vmstatus() (no password needed!)
    print("\n[5. LIVE PERL VMSTATUS MICRO-BENCHMARK]")
    perl_code = r'''
use strict; use warnings;
use Time::HiRes qw(gettimeofday tv_interval);
use PVE::Cluster;
use PVE::QemuServer;
use PVE::ProcFSTools;
use PVE::INotify;
use PVE::QMPClient;
use JSON::PP qw(decode_json);

PVE::Cluster::cfs_update();
my $t0 = [gettimeofday];
my $vz = PVE::QemuServer::vzlist();
printf "  vzlist()            : %.1f ms (count=%d)\n", tv_interval($t0)*1000, scalar(keys %$vz);

$t0 = [gettimeofday];
my $nd = PVE::ProcFSTools::read_proc_net_dev();
printf "  read_proc_net_dev() : %.1f ms (devs=%d)\n", tv_interval($t0)*1000, scalar(keys %$nd);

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

$t0 = [gettimeofday];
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
'''
    pout, perr, prc = run(["perl", "-e", perl_code], timeout=120)
    print(pout or f"  [err rc={prc}] {perr}")
    if pout and perr:
        print(f"  [perl rc={prc}] {perr}", file=sys.stderr)

    # 6. pveproxy access.log analysis (today)
    print("\n[6. PVEPROXY ACCESS.LOG SUMMARY (CURRENT FILE)]")
    alog = "/var/log/pveproxy/access.log"
    if os.path.exists(alog):
        tot = 0
        sc_tot = 0
        sc_degraded = 0
        tkt401 = collections.Counter()
        tkt_get = collections.Counter()
        all401 = collections.Counter()
        line_re = re.compile(r'^(\S+)\s+\S+\s+(\S+)\s+\[[^\]]+\]\s+"([^"]*)"\s+(\d+)\s+(\S+)')
        with open(alog, "rt", errors="ignore") as f:
            for line in f:
                m = line_re.match(line)
                if not m:
                    continue
                tot += 1
                ip, user, req, st, sz = m.groups()
                ip = ip.replace("::ffff:", "")
                code = int(st)
                if "/status/current" in req and code == 200:
                    sc_tot += 1
                    if sz.isdigit() and int(sz) < 650:
                        sc_degraded += 1
                if code == 401:
                    all401[ip] += 1
                    if "POST /api2/" in req and "/access/ticket" in req:
                        tkt401[ip] += 1
                elif "GET /api2/" in req and "/access/ticket" in req and "password=" in req:
                    tkt_get[ip] += 1
        pct = (sc_degraded / sc_tot * 100.0) if sc_tot else 0.0
        print(f"  Total lines: {tot:,} | status/current 200: {sc_tot:,} | degraded (<650B, 3s QMP timeout): {sc_degraded:,} ({pct:.2f}%)")
        if tkt401:
            print("  Top POST /access/ticket 401 IPs:", tkt401.most_common(5))
        if tkt_get:
            print("  Top GET /access/ticket?password= scanner IPs:", tkt_get.most_common(5))
        if all401:
            print("  Top ALL 401 IPs:", all401.most_common(5))
    else:
        print("  /var/log/pveproxy/access.log not found")
    return prc if prc in (0, 10) else 1


if __name__ == "__main__":
    sys.exit(main())
