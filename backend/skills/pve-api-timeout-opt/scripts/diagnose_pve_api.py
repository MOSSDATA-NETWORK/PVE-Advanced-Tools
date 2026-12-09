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
    print(f"  VM configs: {len(confs)} | Running (.pid): {len(pids)} | /proc/net/dev lines: {netdev_lines}")
    print(f"  VMs with explicit balloon > 0: {len(balloon_vms)} (AutoBalloon safe if 0)")
    if len(pids) >= 850:
        print(f"  [!] FD_SETSIZE CLIFF ALERT: {len(pids)} running VMs approaches POSIX select() 1024 FD limit if QMP is unbatched!")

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
    sample_vmid = ""
    for pf in sorted(pids):
        m = re.search(r"/(\d+)\.pid$", pf)
        if m:
            sample_vmid = m.group(1)
            break
    perl_code = r'''
use strict; use warnings;
use Time::HiRes qw(gettimeofday tv_interval);
use PVE::Cluster;
use PVE::QemuServer;
use PVE::ProcFSTools;

PVE::Cluster::cfs_update();
my $t0 = [gettimeofday];
my $vz = PVE::QemuServer::vzlist();
printf "  vzlist()            : %.1f ms (count=%d)\n", tv_interval($t0)*1000, scalar(keys %$vz);

$t0 = [gettimeofday];
my $nd = PVE::ProcFSTools::read_proc_net_dev();
printf "  read_proc_net_dev() : %.1f ms (devs=%d)\n", tv_interval($t0)*1000, scalar(keys %$nd);

my $vmid = $ARGV[0];
if ($vmid) {
    my @times;
    my $qmp_ok = 0;
    for (1..5) {
        $t0 = [gettimeofday];
        my $r = PVE::QemuServer::vmstatus($vmid, 1);
        push @times, tv_interval($t0)*1000;
        $qmp_ok++ if $r->{$vmid} && defined($r->{$vmid}->{qmpstatus});
    }
    @times = sort { $a <=> $b } @times;
    printf "  vmstatus(%s, 1) x5 : min=%.1fms med=%.1fms max=%.1fms (qmp_ok=%d/5)\n",
        $vmid, $times[0], $times[2], $times[-1], $qmp_ok;
}

my $warns = 0;
local $SIG{__WARN__} = sub { $warns++ if $_[0] =~ /closing with write buffer/; };
$t0 = [gettimeofday];
my $all = PVE::QemuServer::vmstatus(undef, 1);
my $dt = tv_interval($t0);
my ($running, $qmp_ok) = (0, 0);
for my $id (keys %$all) {
    if ($all->{$id}->{pid}) {
        $running++;
        $qmp_ok++ if defined($all->{$id}->{qmpstatus});
    }
}
printf "  vmstatus(ALL, 1)    : %.3f s (running=%d, qmp_ok=%d/%d, write_buf_warns=%d)\n",
    $dt, $running, $qmp_ok, $running, $warns;
'''
    pout, perr, prc = run(["perl", "-e", perl_code, sample_vmid], timeout=45)
    print(pout or f"  [err rc={prc}] {perr}")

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


if __name__ == "__main__":
    main()
