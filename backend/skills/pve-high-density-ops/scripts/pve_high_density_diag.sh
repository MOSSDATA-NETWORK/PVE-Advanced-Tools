#!/usr/bin/env bash
# =============================================================================
# High-Density Proxmox VE 9 Read-Only Full-Stack Diagnostic Script
#   - 100% read-only: never modifies configs, services, firewalls, or VM limits
#   - Writes only to tmpfs (/dev/shm/pvediag) so a stalling slow disk is never touched
#
# Subcommands:
#   static    Host static audit (versions, QemuServer.pm patch, real VM disk map via
#             /proc/<pid>/fd, disks/SMART/mount/TRIM, sysctl dirty_*, swap/KSM/THP,
#             timers/cron, recent 24h PVE tasks, storage status latency)
#   net       High-density network & security audit (NIC promiscuity & trunk/bridge
#             topology, bridge VM port flood on/off stats, 10s live softnet_stat &
#             softirq deltas, stale netdev_budget sysctls, ARP/conntrack usage,
#             residual firewall=1 count, nftables tables & exposed 111/3128 sockets)
#   pvestatd  pvestatd slow-cycle histogram + 60s non-intrusive syscall sampling
#             (no ptrace); pass QMP=1 for per-VM QMP latency grouped by real storage
#   history   RRD 24h/14d spike timeline + spike vs baseline VM write/CPU delta top-N
#             Env: SPIKE="YYYY-MM-DD HH:MM,YYYY-MM-DD HH:MM"
#                  BASE="YYYY-MM-DD HH:MM,YYYY-MM-DD HH:MM"  DIAG_TZ=UTC
#   watch     Background watcher: logs 10s timeline; auto-captures full spike context
#             when IO PSI some avg10 >= THRESH (default 25), max MAXCAP=3, DUR=10800s
#   capture   Trigger one immediate live snapshot
#
# Usage (stream over stdin from local machine, zero files written to host disk):
#   ssh root@<PVE_HOST> 'bash -s -- static'   < pve_high_density_diag.sh
#   ssh root@<PVE_HOST> 'bash -s -- net'      < pve_high_density_diag.sh
#   ssh root@<PVE_HOST> 'bash -s -- pvestatd' < pve_high_density_diag.sh
#   # For persistent watch mode (placed in tmpfs):
#   ssh root@<PVE_HOST> 'mkdir -p /dev/shm/pvediag && cat > /dev/shm/pvediag/diag.sh' < pve_high_density_diag.sh
#   ssh root@<PVE_HOST> 'nohup bash /dev/shm/pvediag/diag.sh watch > /dev/shm/pvediag/watch.log 2>&1 &'
# =============================================================================
set -u
export LC_ALL=C

OUT=${OUT:-/dev/shm/pvediag}
SLOW_PATH=${SLOW_PATH:-/var/lib/vz}
FAST_PATH=${FAST_PATH:-/mnt/pve/nvme-data}
DIAG_TZ=${DIAG_TZ:-UTC}
RRDSOCK=${RRDSOCK:-unix:/var/run/rrdcached.sock}
NODE=$(hostname)
mkdir -p "$OUT"

sec() { echo; echo "==================== $* ===================="; }
now() { date '+%F %T %Z'; }

# Auto-detect physical non-loop/non-ram block devices unless DEVS is set (space-separated)
detect_devs() {
  if [ -n "${DEVS:-}" ]; then
    echo "$DEVS"
  else
    lsblk -dn -o NAME,TYPE 2>/dev/null | awk '$2=="disk" && $1 !~ /^(loop|ram|zram|sr|fd)/ {print $1}' | tr '\n' ' '
  fi
}

# Map running VMs to real backing storage via /proc/<pid>/fd (NEVER trust /proc/<pid>/cmdline)
build_vmmap() {
  local pf vmid pid links s f c
  : > "$OUT/vmmap.txt"
  for pf in /var/run/qemu-server/*.pid; do
    [ -e "$pf" ] || continue
    vmid=$(basename "$pf" .pid); pid=$(cat "$pf" 2>/dev/null) || continue
    [ -d "/proc/$pid" ] || continue
    links=$(ls -l "/proc/$pid/fd" 2>/dev/null)
    s=0; f=0
    [ -n "$SLOW_PATH" ] && echo "$links" | grep -q " $SLOW_PATH/" && s=1
    [ -n "$FAST_PATH" ] && echo "$links" | grep -q " $FAST_PATH/" && f=1
    if [ $s = 1 ] && [ $f = 1 ]; then c=mixed
    elif [ $s = 1 ]; then c=slow
    elif [ $f = 1 ]; then c=fast
    else c=other
    fi
    echo "$vmid $pid $c" >> "$OUT/vmmap.txt"
  done
  awk '{c[$3]++} END{for(k in c) printf "  %s=%d", k, c[k]; print ""}' "$OUT/vmmap.txt"
}

disk_delta() { # $1=A $2=B $3=dt
  awk -v dt="$3" '
    FNR==NR { for(i=4;i<=NF;i++) a[$3,i]=$i; next }
    ($3 ~ /^(sd[a-z]+|nvme[0-9]+n[0-9]+|vd[a-z]+|dm-[0-9]+)$/) {
      rio=$4-a[$3,4]; rs=$6-a[$3,6]; rt=$7-a[$3,7];
      wio=$8-a[$3,8]; ws=$10-a[$3,10]; wt=$11-a[$3,11];
      busy=$13-a[$3,13];
      fio=(NF>=20)?$19-a[$3,19]:0; ft=(NF>=20)?$20-a[$3,20]:0;
      if (rio+wio+fio==0 && $12==0) next;
      printf "%-10s r/s=%.0f rMB/s=%.1f r_await=%.1fms | w/s=%.0f wMB/s=%.1f w_await=%.1fms | flush/s=%.0f flush_await=%.1fms | inflight=%d util=%.1f%%\n",
        $3, rio/dt, rs*512/dt/1048576, rio?rt/rio:0, wio/dt, ws*512/dt/1048576, wio?wt/wio:0, fio/dt, fio?ft/fio:0, $12, busy/(dt*10)
    }' "$1" "$2"
}

snap_cg() {
  local f
  for f in /sys/fs/cgroup/qemu.slice/*/io.stat /sys/fs/cgroup/system.slice/*/io.stat /sys/fs/cgroup/*/io.stat; do
    [ -s "$f" ] && sed "s|^|$f |" "$f"
  done
}

cg_delta() { # $1=A $2=B $3=dt $4=maj:min $5=label
  echo "-- Write Top 25 @ $5 ($4), MB/s & IOPS (cgroup io.stat delta) --"
  awk -v dt="$3" -v dev="$4" -v map="$OUT/vmmap.txt" '
    function kv(s,k){ return match(s, k"=[0-9]+") ? substr(s,RSTART+length(k)+1,RLENGTH-length(k)-1)+0 : 0 }
    BEGIN{ while((getline l < map)>0){ split(l,x," "); cls[x[1]]=x[3] } }
    $2!=dev { next }
    FNR==NR { wb[$1]=kv($0,"wbytes"); wi[$1]=kv($0,"wios"); rb[$1]=kv($0,"rbytes"); next }
    { d=kv($0,"wbytes")-wb[$1]; di=kv($0,"wios")-wi[$1]; dr=kv($0,"rbytes")-rb[$1];
      n=$1; sub(/\/io\.stat$/,"",n); sub(/^\/sys\/fs\/cgroup\//,"",n);
      v=n; if (match(n,/qemu\.slice\/[0-9]+\.scope/)) { v=n; gsub(/[^0-9]/,"",v); v="VM " v " [" cls[v] "]" }
      if (d>0 || di>0) printf "%10.2f %8.0f %10.2f  %s\n", d/dt/1048576, di/dt, dr/dt/1048576, v }' "$1" "$2" \
  | sort -rn | head -25 | awk 'BEGIN{print "     wMB/s   w_IOPS      rMB/s  cgroup"}{print}'
}

softirq_delta() { # $1=A $2=B $3=dt
  awk -v dt="$3" '
    FNR==NR { if (FNR>1) for(i=2;i<=NF;i++) a[$1,i]=$i; next }
    FNR>1 && $1 ~ /^(NET_RX|NET_TX|TIMER|SCHED|RCU|BLOCK|HRTIMER):$/ {
      tot=0; mx=0; mi=0
      for(i=2;i<=NF;i++){ d=$i-a[$1,i]; tot+=d; if(d>mx){mx=d; mi=i-2} }
      printf "%-9s total/s=%10.0f  hottest=CPU%-3d %9.0f/s (%4.1f%% of total)\n", $1, tot/dt, mi, mx/dt, tot?100*mx/tot:0
    }' "$1" "$2"
}

softnet_delta() { # $1=A $2=B $3=dt
  python3 - "$1" "$2" "$3" <<'PY'
import sys
a_path, b_path, dt = sys.argv[1], sys.argv[2], float(sys.argv[3])
def parse(p):
    rows = []
    with open(p) as f:
        for line in f:
            cols = [int(x, 16) for x in line.split()]
            if len(cols) >= 3:
                rows.append((cols[0], cols[1], cols[2]))
    return rows
A, B = parse(a_path), parse(b_path)
tot_p = tot_d = tot_sq = 0
hot = []
for cpu, (pa, da, sa) in enumerate(A):
    if cpu >= len(B): break
    pb, db, sb = B[cpu]
    dp, dd, ds = (pb - pa) & 0xffffffff, (db - da) & 0xffffffff, (sb - sa) & 0xffffffff
    tot_p += dp; tot_d += dd; tot_sq += ds
    if dd > 0 or ds > 0 or dp > 0:
        hot.append((ds, dd, dp, cpu))
print(f"Total ({dt:.0f}s delta): processed={tot_p/dt:.0f}/s  dropped={tot_d/dt:.2f}/s (raw={tot_d})  time_squeeze={tot_sq/dt:.2f}/s (raw={tot_sq})")
print("Top CPUs by time_squeeze/dropped:")
for ds, dd, dp, cpu in sorted(hot, reverse=True)[:10]:
    print(f"  CPU{cpu:<3d} processed={dp/dt:9.0f}/s  dropped={dd/dt:6.2f}/s  time_squeeze={ds/dt:6.2f}/s")
PY
}

vmstat_delta() { # $1=A $2=B $3=dt
  awk -v dt="$3" '
    FNR==NR { a[$1]=$2; next }
    $1 ~ /^(pswpin|pswpout|pgmajfault|pgscan_direct|pgsteal_direct|pgscan_kswapd|compact_stall|compact_fail|thp_fault_fallback|numa_pages_migrated|numa_hint_faults|workingset_refault_anon|workingset_refault_file|allocstall_normal|allocstall_movable)$/ {
      printf "%-26s %10.1f /s\n", $1, ($2-a[$1])/dt }
    $1 ~ /^(nr_dirty|nr_writeback|nr_dirty_threshold|nr_dirty_background_threshold)$/ { printf "%-26s %10d pages (gauge)\n", $1, $2 }' "$1" "$2"
}

# Non-intrusive pvestatd sampler (/proc/<pid>/{stat,syscall}, zero ptrace)
pvestatd_sample() { # $1=seconds $2=hz
  local P; P=$(pgrep -xo pvestatd) || { echo "pvestatd not running"; return; }
  perl - "$P" "$1" "$2" <<'PERL'
use strict; use warnings; use Time::HiRes qw(sleep time);
my ($p,$dur,$hz)=@ARGV; my (%h,%kid); my $n=0; my $end=time+$dur;
sub rd { open(my $f,"<",$_[0]) or return ""; local $/; my $x=<$f>; close $f; $x//=""; chomp $x; $x }
my %nm=(0=>"read",1=>"write",3=>"close",4=>"stat",7=>"poll",16=>"ioctl",17=>"pread64",21=>"access",23=>"select",
  35=>"nanosleep",42=>"connect",44=>"sendto",45=>"recvfrom",46=>"sendmsg",47=>"recvmsg",56=>"clone",59=>"execve",
  61=>"wait4",72=>"fcntl",74=>"fsync",75=>"fdatasync",89=>"readlink",137=>"statfs",217=>"getdents64",
  230=>"clock_nanosleep",232=>"epoll_wait",257=>"openat",262=>"newfstatat",270=>"pselect6",271=>"ppoll",281=>"epoll_pwait",332=>"statx");
my @c0=(split / /, rd("/proc/$p/stat"))[13,14]; my $t0=time;
while (time < $end) {
  $n++;
  my $st=(split / /, rd("/proc/$p/stat"))[2] // "?";
  my $sc=rd("/proc/$p/syscall"); my $key;
  if ($sc eq "" ) { $key="(unreadable)" }
  elsif ($sc =~ /^running/) { $key="RUNNING(on-CPU, user)" }
  else {
    my ($nr,$a1)=split / /,$sc; my $name=$nm{$nr}//"sys$nr";
    $key="$st $name";
    if ($name =~ /^(read|write|pread64|fsync|fdatasync|connect|sendto|recvfrom|sendmsg|recvmsg|ioctl|close)$/ && defined $a1) {
      my $t=readlink("/proc/$p/fd/".hex($a1))//"?"; $t=~s/\d+/N/g; $key.=" fd->$t";
    }
    if ($name =~ /^(statfs|stat|newfstatat|statx|openat)$/) { my $w=rd("/proc/$p/wchan"); $key.=" wchan=$w" }
  }
  $h{$key}++;
  for my $c (split / /, rd("/proc/$p/task/$p/children")) { $kid{rd("/proc/$c/comm")}++ if $c }
  sleep(1/$hz);
}
my @c1=(split / /, rd("/proc/$p/stat"))[13,14]; my $el=time-$t0;
my $hz_clk=100; printf "pvestatd pid=%d samples=%d / %.0fs; CPU=%.1f%% (user+sys)\n", $p,$n,$el, 100*(($c1[0]+$c1[1])-($c0[0]+$c0[1]))/$hz_clk/$el;
my @k=sort { $h{$b}<=>$h{$a} } keys %h; splice(@k,20) if @k>20;
printf "  %5.1f%%  %s\n", 100*$h{$_}/$n, $_ for @k;
if (%kid) { print "  Observed child processes:\n"; printf "    %-20s %d\n", $_, $kid{$_} for sort { $kid{$b}<=>$kid{$a} } keys %kid }
PERL
}

capture() { # $1=tag
  local D="$OUT/spike-$1-$(date +%H%M%S)" dt=5 dev devs majmin
  mkdir -p "$D"
  devs=$(detect_devs)
  {
    sec "Live Spike Snapshot #$1 @ $(now)"
    cat /proc/loadavg
    for r in io cpu memory; do echo "PSI $r: $(tr '\n' ' ' < /proc/pressure/$r)"; done
    cat /proc/diskstats > "$D/ds.A"; snap_cg > "$D/cg.A"; cat /proc/softirqs > "$D/si.A"; cat /proc/vmstat > "$D/vm.A"
    for dev in $devs; do
      [ -r "/sys/block/$dev/inflight" ] && printf "%s inflight(r w): %s   " "$dev" "$(cat /sys/block/$dev/inflight)"
    done; echo

    ps -eLo state=,pid=,tid=,wchan:40=,comm= | awk '$1 ~ /^D/' > "$D/dthreads.txt"
    sec "D-state threads: total $(wc -l < "$D/dthreads.txt"); grouped by wchan + comm"
    awk '{c=$5; for(i=6;i<=NF;i++) c=c" "$i; gsub(/[0-9]+/,"N",c); print $4" | "c}' "$D/dthreads.txt" | sort | uniq -c | sort -rn | head -25
    sec "D-state threads by VM & real storage"
    awk -v map="$OUT/vmmap.txt" 'BEGIN{while((getline l<map)>0){split(l,x," "); v[x[2]]=x[1]; c[x[2]]=x[3]}}
         { if ($2 in v) k="VM "v[$2]" ["c[$2]"]"; else { k=$5; gsub(/[0-9]+/,"N",k); k="host:"k } n[k]++ }
         END{for(k in n) print n[k], k}' "$D/dthreads.txt" | sort -rn | head -25
    sec "D-state kernel stacks (first 80 threads, top 8 frames)"
    head -80 "$D/dthreads.txt" | while read -r _ pid tid _; do
      sed -E 's/^\[<[0-9a-f]+>\] //; s/\+0x[0-9a-f]+\/0x[0-9a-f]+//' "/proc/$pid/task/$tid/stack" 2>/dev/null | head -8 | paste -sd'<' -
    done | sort | uniq -c | sort -rn | head -15

    sec "pvestatd during spike (5s @10Hz)"
    pvestatd_sample 5 10

    cat /proc/diskstats > "$D/ds.B"; snap_cg > "$D/cg.B"; cat /proc/softirqs > "$D/si.B"; cat /proc/vmstat > "$D/vm.B"
    dt=$(( $(stat -c %Y "$D/ds.B") - $(stat -c %Y "$D/ds.A") )); [ "$dt" -lt 1 ] && dt=1
    sec "Block device delta (${dt}s)"
    for x in /sys/block/dm-*; do [ -e "$x" ] && printf "%s=%s  " "$(basename "$x")" "$(cat "$x/dm/name" 2>/dev/null)"; done; echo
    disk_delta "$D/ds.A" "$D/ds.B" "$dt"
    sec "Per-cgroup write Top 25 per disk (${dt}s)"
    for dev in $devs; do
      [ -r "/sys/block/$dev/dev" ] || continue
      majmin=$(cat "/sys/block/$dev/dev")
      cg_delta "$D/cg.A" "$D/cg.B" "$dt" "$majmin" "$dev"
    done
    sec "VM io.pressure full avg10 Top 20"
    for f in /sys/fs/cgroup/qemu.slice/*.scope/io.pressure; do
      [ -r "$f" ] || continue
      v=${f#*/qemu.slice/}; v=${v%%.scope*}
      awk -v v="$v" '/^full/{split($2,a,"="); print a[2], v}' "$f"; done 2>/dev/null \
      | sort -rn | head -20 | awk -v map="$OUT/vmmap.txt" 'BEGIN{while((getline l<map)>0){split(l,x," "); c[x[1]]=x[3]}}
          { print $1"%  VM "$2" ["c[$2]"]" }'
    sec "Memory / Dirty / Paging (${dt}s delta)"
    grep -E '^(Dirty|Writeback|SwapFree|SwapCached|MemAvailable):' /proc/meminfo
    vmstat_delta "$D/vm.A" "$D/vm.B" "$dt"
    sec "SoftIRQ delta (${dt}s)"
    softirq_delta "$D/si.A" "$D/si.B" "$dt"
    sec "jbd2 ext4 journal stats"
    for f in /proc/fs/jbd2/*/info; do [ -r "$f" ] && { echo "## $f"; head -12 "$f"; }; done
    sec "Recent kernel IO/ext4 warnings"
    dmesg -T 2>/dev/null | tail -300 | grep -iE 'ata[0-9]|nvme|I/O error|blocked for more than|hung_task|thermal|throttl|EXT4-fs' | tail -20
  } > "$D/report.txt" 2>&1
  echo "[$(now)] Captured snapshot #$1 -> $D/report.txt"
}

cmd_static() {
  local devs dev
  devs=$(detect_devs)
  sec "Host Overview @ $(now)"
  timedatectl 2>/dev/null | grep -i 'time zone'; uptime
  pveversion -v | grep -E '^(pve-manager|qemu-server|pve-qemu-kvm|proxmox-kernel|libpve-storage)'
  sec "QemuServer.pm Patch & pvestatd Status"
  stat -c '%y %n' /usr/share/perl5/PVE/QemuServer.pm
  grep -n 'qmp_batch_size' /usr/share/perl5/PVE/QemuServer.pm | head -3 || echo "  [!] QMP batch patch NOT detected"
  ps -o pid,lstart,etime,pcpu,rss,args -C pvestatd
  echo "pvestatd open FDs: $(ls /proc/$(pgrep -xo pvestatd)/fd 2>/dev/null | wc -l)"
  echo "VMs with explicit balloon > 0: $(grep -l '^balloon:' /etc/pve/qemu-server/*.conf 2>/dev/null | xargs -r grep -E '^balloon:\s*[1-9]' 2>/dev/null | wc -l)"
  sec "VM Storage Mapping via real /proc/<pid>/fd (SLOW_PATH=$SLOW_PATH, FAST_PATH=$FAST_PATH)"
  build_vmmap
  sec "Disks / Queues / Mounts / TRIM"
  lsblk -o NAME,SIZE,TYPE,ROTA,MODEL,FSTYPE,MOUNTPOINTS
  for dev in $devs; do
    [ -d "/sys/block/$dev/queue" ] || continue
    echo "$dev sched=$(cat /sys/block/$dev/queue/scheduler 2>/dev/null) nr_requests=$(cat /sys/block/$dev/queue/nr_requests 2>/dev/null) write_cache=$(cat /sys/block/$dev/queue/write_cache 2>/dev/null) discard_max=$(cat /sys/block/$dev/queue/discard_max_bytes 2>/dev/null)"
  done
  findmnt -no SOURCE,TARGET,FSTYPE,OPTIONS / "$SLOW_PATH" "$FAST_PATH" /var/log/pveproxy /var/lib/rrdcached /tmp 2>/dev/null
  df -h / "$SLOW_PATH" "$FAST_PATH" 2>/dev/null
  echo "fstrim.timer: $(systemctl is-enabled fstrim.timer 2>/dev/null || true) / $(systemctl is-active fstrim.timer 2>/dev/null || true)"
  sec "SMART Summary"
  for dev in $devs; do
    echo "## /dev/$dev"
    timeout 15 smartctl -x "/dev/$dev" 2>/dev/null | grep -iE 'Device Model|Model Number|Firmware|Temperature|Percent|Wear|Lifetime|Data Units Written|Host_Writes|Reallocated|Pending|Uncorrect|CRC|Critical Warning|Queued|DSM' | head -25
  done
  sec "Kernel IO / Hung-Task / Ext4 Logs"
  dmesg -T 2>/dev/null | grep -iE 'ata[0-9]+(\.[0-9]+)?:|I/O error|blocked for more than|hung_task|thermal|throttl|EXT4-fs (error|warning)|nvme' | tail -40
  sec "Memory / Swap / KSM / THP / Dirty Sysctls"
  free -g; swapon --show --bytes
  sysctl vm.swappiness vm.dirty_bytes vm.dirty_background_bytes vm.dirty_ratio vm.dirty_background_ratio 2>/dev/null
  grep -rnE '^\s*vm\.dirty_' /etc/sysctl.conf /etc/sysctl.d/ 2>/dev/null || true
  echo "journald drop-ins:"; grep -H '' /etc/systemd/journald.conf.d/*.conf 2>/dev/null || echo "  (none)"
  sec "Storage Status Latency"
  ( time timeout 30 pvesm status ) 2>&1
  sec "Timers & Recent 24h Heavy PVE Tasks"
  systemctl list-timers --all --no-pager | head -30
  TZ=$DIAG_TZ perl -MPOSIX=strftime -ne '
    my ($upid,$end,$st)=split / /,$_,3; my @f=split /:/,$upid; next unless @f>7; my $s=hex $f[4]; next if $s < time-86400;
    printf "%s %-14s\n", strftime("%H:00",localtime $s), $f[5];' \
    /var/log/pve/tasks/index /var/log/pve/tasks/active 2>/dev/null \
    | awk '$2 ~ /^(vzdump|qmsnapshot|qmdelsnapshot|qmrollback|qmclone|qmcreate|qmrestore|qmmove|qmigrate|imgcopy|move_disk|qmdestroy|qmtemplate|resize)$/' \
    | sort | uniq -c | tail -30
}

cmd_net() {
  sec "High-Density Network, Bridge, Softirq & Security Audit @ $(now)"

  sec "1. Physical NIC Promiscuity, VLAN Subinterfaces & Bridge Topology"
  ip -br link show
  echo "-- Promiscuity count (>0 on Trunk NIC means rx-vlan-filter may be bypassed) --"
  for p in /sys/class/net/*; do
    dev=$(basename "$p")
    [ -d "$p/device" ] || continue
    prom=$(ip -d link show "$dev" 2>/dev/null | grep -oE 'promiscuity [0-9]+' || echo "promiscuity ?")
    master=$(ip -o link show "$dev" 2>/dev/null | grep -oE 'master [^ ]+' || echo "master none")
    echo "  $dev: $prom | $master"
  done
  echo "-- Bridges & non-VM master ports (check if any private bridge binds a raw Trunk NIC!) --"
  for br in /sys/class/net/*/bridge; do
    [ -d "$br" ] || continue
    bname=$(basename "$(dirname "$br")")
    ports=$(ls "/sys/class/net/$bname/brif" 2>/dev/null)
    total=$(echo "$ports" | grep -c . || true)
    non_vm=$(echo "$ports" | grep -vE '^(tap|fwpr|veth)' | tr '\n' ' ')
    echo "  $bname: total_ports=$total | non_vm_ports=[${non_vm:-none}]"
  done

  sec "2. Bridge VM Port Flooding Flags (flood / bcast_flood / learning)"
  bridge -d link show 2>/dev/null | awk '
    /^[0-9]+:/ { dev=$2; sub(/:$/,"",dev); master=""; for(i=1;i<=NF;i++) if($i=="master"){master=$(i+1)} }
    /flood / {
      fl="unknown"; bc="unknown"; lr="unknown"
      for(i=1;i<=NF;i++) {
        if($i=="flood") fl=$(i+1)
        if($i=="bcast_flood") bc=$(i+1)
        if($i=="learning") lr=$(i+1)
      }
      isvm = (dev ~ /^(tap|fwpr)/) ? "VM" : "NON-VM"
      key = master " | " isvm " | flood=" fl " bcast=" bc " learn=" lr
      cnt[key]++
    }
    END { for(k in cnt) printf "  %5d  %s\n", cnt[k], k }' | sort

  sec "3. Network Sysctls & Persisted Config Audit (Watch for stale netdev_budget_usecs!)"
  sysctl net.core.netdev_budget net.core.netdev_budget_usecs net.core.netdev_max_backlog \
         net.ipv4.tcp_congestion_control net.ipv4.neigh.default.gc_thresh1 \
         net.ipv4.neigh.default.gc_thresh2 net.ipv4.neigh.default.gc_thresh3 \
         net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max 2>/dev/null
  echo "-- Persisted netdev_budget lines in /etc/sysctl* --"
  grep -rnE '^\s*net\.core\.netdev_budget' /etc/sysctl.conf /etc/sysctl.d/ 2>/dev/null || echo "  (none)"
  echo "-- ARP / IPv6 Neighbor Table Counts --"
  echo "  IPv4 neigh: $(ip -4 neigh show 2>/dev/null | wc -l) | IPv6 neigh: $(ip -6 neigh show 2>/dev/null | wc -l)"

  sec "4. Live 10s Delta: /proc/net/softnet_stat & /proc/softirqs"
  cat /proc/net/softnet_stat > "$OUT/sn.A"
  cat /proc/softirqs > "$OUT/si_net.A"
  sleep 10
  cat /proc/net/softnet_stat > "$OUT/sn.B"
  cat /proc/softirqs > "$OUT/si_net.B"
  softnet_delta "$OUT/sn.A" "$OUT/sn.B" 10
  echo "-- SoftIRQ rates --"
  softirq_delta "$OUT/si_net.A" "$OUT/si_net.B" 10

  sec "5. Residual firewall=1 & Link-Down VM Audit"
  echo "  VM configs with firewall=1 : $(grep -lE '^net[0-9]+:.*firewall=1' /etc/pve/qemu-server/*.conf 2>/dev/null | wc -l)"
  echo "  VM configs with link_down=1: $(grep -lE '^net[0-9]+:.*link_down=1' /etc/pve/qemu-server/*.conf 2>/dev/null | wc -l)"
  echo "  Total /proc/net/dev lines  : $(wc -l < /proc/net/dev)"

  sec "6. Host Listening Ports (22/111/3128/8006) & nftables Tables"
  ss -tulnp 2>/dev/null | grep -E ':(22|111|3128|8006)\b' || true
  echo "-- Active nftables tables --"
  nft list tables 2>/dev/null || echo "  (nft not installed or empty)"
}

cmd_history() {
  local SPIKE=${SPIKE:-} BASE=${BASE:-}
  if [ -z "$SPIKE" ] || [ -z "$BASE" ]; then
    echo "Specify SPIKE=\"YYYY-MM-DD HH:MM,YYYY-MM-DD HH:MM\" and BASE=\"...\" for VM delta ranking (still printing 24h/14d node RRD)."
  fi
  local ss=0 se=0 bs=0 be=0 nodefile vmdir
  if [ -n "$SPIKE" ] && [ -n "$BASE" ]; then
    ss=$(TZ=$DIAG_TZ date -d "${SPIKE%,*}" +%s); se=$(TZ=$DIAG_TZ date -d "${SPIKE#*,}" +%s)
    bs=$(TZ=$DIAG_TZ date -d "${BASE%,*}" +%s);  be=$(TZ=$DIAG_TZ date -d "${BASE#*,}" +%s)
  fi
  nodefile=$(ls -t /var/lib/rrdcached/db/pve*node*/"$NODE" 2>/dev/null | head -1)
  vmdir=$(ls -td /var/lib/rrdcached/db/pve*-vm* 2>/dev/null | head -1)
  echo "node rrd=$nodefile  vm rrd dir=$vmdir  TZ=$DIAG_TZ"
  [ -s "$OUT/vmmap.txt" ] || build_vmmap
  TZ=$DIAG_TZ perl - "$nodefile" "$vmdir" "$OUT/vmmap.txt" "$ss" "$se" "$bs" "$be" "$RRDSOCK" <<'PERL'
use strict; use warnings; use RRDs; use POSIX qw(strftime);
my ($nf,$vd,$map,$ss,$se,$bs,$be,$sock)=@ARGV;
my %cls; if (open(my $mf,"<",$map)) { while(<$mf>){ my @x=split; $cls{$x[0]}=$x[2] } }
sub fetch { my ($f,$res,$s,$e)=@_;
  my @r=RRDs::fetch($f,'AVERAGE','-r',$res,'-s',$s,'-e',$e,'--daemon',$sock);
  if (RRDs::error) { @r=RRDs::fetch($f,'AVERAGE','-r',$res,'-s',$s,'-e',$e) }
  return RRDs::error ? () : @r }
sub top { my ($n,@l)=@_; splice(@l,$n) if @l>$n; @l }
sub rows { my ($st,$step,$names,$data)=@_; my %ix; @ix{@$names}=0..$#$names; my @o; my $t=$st;
  for my $r (@$data){ $t+=$step; push @o, [$t, { map { $_ => $r->[$ix{$_}] } @$names }] } return @o }

my @f=fetch($nf,60,'-24h','now');
if (@f) { my $step=$f[1]; print "\n== Node 24h (step=${step}s), points with iowait>=5% or load>=60 or cpu>=55% ==\n";
  my ($cnt,$prev)=(0,0);
  for (rows(@f)) { my ($t,$v)=@$_; next unless defined $v->{cpu};
    my ($c,$w,$l)=(100*$v->{cpu},100*($v->{iowait}//0),$v->{loadavg}//0);
    next unless $w>=5 || $l>=60 || $c>=55; $cnt++;
    print "  ---\n" if $prev && $t-$prev>$step;
    printf "  %s cpu=%5.1f%% iowait=%5.1f%% load=%6.1f %s\n", strftime('%m-%d %H:%M',localtime $t),$c,$w,$l, ($w>=10?'<IO>':'').($c>=55?'<CPU>':''); $prev=$t }
  print "  (total $cnt anomaly points)\n" }

@f=fetch($nf,1800,'-14d','now');
if (@f) { my %d; for (rows(@f)) { my ($t,$v)=@$_; next unless defined $v->{cpu}; my $k=strftime('%m-%d',localtime $t);
    $d{$k}{io}++ if ($v->{iowait}//0)>=0.08; $d{$k}{cpu}++ if $v->{cpu}>=0.55; $d{$k}{lmax}=$v->{loadavg} if ($v->{loadavg}//0)>($d{$k}{lmax}//0);
    $d{$k}{sw}=$v->{swapused}//0; }
  print "\n== Last 14d (30m buckets): daily io>=8% buckets / cpu>=55% buckets / max load / swap ==\n";
  printf "  %s  io_buckets=%2d  cpu_buckets=%2d  load_max=%6.1f  swapused=%.1fG\n",$_,$d{$_}{io}//0,$d{$_}{cpu}//0,$d{$_}{lmax}//0,$d{$_}{sw}/2**30 for sort keys %d }

exit 0 unless $ss && $se && $bs && $be;
my (@res,%tot);
for my $f (glob("$vd/*")) { my ($id)=$f=~m{/(\d+)$} or next;
  my @r=fetch($f,60,$bs-60,$se+60) or next; my $step=$r[1];
  my (%sum,%n);
  for (rows(@r)) { my ($t,$v)=@$_; my $w = ($t>$ss && $t<=$se+$step) ? 'S' : ($t>$bs && $t<=$be+$step) ? 'B' : next;
    next unless defined $v->{diskwrite}; $n{$w}++;
    $sum{$w.'dw'}+=$v->{diskwrite}; $sum{$w.'dr'}+=$v->{diskread}//0; $sum{$w.'c'}+=($v->{cpu}//0)*($v->{maxcpu}//1) }
  next unless $n{S} && $n{B};
  my %a = map { $_ => $sum{$_}/$n{substr($_,0,1)} } keys %sum;
  my $c=$cls{$id}//'stopped?';
  $tot{$c}{S}+=$a{Sdw}; $tot{$c}{B}+=$a{Bdw};
  push @res,[$id,$c,$a{Bdw}/2**20,$a{Sdw}/2**20,$a{Bdr}/2**20,$a{Sdr}/2**20,$a{Bc},$a{Sc},$step] }
my $fmt="  VM %-6s %-6s base_w=%7.2f spike_w=%7.2f MB/s | base_r=%6.2f spike_r=%6.2f MB/s | cpu %5.2f->%5.2f cores\n";
print "\n== Spike ".strftime('%m-%d %H:%M',localtime $ss)."-".strftime('%H:%M',localtime $se)." vs Base ".strftime('%H:%M',localtime $bs)."-".strftime('%H:%M',localtime $be)." ==\n";
print "-- Disk Write Delta Top 25 --\n"; printf $fmt, @{$_}[0..7] for top(25, sort { ($b->[3]-$b->[2]) <=> ($a->[3]-$a->[2]) } @res);
print "-- CPU Delta Top 15 --\n";        printf $fmt, @{$_}[0..7] for top(15, sort { ($b->[7]-$b->[6]) <=> ($a->[7]-$a->[6]) } @res);
printf "  %-8s total write base=%8.1f -> spike=%8.1f MB/s\n",$_,$tot{$_}{B}/2**20,$tot{$_}{S}/2**20 for sort keys %tot;
PERL
}

cmd_pvestatd() {
  sec "pvestatd Slow Update Histogram (last 6h, 10m buckets)"
  journalctl -u pvestatd --since '-6h' -o short-iso --no-pager 2>/dev/null | perl -ne '
    if (/^(\S+?)T(\d\d):(\d)\d.*status update time \(([\d.]+) seconds\)/) { my $k="$1 $2:${3}0"; $c{$k}++; $s{$k}+=$4; $m{$k}=$4 if $4>($m{$k}//0) }
    END { printf "  %s  n=%3d/60  avg=%5.1fs  max=%5.1fs\n",$_,$c{$_},$s{$_}/$c{$_},$m{$_} for sort keys %c }'
  echo "Other pvestatd messages (last 2h, normalized):"
  journalctl -u pvestatd --since '-2h' --no-pager 2>/dev/null | grep -v 'status update time' | sed -E 's/^.*pvestatd\[[0-9]+\]: //; s/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -12
  sec "pvestatd 60s Non-Intrusive Sampling (20Hz)"
  pvestatd_sample 60 20
  sec "Current Load / PSI"
  cat /proc/loadavg; for r in io cpu; do echo "PSI $r: $(head -1 /proc/pressure/$r)"; done
  if [ "${QMP:-0}" = 1 ]; then
    sec "Per-VM QMP query-status Latency (grouped by real storage)"
    [ -s "$OUT/vmmap.txt" ] || build_vmmap
    perl - "$OUT/vmmap.txt" <<'PERL'
use strict; use warnings; use Time::HiRes qw(time); use PVE::QemuServer::Monitor qw(mon_cmd);
my %cls; open(my $f,"<",$ARGV[0]) or die; while(<$f>){ my @x=split; $cls{$x[0]}=$x[2] }
my (%lat,$err1);
for my $v (sort { $a<=>$b } keys %cls) { my $t=time; my $ok=eval { mon_cmd($v,'query-status',timeout=>2); 1 }; $err1//=$@ unless $ok;
  push @{$lat{$cls{$v}}}, $ok ? (time-$t)*1000 : 99999 }
for my $c (sort keys %lat) { my @a=sort { $a<=>$b } @{$lat{$c}}; my $q=sub{ $a[int($#a*$_[0])] };
  printf "  %-6s n=%4d p50=%7.1fms p90=%7.1fms p99=%7.1fms max=%8.1fms fail=%d\n",$c,scalar(@a),$q->(.5),$q->(.9),$q->(.99),$a[-1],scalar(grep{$_==99999}@a) }
print "  first error: $err1\n" if $err1;
PERL
  fi
}

cmd_watch() {
  local THRESH=${THRESH:-25} MAXCAP=${MAXCAP:-3} DUR=${DUR:-10800} n=0 end psi full dcnt dt
  echo "[$(now)] watch started: IO PSI some avg10 >= $THRESH, max=$MAXCAP, dur=${DUR}s, out=$OUT"
  build_vmmap
  end=$((SECONDS+DUR))
  cat /proc/diskstats > "$OUT/.dsA"; local tA; tA=$(date +%s)
  echo -e "time\tio_some10\tio_full10\tload1\tD\tdisks" > "$OUT/timeline.tsv"
  while [ $SECONDS -lt $end ] && [ $n -lt "$MAXCAP" ]; do
    sleep 10
    cat /proc/diskstats > "$OUT/.dsB"; dt=$(( $(date +%s) - tA )); [ "$dt" -lt 1 ] && dt=1
    psi=$(awk '/^some/{split($2,a,"="); print a[2]}' /proc/pressure/io)
    full=$(awk '/^full/{split($2,a,"="); print a[2]}' /proc/pressure/io)
    dcnt=$(ps -eLo state= | grep -c '^D')
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$(date +%H:%M:%S)" "$psi" "$full" "$(cut -d' ' -f1 /proc/loadavg)" "$dcnt" \
      "$(disk_delta "$OUT/.dsA" "$OUT/.dsB" "$dt" | tr '\n' '; ')" >> "$OUT/timeline.tsv"
    mv "$OUT/.dsB" "$OUT/.dsA"; tA=$(date +%s)
    if awk -v p="$psi" -v t="$THRESH" 'BEGIN{exit !(p>=t)}'; then
      n=$((n+1)); capture "$n"; sleep 120
    fi
  done
  echo "[$(now)] watch finished (captures=$n). Timeline: $OUT/timeline.tsv"
}

case "${1:-}" in
  static)   cmd_static ;;
  net)      cmd_net ;;
  history)  cmd_history ;;
  pvestatd) cmd_pvestatd ;;
  watch)    cmd_watch ;;
  capture)  build_vmmap; capture manual ;;
  *) echo "Usage: $0 static|net|history|pvestatd|watch|capture"; exit 1 ;;
esac
