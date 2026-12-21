#!/bin/bash
# vm-netguard.sh 的真实转发测试：搭一个网桥和三台假 VM，真的发起连接。
# 网络和文件都在独立命名空间里，不碰本机的防火墙和 /etc；但会加载 br_netfilter、xt_physdev 等内核模块。
# 用法: sudo bash backend/tests/netguard.sh
set -u
self=$(realpath "$0")
script=$(dirname "$self")/../scripts/vm-netguard.sh
if [ -z "${VARIANT:-}" ]; then
  modprobe -a br_netfilter xt_physdev xt_string xt_multiport xt_comment || exit 1
  VARIANT=nft unshare -nm bash "$self" || exit 1   # PVE 默认用 nft 版
  if ! unshare -n iptables-legacy -S >/dev/null 2>&1; then echo "没有 iptables-legacy，跳过"; exit 0; fi
  VARIANT=legacy unshare -nm bash "$self"
  exit
fi

t=$(mktemp -d) && mount -t tmpfs tmpfs "$t" && mkdir "$t/bin" || exit 1
for d in /etc /usr/local/sbin; do
  mkdir -p "$t/up$d" "$t/work$d" && mount -t overlay overlay -o "lowerdir=$d,upperdir=$t/up$d,workdir=$t/work$d" "$d" || exit 1
done
mount -t tmpfs tmpfs /run || exit 1
for c in iptables ip6tables; do for s in "" -save -restore; do ln -s "$(command -v "$c-$VARIANT$s")" "$t/bin/$c$s"; done; done
printf '#!/bin/sh\n[ "$1" != is-active ]\n' > "$t/bin/systemctl" && chmod 755 "$t/bin/systemctl"
export PATH="$t/bin:$PATH"

# vmbr0 接外网 net；101、103 直接插在网桥上，102 的网卡勾了 PVE 防火墙（多一层 fwbr）
up() { ip link set "$1" up; }
ip link add vmbr0 type bridge && up vmbr0
for n in net vm101 vm102 vm103; do
  case $n in net) dev=eno1 ;; *) dev=tap${n#vm}i0 ;; esac
  ip netns add $n && ip link add $dev type veth peer name eth0 netns $n && ip link set $dev master vmbr0 && up $dev
  ip -n $n link set lo up; ip -n $n link set eth0 up
  ip -n $n route add default dev eth0; ip -n $n -6 route add default dev eth0
done
ip link add fwbr102i0 type bridge && up fwbr102i0 && ip link set tap102i0 master fwbr102i0
ip link add fwln102i0 type veth peer name fwpr102p0 && ip link set fwln102i0 master fwbr102i0 && ip link set fwpr102p0 master vmbr0 && up fwln102i0 && up fwpr102p0
gmail=142.250.1.108 other=203.0.113.5 gmail6=2607:f8b0::6c other6=2001:db8::5
for a in net:$gmail/32 net:$other/32 vm101:10.0.0.101/32 vm102:10.0.0.102/32 vm103:10.0.0.103/32; do ip -n ${a%%:*} addr add ${a#*:} dev eth0; done
for a in net=$gmail6/128 net=$other6/128 vm101=2001:db8::101/128 vm103=2001:db8::103/128; do ip -n ${a%%=*} addr add ${a#*=} dev eth0 nodad; done
cat > "$t/server.py" <<'PY'
import socket, socketserver, sys, threading
class Reply(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline(): self.wfile.write(b"ok\n")
class Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = daemon_threads = True
for port in (25, 80, 443, 465, 587): threading.Thread(target=Server(("::", port), Reply).serve_forever).start()
PY
for n in net vm102 vm103; do ip netns exec $n python3 "$t/server.py" 2>/dev/null & done
trap 'kill $(jobs -p) 2>/dev/null' EXIT

fail=0
bad() { echo "失败（$VARIANT）: $*"; fail=1; }
# 连上、发一行、收到回复才算通
talk() { ip netns exec "$1" timeout 1 bash -c "exec 4<>/dev/tcp/$2/$3 && echo '${4:-hello}' >&4 && read -r -u 4" 2>/dev/null; }
open() { talk "$@" || bad "$* 应该通"; }
blocked() { ! talk "$@" || bad "$* 应该被拦"; }
for _ in $(seq 50); do talk vm101 $other 587 && talk vm102 $other6 587 && break; sleep 0.1; done
open vm103 $other 25; open vm103 $other6 25; open vm102 $other 25; open net 10.0.0.102 25

conf() { printf 'BLOCK_DOMAINS="%s"\nDROP_PORTS="25,26,465,587,6880:6999"\nWHITELIST_VMIDS="%s"\nENABLE_LOG="1"\n' "$1" "$2" > /etc/vm-netguard.conf.new; cp "$script" /usr/local/sbin/vm-netguard.sh.new; }
install() { bash /usr/local/sbin/vm-netguard.sh.new install /etc/vm-netguard.conf.new; }
state() { iptables-save -t filter | grep -v '^#' | sed 's/\[.*//'; ip6tables-save -t filter | grep -v '^#' | sed 's/\[.*//'; cat /usr/local/sbin/vm-netguard.sh /etc/vm-netguard.conf 2>/dev/null; }
check_snap() { state; find /etc /run -maxdepth 3 2>/dev/null | LC_ALL=C sort; }

# PVE-shell 留下的规则：默认端口、旧脚本里改过的端口、新配置已覆盖的端口、两个域名、Gmail 放行；再加三条别人的规则和旧版切换中断留下的链
echo 'DROP_PORTS="25,26,465,587,2525"  # 改过' > /usr/local/sbin/vm-netguard.sh
for b in iptables ip6tables; do
  rej=icmp-port-unreachable chain=VMNETGUARD; [ $b = iptables ] || { rej=icmp6-port-unreachable; chain=VMNETGUARD6; }
  for p in 25,26,465,587,6880:6999 25,26,465,587,2525 25,587 135,139,445; do $b -A FORWARD -p tcp -m multiport --dports $p -j DROP; done
  for d in 'shlii.io |0573686c696902696f00|' 'old.example |036f6c64076578616d706c6500|'; do
    for p in 443 80; do $b -I FORWARD -p tcp --dport $p -m string --string "${d% *}" --algo bm -j REJECT --reject-with tcp-reset; done
    $b -I FORWARD -p udp --dport 443 -m string --string "${d% *}" --algo bm -j REJECT --reject-with $rej
    $b -I FORWARD -p udp --dport 53 -m string --hex-string "${d#* }" --algo bm -j REJECT --reject-with $rej
    $b -I FORWARD -p tcp --dport 53 -m string --hex-string "${d#* }" --algo bm -j REJECT --reject-with tcp-reset
  done
  $b -A FORWARD -p tcp --dport 443 -m string --string foreign.example --algo bm -j REJECT --reject-with tcp-reset
  $b -N ${chain}_TMP; $b -A ${chain}_TMP -p tcp --dport 465 -j DROP; $b -I FORWARD -j ${chain}_TMP
done
iptables -I FORWARD -d $gmail/32 -p tcp -m multiport --dports 465,587 -m comment --comment vm-netguard-gmail-smtp -j ACCEPT
iptables -A FORWARD -p tcp -m multiport --dports 460:590,3389 -j DROP   # 不在新配置里：来源不明，不能删

# check 预演用例 1：存在上游版规则 + 外部端口重叠，且 check 前后 iptables-save、/etc、/run 完全一致
printf 'BLOCK_DOMAINS="shlii.io"\nDROP_PORTS="25,26,465,587,6880:6999"\nWHITELIST_VMIDS="101 102"\nENABLE_LOG="1"\n' > "$t/check-ok.conf"
snap=$(check_snap)
chk_out=$(bash "$script" check "$t/check-ok.conf"); chk_rc=$?
[ "$chk_rc" -eq 0 ] || bad "正常配置 check 退出码应为 0，实际 $chk_rc: $chk_out"
[[ "$chk_out" == *"INFO: 将接管并移除上游 PVE-shell 版规则"* ]] || bad "check 缺少上游版规则接管提示: $chk_out"
[[ "$chk_out" == *"WARN: 已有外部规则处理相同端口"* ]] || bad "check 缺少外部端口重叠告警: $chk_out"
[ "$(tail -n 1 <<< "$chk_out")" = "RESULT: warn" ] || bad "check 最后一行应为 RESULT: warn: $chk_out"
[ "$snap" = "$(check_snap)" ] || bad "正常配置 check 修改了规则或 /etc、/run 文件"

# check 预演用例 2：非法端口配置应返回 RESULT: conflict 且退出码 2，不改任何规则/文件
printf 'BLOCK_DOMAINS="shlii.io"\nDROP_PORTS="99999"\nWHITELIST_VMIDS=""\nENABLE_LOG="0"\n' > "$t/check-bad.conf"
snap=$(check_snap)
chk_out=$(bash "$script" check "$t/check-bad.conf"); chk_rc=$?
[ "$chk_rc" -eq 2 ] || bad "非法端口 check 退出码应为 2，实际 $chk_rc: $chk_out"
[[ "$chk_out" == *"CONFLICT: 规则校验失败"* ]] || bad "非法端口 check 缺少规则校验失败 CONFLICT: $chk_out"
[ "$(tail -n 1 <<< "$chk_out")" = "RESULT: conflict" ] || bad "非法端口 check 最后一行应为 RESULT: conflict: $chk_out"
[ "$snap" = "$(check_snap)" ] || bad "非法端口 check 修改了规则或 /etc、/run 文件"
rm -f "$t/check-ok.conf" "$t/check-bad.conf"

before=$(state) long="$(printf 'x%.0s' {1..130}).example"
conf "$long" ""
! install >/dev/null 2>&1 || bad "超长域名应该被拒绝"
[ "$before" = "$(state)" ] && [ ! -e /run/vm-netguard.partial ] || bad "配置被拒绝后，规则或文件变了"

# IPv6 提交失败会留下标记，之后被拒绝的重试不能清掉它；下一次成功的安装会补齐
mv "$t/bin/ip6tables-restore" "$t/bin/real"; ln -s /bin/false "$t/bin/ip6tables-restore"
for d in shlii.io "$long"; do
  conf "$d" ""
  ! install >/dev/null 2>&1 && [ -e /run/vm-netguard.partial ] || bad "只改了一半却没有标记"
done
mv "$t/bin/real" "$t/bin/ip6tables-restore"

conf "shlii.io" "101 102"
out=$(install) || bad "安装失败: $out"
[[ "$out" == *"来源不明"*"460:590,3389"* ]] || bad "没有提示拦 Gmail 的不明规则: $out"
left=$(iptables -S FORWARD; ip6tables -S FORWARD)
want=$(printf '%s\n' "-P FORWARD ACCEPT" "-A FORWARD -j VMNETGUARD" "-A FORWARD -p tcp -m multiport --dports 135,139,445 -j DROP" "-A FORWARD -p tcp -m tcp --dport 443 -m string --string \"foreign.example\" --algo bm -j REJECT --reject-with tcp-reset")
[ "$(sed 's/ --to [0-9]*//' <<< "$left")" = "$want"$'\n'"-A FORWARD -p tcp -m multiport --dports 460:590,3389 -j DROP"$'\n'"${want/VMNETGUARD/VMNETGUARD6}" ] || bad "FORWARD 里该删的没删或删多了:"$'\n'"$left"
[ ! -e /run/vm-netguard.partial ] && cmp -s "$script" /usr/local/sbin/vm-netguard.sh && grep -q 'VMIDS="101 102"' /etc/vm-netguard.conf || bad "脚本或配置没有换成新的"
iptables -D FORWARD -p tcp -m multiport --dports 460:590,3389 -j DROP

# check 预演用例 3：安装后对相同配置再次 check 应为 无变化 且不修改规则/文件
snap=$(check_snap)
chk_out=$(bash /usr/local/sbin/vm-netguard.sh check); chk_rc=$?
[ "$chk_rc" -eq 0 ] || bad "无变化 check 退出码应为 0，实际 $chk_rc: $chk_out"
[[ "$chk_out" == *"CHANGE: 无变化"* ]] || bad "无变化 check 应输出 CHANGE: 无变化: $chk_out"
[ "$snap" = "$(check_snap)" ] || bad "无变化 check 修改了规则或 /etc、/run 文件"

for a in "$gmail $other" "$gmail6 $other6"; do
  read -r g o <<< "$a"
  open vm103 $g 465; open vm103 $g 587; blocked vm103 $g 25
  blocked vm103 $o 587; blocked vm103 $o 25
  open vm103 $o 443; blocked vm103 $o 443 "SNI shlii.io"; blocked vm103 $o 80 "Host: shlii.io"; open vm103 $o 80 "Host: old.example"
  open vm101 $o 25; open vm101 $o 443 "SNI shlii.io"
done
open vm102 $other 25; open net 10.0.0.102 25; blocked net 10.0.0.103 25

conf "shlii.io" "102"
install >/dev/null || bad "更新失败"
blocked vm101 $other 25; open vm102 $other 25; open vm101 $gmail 587

bash /usr/local/sbin/vm-netguard.sh uninstall >/dev/null || bad "卸载失败"
open vm103 $other 25; open vm103 $other6 587
[ "$(iptables-save -t filter | grep -c VMNETGUARD; iptables -S FORWARD | grep -c '^-A')" = $'0\n2' ] || bad "卸载后有残留或误删: $(iptables-save -t filter)"
[ ! -e /usr/local/sbin/vm-netguard.sh ] && [ ! -e /etc/vm-netguard.conf ] || bad "卸载后文件还在"
[ $fail = 1 ] || echo "通过（$(iptables -V)）"
exit $fail
