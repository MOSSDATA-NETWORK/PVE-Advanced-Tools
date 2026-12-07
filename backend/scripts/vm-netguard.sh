#!/bin/bash
# vm-netguard — PVE 母机 VM 出网管控（平台版，由 PVE-Advanced-Tools 下发）
#
# 与上游脚本的区别：
#   1) 配置外置：从 /etc/vm-netguard.conf 读取（BLOCK_DOMAINS / DROP_PORTS / WHITELIST_VMIDS）
#   2) 支持 VM 白名单：名单内 VM 进出的流量在封堵规则之前 RETURN（豁免）
#   3) uninstall 不再把 bridge-nf 内核开关改回 0（PVE 官方默认值就是 1，贸然改回会破坏其他依赖）
#   4) 新增 status 命令：输出规则命中计数（供平台回采拦截统计）
#   5) Gmail 发信（465/587）按 Google 自有地址段放行：不解析域名，不用 ipset 和定时器
#   6) 接管上游版：应用规则时移除它写在 FORWARD 里的规则，install / uninstall 再清掉它的定时器和 ipset
#   7) 每个协议栈的改动由 iptables-restore 一次提交：要么全部生效，要么原样不动，中途断开也不会放空
#
# 用法:
#   vm-netguard.sh apply           应用当前配置（幂等：先清自家规则再按配置重建）
#   vm-netguard.sh install [配置]  先应用规则，成功后才替换 /usr/local/sbin 里的脚本和正式配置，并设为开机自启
#   vm-netguard.sh uninstall       删自家规则、停服务、删文件
#   vm-netguard.sh status          输出 JSON 状态（规则数、命中计数）
#
# 原理与验证方法见 PVE-shell/vm-netguard/README.md

set -u

SCRIPT_NAME="vm-netguard"
INSTALL_PATH="/usr/local/sbin/${SCRIPT_NAME}.sh"
UNIT_PATH="/etc/systemd/system/${SCRIPT_NAME}.service"
CONF_FILE="/etc/vm-netguard.conf"
SYSCTL_CONF="/etc/sysctl.d/99-${SCRIPT_NAME}.conf"
LOCK_FILE="/run/${SCRIPT_NAME}.lock"     # 上游版刷新 Gmail 地址时用的也是这把锁
PARTIAL="/run/${SCRIPT_NAME}.partial"    # 存在 = 上次改到一半没走完，平台据此提示人工检查，不误报“已回滚”
CHAIN4="VMNETGUARD"
CHAIN6="VMNETGUARD6"
# 上游版（PVE-shell）的 Gmail 刷新定时器、ipset 名和默认禁端口
LEGACY_TIMER="vm-netguard-gmail-refresh"
LEGACY_SET="vm-netguard-gmail-smtp"
LEGACY_PORTS="25,26,465,587,6880:6999"

# Google 自有地址段：goog.json 里不含 Google Cloud 客户（cloud.json）的部分，
# https://www.gstatic.com/ipranges/ ，2026-12-07 核对
GMAIL4="64.233.160.0/19,66.102.0.0/20,66.249.64.0/19,72.14.192.0/18,74.125.0.0/16,108.177.0.0/17,142.250.0.0/15,172.217.0.0/16,172.253.0.0/16,173.194.0.0/16,192.178.0.0/15,209.85.128.0/17,216.58.192.0/19,216.239.32.0/19"
GMAIL6="2001:4860::/32,2404:6800::/32,2607:f8b0::/32,2800:3f0::/32,2a00:1450::/32,2c0f:fb50::/32"

# 默认配置（无配置文件时的兜底；平台下发总是先写配置再 apply）
BLOCK_DOMAINS=""
DROP_PORTS=""
ENABLE_LOG="0"  # 1 = 拦截前写内核日志（前缀 NG_PORT:/NG_DOMAIN:，限速 5/min）
WHITELIST_VMIDS=""
NEW_CONF=""
[ "${1:-}" = "install" ] && NEW_CONF="${2:-}"
if [ -n "$NEW_CONF" ]; then
  . "$NEW_CONF" || exit 1
elif [ -f "$CONF_FILE" ]; then
  . "$CONF_FILE"
fi

exec 3>&1  # ruleset 的标准输出是规则文本，给人看的提示走 3

# 域名转 DNS 线上格式的十六进制匹配模式
str2hex() {
  local s="$1" out="" i c
  for ((i = 0; i < ${#s}; i++)); do
    printf -v c '%02x' "'${s:i:1}"
    out+="$c"
  done
  printf '%s' "$out"
}

domain_to_hex() {
  local label pat="" hex
  IFS='.' read -ra _labels <<< "$1"
  for label in "${_labels[@]}"; do
    printf -v hex '%02x' "${#label}"
    pat+="$hex$(str2hex "$label")"
  done
  printf '|%s00|' "$pat"
}

# 从 `-S FORWARD` 的输出（$1）里挑出上游版的规则。它们没有标记，有把握的才算，拿不准的留着并提示：
#   端口：它的默认列表、节点上旧脚本里的列表，或者新配置已全部覆盖的列表（删了也不会多放行）
#   域名：同一域名的五条规则齐全，它的每个版本都这样写
#   Gmail 放行：带它的 ipset 名或注释
legacy_rules() {
  local old line ports p rules d group
  old=$(sed -n 's/^DROP_PORTS="\([0-9,:]\{1,\}\)".*/\1/p' "$INSTALL_PATH" 2>/dev/null | head -1)
  while read -r line; do
    ports="${line#*--dports }"; ports="${ports% -j DROP}"
    if [ "$ports" != "$LEGACY_PORTS" ] && [ "$ports" != "$old" ]; then
      for p in ${ports//,/ }; do
        [[ ",$DROP_PORTS," == *",$p,"* ]] && continue
        echo "$SCRIPT_NAME: 注意，这条规则来源不明，没有删除。如果它的端口包括 465 或 587，Gmail 发信仍会被拦: $line" >&3
        continue 2
      done
    fi
    echo "$line"
  done < <(grep -E '^-A FORWARD -p tcp -m multiport --dports [0-9,:]+ -j DROP$' <<< "$1")

  rules=$(grep -E '^-A FORWARD -p (tcp|udp) -m (tcp|udp) --dport (80|443|53) -m string --(hex-)?string "[^"]+" --algo bm( --to [0-9]+)? -j REJECT --reject-with (tcp-reset|icmp6?-port-unreachable)$' <<< "$1")
  for d in $(sed -n 's/.* --string "\([^"]*\)".*/\1/p' <<< "$rules" | sort -u); do
    group=$(grep -F -e "\"$d\"" -e "\"$(domain_to_hex "$d")\"" <<< "$rules")
    if [ "$(sort -u <<< "$group" | grep -c .)" -eq 5 ]; then
      echo "$group"
    else
      echo "$SCRIPT_NAME: 注意，$d 的拦截规则来源不明，没有删除" >&3
    fi
  done

  grep -E "^-A FORWARD (-d [0-9a-f.:/]+ )?-p tcp -m multiport --dports 465,587 (-m set --match-set ${LEGACY_SET}6? dst|-m comment --comment \"?$LEGACY_SET\"?) -j ACCEPT\$" <<< "$1"
}

# 输出一个协议栈的整批改动，供 iptables-restore -n 提交。$3 = remove 时只拆不建
ruleset() {
  local bin="$1" chain="$2" gmail="$GMAIL4" rej="icmp-port-unreachable" forward legacy c vmid dev d hex
  [ "$bin" = "iptables" ] || { gmail="$GMAIL6"; rej="icmp6-port-unreachable"; }
  forward=$("$bin" -w 10 -S FORWARD) || return 1
  legacy=$(legacy_rules "$forward")
  [ -z "$legacy" ] || echo "$SCRIPT_NAME: 移除上游版规则 $(grep -c . <<< "$legacy") 条（$bin）: $(grep -oE -- '--(dports|string) [^ ]+' <<< "$legacy" | sort -u | xargs)" >&3

  echo "*filter"
  echo ":$chain - [0:0]"
  # 先摘掉原有的跳转；_TMP / _OLD 是本脚本旧版切换到一半时留下的
  { grep -xE -- "-A FORWARD -j ${chain}(_TMP|_OLD)?" <<< "$forward"; echo "$legacy"; } | sed -n 's/^-A/-D/p'
  for c in "${chain}_TMP" "${chain}_OLD"; do
    ! "$bin" -w 10 -S "$c" >/dev/null 2>&1 || printf ':%s - [0:0]\n-X %s\n' "$c" "$c"
  done
  if [ "${3:-}" = "remove" ]; then
    printf -- '-X %s\nCOMMIT\n' "$chain"
    return
  fi

  # 白名单 VM 进出都豁免（网卡名由母机决定，guest 无法伪造）。桥接流量的 -i 是网桥，要用 physdev 认端口；
  # 网卡勾了 PVE 防火墙时，流量还会以 fwpr<vmid>p<n> 再过一遍 FORWARD
  for vmid in $WHITELIST_VMIDS; do
    for dev in "tap${vmid}i+" "fwpr${vmid}p+"; do
      echo "-A $chain -m physdev --physdev-in $dev -j RETURN"
      echo "-A $chain -m physdev --physdev-out $dev -j RETURN"
    done
  done

  # 禁 VM 对外 SMTP / BT（静默 DROP；ENABLE_LOG=1 时先记日志），Gmail 发信除外
  if [ -n "$DROP_PORTS" ]; then
    echo "-A $chain -d $gmail -p tcp -m multiport --dports 465,587 -j RETURN"
    [ "$ENABLE_LOG" != "1" ] || echo "-A $chain -p tcp -m multiport --dports $DROP_PORTS -m limit --limit 5/min -j LOG --log-prefix \"NG_PORT: \" --log-level 6"
    echo "-A $chain -p tcp -m multiport --dports $DROP_PORTS -j DROP"
  fi

  # 按域名拦截：SNI(443) / HTTP(80) / QUIC(UDP 443) / DNS(53)
  for d in $BLOCK_DOMAINS; do
    hex=$(domain_to_hex "$d")
    # iptables log-prefix 上限 29 字符："NG_DOMAIN(" + 域名 + "): "，域名最多 16 字符，超出截断
    [ "$ENABLE_LOG" != "1" ] || echo "-A $chain -p tcp --dport 443 -m string --string $d --algo bm -m limit --limit 5/min -j LOG --log-prefix \"NG_DOMAIN(${d:0:16}): \" --log-level 6"
    echo "-A $chain -p tcp --dport 443 -m string --string $d --algo bm -j REJECT --reject-with tcp-reset"
    echo "-A $chain -p tcp --dport 80 -m string --string $d --algo bm -j REJECT --reject-with tcp-reset"
    echo "-A $chain -p udp --dport 443 -m string --string $d --algo bm -j REJECT --reject-with $rej"
    echo "-A $chain -p udp --dport 53 -m string --hex-string $hex --algo bm -j REJECT --reject-with $rej"
    echo "-A $chain -p tcp --dport 53 -m string --hex-string $hex --algo bm -j REJECT --reject-with tcp-reset"
  done
  printf -- '-I FORWARD 1 -j %s\nCOMMIT\n' "$chain"
}

# 提交两个协议栈的改动。配置有问题时 IPv4 这一步就会被拒绝，什么都不动
commit_rules() {
  local rules4 rules6 unmark="rm -f $PARTIAL"
  exec 9>"$LOCK_FILE"
  flock -w 60 9 || { echo "$SCRIPT_NAME: 另一个实例正在运行，未动现有规则" >&2; exit 1; }
  rules4=$(ruleset iptables "$CHAIN4" "$@") && rules6=$(ruleset ip6tables "$CHAIN6" "$@") \
    || { echo "$SCRIPT_NAME: 读取现有规则失败，未动现有规则" >&2; exit 1; }
  [ ! -e "$PARTIAL" ] || unmark=true  # 更早一次失败留下的标记，这次被拒绝也不能清掉
  : > "$PARTIAL"
  iptables-restore -w 10 -n <<< "$rules4" || { $unmark; echo "$SCRIPT_NAME: 规则提交失败，未动现有规则" >&2; exit 1; }
  ip6tables-restore -w 10 -n <<< "$rules6" || { echo "$SCRIPT_NAME: IPv6 规则提交失败，IPv4 已更新" >&2; exit 1; }
}

apply_rules() {
  # 桥接流量过 netfilter（PVE 官方默认值为 1）
  modprobe br_netfilter 2>/dev/null || true
  sysctl -w net.bridge.bridge-nf-call-iptables=1  >/dev/null || { echo "sysctl 写入失败"; exit 1; }
  sysctl -w net.bridge.bridge-nf-call-arptables=1 >/dev/null || { echo "sysctl 写入失败"; exit 1; }
  sysctl -w net.bridge.bridge-nf-call-ip6tables=1 >/dev/null || { echo "sysctl 写入失败"; exit 1; }
  cat > "$SYSCTL_CONF" <<'EOF'
# vm-netguard 依赖：桥接 VM 流量过 netfilter（PVE 官方默认值）
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-arptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
EOF

  commit_rules
  echo "$SCRIPT_NAME: 规则已应用（拦截域名: ${BLOCK_DOMAINS:-无} / 禁端口: ${DROP_PORTS:-无} / 白名单: ${WHITELIST_VMIDS:-无}）"
}

# 清掉上游版的 Gmail 刷新定时器和 ipset（规则已随 commit_rules 移除）。要在放锁之前：等锁的刷新进程会把规则加回来
remove_upstream() {
  local s
  systemctl disable --now "$LEGACY_TIMER.timer" 2>/dev/null
  systemctl stop "$LEGACY_TIMER.service" 2>/dev/null
  ! systemctl is-active --quiet "$LEGACY_TIMER.timer" || { echo "$SCRIPT_NAME: 上游版定时器停不掉: $LEGACY_TIMER.timer" >&2; exit 1; }
  rm -f "/etc/systemd/system/$LEGACY_TIMER.timer" "/etc/systemd/system/$LEGACY_TIMER.service"
  systemctl reset-failed "$LEGACY_TIMER.service" 2>/dev/null
  for s in "$LEGACY_SET-tmp" "${LEGACY_SET}6-tmp" "$LEGACY_SET" "${LEGACY_SET}6"; do
    ipset destroy "$s" 2>/dev/null
  done
}

do_install() {
  # 配置先于脚本：中途断开时，节点重启后仍有完整的旧规则或新规则
  [ -z "$NEW_CONF" ] || mv -f "$NEW_CONF" "$CONF_FILE" || exit 1
  [ "$0" -ef "$INSTALL_PATH" ] || install -m 0755 "$0" "$INSTALL_PATH" || exit 1
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=VM outbound guard (platform-managed): port drop + domain block (SNI/DNS)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$INSTALL_PATH apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  remove_upstream
  exec 9>&-  # 服务启动时也要拿这把锁
  systemctl daemon-reload
  systemctl enable --now --quiet "$SCRIPT_NAME" || exit 1
  echo "$SCRIPT_NAME: 已安装（$INSTALL_PATH + $UNIT_PATH，开机自动应用）"
}

do_uninstall() {
  systemctl disable --now "$SCRIPT_NAME" 2>/dev/null
  DROP_PORTS=""  # 本组件的封堵要撤掉了，别人写的端口规则不能再按“已覆盖”删
  commit_rules remove
  remove_upstream
  rm -f "$UNIT_PATH" "$INSTALL_PATH" "$SYSCTL_CONF" "$CONF_FILE"
  systemctl daemon-reload 2>/dev/null
  # 注意：不还原 bridge-nf 内核开关（1 是 PVE 官方默认值，改回 0 会破坏 PVE 防火墙等功能）
  echo "$SCRIPT_NAME: 已卸载（bridge-nf 开关保持 PVE 默认值 1）"
}

do_status() {
  local rules4 rules6 hits4 hits6
  rules4=$(iptables  -S "$CHAIN4" 2>/dev/null | grep -c '^-A' || true)
  rules6=$(ip6tables -S "$CHAIN6" 2>/dev/null | grep -c '^-A' || true)
  # 只数拦下的：白名单和 Gmail 的 RETURN 规则也有计数
  hits4=$(iptables  -nvxL "$CHAIN4" 2>/dev/null | awk '$3 ~ /^(DROP|REJECT)$/ {s+=$1} END {print s+0}')
  hits6=$(ip6tables -nvxL "$CHAIN6" 2>/dev/null | awk '$3 ~ /^(DROP|REJECT)$/ {s+=$1} END {print s+0}')
  local svc="inactive"
  systemctl is-active "$SCRIPT_NAME" >/dev/null 2>&1 && svc="active"
  printf '{"service":"%s","rules_v4":%s,"rules_v6":%s,"hits_v4":%s,"hits_v6":%s,"domains":"%s","ports":"%s","whitelist":"%s"}\n' \
    "$svc" "${rules4:-0}" "${rules6:-0}" "${hits4:-0}" "${hits6:-0}" "$BLOCK_DOMAINS" "$DROP_PORTS" "$WHITELIST_VMIDS"
}

# 最近拦截日志（内核日志中的 NG_* 记录，需 ENABLE_LOG=1 后 apply 过才产生）
do_logs() {
  journalctl -k --since '-2 hours' --no-pager 2>/dev/null | grep -E 'NG_PORT:|NG_DOMAIN' | tail -100 && return 0
  dmesg 2>/dev/null | grep -E 'NG_PORT:|NG_DOMAIN' | tail -100
}

case "${1:-apply}" in
  apply) apply_rules; rm -f "$PARTIAL" ;;
  install) apply_rules; do_install; rm -f "$PARTIAL" ;;
  uninstall) do_uninstall; rm -f "$PARTIAL" ;;
  status) do_status ;;
  logs) do_logs ;;
  *) echo "用法: $0 [apply|install|uninstall|status|logs]"; exit 1 ;;
esac
