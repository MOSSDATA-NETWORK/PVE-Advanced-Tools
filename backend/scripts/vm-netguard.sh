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
#   vm-netguard.sh logs            查看最近 2 小时内核拦截日志
#   vm-netguard.sh check [配置]    只读预演：校验规则、对比变更、检测冲突与风险（不改规则与文件）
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
if [ "${1:-}" = "install" ] || [ "${1:-}" = "check" ]; then
  NEW_CONF="${2:-}"
fi
if [ -n "$NEW_CONF" ]; then
  if [ "${1:-}" = "check" ]; then
    if [ ! -r "$NEW_CONF" ] || ! . "$NEW_CONF" 2>/dev/null; then
      echo "CONFLICT: 无法读取配置文件: $NEW_CONF"
      echo "RESULT: conflict"
      exit 2
    fi
  else
    . "$NEW_CONF" || exit 1
  fi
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
  (journalctl -k --since '-2 hours' --no-pager 2>/dev/null || dmesg 2>/dev/null || true) | grep -E 'NG_PORT:|NG_DOMAIN' | tail -100 || true
}

# ---- 只读预演与冲突检测（绝不修改内核开关、/etc、/run、服务或 iptables 规则）----

_sorted_words() {
  local -a _arr=()
  local _w
  IFS=$' \t\r\n' read -r -a _arr <<< "$1"
  for _w in "${_arr[@]+"${_arr[@]}"}"; do
    [ -n "$_w" ] && printf '%s\n' "$_w"
  done | LC_ALL=C sort -u
}

_sorted_csv() {
  local -a _arr=()
  local _p
  IFS=',' read -r -a _arr <<< "$1"
  for _p in "${_arr[@]+"${_arr[@]}"}"; do
    [ -n "$_p" ] && printf '%s\n' "$_p"
  done | LC_ALL=C sort -u
}

_join_lines() {
  local sep="$1" out="" line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    out="${out:+${out}${sep}}${line}"
  done
  printf '%s' "$out"
}

_vm_has_tap() {
  local vmid="$1"
  if command -v ip >/dev/null 2>&1; then
    ip -o link show 2>/dev/null | grep -qE "^[0-9]+:[[:space:]]+tap${vmid}i[^:@]*[@:]"
  else
    compgen -G "/sys/class/net/tap${vmid}i*" >/dev/null 2>&1
  fi
}

_check_external_ports() {
  local ver="$1" fwd="$2" leg="$3"
  [ -n "$DROP_PORTS" ] || return 0
  local line hit_ports summary
  while IFS= read -r line; do
    [[ "$line" == "-A FORWARD "* ]] || continue
    [[ "$line" =~ ^-A\ FORWARD\ -j\ (${CHAIN4}|${CHAIN6})(_TMP|_OLD)?$ ]] && continue
    if [ -n "$leg" ] && grep -Fxq -- "$line" <<< "$leg"; then
      continue
    fi
    [[ "$line" =~ [[:space:]]-j[[:space:]]+(DROP|REJECT|ACCEPT)([[:space:]]|$) ]] || continue
    hit_ports=$(awk -v dp="$DROP_PORTS" -v rule="$line" '
      function parse_range(tok, out,    a) {
        if (tok ~ /^[0-9]+:[0-9]+$/) { split(tok, a, ":"); out[1]=a[1]+0; out[2]=a[2]+0; return 1 }
        if (tok ~ /^[0-9]+$/) { out[1]=tok+0; out[2]=tok+0; return 1 }
        return 0
      }
      BEGIN {
        nd = split(dp, dlist, ",")
        n = split(rule, tok, /[[:space:]]+/)
        for (i = 1; i < n; i++) {
          if (tok[i] == "--dport" || tok[i] == "--dports") {
            nr = split(tok[i+1], rlist, ",")
            for (j = 1; j <= nr; j++) {
              if (!parse_range(rlist[j], rr)) continue
              for (k = 1; k <= nd; k++) {
                if (!parse_range(dlist[k], dr)) continue
                if (dr[1] <= rr[2] && rr[1] <= dr[2]) {
                  if (!(dlist[k] in seen)) {
                    seen[dlist[k]] = 1
                    res = (res == "" ? dlist[k] : res "," dlist[k])
                  }
                }
              }
            }
          }
        }
        if (res != "") print res
      }')
    if [ -n "$hit_ports" ]; then
      summary="${line#-A FORWARD }"
      [ "${#summary}" -gt 120 ] && summary="${summary:0:120}..."
      echo "WARN: 已有外部规则处理相同端口 ${hit_ports}：（${ver}）${summary}"
      _CHECK_WARN=1
    fi
  done <<< "$fwd"
}

do_check() {
  local _CHECK_CONFLICT=0
  _CHECK_WARN=0
  local has_iptables=1 has_lock=0

  # 1) 变更对比：读取当前已生效 /etc/vm-netguard.conf（不存在视为全新安装）
  local cur_domains="" cur_ports="" cur_wl="" cur_log="0"
  if [ -f "$CONF_FILE" ]; then
    cur_domains=$(BLOCK_DOMAINS=""; . "$CONF_FILE" 2>/dev/null; printf '%s' "$BLOCK_DOMAINS")
    cur_ports=$(DROP_PORTS=""; . "$CONF_FILE" 2>/dev/null; printf '%s' "$DROP_PORTS")
    cur_wl=$(WHITELIST_VMIDS=""; . "$CONF_FILE" 2>/dev/null; printf '%s' "$WHITELIST_VMIDS")
    cur_log=$(ENABLE_LOG="0"; . "$CONF_FILE" 2>/dev/null; printf '%s' "${ENABLE_LOG:-0}")
  fi
  local new_log="${ENABLE_LOG:-0}"

  local cur_d_sorted new_d_sorted add_d del_d
  cur_d_sorted=$(_sorted_words "$cur_domains")
  new_d_sorted=$(_sorted_words "$BLOCK_DOMAINS")
  add_d=$(LC_ALL=C comm -13 <(printf '%s\n' "$cur_d_sorted" | grep . || true) <(printf '%s\n' "$new_d_sorted" | grep . || true) | _join_lines ",")
  del_d=$(LC_ALL=C comm -23 <(printf '%s\n' "$cur_d_sorted" | grep . || true) <(printf '%s\n' "$new_d_sorted" | grep . || true) | _join_lines ",")

  local cur_p_sorted new_p_sorted
  cur_p_sorted=$(_sorted_csv "$cur_ports")
  new_p_sorted=$(_sorted_csv "$DROP_PORTS")

  local cur_w_sorted new_w_sorted add_w del_w wl_diff=""
  cur_w_sorted=$(_sorted_words "$cur_wl")
  new_w_sorted=$(_sorted_words "$WHITELIST_VMIDS")
  add_w=$(LC_ALL=C comm -13 <(printf '%s\n' "$cur_w_sorted" | grep . || true) <(printf '%s\n' "$new_w_sorted" | grep . || true) | sed 's/^/+/' | _join_lines " ")
  del_w=$(LC_ALL=C comm -23 <(printf '%s\n' "$cur_w_sorted" | grep . || true) <(printf '%s\n' "$new_w_sorted" | grep . || true) | sed 's/^/-/' | _join_lines " ")
  [ -n "$add_w" ] && wl_diff="$add_w"
  [ -n "$del_w" ] && wl_diff="${wl_diff:+${wl_diff} }${del_w}"

  local -a changes=()
  [ -n "$add_d" ] && changes+=("新增域名 ${add_d}")
  [ -n "$del_d" ] && changes+=("移除域名 ${del_d}")
  if [ "$cur_p_sorted" != "$new_p_sorted" ]; then
    changes+=("端口 ${cur_ports:-无} → ${DROP_PORTS:-无}")
  fi
  [ -n "$wl_diff" ] && changes+=("白名单 ${wl_diff}")
  if [ "$cur_log" != "$new_log" ]; then
    changes+=("日志 ${cur_log}→${new_log}")
  fi

  if [ "${#changes[@]}" -eq 0 ]; then
    echo "CHANGE: 无变化"
  else
    local change_line="" item
    for item in "${changes[@]}"; do
      change_line="${change_line:+${change_line} | }${item}"
    done
    echo "CHANGE: ${change_line}"
  fi

  # 2) partial 标记检查
  if [ -e "$PARTIAL" ]; then
    echo "CONFLICT: 上次下发中断（存在 partial 标记），请先重新下发或人工检查"
    _CHECK_CONFLICT=1
  fi

  # 3) iptables/ip6tables 命令存在性检查
  if ! command -v iptables >/dev/null 2>&1 || ! command -v ip6tables >/dev/null 2>&1 \
     || ! command -v iptables-restore >/dev/null 2>&1 || ! command -v ip6tables-restore >/dev/null 2>&1; then
    echo "CONFLICT: 缺少 iptables"
    _CHECK_CONFLICT=1
    has_iptables=0
  fi

  # 4) 规则生成、iptables-restore --test -n 校验、规则数与 FORWARD 冲突检测
  if [ "$has_iptables" -eq 1 ]; then
    # 仅在锁文件已存在时只读持共享锁，避免在 /run 下新建任何文件
    if [ -e "$LOCK_FILE" ] && command -v flock >/dev/null 2>&1; then
      if exec 9<"$LOCK_FILE" 2>/dev/null; then
        if flock -s -w 10 9 2>/dev/null; then
          has_lock=1
        else
          exec 9<&-
        fi
      fi
    fi

    local fwd4="" fwd6="" leg4="" leg6="" rules4="" rules6="" err4="" err6="" reason=""
    local cur4=0 cur6=0 new4=0 new6=0
    fwd4=$(iptables -w 10 -S FORWARD 2>/dev/null || true)
    fwd6=$(ip6tables -w 10 -S FORWARD 2>/dev/null || true)
    cur4=$(iptables -w 10 -S "$CHAIN4" 2>/dev/null | grep -c '^-A' || true)
    cur6=$(ip6tables -w 10 -S "$CHAIN6" 2>/dev/null | grep -c '^-A' || true)

    if rules4=$(ruleset iptables "$CHAIN4" 3>/dev/null); then
      new4=$(grep -c '^-A ' <<< "$rules4" || true)
      if ! err4=$(iptables-restore --test -n <<< "$rules4" 2>&1); then
        reason=$(tr '\n' ' ' <<< "$err4" | sed 's/  */ /g; s/^ //; s/ $//')
        echo "CONFLICT: 规则校验失败(v4): ${reason:-未知错误}"
        _CHECK_CONFLICT=1
      fi
    else
      echo "CONFLICT: 规则校验失败(v4): 无法读取现有 FORWARD 链"
      _CHECK_CONFLICT=1
    fi

    if rules6=$(ruleset ip6tables "$CHAIN6" 3>/dev/null); then
      new6=$(grep -c '^-A ' <<< "$rules6" || true)
      if ! err6=$(ip6tables-restore --test -n <<< "$rules6" 2>&1); then
        reason=$(tr '\n' ' ' <<< "$err6" | sed 's/  */ /g; s/^ //; s/ $//')
        echo "CONFLICT: 规则校验失败(v6): ${reason:-未知错误}"
        _CHECK_CONFLICT=1
      fi
    else
      echo "CONFLICT: 规则校验失败(v6): 无法读取现有 FORWARD 链"
      _CHECK_CONFLICT=1
    fi

    echo "INFO: 当前链规则数 $(( ${cur4:-0} + ${cur6:-0} ))，新规则数 $(( ${new4:-0} + ${new6:-0} ))"

    # 上游 PVE-shell 版规则统计
    leg4=$(legacy_rules "$fwd4" 3>/dev/null || true)
    leg6=$(legacy_rules "$fwd6" 3>/dev/null || true)
    local n_leg4=0 n_leg6=0 n_leg=0 stacks=""
    [ -n "$leg4" ] && n_leg4=$(grep -c . <<< "$leg4" || true)
    [ -n "$leg6" ] && n_leg6=$(grep -c . <<< "$leg6" || true)
    n_leg=$(( n_leg4 + n_leg6 ))
    if [ "$n_leg" -gt 0 ]; then
      [ "$n_leg4" -gt 0 ] && stacks="v4"
      [ "$n_leg6" -gt 0 ] && stacks="${stacks:+${stacks}/}v6"
      echo "INFO: 将接管并移除上游 PVE-shell 版规则 ${n_leg} 条（${stacks}）"
    fi

    # 外部 FORWARD 规则端口重叠检测
    _check_external_ports "v4" "$fwd4" "$leg4"
    _check_external_ports "v6" "$fwd6" "$leg6"

    # DOCKER-USER 链检测
    if iptables -w 10 -S DOCKER-USER >/dev/null 2>&1 || ip6tables -w 10 -S DOCKER-USER >/dev/null 2>&1; then
      echo "WARN: 存在 DOCKER-USER 链，请确认转发规则顺序与 Docker 流量不冲突"
      _CHECK_WARN=1
    fi

    if [ "$has_lock" -eq 1 ]; then
      exec 9<&-
      has_lock=0
    fi
  fi

  # 5) pve-firewall 运行状态
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet pve-firewall 2>/dev/null; then
    echo "WARN: PVE 防火墙运行中；本组件规则插在 FORWARD 第 1 位，优先于 PVE-FW 链"
    _CHECK_WARN=1
  fi

  # 6) 其他会改转发的组件：nft 外部 forward 表、ufw / firewalld
  if command -v nft >/dev/null 2>&1; then
    local nft_tables
    nft_tables=$(nft list ruleset 2>/dev/null | awk '
      /^table[[:space:]]+/ { fam=$2; tbl=$3; if (tbl == "{") { tbl=fam; fam="ip" } }
      /hook[[:space:]]+forward/ {
        key = fam " " tbl
        if (key != "ip filter" && key != "ip6 filter" && key != "ip mangle" && key != "ip6 mangle") {
          if (!(key in seen)) { seen[key]=1; out = (out == "" ? key : out ", " key) }
        }
      }
      END { if (out != "") print out }')
    if [ -n "$nft_tables" ]; then
      echo "WARN: nft 规则集存在外部 forward 钩子表（${nft_tables}），可能与本组件叠加或冲突"
      _CHECK_WARN=1
    fi
  fi

  if command -v systemctl >/dev/null 2>&1; then
    local fw_running=""
    systemctl is-active --quiet ufw 2>/dev/null && fw_running="ufw"
    systemctl is-active --quiet firewalld 2>/dev/null && fw_running="${fw_running:+${fw_running}/}firewalld"
    if [ -n "$fw_running" ]; then
      echo "WARN: ${fw_running} 防火墙运行中，可能修改转发规则并与本组件冲突"
      _CHECK_WARN=1
    fi
  fi

  # 7) 白名单 VMID 存在性检查
  local -a wl_arr=()
  local vmid
  IFS=$' \t\r\n' read -r -a wl_arr <<< "$WHITELIST_VMIDS"
  for vmid in "${wl_arr[@]+"${wl_arr[@]}"}"; do
    [ -n "$vmid" ] || continue
    if [ ! -f "/etc/pve/qemu-server/${vmid}.conf" ] && ! _vm_has_tap "$vmid"; then
      echo "WARN: 白名单 VMID ${vmid} 在本机不存在"
      _CHECK_WARN=1
    fi
  done

  # 8) br_netfilter / bridge-nf-call-iptables 状态
  local br_val=""
  [ -r /proc/sys/net/bridge/bridge-nf-call-iptables ] && br_val=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || true)
  if [ ! -e /proc/sys/net/bridge/bridge-nf-call-iptables ] || [ "$br_val" != "1" ]; then
    echo "INFO: 下发时将开启 bridge-nf-call-*（PVE 默认值）"
  fi

  if [ "$_CHECK_CONFLICT" -ne 0 ]; then
    echo "RESULT: conflict"
    exit 2
  elif [ "$_CHECK_WARN" -ne 0 ]; then
    echo "RESULT: warn"
    exit 0
  else
    echo "RESULT: ok"
    exit 0
  fi
}

case "${1:-apply}" in
  apply) apply_rules; rm -f "$PARTIAL" ;;
  install) apply_rules; do_install; rm -f "$PARTIAL" ;;
  uninstall) do_uninstall; rm -f "$PARTIAL" ;;
  status) do_status ;;
  logs) do_logs ;;
  check) do_check ;;
  *) echo "用法: $0 [apply|install|uninstall|status|logs|check]"; exit 1 ;;
esac
