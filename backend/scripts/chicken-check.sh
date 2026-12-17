#!/bin/bash
# chicken-check.sh — PVE 虚拟机滥用检测（v18）
# 用法:
#   chicken-check --all                                批量扫描：经 guest agent 进入运行中的 VM 检查
#   chicken-check --vmid <id> [--disk] [--allow-running] 单台检查；--disk 只读检查磁盘（默认仅已关机，加 --allow-running 支持 QA 不可用的运行中 VM）
#   --forensics：取证模式，只读输出容器创建时间、文件/日志时间戳，不写结果库；--image <路径>：分析指定副本/镜像，不读 VM 配置
#   chicken-check --root <目录>                        对一个目录做同样的文件检查（测试用）
#   chicken-check --winroot <目录>                     对一个 Windows 目录做磁盘检查（测试用）
#   chicken-check --check-agent | --version
# 输出：JSON
#
# 检测内容：
#   切鸡（把 VPS 切开转卖）：Incus / LXD / NodeHatch / shlii / jeeyio、Podman 批量容器、NarwhalCloud（fuckip.me）的 Runman 与 narwhal-agent
#   卖流量程序：Honeygain、Pawns、URnetwork 等，命中任意一种即报告；只记录程序名和发现位置
#   VPS 蜜罐程序：T-Pot、Cowrie、HFish、Dionaea、Endlessh、OpenCanary、DDoSPot 等常见蜜罐套件
#   自定义特征：/etc/chicken-signatures.conf（平台下发）
#   Windows VM：Guest Agent 在线但没有 bash 时，改用 PowerShell 只读检查进程、服务、已安装程序里的卖流量程序
#   Windows 磁盘（无 GA）：临时小虚拟机用 ntfs3 只读挂载，按文件名查卖流量程序的安装目录
# 对宿主机的约束：
#   同时最多进入 4 台 VM（小机器更少）；1 分钟负载达到线程数时等待，开始 20 分钟后仍繁忙则跳过
#   磁盘 IO 高峰（/proc/pressure/io 的 full avg10 ≥ 5）时跳过，不撞进 IO 风暴窗口
#   磁盘只读接入一台临时小虚拟机，宿主机内核不解析客户的分区和文件系统，也不挂载它们；运行中 VM 优先走 LVM-thin 只读快照
#   VM 内的检查最长 10 秒，到时间自己结束
# 没查完时不会报告 clean
# 注意：nodeget-agent 是开源监控 NodeGet（github.com/NodeSeekDev/NodeGet）的正常组件，不检测

set -uo pipefail

CC_VERSION="24" # 须与后端 SCRIPT_VERSION 一致
SELF="$0"
MODE="all"
TARGET_VMID=""
VM_STATUS=""
FORCE_DISK=false
ALLOW_RUNNING=false
FORENSICS=false
IMAGE_PATH=""
# VM 内检查最长 10 秒，加上 qm 自身启动约 2 秒、每秒轮询一次结果
GA_TIMEOUT=15
HOST_ROOT="${CHICKEN_ROOT:-}" # 宿主机文件的根目录，只在测试时设置
CONF_DIR="$HOST_ROOT/etc/pve/qemu-server"
SIG_CONF="$HOST_ROOT/etc/chicken-signatures.conf"
RUN_DIR="$HOST_ROOT/run"

while [[ $# -gt 0 ]]; do
    case $1 in
        --all) MODE="all"; shift ;;
        --vmid) MODE="single"; TARGET_VMID="${2:-}"; shift 2 ;;
        --disk) FORCE_DISK=true; shift ;;
        --forensics) FORENSICS=true; FORCE_DISK=true; shift ;;
        --image) IMAGE_PATH="${2:-}"; FORCE_DISK=true; shift 2 ;;
        --allow-running) ALLOW_RUNNING=true; shift ;;
        --root) MODE="root"; TARGET_ROOT="${2:-}"; shift 2 ;;
        --forensroot) MODE="forensroot"; TARGET_ROOT="${2:-}"; shift 2 ;;
        --winroot) MODE="winroot"; TARGET_ROOT="${2:-}"; shift 2 ;;
        # 批量扫描的单台子进程：--oneline <vmid> <状态>
        --oneline) MODE="oneline"; TARGET_VMID="${2:-}"; VM_STATUS="${3:-}"; shift 3 ;;
        --check-agent) echo '{"ok":true,"agent":"installed"}'; exit 0 ;;
        --version) echo "$CC_VERSION"; exit 0 ;;
        *) shift ;;
    esac
done

# ---- 检查逻辑：两种模式共用 ----
# R = 被检查系统的根目录。在 VM 内执行时为空；磁盘模式是临时小虚拟机里的只读挂载点，此时只看文件，不看进程和网络。
# T = 文件搜索的秒数上限，P = 有文件系统没挂上。整行注释在发送前去掉，缩短命令长度。
CHECK_SCRIPT=$(grep -v '^[[:space:]]*#' <<'CHECKEOF'
live=""; [ -z "$R" ] && live=1
found=""; det=""; part="${P:-}"
# 命中：$1=代码（可带 :数量） $2=明细
hit() { found="${found}$1 "; [ -n "${2:-}" ] && det="${det}##${1%%:*}=$2"; return 0; }
# 明细：去掉分隔符，每行最多 $1 个字符，最多 $2 行，逗号连接
items() { sed 's/["\\#|,]/ /g' | cut -c1-"$1" | head -n "$2" | tr '\n' ',' | sed 's/,$//'; }
count() { grep -c . || true; }
has() { [ -e "$R$1" ] || [ -L "$R$1" ]; }
dirs() { local d; for d in "$@"; do [ -d "$R$d" ] && echo "$R$d"; done; }
list_paths() { local p; for p in "$@"; do has "$p" && printf '%s,' "$p"; done; }
list_units() { local d; d=$(dirs /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system); [ -n "$d" ] && ls $d 2>/dev/null | grep -E "$1" | sort -u; }
# 遮盖命令行里的账号、令牌、密码和较长的随机串（必须在截断之前）
# w = 一个 shell 单词：引号里和反斜杠后的空格也算在内，没有闭合的引号算到行尾
mask() {
  local q="'" w; w="(\\\\.|\"(\\\\.|[^\"\\\\])*(\"|\$)|$q[^$q]*($q|\$)|[^ \"$q&;|\\\\])+"
  sed -E "s#(://)[^/@ ]+@#\1***@#g
    s/((^|[^a-z])(bearer|basic) +)[^ ]+/\1***/Ig
    s/(( -u| --user|sshpass +-p)[ =]*)$w/\1***/g
    s/((token|secret|passw|passwd|password|pwd|key|auth|credential)[a-z_-]*[\"$q]?[ =:]+)$w/\1***/Ig" |
  LC_ALL=C awk '{ o = ""; s = $0
    while (match(s, /[A-Za-z0-9_+=-]+/)) { w = substr(s, RSTART, RLENGTH); if (RLENGTH >= 20 && w ~ /[0-9]/) w = "***"; o = o substr(s, 1, RSTART - 1) w; s = substr(s, RSTART + RLENGTH) }
    print o s }'
}

# ---- Incus / LXD / NodeHatch / shlii ----
[ -d "$R/opt/incus" ] && hit incus_dir
[ -e "$R/usr/local/bin/incushlii-agent" ] && hit incushlii_agent
[ -d "$R/var/lib/incus" ] && hit incus_data
# LXD 需有使用痕迹：Debian 12 装了 lxd 包但没初始化时也有 /var/lib/lxd 目录
{ [ -f "$R/var/lib/lxd/lxd.db" ] || [ -d "$R/var/lib/lxd/database" ] || ls "$R/var/lib/lxd/containers" "$R/var/lib/lxd/disks" 2>/dev/null | grep -v ':$' | grep -q .; } && hit lxd
ic=$(command -v incus 2>/dev/null || echo /opt/incus/bin/incus)
if [ -n "$live" ] && [ -x "$ic" ] && nh=$(timeout 2 "$ic" project list 2>/dev/null </dev/null); then
  echo "$nh" | grep -qi nodehatch && hit nodehatch_proj
  timeout 2 "$ic" config trust list 2>/dev/null </dev/null | grep -qi nodehatch && hit nodehatch_cert
fi
[ -f "$R/etc/apt/sources.list.d/zabbly-incus-stable.sources" ] && hit zabbly_incus

# ---- NodeHatch / hatch-agent（nicecloud 等切鸡面板）：agent 本体、lxcfs、存储卷与服务、安装历史，任一即计 ----
x=$(list_paths /usr/local/bin/hatch-agent /etc/hatch /opt/hatch-lxcfs /var/lib/hatch-podman /etc/systemd/system/hatch-agent.service /etc/systemd/system/hatch-lxcfs.service /etc/systemd/system/hatch-storage.service)
if [ -n "$live" ]; then
  pgrep -x hatch-agent >/dev/null 2>&1 && x="${x}process hatch-agent,"
  pgrep -f 'hatch-lxcfs/bin/lxcfs' >/dev/null 2>&1 && x="${x}process hatch-lxcfs,"
fi
# 磁盘模式下的 helper 只有 lvm 命令，用 lvm vgs 兼容两种环境
lvm vgs --noheadings -o vg_name 2>/dev/null </dev/null | awk '{print $1}' | grep -qx hatch && x="${x}vg hatch,"
[ -n "$x" ] && hit hatch_agent "$(echo "${x%,}" | items 100 10)"
x=$(ls "$R/etc/systemd/system/" 2>/dev/null | grep -iE 'incus|shlii|nodehatch')
[ -n "$x" ] && hit "svc:$(echo "$x" | count)" "$(echo "$x" | items 100 50)"

# ---- 命令历史：只认「装过 / 运行过 / 操作过」分销程序的命令，查看和测连通的不算 ----
# ① 执行了下载内容（管道给 shell、bash <(curl …)、bash -c / eval "$(curl …)"）直接计入；
# ② 否则整行按 ; && || | 拆段（引号内的不拆），去掉 sudo/env/nohup/timeout 等前缀后取命令名：
#    每段都是测连通 / 查看类（ping、dig、grep、cat、systemctl status、只看网页的 curl / wget 等）时整行不算；
# ③ 其余还要带安装或运行特征（安装脚本、chmod 加执行权限、--token / 面板地址参数、agent 程序名）才计入。
# LC_ALL=C：zsh 历史里的非法 UTF-8 会让部分 awk 中途退出。$1=关键词正则（小写，点号写成 [.]），其余=历史文件
hist_ops() {
  local kw="$1"; shift
  LC_ALL=C awk -v kw="$kw" 'function unq(x,   r, i, ch, qs) { x = substr(x, 1, 4000); r = ""; qs = ""
      for (i = 1; i <= length(x); i++) { ch = substr(x, i, 1)
        if (qs != "") { if (ch == qs) qs = ""; else if (ch == "|" || ch == ";" || ch == "&") ch = " " }
        else if (ch == q || ch == "\"") qs = ch
        r = r ch }
      return r }
  BEGIN { q = sprintf("%c", 39) }
  { l = tolower($0); if (l !~ kw) next
    sub(/^: [0-9]+:[0-9]+;/, "", l); t = unq(l)
    ex = (t ~ /[|] *(sudo( +-[^ |]+| +-[ug] +[^ |-][^ |]*)* +)?(([^ |]*\/)?env( +-[^ |]+| +[a-z_][a-z0-9_]*=[^ |]*)* +)?([^ |]*\/)?(ba|da|z|k|a)?sh[ ;&|)]/ || t ~ /[|] *(sudo( +-[^ |]+| +-[ug] +[^ |-][^ |]*)* +)?(([^ |]*\/)?env( +-[^ |]+| +[a-z_][a-z0-9_]*=[^ |]*)* +)?([^ |]*\/)?(ba|da|z|k|a)?sh$/ || t ~ /<[(] *(curl|wget)/ || t ~ /(eval|sh +-[a-z]*c) +.?[$][(] *(curl|wget)/)
    mk = 0; ro = !ex; n = split(t, seg, ";|&&|[|]")
    for (i = 1; !ex && i <= n; i++) { s = seg[i]; sub(/^[ (){}!]+/, "", s); sub(/^[^ ]*@[^ ]*[$#] */, "", s)
      while (s ~ /^(sudo|doas|time|timeout|nice|ionice|stdbuf|watch|nohup|exec|env|command|do|then|else|if|while|until) / || s ~ /^[a-z_][a-z0-9_]*=[^ ]* /) {
        if (s ~ /^command +-v/) { s = "which"; break }
        sub(/^[^ ]+ +/, "", s); while (s ~ /^-/) { if (s ~ /^-[ug] +[^ -]/) sub(/^-[ug] +[^ ]+ */, "", s); else sub(/^[^ ]+ */, "", s) }
        if (s ~ /^[0-9.]+[smhd]? /) sub(/^[^ ]+ +/, "", s) }
      sub("^[(\"" q "]+", "", s); c = s; sub(/ .*$/, "", c); sub(/^.*\//, "", c)
      if (c == "systemctl") { a = s; sub(/^[^ ]+ */, "", a); while (a ~ /^-/) sub(/^[^ ]+ */, "", a); sub(/ .*$/, "", a)
        if (a ~ /^(status|is-active|is-enabled|is-failed|cat|show|list-units|list-unit-files)$/) continue }
      if (c == "curl" || c == "wget") { d = " " s " "; nd = gsub(/( -[a-z0-9]*o|--output(-document)?)[ =]*.?(\/dev\/null|-).?[ )]/, " ", d)
        gsub(/[0-9&]?> *.?\/dev\/null.?/, " ", d); gsub(/[0-9]?>&[0-9]/, " ", d); u = d; gsub(q "[^" q "]*" q, " ", d); gsub(/"[^"]*"/, " ", d)
        if (d ~ / -[a-z0-9]*o|--output|--remote-name|>/) { ro = 0; if (s ~ kw) mk = 1 }
        else if (c == "wget" && !nd && d !~ /--spider/ && u ~ /:\/\/[^\/ ]+\/[^ ]*[^\/ ]/) ro = 0
        continue }
      if (c != "" && c !~ /^(done|fi|esac|for|read|true|false|sleep|clear|wait|exit|ping6?|fping|mtr|traceroute6?|tracepath6?|nexttrace|besttrace|tcping|httping|dig|kdig|drill|nslookup|host|getent|resolvectl|whois|nc|ncat|netcat|telnet|tcpdump|grep|egrep|fgrep|zgrep|rg|ag|awk|echo|printf|cat|zcat|less|more|head|tail|sort|uniq|wc|cut|tr|column|jq|history|man|which|whereis|type|ps|pgrep|pidof|find|locate|ls|ll|stat|file|du|ss|netstat|lsof|journalctl|cd|pwd)$/) ro = 0 }
    if (!ro && (ex || mk || l ~ /install[.]sh|[\/._-]install[.? \/]|[\/._-]install$|[^\/:]\/[^ ?#\/]*[.](sh|py)[^a-z0-9_]|[^\/:]\/[^ ?#\/]*[.](sh|py)$|^(ba|da|z|k|a)?sh +[^ ;&|]*[.]sh|[ ;&|(](ba|da|z|k|a)?sh +[^ ;&|]*[.]sh|python[0-9.]* +[^ ;&|]*[.]py|-[a-z]*o *[^ ]*[.](sh|py)|chmod +([ugoa]*[+][rwx]*x|[0-7][0-7][0-7])|--token|panel_url|platform_url|incushlii|runman-agent|narwhal-agent|nodehatch[^.]|nodehatch$|egress-agent|\/opt\/jeeyio/)) print }' "$@" 2>/dev/null </dev/null
}
HF=()
for h in "$R"/root/.*_history "$R"/root/.zhistory "$R"/root/.histfile "$R"/home/*/.*_history "$R"/home/*/.zhistory "$R"/home/*/.histfile; do [ -f "$h" ] && HF+=("$h"); done
x=$(hist_ops 'shlii[.]io|incushlii|nodehatch|jeeyio[.](com|net|install)|/opt/jeeyio' "${HF[@]}")
[ -n "$x" ] && hit "hist:$(echo "$x" | count)" "$(echo "$x" | mask | items 100 20)"
x=$(hist_ops 'hatch-agent|install-hatch|nicecloud[.]click' "${HF[@]}")
[ -n "$x" ] && hit "hatch_hist:$(echo "$x" | count)" "$(echo "$x" | mask | items 100 10)"
if [ -n "$live" ]; then
  x=$(ss -tnp 2>/dev/null | grep -iE 'incushlii|shlii|nodehatch')
  [ -n "$x" ] && hit "net:$(echo "$x" | count)" "$(echo "$x" | items 100 20)"
  # 8443 很多软件都用，只认 incusd 在监听
  ss -tlnp 2>/dev/null | grep ':8443' | grep -qi incusd && hit api_8443
fi

# ---- 配置文件里的 jeeyio 域名与 NarwhalCloud 对接地址：只扫一遍，系统配置在前、家目录最后 ----
# 只按域名匹配，不看 IP（Cloudflare 共享地址会误判）。二进制文件、日志、访问记录里的域名只说明有人访问过，不算；命令历史在上面逐条判断。
# 配置文件都很小，跳过 1 MB 以上的文件：一个大日志就能用完搜索时间，并加重 VM 和宿主机的磁盘负载
# BusyBox grep 可能不支持 -I，先探测
gI=""; [ "$(echo x | grep -I -c x 2>/dev/null)" = "1" ] && gI="-I"
d=$(dirs /etc /usr/local/etc /opt /root /home)
hits=""
[ -n "$d" ] && hits=$( { timeout "${T:-5}" find -H $d -type f -size -1024k -exec grep -ilE $gI 'jeeyio\.(com|net)|hosting\.fuckip\.me|narwhal-cloud/runman-agent' {} + 2>/dev/null </dev/null; [ $? -gt 2 ] && echo "$R/TIMEOUT"; } | sed "s#^$R##" |
  grep -ivE '\.log([.-][0-9-]+)?$|/\.[^/]*_history$|/\.zhistory$|/\.histfile$|\.(jsonl|ndjson)([.-][0-9-]+)?$|^/(etc|opt|root|usr/local/etc|home/[^/]+)/(.*/)?(audit|logs?)/')
# 没搜完：没有发现不等于干净
case "$hits" in */TIMEOUT) part=1 ;; esac
hits=$(echo "$hits" | grep -vx /TIMEOUT | head -60)
hits_with() { echo "$hits" | grep . | while IFS= read -r f; do grep -qiE "$1" "$R$f" 2>/dev/null </dev/null && echo "$f"; done; }
x=$( { [ -n "$live" ] && ps -eo args 2>/dev/null | grep -iE 'jeeyio\.(com|net)' | grep -v grep | mask; hits_with 'jeeyio\.(com|net)' | head -20; } )
[ -n "$x" ] && hit "jeeyio:$(echo "$x" | count)" "$(echo "$x" | items 100 40)"

# ---- Podman 批量容器：有代理核心，且同一镜像 ≥3 个容器或 ≥2 个容器开放 SSH 22 端口（自用的各种不同容器不算）----
pl=""
if [ -n "$live" ]; then
  if command -v podman >/dev/null 2>&1; then
    pl=$(timeout 3 podman ps --format '{{.Image}}|{{.Ports}}' 2>/dev/null </dev/null)
    case $? in 124|137|143) part=1 ;; esac
  fi
  pc=$(echo "$pl" | count)
  if [ "$pc" -ge 2 ] && { pgrep -x sing-box || pgrep -x xray; } >/dev/null 2>&1; then
    top=$(echo "$pl" | grep . | cut -d'|' -f1 | sort | uniq -c | sort -rn | head -1)
    tn=$(echo "$top" | awk '{print $1}')
    # 端口列形如 "22/tcp"、"0.0.0.0:2201->22/tcp"、"->22-23/tcp"；前缀限定避免误中 2222/tcp
    sn=$(echo "$pl" | cut -d'|' -f2- | grep -cE '(^|[ ,>-])22(/tcp|-[0-9]+/tcp)')
    { [ "${tn:-0}" -ge 3 ] || [ "${sn:-0}" -ge 2 ]; } && hit podman_split "$(echo "$top" | awk '{print $2" x"$1}' | items 100 1),ssh22 x${sn:-0},running $pc"
  fi
else
  cs="$R/var/lib/containers/storage"
  if ls "$cs/overlay" 2>/dev/null | grep -q . && { [ -f "$R/usr/local/bin/sing-box" ] || [ -f "$R/usr/bin/sing-box" ] || [ -f "$R/usr/local/bin/xray" ] || [ -f "$R/usr/bin/xray" ]; }; then
    top=$(grep -oE '"image":[[:space:]]*"[0-9a-f]{64}"' "$cs/overlay-containers/containers.json" 2>/dev/null | sort | uniq -c | sort -rn | head -1)
    tn=$(echo "$top" | awk '{print $1}')
    if [ "${tn:-0}" -ge 3 ]; then
      id=$(echo "$top" | grep -oE '[0-9a-f]{64}')
      # 只在同一镜像对象内（不跨 "}"）找名称
      nm=$(grep -oE "\"id\":[[:space:]]*\"$id\"[^}]*\"names\":[[:space:]]*\[\"[^\"]+" "$cs/overlay-images/images.json" 2>/dev/null | head -1 | sed 's/.*\["//')
      hit podman_split "$(echo "${nm:-${id:0:12}} x$tn" | items 100 1)"
    fi
  fi
fi

# ---- NarwhalCloud（fuckip.me）分销程序：两代 agent 的专有路径 / 服务 / 进程，任一即计 ----
# runman = runman-agent（Rust）。只剩 /var/lib/runman-agent 说明装过、已卸载。rfw、8792 端口、lxcfs 另有通用用途，不单独计
x=$(list_paths /usr/local/bin/runman-agent /etc/runman-agent /var/lib/runman-agent /run/runman-agent /etc/systemd/system/runman-agent.service \
  /etc/systemd/system/lxcfs.service.d/runman.conf /etc/sysctl.d/90-runman.conf /etc/modules-load.d/runman.conf)
if [ -n "$live" ]; then
  pgrep -x runman-agent >/dev/null 2>&1 && x="${x}process runman-agent,"
  n=$(ps -eo args 2>/dev/null | grep -cE '[[:space:]]__supervise[[:space:]]+[^[:space:]]*runtime\.json'); [ "${n:-0}" -gt 0 ] && x="${x}running instances $n,"
  n=$(ls /run/systemd/transient 2>/dev/null | grep -cE '^runman-.+\.service$'); [ "${n:-0}" -gt 0 ] && x="${x}instance units $n,"
  [ -e /sys/class/net/rmbr0 ] && x="${x}bridge rmbr0,"
  timeout 2 nft list tables 2>/dev/null </dev/null | grep -qE '^table (inet|bridge) runman$' && x="${x}nft table runman,"
fi
u=$(list_units '^runman-[^ ]*\.(service|timer|socket)$' | grep -vE '^runman-(agent|podman-forwarding)\.service$' | head -5 | tr '\n' ',')
[ -n "$u" ] && x="${x}units $u"
if [ -n "$x" ]; then
  n=$(ls "$R/var/lib/runman-agent/instances" 2>/dev/null | count); [ "${n:-0}" -gt 0 ] && x="${x}instance dirs $n,"
  grep -qsE '^[[:space:]]*token[[:space:]]*=[[:space:]]*"[^"]+"' "$R/etc/runman-agent/config.toml" && x="${x}platform token set,"
  hit runman "$(echo "${x%,}" | sed 's/["\\#|]/ /g' | cut -c1-400)"
fi
# narwhal_agent = 旧版 narwhal-agent（Go），含它的 podman / Incus / KVM 后端卸载后留下的状态
x=$(list_paths /opt/narwhal-agent /var/lib/narwhal-agent /etc/narwhal-agent /etc/systemd/system/narwhal-agent.service /etc/sysctl.d/99-narwhalcloud.conf \
  /etc/systemd/system/runman-podman-forwarding.service /usr/local/sbin/runman-podman-forwarding /etc/modules-load.d/runman-incus.conf \
  /etc/containers/registries.conf.d/99-runman-mirror.conf /etc/containers/networks/narwhal-net.json)
if [ -n "$live" ]; then
  pgrep -x narwhal-agent >/dev/null 2>&1 && x="${x}process narwhal-agent,"
  [ -e /sys/class/net/narwhal-net ] && x="${x}bridge narwhal-net,"
fi
grep -qs narwhalcloud "$R/var/lib/containers/storage/overlay-images/images.json" "$R/data/containers/storage/overlay-images/images.json" && x="${x}podman images narwhalcloud,"
[ -e "$R/xfs_disk.img" ] && grep -qs 'graphroot = "/data/containers/storage"' "$R/etc/containers/storage.conf" && x="${x}podman storage /xfs_disk.img,"
grep -qsF '8792/api/vm-status' "$R"/opt/vm-images/instances/*/cloudinit/user-data </dev/null && x="${x}/opt/vm-images cloud-init vm-status,"
u=$(list_units '^narwhal-agent[^ ]*\.(service|timer|socket)$' | grep -vx 'narwhal-agent.service' | head -5 | tr '\n' ',')
[ -n "$u" ] && x="${x}units $u"
[ -n "$x" ] && hit narwhal_agent "$(echo "${x%,}" | sed 's/["\\#|]/ /g' | cut -c1-400)"
# panel_run = 服务 / 代理配置里的品牌名，或配置目录里的平台对接地址（家目录下的隐藏文件只说明查过资料，不算）
d=$(dirs /etc/systemd/system /usr/local/etc)
x=$( { [ -n "$d" ] && grep -rioE $gI 'narwhalcloud|fuckip' $d 2>/dev/null </dev/null | sed "s#^$R##" | head -3; hits_with 'hosting\.fuckip\.me|narwhal-cloud/runman-agent' | grep -vE '^/(root|home/[^/]+)/\.' | head -5; } )
[ -n "$x" ] && hit panel_run "$(echo "$x" | items 80 8)"
x=$(hist_ops 'narwhal-?cloud|fuckip|runman-agent|narwhal-agent' "${HF[@]}")
[ -n "$x" ] && hit "panel_hist:$(echo "$x" | count)" "$(echo "$x" | mask | items 90 3)"

# ---- 卖流量程序：命中任意一种即计，只记录程序名和发现位置 ----
# 输入每行「来源 名称」。从单词开头匹配：yournetwork、upsclient、learnfm 不算；pawns 要整词（pawnshop 不算）；myst 只认完全相同。
# squid 是通用软件，只在发现其他卖流量程序时一并列出
# grass 与地图软件 GRASS GIS 等重名，单独一个 grass 不算：只认确认过的镜像、桌面版程序和它留下的文件。dockweb 是同时挂 Grass 等多种插件的镜像
farm() { LC_ALL=C awk '
  function add(k, s) { if (!(k in src)) { ord[++m] = k; src[k] = s } else if (index("/" src[k] "/", "/" s "/") == 0) src[k] = src[k] "/" s }
  BEGIN { n = split("packetstream=packetstream|psclient repocket=repocket traffmonetizer=traffmonetizer proxyrack=proxyrack mysterium=mysterium earnfm=earnfm peer2profit=peer2profit|p2pclient honeygain=honeygain idlepay=idlepay pawns=pawns([^a-z]|$) urnetwork=urnetwork earnapp=earnapp packetshare=packetshare bitping=bitping(d|[^a-z/]|$) grass=getgrass|grass[-_]?(node|desk|miner|community-node)|fungyx/better-grass|carbon2029/dockweb|(mrcolorrain|camislav|sicnull|217heidai|alone|cyrus0880|autonomylabxyz|double2trouble)/grass([:@]|$)", p, " ") }
  { s = $1; v = tolower($0); sub(/^[^ ]+ +/, "", v)
    for (i = 1; i <= n; i++) { e = index(p[i], "="); if (v ~ ("(^|[^a-z])(" substr(p[i], e + 1) ")")) add(substr(p[i], 1, e - 1), s) }
    if (v == "myst") add("mysterium", s)
    if (v ~ /(^|\/)ubuntu\/squid([:@]|$)/ || v == "squid-proxy") add("squid", s) }
  END { if (m > (("squid" in src) ? 1 : 0)) for (i = 1; i <= m; i++) print ord[i] " " src[ord[i]] }'; }
# 装在系统里的程序：$1=名称，其余=它的文件，有一个就算
left() { local n="$1" f; shift; for f in "$@"; do { [ -e "$f" ] || [ -L "$f" ]; } && echo "files $n" && break; done; }
# 容器看 Docker / Podman 自己的记录文件：只取镜像名和容器名，不读环境变量和命令
dr=$(grep -ohE '"data-root"[[:space:]]*:[[:space:]]*"[^"]+' "$R/etc/docker/daemon.json" 2>/dev/null </dev/null | sed 's/.*"//')
x=$( {
  { grep -ohE '"(Image|Name)":"[^"]*' "$R"{/var/lib/docker,"${dr:-/none}",/var/snap/docker/common/var-lib-docker,/root/.local/share/docker,/home/*/.local/share/docker}/containers/*/config.v2.json
    grep -ohE '\\"(image-name|name)\\":\\"[^"\\]*' "$R"/{var/lib,root/.local/share,home/*/.local/share}/containers/storage/*-containers/containers.json; } 2>/dev/null </dev/null | sed -E 's/^.*"[:\\]+"\/*//; s/^/container /'
  [ -n "$live" ] && cat /proc/[0-9]*/comm 2>/dev/null | sed 's/^/process /'
  grep -hE '^[[:space:]]*image:' "$R"/opt/stacks/*/{docker-,}compose.y*ml 2>/dev/null </dev/null | sed -E "s/^[[:space:]]*image:[[:space:]]*//; s/[\"']//g; s/[[:space:]].*$//; s/^/compose /"
  left urnetwork "$R"/usr/local/bin/urnetwork "$R"/usr/local/bin/urnet-tools "$R"/opt/urnetwork-miner "$R"/root/deploy-urnetwork.sh "$R"/{root,home/*}/{.urnetwork,.local/share/urnetwork-provider,.config/systemd/user/urnetwork.service}
  left earnapp "$R"/usr/bin/earnapp "$R"/etc/earnapp
  left bitping "$R"/{root,home/*}/{.local/bin/bitpingd,bin/bitpingd,.bitpingd}
  left getgrass "$R"/usr/lib/{Grass,grass-desktop} "$R"/{root,home/*}/.local/share/io.getgrass.desktop
} | farm)
[ -n "$x" ] && hit "farm:$(echo "$x" | count)" "$(echo "$x" | items 100 20)"

# ---- VPS 蜜罐程序：T-Pot / Cowrie / HFish / Dionaea / Endlessh / OpenCanary / DDoSPot 等 ----
# 从单词开头匹配并限定明确蜜罐名或官方镜像名，避免误报普通安全工具与正常业务
honeypot() { LC_ALL=C awk '
  function add(k, s) { if (!(k in src)) { ord[++m] = k; src[k] = s } else if (index("/" src[k] "/", "/" s "/") == 0) src[k] = src[k] "/" s }
  BEGIN { n = split("tpot=dtagdevsec/|tpotce|t-pot|tpot([._-]|$) cowrie=cowrie kippo=kippo dionaea=dionaea endlessh=endlessh opencanary=opencanary honeyd=honeyd([^a-z]|$) conpot=conpot honeytrap=honeytrap|h0neytr4p heralding=heralding mailoney=mailoney glastopf=glastopf tanner=mushorg/tanner|dtagdevsec/tanner snare=mushorg/snare|dtagdevsec/snare adbhoney=adbhoney ddospot=ddospot hfish=threatbook/hfish|hfish([^a-z]|$) hellpot=hellpot beelzebub=beelzebub medpot=medpot log4pot=log4pot wordpot=wordpot redishoneypot=redishoneypot citrixhoneypot=citrixhoneypot sentrypeer=sentrypeer ssh-honeypot=ssh[-_]?honeypot|sshesame", p, " ") }
  { s = $1; v = tolower($0); sub(/^[^ ]+ +/, "", v)
    for (i = 1; i <= n; i++) { e = index(p[i], "="); if (v ~ ("(^|[^a-z])(" substr(p[i], e + 1) ")")) add(substr(p[i], 1, e - 1), s) } }
  END { for (i = 1; i <= m; i++) print ord[i] " " src[ord[i]] }'; }
x=$( {
  { grep -ohE '"(Image|Name)":"[^"]*' "$R"{/var/lib/docker,"${dr:-/none}",/var/snap/docker/common/var-lib-docker,/root/.local/share/docker,/home/*/.local/share/docker}/containers/*/config.v2.json
    grep -ohE '\\"(image-name|name)\\":\\"[^"\\]*' "$R"/{var/lib,root/.local/share,home/*/.local/share}/containers/storage/*-containers/containers.json; } 2>/dev/null </dev/null | sed -E 's/^.*"[:\\]+"\/*//; s/^/container /'
  [ -n "$live" ] && cat /proc/[0-9]*/comm 2>/dev/null | sed 's/^/process /'
  grep -hE '^[[:space:]]*image:' "$R"/opt/stacks/*/{docker-,}compose.y*ml "$R"/opt/tpot/etc/compose/*.y*ml "$R"/opt/tpot/{docker-,}compose.y*ml 2>/dev/null </dev/null | sed -E "s/^[[:space:]]*image:[[:space:]]*//; s/[\"']//g; s/[[:space:]].*$//; s/^/compose /"
  list_units '^(tpot|cowrie|kippo|dionaea|endlessh|opencanary|honeyd|conpot|honeytrap|heralding|mailoney|hfish|beelzebub|hellpot|sshesame|ddospot)[^ ]*\.service$' | sed 's/^/service /'
  left tpot "$R"/opt/tpot "$R"/data/tpot "$R"/etc/tpot
  left cowrie "$R"/opt/cowrie "$R"/home/cowrie/cowrie "$R"/etc/cowrie
  left kippo "$R"/opt/kippo
  left dionaea "$R"/opt/dionaea "$R"/etc/dionaea
  left endlessh "$R"/etc/endlessh "$R"/usr/local/bin/endlessh
  left opencanary "$R"/etc/opencanaryd "$R"/root/.opencanary.conf
  left honeyd "$R"/etc/honeyd "$R"/etc/honeypot/honeyd.conf
  left conpot "$R"/opt/conpot
  left honeytrap "$R"/opt/honeytrap "$R"/etc/honeytrap
  left heralding "$R"/opt/heralding
  left mailoney "$R"/opt/mailoney
  left glastopf "$R"/opt/glastopf
  left hfish "$R"/opt/hfish "$R"/usr/share/hfish
} | honeypot)
[ -n "$x" ] && hit "honeypot:$(echo "$x" | count)" "$(echo "$x" | items 100 20)"

# 有发现时附带部署时间线：容器 Created + 关键程序文件 mtime，供处置时判断什么时候装的（名字和时间，不含敏感内容）
if [ -n "$found" ]; then
  tl=""
  for c in "$R"/var/lib/docker/containers/*/config.v2.json; do
    [ -f "$c" ] || continue
    cn=$(grep -oE '"Name":"[^"]*"' "$c" | head -1 | cut -d'"' -f4 | tr -d '/')
    cr=$(grep -oE '"Created":"[^"]*"' "$c" | head -1 | cut -d'"' -f4 | cut -c1-16 | tr 'T' ' ')
    [ -n "$cr" ] && tl="$tl$cn=$cr,"
  done
  for p in /usr/bin/earnapp /etc/earnapp /usr/local/bin/urnetwork /usr/local/bin/bitpingd; do
    [ -e "$R$p" ] && tl="$tl$(basename "$p")@$(stat -c %y "$R$p" 2>/dev/null | cut -c1-16),"
  done
  [ -n "$tl" ] && { found="${found}timeline "; det="${det}##timeline=$(echo "${tl%,}" | sed 's/["\\#|]/ /g' | cut -c1-600)"; }
fi
CHECKEOF
)

# 自定义特征：平台下发，每行「类型|值|名称」，类型为 path / service / history。值和名称只接受白名单字符，其余行跳过
sig_clean() { case "$1" in *[!A-Za-z0-9._/~:-]*|"") return 1 ;; esac; }
custom_checks() {
    [ -f "$SIG_CONF" ] || return 0
    local t v n
    while IFS='|' read -r t v n; do
        sig_clean "$v" || continue
        sig_clean "$n" || n="custom"
        case "$t" in
            path)    case "$v" in *..*) ;; *) echo "has '$v' && hit sigp:$n" ;; esac ;;
            service) echo "if [ -n \"\$live\" ]; then systemctl is-active --quiet '$v' 2>/dev/null; else ls \"\$R/etc/systemd/system/\" 2>/dev/null | grep -qiF -- '$v'; fi && hit sigs:$n" ;;
            history) echo "[ \${#HF[@]} -gt 0 ] && grep -qiF -- '$v' \"\${HF[@]}\" 2>/dev/null </dev/null && hit sigh:$n" ;;
        esac
    done < "$SIG_CONF"
}

check_script() {
    printf '%s\n' "$CHECK_SCRIPT"
    custom_checks
    echo 'if [ -n "$found" ]; then echo "FOUND:$found$det"; elif [ -n "$part" ]; then echo PARTIAL; else echo CLEAN; fi'
}

# ---- 宿主机侧 ----
THREADS=$(nproc)
host_busy() { awk -v n="$THREADS" '{ exit !($1 >= n) }' /proc/loadavg; }
# 繁忙时等待，到 CHICKEN_WAIT_UNTIL（秒级时间戳）为止。空行会由主进程写到标准输出，连接断开时整个扫描随之结束
wait_idle() {
    while host_busy; do
        [ "$(date +%s)" -lt "${CHICKEN_WAIT_UNTIL:-0}" ] || return 1
        echo
        sleep 10
    done
}

# IO 风暴门控：/proc/pressure/io 的 full avg10 持续偏高说明磁盘正处于高峰窗口（实测平静期约 1.5、风暴期 10+）。
# 此时磁盘扫描（挂载整盘 find+grep）又慢又会加重风暴，直接跳过
IO_STORM_AVG10="${CHICKEN_IO_STORM_AVG10:-5}"
io_storm() {
    local line avg
    line=$(grep '^full ' "$HOST_ROOT/proc/pressure/io" 2>/dev/null) || return 1
    avg=${line#*avg10=}; avg=${avg%% *}
    awk -v a="$avg" -v t="$IO_STORM_AVG10" 'BEGIN { exit !(a+0 >= t) }'
}

# 风暴期等待，到 CHICKEN_WAIT_UNTIL 仍不平静才放弃；返回 0 = 仍在风暴
io_storm_wait() {
    while io_storm; do
        [ "$(date +%s)" -lt "${CHICKEN_WAIT_UNTIL:-0}" ] || return 0
        echo
        sleep 10
    done
    return 1
}

# 读取 VM 配置的当前段（快照段之前）和 UUID。读不到就不知道是哪台 VM，不能记录结果
load_conf() {
    CONF=$(sed '/^\[/,$d' "$CONF_DIR/$TARGET_VMID.conf" 2>/dev/null) && [ -n "$CONF" ] || { ev="no_config"; return 1; }
    UUID=$(grep '^smbios1:' <<<"$CONF" | grep -oE 'uuid=[0-9a-fA-F-]{36}' | head -1 | cut -d= -f2 | tr 'A-F' 'a-f')
    return 0 # 没有 UUID 的 VM 也要检查
}

# 以下检查函数把结果写入 st（状态）、m（方式）、ev（证据）
set_result() { # 检查的输出 → 结果；$2=没有有效输出或没查完时的状态 $3=没有有效输出时的证据
    case "$1" in
        *FOUND:*)   st="detected"; ev="${1#*FOUND:}"; ev="${ev%%$'\n'*}" ;;
        *PARTIAL*)  st="$2"; ev="check_incomplete" ;;
        *CLEAN*)    st="clean"; ev="" ;;
        *)          st="$2"; ev="$3" ;;
    esac
}

# Windows 检查（PowerShell）：与 Linux 版同一批卖流量程序名单，只读进程、服务、已安装程序
# 以 UTF-16LE base64 传给 powershell -EncodedCommand，避免多层引号转义
WIN_PS=$(cat <<'PSEOF'
$ErrorActionPreference = 'SilentlyContinue'
$kw = 'honeygain','traffmonetizer','repocket','earnapp','urnetwork','bitping','packetstream','proxyrack','peer2profit','packetshare','earnfm','mysterium','pawns'
$hits = @()
$procs = Get-Process | ForEach-Object { $_.Name }
$svcs = Get-CimInstance Win32_Service | ForEach-Object { $_.Name + ' ' + $_.PathName }
$apps = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | ForEach-Object { $_.DisplayName }
foreach ($k in $kw) {
  if ($procs -match $k) { $hits += "$k process" }
  if ($svcs -match $k) { $hits += "$k service" }
  if ($apps -match $k) { $hits += "$k installed" }
}
if ($hits.Count -gt 0) { Write-Output ("FOUND:farm:" + $hits.Count + " ##farm=" + ($hits -join ',')) } else { Write-Output 'CLEAN' }
PSEOF
)

# Windows 磁盘检查：在临时小虚拟机里跑，R=只读挂载点。按文件名/目录名找卖流量程序，注册表不解析
WIN_DISK_CHECK=$(cat <<'WINEOF'
R="${R:-/sysroot}"
dirs=()
for p in "$R/Program Files" "$R/Program Files (x86)" "$R/ProgramData" "$R"/Users/*/AppData; do [ -d "$p" ] && dirs+=("$p"); done
x=""; part="${P:-}"
if [ ${#dirs[@]} -gt 0 ]; then
  raw=$(timeout "${T:-60}" find "${dirs[@]}" -maxdepth 4 2>/dev/null </dev/null)
  [ $? -eq 124 ] && part=1
  x=$(echo "$raw" | grep -iE 'honeygain|traffmonetizer|repocket|earnapp|urnetwork|bitping|packetstream|proxyrack|peer2profit|packetshare|earnfm|mysterium|pawns([^a-z]|$)' | sed "s#^$R##" | sort -u | head -60)
fi
n=0; det=""
for k in honeygain traffmonetizer repocket earnapp urnetwork bitping packetstream proxyrack peer2profit packetshare earnfm mysterium pawns; do
  echo "$x" | grep -qiE "$k([^a-z]|\$|/)" || continue
  n=$((n + 1)); det="$det$k files,"
done
if [ -n "$det" ]; then echo "FOUND:farm:$n ##farm=${det%,}"
elif [ -n "$part" ]; then echo PARTIAL
else echo CLEAN; fi
WINEOF
)

# 离线取证（只读）：容器创建时间、程序文件与日志时间戳，用于确定滥用程序的部署时间线
FORENSICS_CHECK=$(cat <<'FEOF'
R="${R:-/sysroot}"
echo "== Docker 容器（创建时间 / 配置写入时间 / 镜像）=="
for c in "$R"/var/lib/docker/containers/*/config.v2.json; do
  [ -f "$c" ] || continue
  name=$(grep -oE '"Name":"[^"]*"' "$c" | head -1 | cut -d'"' -f4)
  created=$(grep -oE '"Created":"[^"]*"' "$c" | head -1 | cut -d'"' -f4)
  imgs=$(grep -oE '"Image":"[^"]*"' "$c" | cut -d'"' -f4)
  img=$(echo "$imgs" | grep -v '^sha256:' | head -1)
  [ -z "$img" ] && img=$(echo "$imgs" | head -1)
  mt=$(stat -c '%y' "$c" 2>/dev/null)
  echo "容器 ${name:-?}: created=${created:-?} 配置mtime=${mt:-?} 镜像=${img:-?}"
done | head -40
echo "== 卖流量程序文件时间 =="
for p in /usr/bin/earnapp /etc/earnapp /usr/local/bin/urnetwork /usr/local/bin/urnet-tools /opt/urnetwork-miner /root/deploy-urnetwork.sh /usr/local/bin/bitpingd /usr/lib/Grass /usr/lib/grass-desktop; do
  [ -e "$R$p" ] && stat -c '%y %n' "$R$p" 2>/dev/null
done
echo "== Docker 目录与系统日志时间 =="
for p in /var/lib/docker /var/lib/docker/image/overlay2 /var/log/apt/history.log /var/log/dpkg.log /var/log/auth.log /root/.bash_history; do
  [ -e "$R$p" ] && stat -c '%y %n' "$R$p" 2>/dev/null
done
echo "== 相关开机自启项 =="
ls "$R"/etc/systemd/system 2>/dev/null | grep -iE 'honeygain|traffmonetizer|repocket|earnapp|urnetwork|bitping|packetstream|proxyrack|peer2profit|packetshare|earnfm|mysterium|pawns'
FEOF
)

check_vm_ga() {
    local b64 out
    b64=$(check_script | base64 | tr -d '\n')
    # timeout 在 VM 内执行：宿主机这边中断后，VM 里的检查也会自己结束
    out=$(timeout "$GA_TIMEOUT" qm guest exec "$1" -- timeout 10 bash -c "R=; eval \"\$(echo $b64 | base64 -d)\"" 2>/dev/null)
    m="ga"
    if grep -qE '"exitcode"[[:space:]]*:[[:space:]]*(124|137|143)' <<<"$out"; then
        out="PARTIAL"
    else
        out=$(grep -o '"out-data"[[:space:]]*:[[:space:]]*"[^"]*"' <<<"$out" | sed 's/^[^:]*:[[:space:]]*"//; s/"$//; s/\\n//g')
    fi
    if [ -z "$out" ]; then
        # bash 不存在：Windows 的 Guest Agent 一样能执行命令。先用 cmd.exe 确认是 Windows 且 GA 可用，再跑 PowerShell 检查
        local win b64ps
        win=$(timeout "$GA_TIMEOUT" qm guest exec "$1" -- cmd.exe /c ver 2>/dev/null)
        if grep -q '"out-data"' <<<"$win"; then
            b64ps=$(printf '%s' "$WIN_PS" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
            out=$(timeout 45 qm guest exec "$1" -- powershell.exe -NoProfile -NonInteractive -EncodedCommand "$b64ps" 2>/dev/null)
            out=$(grep -o '"out-data"[[:space:]]*:[[:space:]]*"[^"]*"' <<<"$out" | sed 's/^[^:]*:[[:space:]]*"//; s/"$//; s/\\n//g; s/\\r//g')
        fi
    fi
    # 没有有效输出：执行被禁用或超时，bash 与 cmd.exe 都拿不到结果
    set_result "$out" needs_disk_scan ga_exec_disabled
}

# ---- 磁盘模式：检查一台已关机 VM ----
# 磁盘内容由客户控制，恶意的文件系统可以让内核崩溃，所以宿主机内核不解析它。
# 用宿主机自己的内核和几个常用工具拼一个内存系统，由 QEMU 启动成临时小虚拟机，客户磁盘只读接入，查完即销毁。
# 宿主机上不装软件、不挂载、不占用 nbd 设备。
WORK=""
HELPER_PID=""
TEMP_LVM_SNAPS=()
disk_cleanup() {
    [ -n "$HELPER_PID" ] && kill "$HELPER_PID" 2>/dev/null && wait "$HELPER_PID" 2>/dev/null
    if [ "${#TEMP_LVM_SNAPS[@]}" -gt 0 ]; then
        local snap
        for snap in "${TEMP_LVM_SNAPS[@]}"; do
            lvremove -f "$snap" >/dev/null 2>&1 || true
        done
        TEMP_LVM_SNAPS=()
    fi
    [ -n "$WORK" ] && rm -rf -- "${WORK:?}"
    HELPER_PID=""; WORK=""
}

# 小虚拟机里的第一个程序：找到 Linux 系统，按它的 fstab 只读挂好，跑同一份检查，结果写到串口
HELPER_INIT=$(cat <<'INITEOF'
#!/bin/bash
export PATH=/bin
mkdir -p /proc /sys /dev /run/lock /sysroot
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
rmdir /root # 内核自带的空目录
modprobe -a virtio_pci virtio_blk dm_mod ntfs3
# 依次是 ext4、xfs、btrfs 的选项：都不回放日志；NTFS 用 ntfs3 直接只读挂
mnt() { local o; for o in noload norecovery,nouuid rescue=nologreplay; do mount -o "ro,$o${3:+,$3}" "$1" "$2" && return 0; done; [ -z "${3:-}" ] && mount -t ntfs3 -o ro "$1" "$2" && return 0; return 1; }
other_mounts() {
  while read -r dev mp type opts _; do
    case "$dev" in "#"*|"") continue ;; /dev/sd*) dev="/dev/vd${dev#/dev/sd}" ;; /dev/disk/by-uuid/*) dev="UUID=${dev##*/}" ;; esac
    case "$mp:$type" in /:*|[!/]*|*:swap|*:tmpfs|*:proc|*:sysfs|*:devpts) continue ;; esac
    sub=""; case "$opts" in *subvol*=*) sub="subvol${opts#*subvol}"; sub="${sub%%,*}" ;; esac
    case ",$opts," in *,bind,*|*,rbind,*) mount --bind "$SR$dev" "$SR$mp" ;; *) mnt "$dev" "$SR$mp" "$sub" ;; esac && continue
    # 没挂上的地方可能有要检查的内容；启动分区、系统目录、光驱软驱和 /media /mnt 的可移动介质占位挂载点除外
    case "$mp/:$type:$dev" in /boot/*|/efi/*|/proc/*|/sys/*|/dev/*|/run/*|/media/*|/mnt/*|*iso9660*|*:/dev/sr*|*:/dev/cdrom*|*:/dev/fd*|*:/dev/usbdisk*) ;; *) P=1 ;; esac
  done < "$SR/etc/fstab"
  # 用 systemd 挂载的目录没有挂
  grep -hs '^Where=' "$SR"/etc/systemd/system/*.mount | grep -qvE '=/(snap|var/snap|var/lib/snapd|tmp|boot|efi|run|sys|proc|dev|media|mnt)(/|$)' && P=1
  # 指向别处、这里打不开的软链
  for dev in opt root home var usr/local var/lib opt/stacks var/lib/{docker,containers,incus,lxd}; do [ -L "$SR/$dev" ] && [ ! -e "$SR/$dev" ] && P=1; done
}
{
  echo READY
  lvm vgchange -ay --noudevsync --config 'activation{udev_sync=0 udev_rules=0} devices{use_devicesfile=0 obtain_device_list_from_udev=0}' >/dev/null
  for d in /dev/vd* /dev/mapper/*; do
    # 只读头部 magic 识别加密盘（LUKS 前 4 字节；BitLocker 偏移 3 的 "-FVE-FS-"），不尝试解密、不做无谓挂载
    if head -c 4 "$d" 2>/dev/null | grep -q LUKS || head -c 11 "$d" 2>/dev/null | grep -q FVE-FS; then
      echo ENCRYPTED
      continue
    fi
    # RouterOS / MikroTik：头部 512K 内有厂商标记；它有 ext4 分区但不是 Linux 发行版，挂上也查不了
    if head -c 524288 "$d" 2>/dev/null | grep -qam1 -e RouterOS -e MikroTik; then
      echo ROUTEROS
      continue
    fi
    for s in "" subvol=@ subvol=root; do
      mnt "$d" /sysroot "$s" || continue
      # RouterOS 的第二特征：milo 引导器 / rw/rosmode.msg（厂商字符串不一定在头部 512K）
      if [ -e /sysroot/bin/milo ] || [ -e /sysroot/rw/rosmode.msg ]; then
        echo ROUTEROS
        umount -R /sysroot
        continue 2
      fi
      # 找不到系统根时，把下一层目录当 btrfs 子卷扫一遍（@、@rootfs、root 等名字都可能），谁有 etc/passwd 谁就是根
      SR=/sysroot
      if [ ! -f "$SR/etc/passwd" ] && [ ! -d "$SR/Windows/System32" ] && [ ! -d "$SR/windows/system32" ]; then
        for sub in /sysroot/*/; do
          if [ -f "${sub}etc/passwd" ] || [ -d "${sub}Windows/System32" ] || [ -d "${sub}windows/system32" ]; then SR="${sub%/}"; break; fi
        done
      fi
      if [ -f "$SR/etc/passwd" ]; then
        # 绝对软链（如 /var/lib/docker → /data/docker）从这台小虚拟机的根目录解析：把客户系统的顶层目录链接过来。
        # /etc 和 /usr 除外：里面的 ld.so.preload、modprobe.d 会让这里的程序执行客户的代码
        for e in "$SR"/*; do case "$e" in */etc|*/usr) ;; *) [ -e "/${e##*/}" ] || ln -s "$e" / ;; esac; done
        P=""; other_mounts
        P=$P R="$SR" T=60 bash /check
        [ -f /forensics ] && { echo FORENSICS_BEGIN; R="$SR" bash /forensics; }
      elif [ -d "$SR/Windows/System32" ] || [ -d "$SR/Windows/system32" ] || [ -d "$SR/windows/System32" ] || [ -d "$SR/windows/system32" ]; then
        R="$SR" T=60 bash /wincheck
      fi
      umount -R /sysroot
    done
  done
} 2>/dev/null >/dev/ttyS0
echo b > /proc/sysrq-trigger
INITEOF
)

# 在 $WORK 里生成内存系统；内核用正在运行的版本，它的文件已被升级清理掉时用最新的
build_helper() {
    local r="$WORK/root" b p
    KVER=$(uname -r)
    [ -r "/boot/vmlinuz-$KVER" ] || KVER=$(for p in /lib/modules/*; do [ -r "/boot/vmlinuz-${p##*/}" ] && echo "${p##*/}"; done | sort -V | tail -1)
    [ -n "$KVER" ] && mkdir -p "$r/bin" "$r/sbin" || return 1
    for b in bash awk grep find sed cut head tr sort uniq ls cat ln rmdir timeout mount umount mkdir modprobe lvm stat; do
        p=$(readlink -f "$(command -v "$b")") && cp "$p" "$r/bin/$b" || return 1
        ldd "$p" | grep -oE '/[^ ]+'
    done | sort -u | xargs cp -L --parents -t "$r" || return 1
    ln -s ../bin/modprobe "$r/sbin/modprobe" # 内核按这个路径自动加载模块
    (cd / && cp -R --parents "lib/modules/$KVER"/modules.* "lib/modules/$KVER"/kernel/{crypto,lib,arch/x86/{crypto,lib},fs/{ext4,jbd2,mbcache*,xfs,btrfs,ntfs3},drivers/{md,virtio,block/virtio*}} "$r")
    if [ "$FORENSICS" = true ]; then printf '%s\n' "$FORENSICS_CHECK" > "$r/forensics"; fi
    printf '%s\n' "$HELPER_INIT" > "$r/init" && chmod +x "$r/init" && check_script > "$r/check" && printf '%s\n' "$WIN_DISK_CHECK" > "$r/wincheck" &&
        (cd "$r" && find . | cpio -o -H newc --quiet) > "$WORK/initrd"
} 2>/dev/null

check_vm_disk() {
    local vmid="$1" vol path fmt drives=() vm_cur is_running=false snap_idx=0
    m="disk"; st="error"; ev="helper_failed"
    trap disk_cleanup EXIT
    trap 'exit 143' TERM INT HUP
    WORK=$(mktemp -d /var/tmp/chicken-check.XXXXXX) && : > "$WORK/begin" || return
    # 从这里开始，客户随时可能开机（仅在要求关机模式下监测）
    started() { [ -z "$IMAGE_PATH" ] || return 1; [ "$is_running" = false ] && [ "$RUN_DIR/qemu-server/$vmid.pid" -nt "$WORK/begin" ] && ev="vm_started"; }
    if [ -z "$IMAGE_PATH" ]; then
        vm_cur=$(qm status "$vmid" 2>/dev/null)
        if [ "$vm_cur" = "status: stopped" ]; then
            is_running=false
        elif [ "$ALLOW_RUNNING" = true ] && [ "$vm_cur" = "status: running" ]; then
            is_running=true
        else
            ev="vm_not_stopped"; return
        fi
        grep -q '^lock:' <<<"$CONF" && { ev="vm_locked"; return; }
    fi
    { host_busy || awk '$1 == "MemAvailable:" { exit !($2 < 2097152) }' /proc/meminfo; } && { ev="host_busy"; return; }
    io_storm && { ev="io_pressure"; return; }
    if [ -n "$IMAGE_PATH" ]; then
        # 指定镜像/副本模式：不读 VM 配置、不监控原 VM，只读接入这一个文件
        [ -f "$IMAGE_PATH" ] || { ev="disk_unavailable"; return; }
        case "$IMAGE_PATH" in *.qcow2) fmt=qcow2 ;; *.vmdk) fmt=vmdk ;; *) fmt=raw ;; esac
        drives+=(-drive "file=${IMAGE_PATH//,/,,},format=$fmt,if=virtio,read-only=on")
    else
    while IFS= read -r vol; do
        path=$(pvesm path "$vol" 2>/dev/null </dev/null)
        case "$path" in rbd:*) ;; *) [ -e "$path" ] || { ev="disk_unavailable"; return; } ;; esac
        # 格式按卷名写死，不让 QEMU 猜：raw 盘的内容由客户控制，可以伪造成引用宿主机文件的镜像
        case "$vol" in *.qcow2) fmt=qcow2 ;; *.vmdk) fmt=vmdk ;; *) fmt=raw ;; esac
        # 运行中 VM 在 LVM-thin 存储上优先建瞬时只读快照（零拷贝、崩溃一致），扫完在 disk_cleanup 中删除
        local attach_path="$path"
        if [ "$is_running" = true ] && [ "$fmt" = "raw" ] && command -v lvs >/dev/null 2>&1; then
            local lv_info lv_attr lv_vg lv_name snap_name snap_dev
            lv_info=$(lvs --noheadings --nosuffix -o lv_attr,vg_name,lv_name "$path" 2>/dev/null | head -1 || true)
            read -r lv_attr lv_vg lv_name <<<"$lv_info"
            if [[ "${lv_attr:-}" == V* ]] && [ -n "${lv_vg:-}" ] && [ -n "${lv_name:-}" ]; then
                snap_idx=$((snap_idx + 1))
                snap_name="ccsnap_${vmid}_$$_${snap_idx}"
                if lvcreate -s -pr -n "$snap_name" "$lv_vg/$lv_name" >/dev/null 2>&1; then
                    snap_dev="/dev/$lv_vg/$snap_name"
                    if [ -e "$snap_dev" ]; then
                        TEMP_LVM_SNAPS+=("$lv_vg/$snap_name")
                        attach_path="$snap_dev"
                    else
                        lvremove -f "$lv_vg/$snap_name" >/dev/null 2>&1 || true
                    fi
                fi
            fi
        fi
        # force-share：客户此时开机或正在运行时不会因为磁盘被占用而失败
        drives+=(-drive "file=${attach_path//,/,,},format=$fmt,if=virtio,read-only=on,force-share=on")
    done < <(grep -E '^(scsi|virtio|sata|ide)[0-9]+:' <<<"$CONF" | grep -v 'media=cdrom' | sed 's/^[^:]*: *//; s/,.*//')
    fi
    [ ${#drives[@]} -gt 0 ] || { ev="no_disk"; return; }

    build_helper && ! started || return
    # 输出文件限 1 MB；最长 200 秒，脚本被强杀时小虚拟机也会自己结束
    ( ulimit -f 1024; exec timeout -k 5 200 kvm -nodefaults -no-user-config -display none -no-reboot -accel kvm -accel tcg -cpu max -m 512 \
        -kernel "/boot/vmlinuz-$KVER" -initrd "$WORK/initrd" -append "console=tty0 quiet panic=-1" -serial "file:$WORK/out" "${drives[@]}" ) </dev/null >/dev/null 2>&1 &
    HELPER_PID=$!
    # 关机模式下若客户开机则立即放手；读到的内容可能不完整，结果作废
    while kill -0 "$HELPER_PID" 2>/dev/null; do
        started && return
        sleep 1
    done
    wait "$HELPER_PID"; [ $? -eq 124 ] && echo PARTIAL >> "$WORK/out" # 到时限还没查完
    if [ "$FORENSICS" = true ]; then
        # 取证模式：直接输出小虚拟机的报告（去控制字符、限长），不写检测结果库
        LC_ALL=C tr -d '\000-\010\013-\037\177' < "$WORK/out" | head -c 60000
        return
    fi
    # 有加密盘且没读到任何可用系统：明确报告加密，而不是笼统的「没有找到 Linux 系统」
    if grep -qs ENCRYPTED "$WORK/out" && ! grep -qsE 'FOUND:|CLEAN|PARTIAL' "$WORK/out"; then
        st="error"; ev="encrypted_disk"
    elif grep -qs ROUTEROS "$WORK/out" && ! grep -qsE 'FOUND:|CLEAN|PARTIAL' "$WORK/out"; then
        st="error"; ev="routeros_vm"
    else
        grep -qs READY "$WORK/out" && set_result "$(cat "$WORK/out")" error no_linux_root
    fi
    disk_cleanup
    if [ -z "$IMAGE_PATH" ] && [ "$is_running" = false ] && [ "$(qm status "$vmid" 2>/dev/null)" != "status: stopped" ]; then
        st="error"; ev="vm_started"
    fi
}

# 输出一行 JSON。VM 内的输出由客户控制：去掉引号、反斜杠和控制字符并限长，一台 VM 就不能破坏整台宿主机的结果
emit() {
    local u="$UUID"
    # VMID 在等待或检查期间给了别的 VM：结果作废
    [ "$ev" = no_config ] || { load_conf && [ "$UUID" = "$u" ]; } || { st="error"; ev="no_config"; }
    ev=$(printf '%s' "$ev" | LC_ALL=C tr -d '"\\\000-\037\177' | head -c 3500)
    printf '{"vmid":"%s","uuid":"%s","method":"%s","status":"%s","evidence":"%s"}\n' "$TARGET_VMID" "$UUID" "$m" "$st" "$ev"
}

st=""; m="none"; ev=""; CONF=""; UUID=""
case "$MODE" in
    root)
        R=$(readlink -f "$TARGET_ROOT") && [ -n "$R" ] && [ "$R" != / ] && R="$R" bash -c "$(check_script)" </dev/null
        exit
        ;;
    winroot)
        R=$(readlink -f "$TARGET_ROOT") && [ -n "$R" ] && [ "$R" != / ] && R="$R" bash -c "$WIN_DISK_CHECK" </dev/null
        exit
        ;;
    forensroot)
        R=$(readlink -f "$TARGET_ROOT") && [ -n "$R" ] && [ "$R" != / ] && R="$R" bash -c "$FORENSICS_CHECK" </dev/null
        exit
        ;;
    oneline)
        if ! load_conf; then
            st="skipped"
        elif [ "$VM_STATUS" != "running" ]; then
            st="skipped"; ev="vm_stopped"
        elif io_storm_wait; then
            st="skipped"; ev="io_pressure"
        elif ! wait_idle; then
            st="skipped"; ev="host_busy"
        elif timeout 3 qm guest cmd "$TARGET_VMID" ping &>/dev/null; then
            check_vm_ga "$TARGET_VMID"
        else
            st="needs_disk_scan"; ev="no_guest_agent"
        fi
        emit
        exit 0
        ;;
    single)
        if [ -n "$IMAGE_PATH" ]; then
            [ -z "$TARGET_VMID" ] && TARGET_VMID="image"
            check_vm_disk "$TARGET_VMID"
        elif ! load_conf; then
            st="error"
        elif [ "$FORCE_DISK" = false ] && timeout 3 qm guest cmd "$TARGET_VMID" ping &>/dev/null; then
            check_vm_ga "$TARGET_VMID"
        else
            check_vm_disk "$TARGET_VMID"
        fi
        [ "$FORENSICS" = true ] && exit 0
        echo '{"results":['
        emit
        echo ']}'
        exit 0
        ;;
esac

# ---- 批量模式 ----
{ exec 8>"$RUN_DIR/chicken-check.lock"; } 2>/dev/null && flock -n 8 || { echo '{"results":[],"error":"scan_running"}'; exit 0; }
# 集群文件系统没挂载时 qm list 可能正常退出但列表为空，不能当成 VM 都没了
[ -d "$CONF_DIR" ] && list=$(qm list 2>/dev/null) || { echo '{"results":[],"error":"qm_list_failed"}'; exit 0; }
export CHICKEN_WAIT_UNTIL="${CHICKEN_WAIT_UNTIL:-$(($(date +%s) + 1200))}"
parallel=$((THREADS / 4)); [ "$parallel" -gt 4 ] && parallel=4; [ "$parallel" -lt 1 ] && parallel=1
# 进度文件：每处理完一台写入「已处理数 已发现数」，供平台轮询
PROGRESS_FILE="${CHICKEN_PROGRESS:-/dev/null}"
# 结果文件：每查完一台就追加一行完整结果，平台重启或断线后能接着查（此时已持有锁，上次的脚本一定已退出）。
# CHICKEN_RESUME=1 且文件在 24 小时内：保留其中「完整、非主机繁忙、这台 VM 现在仍在」的行，跳过这些 VM，并把它们并入本次输出；
# 否则清空重来
RESULTS_FILE="${CHICKEN_RESULTS:-}"
skip=""
if [ -n "$RESULTS_FILE" ]; then
    if [ "${CHICKEN_RESUME:-}" = 1 ] && [ -n "$(find "$RESULTS_FILE" -mmin -1440 2>/dev/null)" ]; then
        cur=$(awk 'NR>1 && $1 ~ /^[0-9]+$/ {print $1}' <<<"$list")
        { grep '}$' "$RESULTS_FILE" | grep -v host_busy | CUR="$cur" awk 'BEGIN { n = split(ENVIRON["CUR"], a, "\n"); for (i = 1; i <= n; i++) c[a[i]] = 1 } match($0, /"vmid":"[0-9]+"/) { if (substr($0, RSTART + 8, RLENGTH - 9) in c) print }'; } 2>/dev/null > "$RESULTS_FILE.tmp"
        # 写不出过滤后的文件（如 /run 已满）就不能信任旧文件：整台重扫
        if mv -f "$RESULTS_FILE.tmp" "$RESULTS_FILE" 2>/dev/null; then
            skip=$(grep -oE '"vmid":"[0-9]+"' "$RESULTS_FILE" | grep -oE '[0-9]+' | sort -u)
        else
            rm -f "$RESULTS_FILE.tmp" 2>/dev/null
            : > "$RESULTS_FILE" 2>/dev/null || RESULTS_FILE=""
        fi
    else
        : > "$RESULTS_FILE" 2>/dev/null || RESULTS_FILE=""
    fi
fi

echo '{"results":['
SKIP="$skip" awk 'BEGIN { n = split(ENVIRON["SKIP"], a, "\n"); for (i = 1; i <= n; i++) s[a[i]] = 1 } NR>1 && $1 ~ /^[0-9]+$/ && !($1 in s) {print $1, $(NF-3)}' <<<"$list" \
    | xargs -r -P "${CHICKEN_PARALLEL:-$parallel}" -n 2 bash "$SELF" --oneline \
    | {
        sep=""; n=0; found=0
        # 上次已查完的结果：直接并入本次输出，进度从它们之后算起
        if [ -n "$skip" ]; then
            while IFS= read -r line; do
                printf '%s%s\n' "$sep" "$line"
                sep=","
                n=$((n + 1))
                case "$line" in *'"detected"'*) found=$((found + 1)) ;; esac
            done < "$RESULTS_FILE"
            echo "$n $found" 2>/dev/null > "$PROGRESS_FILE" || true
        fi
        while IFS= read -r line; do
            [ -z "$line" ] && { echo; continue; }
            n=$((n + 1))
            case "$line" in *'"detected"'*) found=$((found + 1)) ;; esac
            printf '%s%s\n' "$sep" "$line"
            [ -n "$RESULTS_FILE" ] && printf '%s\n' "$line" >> "$RESULTS_FILE" 2>/dev/null
            sep=","
            echo "$n $found" 2>/dev/null > "$PROGRESS_FILE" || true
        done
    }
rc=$?
[ "$PROGRESS_FILE" = /dev/null ] || rm -f "$PROGRESS_FILE" # 先清理：连接已断开时下面的输出会让脚本退出
[ $rc -eq 0 ] && [ -n "$RESULTS_FILE" ] && rm -f "$RESULTS_FILE" # 正常结束才删；中断时留给「继续」
# 有子进程被杀时列表不完整：平台不能据此认为没出现的 VM 已删除
[ $rc -eq 0 ] && echo ']}' || echo '],"error":"incomplete"}'
exit 0
