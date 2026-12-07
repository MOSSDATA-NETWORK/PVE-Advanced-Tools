# ARP 降噪脚本的测试，由 cargo test 运行：脚本是真的，nft、时钟和 VM 是假的
import itertools, json, os, runpy, tempfile, threading, types

g, static = (runpy.run_path(f"{os.path.dirname(__file__)}/../scripts/{n}.py")["reconcile"].__globals__ for n in ("pve-arpfilter", "pve-arpfilter-static"))
tmp = tempfile.TemporaryDirectory()
MAC, GATEWAY, DAY, ROUNDS = "02:00:00:00:01:01", "02:00:00:00:99:99", 86400, 240
lock, both = threading.Lock(), ["10.9.0.101", "10.9.0.55"]
now, tables, live, lost, packets = 1_800_000_000, [], None, False, itertools.count()
vms = here = {"101": {"0": {"mac": MAC, "bridge": "vmbr0", "ips": []}}}


def nft(cmd, **_):          # -f 装表；list 列出活表，计数每次都在涨
    global live
    if cmd[1] == "-f":
        tables.append(open(cmd[2]).read())
        live = None if lost else tables[-1]
    return types.SimpleNamespace(returncode=0 if live else 1, stdout=live and live.replace("counter", f"counter packets {next(packets)} bytes 0"))


def arp(*ips, mac=MAC):     # tcpdump 抓到 mac 用这些地址发 ARP
    lines = [f"00:00:00.0 {mac} > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.9.0.1 tell {ip}, length 28" for ip in ips]
    g["subprocess"].Popen = lambda *a, **k: types.SimpleNamespace(stdout=lines, poll=lambda: 0)
    g["ArpLearner"]("vmbr0", state, lock).run()


def filtered():             # 调和一轮，返回 tap101i0 放行的地址；None = 不过滤
    g["reconcile"](state, lock)
    return tables[-1].split("elements = { ")[2].split(" }")[0].split(", ") if "tap101i0" in tables[-1] else None


fakes = dict(LOCK_FILE=tmp.name + "/lock", load_whitelist=lambda: None, list_taps=lambda: {("101", "0"): "tap101i0"},
             read_guest_configs=lambda: vms, subprocess=types.SimpleNamespace(run=nft, PIPE=0, DEVNULL=0))
g.update(fakes, STATE_DIR=tmp.name, STATE_FILE=tmp.name + "/state.json", time=types.SimpleNamespace(time=lambda: now))
static.update(fakes, read_maps=lambda: {("101", "0"): both})

# 首次安装：听到第一个地址后再监听 240 轮（4 小时）才过滤，中途重启接着数；一直没声音的不算在监听
state = g["load_state"]()
assert all(filtered() is None for _ in range(ROUNDS + 9)) and len(tables) == 1
arp(*both)
arp("10.9.0.1", mac=GATEWAY)
assert list(state["learned"]) == [MAC] and filtered() is None
state = g["load_state"]()
assert all(filtered() is None for _ in range(ROUNDS - 1))
assert filtered() == both

# 只有计数在涨就不重建；表被改过、没了、刚装好就丢了才重建。静态版一样
for reconcile in filtered, static["reconcile"]:
    reconcile()
    n = len(tables)
    reconcile()
    assert len(tables) == n
    for live in live.replace("arp daddr", "counter drop\narp daddr", 1), None:
        reconcile()
        n += 1
        assert len(tables) == n and live == tables[-1]
    live, lost = None, True
    reconcile()
    lost = False
    reconcile()
    assert len(tables) == n + 2 and live == tables[-1]

# 安静 29 天还记得，全忘了就重新监听
now += 29 * DAY
assert filtered() == both
now += 2 * DAY
filtered()
arp(*both)
assert filtered() is None

# /etc/pve 暂时读不到，恢复后接着过滤；VM 删除或迁走过，再出现时重新监听
state["rounds"][MAC] = ROUNDS
for vms, want in (here, both), ({}, None), (here, both), ({"102": {"0": {"mac": GATEWAY}}}, None), (here, None):
    arp(*both)
    assert filtered() == want

# 从旧版升级：正在过滤的接着过滤，记忆延长到 30 天；从没生效过的（PVE 8）先监听
for live, want in ("旧版的表", both), (None, None):
    with open(g["STATE_FILE"], "w") as f:
        json.dump({"learned": {MAC: dict.fromkeys(both, now + 60), GATEWAY: {"10.9.0.1": now + 60}}}, f)
    state = g["load_state"]()
    assert filtered() == want and state["learned"] == {MAC: dict.fromkeys(both, now + 30 * DAY)}

# 源 IP 由 VM 自己填：乱填的只记到上限，然后不过滤它
state["rounds"][MAC] = ROUNDS
assert filtered() == both
arp(*(f"10.8.{i >> 8}.{i & 255}" for i in range(5000)))
assert filtered() is None and len(state["learned"][MAC]) == 257
