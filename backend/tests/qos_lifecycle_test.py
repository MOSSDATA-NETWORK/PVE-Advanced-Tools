#!/usr/bin/env python3
"""Lifecycle fixtures for restore, stop, start, and uninstall. No host changes."""

import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "backend/scripts/install-qos.py"
UNIT_FILE = ROOT / "deploy/pve-native-qos.service"
BIN = "/usr/local/bin/pve-native-qos"
UNIT_PATH = "/etc/systemd/system/pve-native-qos.service"
CONF = "/etc/pve-native-qos/node.json"
TOKEN = "/etc/pve-native-qos/pve.token"
UNIT_NAME = "pve-native-qos.service"
EFFECTIVE_SHOW = (
    "show --all -p FragmentPath -p DropInPaths -p ExecStart "
    "-p Environment -p EnvironmentFiles -p LoadState " + UNIT_NAME
)
DEBIAN_ABSENT_SHOW = (
    "Environment=\n"
    "LoadState=not-found\n"
    "FragmentPath=\n"
    "DropInPaths=\n"
)
PANEL = "https://panel.example/"
NODE = "10.0.0.8"
PAIR = "pair-token"
CRED = "qos@pve!agent=secret-value"
SECRETS = [
    b"pair-token",
    b"old-token",
    b"old-custom-secret",
    b"source-secret",
    b"qos@pve!agent=secret-value",
]
AGENT_C = r"""
#include <stdio.h>
#include <string.h>
static void mode(char *buf, int n) {
    FILE *file = fopen(STATE, "r");
    if (!file || !fgets(buf, n, file)) snprintf(buf, n, "ok");
    if (file) fclose(file);
    int len = strlen(buf);
    if (len && buf[len - 1] == '\n') buf[len - 1] = 0;
}
static void note(int argc, char **argv) {
    FILE *file = fopen(LOG, "a");
    if (!file) return;
    for (int i = 1; i < argc; i++) fprintf(file, "%s%s", i == 1 ? "" : " ", argv[i]);
    fputc('\n', file);
    fclose(file);
}
int main(int argc, char **argv) {
    int version = 0, check = 0, help = 0, restore = 0;
    const char *path = 0;
    char selected[32];
    note(argc, argv);
    mode(selected, sizeof selected);
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) version = 1;
        else if (strcmp(argv[i], "--check-config") == 0) check = 1;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) help = 1;
        else if (strcmp(argv[i], "--restore-limits") == 0) restore = 1;
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) path = argv[++i];
        else return 1;
    }
    if (help) {
        if (strcmp(selected, "old") == 0)
            puts("pve-native-qos [--config PATH] [--check-config] [--version]");
        else
            puts("pve-native-qos [--config PATH] [--check-config] [--version] [--restore-limits]");
        return 0;
    }
    if (version) {
        puts("pve-native-qos " VERSION);
        return 0;
    }
    if (restore) {
        if (strcmp(selected, "old") == 0) {
            fputs("unknown option\n", stderr);
            return 1;
        }
        if (strcmp(selected, "fail") == 0) return 1;
        if (strcmp(selected, "dirty") == 0) {
            puts("QOS_RESTORED extra");
            return 0;
        }
        puts("QOS_RESTORED");
        return 0;
    }
    if (!check || !path) return 1;
    FILE *file = fopen(path, "rb");
    if (!file) return 1;
    char buf[16384];
    size_t n = fread(buf, 1, sizeof buf - 1, file);
    fclose(file);
    buf[n] = 0;
    if (strstr(buf, "REJECT_CONFIG")) return 1;
    if (!strstr(buf, "panel_url") || !strstr(buf, "node_ip") || !strstr(buf, "token")) return 1;
    puts("node configuration valid");
    return 0;
}
"""
FAKE = """#!/usr/bin/env python3
import json, sys
from pathlib import Path
state_path = Path({state!r})
log_path = Path({log!r})
marker = Path({marker!r})
root = Path({root!r})
args = sys.argv[1:]
flag = "1" if marker.exists() else "0"
log_path.write_text(log_path.read_text() + " ".join(args) + " marker=" + flag + "\\n")
state = json.loads(state_path.read_text())
unit = "pve-native-qos.service"
if args == ["--version"]:
    sys.exit(1 if state.get("version_fail") else 0)
if args == ["daemon-reload"]:
    if state.get("fail_reload", 0) > 0:
        state["fail_reload"] -= 1
        state_path.write_text(json.dumps(state))
        sys.exit(1)
    sys.exit(0)
if args == ["show", "-p", "MainPID", "--value", unit]:
    if state.get("fail_show"):
        sys.exit(1)
    print(state.get("pid", 0) if state.get("active") else 0)
    sys.exit(0)
if args == [
    "show", "--all", "-p", "FragmentPath", "-p", "DropInPaths", "-p", "ExecStart",
    "-p", "Environment", "-p", "EnvironmentFiles", "-p", "LoadState", unit,
]:
    if state.get("fail_show_unit"):
        sys.exit(1)
    if state.get("show_lines") is not None:
        sys.stdout.write(state["show_lines"])
        sys.exit(int(state.get("show_exit", 0)))
    unit_file = root / "etc/systemd/system/pve-native-qos.service"
    present = unit_file.is_file() and not unit_file.is_symlink()
    fragment = state["fragment"] if "fragment" in state else (
        "/etc/systemd/system/pve-native-qos.service" if present else ""
    )
    if "exec_start" in state:
        exec_start = state["exec_start"]
    elif present:
        exec_start = (
            "{{ path=/usr/local/bin/pve-native-qos ; argv[]=/usr/local/bin/pve-native-qos"
            " --config /etc/pve-native-qos/node.json ; ignore_errors=no ;"
            " start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"
        )
    else:
        exec_start = ""
    rows = {{
        "FragmentPath": fragment,
        "DropInPaths": state.get("dropins", ""),
        "ExecStart": exec_start,
        "Environment": state.get("environment", ""),
        "EnvironmentFiles": state.get("environment_files", ""),
        "LoadState": state.get("load_state") or ("loaded" if present else "not-found"),
    }}
    order = state.get("show_order")
    if not order:
        order = ["FragmentPath", "DropInPaths", "Environment", "LoadState"]
        if present or "exec_start" in state:
            order = ["FragmentPath", "DropInPaths", "ExecStart", "Environment", "LoadState"]
        if "environment_files" in state:
            order.append("EnvironmentFiles")
    if state.get("show_duplicate"):
        order = ["FragmentPath", "FragmentPath"]
    sys.stdout.write("".join(name + "=" + rows[name] + "\\n" for name in order))
    sys.exit(int(state.get("show_exit", 0)))
if len(args) == 2 and args[1] == unit:
    cmd = args[0]
    if cmd == "is-active":
        if state.get("fail_query"):
            sys.exit(1)
        print("active" if state["active"] else "inactive")
        sys.exit(0 if state["active"] else 3)
    if cmd == "is-enabled":
        print("enabled" if state["enabled"] else "disabled")
        sys.exit(0 if state["enabled"] else 1)
    if cmd == "start" and state.get("fail_start", 0) > 0:
        state["fail_start"] -= 1
        state_path.write_text(json.dumps(state))
        sys.exit(1)
    if cmd == "stop" and state.get("fail_stop", 0) > 0:
        state["fail_stop"] -= 1
        state_path.write_text(json.dumps(state))
        sys.exit(1)
    if cmd == "enable":
        state["enabled"] = True
    elif cmd == "disable":
        state["enabled"] = False
    elif cmd in ("start", "restart"):
        state["active"] = True
    elif cmd == "stop":
        state["active"] = False
    else:
        sys.exit(2)
    state_path.write_text(json.dumps(state))
    sys.exit(0)
sys.exit(2)
"""


def load_installer():
    spec = importlib.util.spec_from_file_location("install_qos_lifecycle", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_installer()


def build_frame(binary, credential=b"", pairing=PAIR):
    bootstrap = json.dumps(
        {"panel_url": PANEL, "node_ip": NODE, "token": pairing},
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    parts = [bootstrap, UNIT_FILE.read_bytes(), credential, binary]
    lines = ["QOSPKG1", "1", *[str(len(part)) for part in parts]]
    lines += [hashlib.sha256(part).hexdigest() for part in parts]
    return ("\n".join(lines) + "\n\n").encode() + b"".join(parts)


class QosLifecycleFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="qos-lifecycle-")
        cls.version = tomllib.loads((ROOT / "backend/Cargo.toml").read_text())["package"]["version"]
        cls.unit = UNIT_FILE.read_bytes()
        MOD.EXPECTED_VERSION = cls.version
        MOD.EXPECTED_UNIT_SHA256 = hashlib.sha256(cls.unit).hexdigest()
        cls.agent_state = Path(cls.tmp.name) / "agent-mode"
        cls.agent_log = Path(cls.tmp.name) / "agent.log"
        cls.agent_state.write_text("ok\n")
        cls.agent_log.write_text("")
        source = Path(cls.tmp.name) / "agent.c"
        source.write_text(AGENT_C)
        cls.agent = Path(cls.tmp.name) / "pve-native-qos"
        subprocess.run(
            [
                "gcc",
                "-O2",
                f"-DSTATE={json.dumps(str(cls.agent_state))}",
                f"-DLOG={json.dumps(str(cls.agent_log))}",
                f"-DVERSION={json.dumps(cls.version)}",
                "-o",
                str(cls.agent),
                str(source),
            ],
            check=True,
        )
        cls.binary = cls.agent.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(prefix="qos-lifecycle-")
        self.root = Path(self.dir.name)
        for rel in (
            "etc/pve/qemu-server",
            "etc/systemd/system",
            "etc/pve-native-qos",
            "usr/local/bin",
            "usr/bin",
            "var/lib/pve-native-qos",
            "tmp",
            "run",
        ):
            (self.root / rel).mkdir(parents=True)
        self.decoys = {}
        for rel, data in {
            "etc/pve/qemu-server/100.conf": b"vm\n",
            "var/lib/pve-native-qos/inventory.json": b'{"kept":true}\n',
            "usr/local/bin/vmqos": b"old-limiter\n",
            "etc/systemd/system/other.service": b"[Unit]\nDescription=unrelated\n",
            "etc/pve-native-qos/custom.token": b"old-custom-secret\n",
            "etc/pve-native-qos/source.token": b"source-secret\n",
        }.items():
            path = self.root / rel
            path.write_bytes(data)
            self.decoys[path] = data
        self.state_path = self.root / "var/systemctl.json"
        self.log_path = self.root / "var/systemctl.log"
        self.state_path.write_text(
            json.dumps(
                {
                    "active": False,
                    "enabled": False,
                    "pid": 4242,
                    "fail_start": 0,
                    "fail_stop": 0,
                    "fail_reload": 0,
                    "fail_query": False,
                    "fail_show": False,
                }
            )
        )
        self.log_path.write_text("")
        self.systemctl = self.root / "usr/bin/fake-systemctl"
        marker = self.root / "var/lib/pve-native-qos/service-off"
        self.systemctl.write_text(
            FAKE.format(
                state=str(self.state_path),
                log=str(self.log_path),
                marker=str(marker),
                root=str(self.root),
            )
        )
        self.systemctl.chmod(0o755)
        self.agent_state.write_text("ok\n")
        self.agent_log.write_text("")
        self.saved = None

    def tearDown(self):
        self.dir.cleanup()

    def mode(self, name):
        self.agent_state.write_text(name + "\n")

    def managed(self, path):
        return self.root / path.lstrip("/")

    def state(self):
        return json.loads(self.state_path.read_text())

    def set_state(self, **changes):
        data = self.state()
        data.update(changes)
        self.state_path.write_text(json.dumps(data))

    def commands(self):
        rows = []
        for line in self.log_path.read_text().splitlines():
            if not line:
                continue
            cmd, _, flag = line.rpartition(" marker=")
            rows.append((cmd, flag))
        return rows

    def agent_calls(self):
        return [line for line in self.agent_log.read_text().splitlines() if line]

    def clear_logs(self):
        self.log_path.write_text("")
        self.agent_log.write_text("")

    def invoke(self, action, frame=None, argv=None, euid=0, pairing=PAIR):
        if frame is None:
            if argv is None and action in ("restore", "stop", "start", "uninstall"):
                frame = hashlib.sha256(pairing.encode("utf-8")).hexdigest().encode("ascii")
            else:
                frame = b""
        cfg = MOD.Config(str(self.root), str(self.systemctl), "x86_64", euid)

        class Stdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
        out, err = io.StringIO(), io.StringIO()
        sys.stdin, sys.stdout, sys.stderr = Stdin(frame), out, err
        try:
            try:
                MOD.run([action] if argv is None else argv, cfg)
                code = 0
            except MOD.InstallError as exc:
                err.write(MOD.CODES[exc.code] + "\n")
                code = 1
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        finally:
            sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
        return subprocess.CompletedProcess([action], code, out.getvalue().encode(), err.getvalue().encode())

    def assert_silent(self, proc):
        for secret in SECRETS:
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertNotIn(b"unknown option", proc.stderr)

    def assert_kept(self):
        for path, data in self.decoys.items():
            self.assertEqual(path.read_bytes(), data)

    def assert_ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertEqual(proc.stdout, b"QOS_INSTALL_OK\n")
        self.assertEqual(proc.stderr, b"")
        self.assert_silent(proc)
        self.assert_kept()

    def assert_fail(self, proc, code):
        self.assertEqual(proc.returncode, 1, proc.stderr.decode())
        self.assertEqual(proc.stderr.decode(), MOD.CODES[code] + "\n")
        self.assertNotIn(b"QOS_INSTALL_OK", proc.stdout)
        self.assert_silent(proc)
        self.assert_kept()

    def seed_rules(self):
        self.managed(CONF).write_text(
            json.dumps(
                {
                    "panel_url": "https://old.example/",
                    "node_ip": "10.0.0.1",
                    "token": "old-token",
                    "pve_node": "pve1",
                    "pve_token_file": "/etc/pve-native-qos/custom.token",
                    "source_endpoint": "https://source.example/api",
                    "source_token_file": "/etc/pve-native-qos/source.token",
                }
            )
        )

    def plant_pid(self, target=None, config=None, lock=None, hold_lock=True):
        pid = self.managed("/proc/4242")
        pid.mkdir(parents=True, exist_ok=True)
        binary = target or self.managed(BIN)
        exe = pid / "exe"
        if exe.is_symlink() or exe.exists():
            exe.unlink()
        exe.symlink_to(binary)
        config_path = config or self.managed(CONF)
        command = pid / "cmdline"
        if command.is_symlink() or command.exists():
            command.unlink()
        command.write_bytes(
            b"\0".join(
                [os.fsencode(str(binary)), b"--config", os.fsencode(str(config_path))]
            )
            + b"\0"
        )
        managed_lock = self.managed("/var/lib/pve-native-qos/daemon.lock")
        managed_lock.parent.mkdir(parents=True, exist_ok=True)
        if not managed_lock.exists():
            managed_lock.write_bytes(b"")
        fd_dir = pid / "fd"
        if fd_dir.is_symlink():
            fd_dir.unlink()
        fd_dir.mkdir(exist_ok=True)
        held = fd_dir / "3"
        if held.is_symlink() or held.exists():
            held.unlink()
        if hold_lock:
            chosen = lock or managed_lock
            chosen.parent.mkdir(parents=True, exist_ok=True)
            if not chosen.exists():
                chosen.write_bytes(b"")
            held.symlink_to(chosen)
        self.set_state(pid=4242)

    def plant_age(self, seconds):
        clk = os.sysconf("SC_CLK_TCK")
        now = int(time.time())
        btime = now - 100000
        ticks = int((now - btime - seconds) * clk)
        proc = self.managed("/proc")
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "stat").write_text("btime %d\n" % btime)
        fields = [
            "S", "1", "1", "1", "0", "-1", "0", "0", "0", "0",
            "0", "0", "0", "0", "20", "0", "1", "0", "0", str(ticks),
        ]
        (proc / "4242/stat").write_text("4242 (pve-native-qos) " + " ".join(fields) + "\n")

    def installed(self):
        self.seed_rules()
        proc = self.invoke("install", build_frame(self.binary))
        self.assert_ok(proc)
        self.saved = self.managed(CONF).read_bytes()
        self.plant_pid()
        self.clear_logs()
        return proc

    def restore_line(self):
        return f"--config {self.managed(CONF)} --restore-limits"

    def test_stop_restores_then_disables_before_reboot(self):
        self.installed()
        rules = self.saved
        proc = self.invoke("stop")
        self.assert_ok(proc)
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assertEqual(
            self.commands(),
            [
                ("--version", "0"),
                (EFFECTIVE_SHOW, "0"),
                (f"is-active {UNIT_NAME}", "0"),
                (f"show -p MainPID --value {UNIT_NAME}", "0"),
                (f"stop {UNIT_NAME}", "1"),
                (f"disable {UNIT_NAME}", "1"),
                (f"is-active {UNIT_NAME}", "1"),
                (f"is-enabled {UNIT_NAME}", "1"),
            ],
        )
        self.assertFalse(self.state()["active"])
        self.assertFalse(self.state()["enabled"])
        self.assertEqual(self.managed("/var/lib/pve-native-qos/service-off").read_bytes(), b"1\n")
        self.assertEqual(stat.S_IMODE(self.managed("/var/lib/pve-native-qos/service-off").stat().st_mode), 0o600)
        self.assertEqual(self.managed(CONF).read_bytes(), rules)
        self.assertTrue(self.managed(BIN).is_file())
        self.assertEqual(self.managed(UNIT_PATH).read_bytes(), self.unit)
        self.clear_logs()
        self.assert_ok(self.invoke("stop"))
        self.assertEqual(self.agent_calls(), [self.restore_line()])

    def test_start_enables_before_start_and_keeps_admin_rules(self):
        self.installed()
        self.assert_ok(self.invoke("stop"))
        rules = self.managed(CONF).read_bytes()
        self.clear_logs()
        self.assert_ok(self.invoke("start"))
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(
            self.commands(),
            [
                ("--version", "1"),
                (EFFECTIVE_SHOW, "1"),
                (f"is-active {UNIT_NAME}", "1"),
                (f"enable {UNIT_NAME}", "0"),
                (f"start {UNIT_NAME}", "0"),
                (f"is-active {UNIT_NAME}", "0"),
                (f"is-enabled {UNIT_NAME}", "0"),
                (f"is-active {UNIT_NAME}", "0"),
                (f"show -p MainPID --value {UNIT_NAME}", "0"),
            ],
        )
        self.assertFalse(self.managed("/var/lib/pve-native-qos/restore-proof.json").exists())
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertEqual(self.managed(CONF).read_bytes(), rules)
        self.assertEqual(self.managed("/etc/pve-native-qos/custom.token").read_bytes(), b"old-custom-secret\n")

    def test_restore_checks_the_receipt_without_stopping(self):
        self.installed()
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assertEqual(
            [cmd for cmd, _ in self.commands()],
            ["--version", EFFECTIVE_SHOW, f"is-active {UNIT_NAME}", f"show -p MainPID --value {UNIT_NAME}"],
        )
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertFalse(self.managed("/var/lib/pve-native-qos/restore-proof.json").exists())
        self.mode("dirty")
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_RESTORE")
        self.assertTrue(self.state()["active"])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])

    def test_restore_failure_stops_nothing(self):
        self.installed()
        self.mode("fail")
        binary = self.managed(BIN).read_bytes()
        self.assert_fail(self.invoke("stop"), "CONTROL_RESTORE")
        self.assert_fail(self.invoke("uninstall"), "CONTROL_RESTORE")
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertEqual(self.managed(BIN).read_bytes(), binary)
        self.assertTrue(self.managed(UNIT_PATH).is_file())
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])

    def test_old_agent_fails_upgrade_without_stopping(self):
        self.installed()
        self.mode("old")
        self.assert_fail(self.invoke("stop"), "CONTROL_UPGRADE")
        self.assert_fail(self.invoke("uninstall"), "CONTROL_UPGRADE")
        self.assertEqual(self.agent_calls(), [self.restore_line(), "--help", self.restore_line(), "--help"])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertNotIn(f"disable {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertTrue(self.managed(BIN).is_file())
        self.assertTrue(self.managed(UNIT_PATH).is_file())
        self.assertTrue(self.state()["active"])

    def test_uninstall_removes_only_the_package_files(self):
        self.installed()
        conf = self.managed(CONF).read_bytes()
        self.assert_ok(self.invoke("uninstall"))
        self.assertEqual(self.agent_calls()[0], self.restore_line())
        cmds = [cmd for cmd, flag in self.commands()]
        self.assertLess(cmds.index(f"stop {UNIT_NAME}"), cmds.index(f"disable {UNIT_NAME}"))
        self.assertLess(cmds.index(f"disable {UNIT_NAME}"), cmds.index("daemon-reload"))
        self.assertEqual(dict(self.commands())[f"stop {UNIT_NAME}"], "1")
        self.assertFalse(self.managed(BIN).exists())
        self.assertFalse(self.managed(UNIT_PATH).exists())
        self.assertEqual(self.managed(CONF).read_bytes(), conf)
        self.assertTrue(self.managed("/etc/pve-native-qos").is_dir())
        self.assertEqual(self.managed("/var/lib/pve-native-qos/service-off").read_bytes(), b"1\n")
        self.assertFalse(self.state()["active"])
        self.assertFalse(self.state()["enabled"])
        self.clear_logs()
        self.assert_ok(self.invoke("uninstall"))
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(self.managed(CONF).read_bytes(), conf)

    def test_missing_binary_and_nonempty_ledger_is_not_restored(self):
        self.installed()
        ledger = self.managed("/var/lib/pve-native-qos/qos-enforcement.json")
        body = '{"format":1,"vms":{"100":{"identity":"uuid:kept"}}}\n'
        ledger.write_text(body)
        self.managed(BIN).unlink()
        self.clear_logs()
        self.assert_fail(self.invoke("uninstall"), "CONTROL_RESTORE")
        self.assert_fail(self.invoke("stop"), "CONTROL_RESTORE")
        self.assertEqual(ledger.read_text(), body)
        self.assertTrue(self.managed(UNIT_PATH).is_file())
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        ledger.write_text('{"format":1,"vms":{}}\n')
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_RESTORE")
        self.assert_fail(self.invoke("uninstall"), "CONTROL_RESTORE")
        self.assertTrue(self.managed(UNIT_PATH).is_file())
        self.assertEqual(self.agent_calls(), [])

    def test_partial_removal_runs_restore_again(self):
        self.installed()
        real = os.unlink
        binary = str(self.managed(BIN))

        def fail_once(path):
            if path == binary:
                raise OSError(5, "io")
            return real(path)

        os.unlink = fail_once
        try:
            failed = self.invoke("uninstall")
        finally:
            os.unlink = real
        self.assert_fail(failed, "CONTROL_REMOVE")
        self.assertFalse(self.managed(UNIT_PATH).exists())
        self.assertTrue(self.managed(BIN).is_file())
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.clear_logs()
        self.assert_ok(self.invoke("uninstall"))
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assertFalse(self.managed(BIN).exists())

    def test_reload_failure_retries_after_files_are_gone(self):
        self.installed()
        self.set_state(fail_reload=1)
        self.assert_fail(self.invoke("uninstall"), "CONTROL_REMOVE")
        self.assertFalse(self.managed(BIN).exists())
        self.assertFalse(self.managed(UNIT_PATH).exists())
        self.assertEqual(self.managed("/var/lib/pve-native-qos/inventory.json").read_bytes(), b'{"kept":true}\n')
        self.clear_logs()
        self.assert_ok(self.invoke("uninstall"))
        self.assertEqual(self.agent_calls(), [])
        self.assertIn(("daemon-reload", "1"), self.commands())

    def test_reinstall_after_stop_and_uninstall_clears_the_marker(self):
        self.installed()
        rules = self.managed(CONF).read_bytes()
        self.assert_ok(self.invoke("stop"))
        self.assert_ok(self.invoke("install", build_frame(self.binary)))
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertEqual(self.managed(CONF).read_bytes(), rules)
        self.assert_ok(self.invoke("uninstall"))
        self.assertTrue(self.managed("/var/lib/pve-native-qos/service-off").is_file())
        self.assert_ok(self.invoke("install", build_frame(self.binary)))
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertEqual(self.managed("/etc/pve-native-qos/custom.token").read_bytes(), b"old-custom-secret\n")

    def test_failed_install_after_stop_puts_the_marker_back(self):
        self.installed()
        self.assert_ok(self.invoke("stop"))
        marker = self.managed("/var/lib/pve-native-qos/service-off").read_bytes()
        self.set_state(fail_start=1)
        self.assert_fail(self.invoke("install", build_frame(self.binary)), "SERVICE")
        self.assertEqual(self.managed("/var/lib/pve-native-qos/service-off").read_bytes(), marker)
        self.assertFalse(self.state()["active"])
        self.assertFalse(self.state()["enabled"])
        self.assertTrue(self.managed(BIN).is_file())

    def test_failed_start_does_not_stay_enabled(self):
        self.installed()
        self.assert_ok(self.invoke("stop"))
        proof = self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes()
        self.managed("/var/lib/pve-native-qos/service-off").unlink()
        self.set_state(fail_start=1)
        self.clear_logs()
        self.assert_fail(self.invoke("start"), "CONTROL_SERVICE")
        self.assertEqual(self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes(), proof)
        self.assertFalse(self.state()["active"])
        self.assertFalse(self.state()["enabled"])
        self.assertTrue(self.managed("/var/lib/pve-native-qos/service-off").is_file())
        cmds = [cmd for cmd, _ in self.commands()]
        self.assertLess(cmds.index(f"enable {UNIT_NAME}"), cmds.index(f"start {UNIT_NAME}"))
        self.assertIn(f"disable {UNIT_NAME}", cmds)

    def test_foreign_unit_and_symlink_ancestors_are_left_alone(self):
        self.installed()
        foreign = b"[Unit]\nDescription=foreign\n"
        self.managed(UNIT_PATH).write_bytes(foreign)
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_IDENTITY")
        self.assert_fail(self.invoke("uninstall"), "CONTROL_IDENTITY")
        self.assertEqual(self.managed(UNIT_PATH).read_bytes(), foreign)
        self.assertTrue(self.managed(BIN).is_file())
        self.assertEqual(self.agent_calls(), [])
        self.managed(UNIT_PATH).write_bytes(self.unit)
        target = self.root / "tmp/kept-bin"
        target.write_bytes(self.managed(BIN).read_bytes())
        local = self.managed("/usr/local")
        real = self.root / "tmp/real-local"
        shutil.move(local, real)
        local.symlink_to(real, target_is_directory=True)
        self.assert_fail(self.invoke("uninstall"), "CONTROL_REMOVE")
        self.assertEqual((real / "bin/pve-native-qos").read_bytes(), target.read_bytes())
        self.assertTrue((real / "bin/vmqos").is_file())

    def test_symlink_binary_is_not_executed_or_removed(self):
        self.installed()
        target = self.root / "tmp/kept-bin"
        target.write_bytes(b"not-the-agent")
        self.managed(BIN).unlink()
        self.managed(BIN).symlink_to(target)
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONFIG")
        self.assertEqual(target.read_bytes(), b"not-the-agent")
        self.assertTrue(self.managed(BIN).is_symlink())
        self.assertEqual(self.agent_calls(), [])

    def test_force_is_rejected_before_restore(self):
        self.installed()
        self.clear_logs()
        self.assert_fail(self.invoke("stop", argv=["stop", "--force"]), "PACKAGE")
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(self.commands(), [])
        self.assertTrue(self.state()["active"])

    def test_stop_without_a_service_does_not_create_state(self):
        self.assert_fail(self.invoke("stop"), "CONTROL_IDENTITY")
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(self.commands(), [])

    def test_digest_and_running_pid_mismatch_do_not_stop(self):
        self.installed()
        binary = self.managed(BIN)
        original = binary.read_bytes()
        self.managed("/var/lib/pve-native-qos/installed.json").unlink()
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONTROL_UPGRADE")
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.state()["active"])
        receipt_gap = original
        binary.write_bytes(receipt_gap)
        self.invoke("install", build_frame(self.binary))
        self.plant_pid()
        flipped = bytearray(original)
        flipped[-1] ^= 0x01
        binary.write_bytes(flipped)
        self.clear_logs()
        self.assert_fail(self.invoke("uninstall"), "CONTROL_IDENTITY")
        self.assertEqual(binary.read_bytes(), flipped)
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.state()["active"])
        binary.write_bytes(original)
        other = self.root / "tmp/other-agent"
        other.write_bytes(original)
        self.plant_pid(other)
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONTROL_UPGRADE")
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertTrue(self.state()["active"])

    def test_query_failure_is_not_inactive(self):
        self.installed()
        self.set_state(fail_query=True)
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONTROL_SERVICE")
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertTrue(self.state()["active"])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())

    def test_lost_uninstall_receipt_retries_from_restore(self):
        self.installed()
        self.assert_ok(self.invoke("uninstall"))
        proof = self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes()
        self.clear_logs()
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes(), proof)
        self.assert_ok(self.invoke("uninstall"))
        self.assertFalse(self.managed(BIN).exists())
        self.managed("/var/lib/pve-native-qos/restore-proof.json").unlink()
        foreign = (
            '{"format":1,"vms":{"100":{"identity":"uuid:x","network":'
            '{"net0":{"identity":"virtio=AA","saw_foreign":true}}}}}\n'
        )
        ledger = self.managed("/var/lib/pve-native-qos/qos-enforcement.json")
        ledger.write_text(foreign)
        self.assert_fail(self.invoke("restore"), "CONTROL_RESTORE")
        self.managed("/var/lib/pve-native-qos/restore-proof.json").write_bytes(proof)
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(ledger.read_text(), foreign)
        ledger.write_text("{")
        self.managed("/var/lib/pve-native-qos/restore-proof.json").unlink()
        self.assert_fail(self.invoke("restore"), "CONTROL_RESTORE")
        self.assertEqual(ledger.read_text(), "{")

    def test_pairing_mismatch_and_invalid_input_do_nothing(self):
        self.installed()
        binary = self.managed(BIN).read_bytes()
        unit = self.managed(UNIT_PATH).read_bytes()
        conf = self.managed(CONF).read_bytes()
        digest = hashlib.sha256(PAIR.encode("utf-8")).hexdigest().encode("ascii")
        rejected = [
            b"",
            digest + b"\n",
            b"\n" + digest,
            digest.upper(),
            b"a" * 63,
            b"a" * 65,
            b"g" * 64,
            bytes(range(64)),
        ]
        for payload in rejected:
            self.clear_logs()
            proc = self.invoke("stop", frame=payload)
            self.assert_fail(proc, "CONTROL_IDENTITY")
            if payload:
                self.assertNotIn(payload, proc.stderr)
            self.assertEqual(self.commands(), [])
            self.assertEqual(self.agent_calls(), [])
        self.clear_logs()
        proc = self.invoke("uninstall", pairing="other-token")
        self.assert_fail(proc, "CONTROL_IDENTITY")
        self.assertNotIn(b"other-token", proc.stderr)
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        self.assertEqual(self.managed(BIN).read_bytes(), binary)
        self.assertEqual(self.managed(UNIT_PATH).read_bytes(), unit)
        self.assertEqual(self.managed(CONF).read_bytes(), conf)
        linked = self.root / "tmp/linked-node.json"
        linked.write_bytes(conf)
        self.managed(CONF).unlink()
        self.managed(CONF).symlink_to(linked)
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONTROL_IDENTITY")
        self.assertEqual(self.commands(), [])
        self.assertEqual(linked.read_bytes(), conf)
        self.assertTrue(self.state()["active"])
        self.managed(CONF).unlink()
        self.managed(CONF).write_bytes(conf)
        saved = json.loads(conf)
        del saved["token"]
        self.managed(CONF).write_bytes(json.dumps(saved).encode() + b"\n")
        self.clear_logs()
        self.assert_fail(self.invoke("start"), "CONTROL_IDENTITY")
        self.assertEqual(self.commands(), [])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())

    def test_lost_uninstall_retry_stays_on_the_same_pairing(self):
        self.installed()
        self.assert_ok(self.invoke("uninstall"))
        proof_path = self.managed("/var/lib/pve-native-qos/restore-proof.json")
        proof = proof_path.read_bytes()
        conf = self.managed(CONF).read_bytes()
        self.clear_logs()
        self.assert_fail(self.invoke("restore", pairing="other-token"), "CONTROL_IDENTITY")
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(proof_path.read_bytes(), proof)
        self.assertEqual(self.managed(CONF).read_bytes(), conf)
        changed = json.loads(conf)
        changed["token"] = "other-token"
        self.managed(CONF).write_bytes(json.dumps(changed, sort_keys=True).encode() + b"\n")
        self.clear_logs()
        self.assert_fail(self.invoke("restore", pairing="other-token"), "CONTROL_RESTORE")
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertFalse(self.managed(BIN).exists())
        self.managed(CONF).write_bytes(conf)
        rewritten = json.loads(proof)
        rewritten["pairing"] = "0" * 64
        proof_path.write_bytes(json.dumps(rewritten, sort_keys=True).encode() + b"\n")
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_RESTORE")
        self.assertFalse(self.managed(BIN).exists())
        self.assertEqual(self.agent_calls(), [])
        proof_path.write_bytes(proof)
        self.clear_logs()
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(proof_path.read_bytes(), proof)
        self.assertEqual(self.managed(CONF).read_bytes(), conf)

    def test_missing_unit_exit_status_is_accepted_and_query_failure_is_not(self):
        self.installed()
        self.assert_ok(self.invoke("uninstall"))
        proof = self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes()
        missing = self.root / "usr/bin/missing-systemctl"
        missing.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = --version ]; then exit 0; fi\n"
            "if [ \"$1\" = daemon-reload ]; then exit 0; fi\n"
            "if [ \"$1\" = show ] && [ \"$2\" = --all ]; then\n"
            "  printf '%s\\n' 'Environment=' 'LoadState=not-found' 'FragmentPath=' 'DropInPaths='\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$1\" = is-active ]; then echo inactive; exit 4; fi\n"
            "if [ \"$1\" = is-enabled ]; then echo not-found; exit 4; fi\n"
            "exit 1\n"
        )
        missing.chmod(0o755)
        self.systemctl = missing
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes(), proof)
        broken = self.root / "usr/bin/broken-systemctl"
        broken.write_text("#!/bin/sh\nif [ \"$1\" = --version ]; then exit 0; fi\nexit 1\n")
        broken.chmod(0o755)
        self.systemctl = broken
        self.assert_fail(self.invoke("restore"), "CONTROL_CONFIG")

    def test_wrong_config_or_state_dir_is_not_restored(self):
        self.installed()
        other_config = "/etc/pve-native-qos/other.json"
        self.plant_pid(config=self.managed(other_config))
        self.clear_logs()
        proc = self.invoke("stop")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(other_config.encode(), proc.stderr)
        self.assertNotIn(b"PVE_QOS_STATE_DIR", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertTrue(self.state()["active"])
        self.assertFalse(self.managed("/var/lib/pve-native-qos/service-off").exists())
        other_lock = self.root / "var/lib/other-qos/daemon.lock"
        self.plant_pid(lock=other_lock)
        self.plant_age(1000)
        self.clear_logs()
        started = time.monotonic()
        proc = self.invoke("uninstall")
        self.assertLess(time.monotonic() - started, 1)
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"other-qos", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.managed(BIN).is_file())
        self.assertTrue(self.managed(UNIT_PATH).is_file())
        self.assertTrue(self.state()["active"])
        self.plant_pid()
        self.set_state(
            dropins="/etc/systemd/system/pve-native-qos.service.d/override.conf",
            environment="PVE_QOS_STATE_DIR=/var/lib/other-qos",
        )
        self.clear_logs()
        proc = self.invoke("restore")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"PVE_QOS_STATE_DIR", proc.stderr)
        self.assertNotIn(b"/var/lib/other-qos", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual([cmd for cmd, _ in self.commands()], ["--version", EFFECTIVE_SHOW])
        self.set_state(
            active=False,
            enabled=False,
            environment="PVE_QOS_STATE_DIR=/tmp/elsewhere",
            dropins="/run/systemd/system/pve-native-qos.service.d/state.conf",
        )
        self.clear_logs()
        proc = self.invoke("restore")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"/tmp/elsewhere", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.managed(BIN).is_file())
        self.assertTrue(self.managed(UNIT_PATH).is_file())

    def test_startup_grace_waits_for_the_managed_lock(self):
        self.installed()
        held = self.managed("/proc/4242/fd/3")
        held.unlink()
        self.plant_age(0.2)

        def open_lock():
            time.sleep(0.15)
            held.symlink_to(self.managed("/var/lib/pve-native-qos/daemon.lock"))

        threading.Thread(target=open_lock, daemon=True).start()
        started = time.monotonic()
        self.assert_ok(self.invoke("stop"))
        self.assertLess(time.monotonic() - started, MOD.STARTUP_GRACE)
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assertFalse(self.state()["active"])
        self.assert_ok(self.invoke("start"))
        self.plant_pid(hold_lock=False)
        self.plant_age(0.1)
        self.set_state(active=True, enabled=True)
        self.clear_logs()
        started = time.monotonic()
        self.assert_fail(self.invoke("stop"), "CONTROL_CONFIG")
        elapsed = time.monotonic() - started
        self.assertGreater(elapsed, 1)
        self.assertLess(elapsed, MOD.STARTUP_GRACE + 1)
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.assertTrue(self.state()["active"])

    def test_merged_usr_logging_dropin_keeps_the_managed_unit(self):
        self.installed()
        usr = self.root / "usr/lib"
        usr.mkdir(parents=True)
        lib = self.root / "lib"
        lib.symlink_to("usr/lib", target_is_directory=True)
        vendor = usr / "systemd/system/pve-native-qos.service.d"
        vendor.mkdir(parents=True)
        (vendor / "10-logging.conf").write_text("[Service]\nLogLevelMax=info\nTimeoutStopSec=30\n")
        self.set_state(dropins="/lib/systemd/system/pve-native-qos.service.d/10-logging.conf")
        self.clear_logs()
        proc = self.invoke("stop")
        self.assert_ok(proc)
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assertNotIn(b"/lib/systemd", proc.stderr)
        self.assertFalse(self.state()["active"])
        other = (
            "{ path=/usr/local/bin/pve-native-qos ; argv[]=/usr/local/bin/pve-native-qos"
            " --config /etc/pve-native-qos/other.json ; ignore_errors=no ;"
            " start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        )
        self.set_state(active=True, enabled=True, exec_start=other)
        self.plant_pid()
        self.clear_logs()
        proc = self.invoke("restore")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"other.json", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.state()["active"])
        canonical = other.replace("/etc/pve-native-qos/other.json", "/etc/pve-native-qos/node.json")
        self.set_state(exec_start=canonical, environment="PVE_QOS_STATE_DIR=/var/lib/other-qos")
        self.clear_logs()
        proc = self.invoke("stop")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"other-qos", proc.stderr)
        self.assertNotIn(b"PVE_QOS_STATE_DIR", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertNotIn(f"stop {UNIT_NAME}", [cmd for cmd, _ in self.commands()])
        self.set_state(environment="", fail_show_unit=True)
        self.clear_logs()
        self.assert_fail(self.invoke("stop"), "CONTROL_CONFIG")
        self.assertEqual(self.agent_calls(), [])
        self.assertTrue(self.state()["active"])

    def test_show_properties_any_order_and_not_found_absence(self):
        self.installed()
        self.set_state(show_order=[
            "Environment",
            "DropInPaths",
            "EnvironmentFiles",
            "ExecStart",
            "FragmentPath",
        ])
        self.assert_ok(self.invoke("stop"))
        self.assertEqual(self.agent_calls(), [self.restore_line()])
        self.assert_ok(self.invoke("uninstall"))
        proof = self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes()
        self.set_state(show_lines=DEBIAN_ABSENT_SHOW, show_exit=0)
        self.clear_logs()
        self.assert_ok(self.invoke("restore"))
        self.assertEqual(self.agent_calls(), [])
        self.assertEqual(self.managed("/var/lib/pve-native-qos/restore-proof.json").read_bytes(), proof)
        foreign = (
            "Environment=\nLoadState=not-found\nFragmentPath=\nDropInPaths=\n"
            "ExecStart={ path=/usr/local/bin/other ; argv[]=/usr/local/bin/other"
            " --config /etc/other.json ; ignore_errors=no ; start_time=[n/a] ;"
            " stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
        )
        self.set_state(show_lines=foreign)
        self.clear_logs()
        proc = self.invoke("restore")
        self.assert_fail(proc, "CONTROL_CONFIG")
        self.assertNotIn(b"/etc/other.json", proc.stderr)
        self.assertEqual(self.agent_calls(), [])
        self.assertFalse(self.managed(BIN).exists())
        self.set_state(show_lines=None, fragment="", show_exit=0, show_duplicate=True)
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_CONFIG")
        self.set_state(show_duplicate=False, show_order=["FragmentPath"])
        self.clear_logs()
        self.assert_fail(self.invoke("restore"), "CONTROL_CONFIG")
        self.assertEqual(self.agent_calls(), [])

    def test_restore_limits_timeout_fits_the_panel_step(self):
        self.installed()
        seen = []
        real = MOD.subprocess.run

        def spy(*args, **kwargs):
            command = args[0] if args else kwargs.get("args")
            if isinstance(command, list) and "--restore-limits" in command:
                seen.append(kwargs.get("timeout"))
                self.assertNotIn("PVE_QOS_STATE_DIR", kwargs.get("env") or {})
            return real(*args, **kwargs)

        MOD.subprocess.run = spy
        try:
            self.assert_ok(self.invoke("restore"))
        finally:
            MOD.subprocess.run = real
        self.assertEqual(seen, [420])
        self.assertLess(420, 600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
