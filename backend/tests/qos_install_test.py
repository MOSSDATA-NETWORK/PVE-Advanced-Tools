#!/usr/bin/env python3
"""Fixture checks for the QoS node installer. No real SSH, host, or systemd."""

import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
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
    b"qos@pve!agent=new-secret",
    b"REJECT_CONFIG",
]
ALLOWED = {
    "--version",
    f"is-active {UNIT_NAME}",
    f"is-enabled {UNIT_NAME}",
    "daemon-reload",
    f"enable {UNIT_NAME}",
    f"disable {UNIT_NAME}",
    f"start {UNIT_NAME}",
    f"stop {UNIT_NAME}",
    f"restart {UNIT_NAME}",
}
AGENT_C = r"""
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    int version = 0, check = 0;
    const char *path = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) version = 1;
        else if (strcmp(argv[i], "--check-config") == 0) check = 1;
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) path = argv[++i];
        else return 1;
    }
    if (version) {
        puts("pve-native-qos 0.0.0");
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
args = sys.argv[1:]
log_path.write_text(log_path.read_text() + " ".join(args) + "\\n")
state = json.loads(state_path.read_text())
unit = "pve-native-qos.service"
if args == ["--version"]:
    sys.exit(1 if state.get("version_fail") else 0)
if args == ["daemon-reload"]:
    sys.exit(0)
if len(args) == 2 and args[1] == unit:
    cmd = args[0]
    if cmd == "is-active":
        print("active" if state["active"] else "inactive")
        sys.exit(0 if state["active"] else 3)
    if cmd == "is-enabled":
        print("enabled" if state["enabled"] else "disabled")
        sys.exit(0 if state["enabled"] else 1)
    if cmd == "start" and state.get("fail_start", 0) > 0:
        state["fail_start"] -= 1
        state_path.write_text(json.dumps(state))
        sys.exit(1)
    if cmd == "restart" and state.get("fail_restart", 0) > 0:
        state["fail_restart"] -= 1
        state_path.write_text(json.dumps(state))
        sys.exit(1)
    if cmd == "enable":
        state["enabled"] = True
    elif cmd == "disable":
        state["enabled"] = False
    elif cmd == "start" or cmd == "restart":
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
    spec = importlib.util.spec_from_file_location("install_qos", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_installer()


def build_frame(binary, credential=b"", pairing=PAIR, panel=PANEL, node=NODE, unit=None):
    bootstrap = json.dumps(
        {"panel_url": panel, "node_ip": node, "token": pairing},
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    parts = [bootstrap, UNIT_FILE.read_bytes() if unit is None else unit, credential, binary]
    lines = ["QOSPKG1", "1", *[str(len(part)) for part in parts]]
    lines += [hashlib.sha256(part).hexdigest() for part in parts]
    return ("\n".join(lines) + "\n\n").encode() + b"".join(parts)


class QosInstallFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.version = tomllib.loads((ROOT / "backend/Cargo.toml").read_text())["package"]["version"]
        cls.unit = UNIT_FILE.read_bytes()
        MOD.EXPECTED_VERSION = cls.version
        MOD.EXPECTED_UNIT_SHA256 = hashlib.sha256(cls.unit).hexdigest()
        source = Path(cls.tmp.name) / "agent.c"
        source.write_text(AGENT_C.replace("0.0.0", cls.version))
        bad = Path(cls.tmp.name) / "bad.c"
        bad.write_text(AGENT_C.replace("0.0.0", "9.9.9"))
        cls.agent = Path(cls.tmp.name) / "pve-native-qos"
        cls.bad_agent = Path(cls.tmp.name) / "bad-agent"
        subprocess.run(["gcc", "-O2", "-o", str(cls.agent), str(source)], check=True)
        subprocess.run(["gcc", "-O2", "-o", str(cls.bad_agent), str(bad)], check=True)
        cls.binary = cls.agent.read_bytes()
        cls.bad_binary = cls.bad_agent.read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        for rel in (
            "etc/pve/qemu-server",
            "etc/systemd/system",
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
                    "fail_start": 0,
                    "fail_restart": 0,
                    "version_fail": False,
                }
            )
        )
        self.log_path.write_text("")
        self.systemctl = self.root / "usr/bin/fake-systemctl"
        self.systemctl.write_text(FAKE.format(state=str(self.state_path), log=str(self.log_path)))
        self.systemctl.chmod(0o755)

    def tearDown(self):
        self.dir.cleanup()

    def state(self):
        return json.loads(self.state_path.read_text())

    def set_state(self, **changes):
        data = self.state()
        data.update(changes)
        self.state_path.write_text(json.dumps(data))

    def log(self):
        return [line for line in self.log_path.read_text().splitlines() if line]

    def run_install(self, action, frame=b"", machine="x86_64", euid=0):
        cfg = MOD.Config(str(self.root), str(self.systemctl), machine, euid)

        class Stdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
        out, err = io.StringIO(), io.StringIO()
        sys.stdin, sys.stdout, sys.stderr = Stdin(frame), out, err
        try:
            try:
                MOD.run([action], cfg)
                code = 0
            except MOD.InstallError as exc:
                err.write(MOD.CODES[exc.code] + "\n")
                code = 1
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        finally:
            sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
        return subprocess.CompletedProcess(
            [action], code, out.getvalue().encode(), err.getvalue().encode()
        )

    def assert_silent_secrets(self, proc):
        for secret in SECRETS:
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)

    def assert_decoys(self):
        for path, data in self.decoys.items():
            self.assertEqual(path.read_bytes(), data)
        names = {path.name for path in (self.root / "var/lib/pve-native-qos").iterdir()}
        self.assertIn("inventory.json", names)
        self.assertTrue(names <= {"inventory.json", "installed.json"})

    def assert_units(self):
        self.assertTrue(set(self.log()).issubset(ALLOWED))

    def assert_ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertEqual(proc.stdout, b"QOS_INSTALL_OK\n")
        self.assertEqual(proc.stderr, b"")
        self.assert_silent_secrets(proc)
        self.assert_decoys()
        self.assert_units()

    def assert_fail(self, proc, code):
        self.assertEqual(proc.returncode, 1, proc.stderr.decode())
        self.assertEqual(proc.stderr.decode(), MOD.CODES[code] + "\n")
        self.assertNotIn(b"QOS_INSTALL_OK", proc.stdout)
        self.assert_silent_secrets(proc)
        self.assert_decoys()
        self.assert_units()

    def managed(self, path):
        return self.root / path.lstrip("/")

    def test_unit_hash_comes_from_the_service_file(self):
        source = SCRIPT.read_text()
        self.assertNotIn("Description=", source)
        self.assertIn(b"Description=PVE Advanced Tools QoS\n", self.unit)
        self.assertIn("__QOS_UNIT_SHA256__", source)
        self.assertIn("__QOS_PKG_VERSION__", source)
        self.assertEqual(MOD.EXPECTED_UNIT_SHA256, hashlib.sha256(self.unit).hexdigest())
        self.assertEqual(MOD.EXPECTED_VERSION, self.version)

    def test_frame_header_lengths_and_checksums(self):
        packed = build_frame(self.binary, CRED.encode())
        header, body = packed.split(b"\n\n", 1)
        lines = header.decode().split("\n")
        self.assertEqual(lines[:2], ["QOSPKG1", "1"])
        lengths = [int(line) for line in lines[2:6]]
        digests = lines[6:10]
        self.assertEqual(len(lines), 10)
        self.assertEqual(sum(lengths), len(body))
        offset = 0
        parts = []
        for length, digest in zip(lengths, digests):
            chunk = body[offset : offset + length]
            offset += length
            self.assertEqual(hashlib.sha256(chunk).hexdigest(), digest)
            parts.append(chunk)
        self.assertEqual(
            parts[0],
            b'{"node_ip":"10.0.0.8","panel_url":"https://panel.example/","token":"pair-token"}',
        )
        self.assertEqual(parts[1], self.unit)
        self.assertEqual(parts[2], CRED.encode())
        self.assertEqual(parts[3], self.binary)
        parsed = MOD.parse_frame(packed)
        self.assertEqual(parsed, parts)

    def test_preflight_accepts_the_fixture_platform(self):
        junk = self.root / "tmp/unrelated"
        junk.write_text("keep")
        self.assert_ok(self.run_install("preflight"))
        self.assertFalse((self.root / "run/qos-install.lock").exists())
        self.assertEqual(junk.read_text(), "keep")
        self.assertEqual(self.log(), ["--version"])

    def test_arch_machine_and_wrong_elf(self):
        self.assert_fail(self.run_install("preflight", machine="aarch64"), "ARCH")
        wrong = bytearray(self.binary)
        wrong[18] = 183
        proc = self.run_install("install", build_frame(bytes(wrong)))
        self.assert_fail(proc, "ARCH")
        self.assertFalse(self.managed(BIN).exists())
        self.assertNotIn("start", " ".join(self.log()))

    def test_privilege_and_systemd(self):
        self.assert_fail(self.run_install("preflight", euid=1), "PRIVILEGE")
        self.set_state(version_fail=True)
        self.assert_fail(self.run_install("preflight"), "SYSTEMD")

    def test_package_and_checksum_do_not_activate(self):
        self.assert_fail(self.run_install("install", b""), "PACKAGE")
        self.assert_fail(self.run_install("install", build_frame(self.binary) + b"x"), "PACKAGE")
        bad = bytearray(self.binary)
        bad[0:4] = b"XXXX"
        self.assert_fail(self.run_install("install", build_frame(bytes(bad))), "PACKAGE")
        packed = bytearray(build_frame(self.binary))
        packed[-1] ^= 0x01
        self.assert_fail(self.run_install("install", bytes(packed)), "CHECKSUM")
        self.assert_fail(self.run_install("install", build_frame(self.bad_binary)), "PACKAGE")
        self.assertFalse(any(line.startswith(("start", "restart", "enable")) for line in self.log()))
        self.assertFalse(self.managed(BIN).exists())

    def test_config_rejection_leaves_no_service(self):
        proc = self.run_install("install", build_frame(self.binary, pairing="REJECT_CONFIG"))
        self.assert_fail(proc, "CONFIG")
        self.assertFalse(self.managed(CONF).exists())
        self.assertFalse(self.state()["active"])
        bad_url = build_frame(self.binary, panel="http://10.1.1.1/")
        self.assert_fail(self.run_install("install", bad_url), "CONFIG")

    def test_install_modes_and_retry_after_a_clean_failure(self):
        stale = self.root / "tmp/qos-install-stale"
        stale.mkdir()
        (stale / "inside").write_text("temp")
        link = self.root / "tmp/qos-install-link"
        link.symlink_to(self.decoys_key())
        leftover = self.managed("/usr/local/bin/.pve-native-qos.qos-new")
        leftover.write_text("partial")
        self.set_state(fail_start=1)
        failed = self.run_install("install", build_frame(self.binary, CRED.encode()))
        self.assert_fail(failed, "SERVICE")
        self.assertFalse(self.managed(BIN).exists())
        self.assertFalse(self.managed(UNIT_PATH).exists())
        self.assertFalse(self.managed(CONF).exists())
        self.assertFalse(self.managed(TOKEN).exists())
        self.assertFalse(self.managed("/etc/pve-native-qos").exists())
        self.assertFalse(self.managed("/var/lib/pve-native-qos/installed.json").exists())
        self.assertFalse(self.state()["active"])
        self.assertFalse(self.state()["enabled"])
        self.assertEqual((stale / "inside").read_text(), "temp")
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(), self.decoys_key())
        self.assertEqual(leftover.read_text(), "partial")
        self.assertFalse(any(path.name.startswith(".qos-stage-") for path in self.managed("/usr/local/bin").iterdir()))
        self.assert_ok(self.run_install("install", build_frame(self.binary, CRED.encode())))
        self.assertEqual(stat.S_IMODE(self.managed(BIN).stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.managed(UNIT_PATH).stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.managed(CONF).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.managed(TOKEN).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.managed("/etc/pve-native-qos").stat().st_mode), 0o700)
        self.assertEqual(self.managed(TOKEN).read_text(), CRED + "\n")
        saved = json.loads(self.managed(CONF).read_text())
        self.assertEqual(saved["panel_url"], PANEL)
        self.assertEqual(saved["node_ip"], NODE)
        self.assertEqual(saved["token"], PAIR)
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        receipt = json.loads(self.managed("/var/lib/pve-native-qos/installed.json").read_text())
        self.assertEqual(receipt["format"], 1)
        self.assertEqual(receipt["digest"], hashlib.sha256(self.managed(BIN).read_bytes()).hexdigest())
        self.assertEqual(len(receipt["generation"]), 64)
        self.assertEqual(stat.S_IMODE(self.managed("/var/lib/pve-native-qos/installed.json").stat().st_mode), 0o600)
        self.assertFalse(self.managed("/var/lib/pve-native-qos/restore-proof.json").exists())
        self.assertEqual(leftover.read_text(), "partial")
        self.assertEqual((stale / "inside").read_text(), "temp")
        self.assert_units()

    def decoys_key(self):
        return self.root / "var/lib/pve-native-qos/inventory.json"

    def test_omitted_credential_preserves_custom_config(self):
        self.seed_custom()
        proc = self.run_install("install", build_frame(self.binary))
        self.assert_ok(proc)
        saved = json.loads(self.managed(CONF).read_text())
        self.assertEqual(saved["token"], PAIR)
        self.assertEqual(saved["pve_ca"], "/etc/pve/pve-root-ca.pem")
        self.assertEqual(saved["panel_ca"], "/etc/pve-native-qos/panel-ca.pem")
        self.assertEqual(saved["pve_node"], "pve1")
        self.assertEqual(saved["pve_token_file"], "/etc/pve-native-qos/custom.token")
        self.assertEqual(saved["source_endpoint"], "https://source.example/api")
        self.assertEqual(saved["source_token_file"], "/etc/pve-native-qos/source.token")
        self.assertEqual(self.managed("/etc/pve-native-qos/custom.token").read_bytes(), b"old-custom-secret\n")
        self.assertEqual(self.managed("/etc/pve-native-qos/source.token").read_bytes(), b"source-secret\n")
        self.assertFalse(self.managed(TOKEN).exists())

    def test_credential_is_written_only_at_the_canonical_path(self):
        self.seed_custom()
        proc = self.run_install("install", build_frame(self.binary, CRED.encode()))
        self.assert_ok(proc)
        self.assertEqual(self.managed(TOKEN).read_text(), CRED + "\n")
        self.assertEqual(self.managed("/etc/pve-native-qos/custom.token").read_bytes(), b"old-custom-secret\n")
        saved = json.loads(self.managed(CONF).read_text())
        self.assertEqual(saved["pve_token_file"], TOKEN)

    def test_service_failure_restores_previous_files(self):
        first = self.run_install("install", build_frame(self.binary, CRED.encode()))
        self.assert_ok(first)
        previous_conf = self.managed(CONF).read_bytes()
        previous_token = self.managed(TOKEN).read_bytes()
        previous_bin = self.managed(BIN).read_bytes()
        self.set_state(fail_restart=1)
        proc = self.run_install(
            "install",
            build_frame(self.binary, b"qos@pve!agent=new-secret", pairing="pair-token-2"),
        )
        self.assert_fail(proc, "SERVICE")
        self.assertEqual(self.managed(CONF).read_bytes(), previous_conf)
        self.assertEqual(self.managed(TOKEN).read_bytes(), previous_token)
        self.assertEqual(self.managed(BIN).read_bytes(), previous_bin)
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])
        self.assertNotIn(b"new-secret", self.managed(TOKEN).read_bytes())

    def test_recovery_when_the_previous_service_cannot_start(self):
        self.assert_ok(self.run_install("install", build_frame(self.binary, CRED.encode())))
        previous = self.managed(CONF).read_bytes()
        self.set_state(fail_restart=2)
        proc = self.run_install("install", build_frame(self.binary, pairing="pair-token-2"))
        self.assert_fail(proc, "RECOVERY")
        self.assertEqual(self.managed(CONF).read_bytes(), previous)

    def test_identical_running_service_is_not_activated_again(self):
        frame = build_frame(self.binary, CRED.encode())
        self.assert_ok(self.run_install("install", frame))
        mark = len(self.log())
        self.assert_ok(self.run_install("install", frame))
        self.assertEqual(
            self.log()[mark:],
            ["--version", f"is-active {UNIT_NAME}", f"is-enabled {UNIT_NAME}"],
        )

    def test_symlink_at_the_config_path_is_rejected(self):
        conf_dir = self.managed("/etc/pve-native-qos")
        conf_dir.mkdir(mode=0o700)
        target = self.root / "tmp/kept.json"
        target.write_text('{"token":"old-token"}\n')
        self.managed(CONF).symlink_to(target)
        proc = self.run_install("install", build_frame(self.binary, CRED.encode()))
        self.assert_fail(proc, "CONFIG")
        self.assertTrue(self.managed(CONF).is_symlink())
        self.assertEqual(target.read_text(), '{"token":"old-token"}\n')
        self.assertFalse(self.state()["active"])

    def test_symlink_at_the_binary_is_not_replaced(self):
        target = self.root / "tmp/kept-bin"
        target.write_bytes(b"not-the-agent")
        self.managed(BIN).symlink_to(target)
        proc = self.run_install("install", build_frame(self.binary, CRED.encode()))
        self.assert_fail(proc, "CONFIG")
        self.assertTrue(self.managed(BIN).is_symlink())
        self.assertEqual(target.read_bytes(), b"not-the-agent")
        self.assertFalse(self.state()["active"])

    def test_identical_active_but_disabled_is_enabled_without_restart(self):
        frame = build_frame(self.binary, CRED.encode())
        self.assert_ok(self.run_install("install", frame))
        self.set_state(enabled=False)
        mark = len(self.log())
        self.assert_ok(self.run_install("install", frame))
        self.assertEqual(
            self.log()[mark:],
            ["--version", f"is-active {UNIT_NAME}", f"is-enabled {UNIT_NAME}", f"enable {UNIT_NAME}"],
        )
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])

    def test_replace_failure_restarts_the_previous_service(self):
        self.assert_ok(self.run_install("install", build_frame(self.binary, CRED.encode())))
        previous = self.managed(CONF).read_bytes()
        leftover = self.managed("/usr/local/bin/.pve-native-qos.qos-new")
        leftover.write_text("leave-me")
        junk = self.root / "tmp/unrelated"
        junk.write_text("keep")
        real = MOD.atomic_write

        def wrapped(path, data, mode):
            if path == str(self.managed(TOKEN)):
                raise OSError(5, "io")
            return real(path, data, mode)

        MOD.atomic_write = wrapped
        try:
            proc = self.run_install("install", build_frame(self.binary, b"qa@pve!fixture=new", pairing="pair-token-2"))
        finally:
            MOD.atomic_write = real
        self.assert_fail(proc, "PACKAGE")
        self.assertEqual(self.managed(CONF).read_bytes(), previous)
        self.assertEqual(leftover.read_text(), "leave-me")
        self.assertEqual(junk.read_text(), "keep")
        self.assertTrue(self.state()["active"])
        self.assertTrue(self.state()["enabled"])

    def test_cli_does_not_read_a_test_root_from_the_environment(self):
        source = SCRIPT.read_text()
        self.assertNotIn("QOS_INSTALL_ROOT", source)
        self.assertNotIn("QOS_INSTALL_SYSTEMCTL", source)
        self.assertNotIn("QOS_INSTALL_TEST", source)
        saved = os.environ.copy()
        try:
            os.environ["QOS_INSTALL_ROOT"] = str(self.root)
            os.environ["QOS_INSTALL_SYSTEMCTL"] = str(self.systemctl)
            os.environ["QOS_INSTALL_MACHINE"] = "aarch64"
            cfg = MOD.production_config()
            self.assertIsNone(cfg.root)
            self.assertEqual(cfg.systemctl, "systemctl")
            self.assertIsNone(cfg.machine)
            self.assertEqual(MOD.managed(cfg, BIN), BIN)
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def seed_custom(self):
        conf_dir = self.managed("/etc/pve-native-qos")
        conf_dir.mkdir(mode=0o700)
        self.managed(CONF).write_text(
            json.dumps(
                {
                    "panel_url": "https://old.example/",
                    "node_ip": "10.0.0.1",
                    "token": "old-token",
                    "pve_ca": "/etc/pve/pve-root-ca.pem",
                    "panel_ca": "/etc/pve-native-qos/panel-ca.pem",
                    "pve_node": "pve1",
                    "pve_token_file": "/etc/pve-native-qos/custom.token",
                    "source_endpoint": "https://source.example/api",
                    "source_token_file": "/etc/pve-native-qos/source.token",
                }
            )
        )
        self.managed("/etc/pve-native-qos/custom.token").write_bytes(b"old-custom-secret\n")
        self.managed("/etc/pve-native-qos/source.token").write_bytes(b"source-secret\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
