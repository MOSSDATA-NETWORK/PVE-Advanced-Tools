#!/usr/bin/env python3
"""Install this project's QoS agent on one Proxmox VE node.

The panel runs this fixed script as root, or through noninteractive sudo.
The install frame arrives on stdin. The unit check and package version are
stamped into this script at build time; the command does not take a test root.

Failure lines, exactly one of these, go to stderr:

QOS_INSTALL_ARCH: Linux x86_64 Proxmox VE is required
QOS_INSTALL_PRIVILEGE: root is required
QOS_INSTALL_SYSTEMD: systemd and python3 are required
QOS_INSTALL_PACKAGE: agent package is unusable
QOS_INSTALL_CHECKSUM: agent checksum does not match
QOS_INSTALL_CONFIG: node configuration was rejected
QOS_INSTALL_SERVICE: QoS service was not activated
QOS_INSTALL_RECOVERY: could not restore the previous QoS service
QOS_CONTROL_RESTORE: VM limits were not restored
QOS_CONTROL_UPGRADE: installed QoS agent cannot restore limits
QOS_CONTROL_SERVICE: QoS service was not changed
QOS_CONTROL_REMOVE: installed QoS files were not removed
QOS_CONTROL_IDENTITY: QoS node identity does not match
QOS_CONTROL_CONFIG: QoS service configuration does not match
"""

import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

CODES = {
    "ARCH": "QOS_INSTALL_ARCH: Linux x86_64 Proxmox VE is required",
    "PRIVILEGE": "QOS_INSTALL_PRIVILEGE: root is required",
    "SYSTEMD": "QOS_INSTALL_SYSTEMD: systemd and python3 are required",
    "PACKAGE": "QOS_INSTALL_PACKAGE: agent package is unusable",
    "CHECKSUM": "QOS_INSTALL_CHECKSUM: agent checksum does not match",
    "CONFIG": "QOS_INSTALL_CONFIG: node configuration was rejected",
    "SERVICE": "QOS_INSTALL_SERVICE: QoS service was not activated",
    "RECOVERY": "QOS_INSTALL_RECOVERY: could not restore the previous QoS service",
    "CONTROL_RESTORE": "QOS_CONTROL_RESTORE: VM limits were not restored",
    "CONTROL_UPGRADE": "QOS_CONTROL_UPGRADE: installed QoS agent cannot restore limits",
    "CONTROL_SERVICE": "QOS_CONTROL_SERVICE: QoS service was not changed",
    "CONTROL_REMOVE": "QOS_CONTROL_REMOVE: installed QoS files were not removed",
    "CONTROL_IDENTITY": "QOS_CONTROL_IDENTITY: QoS node identity does not match",
    "CONTROL_CONFIG": "QOS_CONTROL_CONFIG: QoS service configuration does not match",
}
RESTORE_TIMEOUT = 420
STARTUP_GRACE = 5.0
SHOW_FIELDS = (
    "FragmentPath",
    "DropInPaths",
    "ExecStart",
    "Environment",
    "EnvironmentFiles",
    "LoadState",
)

BIN = "/usr/local/bin/pve-native-qos"
UNIT_PATH = "/etc/systemd/system/pve-native-qos.service"
UNIT_NAME = "pve-native-qos.service"
CONF_DIR = "/etc/pve-native-qos"
CONF = "/etc/pve-native-qos/node.json"
TOKEN = "/etc/pve-native-qos/pve.token"
LOCK = "/run/qos-install.lock"
STATE_DIR = "/var/lib/pve-native-qos"
MARKER = "/var/lib/pve-native-qos/service-off"
LEDGER = "/var/lib/pve-native-qos/qos-enforcement.json"
RECEIPT = "/var/lib/pve-native-qos/installed.json"
PROOF = "/var/lib/pve-native-qos/restore-proof.json"
RESTORED = b"QOS_RESTORED\n"
ACTIONS = ("preflight", "install", "restore", "stop", "start", "uninstall")
MAX_BOOTSTRAP = 8192
MAX_UNIT = 16384
MAX_TOKEN = 4096
MAX_BINARY = 128 * 1024 * 1024
MIN_BINARY = 64
MAX_FRAME = MAX_BINARY + MAX_BOOTSTRAP + MAX_UNIT + MAX_TOKEN + 1024
MODE_DIR = 0o700
MODE_SECRET = 0o600
MODE_BIN = 0o755
MODE_UNIT = 0o644
HEX = set("0123456789abcdef")
# Replaced from deploy/pve-native-qos.service and the package version at build time.
EXPECTED_UNIT_SHA256 = "__QOS_UNIT_SHA256__"
EXPECTED_VERSION = "__QOS_PKG_VERSION__"
CLEAN_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "HOME": "/root",
}


class InstallError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Config:
    def __init__(self, root, systemctl, machine, euid):
        self.root = root
        self.systemctl = systemctl
        self.machine = machine
        self.euid = euid


class Snap:
    def __init__(self, path, existed, data, mode):
        self.path = path
        self.existed = existed
        self.data = data
        self.mode = mode


def die(code):
    sys.stderr.write(CODES[code] + "\n")
    raise SystemExit(1)


def succeed():
    sys.stdout.write("QOS_INSTALL_OK\n")


def production_config():
    """Real install settings. Tests pass their own Config; nothing here reads the environment."""
    return Config(None, "systemctl", None, None)


def managed(cfg, abs_path):
    if (
        not abs_path.startswith("/")
        or "\0" in abs_path
        or any(part == ".." for part in abs_path.split("/"))
    ):
        raise InstallError("PACKAGE")
    if cfg.root is None:
        return abs_path
    return cfg.root + abs_path


def effective_uid(cfg):
    if cfg.euid is not None:
        return cfg.euid
    return os.geteuid()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_rmtree(path):
    """Remove an installer temp tree without following a planted symlink."""
    if os.path.islink(path):
        os.unlink(path)
        return
    for entry in os.scandir(path):
        if entry.is_symlink():
            os.unlink(entry.path)
        elif entry.is_dir(follow_symlinks=False):
            safe_rmtree(entry.path)
        else:
            os.unlink(entry.path)
    os.rmdir(path)


def loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def valid_panel(value):
    if not isinstance(value, str) or len(value) > 2048:
        return False
    if any(ord(char) < 32 or char.isspace() for char in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    if parsed.scheme == "https":
        allowed = True
    elif parsed.scheme == "http":
        allowed = bool(parsed.hostname) and loopback(parsed.hostname)
    else:
        allowed = False
    return bool(allowed and parsed.hostname and parsed.path in ("", "/"))


def valid_plain(value, limit):
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and not any(ord(char) < 32 or char.isspace() for char in value)
    )


def valid_credential(value):
    if not valid_plain(value, MAX_TOKEN) or not value.isascii():
        return False
    if value.count("@") != 1 or value.count("!") != 1 or "=" not in value:
        return False
    user, rest = value.split("@", 1)
    realm, rest = rest.split("!", 1)
    name, secret = rest.split("=", 1)
    return bool(user and realm and name and secret)


def ensure_regular(path):
    if not os.path.lexists(path):
        return
    if os.path.islink(path) or not stat.S_ISREG(os.lstat(path).st_mode):
        raise InstallError("CONFIG")


def is_pve(cfg):
    if os.path.isdir(managed(cfg, "/etc/pve")):
        return True
    if os.path.isfile(managed(cfg, "/usr/bin/pveversion")) and not os.path.islink(
        managed(cfg, "/usr/bin/pveversion")
    ):
        return True
    try:
        with open(managed(cfg, "/etc/os-release"), encoding="utf-8", errors="replace") as stream:
            text = stream.read().lower()
    except OSError:
        return False
    return "proxmox" in text or "id=pve" in text


def preflight(cfg):
    if sys.version_info < (3, 8) or shutil.which("python3") is None:
        raise InstallError("SYSTEMD")
    machine = cfg.machine or os.uname().machine
    if os.uname().sysname != "Linux" or machine != "x86_64" or not is_pve(cfg):
        raise InstallError("ARCH")
    if effective_uid(cfg) != 0:
        raise InstallError("PRIVILEGE")
    unit_dir = managed(cfg, "/etc/systemd/system")
    bin_dir = managed(cfg, "/usr/local/bin")
    if os.path.islink(unit_dir) or not os.path.isdir(unit_dir):
        raise InstallError("SYSTEMD")
    if os.path.islink(bin_dir) or not os.path.isdir(bin_dir):
        raise InstallError("PACKAGE")
    try:
        proc = subprocess.run(
            [cfg.systemctl, "--version"],
            capture_output=True,
            timeout=20,
            env=CLEAN_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise InstallError("SYSTEMD")
    if proc.returncode != 0:
        raise InstallError("SYSTEMD")
    for path in (BIN, UNIT_PATH, CONF, TOKEN):
        ensure_regular(managed(cfg, path))
    conf_dir = managed(cfg, CONF_DIR)
    if os.path.lexists(conf_dir) and (os.path.islink(conf_dir) or not os.path.isdir(conf_dir)):
        raise InstallError("CONFIG")


def parse_frame(blob):
    if len(blob) > MAX_FRAME:
        raise InstallError("PACKAGE")
    split = blob.find(b"\n\n")
    if split < 0 or split > 512:
        raise InstallError("PACKAGE")
    try:
        lines = blob[:split].decode("ascii").split("\n")
    except UnicodeError:
        raise InstallError("PACKAGE")
    if len(lines) != 10 or lines[0] != "QOSPKG1" or lines[1] != "1":
        raise InstallError("PACKAGE")
    try:
        lengths = [int(line, 10) for line in lines[2:6]]
    except ValueError:
        raise InstallError("PACKAGE")
    if any(line != str(length) or length < 0 for line, length in zip(lines[2:6], lengths)):
        raise InstallError("PACKAGE")
    digests = lines[6:10]
    if any(len(item) != 64 or any(char not in HEX for char in item) for item in digests):
        raise InstallError("PACKAGE")
    boot_n, unit_n, token_n, bin_n = lengths
    if (
        boot_n > MAX_BOOTSTRAP
        or unit_n > MAX_UNIT
        or token_n > MAX_TOKEN
        or bin_n > MAX_BINARY
        or bin_n < MIN_BINARY
    ):
        raise InstallError("PACKAGE")
    body = blob[split + 2 :]
    if len(body) != sum(lengths):
        raise InstallError("PACKAGE")
    parts = []
    offset = 0
    for length, digest in zip(lengths, digests):
        chunk = body[offset : offset + length]
        offset += length
        if sha256(chunk) != digest:
            raise InstallError("CHECKSUM")
        parts.append(chunk)
    return parts


def check_elf(blob):
    if len(blob) < MIN_BINARY or len(blob) > MAX_BINARY or blob[:4] != b"\x7fELF":
        raise InstallError("PACKAGE")
    if blob[4] != 2 or blob[5] != 1 or blob[6] != 1:
        raise InstallError("ARCH")
    kind = int.from_bytes(blob[16:18], "little")
    machine = int.from_bytes(blob[18:20], "little")
    if machine != 62:
        raise InstallError("ARCH")
    if kind not in (2, 3):
        raise InstallError("PACKAGE")
    ehsize = int.from_bytes(blob[52:54], "little")
    phentsize = int.from_bytes(blob[54:56], "little")
    phnum = int.from_bytes(blob[56:58], "little")
    phoff = int.from_bytes(blob[32:40], "little")
    ph_end = phoff + phnum * 56
    if ehsize < 64 or phentsize != 56 or phnum < 1 or phoff < 64 or ph_end > len(blob):
        raise InstallError("PACKAGE")
    found = False
    for index in range(phnum):
        off = phoff + index * 56
        if int.from_bytes(blob[off : off + 4], "little") == 1:
            found = True
            break
    if not found:
        raise InstallError("PACKAGE")


def parse_bootstrap(blob):
    try:
        obj = json.loads(blob.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise InstallError("CONFIG")
    if not isinstance(obj, dict) or set(obj) != {"panel_url", "node_ip", "token"}:
        raise InstallError("CONFIG")
    panel, node_ip, token = obj["panel_url"], obj["node_ip"], obj["token"]
    if not valid_panel(panel) or not valid_plain(node_ip, 253) or not valid_plain(token, 4096):
        raise InstallError("CONFIG")
    return panel, node_ip, token


def load_existing(path):
    if not os.path.lexists(path):
        return {}
    ensure_regular(path)
    try:
        with open(path, encoding="utf-8") as stream:
            obj = json.load(stream)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise InstallError("CONFIG")
    if not isinstance(obj, dict):
        raise InstallError("CONFIG")
    if ("source_endpoint" in obj) != ("source_token_file" in obj):
        raise InstallError("CONFIG")
    return obj


def merged_config(existing, panel, node_ip, token, credential):
    out = dict(existing)
    out["panel_url"] = panel
    out["node_ip"] = node_ip
    out["token"] = token
    custom = existing.get("pve_token_file")
    if credential is not None and isinstance(custom, str) and custom != TOKEN:
        out["pve_token_file"] = TOKEN
    return (json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def write_all(fd, data):
    view = memoryview(data)
    while view:
        wrote = os.write(fd, view)
        if wrote <= 0:
            raise InstallError("PACKAGE")
        view = view[wrote:]


def unlink_exact(path):
    if path and os.path.lexists(path) and (os.path.islink(path) or os.path.isfile(path)):
        os.unlink(path)


def atomic_write(path, data, mode):
    """Write via a unique temp file in the destination directory and replace it.

    Only that new temp path is removed. A preexisting sibling, including any
    `.qos-new` file, is left alone.
    """
    parent = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".qos-", dir=parent)
    try:
        try:
            write_all(fd, data)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(path):
            raise InstallError("CONFIG")
        os.replace(tmp, path)
        tmp = None
        dirfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        if os.path.islink(path) or not os.path.isfile(path):
            raise InstallError("CONFIG")
        if stat.S_IMODE(os.lstat(path).st_mode) != mode:
            os.chmod(path, mode)
    except InstallError:
        unlink_exact(tmp)
        raise
    except OSError:
        unlink_exact(tmp)
        raise InstallError("PACKAGE")


def snapshot(path):
    if not os.path.lexists(path):
        return Snap(path, False, None, None)
    ensure_regular(path)
    mode = stat.S_IMODE(os.lstat(path).st_mode)
    with open(path, "rb") as handle:
        return Snap(path, True, handle.read(), mode)


def restore_file(snap):
    try:
        if not snap.existed:
            if os.path.lexists(snap.path):
                if os.path.islink(snap.path) or os.path.isfile(snap.path):
                    os.unlink(snap.path)
                else:
                    raise OSError(snap.path)
            return
        ensure_regular(snap.path)
        if os.path.isfile(snap.path):
            with open(snap.path, "rb") as current:
                if current.read() == snap.data:
                    enforce_mode(snap.path, snap.mode)
                    return
        atomic_write(snap.path, snap.data, snap.mode)
    except InstallError as err:
        if err.code != "RECOVERY":
            raise InstallError("RECOVERY")
        raise
    except Exception:
        raise InstallError("RECOVERY")


def systemctl(cfg, *args, check=True, code="SERVICE"):
    try:
        proc = subprocess.run(
            [cfg.systemctl, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            env=CLEAN_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise InstallError(code)
    if check and proc.returncode != 0:
        raise InstallError(code)
    return proc


def is_active(cfg, code="SERVICE"):
    proc = systemctl(cfg, "is-active", UNIT_NAME, check=False, code=code)
    return proc.returncode == 0 and proc.stdout.strip() == "active"


def is_enabled(cfg, code="SERVICE"):
    proc = systemctl(cfg, "is-enabled", UNIT_NAME, check=False, code=code)
    return proc.returncode == 0 and proc.stdout.strip() == "enabled"


def verify_agent(binary, config):
    try:
        version = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            timeout=30,
            env=CLEAN_ENV,
            cwd=os.path.dirname(binary),
        )
    except (OSError, subprocess.TimeoutExpired):
        raise InstallError("PACKAGE")
    lines = version.stdout.splitlines()
    expected = b"pve-native-qos " + EXPECTED_VERSION.encode()
    if version.returncode != 0 or not lines or lines[0] != expected:
        raise InstallError("PACKAGE")
    try:
        checked = subprocess.run(
            [binary, "--check-config", "--config", config],
            capture_output=True,
            timeout=30,
            env=CLEAN_ENV,
            cwd=os.path.dirname(binary),
        )
    except (OSError, subprocess.TimeoutExpired):
        raise InstallError("CONFIG")
    if checked.returncode != 0:
        raise InstallError("CONFIG")


def prepare_dir(path):
    existed = os.path.isdir(path) and not os.path.islink(path)
    mode = stat.S_IMODE(os.lstat(path).st_mode) if existed else None
    if os.path.lexists(path) and not existed:
        raise InstallError("CONFIG")
    if not existed:
        os.mkdir(path, MODE_DIR)
    os.chmod(path, MODE_DIR)
    return path, existed, mode


def restore_dir(path, existed, mode):
    if not existed:
        if os.path.isdir(path) and not os.path.islink(path):
            try:
                os.rmdir(path)
            except OSError:
                pass
        return
    if os.path.isdir(path) and not os.path.islink(path):
        os.chmod(path, mode)


def enforce_mode(path, mode):
    if os.path.isfile(path) and not os.path.islink(path):
        if stat.S_IMODE(os.lstat(path).st_mode) != mode:
            os.chmod(path, mode)


def rollback(cfg, snaps, dir_state, active, enabled):
    # Disable a new unit before removing its file so systemd can unlink its wants.
    failed = False
    try:
        if not active and is_active(cfg):
            systemctl(cfg, "stop", UNIT_NAME)
        if not enabled and is_enabled(cfg):
            systemctl(cfg, "disable", UNIT_NAME)
    except InstallError:
        failed = True
    for snap in reversed(snaps):
        try:
            restore_file(snap)
        except (InstallError, OSError):
            failed = True
    try:
        restore_dir(*dir_state)
        systemctl(cfg, "daemon-reload")
        if enabled and not is_enabled(cfg):
            systemctl(cfg, "enable", UNIT_NAME)
        if active:
            systemctl(cfg, "restart", UNIT_NAME)
        if is_active(cfg) != active or is_enabled(cfg) != enabled:
            failed = True
    except (InstallError, OSError):
        failed = True
    if failed:
        raise InstallError("RECOVERY")


def apply(cfg, binary, unit, conf_bytes, token_bytes):
    bin_path = managed(cfg, BIN)
    unit_path = managed(cfg, UNIT_PATH)
    conf_path = managed(cfg, CONF)
    token_path = managed(cfg, TOKEN)
    conf_dir = managed(cfg, CONF_DIR)
    snaps = [snapshot(bin_path), snapshot(unit_path), snapshot(conf_path)]
    if token_bytes is not None or os.path.lexists(token_path):
        snaps.append(snapshot(token_path))
    # A stopped node keeps service-off. Reinstall clears it only while activating,
    # and rollback puts that marker back so a failed install stays quiesced.
    guard_ancestors(cfg, MARKER, "CONFIG")
    snaps.append(snapshot(managed(cfg, MARKER)))
    # Receipt and proof roll back with the install. A failed start keeps the previous generation.
    for extra in (RECEIPT, PROOF):
        guard_ancestors(cfg, extra, "CONFIG")
        snaps.append(snapshot(managed(cfg, extra)))
    files = [(snaps[0], binary, MODE_BIN), (snaps[1], unit, MODE_UNIT), (snaps[2], conf_bytes, MODE_SECRET)]
    if token_bytes is not None:
        files.append((snaps[3], token_bytes, MODE_SECRET))
    content_changed = any(not snap.existed or snap.data != data for snap, data, _ in files)
    active = is_active(cfg)
    enabled = is_enabled(cfg)
    dir_state = None
    try:
        dir_state = prepare_dir(conf_dir)
        for snap, data, mode in files:
            if snap.existed and snap.data == data:
                enforce_mode(snap.path, mode)
            else:
                atomic_write(snap.path, data, mode)
        if token_bytes is None and os.path.isfile(token_path) and not os.path.islink(token_path):
            enforce_mode(token_path, MODE_SECRET)
        clear_marker(cfg, "CONFIG")
        publish_receipt(cfg, bin_path, "CONFIG")
        remove_private(cfg, PROOF, "CONFIG")
        unit_changed = not (snaps[1].existed and snaps[1].data == unit)
        if unit_changed:
            systemctl(cfg, "daemon-reload")
        if not enabled:
            systemctl(cfg, "enable", UNIT_NAME)
        if active and content_changed:
            systemctl(cfg, "restart", UNIT_NAME)
        elif not active:
            systemctl(cfg, "start", UNIT_NAME)
        if (not active or content_changed) and not is_active(cfg):
            raise InstallError("SERVICE")
    except (InstallError, OSError) as err:
        if dir_state is None:
            if os.path.isdir(conf_dir) and not os.path.islink(conf_dir):
                dir_state = (conf_dir, True, stat.S_IMODE(os.lstat(conf_dir).st_mode))
            else:
                dir_state = (conf_dir, False, None)
        rollback(cfg, snaps, dir_state, active, enabled)
        if isinstance(err, InstallError):
            raise err
        raise InstallError("PACKAGE")


def install(cfg, blob):
    bootstrap, unit, token, binary = parse_frame(blob)
    if sha256(unit) != EXPECTED_UNIT_SHA256:
        raise InstallError("PACKAGE")
    check_elf(binary)
    panel, node_ip, pairing = parse_bootstrap(bootstrap)
    credential = None
    if token:
        try:
            credential = token.decode("utf-8")
        except UnicodeError:
            raise InstallError("CONFIG")
        if not valid_credential(credential):
            raise InstallError("CONFIG")
    bin_dir = managed(cfg, "/usr/local/bin")
    if os.path.islink(bin_dir) or not os.path.isdir(bin_dir):
        raise InstallError("PACKAGE")
    stage = tempfile.mkdtemp(prefix=".qos-stage-", dir=bin_dir)
    os.chmod(stage, MODE_DIR)
    try:
        existing = load_existing(managed(cfg, CONF))
        conf_bytes = merged_config(existing, panel, node_ip, pairing, credential)
        stage_bin = os.path.join(stage, "pve-native-qos")
        stage_conf = os.path.join(stage, "node.json")
        atomic_write(stage_bin, binary, MODE_BIN)
        atomic_write(stage_conf, conf_bytes, MODE_SECRET)
        verify_agent(stage_bin, stage_conf)
        token_bytes = None if credential is None else (credential + "\n").encode("ascii")
        apply(cfg, binary, unit, conf_bytes, token_bytes)
    finally:
        try:
            safe_rmtree(stage)
        except OSError:
            pass


def acquire_lock(cfg):
    path = managed(cfg, LOCK)
    parent = os.path.dirname(path)
    if os.path.lexists(parent) and (os.path.islink(parent) or not os.path.isdir(parent)):
        raise InstallError("PACKAGE")
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o755)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, MODE_SECRET)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise InstallError("PACKAGE")
    return fd


def guard_ancestors(cfg, abs_path, code):
    """Reject symlink or non-directory parents so later edits cannot leave the tree."""
    if cfg.root is None:
        current = "/"
    else:
        current = cfg.root
        if os.path.islink(current) or not os.path.isdir(current):
            raise InstallError(code)
    for part in abs_path.strip("/").split("/")[:-1]:
        if part in ("", ".", ".."):
            raise InstallError(code)
        current = "/" + part if current == "/" else current + "/" + part
        if os.path.islink(current):
            raise InstallError(code)
        if os.path.lexists(current) and not os.path.isdir(current):
            raise InstallError(code)


def clear_marker(cfg, code):
    path = managed(cfg, MARKER)
    if not os.path.lexists(path):
        return
    guard_ancestors(cfg, MARKER, code)
    if os.path.islink(path) or not os.path.isfile(path):
        raise InstallError(code)
    try:
        os.unlink(path)
    except OSError:
        raise InstallError(code)


def ensure_state_dir(cfg, code):
    guard_ancestors(cfg, STATE_DIR, code)
    path = managed(cfg, STATE_DIR)
    if os.path.islink(path) or (os.path.lexists(path) and not os.path.isdir(path)):
        raise InstallError(code)
    if not os.path.isdir(path):
        parent = os.path.dirname(path)
        if os.path.islink(parent) or not os.path.isdir(parent):
            raise InstallError(code)
        try:
            os.mkdir(path, MODE_DIR)
            os.chmod(path, MODE_DIR)
        except OSError:
            raise InstallError(code)
    return path


def write_marker(cfg, code):
    """Durable gate. The service must see this before it is stopped."""
    ensure_state_dir(cfg, code)
    path = managed(cfg, MARKER)
    guard_ancestors(cfg, MARKER, code)
    if os.path.lexists(path) and (os.path.islink(path) or not os.path.isfile(path)):
        raise InstallError(code)
    try:
        atomic_write(path, b"1\n", MODE_SECRET)
    except InstallError as err:
        if err.code in ("CONFIG", "PACKAGE"):
            raise InstallError(code)
        raise


def hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(char in HEX for char in value)


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def load_record(cfg, abs_path, proof=False):
    """Return a format-1 digest record, or None. Never follow a symlink.

    A proof also carries the pairing hash that was checked before it was written.
    """
    try:
        guard_ancestors(cfg, abs_path, "CONTROL_UPGRADE")
    except InstallError:
        return None
    path = managed(cfg, abs_path)
    if not os.path.lexists(path) or os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(8192 + 1)
    except OSError:
        return None
    if len(raw) > 8192 or not raw.strip():
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None
    keys = {"digest", "format", "generation"}
    if proof:
        keys = keys | {"pairing"}
    if not isinstance(obj, dict) or set(obj) != keys:
        return None
    if obj.get("format") != 1 or not hex64(obj.get("digest")) or not hex64(obj.get("generation")):
        return None
    if proof and not hex64(obj.get("pairing")):
        return None
    return obj


def write_private(cfg, abs_path, data, code):
    ensure_state_dir(cfg, code)
    path = managed(cfg, abs_path)
    guard_ancestors(cfg, abs_path, code)
    if os.path.lexists(path) and (os.path.islink(path) or not os.path.isfile(path)):
        raise InstallError(code)
    try:
        atomic_write(path, data, MODE_SECRET)
    except InstallError as err:
        if err.code in ("CONFIG", "PACKAGE"):
            raise InstallError(code)
        raise


def remove_private(cfg, abs_path, code):
    path = managed(cfg, abs_path)
    if not os.path.lexists(path):
        return
    guard_ancestors(cfg, abs_path, code)
    if os.path.islink(path) or not os.path.isfile(path):
        raise InstallError(code)
    try:
        os.unlink(path)
    except OSError:
        raise InstallError(code)


def publish_receipt(cfg, binary_path, code):
    try:
        digest = file_digest(binary_path)
    except OSError:
        raise InstallError(code)
    generation = hashlib.sha256(os.urandom(32)).hexdigest()
    body = (json.dumps({"digest": digest, "format": 1, "generation": generation}, sort_keys=True) + "\n").encode()
    write_private(cfg, RECEIPT, body, code)


def proof_covers(cfg):
    """The stored barrier matches this install and the pairing just accepted."""
    receipt = load_record(cfg, RECEIPT)
    proof = load_record(cfg, PROOF, proof=True)
    pairing = getattr(cfg, "pairing", "")
    if receipt is None or proof is None or not hex64(pairing):
        return False
    return (
        hmac.compare_digest(receipt["digest"], proof["digest"])
        and hmac.compare_digest(receipt["generation"], proof["generation"])
        and hmac.compare_digest(proof["pairing"], pairing)
    )


def require_binary_receipt(cfg):
    """The on-disk file must be the bundle this install recorded. Check before exec or unlink.

    No receipt, with the canonical unit, is an older install the panel may replace.
    A receipt whose digest does not match is a different file and is not an upgrade.
    """
    receipt = load_record(cfg, RECEIPT)
    if receipt is None:
        raise InstallError("CONTROL_UPGRADE")
    try:
        digest = file_digest(managed(cfg, BIN))
    except OSError:
        raise InstallError("CONTROL_IDENTITY")
    if not hmac.compare_digest(digest, receipt["digest"]):
        raise InstallError("CONTROL_IDENTITY")
    return receipt


def remember_barrier(cfg, code):
    receipt = load_record(cfg, RECEIPT)
    pairing = getattr(cfg, "pairing", "")
    if receipt is None or not hex64(pairing):
        raise InstallError("CONTROL_UPGRADE")
    body = (
        json.dumps(
            {
                "digest": receipt["digest"],
                "format": 1,
                "generation": receipt["generation"],
                "pairing": pairing,
            },
            sort_keys=True,
        )
        + "\n"
    ).encode()
    write_private(cfg, PROOF, body, code)


def binary_status(cfg):
    """`file` is a regular ELF at the pinned path. `absent` or `unsafe` otherwise."""
    try:
        guard_ancestors(cfg, BIN, "CONTROL_UPGRADE")
    except InstallError:
        return "unsafe"
    path = managed(cfg, BIN)
    if not os.path.lexists(path):
        return "absent"
    if os.path.islink(path) or not os.path.isfile(path):
        return "unsafe"
    try:
        with open(path, "rb") as handle:
            magic = handle.read(4)
        mode = os.lstat(path).st_mode
    except OSError:
        return "unsafe"
    if magic != b"\x7fELF" or not stat.S_ISREG(mode) or mode & 0o111 == 0:
        return "unsafe"
    return "file"


def unit_status(cfg):
    """`file` matches the package unit. `foreign` is some other regular file."""
    try:
        guard_ancestors(cfg, UNIT_PATH, "CONTROL_REMOVE")
    except InstallError:
        return "unsafe"
    path = managed(cfg, UNIT_PATH)
    if not os.path.lexists(path):
        return "absent"
    if os.path.islink(path) or not os.path.isfile(path):
        return "unsafe"
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_UNIT + 1)
    except OSError:
        return "unsafe"
    if len(data) > MAX_UNIT or sha256(data) != EXPECTED_UNIT_SHA256:
        return "foreign"
    return "file"


def paths_blocked(cfg):
    """True when the binary, unit, marker, or state directory is reached through a symlink."""
    for abs_path in (BIN, UNIT_PATH, MARKER, STATE_DIR):
        try:
            guard_ancestors(cfg, abs_path, "CONTROL_REMOVE")
        except InstallError:
            return True
        path = managed(cfg, abs_path)
        if os.path.islink(path):
            return True
    return False


def run_agent(binary, args, timeout=60):
    try:
        return subprocess.run(
            [binary, *args],
            capture_output=True,
            timeout=timeout,
            env=CLEAN_ENV,
            cwd=os.path.dirname(binary),
        )
    except subprocess.TimeoutExpired:
        raise InstallError("CONTROL_RESTORE")
    except OSError:
        raise InstallError("CONTROL_UPGRADE")


def supports_restore(binary):
    # Classification only. A binary that cannot say so is not allowed to stop.
    try:
        proc = subprocess.run(
            [binary, "--help"],
            capture_output=True,
            timeout=20,
            env=CLEAN_ENV,
            cwd=os.path.dirname(binary),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and b"--restore-limits" in proc.stdout


def query_word(cfg, verb, code):
    """One systemd state word. A failed query is not a state."""
    proc = systemctl(cfg, verb, UNIT_NAME, check=False, code=code)
    text = proc.stdout.strip()
    if (
        not text
        or "\n" in text
        or len(text) > 32
        or not text.isascii()
        or any(char.isspace() for char in text)
    ):
        raise InstallError(code)
    return text, proc.returncode


def activity(cfg, code):
    # Real systemd: inactive+3 for a stopped unit, inactive+4 when the unit is absent.
    text, rc = query_word(cfg, "is-active", code)
    if text == "active" and rc == 0:
        return "active"
    if text == "inactive" and rc == 3:
        return "inactive"
    if text == "inactive" and rc == 4:
        return "absent"
    raise InstallError(code)


def enablement(cfg, code):
    text, rc = query_word(cfg, "is-enabled", code)
    if text == "enabled" and rc == 0:
        return "enabled"
    if text == "disabled" and rc == 1:
        return "disabled"
    if text == "not-found" and rc == 4:
        return "absent"
    raise InstallError(code)


def unit_present(cfg):
    path = managed(cfg, UNIT_PATH)
    return os.path.lexists(path) and not os.path.islink(path) and os.path.isfile(path)


def confirmed_quiescent(cfg, code):
    active = activity(cfg, code)
    enabled = enablement(cfg, code)
    if active == "active" or enabled == "enabled":
        return False
    if unit_present(cfg):
        return active == "inactive" and enabled == "disabled"
    return active in ("inactive", "absent") and enabled in ("disabled", "absent")


def require_quiescent(cfg, code):
    if not confirmed_quiescent(cfg, code):
        raise InstallError(code)


def running_barrier(cfg):
    """An active MainPID must be this install's binary, config, and state directory."""
    if activity(cfg, "CONTROL_SERVICE") != "active":
        return
    proc = systemctl(
        cfg, "show", "-p", "MainPID", "--value", UNIT_NAME, check=False, code="CONTROL_SERVICE"
    )
    if proc.returncode != 0:
        raise InstallError("CONTROL_SERVICE")
    text = proc.stdout.strip()
    if not text.isdigit() or str(int(text)) != text:
        raise InstallError("CONTROL_SERVICE")
    pid = int(text)
    if pid <= 0:
        raise InstallError("CONTROL_UPGRADE")
    link = managed(cfg, "/proc/%d/exe" % pid)
    binary = managed(cfg, BIN)
    if not os.path.islink(link):
        raise InstallError("CONTROL_UPGRADE")
    try:
        target = os.readlink(link)
        running = os.stat(link)
        current = os.stat(binary)
    except OSError:
        raise InstallError("CONTROL_UPGRADE")
    if target != binary or (running.st_dev, running.st_ino) != (current.st_dev, current.st_ino):
        raise InstallError("CONTROL_UPGRADE")
    require_runtime(cfg, pid)


def directory_entries(path):
    """Names in a real directory. A symlink or unreadable directory cannot be verified."""
    if os.path.islink(path) or not os.path.isdir(path):
        return None
    try:
        return os.listdir(path)
    except OSError:
        return None


def parse_show(stdout, code):
    """Requested properties in whatever order, including fields systemd omits."""
    found = {}
    for line in stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in SHOW_FIELDS or key in found or len(value) > 4096:
            raise InstallError(code)
        found[key] = value
    if not found:
        raise InstallError(code)
    return found


def systemctl_show(cfg, code):
    """Effective unit properties. A non-zero exit is a failed query, not absence."""
    args = ["show", "--all"]
    for field in SHOW_FIELDS:
        args.extend(["-p", field])
    args.append(UNIT_NAME)
    proc = systemctl(cfg, *args, check=False, code=code)
    if proc.returncode != 0:
        raise InstallError(code)
    return parse_show(proc.stdout, code)


def exec_argv(text):
    marker = "argv[]="
    start = text.find(marker)
    if start < 0 or text.find(marker, start + len(marker)) >= 0:
        return None
    rest = text[start + len(marker) :]
    end = rest.find(" ; ")
    if end < 0:
        return None
    argv = rest[:end].strip().split(" ")
    if not argv or any(part == "" for part in argv):
        return None
    return argv


def state_dir_from_environment(text):
    """The state directory this unit will use. None when the setting is not the managed one."""
    key = "PVE_QOS_STATE_DIR"
    if key not in text:
        return STATE_DIR
    values = []
    for token in text.split(" "):
        if token.startswith(key + "="):
            values.append(token.split("=", 1)[1])
        elif key in token:
            return None
    if values != [STATE_DIR]:
        return None
    return STATE_DIR


def require_effective_unit(cfg, unit):
    """The loaded fragment and command must be this install.

    Drop-ins that only change timeouts or logging stay, because ExecStart and the
    state directory are unchanged. Property values are not copied into errors.
    /lib and /usr/lib are not walked; on merged-/usr, /lib is only an alias.
    """
    props = systemctl_show(cfg, "CONTROL_CONFIG")
    if unit == "absent":
        # Debian prints rc 0, LoadState=not-found, and omits ExecStart and EnvironmentFiles.
        if props.get("LoadState") != "not-found" or props.get("FragmentPath") != "":
            raise InstallError("CONTROL_CONFIG")
        if props.get("ExecStart", ""):
            raise InstallError("CONTROL_CONFIG")
        if state_dir_from_environment(props.get("Environment", "")) != STATE_DIR:
            raise InstallError("CONTROL_CONFIG")
        if props.get("EnvironmentFiles", "").strip():
            raise InstallError("CONTROL_CONFIG")
        return
    if props.get("LoadState", "loaded") != "loaded":
        raise InstallError("CONTROL_CONFIG")
    if props.get("FragmentPath") != UNIT_PATH:
        raise InstallError("CONTROL_CONFIG")
    if "ExecStart" not in props or exec_argv(props["ExecStart"]) != [BIN, "--config", CONF]:
        raise InstallError("CONTROL_CONFIG")
    if state_dir_from_environment(props.get("Environment", "")) != STATE_DIR:
        raise InstallError("CONTROL_CONFIG")
    # An unused EnvironmentFiles property is omitted rather than printed empty.
    if props.get("EnvironmentFiles", "").strip():
        raise InstallError("CONTROL_CONFIG")


def process_argv(cfg, pid):
    path = managed(cfg, "/proc/%d/cmdline" % pid)
    if os.path.islink(path) or not os.path.isfile(path):
        raise InstallError("CONTROL_CONFIG")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4096 + 1)
    except OSError:
        raise InstallError("CONTROL_CONFIG")
    if len(raw) > 4096 or not raw.endswith(b"\0"):
        raise InstallError("CONTROL_CONFIG")
    parts = raw[:-1].split(b"\0")
    if any(part == b"" for part in parts):
        raise InstallError("CONTROL_CONFIG")
    return parts


def process_age(cfg, pid):
    """Seconds since the process started, or None when the kernel fields are unusable."""
    stat_path = managed(cfg, "/proc/%d/stat" % pid)
    boot_path = managed(cfg, "/proc/stat")
    if os.path.islink(stat_path) or os.path.islink(boot_path):
        return None
    try:
        with open(stat_path, "rb") as handle:
            raw = handle.read(1024)
        with open(boot_path, "rb") as handle:
            boot = handle.read(8192)
        clk = os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError):
        return None
    end = raw.rfind(b")")
    fields = raw[end + 1 :].split() if end >= 0 else []
    btime = None
    for line in boot.splitlines():
        if line.startswith(b"btime "):
            piece = line.split()
            if len(piece) == 2 and piece[1].isdigit():
                btime = int(piece[1])
            break
    if btime is None or len(fields) < 20 or not fields[19].isdigit() or not isinstance(clk, int) or clk <= 0:
        return None
    return time.time() - (btime + int(fields[19]) / clk)


def lock_held(cfg, pid):
    """True when this PID has the managed daemon.lock inode open."""
    lock = managed(cfg, STATE_DIR + "/daemon.lock")
    if os.path.islink(lock) or not os.path.isfile(lock):
        return False
    try:
        want = os.stat(lock)
    except OSError:
        return False
    fd_dir = managed(cfg, "/proc/%d/fd" % pid)
    names = directory_entries(fd_dir)
    if not names:
        return False
    for name in names[:512]:
        if not name.isdigit():
            continue
        link = fd_dir + "/" + name
        if not os.path.islink(link):
            continue
        try:
            text = os.readlink(link)
            info = os.stat(link)
        except OSError:
            continue
        if text.endswith(" (deleted)"):
            continue
        if (info.st_dev, info.st_ino) == (want.st_dev, want.st_ino):
            return True
    return False


def require_runtime(cfg, pid):
    """The live process must be using the managed config and state directory.

    A process that has the right command line but has not opened daemon.lock yet is
    given the ordinary startup window. Process environment is never read or printed.
    """
    argv = process_argv(cfg, pid)
    expected = [
        os.fsencode(managed(cfg, BIN)),
        b"--config",
        os.fsencode(managed(cfg, CONF)),
    ]
    if argv != expected:
        raise InstallError("CONTROL_CONFIG")
    age = process_age(cfg, pid)
    if age is None or age < 0 or age >= STARTUP_GRACE:
        grace = 0 if age is not None and age >= STARTUP_GRACE else STARTUP_GRACE
    else:
        grace = STARTUP_GRACE - age
    deadline = time.monotonic() + grace
    while True:
        if lock_held(cfg, pid):
            return
        if time.monotonic() >= deadline:
            raise InstallError("CONTROL_CONFIG")
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))


def verify_restore(cfg, allow_absent):
    """Prove limits were restored before stop or removal.

    The on-disk file must match the install receipt before it is executed.
    A changed unit is rejected first. The loaded fragment must still name the
    managed config and state directory. A missing binary is success only when a
    proof for this generation and the accepted pairing was stored after that
    check and the unit is confirmed inactive. An empty or unreadable journal
    is not that proof.
    """
    unit = unit_status(cfg)
    if unit == "foreign":
        raise InstallError("CONTROL_IDENTITY")
    if unit == "unsafe":
        raise InstallError("CONTROL_REMOVE")
    require_effective_unit(cfg, unit)
    status = binary_status(cfg)
    if status == "unsafe":
        raise InstallError("CONTROL_UPGRADE")
    if status == "file":
        require_binary_receipt(cfg)
        running_barrier(cfg)
        binary = managed(cfg, BIN)
        proc = run_agent(
            binary,
            ["--config", managed(cfg, CONF), "--restore-limits"],
            timeout=RESTORE_TIMEOUT,
        )
        if proc.returncode == 0 and proc.stdout == RESTORED:
            return "live"
        if supports_restore(binary):
            raise InstallError("CONTROL_RESTORE")
        raise InstallError("CONTROL_UPGRADE")
    if allow_absent and proof_covers(cfg) and confirmed_quiescent(cfg, "CONTROL_RESTORE"):
        return "proof"
    raise InstallError("CONTROL_RESTORE")


def assert_active_enabled(cfg):
    if activity(cfg, "CONTROL_SERVICE") != "active" or enablement(cfg, "CONTROL_SERVICE") != "enabled":
        raise InstallError("CONTROL_SERVICE")


def quiesce(cfg, code):
    # Marker first, while the process can still observe it, then stop and disable.
    write_marker(cfg, code)
    systemctl(cfg, "stop", UNIT_NAME, check=False, code=code)
    systemctl(cfg, "disable", UNIT_NAME, check=False, code=code)
    require_quiescent(cfg, code)


def start_service(cfg):
    if paths_blocked(cfg):
        raise InstallError("CONTROL_SERVICE")
    if unit_status(cfg) == "foreign":
        raise InstallError("CONTROL_IDENTITY")
    if unit_status(cfg) == "file":
        require_effective_unit(cfg, "file")
    if binary_status(cfg) != "file":
        raise InstallError("CONTROL_UPGRADE")
    if unit_status(cfg) != "file":
        raise InstallError("CONTROL_SERVICE")
    require_binary_receipt(cfg)
    if activity(cfg, "CONTROL_SERVICE") == "active":
        running_barrier(cfg)
    clear_marker(cfg, "CONTROL_SERVICE")
    try:
        systemctl(cfg, "enable", UNIT_NAME, code="CONTROL_SERVICE")
        systemctl(cfg, "start", UNIT_NAME, code="CONTROL_SERVICE")
        assert_active_enabled(cfg)
        running_barrier(cfg)
        remove_private(cfg, PROOF, "CONTROL_SERVICE")
    except InstallError:
        try:
            write_marker(cfg, "CONTROL_SERVICE")
        except InstallError:
            pass
        try:
            if activity(cfg, "CONTROL_SERVICE") == "active":
                systemctl(cfg, "stop", UNIT_NAME, check=False, code="CONTROL_SERVICE")
            systemctl(cfg, "disable", UNIT_NAME, check=False, code="CONTROL_SERVICE")
        except InstallError:
            pass
        raise


def stop_service(cfg):
    if paths_blocked(cfg):
        raise InstallError("CONTROL_SERVICE")
    kind = verify_restore(cfg, allow_absent=True)
    if (
        kind == "proof"
        and binary_status(cfg) != "file"
        and unit_status(cfg) != "file"
        and confirmed_quiescent(cfg, "CONTROL_SERVICE")
    ):
        return
    quiesce(cfg, "CONTROL_SERVICE")
    remember_barrier(cfg, "CONTROL_SERVICE")


def unlink_owned(cfg, abs_path, unit):
    path = managed(cfg, abs_path)
    guard_ancestors(cfg, abs_path, "CONTROL_REMOVE")
    if not os.path.lexists(path):
        return
    if os.path.islink(path) or not os.path.isfile(path):
        raise InstallError("CONTROL_REMOVE")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_UNIT + 1 if unit else 4)
    except OSError:
        raise InstallError("CONTROL_REMOVE")
    if unit:
        if len(data) > MAX_UNIT or sha256(data) != EXPECTED_UNIT_SHA256:
            raise InstallError("CONTROL_REMOVE")
    elif data != b"\x7fELF":
        raise InstallError("CONTROL_REMOVE")
    else:
        require_binary_receipt(cfg)
    try:
        os.unlink(path)
    except OSError:
        raise InstallError("CONTROL_REMOVE")
    if os.path.lexists(path):
        raise InstallError("CONTROL_REMOVE")


def confirm_removed(cfg):
    if os.path.lexists(managed(cfg, BIN)) or os.path.lexists(managed(cfg, UNIT_PATH)):
        raise InstallError("CONTROL_REMOVE")
    require_quiescent(cfg, "CONTROL_REMOVE")


def uninstall_service(cfg):
    if paths_blocked(cfg):
        raise InstallError("CONTROL_REMOVE")
    kind = verify_restore(cfg, allow_absent=True)
    binary = binary_status(cfg)
    unit = unit_status(cfg)
    already = (
        kind == "proof"
        and binary != "file"
        and unit != "file"
        and confirmed_quiescent(cfg, "CONTROL_SERVICE")
    )
    if not already:
        quiesce(cfg, "CONTROL_SERVICE")
        remember_barrier(cfg, "CONTROL_SERVICE")
        if unit == "file":
            unlink_owned(cfg, UNIT_PATH, True)
        if binary == "file":
            unlink_owned(cfg, BIN, False)
    systemctl(cfg, "daemon-reload", code="CONTROL_REMOVE")
    confirm_removed(cfg)


def read_pairing():
    """Exactly 64 lowercase hex bytes, the SHA-256 of the panel pairing token. No newline."""
    try:
        raw = sys.stdin.buffer.read(65)
    except Exception:
        raise InstallError("CONTROL_IDENTITY")
    if len(raw) != 64:
        raise InstallError("CONTROL_IDENTITY")
    try:
        text = raw.decode("ascii")
    except UnicodeError:
        raise InstallError("CONTROL_IDENTITY")
    if not hex64(text):
        raise InstallError("CONTROL_IDENTITY")
    return text


def pairing_digest(cfg):
    """SHA-256 of the token in the canonical node.json. Never follow a symlink."""
    try:
        guard_ancestors(cfg, CONF, "CONTROL_IDENTITY")
    except InstallError:
        raise InstallError("CONTROL_IDENTITY")
    path = managed(cfg, CONF)
    if not os.path.lexists(path) or os.path.islink(path):
        raise InstallError("CONTROL_IDENTITY")
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise InstallError("CONTROL_IDENTITY")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except InstallError:
        raise
    except OSError:
        raise InstallError("CONTROL_IDENTITY")
    try:
        chunks = []
        remaining = 1024 * 1024 + 1
        while remaining > 0:
            try:
                block = os.read(fd, min(65536, remaining))
            except OSError:
                raise InstallError("CONTROL_IDENTITY")
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > 1024 * 1024:
        raise InstallError("CONTROL_IDENTITY")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise InstallError("CONTROL_IDENTITY")
    if not isinstance(obj, dict):
        raise InstallError("CONTROL_IDENTITY")
    token = obj.get("token")
    if not isinstance(token, str) or not valid_plain(token, 4096):
        raise InstallError("CONTROL_IDENTITY")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bind_pairing(cfg):
    """Accept this job only when its pairing is the token on this node. No changes yet."""
    presented = read_pairing()
    actual = pairing_digest(cfg)
    if not hmac.compare_digest(presented, actual):
        raise InstallError("CONTROL_IDENTITY")
    cfg.pairing = actual


def run(argv, cfg=None):
    if len(argv) != 1 or argv[0] not in ACTIONS:
        raise InstallError("PACKAGE")
    if cfg is None:
        cfg = production_config()
    action = argv[0]
    if action == "preflight":
        preflight(cfg)
        succeed()
        return 0
    fd = acquire_lock(cfg)
    try:
        if action != "install":
            bind_pairing(cfg)
        preflight(cfg)
        if action == "install":
            blob = sys.stdin.buffer.read(MAX_FRAME + 1)
            if len(blob) > MAX_FRAME:
                raise InstallError("PACKAGE")
            install(cfg, blob)
        elif action == "restore":
            if paths_blocked(cfg):
                raise InstallError("CONTROL_RESTORE")
            # A lost uninstall receipt retries here first, after the binary is already gone.
            verify_restore(cfg, allow_absent=True)
        elif action == "start":
            start_service(cfg)
        elif action == "stop":
            stop_service(cfg)
        else:
            uninstall_service(cfg)
        succeed()
        return 0
    finally:
        os.close(fd)


def main(argv=None):
    os.umask(0o077)
    try:
        return run(list(sys.argv[1:] if argv is None else argv))
    except InstallError as err:
        die(err.code)
    except SystemExit:
        raise
    except Exception:
        die("PACKAGE")


if __name__ == "__main__":
    sys.exit(main())
