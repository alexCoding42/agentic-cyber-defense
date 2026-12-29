"""Alert classification and routing rules shared by persistence and Discord."""
import hashlib
import json
import re
from datetime import datetime
from typing import NamedTuple
from zoneinfo import ZoneInfo

PARIS = ZoneInfo("Europe/Paris")
BURST_SECONDS = 15
# Evaluate the stored flags on insert and on subsequent reads. Do not
# reclassify historical events using the current host configuration.
REPORTABLE_SQL = "hostinger_telemetry = 0 AND known_ssh = 0"
POLICY = {
    "Emergency": ("critical", 0xC0392B),
    "Alert": ("critical", 0xC0392B),
    "Critical": ("critical", 0xC0392B),
    "Error": ("security", 0xE67E22),
    "Warning": ("security", 0xE67E22),
    "Notice": ("security", 0x2874A6),
    "Informational": (None, None),
    "Debug": (None, None),
}

ED25519_FINGERPRINT = r"SHA256:[A-Za-z0-9+/]{43}"
SSH_KEY_LOGIN = re.compile(
    rf"Accepted publickey for \S+ from \S+ port [0-9]{{1,5}} ssh2: ED25519 (?P<fingerprint>{ED25519_FINGERPRINT})",
    re.ASCII,
)

HOSTINGER_PATH = re.compile(r"/dev/shm/hstgr\.[A-Za-z0-9]{6}/f")
HOSTINGER_CAPABILITIES = (
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_LINUX_IMMUTABLE CAP_NET_BIND_SERVICE CAP_NET_BROADCAST CAP_NET_ADMIN CAP_NET_RAW "
    "CAP_IPC_LOCK CAP_IPC_OWNER CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_SYS_PACCT "
    "CAP_SYS_ADMIN CAP_SYS_BOOT CAP_SYS_NICE CAP_SYS_RESOURCE CAP_SYS_TIME CAP_SYS_TTY_CONFIG CAP_MKNOD "
    "CAP_LEASE CAP_AUDIT_WRITE CAP_AUDIT_CONTROL CAP_SETFCAP CAP_MAC_OVERRIDE CAP_MAC_ADMIN CAP_SYSLOG "
    "CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_AUDIT_READ CAP_PERFMON CAP_BPF CAP_CHECKPOINT_RESTORE"
)
HOSTINGER_CONTEXT = {
    "evt.type": "execve",
    "evt.res": "SUCCESS",
    "evt.arg.flags": "EXE_WRITABLE",
    "container.id": "host",
    "user.uid": 0,
    "user.name": "root",
    "user.loginuid": -1,
    "group.gid": 0,
    "group.name": "root",
    "proc.name": "f",
    "proc.pname": "sh",
    "proc.tty": 0,
    "proc.cwd": "/",
    "proc.pexepath": "/usr/bin/dash",
    "proc.aexepath[2]": "/usr/bin/timeout",
    "proc.aexepath[3]": "/usr/sbin/qemu-ga",
    "proc.aexepath[4]": "/usr/lib/systemd/systemd",
    "proc.apid[4]": 1,
    "thread.cgroups": (
        "cpuset=/system.slice/qemu-guest-agent.service cpu=/system.slice/qemu-guest-agent.service cpuacct=/ "
        "blkio=/system.slice/qemu-guest-agent.service memory=/system.slice/qemu-guest-agent.service"
    ),
    "thread.cap_effective": HOSTINGER_CAPABILITIES,
    "thread.cap_permitted": HOSTINGER_CAPABILITIES,
}
# Each entry pairs the hashes of the executable and parent command lines from one observed variant.
HOSTINGER_COMMAND_HASH_PAIRS = (
    (
        "c05e629321e934d6c085fb8ee54e5f78db5242971a44a6ed6cbff1cd76e3574c",
        "d356ff89255ce18af4241d592d909da5cd181021b8ecc4716b1f294407ca5d91",
    ),
    (
        "af7f89e5595c374962872829d37459dd314717e170bce90b54ced109f7618f40",
        "cecc8f702f72ea0e92ebdf6461c060587685a36a07100e3ce772c798f8d10e01",
    ),
)


def parse_alert(raw):
    if not raw:
        return None
    try:
        event = json.loads(raw)
        if not isinstance(event, dict) or not isinstance(event.get("output_fields"), dict):
            return None
        if not isinstance(event.get("rule"), str) or not event["rule"].strip():
            return None
        if event.get("priority") not in POLICY:
            return None
        timestamp = datetime.fromisoformat(event["time"])
        if timestamp.utcoffset() is None:
            return None
        timestamp.astimezone(PARIS)
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
        return None
    return event


def known_ssh_login(db, raw, fields, at, settings):
    profiles = settings["ssh_local_only"]
    match = SSH_KEY_LOGIN.fullmatch(raw) if profiles else None
    address = fields["ssh.address"]
    if not match or (fields["ssh.user"], address, match["fingerprint"]) not in profiles:
        return False
    # Even one recent failure from this address warrants a visible success.
    return db.execute(
        "SELECT 1 FROM ssh_attempts WHERE address=? AND at BETWEEN ? AND ? LIMIT 1",
        (address, at - settings["ssh_window_seconds"], at),
    ).fetchone() is None


def is_hostinger_telemetry(event):
    if (event["rule"], event.get("source"), event["priority"]) != (
        "Execution from /dev/shm", "syscall", "Warning",
    ):
        return False

    fields = event["output_fields"]
    path = fields.get("proc.exepath")
    if not isinstance(path, str) or not HOSTINGER_PATH.fullmatch(path):
        return False

    for key, expected in HOSTINGER_CONTEXT.items():
        value = fields.get(key)
        if type(value) is not type(expected) or value != expected:
            return False

    pids = [fields.get(key) for key in ("proc.pid", "proc.ppid", "proc.apid[2]", "proc.apid[3]")]
    if any(type(pid) is not int or pid <= 1 for pid in pids) or len(set(pids)) != len(pids):
        return False

    commands = (fields.get("proc.cmdline"), fields.get("proc.pcmdline"))
    if any(not isinstance(command, str) or not command.isascii() for command in commands):
        return False

    hashes = tuple(hashlib.sha256(command.encode("ascii")).hexdigest() for command in commands)
    return hashes in HOSTINGER_COMMAND_HASH_PAIRS


def is_path(value):
    return isinstance(value, str) and value.startswith("/")


def details(event, journal_host):
    fields = event["output_fields"]
    file_keys = ("fd.name", "fs.path.name", "fs.path.target", "fs.path.source")
    file_path = next((fields[key] for key in file_keys if is_path(fields.get(key))), None)
    candidates = {
        "Règle": event["rule"],
        "Hôte": event.get("hostname") or journal_host,
        "Utilisateur effectif": fields.get("user.name"),
        "UID": fields.get("user.uid"),
        "Login UID": fields.get("user.loginuid"),
        "Processus": fields.get("proc.name"),
        "Exécutable": fields.get("proc.exepath") if is_path(fields.get("proc.exepath")) else None,
        "Fichier": file_path,
        "Conteneur": fields.get("container.name"),
        "ID du conteneur": fields.get("container.id"),
        "Source": event.get("source"),
        "Utilisateur SSH": fields.get("ssh.user"),
        "Adresse SSH": fields.get("ssh.address"),
        "Méthode SSH": fields.get("ssh.method"),
        "Sujet Auditd": fields.get("audit.subject"),
        "Opération Auditd": fields.get("audit.action"),
        "Cible Auditd": fields.get("audit.target"),
        "Table Netfilter": fields.get("audit.table"),
        "Composant": fields.get("monitor.component"),
        "État": fields.get("monitor.state"),
    }
    return {label: value for label, value in candidates.items() if isinstance(value, str) or type(value) is int}


class Delivery(NamedTuple):
    route: str
    key: str | None = None
    delay: int = 0
    burst: bool = False


def delivery_for(event, journal_host, reportable, notice_window, batch):
    """Filtered events are counted separately. Informational and Debug remain reportable."""
    route, _ = POLICY[event["priority"]]
    if not reportable or route is None:
        return None
    if batch is not None:
        identity = json.dumps([event["source"], event["priority"], batch])
        key = hashlib.sha256(identity.encode()).hexdigest()
        if batch[0] == "parent":
            return Delivery(route, key, burst=True)
        return Delivery(route, key, delay=3)
    if event["priority"] == "Notice" and notice_window:
        identity = json.dumps(details(event, journal_host), sort_keys=True)
        return Delivery(route, hashlib.sha256(identity.encode()).hexdigest(), delay=notice_window)
    return Delivery(route)
