"""Read the local audit trail without privileges and retain complete related records."""
import asyncio
import hashlib
import os
import posixpath
import re
import stat
import time
from contextlib import contextmanager, ExitStack
from pathlib import Path

from monitoring import event, gap, observed, transition

LOG_PATH = Path("/var/log/audit/audit.log")
SOURCE = "Collecte Auditd"
QUIET_SECONDS = 3
BATCH_SIZE = 128
BURST_SECONDS = 15
MAX_LINE = 256 * 1024
RECORD = re.compile(rb"^type=([A-Z_0-9]+) msg=audit\(([0-9]{1,10}\.[0-9]{1,9}):([0-9]{1,20})\): ?")
FIELD = re.compile(r'(?:^|[\s\x27])([a-z][a-z0-9_-]*)=(?:"([^"\r\n]*)"|([^\s\x27"]+))')
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_position (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), device INTEGER, inode INTEGER,
    offset INTEGER NOT NULL, anchor BLOB NOT NULL, skipping INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_records (
    native_id TEXT NOT NULL, digest BLOB NOT NULL, raw BLOB NOT NULL,
    kind TEXT NOT NULL, seen_at REAL NOT NULL, PRIMARY KEY(native_id,digest)
);
CREATE INDEX IF NOT EXISTS audit_end ON audit_records(kind) WHERE kind='EOE';
CREATE INDEX IF NOT EXISTS audit_age ON audit_records(seen_at);
CREATE TABLE IF NOT EXISTS netfilter_bursts (
    first_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL, started REAL NOT NULL, deadline REAL NOT NULL,
    summary_id TEXT UNIQUE REFERENCES events(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS burst_window ON netfilter_bursts(group_key, deadline);
CREATE INDEX IF NOT EXISTS notification_members ON events(notification_id);
"""
# Linux x86-64 and compat x86 syscall numbers. Ambiguous writes stay labelled as access.
MUTATIONS = {
    "c000003e": {76, 77, 82, 83, 84, 85, 86, 87, 88, 90, 91, 92, 93, 94, 188, 189, 190,
                 197, 198, 199, 258, 260, 263, 264, 265, 266, 268, 316, 452},
    "40000003": {8, 9, 10, 15, 16, 38, 39, 40, 83, 92, 93, 94, 95, 182, 198, 207, 212,
                 226, 227, 228, 235, 236, 237, 296, 298, 301, 302, 303, 304, 306, 353, 452},
}
OP_NAMES = {
    "c000003e": {2: "open", 76: "truncate", 77: "ftruncate", 82: "rename", 85: "creat",
                 87: "unlink", 90: "chmod", 91: "fchmod", 257: "openat", 260: "fchownat",
                 263: "unlinkat", 264: "renameat", 268: "fchmodat", 316: "renameat2"},
    "40000003": {5: "open", 8: "creat", 10: "unlink", 15: "chmod", 38: "rename", 92: "truncate",
                 93: "ftruncate", 94: "fchmod", 295: "openat", 298: "fchownat", 301: "unlinkat",
                 302: "renameat", 306: "fchmodat", 353: "renameat2"},
}
OPEN_ARGS = {"c000003e": {2: "a1", 257: "a2"}, "40000003": {5: "a1", 295: "a2"}}
ACCOUNT_TYPES = {"ADD_USER", "DEL_USER", "USER_MGMT", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT",
                 "USER_CHAUTHTOK", "CHGRP_ID"}
NETFILTER_OPS = {"nft_register_rule", "nft_unregister_rule", "nft_register_chain", "nft_unregister_chain",
                 "nft_register_table", "nft_unregister_table", "xt_replace"}
IDENTITY = {"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}
CRON_DIRECTORIES = ("/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
                    "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/")
SYSTEMD_DIRECTORIES = ("/etc/systemd/system/", "/etc/systemd/user/")
DETECTION_TYPES = ACCOUNT_TYPES | {"SYSCALL", "PATH", "CWD", "NETFILTER_CFG"}


def record_header(raw):
    match = RECORD.match(raw)
    if not match:
        return None
    kind, stamp, serial = (item.decode("ascii") for item in match.groups())
    return f"{stamp}:{serial}", kind, match.end()


def parse_record(raw):
    header = record_header(raw)
    if not header:
        return None
    native, kind, start = header
    fields = {}
    if kind in DETECTION_TYPES:
        for key, quoted, scalar in FIELD.findall(raw[start:].decode("utf-8", "replace")):
            fields.setdefault(key, scalar or quoted)
    return native, kind, fields


def scalar_path(value, cwd="/"):
    if not value or value in ("(null)", "?"):
        return None
    if re.fullmatch(r"(?:[a-fA-F0-9]{2})+", value):
        try:
            value = bytes.fromhex(value).decode("utf-8")
        except UnicodeError:
            return None
    if len(value) > 1024 or any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    if not value.startswith("/") and not cwd.startswith("/"):
        return None
    return posixpath.normpath(posixpath.join(cwd, value))


def number(value):
    return int(value) if re.fullmatch(r"[0-9]{1,10}", value or "") else None


def target_rule(path):
    if path == "/etc/sudoers" or path.startswith("/etc/sudoers.d/"):
        return "Configuration sudoers modifiée", "Critical"
    if path in IDENTITY:
        return "Comptes locaux modifiés", None
    if path.startswith(CRON_DIRECTORIES) or path in ("/etc/crontab", "/etc/anacrontab"):
        return "Persistance cron modifiée", None
    if path.startswith(SYSTEMD_DIRECTORIES):
        return "Unité ou timer systemd modifié", None
    if path.startswith("/etc/ufw/"):
        return "Configuration du pare-feu modifiée", None
    if path.startswith(("/etc/systemd/journald.conf.d/", "/etc/rsyslog.d/", "/etc/audit/")) or path in (
        "/etc/systemd/journald.conf", "/etc/rsyslog.conf",
    ):
        return "Configuration de journalisation modifiée", "Critical"
    if path.startswith(("/var/log/audit/audit.log", "/var/log/journal/")) or path == "/var/log/auth.log" or path.startswith("/var/log/auth.log."):
        return "Journal supprimé ou tronqué", "Critical"
    return None


def netfilter_group(net, syscall):
    """Only combine different processes when the audit trail identifies a common actor."""
    pid = number(net.get("pid"))
    command, table, family = net.get("comm"), net.get("table"), net.get("family")
    if not all((pid, command, table, family)) or pid >= 4294967295:
        return None
    if syscall is None:
        # Legacy single-process records without a companion SYSCALL.
        return ("process", pid, command, table, family)
    parent = number(syscall.get("ppid"))
    actor = tuple(number(syscall.get(key)) for key in ("uid", "euid", "auid", "ses"))
    exe = syscall.get("exe")
    base = re.fullmatch(r"(filter|nat|raw|mangle|security)(?::[0-9]+)?", table)
    if (syscall.get("success") != "yes" or number(syscall.get("pid")) != pid
            or not parent or parent <= 1 or parent == pid or parent >= 4294967295
            or any(value is None or value > 4294967295 for value in actor)
            or 4294967295 in actor[:2] or (actor[2] == 4294967295) != (actor[3] == 4294967295)
            or exe not in ("/usr/sbin/xtables-nft-multi", "/usr/sbin/xtables-legacy-multi")
            or (command, family) not in (("iptables", "2"), ("ip6tables", "10")) or not base):
        return None
    return ("parent", parent, actor, exe, command, base[1], family)


def classification(native, records, settings):
    types = {}
    for raw in records:
        parsed = parse_record(raw)
        if parsed:
            types.setdefault(parsed[1], []).append(parsed[2])
    syscall = next(iter(types.get("SYSCALL", ())), {})
    at = float(native.split(":")[0])
    default = settings["audit_priority"]
    fields = {"audit.id": native}
    for key, label in (("pid", "proc.pid"), ("ppid", "proc.ppid"), ("auid", "user.loginuid"),
                       ("euid", "user.uid"), ("ses", "user.sessionid")):
        value = number(syscall.get(key))
        if value is not None and value < 4294967295:
            fields[label] = value

    for kind in sorted(ACCOUNT_TYPES & types.keys()):
        account = next((entry for entry in types[kind] if entry.get("res") == "success"), None)
        if not account:
            continue
        actor = number(account.get("pid"))
        if actor is not None:
            fields["proc.pid"] = actor
        for key, label in (("uid", "user.uid"), ("auid", "user.loginuid")):
            value = number(account.get(key))
            if value is not None and value < 4294967295:
                fields.setdefault(label, value)
        group = account.get("grp") or account.get("group")
        name = group or account.get("acct")
        if name:
            fields["audit.subject"] = name[:128]
        fields["audit.action"] = kind
        membership = kind == "CHGRP_ID" or account.get("op") in ("add-user-to-group", "adding-user-to-group")
        root_assignment = account.get("op") in ("change-uid", "changing-uid") and (
            account.get("new_uid") or account.get("new-uid")
        ) == "0"
        if root_assignment or (membership and group in settings["sensitive_groups"]):
            rule, priority = "Privilèges sensibles modifiés", "Critical"
        elif (kind in ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "CHGRP_ID") or group) and name in settings["sensitive_groups"]:
            rule, priority = "Groupe sensible modifié", default
        else:
            rule, priority = "Comptes locaux modifiés", default
        return event("auditd", rule, priority, at, fields), None

    for net in types.get("NETFILTER_CFG", ()):
        if net.get("op") not in NETFILTER_OPS or syscall.get("success") == "no" or net.get("res") in ("failed", "no"):
            continue
        pid = number(net.get("pid"))
        if pid is not None:
            fields["proc.pid"] = pid
        fields.update({"audit.action": net["op"], "proc.name": net.get("comm"), "audit.table": net.get("table"),
                       "audit.family": net.get("family")})
        group = None
        if len(types["NETFILTER_CFG"]) == 1 and len(types.get("SYSCALL", ())) <= 1:
            group = netfilter_group(net, syscall if "SYSCALL" in types else None)
        return event("auditd", "Règles Netfilter modifiées", default, at, fields), group

    if syscall.get("success") != "yes":
        return None
    arch, code = syscall.get("arch"), number(syscall.get("syscall"))
    confirmed = code in MUTATIONS.get(arch, ())
    flag_arg = OPEN_ARGS.get(arch, {}).get(code)
    flags = syscall.get(flag_arg) if flag_arg else None
    if flags and not re.fullmatch(r"[a-fA-F0-9]{1,16}", flags):
        flags = None
    writable = flags is not None and bool(int(flags, 16) & 3)
    confirmed |= flags is not None and bool(int(flags, 16) & os.O_TRUNC)
    cwd_entry = next(iter(types.get("CWD", ())), {})
    cwd = scalar_path(cwd_entry.get("cwd")) or ""
    targets = []
    for path_record in types.get("PATH", ()):
        name_type = path_record.get("nametype")
        if name_type == "PARENT":
            continue
        path = scalar_path(path_record.get("name"), cwd)
        target = target_rule(path) if path else None
        if target:
            created = writable and name_type == "CREATE"
            if confirmed or created or (writable and target[0] != "Journal supprimé ou tronqué"):
                targets.append((path, target, confirmed or created))
    if not targets:
        return None
    path, (rule, priority), modified = min(targets, key=lambda row: (not row[2], row[1][1] != "Critical"))
    if not modified:
        fields["audit.target"] = rule
        rule, priority = "Accès sensible en écriture", default
    if rule == "Journal supprimé ou tronqué":
        destructive = {"c000003e": {76, 77, 87, 263}, "40000003": {10, 92, 93, 301}}.get(arch, ())
        if code not in destructive and not (flags and int(flags, 16) & os.O_TRUNC):
            return None
    fields.update({"fd.name": path, "proc.exepath": scalar_path(syscall.get("exe")),
                   "evt.type": OP_NAMES.get(arch, {}).get(code)})
    return event("auditd", rule, priority or default, at, fields), None


@contextmanager
def audit_files(path):
    with ExitStack() as stack:
        files = []
        rotations = sorted(((int(p.suffix[1:]), p) for p in path.parent.glob(path.name + ".[0-9]*")
                            if p.suffix[1:].isascii() and p.suffix[1:].isdigit()), reverse=True)
        for candidate in [item[1] for item in rotations[:32]] + [path]:
            try:
                fd = os.open(candidate, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                if candidate == path:
                    raise
                continue
            handle = stack.enter_context(os.fdopen(fd, "rb"))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("audit source is not a regular file")
            files.append((info, handle))
        yield files


def position(db, info, handle, offset, skipping=False):
    handle.seek(max(0, offset - 64))
    anchor = handle.read(min(offset, 64))
    db.execute("INSERT OR REPLACE INTO audit_position VALUES (1,?,?,?,?,?)",
               (info.st_dev, info.st_ino, offset, anchor, skipping))


def ingest(store, path, settings):
    db = store.db
    with audit_files(path) as files, db:
        mark = db.execute("SELECT * FROM audit_position").fetchone()
        transition(store, SOURCE, "healthy", "lecture de la piste Auditd disponible", settings)
        if mark is None:
            info, handle = files[-1]
            position(db, info, handle, info.st_size)
            return False
        index = next((i for i, (info, _) in enumerate(files)
                      if (info.st_dev, info.st_ino) == (mark["device"], mark["inode"])), None)
        offset, skipping = mark["offset"], bool(mark["skipping"])
        reset = index is None or not valid_position(files[index], offset, mark["anchor"])
        if reset:
            first = (mark["device"], mark["inode"], offset, mark["anchor"].hex())
            gap(store, SOURCE, str(first), settings)
            index, offset, skipping = (index if index is not None else 0), 0, False
        remaining = BATCH_SIZE
        last_event = None
        for info, handle in files[index:]:
            handle.seek(offset)
            while remaining:
                begin = handle.tell()
                raw = handle.readline(MAX_LINE + 1)
                if not raw:
                    break
                if skipping:
                    skipping = not raw.endswith(b"\n")
                elif len(raw) > MAX_LINE:
                    gap(store, SOURCE, f"{info.st_ino}:{begin}:record-size", settings)
                    skipping = not raw.endswith(b"\n")
                elif not raw.endswith(b"\n"):
                    handle.seek(begin)
                    if info.st_ino != files[-1][0].st_ino:
                        gap(store, SOURCE, f"{info.st_ino}:{begin}:partial", settings)
                    break
                else:
                    header = record_header(raw)
                    if header:
                        native, kind, _ = header
                        last_event = float(native.split(":")[0])
                        db.execute("INSERT OR IGNORE INTO audit_records VALUES (?,?,?,?,?)",
                                   (native, hashlib.sha256(raw).digest(), raw, kind, time.time()))
                remaining -= 1
            new_offset = handle.tell()
            if reset or (info.st_dev, info.st_ino, new_offset, skipping) != (
                mark["device"], mark["inode"], mark["offset"], bool(mark["skipping"]),
            ):
                position(db, info, handle, new_offset, skipping)
            if not remaining:
                break
            offset, skipping = 0, False
        if last_event is not None:
            observed(db, SOURCE, last_event)
        return not remaining


def valid_position(file, offset, anchor):
    info, handle = file
    if offset > info.st_size:
        return False
    handle.seek(max(0, offset - len(anchor)))
    return handle.read(len(anchor)) == anchor


def flush(store, settings, *, catching_up=False):
    db = store.db
    with db:
        # End markers are conclusive even during replay. A wall clock timeout
        # alone could split an event whose remaining lines are still unread.
        groups = db.execute("""
            SELECT DISTINCT native_id FROM audit_records WHERE kind='EOE' ORDER BY rowid LIMIT ?
        """, (BATCH_SIZE,)).fetchall()
        if len(groups) < BATCH_SIZE:
            cutoff = time.time() - QUIET_SECONDS
            watermark = float("inf")
            if catching_up:
                row = db.execute("SELECT last_seen FROM source_health WHERE component=?", (SOURCE,)).fetchone()
                watermark = (row[0] if row and row[0] else 0) - QUIET_SECONDS
            groups.extend(db.execute("""
                SELECT DISTINCT r.native_id FROM audit_records r
                WHERE r.seen_at < ? AND CAST(r.native_id AS REAL) < ?
                AND NOT EXISTS (SELECT 1 FROM audit_records s WHERE s.native_id=r.native_id
                                AND (s.seen_at >= ? OR s.kind='EOE'))
                ORDER BY r.seen_at, r.rowid LIMIT ?
            """, (cutoff, watermark, cutoff, BATCH_SIZE - len(groups))))
        for (native,) in groups:
            records = db.execute("SELECT digest,raw FROM audit_records WHERE native_id=? ORDER BY rowid", (native,)).fetchall()
            proofs = [(digest.hex(), raw) for digest, raw in records]
            classified = classification(native, (raw for _, raw in records), settings)
            if classified:
                alert, batch = classified
                store.derived(native, alert, proofs, batch=batch, correlate=True)
            else:
                target = db.execute("SELECT alert_id FROM evidence_origins WHERE source='auditd' AND native_id=?",
                                    (native,)).fetchone()
                if target:
                    store.attach_evidence(target[0], "auditd", native, proofs)
            db.execute("DELETE FROM audit_records WHERE native_id=?", (native,))
    return len(groups) == BATCH_SIZE


async def follow(store, settings, path=LOG_PATH):
    while True:
        try:
            catching_up = ingest(store, path, settings)
            more_groups = flush(store, settings, catching_up=catching_up)
        except OSError:
            with store.db:
                transition(store, SOURCE, "unavailable", "lecture de la piste Auditd indisponible", settings)
            await asyncio.sleep(5)
        else:
            await asyncio.sleep(0 if catching_up or more_groups else 1)
