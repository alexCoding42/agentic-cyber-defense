"""Collect Falco events and deliver the SQLite notification queue to Discord."""

import asyncio
import hashlib
import json
import logging
import os
import re
import signal
import sqlite3
import time
import tomllib
import unicodedata
import uuid
from contextlib import closing
from functools import partial
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import discord

import audit_source
import dfir
import evidence
import investigations
import monitoring
from discord_actions import Actions, render
from journal import Journal

LOG = logging.getLogger("agentic-cyber-defense")
PARIS = ZoneInfo("Europe/Paris")
CONFIG_PATH = Path("/etc/agentic-cyber-defense/config.toml")
STATE_PATH = Path("/var/lib/agentic-cyber-defense/events.sqlite3")
CHANNEL_KEYS = (
    "critical_alerts_channel_id", "security_alerts_channel_id",
    "investigations_channel_id", "assistant_channel_id",
)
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
SENSITIVE = re.compile(
    r"(?i)(?:bearer\s|-----BEGIN|://|[?&#]|(?:^|[^a-z0-9])"
    r"(?:pass(?:word|wd)?|pwd|token|secret|credential|(?:api|access|private)[._ -]?key|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)|\.ssh|\.aws|\.gnupg|\.env|\.netrc|\.npmrc|"
    r"shadow|htpasswd|pem|p12|pfx)(?:$|[^a-z0-9])|"
    r"(?:mfa\.)?[\w-]{20,}\.[\w-]{6,}\.[\w-]{20,}|[A-Za-z0-9_+=-]{32,})"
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


class StartupError(RuntimeError):
    pass


def load_config(path):
    try:
        with path.open("rb") as file:
            data = tomllib.load(file)
        ids = data["discord"]
        settings = data["service"]
        required_ids = ("application_id", "guild_id", "authorized_user_id", *CHANNEL_KEYS)
        if any(type(ids[key]) is not int or not 0 < ids[key] < 2**64 for key in required_ids):
            raise ValueError
        if len({ids[key] for key in CHANNEL_KEYS}) != len(CHANNEL_KEYS):
            raise ValueError
        for key in ("notice_window_seconds", "retention_days"):
            if type(settings[key]) is not int or not 0 < settings[key] <= 86_400:
                raise ValueError
        filter_hostinger = settings.get("filter_hostinger_telemetry", False)
        if type(filter_hostinger) is not bool:
            LOG.error("Option de filtrage Hostinger invalide, alertes Hostinger maintenues.")
        settings["filter_hostinger_telemetry"] = filter_hostinger is True
        try:
            settings["investigations"] = dfir.options(data.get("investigations", {}))
        except ValueError:
            LOG.error("Configuration d’investigation invalide, analyses IA désactivées.")
            settings["investigations"] = dfir.options({})
        settings["monitoring"] = monitoring.options(data.get("monitoring", {}))
        return ids, settings
    except (OSError, KeyError, ValueError, TypeError) as error:
        raise StartupError("Configuration TOML invalide ou inaccessible.") from error


def load_token():
    try:
        path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "discord_token"
        token = path.read_text(encoding="utf-8").strip()
    except (KeyError, OSError, UnicodeError) as error:
        raise StartupError("Credential systemd Discord inaccessible.") from error
    if not token:
        raise StartupError("Credential systemd Discord vide.")
    return token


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


def display_value(label, value, token):
    if not isinstance(value, str) and type(value) is not int:
        return None
    value = str(value).strip()
    if not value or value == "<NA>":
        return None
    if token and token in value:
        return "[masqué]"
    if label in {"UID", "Login UID"}:
        return value if re.fullmatch(r"-?[0-9]{1,10}", value) else None
    if label == "ID du conteneur" and re.fullmatch(r"[a-fA-F0-9]{12,64}", value):
        return value
    value = "".join(" " if unicodedata.category(char).startswith("C") else char for char in value).strip()
    if not value:
        return None
    if SENSITIVE.search(unicodedata.normalize("NFKC", value)):
        return "[masqué]"
    value = value.translate(str.maketrans({"@": "＠", "<": "‹", ">": "›"}))
    # 120 Unicode code points plus Markdown escaping fit under Discord's field limit.
    return discord.utils.escape_markdown(value[:120]) + ("…" if len(value) > 120 else "")


def make_embed(item, token):
    event = json.loads(item["raw"])
    priority = event["priority"]
    local_time = datetime.fromisoformat(event["time"]).astimezone(PARIS)
    raw_source = event.get("source")
    source = {"ssh": "SSH", "auditd": "Auditd", "systemd": "Supervision"}.get(raw_source) if isinstance(raw_source, str) else None
    title = f"Alerte {source}" if source else ("Test de notification" if item["cursor"] is None else "Alerte Falco")
    embed = discord.Embed(title=title, colour=POLICY[priority][1])
    embed.add_field(name="Priorité", value=priority)
    summary = item["summary"] if "summary" in item.keys() else None
    if summary:
        embed.title = "Bilan Netfilter · première alerte incluse"
        embed.add_field(name="Événements", value=str(summary["total"]))
        embed.add_field(name="Processus distincts", value=str(summary["processes"]))
        bounds = [datetime.fromisoformat(summary[k]).astimezone(PARIS).isoformat(sep=" ", timespec="milliseconds")
                  for k in ("start", "end")]
        embed.add_field(name="Période à Paris", value=" → ".join(bounds), inline=False)
        embed.add_field(name="Opérations", value=" · ".join(
            f"{action} × {count}" for action, count in item["operations"] if action in audit_source.NETFILTER_OPS
        ) or "Indéterminées", inline=False)
    else:
        embed.add_field(name="Date à Paris", value=local_time.isoformat(sep=" ", timespec="seconds"))
        if priority == "Notice" or item["event_count"] > 1:
            embed.add_field(name="Événements", value=str(item["event_count"]))
    attempts = event["output_fields"].get("event.count")
    if type(attempts) is int:
        embed.add_field(name="Tentatives SSH", value=str(attempts))
    for label, field in details(event, item["journal_host"]).items():
        if summary and label == "Opération Auditd":
            continue
        if summary and label == "Table Netfilter":
            field = field.split(":")[0]
        value = display_value(label, field, token)
        if value:
            embed.add_field(name=label, value=value, inline=False)
    embed.set_footer(text=f"Identifiant · {item['id']}")
    return embed


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS checkpoint (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                cursor TEXT,
                since_us INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                cursor TEXT UNIQUE,
                raw TEXT NOT NULL,
                journal_host TEXT,
                collected_at REAL NOT NULL,
                notification_id TEXT,
                hostinger_telemetry INTEGER NOT NULL DEFAULT 0,
                known_ssh INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY REFERENCES events(id),
                route TEXT NOT NULL,
                notice_key TEXT,
                due REAL NOT NULL,
                next_attempt REAL NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 1,
                attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS last_delivery (
                route TEXT PRIMARY KEY, delay REAL NOT NULL, delivered_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS delivery ON outbox(route, next_attempt);
            CREATE INDEX IF NOT EXISTS notice_groups ON outbox(notice_key, due);
            CREATE INDEX IF NOT EXISTS event_age ON events(collected_at);
        """)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in self.db.execute("PRAGMA table_info(events)")}
            if "hostinger_telemetry" not in columns:
                self.db.execute("ALTER TABLE events ADD COLUMN hostinger_telemetry INTEGER NOT NULL DEFAULT 0")
            if "known_ssh" not in columns:
                self.db.execute("ALTER TABLE events ADD COLUMN known_ssh INTEGER NOT NULL DEFAULT 0")
        self.db.executescript(investigations.SCHEMA + monitoring.SCHEMA + audit_source.SCHEMA)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not self.db.execute("SELECT 1 FROM pragma_table_info('source_health') WHERE name='last_lag'").fetchone():
                self.db.execute("ALTER TABLE source_health ADD COLUMN last_lag REAL")
            columns = {row["name"] for row in self.db.execute("PRAGMA table_info(investigations)")}
            if "completed_at" not in columns:
                self.db.execute("ALTER TABLE investigations ADD COLUMN completed_at REAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS evidence_origins (
            source TEXT NOT NULL, native_id TEXT NOT NULL,
            alert_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
            PRIMARY KEY(source,native_id)
        )""")

    def close(self):
        self.db.close()

    def checkpoint(self):
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO checkpoint VALUES (1, NULL, ?)", (time.time_ns() // 1_000,))
        return self.db.execute("SELECT cursor, since_us FROM checkpoint WHERE singleton = 1").fetchone()

    def collect(self, cursor, raw, journal_host, notice_window, *, filter_hostinger_telemetry=False, journal_time=None):
        event = parse_alert(raw)
        now = time.time()
        with self.db:
            if event:
                hostinger = filter_hostinger_telemetry and cursor is not None and is_hostinger_telemetry(event)
                self.store_event(cursor, raw, journal_host, event, now, notice_window, hostinger)
            if cursor is not None:
                self.db.execute("UPDATE checkpoint SET cursor = ? WHERE singleton = 1", (cursor,))
            if journal_time is not None:
                monitoring.observed(self.db, "Collecte Falco", journal_time)

    def derived(self, native_id, event, proofs=(), *, batch=None, correlate=False, known_ssh=False):
        source = event["source"]
        event_id = hashlib.sha256(f"{source}\0{native_id}".encode()).hexdigest()
        existing = self.db.execute("SELECT alert_id FROM evidence_origins WHERE source=? AND native_id=?",
                                   (source, native_id)).fetchone()
        target = existing[0] if existing else self.correlated_falco(event) if correlate else None
        created = False
        if target is None:
            wall_time = time.time()
            created = self.store_event(
                None, json.dumps(event), None, event, wall_time, 0, False, event_id=event_id, batch=batch,
                known_ssh=known_ssh,
            )
            target = event_id
        self.db.execute("INSERT OR IGNORE INTO evidence_origins VALUES (?,?,?)", (source, native_id, target))
        self.attach_evidence(target, source, native_id, proofs)
        return created

    def attach_evidence(self, target, source, native_id, proofs):
        self.db.executemany("INSERT OR IGNORE INTO event_evidence VALUES (?,?,?,?)",
                            ((target, source, f"{native_id}:{key}", raw) for key, raw in proofs))

    def correlated_falco(self, event):
        fields = event["output_fields"]
        operation, path = fields.get("evt.type"), fields.get("fd.name")
        pid, uid = fields.get("proc.pid"), fields.get("user.uid")
        if not operation or not path or pid is None or uid is None:
            return None
        matches = self.db.execute("""
            SELECT id FROM events
            WHERE collected_at>=? AND cursor IS NOT NULL AND hostinger_telemetry=0
              AND raw ->> '$.rule' IN ('Falco Configuration Tampering','SSH Authorized Keys Modification')
              AND raw ->> '$.priority' IN ('Critical','Alert','Emergency')
              AND abs((julianday(raw ->> '$.time') - julianday(?))*86400.0) <= 1
              AND raw ->> '$.output_fields."proc.pid"' = ?
              AND raw ->> '$.output_fields."user.uid"' = ?
              AND raw ->> '$.output_fields."evt.type"' = ?
              AND ? IN (raw ->> '$.output_fields."fd.name"', raw ->> '$.output_fields."fs.path.name"',
                        raw ->> '$.output_fields."fs.path.target"', raw ->> '$.output_fields."fs.path.source"')
            LIMIT 2
        """, (time.time() - 30, event["time"], pid, uid, operation, path)).fetchall()
        return matches[0][0] if len(matches) == 1 else None

    def queue_burst(self, key, event_id, route, now, at):
        # The first message is immutable, even while Discord is sending it.
        # Only subsequent events share a deferred summary.
        window = audit_source.BURST_SECONDS
        burst = self.db.execute("""
            SELECT first_id, summary_id, deadline FROM netfilter_bursts
            WHERE group_key=? AND deadline>? AND deadline<=? AND started<=? AND started>?
              AND (summary_id IS NULL OR EXISTS (SELECT 1 FROM outbox WHERE id=summary_id AND attempts=0))
            ORDER BY deadline DESC LIMIT 1
        """, (key, now, now + window, at, at - window)).fetchone()
        if burst is None:
            self.db.execute("""
                INSERT INTO netfilter_bursts(first_id,group_key,started,deadline) VALUES (?,?,?,?)
            """, (event_id, key, at, now + window))
            due = now
        elif burst["summary_id"] is None:
            self.db.execute("UPDATE netfilter_bursts SET summary_id=? WHERE first_id=?",
                            (event_id, burst["first_id"]))
            due = burst["deadline"]
        else:
            self.db.execute("UPDATE outbox SET event_count=event_count+1 WHERE id=?", (burst["summary_id"],))
            return burst["summary_id"]
        self.db.execute("INSERT INTO outbox(id,route,due,next_attempt) VALUES (?,?,?,?)", (event_id, route, due, due))
        return event_id

    def store_event(self, cursor, raw, journal_host, event, now, notice_window, hostinger, *,
                    event_id=None, batch=None, known_ssh=False):
        if event_id is None:
            event_id = hashlib.sha256(cursor.encode("ascii")).hexdigest() if cursor is not None else uuid.uuid4().hex
        inserted = self.db.execute(
            """INSERT INTO events(id, cursor, raw, journal_host, collected_at, hostinger_telemetry, known_ssh)
               VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING""",
            (event_id, cursor, raw, journal_host, now, hostinger, known_ssh),
        )
        route, _ = POLICY[event["priority"]]
        if not inserted.rowcount:
            return False
        if hostinger or known_ssh or route is None:
            return True
        notice_key = None
        due = now
        if batch is not None:
            notice_key = hashlib.sha256(json.dumps([event["source"], event["priority"], batch]).encode()).hexdigest()
            if batch[0] == "parent":
                notification_id = self.queue_burst(notice_key, event_id, route, now,
                                                   datetime.fromisoformat(event["time"]).timestamp())
                self.db.execute("UPDATE events SET notification_id=? WHERE id=?", (notification_id, event_id))
                return True
            due += 3
        elif event["priority"] == "Notice" and notice_window:
            identity = json.dumps(details(event, journal_host), sort_keys=True)
            notice_key = hashlib.sha256(identity.encode()).hexdigest()
            due += notice_window
        group = None
        if notice_key:
            group = self.db.execute(
                "SELECT id FROM outbox WHERE notice_key = ? AND due > ?", (notice_key, now),
            ).fetchone()
        if group:
            notification_id = group["id"]
            self.db.execute("UPDATE outbox SET event_count = event_count + 1 WHERE id = ?", (notification_id,))
        else:
            notification_id = event_id
            self.db.execute(
                "INSERT INTO outbox(id, route, notice_key, due, next_attempt) VALUES (?, ?, ?, ?, ?)",
                (notification_id, route, notice_key, due, due),
            )
        self.db.execute("UPDATE events SET notification_id = ? WHERE id = ?", (notification_id, event_id))
        return True

    def pending(self, route):
        item = self.db.execute("""
            SELECT outbox.*, events.cursor, events.raw, events.journal_host, b.first_id
            FROM outbox JOIN events USING (id)
            LEFT JOIN netfilter_bursts b ON b.summary_id=outbox.id
            WHERE route=? AND next_attempt<=?
              AND NOT EXISTS (SELECT 1 FROM outbox first WHERE first.id=b.first_id)
            ORDER BY next_attempt, due, outbox.rowid LIMIT 1
        """, (route, time.time())).fetchone()
        if not item or not item["first_id"]:
            return item
        # The immutable event rows are also the source of the summary on retries.
        summary = self.db.execute("""
            SELECT min(raw ->> '$.time') AS start, max(raw ->> '$.time') AS end,
                   count(DISTINCT raw ->> '$.output_fields."proc.pid"') AS processes,
                   count(*) AS total
            FROM events WHERE notification_id IN (?,?)
        """, (item["first_id"], item["id"])).fetchone()
        operations = self.db.execute("""
            SELECT raw ->> '$.output_fields."audit.action"' AS action, count(*)
            FROM events WHERE notification_id IN (?,?) GROUP BY action ORDER BY action
        """, (item["first_id"], item["id"])).fetchall()
        return dict(item, summary=summary, operations=operations)

    def retry(self, item, minimum_delay=0):
        delay = max(minimum_delay, min(300, 2 ** min(item["attempts"] + 1, 9)))
        with self.db:
            self.db.execute(
                "UPDATE outbox SET attempts = attempts + 1, next_attempt = ? WHERE id = ?",
                (time.time() + delay, item["id"]),
            )

    def delivered(self, notification_id, channel_id=None, message_id=None, settings=None):
        with self.db:
            route = self.db.execute("SELECT route, due FROM outbox WHERE id = ?", (notification_id,)).fetchone()
            if route is None:
                return
            if channel_id is not None and message_id is not None:
                self.db.execute("""
                    INSERT INTO notification_messages(alert_id, channel_id, message_id) VALUES (?, ?, ?)
                """, (notification_id, str(channel_id), str(message_id)))
            now = time.time()
            self.db.execute("INSERT OR REPLACE INTO last_delivery VALUES (?,?,?)",
                            (route["route"], max(0, now - route["due"]), now))
            self.db.execute("DELETE FROM outbox WHERE id = ?", (notification_id,))
            if route["route"] == "critical" and settings and settings["enabled"]:
                _, state = investigations.enqueue(self.db, notification_id, settings, automatic=True)
                if state == "skipped":
                    LOG.warning("Plafond automatique atteint pour l’alerte %s.", notification_id)

    def prune(self, retention_days):
        with self.db:
            self.db.execute(
                """DELETE FROM events WHERE collected_at < ? AND NOT EXISTS
                   (SELECT 1 FROM outbox WHERE id = events.notification_id)
                   AND NOT EXISTS (SELECT 1 FROM netfilter_bursts b JOIN outbox o ON o.id=b.summary_id
                                   WHERE b.first_id=events.id)
                   AND NOT EXISTS (SELECT 1 FROM investigations WHERE alert_id = events.id
                                   AND (state IN ('queued', 'running') OR
                                        (state IN ('done', 'failed') AND published_at IS NULL AND publication_failed = 0)))
                   AND NOT EXISTS (SELECT 1 FROM investigations i JOIN events e ON e.id = i.alert_id
                                   WHERE e.notification_id = events.id AND i.state IN ('queued', 'running'))""",
                (time.time() - retention_days * 86_400,),
            )
            cutoff = time.time() - retention_days * 86_400
            self.db.execute("DELETE FROM ssh_attempts WHERE at < ?", (cutoff,))
            self.db.execute("DELETE FROM ssh_bursts WHERE notified_at < ?", (cutoff,))


async def collect_journal(store, settings, test_requested):
    monitors = settings.get("monitoring", monitoring.DEFAULTS)
    while True:
        try:
            await follow_falco(store, settings, test_requested, monitors)
        except OSError:
            if not monitors["health_enabled"]:
                raise
            with store.db:
                monitoring.transition(store, "Collecte Falco", "unavailable", "lecture journald indisponible", monitors)
            await asyncio.sleep(5)


async def follow_falco(store, settings, test_requested, monitors):
    previous_gap = None
    next_prune = 0
    notice_window = settings["notice_window_seconds"]
    with closing(Journal()) as journal:
        cursor, since_us = store.checkpoint()
        available, lost = journal.seek(cursor, since_us)
        with store.db:
            monitoring.transition(store, "Collecte Falco", "healthy", "lecture journald disponible", monitors)
        while True:
            if lost and cursor != previous_gap:
                LOG.warning("JOURNAL_GAP Falco : curseur introuvable, reprise au prochain événement disponible.")
                if monitors["health_enabled"]:
                    with store.db:
                        monitoring.gap(store, "Collecte Falco", cursor, monitors)
                previous_gap = cursor
            if test_requested.is_set():
                raw = json.dumps({
                    "priority": "Warning", "rule": "Test de la liaison Discord", "source": "diagnostic-local",
                    "time": datetime.now(timezone.utc).isoformat(), "output_fields": {},
                })
                store.collect(None, raw, None, notice_window)
                test_requested.clear()
                LOG.info("Notification de test mise en file.")
            if time.monotonic() >= next_prune:
                store.prune(settings["retention_days"])
                next_prune = time.monotonic() + 3600
            for _ in range(64):
                if not available:
                    break
                cursor = journal.cursor()
                store.collect(
                    cursor, journal.field(b"MESSAGE"), journal.field(b"_HOSTNAME"), notice_window,
                    filter_hostinger_telemetry=settings["filter_hostinger_telemetry"],
                    journal_time=journal.realtime() / 1e6,
                )
                available = journal.next()
            await asyncio.sleep(0 if available else 0.5)
            if journal.invalidated():
                available, lost = journal.seek(cursor, since_us)
            elif not available:
                available = journal.next()


class Bot(discord.Client):
    def __init__(self, ids, store=None, settings=None):
        intents = discord.Intents.none()
        intents.guilds = True
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none(), max_ratelimit_timeout=60)
        self.ids = ids
        self.channels_valid = None
        self.actions = Actions(self, store.db, ids, settings) if store is not None else None

    async def setup_hook(self):
        if self.actions is not None:
            self.add_view(self.actions.view)

    def verified_channels(self, required=(0, 1, 2, 3)):
        if not self.is_ready():
            return ()
        guild = self.get_guild(self.ids["guild_id"])
        looked_up = tuple(guild.get_channel(self.ids[key]) for key in CHANNEL_KEYS) if guild else (None,) * 4
        channels = tuple(
            channel if isinstance(channel, discord.TextChannel) and channel.guild.id == self.ids["guild_id"] else None
            for channel in looked_up
        )
        valid = all(channels)
        if valid != self.channels_valid:
            if valid:
                LOG.info("Application, serveur et quatre salons Discord vérifiés.")
            else:
                LOG.error("Des salons Discord sont indisponibles ou extérieurs au serveur autorisé.")
            self.channels_valid = valid
        return channels if all(channels[index] is not None for index in required) else ()


async def gateway(store, ids, token, settings=None):
    delay = 2
    while True:
        retry_after = delay
        # A fresh client owns its HTTP session for each initial login attempt.
        async with Bot(ids, store, settings) as bot:
            try:
                await bot.login(token)
            except discord.LoginFailure as error:
                raise StartupError("Discord a refusé le credential du bot.") from error
            except Exception as error:
                if isinstance(error, discord.RateLimited):
                    retry_after = max(delay, error.retry_after)
                LOG.warning("Connexion initiale à Discord différée (%s).", type(error).__name__)
            else:
                if bot.application_id != ids["application_id"]:
                    raise StartupError("Le credential Discord ne correspond pas à l’application configurée.")
                async with asyncio.TaskGroup() as workers:
                    actions = bot.actions
                    view = actions.view if actions else None
                    tasks = [
                        workers.create_task(deliver(store, bot, "critical", 0, token, view, settings,
                                                    partial(bot.verified_channels, required=(0,)))),
                        workers.create_task(deliver(store, bot, "security", 1, token, view, settings,
                                                    partial(bot.verified_channels, required=(1,)))),
                    ]
                    if actions:
                        tasks.append(workers.create_task(actions.sync()))
                        tasks.append(workers.create_task(investigations.supervise_publication(
                            store.db, bot, partial(render, ids=ids), settings,
                        )))
                    try:
                        await bot.connect(reconnect=True)
                    finally:
                        for task in tasks:
                            task.cancel()
                raise StartupError("La connexion Discord Gateway s’est terminée.")
        await asyncio.sleep(retry_after)
        delay = min(300, delay * 2)


async def deliver(store, bot, route, channel_index, token, view=None, settings=None, channels_for_route=None):
    verified_channels = channels_for_route or bot.verified_channels
    while True:
        channels = verified_channels()
        item = store.pending(route) if channels else None
        if item is None:
            await asyncio.sleep(0.5)
            continue
        embed = make_embed(item, token)
        channel = channels[channel_index]
        try:
            message = await channel.send(
                embed=embed, nonce=item["id"][:25], allowed_mentions=discord.AllowedMentions.none(),
                **({"view": view} if view is not None else {}),
            )
        except Exception as error:
            status = error.status if isinstance(error, discord.HTTPException) else "–"
            LOG.warning("Envoi Discord différé (%s, HTTP %s, notification %s).",
                        type(error).__name__, status, item["id"])
            minimum_delay = error.retry_after if isinstance(error, discord.RateLimited) else 0
            store.retry(item, minimum_delay)
        else:
            store.delivered(item["id"], channel.id if view is not None else None,
                            message.id if view is not None else None, settings)
            LOG.info("Notification Discord envoyée (alerte %s, message %s).", item["id"], message.id)
        await asyncio.sleep(0)


async def run(ids, settings, token):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    test_requested = asyncio.Event()
    for sig, event in ((signal.SIGTERM, stop), (signal.SIGINT, stop), (signal.SIGUSR1, test_requested)):
        loop.add_signal_handler(sig, event.set)
    with closing(Store(STATE_PATH)) as store:
        options = settings["investigations"]
        tasks = {
            asyncio.create_task(stop.wait()),
            asyncio.create_task(collect_journal(store, settings, test_requested)),
            asyncio.create_task(gateway(store, ids, token, options)),
        }
        monitors = settings.get("monitoring", monitoring.DEFAULTS)
        with store.db:
            for name, enabled in (
                ("Collecte SSH", monitors["ssh_enabled"]),
                ("Collecte Auditd", monitors["audit_enabled"]),
                ("Collecte systemd", monitors["health_enabled"]),
                *((name, monitors["health_enabled"]) for name in monitoring.UNITS.values()),
            ):
                if not enabled:
                    monitoring.transition(store, name, "disabled", "contrôle désactivé", monitors)
        if monitors["ssh_enabled"]:
            tasks.add(asyncio.create_task(monitoring.follow_journal(
                store, "Collecte SSH", (b"_SYSTEMD_UNIT=ssh.service", b"_SYSTEMD_UNIT=sshd.service"),
                monitoring.collect_ssh, monitors,
            )))
        if monitors["health_enabled"]:
            tasks.add(asyncio.create_task(monitoring.follow_journal(
                store, "Collecte systemd", b"_PID=1", monitoring.collect_unit, monitors,
            )))
            tasks.add(asyncio.create_task(monitoring.check_units(store, monitors)))
        if monitors["audit_enabled"]:
            tasks.add(asyncio.create_task(audit_source.follow(store, monitors)))
        if options["enabled"]:
            collect = partial(evidence.collect, STATE_PATH, limit=options["context_bytes"])
            tasks.add(asyncio.create_task(investigations.supervise(store.db, collect, options)))
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("discord").setLevel(logging.CRITICAL + 1)
    try:
        ids, settings = load_config(CONFIG_PATH)
        asyncio.run(run(ids, settings, load_token()))
    except StartupError as error:
        LOG.error("%s", error)
        return 1
    except PermissionError:
        LOG.error("Accès refusé au journal système ou à l’état local.")
        return 1
    except Exception as error:
        LOG.error("Service interrompu (%s).", type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
