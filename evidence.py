"""Correlate local evidence and export only bounded, coded event metadata."""

import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from dfir import AnalysisError, encode
from journal import FALCO_UNIT, Journal
from monitoring import RULES as MONITOR_RULES

WINDOW = 300
SCAN_LIMIT = 256
FIELDS = {
    "proc.pid": "pid", "proc.ppid": "ppid", "user.uid": "uid", "user.loginuid": "loginuid",
    "proc.name": "process", "proc.exepath": "exe", "container.id": "container",
    "fd.name": "path", "fs.path.name": "path", "fs.path.target": "target", "fs.path.source": "origin",
    "ssh.address": "adresse", "ssh.user": "compte", "ssh.method": "methode", "event.count": "tentatives",
    "audit.subject": "sujet", "audit.action": "operation", "audit.table": "table",
    "monitor.component": "composant", "monitor.state": "etat",
}
AREAS = ("/dev/shm", "/tmp", "/var/tmp", "/etc", "/usr/bin", "/usr/sbin", "/bin", "/home", "/root")
RULES = {"Execution from /dev/shm", "Terminal shell in container", "Write below etc",
         "Read sensitive file untrusted", "Test contrôlé Mission 06"}
PROCESSES = {"sh", "bash", "dash", "sudo", "sshd", "sshd-session", "true", "python3", "systemd", "curl"}
SOURCES = ((b"_COMM=sshd", "ssh"), (b"_COMM=sshd-session", "ssh"), (b"_COMM=sudo", "sudo"),
           (b"_TRANSPORT=audit", "audit"))
AUDIT_ID = re.compile(r"audit\([0-9.]+:([0-9]{1,14})\)")
AUDIT_FIELD = re.compile(r'(?:^| )(pid|ppid|uid|auid|ses|exe|comm|name)=(?:"([^"\r\n]{1,512})"|([^ \r\n]{1,512}))')
AUDIT_KEYS = {"auid": "loginuid", "ses": "session", "comm": "process", "name": "path"}
LOGIN_UID_UNSET = 4294967295
FALCO_PRIORITIES = {"Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"}
LEGACY_DELIVERY = re.compile(r"(?:INFO )?Notification Discord envoyée \(alerte ([a-f0-9]{32,64}), message ([0-9]{1,20})\)\.")


def integer(value):
    text = str(value) if type(value) in (str, int) else ""
    if re.fullmatch(r"[0-9]{1,10}", text):
        number = int(text)
        if number < LOGIN_UID_UNSET:
            return number
    return None


def metadata(raw):
    result = {}
    for key, name in FIELDS.items():
        value = raw.get(key)
        if name in {"pid", "ppid", "uid", "loginuid", "tentatives"}:
            value = integer(value)
        elif not isinstance(value, str) or not 1 <= len(value) <= 512 or value in {"host", "<NA>"}:
            continue
        if value is not None:
            result.setdefault(name, value)
    return result


def falco(raw):
    event = json.loads(raw)
    return event, metadata(event["output_fields"])


def correlates(seed, other):
    for identity in ("pid", "uid", "loginuid", "container", "session"):
        if seed.get(identity) is not None and seed[identity] == other.get(identity):
            return True
    paths = ("exe", "path", "target", "origin")
    return any(seed.get(key) and seed[key] == other.get(name) for key in paths for name in paths)


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="microseconds")


def journal_rows(match, start, end):
    with closing(Journal(match=match, data_threshold=4096)) as journal:
        available, _ = journal.seek(None, round(start * 1_000_000))
        for _ in range(SCAN_LIMIT + 1):
            if not available or journal.realtime() > round(end * 1_000_000):
                return
            yield journal
            available = journal.next()


def journal_metadata(journal, source):
    message = journal.field(b"MESSAGE") or ""
    if source == "audit":
        audit = AUDIT_ID.search(message)
        serial = audit[1] if audit else None
        values = {AUDIT_KEYS.get(key, key): quoted or word for key, quoted, word in AUDIT_FIELD.findall(message)}
        for key in ("pid", "ppid", "uid", "loginuid", "session"):
            values[key] = integer(values.get(key))
        return {key: value for key, value in values.items() if value is not None}, "événement d’audit", serial
    values = {}
    for key, field in (("pid", b"_PID"), ("uid", b"_UID"), ("loginuid", b"_AUDIT_LOGINUID"),
                       ("session", b"_AUDIT_SESSION")):
        value = integer(journal.field(field))
        if value is not None:
            values[key] = value
    if source == "journald":
        return values, "journal du PID corrélé", None
    ssh_actions = {"Accepted ": "connexion SSH acceptée", "Failed ": "authentification SSH refusée",
                   "Invalid user ": "utilisateur SSH inconnu", "Disconnected ": "déconnexion SSH"}
    sudo_actions = {"pam_unix(sudo:session): session opened": "session sudo ouverte",
                    "pam_unix(sudo:session): session closed": "session sudo fermée"}
    signatures = ssh_actions if source == "ssh" else sudo_actions
    action = next((name for prefix, name in signatures.items() if message.startswith(prefix)), None)
    if source == "sudo" and " ; COMMAND=" in message:
        action = "invocation sudo"
    return values, action or ("message SSH" if source == "ssh" else "message sudo"), None


def process_snapshot(pid, cursor, journal_time):
    """Read live metadata only when Falco's exact cursor is retained and on this boot."""
    if not pid or not cursor:
        return None
    entry = next((j.field(b"_BOOT_ID") for j in journal_rows(FALCO_UNIT, journal_time - 2, journal_time + 2)
                  if j.cursor() == cursor), None)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    if entry != boot:
        return None
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text()
    process = stat[stat.find("(") + 1:stat.rfind(")")]
    columns = stat[stat.rfind(")") + 2:].split()
    boot_time = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines()
                     if line.startswith("btime "))
    start = boot_time + int(columns[19]) / os.sysconf("SC_CLK_TCK")
    if start > journal_time:
        return None
    loginuid = integer((proc / "loginuid").read_text().strip())
    if (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] != columns[19]:
        return None
    result = {"pid": pid, "ppid": int(columns[1]), "process": process}
    if loginuid is not None:
        result["loginuid"] = loginuid
    return result


class Context:
    def __init__(self, investigation_id, alert_id, seconds, limit):
        self.payload = {"investigation_id": investigation_id, "alert_id": alert_id,
                        "window_seconds": WINDOW, "centre_utc": iso(seconds),
                        "events": [], "limites": []}
        self.references = {}
        self.aliases = {}
        self.limit = limit

    def alias(self, category, value):
        key = (category, value)
        return self.aliases.setdefault(key, f"{category}-{len(self.aliases) + 1}")

    def append(self, source, timestamp, action, values, reference):
        exported = {}
        for key, value in values.items():
            if type(value) is int:
                exported[key] = value
            elif key in {"exe", "path", "target", "origin"}:
                exported[key] = self.alias("chemin", value)
                area = next((prefix for prefix in AREAS if value == prefix or value.startswith(prefix + "/")), None)
                if area:
                    exported[key + "_zone"] = area
            elif (key == "process" and value in PROCESSES) or (key == "priorite" and value in FALCO_PRIORITIES):
                exported[key] = value
            else:
                exported[key] = self.alias(key, value)
        ref = f"E{len(self.references) + 1}"
        entries = self.payload["events"]
        entries.append({"ref": ref, "source": source, "utc": iso(timestamp), "type": action, **exported})
        if len(encode(self.payload)) > self.limit - 384:
            entries.pop()
            return False
        self.references[ref] = reference
        return True

    def finish(self, limitations):
        for limitation in dict.fromkeys(limitations):
            self.payload["limites"].append(limitation)
            if len(encode(self.payload)) > self.limit:
                self.payload["limites"].pop()
        return encode(self.payload), {"references": self.references, "limites": self.payload["limites"]}


def legacy_message(rows, notification_id, collected_at):
    if not notification_id:
        return None
    try:
        # Mission 05 recorded the message ID in this service's trusted unit journal.
        for journal in rows(b"_SYSTEMD_UNIT=agentic-cyber-defense.service", collected_at, collected_at + 3600):
            match = LEGACY_DELIVERY.fullmatch(journal.field(b"MESSAGE") or "")
            if match and match[1] == notification_id and int(match[2]) < 2**64:
                return match[2]
    except OSError:
        pass
    return None


def collect(state_path, investigation_id, alert_id, limit, rows=journal_rows, snapshot=process_snapshot):
    with closing(sqlite3.connect(state_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        origin = db.execute("SELECT * FROM events WHERE id = ?", (alert_id,)).fetchone()
        if origin is None:
            raise AnalysisError("alerte d’origine indisponible")
        notification = db.execute("""
            SELECT e.collected_at, o.id AS pending, n.message_id FROM events e
            LEFT JOIN outbox o ON o.id = e.id LEFT JOIN notification_messages n ON n.alert_id = e.id
            WHERE e.id = ?
        """, (origin["notification_id"],)).fetchone()
        event, seed = falco(origin["raw"])
        linked = db.execute("""
            SELECT source,count(*) FROM event_evidence WHERE alert_id=? GROUP BY source
        """, (alert_id,)).fetchall()
        seconds = datetime.fromisoformat(event["time"]).timestamp()
        nearby = db.execute("""
            SELECT id, cursor, raw FROM events WHERE id != ? AND julianday(raw ->> '$.time')
                BETWEEN julianday(?) AND julianday(?)
            ORDER BY abs(julianday(raw ->> '$.time') - julianday(?)) LIMIT 65
        """, (alert_id, iso(seconds - WINDOW), iso(seconds + WINDOW), iso(seconds))).fetchall()
    context = Context(investigation_id, alert_id, seconds, limit)
    limitations = ["Les métadonnées variables sont pseudonymisées. Les messages et commandes restent sur le VPS."]
    capped = len(nearby) > 64
    candidates = []
    for row in [origin, *nearby[:64]]:
        alert, values = falco(row["raw"])
        rule = alert["rule"]
        derived_sources = {"ssh": "SSH", "auditd": "Auditd", "systemd": "Supervision"}
        raw_source = alert.get("source")
        source = "Falco" if row["cursor"] is not None else derived_sources.get(str(raw_source), "diagnostic synthétique")
        known_rules = RULES if row["cursor"] is not None else MONITOR_RULES
        action = rule if rule in known_rules else context.alias("règle", rule[:512])
        timestamp = datetime.fromisoformat(alert["time"]).timestamp()
        reference = {"source": source, "alert_id": row["id"]}
        if row["id"] == alert_id:
            context.append(source, timestamp, action, values | {"priorite": alert["priority"]}, reference)
        else:
            candidates.append((correlates(seed, values), timestamp, source, action, values, reference))
    for source, count in linked:
        context.append(source, seconds, "preuves originales conservées localement", {"nombre": count},
                       {"source": source, "alert_id": alert_id})
    sources = SOURCES
    if seed.get("pid"):
        sources += ((f"_PID={seed['pid']}".encode(), "journald"),)
    seen = set()
    for match, source in sources:
        records = []
        try:
            for index, journal in enumerate(rows(match, seconds - WINDOW, seconds + WINDOW)):
                if index == SCAN_LIMIT:
                    capped = True
                    break
                values, action, serial = journal_metadata(journal, source)
                cursor = journal.cursor()
                if cursor == origin["cursor"] or cursor in seen:
                    continue
                seen.add(cursor)
                ref = {"source": source, "cursor": cursor}
                if serial:
                    ref["audit_serial"] = serial
                records.append((correlates(seed, values), journal.realtime() / 1e6, source, action, values, ref))
        except OSError:
            limitations.append(f"Source {source} inaccessible dans journald.")
            continue
        if not records:
            limitations.append(f"Aucun événement {source} visible dans la fenêtre disponible.")
        related_serials = {ref["audit_serial"] for match, _, _, _, _, ref in records
                           if match and "audit_serial" in ref}
        candidates.extend((True, at, src, action, values, ref)
                          for match, at, src, action, values, ref in records
                          if match or ref.get("audit_serial") in related_serials)
    try:
        # Falco's journal timestamp is normally close to its event timestamp.
        process = snapshot(seed.get("pid"), origin["cursor"], seconds)
    except (OSError, ValueError, IndexError, StopIteration):
        process = None
    if process:
        now = datetime.now(timezone.utc).timestamp()
        candidates.append((True, now, "procfs", "processus encore visible", process,
                           {"source": "procfs", "snapshot": process, "utc": iso(now)}))
    else:
        limitations.append("Processus historique ou identité du PID non vérifiable.")
    if seconds + WINDOW > datetime.now(timezone.utc).timestamp():
        limitations.append("Fenêtre postérieure partielle au moment de la collecte.")
    for _, at, source, action, values, ref in sorted(candidates, key=lambda row: (not row[0], abs(row[1] - seconds))):
        if not context.append(source, at, action, values, ref):
            capped = True
            break
    if capped:
        limitations.insert(0, "Contexte tronqué par les limites de volume ou de parcours.")
    if not context.references:
        raise AnalysisError("limite de contexte insuffisante pour l’alerte d’origine")
    payload, local = context.finish(limitations)
    if notification and not notification["pending"] and not notification["message_id"]:
        message_id = legacy_message(rows, origin["notification_id"], notification["collected_at"])
        if message_id:
            local["legacy_message_id"] = message_id
            local["legacy_route"] = "critical" if event["priority"] in {"Emergency", "Alert", "Critical"} else "security"
    return payload, local
