"""Normalize selected system journal events and track collector health."""
import asyncio
import http.client
import ipaddress
import json
import logging
import re
import time
from contextlib import closing, suppress
from datetime import datetime, timezone

from journal import Journal

SCHEMA = """
CREATE TABLE IF NOT EXISTS source_cursors (
    source TEXT PRIMARY KEY, cursor TEXT, since_us INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS source_health (
    component TEXT PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL,
    changed_at REAL NOT NULL, checked_at REAL NOT NULL, last_seen REAL, last_gap REAL, incident_rank INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ssh_attempts (
    cursor TEXT PRIMARY KEY, address TEXT NOT NULL, at REAL NOT NULL, raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ssh_attempt_window ON ssh_attempts(address, at);
CREATE TABLE IF NOT EXISTS ssh_bursts (
    address TEXT PRIMARY KEY, notified_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS event_evidence (
    alert_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    source TEXT NOT NULL, native_id TEXT NOT NULL, raw BLOB NOT NULL,
    PRIMARY KEY (alert_id, source, native_id)
);
"""
UNITS = {
    "falco-modern-bpf.service": "Falco",
    "auditd.service": "Auditd",
    "agentic-defense-ai.socket": "Socket du worker Codex",
    "systemd-journald.service": "Journald",
}
UNIT_MESSAGES = {
    "39f53479d3a045ac8e11786248231fbf": "healthy",
    "9d1aaa27d60140bd96365438aad20286": "stopped",
    "be02cf6855d2428ba40df7e9d022f03d": "failed",
    "d9b373ed55a64feb8242e02dbe79a49c": "failed",
    "7b05ebc668384222baa8881179cfda54": "reloaded",
}
SSH_EXECUTABLES = {"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"}
SSH_RESULT = re.compile(
    r"^(Accepted|Failed) ([a-z0-9][a-z0-9@._-]{0,31}) for (?:invalid user )?"
    r"([^\s]{1,128}) from ([^\s]{1,64}) port ([0-9]{1,5})(?:\s|$)", re.ASCII,
)
ED25519_FINGERPRINT = r"SHA256:[A-Za-z0-9+/]{43}"
SSH_KEY_LOGIN = re.compile(
    rf"Accepted publickey for \S+ from \S+ port [0-9]{{1,5}} ssh2: ED25519 (?P<fingerprint>{ED25519_FINGERPRINT})",
    re.ASCII,
)
RULES = frozenset({
    "Connexion SSH réussie", "Échecs SSH répétés", "Comptes locaux modifiés",
    "Groupe sensible modifié", "Privilèges sensibles modifiés", "Configuration sudoers modifiée",
    "Persistance cron modifiée", "Unité ou timer systemd modifié", "Configuration du pare-feu modifiée",
    "Règles Netfilter modifiées", "Configuration de journalisation modifiée", "Journal supprimé ou tronqué",
    "Accès sensible en écriture", "Composant de surveillance indisponible",
    "Composant de surveillance rétabli", "Composant de surveillance rechargé",
    "Perte de continuité de la collecte",
})
DEFAULTS = {
    "ssh_enabled": False, "audit_enabled": False, "health_enabled": False,
    "ssh_failure_threshold": 5, "ssh_window_seconds": 300, "health_interval_seconds": 60,
    "ssh_local_only": (),
    "ssh_priority": "Notice", "audit_priority": "Warning", "maintenance_priority": "Notice",
    "sensitive_groups": ("sudo", "adm", "docker", "lxd", "systemd-journal"),
}


def ssh_profiles(profiles):
    if not isinstance(profiles, (list, tuple)):
        raise ValueError
    result = set()
    for profile in profiles:
        if not isinstance(profile, dict) or profile.keys() != {"user", "address", "fingerprint"}:
            raise ValueError
        user, address, fingerprint = profile["user"], profile["address"], profile["fingerprint"]
        if (not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)
                or not isinstance(address, str) or "%" in address
                or not isinstance(fingerprint, str) or not re.fullmatch(ED25519_FINGERPRINT, fingerprint)):
            raise ValueError
        result.add((user, str(ipaddress.ip_address(address)), fingerprint))
    return frozenset(result)


def options(data):
    if not isinstance(data, dict) or data.keys() - DEFAULTS.keys():
        raise ValueError("invalid monitoring configuration")
    settings = DEFAULTS | data
    try:
        settings["ssh_local_only"] = ssh_profiles(settings["ssh_local_only"])
    except ValueError:
        logging.getLogger("agentic-cyber-defense").error("Profil SSH invalide, toutes les alertes SSH sont maintenues.")
        settings["ssh_local_only"] = frozenset()
    for name in ("ssh_enabled", "audit_enabled", "health_enabled"):
        if type(settings[name]) is not bool:
            raise ValueError(name)
    for name, lower, upper in (("ssh_failure_threshold", 2, 100), ("ssh_window_seconds", 10, 3600),
                               ("health_interval_seconds", 15, 600)):
        if type(settings[name]) is not int or not lower <= settings[name] <= upper:
            raise ValueError(name)
    for name, allowed in (("ssh_priority", ("Notice", "Warning")), ("audit_priority", ("Warning", "Error")),
                          ("maintenance_priority", ("Notice", "Warning"))):
        if settings[name] not in allowed:
            raise ValueError(name)
    groups = settings["sensitive_groups"]
    if not isinstance(groups, (tuple, list)) or len(groups) > 40 or not all(
        isinstance(group, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", group) for group in groups
    ):
        raise ValueError("sensitive_groups")
    settings["sensitive_groups"] = frozenset(groups)
    return settings


def event(source, rule, priority, at, fields):
    return {"source": source, "rule": rule, "priority": priority,
            "time": datetime.fromtimestamp(at, timezone.utc).isoformat(), "output_fields": fields}


def ssh_fields(message, exe, unit):
    if exe not in SSH_EXECUTABLES or unit not in ("ssh.service", "sshd.service"):
        return None
    match = SSH_RESULT.match(message or "")
    if not match:
        return None
    result, method, user, address, port = match.groups()
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        return None
    if not 0 < int(port) <= 65535:
        return None
    return result, {"ssh.user": user, "ssh.address": address, "ssh.method": method, "proc.exepath": exe}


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


def collect_ssh(store, journal, cursor, at, settings):
    raw = journal.field(b"MESSAGE")
    parsed = ssh_fields(raw, journal.field(b"_EXE"), journal.field(b"_SYSTEMD_UNIT"))
    if not parsed:
        return
    result, fields = parsed
    for name, attr in (("proc.pid", b"_PID"), ("user.loginuid", b"_AUDIT_LOGINUID")):
        val = journal.field(attr)
        if val and re.fullmatch(r"[0-9]{1,10}", val) and int(val) < 4294967295:
            fields[name] = int(val)
    if result == "Accepted":
        notice = event("ssh", "Connexion SSH réussie", settings["ssh_priority"], at, fields)
        known = known_ssh_login(store.db, raw, fields, at, settings)
        store.derived(cursor, notice, [(cursor, raw)], known_ssh=known)
        return

    address = fields["ssh.address"]
    db = store.db
    inserted = db.execute("INSERT OR IGNORE INTO ssh_attempts VALUES (?, ?, ?, ?)", (cursor, address, at, raw))
    if not inserted.rowcount:
        return
    floor = at - settings["ssh_window_seconds"]
    burst = db.execute("SELECT notified_at FROM ssh_bursts WHERE address=?", (address,)).fetchone()
    if burst and burst[0] > floor:
        return
    attempts = db.execute("""
        SELECT cursor,raw FROM ssh_attempts WHERE address=? AND at BETWEEN ? AND ? ORDER BY at
    """, (address, floor, at)).fetchall()
    if len(attempts) >= settings["ssh_failure_threshold"]:
        fields.pop("ssh.user")
        fields.pop("ssh.method")
        fields["event.count"] = len(attempts)
        notice = event("ssh", "Échecs SSH répétés", settings["ssh_priority"], at, fields)
        store.derived(cursor, notice, attempts)
        db.execute("INSERT OR REPLACE INTO ssh_bursts VALUES (?, ?)", (address, at))


def observed(db, source, timestamp):
    # Sample once per observation. Silence after a caught-up read is not lag.
    db.execute("UPDATE source_health SET last_seen=?,last_lag=? WHERE component=?",
               (timestamp, max(0, time.time() - timestamp), source))


def transition(store, component, state, detail, settings, *, native_id=None, proof=None, at=None):
    now = time.time()
    previous = store.db.execute("""
        SELECT state,detail,changed_at,checked_at,incident_rank FROM source_health WHERE component=?
    """, (component,)).fetchone()
    changed = previous is None or previous["state"] != state
    if not changed and detail == previous["detail"] and now - previous["checked_at"] < 15:
        return
    critical = component in ("Falco", "Auditd") and state in ("failed", "stopped", "unhealthy")
    rank = 0 if state in ("healthy", "unknown", "disabled") else 2 if critical else 1
    old_rank = previous["incident_rank"] if previous else 0
    incident_rank = max(rank, old_rank) if rank else 0
    store.db.execute("""
        INSERT INTO source_health(component,state,detail,changed_at,checked_at,incident_rank) VALUES (?,?,?,?,?,?)
        ON CONFLICT(component) DO UPDATE SET state=excluded.state,detail=excluded.detail,
            changed_at=excluded.changed_at,checked_at=excluded.checked_at,incident_rank=excluded.incident_rank
    """, (component, state, detail, now if changed else previous["changed_at"], now, incident_rank))
    recovered = state == "healthy" and old_rank > 0
    if not recovered and rank <= old_rank:
        return
    when = at if at is not None else now
    priority = settings["maintenance_priority"] if recovered else "Critical" if critical else "Warning"
    rule = "Composant de surveillance rétabli" if recovered else "Composant de surveillance indisponible"
    alert = event("systemd", rule, priority, when, {"monitor.component": component, "monitor.state": state})
    store.derived(native_id or f"{component}:{state}:{time.time_ns()}", alert, proof or ())


def gap(store, source, key, settings):
    now = time.time()
    alert = event("systemd", "Perte de continuité de la collecte", "Warning", now,
                  {"monitor.component": source, "monitor.state": "gap"})
    if store.derived(f"gap:{source}:{key}", alert):
        store.db.execute("UPDATE source_health SET last_gap=? WHERE component=?", (now, source))


def collect_unit(store, journal, cursor, at, settings):
    unit, message = journal.field(b"UNIT"), journal.field(b"MESSAGE_ID")
    if journal.field(b"_PID") != "1" or unit not in UNITS or message not in UNIT_MESSAGES:
        return
    proof = json.dumps({key: journal.field(key.encode()) for key in ("UNIT", "MESSAGE_ID", "MESSAGE", "_BOOT_ID", "_PID")})
    state = UNIT_MESSAGES[message]
    if state == "reloaded":
        alert = event("systemd", "Composant de surveillance rechargé", settings["maintenance_priority"], at,
                      {"monitor.component": UNITS[unit], "monitor.state": state})
        store.derived(cursor, alert, [(cursor, proof)])
        return
    transition(store, UNITS[unit], state, "transition systemd", settings, native_id=cursor,
               at=at, proof=[(cursor, proof)])


async def follow_journal(store, source, match, consume, settings):
    while True:
        try:
            with closing(Journal(match=match)) as journal:
                with store.db:
                    store.db.execute("INSERT OR IGNORE INTO source_cursors VALUES (?,NULL,?)",
                                     (source, time.time_ns() // 1_000))
                    saved = store.db.execute("SELECT cursor,since_us FROM source_cursors WHERE source=?", (source,)).fetchone()
                    cursor, since = saved["cursor"], saved["since_us"]
                    available, lost = journal.seek(cursor, since)
                    transition(store, source, "healthy", "lecture journald disponible", settings)
                    if lost:
                        gap(store, source, cursor, settings)
                while True:
                    for _ in range(64):
                        if not available:
                            break
                        cursor = journal.cursor()
                        at = journal.realtime() / 1e6
                        with store.db:
                            consume(store, journal, cursor, at, settings)
                            store.db.execute("UPDATE source_cursors SET cursor=?,since_us=? WHERE source=?",
                                             (cursor, journal.realtime(), source))
                            observed(store.db, source, at)
                        available = journal.next()
                    await asyncio.sleep(0 if available else 0.5)
                    if journal.invalidated():
                        saved = store.db.execute("SELECT cursor,since_us FROM source_cursors WHERE source=?", (source,)).fetchone()
                        available, lost = journal.seek(saved["cursor"], saved["since_us"])
                        if lost:
                            with store.db:
                                gap(store, source, saved["cursor"], settings)
                    elif not available:
                        available = journal.next()
        except OSError:
            with store.db:
                transition(store, source, "unavailable", "lecture journald indisponible", settings)
            await asyncio.sleep(5)


async def unit_state(unit):
    proc = await asyncio.create_subprocess_exec(
        "/usr/bin/systemctl", "show", "--property=ActiveState,SubState", "--", unit,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 3)
    finally:
        if proc.returncode is None:
            with suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
    fields = dict(line.split("=", 1) for line in out.decode("ascii", "replace").splitlines() if "=" in line)
    return fields.get("ActiveState"), fields.get("SubState")


def falco_health():
    client = http.client.HTTPConnection("127.0.0.1", 8765, timeout=2)
    try:
        client.request("GET", "/healthz")
        return client.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        client.close()


async def check_units(store, settings):
    while True:
        for unit, name in UNITS.items():
            try:
                active, sub = await unit_state(unit)
            except (OSError, TimeoutError):
                active, sub = None, None
            if active in ("activating", "deactivating", "reloading"):
                continue
            if active == "active":
                if name == "Falco":
                    state = "healthy" if await asyncio.to_thread(falco_health) else "unhealthy"
                else:
                    state = "healthy" if name != "Socket du worker Codex" or sub == "listening" else "unhealthy"
            else:
                state = {"inactive": "stopped", "failed": "failed"}.get(active, "unavailable")
            with store.db:
                transition(store, name, state, "contrôle local périodique", settings)
        await asyncio.sleep(settings["health_interval_seconds"])
