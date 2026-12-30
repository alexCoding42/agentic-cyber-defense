"""SQLite store for collector checkpoints, evidence, notifications and investigation requests."""
import hashlib
import json
import logging
import sqlite3
import time
import uuid
from datetime import datetime

from migrations import migrate
from notification_policy import BURST_SECONDS, REPORTABLE_SQL, delivery_for, is_hostinger_telemetry, parse_alert

LOG = logging.getLogger("agentic-cyber-defense")


def observed(db, source, timestamp):
    # Sample once per observation. Silence after a caught-up read is not lag.
    now = time.time()
    # Record recovery only alongside a committed observation, never on a health probe.
    db.execute("""
        UPDATE source_health SET last_seen=?, last_lag=?,
            gap_resumed=CASE WHEN gap_reason IS NOT NULL THEN coalesce(gap_resumed, ?) END
        WHERE component=?
    """, (timestamp, max(0, now - timestamp), now, source))


def enqueue(db, alert_id, settings, *, automatic=False, now=None):
    now = time.time() if now is None else now
    existing = db.execute("SELECT id, state FROM investigations WHERE alert_id = ?", (alert_id,)).fetchone()
    if existing:
        if not automatic and existing["state"] in {"failed", "skipped"}:
            db.execute("""
                UPDATE investigations SET state = 'queued', due = ?, attempts = 0, duration = NULL,
                    result = NULL, evidence = NULL, failure = NULL, publication_attempts = 0,
                    published_at = NULL, publication_failed = 0, completed_at = NULL
                WHERE id = ?
            """, (now, existing["id"]))
            return existing["id"], "queued"
        return tuple(existing)
    investigation_id = uuid.uuid4().hex
    state, auto_at = "queued", None
    if automatic:
        used = db.execute("SELECT count(*) FROM investigations WHERE auto_at > ?", (now - 3600,)).fetchone()[0]
        if used >= settings["automatic_per_hour"]:
            state = "skipped"
        else:
            auto_at = now
    db.execute("""
        INSERT INTO investigations(id, alert_id, state, auto_at, due, failure)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (investigation_id, alert_id, state, auto_at, now,
          "plafond horaire des analyses automatiques atteint" if state == "skipped" else None))
    return investigation_id, state


def retry_publication(db, alert_id):
    """Rearm an exhausted result once, preserving its original analysis and retry delay."""
    with db:
        return db.execute("""
            UPDATE investigations SET publication_failed=0, publication_attempts=0
            WHERE alert_id=? AND state='done' AND result IS NOT NULL
              AND published_at IS NULL AND publication_failed=1
        """, (alert_id,)).rowcount == 1


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        try:
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = FULL")
            self.db.execute("PRAGMA foreign_keys = ON")
            migrate(self.db)
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def checkpoint(self):
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO checkpoint VALUES (1, NULL, ?)", (time.time_ns() // 1_000,))
        return self.db.execute("SELECT cursor, since_us FROM checkpoint WHERE singleton = 1").fetchone()

    def collect(self, cursor, raw, journal_host, notice_window, *, filter_hostinger_telemetry=False, journal_time=None):
        """Store a standalone diagnostic or a single Falco entry atomically."""
        with self.db:
            self.record_falco(cursor, raw, journal_host, notice_window, filter_hostinger_telemetry)
            self.advance_falco(cursor, journal_time)

    def record_falco(self, cursor, raw, journal_host, notice_window, filter_hostinger_telemetry):
        """Write one entry inside the reader's transaction, without committing."""
        event = parse_alert(raw)
        if event:
            hostinger = filter_hostinger_telemetry and cursor is not None and is_hostinger_telemetry(event)
            self.store_event(cursor, raw, journal_host, event, time.time(), notice_window, hostinger)

    def advance_falco(self, cursor, journal_time):
        if cursor is not None:
            self.db.execute("UPDATE checkpoint SET cursor = ? WHERE singleton = 1", (cursor,))
        if journal_time is not None:
            observed(self.db, "Collecte Falco", journal_time)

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
        matches = self.db.execute(f"""
            SELECT id FROM events
            WHERE collected_at>=? AND cursor IS NOT NULL AND {REPORTABLE_SQL}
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
        window = BURST_SECONDS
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
            f"""INSERT INTO events(id, cursor, raw, journal_host, collected_at, hostinger_telemetry, known_ssh)
               VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING
                RETURNING ({REPORTABLE_SQL}) AS reportable""",
            (event_id, cursor, raw, journal_host, now, hostinger, known_ssh),
        ).fetchone()
        if inserted is None:
            return False
        delivery = delivery_for(event, journal_host, inserted["reportable"], notice_window, batch)
        if delivery is None:
            return True
        if delivery.burst:
            at = datetime.fromisoformat(event["time"]).timestamp()
            notification_id = self.queue_burst(delivery.key, event_id, delivery.route, now, at)
        else:
            notification_id = self.queue_notification(event_id, delivery, now)
        self.db.execute("UPDATE events SET notification_id = ? WHERE id = ?", (notification_id, event_id))
        return True

    def queue_notification(self, event_id, delivery, now):
        due = now + delivery.delay
        group = None
        if delivery.key:
            group = self.db.execute(
                "SELECT id FROM outbox WHERE notice_key = ? AND due > ?", (delivery.key, now),
            ).fetchone()
        if group:
            notification_id = group["id"]
            self.db.execute("UPDATE outbox SET event_count = event_count + 1 WHERE id = ?", (notification_id,))
        else:
            notification_id = event_id
            self.db.execute(
                "INSERT INTO outbox(id, route, notice_key, due, next_attempt) VALUES (?, ?, ?, ?, ?)",
                (notification_id, delivery.route, delivery.key, due, due),
            )
        return notification_id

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
                _, state = enqueue(self.db, notification_id, settings, automatic=True)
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
