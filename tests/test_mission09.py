"""Offline regression checks for the SQLite store and journal readers."""
import asyncio
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import journal
import main
import monitoring
from main import Bot
from persistence import Store

IDS = dict(application_id=1, guild_id=2, authorized_user_id=3, critical_alerts_channel_id=4,
           security_alerts_channel_id=5, investigations_channel_id=6, assistant_channel_id=7)


class PolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_mixed_history_preserves_routes_reports_and_manual_investigation(self):
        now = time.time()
        with closing(Store(":memory:")) as store:
            db = store.db
            store.checkpoint()
            for cursor, rule, priority in (("a", "Repeat", "Notice"), ("b", "Repeat", "Notice"),
                                           ("c", "Info", "Informational"), ("d", "Debug", "Debug")):
                raw = json.dumps(monitoring.event("syscall", rule, priority, now, {}))
                store.collect(cursor, raw, "fixture", 30)
            with db:
                for source, rule, priority in (("auditd", "Audit change", "Critical"),
                                               ("ssh", "Login", "Notice")):
                    store.derived(rule, monitoring.event(source, rule, priority, now, {}))
                # Exercise the stored flags independently of the source classifiers.
                event = monitoring.event("syscall", "Telemetry", "Warning", now, {})
                store.store_event("e", json.dumps(event), None, event, now + 1, 0, True)
                store.derived("known", monitoring.event("ssh", "Known", "Notice", now, {}), known_ssh=True)
            outbox = db.execute("SELECT route,event_count FROM outbox ORDER BY rowid")
            self.assertEqual(list(map(tuple, outbox)), [("security", 2), ("critical", 1), ("security", 1)])
            local = db.execute("SELECT id FROM events WHERE notification_id IS NULL").fetchall()
            self.assertEqual(len(local), 4)
            async with Bot(IDS, store, {"enabled": True}) as bot:
                interaction = SimpleNamespace(guild_id=2, channel_id=7, user=SimpleNamespace(id=3),
                                              response=AsyncMock(), followup=AsyncMock())
                await bot.actions.status(interaction)
                self.assertIn("Dernière alerte · Login", interaction.response.send_message.await_args.args[0])
                await bot.actions.report(interaction, SimpleNamespace(value="1h"))
                lines = interaction.response.send_message.await_args.args[0].splitlines()
                for line in ("Notice · 3", "Critical · 1", "Informational · 1", "Debug · 1",
                             "Source Falco · 4", "Source Auditd · 1", "Source SSH · 1",
                             "Télémétrie Hostinger filtrée · 1", "Connexions SSH connues · 1"):
                    self.assertIn(line, lines)
                for (event_id,) in local:
                    await bot.actions.slash_investigate(interaction, event_id)
                jobs = db.execute("SELECT alert_id FROM investigations WHERE auto_at IS NULL").fetchall()
                self.assertCountEqual(map(tuple, jobs), map(tuple, local))


class MigrationTests(unittest.TestCase):
    def test_legacy_upgrade_is_repeatable_and_keeps_delivery_and_evidence(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "legacy.sqlite"
            with closing(sqlite3.connect(path)) as db:
                db.executescript("""
                    CREATE TABLE checkpoint (singleton INTEGER PRIMARY KEY, cursor TEXT, since_us INTEGER NOT NULL);
                    INSERT INTO checkpoint VALUES (1,'previous',1234567);
                    CREATE TABLE events (
                        id TEXT PRIMARY KEY, cursor TEXT UNIQUE, raw TEXT NOT NULL, journal_host TEXT,
                        collected_at REAL NOT NULL, notification_id TEXT
                    );
                    INSERT INTO events VALUES ('a','previous','{}',NULL,123,'a');
                    CREATE TABLE outbox (
                        id TEXT PRIMARY KEY REFERENCES events(id), route TEXT, notice_key TEXT,
                        due REAL, next_attempt REAL, event_count INTEGER, attempts INTEGER
                    );
                    INSERT INTO outbox VALUES ('a','security',NULL,124,125,1,2);
                    CREATE TABLE event_evidence (
                        alert_id TEXT REFERENCES events(id) ON DELETE CASCADE,
                        source TEXT, native_id TEXT, raw BLOB, PRIMARY KEY(alert_id,source,native_id)
                    );
                    INSERT INTO event_evidence VALUES ('a','auditd','first',x'0102');
                """)
            for _ in range(2):
                with closing(Store(path)) as store:
                    self.assertIs(main.Store, Store)
                    db = store.db
                    self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                    self.assertEqual(db.execute("PRAGMA synchronous").fetchone()[0], 2)
                    self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
                    self.assertEqual(tuple(store.checkpoint()), ("previous", 1234567))
                    flags = db.execute("SELECT hostinger_telemetry, known_ssh FROM events").fetchone()
                    self.assertEqual(tuple(flags), (0, 0))
                    self.assertEqual(db.execute("SELECT raw FROM event_evidence").fetchone()[0], b"\x01\x02")
                    pending = store.pending("security")
                    self.assertEqual((pending["id"], pending["attempts"], pending["next_attempt"]), ("a", 2, 125))
                    self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_failed_upgrade_rolls_back_ddl_and_releases_writer(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "broken.sqlite"
            with patch("migrations.ADDITIONS", {"events": {"test": "TEXT", "bad": "TEXT PRIMARY KEY"}}):
                with self.assertRaises(sqlite3.OperationalError):
                    Store(path)
            with closing(sqlite3.connect(path, timeout=0)) as db:
                db.execute("BEGIN IMMEDIATE")
                self.assertEqual(db.execute("SELECT count(*) FROM sqlite_schema").fetchone()[0], 0)
            with closing(Store(path)) as store:
                self.assertIsNone(store.checkpoint()["cursor"])


class Entries:
    """Five entries. Simulate an interruption after consuming the fourth."""

    def __init__(self, source, interrupt=False):
        self.source = source
        self.interrupt = interrupt
        self.seeks = []
        self.index = 1

    def close(self):
        pass

    def seek(self, cursor, since):
        self.seeks.append(cursor)
        self.index = int(cursor or 0) + 1
        return self.index <= 5, False

    def cursor(self):
        return str(self.index)

    def realtime(self):
        return 1_700_000_000_000_000 + self.index

    def next(self):
        if self.interrupt and self.index == 4:
            raise asyncio.CancelledError
        self.index += 1
        return self.index <= 5

    def invalidated(self):
        return False

    def field(self, name):
        if self.source == "falco":
            if name == b"MESSAGE":
                if self.index == 5:
                    return "technical line"
                return json.dumps(monitoring.event("syscall", "Test", "Warning", self.realtime() / 1e6, {}))
            return None
        return {b"_EXE": "/usr/sbin/sshd", b"_SYSTEMD_UNIT": "ssh.service",
                b"MESSAGE": "Accepted publickey for test from 192.0.2.1 port 1234 ssh2"}.get(name)


class BatchTests(unittest.IsolatedAsyncioTestCase):
    async def run_reader(self, source, store, entries):
        async def yield_control(delay):
            self.assertFalse(store.db.in_transaction)
            if delay:
                raise asyncio.CancelledError

        with (patch("journal.MAX_BATCH_ENTRIES", 2), patch("journal.BATCH_SECONDS", 60),
              patch("asyncio.sleep", yield_control), self.assertRaises(asyncio.CancelledError)):
            if source == "falco":
                options = dict(notice_window_seconds=30, retention_days=30, filter_hostinger_telemetry=False)
                with patch("main.Journal", return_value=entries):
                    await main.follow_falco(store, options, asyncio.Event(), monitoring.DEFAULTS)
            else:
                with patch("monitoring.Journal", return_value=entries):
                    await monitoring.follow_journal(store, "Collecte SSH", b"fixture", monitoring.collect_ssh,
                                                    monitoring.options({}))

    async def test_cancel_mid_batch_and_resume_at_last_durable_cursor(self):
        for source in ("ssh", "falco"):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "collector.sqlite"
                checkpoint = "checkpoint" if source == "falco" else "source_cursors"
                with closing(Store(path)) as store:
                    await self.run_reader(source, store, Entries(source, interrupt=True))
                    self.assertFalse(store.db.in_transaction)
                    db = store.db
                    self.assertEqual(db.execute(f"SELECT cursor FROM {checkpoint}").fetchone()[0], "2")
                    self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 2)
                    self.assertEqual(db.execute("SELECT count(*) FROM outbox").fetchone()[0], 2)
                    if source == "ssh":
                        self.assertEqual(db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 2)
                with closing(Store(path)) as store:
                    entries = Entries(source)
                    await self.run_reader(source, store, entries)
                    self.assertEqual(entries.seeks, ["2"])
                    db = store.db
                    self.assertEqual(db.execute(f"SELECT cursor FROM {checkpoint}").fetchone()[0], "5")
                    # Falco advances over the final technical line without notifying.
                    expected = 5 if source == "ssh" else 4
                    self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], expected)
                    self.assertEqual(db.execute("SELECT count(*) FROM outbox").fetchone()[0], expected)
                    if source == "ssh":
                        self.assertEqual(db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 5)
                        self.assertEqual(db.execute("SELECT since_us FROM source_cursors").fetchone()[0],
                                         entries.realtime() - 1)

    async def test_one_lost_falco_cursor_reports_one_gap_across_batches(self):
        entries = Entries("falco")
        with (closing(Store(":memory:")) as store, patch.dict(monitoring.DEFAULTS, health_enabled=True),
              patch.object(entries, "seek", return_value=(True, True)),
              self.assertLogs(main.LOG, level="WARNING") as logs):
            store.checkpoint()
            with store.db:
                store.db.execute("UPDATE checkpoint SET cursor='rotated'")
            await self.run_reader("falco", store, entries)
            self.assertEqual(store.checkpoint()["cursor"], "5")
            gaps = store.db.execute("SELECT native_id FROM evidence_origins WHERE native_id LIKE 'gap:%'")
            self.assertEqual([row[0] for row in gaps], ["gap:Collecte Falco:rotated"])
            self.assertEqual(sum("JOURNAL_GAP" in line for line in logs.output), 1)

    async def test_same_batch_failure_keeps_known_login_visible(self):
        fingerprint = "SHA256:" + "A" * 43
        settings = monitoring.options({"ssh_local_only": [
            {"user": "test", "address": "192.0.2.1", "fingerprint": fingerprint},
        ]})
        entries = Entries("ssh")
        messages = [
            "Failed password for test from 192.0.2.1 port 1234 ssh2",
            f"Accepted publickey for test from 192.0.2.1 port 1234 ssh2: ED25519 {fingerprint}",
        ]
        field = entries.field
        entries.field = lambda k: messages[entries.index - 1] if k == b"MESSAGE" else field(k)
        with (closing(Store(":memory:")) as store, patch("monitoring.Journal", return_value=entries),
              patch("journal.MAX_BATCH_ENTRIES", 2), patch("journal.BATCH_SECONDS", 60),
              patch("asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError))):
            with self.assertRaises(asyncio.CancelledError):
                await monitoring.follow_journal(store, "Collecte SSH", b"fixture", monitoring.collect_ssh, settings)
            self.assertIsNotNone(store.pending("security"))
            self.assertEqual(store.db.execute("SELECT known_ssh FROM events").fetchone()[0], 0)
            self.assertEqual(store.db.execute("SELECT cursor FROM source_cursors").fetchone()[0], "2")

    def test_slow_entries_end_batch_before_size_limit(self):
        entries = Entries("ssh")
        consumed = []
        with patch("journal.time.monotonic", side_effect=[1.0, 1.001, 1.010]):
            cursor, timestamp, available = journal.consume_batch(entries, lambda _, c, at: consumed.append(c))
        self.assertEqual(consumed, ["1", "2"])
        self.assertEqual((cursor, timestamp, available), ("2", 1_700_000_000_000_002, True))
        self.assertEqual(entries.cursor(), "3")
