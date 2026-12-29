"""SSH routing checks use synthetic OpenSSH evidence and no network."""
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import monitoring
from main import Bot, Store

FIRST = {"user": "operator", "address": "192.0.2.10", "fingerprint": "SHA256:" + "A" * 43}
SECOND = {"user": "desktop", "address": "192.0.2.10", "fingerprint": "SHA256:" + "B" * 42 + "A"}
LOGIN = "Accepted publickey for {user} from {address} port 4242 ssh2: ED25519 {fingerprint}"
PROFILES = monitoring.options({"ssh_local_only": [FIRST, SECOND], "ssh_failure_threshold": 2})


def collect(store, cursor, raw, settings=PROFILES, at=100):
    fields = {b"MESSAGE": raw, b"_EXE": "/usr/sbin/sshd", b"_SYSTEMD_UNIT": "ssh.service"}
    with store.db:
        monitoring.collect_ssh(store, SimpleNamespace(field=fields.get), cursor, at, settings)


class RoutingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "events.sqlite"
        self.store = Store(self.path)
        self.addCleanup(lambda: self.store.close())

    def test_local_evidence_is_durable_and_replay_does_not_notify(self):
        raw = LOGIN.format(**FIRST)
        collect(self.store, "one", raw)
        self.store.close()
        self.store = Store(self.path)
        collect(self.store, "one", raw, monitoring.options({}))
        collect(self.store, "two", LOGIN.format(**SECOND))
        db = self.store.db
        self.assertEqual(db.execute("SELECT count(*) FROM events WHERE known_ssh=1 AND notification_id IS NULL")
                         .fetchone()[0], 2)
        self.assertEqual([row[0] for row in db.execute("SELECT raw FROM event_evidence ORDER BY rowid")],
                         [raw, LOGIN.format(**SECOND)])
        self.assertNotIn(FIRST["fingerprint"], db.execute("SELECT raw FROM events ORDER BY rowid").fetchone()[0])
        for table in ("outbox", "investigations"):
            self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_old_queued_notifications_survive_migration(self):
        raw = LOGIN.format(**FIRST)
        collect(self.store, "old", raw, monitoring.options({}))
        previous = self.store.pending("security")["id"]
        with self.store.db:
            self.store.db.execute("ALTER TABLE events DROP COLUMN known_ssh")
        self.store.close()
        self.store = Store(self.path)
        collect(self.store, "old", raw)
        self.assertEqual(self.store.pending("security")["id"], previous)
        self.assertEqual(self.store.db.execute("SELECT known_ssh FROM events").fetchone()[0], 0)

    def test_profile_requires_the_complete_tuple_and_exact_login_format(self):
        raw = LOGIN.format(**FIRST)
        variants = [
            raw.replace("operator", "other"), raw.replace("192.0.2.10", "192.0.2.11"),
            raw.replace(FIRST["fingerprint"], SECOND["fingerprint"]),
            raw.replace("publickey", "password"), raw.replace("ED25519", "RSA"),
            raw.split(" ssh2")[0], raw[:-1], raw + " extra", raw + "\n",
        ]
        for number, line in enumerate(variants, start=1):
            with self.subTest(raw=line):
                collect(self.store, str(number), line)
                self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], number)

    def test_bad_config_disables_all_exceptions(self):
        for bad in (None, {}, [FIRST, {}], [FIRST | {"address": "192.0.2.0/24"}],
                    [FIRST | {"user": "*"}], [FIRST | {"fingerprint": ""}]):
            with self.subTest(bad=bad), self.assertLogs("agentic-cyber-defense", "ERROR"):
                self.assertFalse(monitoring.options({"ssh_local_only": bad})["ssh_local_only"])

    def test_recent_failure_overrides_profile_without_changing_burst_detection(self):
        failure = "Failed password for another from 192.0.2.10 port 4242 ssh2"
        collect(self.store, "failure", failure, at=100)
        collect(self.store, "login", LOGIN.format(**FIRST), at=101)
        collect(self.store, "again", failure, at=102)
        collect(self.store, "later", LOGIN.format(**SECOND), at=403)
        self.assertEqual([tuple(row) for row in self.store.db.execute(
            "SELECT raw ->> '$.rule', known_ssh, notification_id IS NULL FROM events ORDER BY rowid"
        )], [("Connexion SSH réussie", 0, 0), ("Échecs SSH répétés", 0, 0), ("Connexion SSH réussie", 1, 1)])


class ReportTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_and_manual_investigation_for_local_login(self):
        ids = {"application_id": 1, "guild_id": 2, "authorized_user_id": 3, "critical_alerts_channel_id": 4,
               "security_alerts_channel_id": 5, "investigations_channel_id": 6, "assistant_channel_id": 7}
        with closing(Store(":memory:")) as store:
            collect(store, "known", LOGIN.format(**FIRST), at=time.time())
            alert_id = store.db.execute("SELECT id FROM events").fetchone()[0]
            async with Bot(ids, store, {"enabled": True}) as bot:
                interaction = SimpleNamespace(guild_id=2, channel_id=7, user=SimpleNamespace(id=3),
                                              response=AsyncMock(), followup=AsyncMock())
                await bot.actions.status(interaction)
                self.assertNotIn("Dernière alerte", interaction.response.send_message.await_args.args[0])
                await bot.actions.report(interaction, SimpleNamespace(value="1h"))
                report = interaction.response.send_message.await_args.args[0]
                self.assertIn("Connexions SSH connues · 1", report)
                self.assertIn("Aucune alerte", report)
                self.assertNotIn("Source SSH", report)
                await bot.actions.slash_investigate(interaction, alert_id)
                self.assertEqual(tuple(store.db.execute("SELECT alert_id, auto_at FROM investigations").fetchone()),
                                 (alert_id, None))
