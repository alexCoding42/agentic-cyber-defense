"""Offline Mission 08 checks for the reader, persistent queue and operator status."""
import asyncio
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import audit_source
import monitoring
from discord_actions import queue_status
from main import Bot, Store, make_embed


SETTINGS = monitoring.options({})
IDS = dict(application_id=1, guild_id=2, authorized_user_id=3, critical_alerts_channel_id=4,
           security_alerts_channel_id=5, investigations_channel_id=6, assistant_channel_id=7)


def record(kind, native, fields=""):
    return f"type={kind} msg=audit({native}): {fields}\n".encode()


def change(serial, at=100, **changes):
    native = f"{at:.3f}:{serial}"
    syscall = dict(pid=serial+100, ppid=42, uid=0, euid=0, auid=4294967295, ses=4294967295,
                   success="yes", exe="/usr/sbin/xtables-nft-multi")
    net = dict(pid=serial+100, comm="iptables", family=2, table=f"filter:{serial}", op="nft_register_rule")
    for key, value in changes.items():
        (net if key in net else syscall)[key] = value
    lines = [record(kind, native, " ".join(f"{k}={v}" for k, v in fields.items() if v is not None))
             for kind, fields in (("SYSCALL", syscall), ("NETFILTER_CFG", net))]
    return native, lines


class ReaderTests(unittest.IsolatedAsyncioTestCase):
    async def test_complete_events_progress_before_eof(self):
        with tempfile.TemporaryDirectory() as root, closing(Store(":memory:")) as store:
            path = Path(root) / "audit.log"
            path.touch()
            audit_source.ingest(store, path, SETTINGS)
            with path.open("ab") as stream:
                for i in range(1024):
                    native, lines = change(i)
                    stream.write(lines[1] + record("EOE", native))
            cycles = []

            async def checkpoint(delay):
                self.assertEqual(delay, 0)
                cycles.append(store.db.execute("SELECT count(*) FROM events").fetchone()[0])
                if len(cycles) == 16:
                    raise asyncio.CancelledError

            with patch("audit_source.asyncio.sleep", checkpoint), self.assertRaises(asyncio.CancelledError):
                await audit_source.follow(store, SETTINGS, path)
            self.assertEqual(cycles, list(range(64, 1025, 64)))
            self.assertEqual(store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 2048)
            self.assertFalse(audit_source.ingest(store, path, SETTINGS))

    async def test_partial_group_survives_backlog_restart_rotation_and_idle_timeout(self):
        with tempfile.TemporaryDirectory() as root, patch("time.time", return_value=200) as now:
            path, state = Path(root)/"audit.log", Path(root)/"store.sqlite"
            path.touch()
            native, lines = change(1)
            with closing(Store(state)) as store:
                audit_source.ingest(store, path, SETTINGS)
                path.write_bytes(lines[0] + b"ignored\n"*127)
                self.assertTrue(audit_source.ingest(store, path, SETTINGS))
            path.rename(Path(root)/"audit.log.1")
            path.write_bytes(b"ignored\n"*128 + lines[1])
            now.return_value = 240
            with closing(Store(state)) as store:
                self.assertTrue(audit_source.ingest(store, path, SETTINGS))
                audit_source.flush(store, SETTINGS, catching_up=True)
                self.assertEqual(store.db.execute("SELECT count(*) FROM audit_records").fetchone()[0], 1)
                self.assertFalse(audit_source.ingest(store, path, SETTINGS))
                audit_source.flush(store, SETTINGS)
                self.assertIsNone(store.pending("security"))
                now.return_value = 244
                audit_source.flush(store, SETTINGS)
                self.assertIsNotNone(store.pending("security"))
                self.assertEqual([r[0] for r in store.db.execute("SELECT raw FROM event_evidence ORDER BY rowid")], lines)
                self.assertEqual(store.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    async def test_markerless_groups_progress_as_log_time_advances(self):
        with tempfile.TemporaryDirectory() as root, closing(Store(":memory:")) as store, patch("time.time") as now:
            path = Path(root)/"audit.log"
            path.touch()
            now.return_value = 200
            audit_source.ingest(store, path, SETTINGS)
            for i in range(3):
                now.return_value = 200 + 4*i
                with path.open("ab") as log:
                    for j in range(64):
                        log.writelines(change(i*64+j, at=100+4*i)[1])
                self.assertTrue(audit_source.ingest(store, path, SETTINGS))
                audit_source.flush(store, SETTINGS, catching_up=True)
                self.assertEqual(store.db.execute("SELECT count(*) FROM events").fetchone()[0], i*64)

    async def test_status_distinguishes_lag_from_idle_and_recovery(self):
        with closing(Store(":memory:")) as store, patch("time.time", return_value=100) as now:
            db = store.db
            with db:
                monitoring.transition(store, "Collecte SSH", "healthy", "test", SETTINGS)
                monitoring.observed(db, "Collecte SSH", 98)
            async with Bot(IDS, store, {"enabled": False}) as bot:
                async def status():
                    interaction = SimpleNamespace(guild_id=2, channel_id=7, user=SimpleNamespace(id=3),
                                                  response=AsyncMock())
                    await bot.actions.status(interaction)
                    return interaction.response.send_message.await_args.args[0]

                self.assertIn("0 événements, 0 lignes", await status())
                with db:
                    db.executemany("INSERT INTO audit_records VALUES (?,?,?,?,?)",
                                   [(f"1.0:{i}", b"d", b"sensitive", "EOE", 100) for i in range(256)])
                self.assertNotIn("saturation", await status())
                now.return_value = 110
                text = await status()
                self.assertIn("256 événements, 256 lignes", text)
                self.assertIn("plus ancienne 10 s", text)
                self.assertIn("saturation possible", text)
                self.assertIn("délai à la lecture 2.0 s", text)
                self.assertNotIn("sensitive", text)
                self.assertTrue(audit_source.flush(store, SETTINGS))
                self.assertTrue(audit_source.flush(store, SETTINGS))
                self.assertNotIn("saturation", await status())


class BurstTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/"store.sqlite"
        self.store = Store(self.path)
        self.addCleanup(lambda: self.store.close())
        clock = patch("time.time", return_value=200)
        self.now = clock.start()
        self.addCleanup(clock.stop)

    def send(self, serial, *, priority="Warning", **changes):
        native, lines = change(serial, **changes)
        alert, batch = audit_source.classification(native, lines, SETTINGS | {"audit_priority": priority})
        with self.store.db:
            return self.store.derived(native, alert, list(enumerate(lines)), batch=batch)

    def test_immediate_alert_then_one_durable_summary_with_all_evidence(self):
        self.send(1)
        first = self.store.pending("security")
        self.assertEqual(first["event_count"], 1)
        self.store.delivered(first["id"], 5, 10)
        self.send(2, at=101)
        self.store.close()
        self.store = Store(self.path)
        self.assertFalse(self.send(2, at=101))
        for i in range(3, 169):
            self.send(i, at=101+i/20, op="nft_unregister_rule")
        self.assertIsNone(self.store.pending("security"))
        self.now.return_value = 215
        item = self.store.pending("security")
        embed = make_embed(item, "")
        fields = {field.name: field.value for field in embed.fields}
        self.assertEqual(fields["Événements"], "168")
        self.assertEqual(fields["Processus distincts"], "168")
        self.assertEqual(fields["Table Netfilter"], "filter")
        self.assertNotIn("Opération Auditd", fields)
        self.assertIn("nft_register_rule × 2", fields["Opérations"])
        self.assertIn("nft_unregister_rule × 166", fields["Opérations"])
        self.assertIn("00:01:40", item["summary"]["start"])
        self.assertIn("00:01:49.400", item["summary"]["end"])
        self.assertIn("→", fields["Période à Paris"])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 336)
        self.store.delivered(item["id"], 5, 11)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM notification_messages").fetchone()[0], 2)
        self.assertIsNone(self.store.pending("security"))

    def test_ambiguous_or_different_actors_and_escalation_stay_separate(self):
        self.send(1)
        variants = [dict(ppid=43), dict(ppid=None), dict(ppid=1), dict(pid=999),
                    dict(uid=45), dict(euid=23), dict(auid=1, ses=5), dict(ses=None),
                    dict(exe="/other/iptables"), dict(comm="ip6tables", family=10), dict(table="nat:8"),
                    dict(table="filter:unknown"), dict(priority="Error"), dict(at=115)]
        for idx, changes in enumerate(variants, start=2):
            with self.subTest(changes=changes):
                self.send(idx, **changes)
                self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox WHERE due=200").fetchone()[0], idx)
        self.now.return_value = 215
        self.send(101)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], len(variants)+2)

    def test_upgrade_preserves_queued_alerts_and_source_state(self):
        self.send(1)
        db = self.store.db
        with db:
            monitoring.transition(self.store, "Collecte SSH", "healthy", "test", SETTINGS)
            db.execute("ALTER TABLE source_health DROP COLUMN last_lag")
        original = self.store.pending("security")["id"]
        for _ in range(2):
            self.store.close()
            self.store = Store(self.path)
            self.assertEqual(self.store.pending("security")["id"], original)
            health = self.store.db.execute("SELECT state, last_lag FROM source_health").fetchone()
            self.assertEqual(tuple(health), ("healthy", None))

    def test_summary_transaction_rolls_back_with_evidence(self):
        self.send(1)
        with patch.object(self.store, "attach_evidence", side_effect=ValueError), self.assertRaises(ValueError):
            self.send(2)
        self.assertIsNone(self.store.db.execute("SELECT summary_id FROM netfilter_bursts").fetchone()[0])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)
        self.assertTrue(self.send(2))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 2)

    def test_retry_order_pruning_and_delivery_delay(self):
        self.send(1)
        first = self.store.pending("security")
        self.store.retry(first, 30)
        self.send(2)
        self.now.return_value = 220
        self.assertIsNone(self.store.pending("security"))
        self.assertIn("Retard Discord maximal · 20 s", queue_status(self.store.db, 220))
        self.now.return_value = 230
        self.assertEqual(self.store.pending("security")["id"], first["id"])
        self.store.delivered(first["id"])
        self.assertIn("Dernière livraison après échéance · 30.0 s", queue_status(self.store.db, 230))
        self.now.return_value = 90000
        self.store.prune(1)
        item = self.store.pending("security")
        self.assertEqual(item["summary"]["total"], 2)
        self.store.delivered(item["id"])
        self.store.prune(1)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM netfilter_bursts").fetchone()[0], 0)
        self.assertFalse(self.store.db.execute("PRAGMA foreign_key_check").fetchall())
