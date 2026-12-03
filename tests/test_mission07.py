"""Regression coverage for the additional mission 07 readers and existing alert pipeline."""
import asyncio
import json
import tempfile
import time
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import audit_source
import dfir
import evidence
import investigations
import monitoring
from main import Bot, Store, make_embed


class Entry:
    def __init__(self, **fields):
        self.fields = fields

    def field(self, key):
        return self.fields.get(key.decode())


class CoverageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.store_path = self.directory / "events.sqlite"
        self.store = Store(self.store_path)
        self.addCleanup(lambda: self.store.close())
        self.settings = monitoring.options({"ssh_failure_threshold": 3, "ssh_window_seconds": 60})

    def test_ssh_provenance_threshold_and_persistence(self):
        def ssh(raw, idx, at, **context):
            fields = {"MESSAGE": raw, "_EXE": "/usr/sbin/sshd", "_SYSTEMD_UNIT": "ssh.service"}
            with self.store.db:
                monitoring.collect_ssh(self.store, Entry(**(fields | context)), idx, at, self.settings)

        raw = "Failed password for invalid user fixture from 192.0.2.3 port 1234 ssh2"
        ssh(raw, "spoof", 100, _EXE="/usr/bin/logger")
        ssh("Invalid user fixture from 192.0.2.3 port 1234", "preliminary", 100)
        ssh(raw, "one", 101)
        ssh(raw, "one", 101)
        ssh(raw, "two", 110)
        self.store.close()
        self.store = Store(self.store_path)
        self.assertIsNone(self.store.pending("security"))
        ssh(raw, "three", 111)
        ssh(raw, "four", 112)
        ssh("Accepted publickey for fixture from 2001:db8::1 port 1234 ssh2: fingerprint", "accept", 113)
        rows = self.store.db.execute("SELECT id,raw FROM events ORDER BY rowid").fetchall()
        self.assertEqual(len(rows), 2)
        first, second = [json.loads(row["raw"]) for row in rows]
        self.assertEqual(first["rule"], "Échecs SSH répétés")
        self.assertEqual(first["output_fields"]["event.count"], 3)
        self.assertEqual(second["output_fields"]["ssh.address"], "2001:db8::1")
        self.assertEqual(second["output_fields"]["ssh.method"], "publickey")
        self.assertEqual(second["output_fields"]["ssh.user"], "fixture")
        self.assertEqual(self.store.pending("security")["id"], rows[0]["id"])
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 4)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM ssh_attempts").fetchone()[0], 4)

    def test_audit_rotation_groups_and_keeps_raw_successful_change(self):
        path = self.directory / "audit.log"
        path.write_bytes(b"old retained content\n")
        audit_source.ingest(self.store, path, self.settings)
        stamp = "1796230000.001"
        confirmed = [
            f'type=SYSCALL msg=audit({stamp}:12): arch=c000003e syscall=82 success=yes pid=99 euid=0 auid=1000\n'.encode(),
            f'type=PATH msg=audit({stamp}:12): item=0 name="/etc/sudoers" nametype=CREATE\n'.encode(),
            f'type=EOE msg=audit({stamp}:12):\n'.encode(),
        ]
        failure = [
            f'type=SYSCALL msg=audit({stamp}:13): arch=c000003e syscall=82 success=no pid=98 euid=0\n'.encode(),
            f'type=PATH msg=audit({stamp}:13): item=0 name="/etc/sudoers.d/sample" nametype=CREATE\n'.encode(),
            f'type=EOE msg=audit({stamp}:13):\n'.encode(),
        ]
        with path.open("ab") as stream:
            stream.write(confirmed[0])
            stream.write(failure[0])
        audit_source.ingest(self.store, path, self.settings)
        self.store.close()
        self.store = Store(self.store_path)
        with path.open("ab") as stream:
            stream.write(confirmed[1])
            stream.write(failure[1])
        path.rename(self.directory / "audit.log.1")
        path.write_bytes(confirmed[2] + failure[2])
        audit_source.ingest(self.store, path, self.settings)
        audit_source.flush(self.store, self.settings)
        match = self.store.pending("critical")
        self.assertEqual(json.loads(match["raw"])["rule"], "Configuration sudoers modifiée")
        self.assertEqual([row[0] for row in self.store.db.execute(
            "SELECT raw FROM event_evidence WHERE alert_id=? ORDER BY rowid", (match["id"],)
        )], confirmed)
        self.assertIsNone(self.store.pending("security"))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM audit_records").fetchone()[0], 0)
        self.store.delivered(match["id"], channel_id=1, message_id=2,
                             settings={"enabled": True, "automatic_per_hour": 4})
        self.assertIsNotNone(self.store.db.execute("SELECT auto_at FROM investigations").fetchone()[0])

    def test_open_for_write_is_not_reported_as_confirmed(self):
        native = "1796230000.001:45"
        rec = [
            f"type=SYSCALL msg=audit({native}): arch=c000003e syscall=257 success=yes a2=1 pid=1".encode(),
            f"type=PATH msg=audit({native}): name=2F6574632F7375646F657273 nametype=NORMAL".encode(),
        ]
        result, _ = audit_source.classification(native, rec, self.settings)
        self.assertEqual(result["priority"], "Warning")
        self.assertEqual(result["rule"], "Accès sensible en écriture")
        rec[0] = rec[0].replace(b"a2=1", b"a2=201")
        result, _ = audit_source.classification(native, rec, self.settings)
        self.assertEqual(result["priority"], "Critical")
        self.assertEqual(result["rule"], "Configuration sudoers modifiée")

    def test_audit_truncation_emits_one_gap(self):
        path = self.directory / "audit.log"
        path.write_bytes(b"historical bytes\n")
        audit_source.ingest(self.store, path, self.settings)
        path.write_bytes(b"replacement data\n")
        audit_source.ingest(self.store, path, self.settings)
        audit_source.ingest(self.store, path, self.settings)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], 1)
        self.assertIsNotNone(self.store.db.execute("SELECT last_gap FROM source_health").fetchone()[0])

    def test_netfilter_groups_notifies_and_retains_each_record(self):
        before = time.time()
        with patch("main.time.time", return_value=before):
            for serial, pid in ((1, 50), (2, 50), (3, 51)):
                native = f"1796230000.123:{serial}"
                raw = (f'type=NETFILTER_CFG msg=audit({native}): table=filter family=2 entries=1 '
                       f'op=nft_register_rule pid={pid} comm="iptables"').encode()
                result, batch = audit_source.classification(native, [raw], self.settings)
                with self.store.db:
                    self.store.derived(native, result, [("one", raw)], batch=batch)
        with patch("main.time.time", return_value=before+4):
            self.assertEqual(self.store.pending("security")["event_count"], 2)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 2)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 3)

    def test_deduplication_requires_same_evidence_and_expurgates_raw_proof(self):
        now = time.time()
        falco = monitoring.event("syscall", "Falco Configuration Tampering", "Critical", now,
                                 {"proc.pid": 130, "user.uid": 0, "evt.type": "rename",
                                  "fs.path.target": "/etc/systemd/system/falco.service"})
        self.store.collect("falco-original", json.dumps(falco), None, 30)
        audit = monitoring.event("auditd", "Unité ou timer systemd modifié", "Warning", now,
                                 {"proc.pid": 130, "user.uid": 0, "evt.type": "rename",
                                  "fd.name": "/etc/systemd/system/falco.service"})
        with self.store.db:
            self.assertFalse(self.store.derived("native", audit, [("one", b"private fixture argument")],
                                                correlate=True))
            mismatch = json.loads(json.dumps(audit))
            mismatch["output_fields"]["proc.pid"] = 131
            self.assertTrue(self.store.derived("other", mismatch, [("one", b"second proof")], correlate=True))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], 2)
        critical = self.store.pending("critical")
        payload, local = evidence.collect(self.store_path, "b"*32, critical["id"], 16384,
                                         rows=lambda *a: (), snapshot=lambda *a: None)
        self.assertNotIn(b"private fixture argument", payload)
        self.assertTrue(any(ref["source"] == "auditd" for ref in local["references"].values()))
        self.assertEqual(make_embed(self.store.pending("security"), "").title, "Alerte Auditd")

    def test_state_transition_recovery_and_gap_only_once(self):
        with self.store.db:
            for status in ("healthy", "stopped", "failed", "failed", "healthy"):
                monitoring.transition(self.store, "Falco", status, "fixture", self.settings)
            monitoring.gap(self.store, "Falco", "initial-cursor", self.settings)
            monitoring.gap(self.store, "Falco", "initial-cursor", self.settings)
        rows = [json.loads(row[0]) for row in self.store.db.execute("SELECT raw FROM events ORDER BY rowid")]
        self.assertEqual([row["priority"] for row in rows], ["Critical", "Notice", "Warning"])
        self.assertEqual(self.store.db.execute("SELECT state FROM source_health").fetchone()[0], "healthy")

    def test_only_confirmed_systemd_lifecycle_messages_trigger(self):
        def observe(message, cursor, pid="1"):
            entry = Entry(UNIT="auditd.service", MESSAGE_ID=message, _PID=pid)
            monitoring.collect_unit(self.store, entry, cursor, time.time(), self.settings)

        with self.store.db:
            observe("de5b426a63be47a7b6ac3eaac82e2f6f", "stopping")
            observe("9d1aaa27d60140bd96365438aad20286", "spoof", pid="2")
            observe("9d1aaa27d60140bd96365438aad20286", "stopped")
            observe("7b05ebc668384222baa8881179cfda54", "reloaded")
        rows = [json.loads(row[0]) for row in self.store.db.execute("SELECT raw FROM events ORDER BY rowid")]
        self.assertEqual([row["priority"] for row in rows], ["Critical", "Notice"])
        self.assertEqual(self.store.db.execute("SELECT state FROM source_health").fetchone()[0], "stopped")

    def test_retention_and_investigation_schema_upgrade(self):
        test_event = monitoring.event("auditd", "Comptes locaux modifiés", "Warning", time.time(), {})
        with self.store.db:
            self.store.derived("proof", test_event, [("record", b"raw")])
            self.store.db.execute("ALTER TABLE investigations DROP COLUMN completed_at")
        self.store.close()
        self.store = Store(self.store_path)
        self.assertIsNotNone(self.store.db.execute(
            "SELECT 1 FROM pragma_table_info('investigations') WHERE name='completed_at'"
        ).fetchone())
        notification = self.store.pending("security")
        self.store.delivered(notification["id"])
        with patch("main.time.time", return_value=time.time()+86401):
            self.store.prune(1)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 0)


class FailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_audit_path_degrades_without_raising(self):
        settings = monitoring.options({})
        with tempfile.TemporaryDirectory() as root, closing(Store(":memory:")) as store:
            with patch("audit_source.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
                with self.assertRaises(asyncio.CancelledError):
                    await audit_source.follow(store, settings, Path(root) / "missing")
            health = store.db.execute("SELECT state FROM source_health WHERE component='Collecte Auditd'").fetchone()
            self.assertEqual(health[0], "unavailable")
            self.assertIsNotNone(store.pending("security"))

    async def test_worker_outage_retries_new_critical_alert_without_losing_source(self):
        with closing(Store(":memory:")) as store:
            with store.db:
                store.derived("example", monitoring.event(
                    "auditd", "Configuration sudoers modifiée", "Critical", time.time(), {}),
                    [("raw", b"proof")])
            notification = store.pending("critical")
            settings = dfir.options({"enabled": True})
            store.delivered(notification["id"], settings=settings)
            runner = AsyncMock(side_effect=dfir.AnalysisError("indisponible"))
            with (
                patch("investigations.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)),
                patch("investigations.asyncio.to_thread", AsyncMock(return_value=(b"{}", {}))),
            ):
                with self.assertRaises(asyncio.CancelledError):
                    await investigations.analyze(store.db, None, settings, runner=runner)
            job = store.db.execute("SELECT state,attempts FROM investigations").fetchone()
            self.assertEqual(tuple(job), ("queued", 1))
            self.assertEqual(store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0], 1)


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_source_cursor_recovers_after_journal_rotation(self):
        class RotatingJournal:
            def __init__(self):
                self.index = -1
                self.invalidated_once = False

            def close(self):
                pass

            def seek(self, cursor, _):
                self.index = 0 if cursor is None else 1
                return True, cursor is not None

            def next(self):
                return False

            def realtime(self):
                return (self.index+1) * 1_000_000

            def cursor(self):
                return ("one", "two")[self.index]

            def invalidated(self):
                if self.invalidated_once:
                    return False
                self.invalidated_once = True
                return True

        exhausted = AsyncMock(side_effect=(None, asyncio.CancelledError))
        seen = []
        with closing(Store(":memory:")) as store:
            with patch("monitoring.Journal", return_value=RotatingJournal()), patch("monitoring.asyncio.sleep", exhausted):
                with self.assertRaises(asyncio.CancelledError):
                    await monitoring.follow_journal(store, "Collecte SSH", b"fixture", lambda _, __, cursor, *a: seen.append(cursor),
                                                    monitoring.options({}))
            self.assertEqual(seen, ["one", "two"])
            self.assertEqual(store.db.execute("SELECT cursor FROM source_cursors").fetchone()[0], "two")
            self.assertIsNotNone(store.db.execute("SELECT last_gap FROM source_health").fetchone()[0])

    async def test_discord_commands_and_buttons_on_new_event(self):
        ids = {"application_id": 1, "guild_id": 2, "authorized_user_id": 3, "critical_alerts_channel_id": 4,
               "security_alerts_channel_id": 5, "investigations_channel_id": 6, "assistant_channel_id": 7}
        with closing(Store(":memory:")) as store:
            with store.db:
                store.derived("native", monitoring.event(
                    "auditd", "Comptes locaux modifiés", "Warning", time.time(), {}))
                monitoring.transition(store, "Auditd", "healthy", "fixture", monitoring.options({}))
            notification = store.pending("security")
            store.delivered(notification["id"], channel_id=5, message_id=9)
            async with Bot(ids, store, {"enabled": True}) as bot:
                interaction = SimpleNamespace(guild_id=2, channel_id=7, user=SimpleNamespace(id=3),
                                              response=AsyncMock(), followup=AsyncMock())
                await bot.actions.status(interaction)
                self.assertIn("Auditd · disponible", interaction.response.send_message.await_args.args[0])
                await bot.actions.report(interaction, SimpleNamespace(value="1h"))
                self.assertIn("Source Auditd · 1", interaction.response.send_message.await_args.args[0])
                await bot.actions.slash_investigate(interaction, notification["id"])
                interaction.followup.send.assert_awaited_once()

                interaction.channel_id = 5
                interaction.message = SimpleNamespace(id=9, author=SimpleNamespace(id=8))
                with patch.object(Bot, "user", new_callable=Mock) as bot_user:
                    bot_user.id = 8
                    self.assertTrue(await bot.actions.view.interaction_check(interaction))
                    await bot.actions.view.investigate.callback(interaction)
                    await bot.actions.view.acknowledge.callback(interaction)
            self.assertEqual(store.db.execute("SELECT count(*) FROM investigations").fetchone()[0], 1)
            self.assertIsNotNone(store.db.execute("SELECT acknowledged_at FROM notification_messages").fetchone()[0])
