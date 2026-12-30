"""Offline recovery tests for investigation jobs and collection gaps."""
import asyncio
import json
import tempfile
import time
import unittest
from contextlib import closing
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import audit_source
import dfir
import investigations
import monitoring
from discord_actions import gap_status, render
from main import Bot, Store, make_embed
from persistence import observed

IDS = dict(application_id=1, guild_id=2, authorized_user_id=3, critical_alerts_channel_id=4,
           security_alerts_channel_id=5, investigations_channel_id=6, assistant_channel_id=7)
SETTINGS = dfir.options(dict(enabled=True, analysis_attempts=1, publication_attempts=2))


def interaction(**overrides):
    return SimpleNamespace(**(dict(guild_id=2, channel_id=7, user=SimpleNamespace(id=3),
                                   response=AsyncMock(), followup=AsyncMock()) | overrides))


async def status(bot):
    request = interaction()
    await bot.actions.status(request)
    sent = request.response.send_message.await_args
    assert sent.kwargs["ephemeral"]
    return sent.args[0] if sent.args else sent.kwargs["embed"].description


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.db = self.store.db
        self.bot = Bot(IDS, self.store, SETTINGS.copy())
        self.addAsyncCleanup(self.bot.close)
        self.actions = self.bot.actions
        with self.db:
            self.store.derived("fixture", monitoring.event("ssh", "Test", "Notice", time.time(), {}))
            self.alert = self.store.pending("security")["id"]
            self.job_id, _ = investigations.enqueue(self.db, self.alert, SETTINGS)

    def job(self):
        return self.db.execute("SELECT * FROM investigations").fetchone()

    async def analyze_once(self, runner):
        with (patch("asyncio.sleep", side_effect=asyncio.CancelledError),
              patch("asyncio.to_thread", return_value=(b"{}", {"references": ["E1"]})),
              self.assertRaises(asyncio.CancelledError)):
            await investigations.analyze(self.db, None, SETTINGS, runner)

    async def publish_once(self, send):
        bot = Mock()
        bot.verified_channels.return_value = (None, None, SimpleNamespace(send=send))
        with (patch("asyncio.sleep", side_effect=asyncio.CancelledError),
              self.assertRaises(asyncio.CancelledError)):
            await investigations.publish(self.db, bot, partial(render, ids=IDS), SETTINGS)
        send.assert_awaited_once()

    async def test_timeout_unavailable_and_unknown_failures_have_safe_guidance(self):
        for error, expected in ((TimeoutError(), "délai d’investigation dépassé"),
                                (dfir.AnalysisError("délai Codex dépassé"), "réponse du worker"),
                                (dfir.AnalysisError("service IA indisponible"), "worker et son socket"),
                                (dfir.AnalysisError("@everyone /private " * 900), "cause inconnue")):
            with self.subTest(expected=expected):
                with self.assertLogs(investigations.LOG, "WARNING") as logs:
                    await self.analyze_once(AsyncMock(side_effect=error))
                self.assertNotIn("/private", str(logs.output))
                self.assertEqual(self.job()["state"], "failed")
                if expected == "cause inconnue":
                    # Older databases may include unsanitized strings.
                    with self.db:
                        self.db.execute("UPDATE investigations SET failure=?", (str(error),))
                send = AsyncMock()
                await self.publish_once(send)
                for text in (await status(self.bot), send.await_args.kwargs["embed"].description):
                    self.assertIn(expected, text)
                    self.assertIn("/investigate", text)
                    self.assertNotIn("/private", text)
                    self.assertNotIn("@everyone", text)
                    self.assertLess(len(text), 2000)
                await self.actions.slash_investigate(interaction(user=SimpleNamespace(id=99)), self.alert)
                self.assertEqual(self.job()["state"], "failed")
                await asyncio.gather(*(self.actions.slash_investigate(interaction(), self.alert) for _ in range(2)))
                row = self.job()
                self.assertEqual((row["id"], row["state"], row["attempts"]), (self.job_id, "queued", 0))
                self.assertIsNone(row["completed_at"])
                self.assertEqual(self.db.execute("SELECT count(*) FROM investigations").fetchone()[0], 1)

    async def test_exhausted_publication_can_be_rearmed_once_without_analysis(self):
        reply = dict(investigation_id=self.job_id, alert_id=self.alert, verdict="inconclusive",
                     risque="unknown", confiance="low", resume="Test", faits=[], hypotheses=[],
                     limites=[], actions=[], preuves=[{"ref": "E1", "fait": "Test"}], mitre=[])
        runner = AsyncMock(return_value=dfir.encode(reply))
        await self.analyze_once(runner)
        original = self.job()
        self.assertEqual(original["state"], "done")
        for attempt in (1, 2):
            with self.db:
                self.db.execute("UPDATE investigations SET due=0")
            await self.publish_once(AsyncMock(side_effect=OSError("private diagnostic")))
            self.assertEqual(self.job()["publication_attempts"], attempt)
            self.assertEqual(self.job()["publication_failed"], attempt == 2)
            if attempt == 1:
                await self.actions.republish(interaction(), self.alert)
                self.assertEqual(self.job()["publication_attempts"], 1)
        message = await status(self.bot)
        self.assertIn("/republish", message)
        self.assertIn(self.alert, message)
        self.assertNotIn("private diagnostic", message)
        for override in (dict(user=SimpleNamespace(id=99)), dict(guild_id=None), dict(channel_id=5)):
            request = interaction(**override)
            await self.actions.republish(request, self.alert)
            self.assertTrue(request.response.send_message.await_args.kwargs["ephemeral"])
        with patch.dict(self.actions.settings, enabled=False):
            await self.actions.republish(interaction(), self.alert)
        await self.actions.slash_investigate(interaction(), self.alert)
        self.assertTrue(self.job()["publication_failed"])
        due = self.job()["due"]
        requests = [interaction(), interaction()]
        await asyncio.gather(*(self.actions.republish(i, self.alert) for i in requests))
        self.assertEqual(sum("remis en file" in i.response.send_message.await_args.args[0] for i in requests), 1)
        row = self.job()
        self.assertEqual((row["publication_attempts"], row["publication_failed"], row["due"]), (0, 0, due))
        for key in ("id", "state", "attempts", "completed_at", "result", "evidence"):
            self.assertEqual(row[key], original[key])
        self.assertIsNone(investigations.claim(self.db))
        with self.db:
            self.db.execute("UPDATE investigations SET due=0")
        await self.publish_once(AsyncMock())
        receipt = self.job()["published_at"]
        self.assertIsNotNone(receipt)
        await self.actions.republish(interaction(), self.alert)
        await self.actions.slash_investigate(interaction(), self.alert)
        self.assertEqual(self.job()["published_at"], receipt)
        self.assertIsNone(investigations.claim(self.db))
        self.assertNotIn("/republish", await status(self.bot))
        runner.assert_awaited_once()

    async def test_stale_send_cannot_mark_new_failure_published(self):
        await self.analyze_once(AsyncMock(side_effect=TimeoutError()))

        async def retry_while_sending(**kwargs):
            await self.actions.slash_investigate(interaction(), self.alert)
            await self.analyze_once(AsyncMock(side_effect=dfir.AnalysisError("service IA indisponible")))

        await self.publish_once(AsyncMock(side_effect=retry_while_sending))
        self.assertEqual(self.job()["failure"], "service IA indisponible")
        self.assertIsNone(self.job()["published_at"])

    async def test_automatic_retry_has_guidance_but_cannot_be_duplicated(self):
        with patch.dict(SETTINGS, analysis_attempts=2):
            await self.analyze_once(AsyncMock(side_effect=TimeoutError()))
        due = self.job()["due"]
        report = await status(self.bot)
        self.assertIn("reprise automatique", report)
        self.assertIn("délai d’investigation dépassé", report)
        self.assertNotIn("/investigate", report)
        await self.actions.slash_investigate(interaction(), self.alert)
        self.assertEqual(self.job()["due"], due)
        self.assertEqual(self.job()["attempts"], 1)

    async def test_many_gaps_keep_status_pages_private_and_bounded(self):
        with self.db:
            for index in range(20):
                source = f"Source {index}"
                monitoring.transition(self.store, source, "healthy", "test", monitoring.DEFAULTS)
                monitoring.gap(self.store, source, "hidden", monitoring.DEFAULTS)
        request = interaction()
        await self.actions.status(request)
        pages = [request.response.send_message.await_args, *request.followup.send.await_args_list]
        self.assertGreater(len(pages), 1)
        for page in pages:
            self.assertTrue(page.kwargs["ephemeral"])
            text = page.kwargs["embed"].description
            self.assertLessEqual(len(text.encode("utf-16-le")) // 2, 4096)
            self.assertNotIn("hidden", text)
        content = "\n".join(page.kwargs["embed"].description for page in pages)
        self.assertEqual(content.count("reprise non confirmée"), 20)
        self.assertEqual(content.count("heure inconnue"), 20)
        self.assertIn("Erreurs actives", content)


def audit_line(seconds):
    return f"type=EOE msg=audit({seconds}.000:1):\n".encode()


class GapTests(unittest.IsolatedAsyncioTestCase):
    async def test_rotated_journal_waits_for_committed_entry_and_hides_cursor(self):
        source = "Collecte SSH"
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.sqlite"
            with closing(Store(path)) as store:
                db = store.db
                with db:
                    monitoring.transition(store, source, "healthy", "test", monitoring.DEFAULTS)
                    observed(db, source, 100)
                    db.execute("INSERT INTO source_cursors VALUES (?, 'private-cursor', 100000000)", (source,))
                journal = Mock()
                journal.seek.return_value = (False, True)
                journal.invalidated.return_value = True
                with (patch("monitoring.Journal", return_value=journal),
                      patch("asyncio.sleep", side_effect=[None, asyncio.CancelledError]),
                      self.assertRaises(asyncio.CancelledError)):
                    await monitoring.follow_journal(store, source, b"fixture", Mock(), monitoring.DEFAULTS)
                self.assertEqual(journal.seek.call_count, 2)
                self.assertEqual(db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)
                item = store.pending("security")
                embed = json.dumps(make_embed(item, "").to_dict(), ensure_ascii=False)
                for text in (embed, item["raw"]):
                    self.assertIn(source, text)
                    self.assertNotIn("private-cursor", text)
                self.assertIn("<t:100:F>", embed)
                self.assertIn("pertes indéterminées", embed)
                with self.assertRaises(RuntimeError), db:
                    observed(db, source, 101)
                    raise RuntimeError("batch cancelled")
            with closing(Store(path)) as store, self.subTest("reopen"):
                async with Bot(IDS, store, SETTINGS) as bot:
                    text = await status(bot)
                    self.assertIn("reprise non confirmée", text)
                    self.assertNotIn("private-cursor", text)
                    with store.db, patch("persistence.time.time", return_value=250):
                        observed(store.db, source, 90)  # Replay can go backwards in event time.
                    with store.db:
                        observed(store.db, source, 300)
                        monitoring.gap(store, source, "private-cursor", monitoring.DEFAULTS)
                    text = await status(bot)
                    self.assertIn("dernière entrée avant rupture <t:100:f>", text)
                    self.assertIn("lecture reprise <t:250:f>", text)
                    self.assertEqual(store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)

    def test_truncation_and_missing_file_distinguish_recovery_paths(self):
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as root, closing(Store(":memory:")) as store:
                path = Path(root) / "audit.log"
                path.touch()
                audit_source.ingest(store, path, monitoring.DEFAULTS)
                path.write_bytes(audit_line(100))
                audit_source.ingest(store, path, monitoring.DEFAULTS)
                if missing:
                    path.rename(path.with_name("not-a-numbered-rotation"))
                path.write_bytes(b"")
                for _ in range(2):
                    audit_source.ingest(store, path, monitoring.DEFAULTS)
                row = store.db.execute("SELECT * FROM source_health").fetchone()
                self.assertIn("introuvable" if missing else "tronqué", gap_status(row))
                self.assertEqual(row["gap_before"], 100)
                self.assertIsNone(row["gap_resumed"])
                path.write_bytes(audit_line(105))
                audit_source.ingest(store, path, monitoring.DEFAULTS)
                self.assertIsNotNone(store.db.execute("SELECT gap_resumed FROM source_health").fetchone()[0])
                self.assertEqual(store.db.execute("SELECT count(*) FROM outbox").fetchone()[0], 1)

    def test_partial_rotated_line_uses_correct_boundary_within_batch(self):
        with tempfile.TemporaryDirectory() as root, closing(Store(":memory:")) as store:
            path = Path(root) / "audit.log"
            path.touch()
            audit_source.ingest(store, path, monitoring.DEFAULTS)
            path.write_bytes(audit_line(150) + b"partial")
            path.rename(path.with_suffix(".log.1"))
            path.touch()
            audit_source.ingest(store, path, monitoring.DEFAULTS)
            row = store.db.execute("SELECT * FROM source_health").fetchone()
            self.assertEqual(row["gap_before"], 150)
            self.assertIsNone(row["gap_resumed"])
            self.assertIn("incomplète", row["gap_reason"])
            path.write_bytes(audit_line(180) + b"x" * (audit_source.MAX_LINE + 1) + b"\n" + audit_line(190))
            audit_source.ingest(store, path, monitoring.DEFAULTS)
            row = store.db.execute("SELECT * FROM source_health").fetchone()
            self.assertEqual(row["gap_before"], 180)
            self.assertEqual(row["last_seen"], 190)
            self.assertIsNotNone(row["gap_resumed"])
            self.assertIn("trop longue", row["gap_reason"])

    def test_legacy_gap_stays_unknown_after_upgrade_and_new_read(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "test.sqlite"
            with closing(Store(path)) as store, store.db as db:
                monitoring.transition(store, "Collecte Falco", "healthy", "test", monitoring.DEFAULTS)
                db.execute("UPDATE source_health SET last_gap=150")
                for field in ("gap_before", "gap_reason", "gap_resumed"):
                    db.execute(f"ALTER TABLE source_health DROP COLUMN {field}")
            for _ in range(2):
                with closing(Store(path)) as store, store.db as db:
                    observed(db, "Collecte Falco", 200)
                    row = db.execute("SELECT * FROM source_health").fetchone()
                    self.assertEqual(row["last_gap"], 150)
                    self.assertIsNone(row["gap_resumed"])
                    self.assertIn("historique de reprise inconnu", gap_status(row))
