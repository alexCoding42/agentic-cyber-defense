"""Regression tests for the deployed Mission 06 workflows, using synthetic data."""

import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import codex_worker
import dfir
import evidence
import investigations
from main import Bot, Store


INVESTIGATION_ID = "a" * 32
ALERT_ID = "b" * 64
SETTINGS = dfir.options({"enabled": True, "automatic_per_hour": 1})
DISCORD_IDS = {
    "guild_id": 1,
    "authorized_user_id": 2,
    "application_id": 3,
    "assistant_channel_id": 4,
    "critical_alerts_channel_id": 5,
    "security_alerts_channel_id": 6,
    "investigations_channel_id": 7,
}


def sample_result():
    return {
        "investigation_id": INVESTIGATION_ID,
        "alert_id": ALERT_ID,
        "verdict": "inconclusive",
        "risque": "unknown",
        "confiance": "low",
        "resume": "Synthetic probe.",
        "faits": [],
        "hypotheses": [],
        "limites": [],
        "actions": [],
        "preuves": [{"ref": "E1", "fait": "Synthetic event observed."}],
        "mitre": [],
    }


def seed_alert(store, cursor, priority="Critical"):
    store.collect(cursor, json.dumps({
        "time": "2000-01-01T00:00:00Z",
        "priority": priority,
        "rule": "Synthetic review",
        "output": "Raw fixture text",
        "output_fields": {"proc.pid": 101, "fd.name": "/home/demo/private-file"},
    }), "example.invalid", 30)
    return store.db.execute("SELECT id FROM events WHERE cursor IS ?", (cursor,)).fetchone()[0]


class AnalysisSchemaTests(unittest.TestCase):
    def validate(self, result):
        return dfir.validate(dfir.encode(result), INVESTIGATION_ID, ALERT_ID, {"E1"})

    def test_accepts_matching_ids_and_supplied_evidence_reference(self):
        result = sample_result()
        self.assertEqual(self.validate(result), result)

    def test_rejects_mismatched_correlation_ids(self):
        for key in ("investigation_id", "alert_id"):
            result = sample_result()
            result[key] = "c" * len(result[key])
            with self.subTest(key=key), self.assertRaises(dfir.AnalysisError):
                self.validate(result)

    def test_rejects_unprovided_evidence_invalid_techniques_and_extra_fields(self):
        for update in (
            {"preuves": [{"ref": "E9", "fait": "Unavailable."}]},
            {"mitre": [{"id": "T12", "justification": "Malformed technique."}]},
            {"unexpected": True},
        ):
            with self.subTest(update=update), self.assertRaises(dfir.AnalysisError):
                self.validate(sample_result() | update)

    def test_rejects_duplicate_nested_protocol_keys(self):
        with self.assertRaises(ValueError):
            dfir.decode(b'{"context":{"alert":"first","alert":"second"}}')


class EvidenceTests(unittest.TestCase):
    def test_pseudonymizes_paths_consistently_without_exporting_local_references(self):
        context = evidence.Context(INVESTIGATION_ID, ALERT_ID, 0, 2048)
        path = "/home/demo/private-file"
        for index in range(2):
            self.assertTrue(context.append(
                "Falco", index, "Synthetic probe", {"exe": path, "path": path, "pid": 42},
                {"cursor": "local-journal-cursor"},
            ))
        raw, local = context.finish([])
        first, second = dfir.decode(raw)["events"]
        self.assertEqual(first["exe"], first["path"])
        self.assertEqual(first["path"], second["path"])
        self.assertEqual(first["path_zone"], "/home")
        self.assertEqual(first["pid"], 42)
        self.assertNotIn(path.encode(), raw)
        self.assertNotIn(b"local-journal-cursor", raw)
        self.assertEqual(set(local["references"]), {"E1", "E2"})

    def test_context_limit_keeps_references_in_sync(self):
        context = evidence.Context(INVESTIGATION_ID, ALERT_ID, 0, 1024)
        self.assertTrue(context.append("Falco", 0, "Synthetic probe", {}, {}))
        self.assertFalse(context.append("Falco", 0, "x" * 2000, {}, {"cursor": "omitted"}))
        raw, local = context.finish(["Brief note.", "x" * 2000, "Brief note."])
        self.assertLessEqual(len(raw), 1024)
        self.assertEqual([event["ref"] for event in dfir.decode(raw)["events"]], ["E1"])
        self.assertEqual(set(local["references"]), {"E1"})
        self.assertEqual(dfir.decode(raw)["limites"], ["Brief note."])

    def test_synthetic_alert_is_labeled_and_raw_output_stays_local(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.sqlite3"
            with closing(Store(path)) as store:
                alert_id = seed_alert(store, None)
                raw, local = evidence.collect(
                    path, INVESTIGATION_ID, alert_id, 4096,
                    rows=lambda *args: (), snapshot=lambda *args: None,
                )
            first = dfir.decode(raw)["events"][0]
            self.assertEqual(first["source"], "diagnostic synthétique")
            self.assertEqual(local["references"]["E1"]["alert_id"], alert_id)
            self.assertNotIn(b"Raw fixture text", raw)
            self.assertNotIn(b"private-file", raw)


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.db = self.store.db
        self.first = seed_alert(self.store, "fixture-first")
        self.second = seed_alert(self.store, "fixture-second")

    def test_repeated_requests_share_one_investigation(self):
        first = investigations.enqueue(self.db, self.first, SETTINGS)
        second = investigations.enqueue(self.db, self.first, SETTINGS)
        self.assertEqual(first, second)
        self.assertEqual(self.db.execute("SELECT count(*) FROM investigations").fetchone()[0], 1)

    def test_hourly_limit_applies_to_automatic_requests_only(self):
        self.assertEqual(investigations.enqueue(
            self.db, self.first, SETTINGS, automatic=True, now=4000,
        )[1], "queued")
        skipped_id, state = investigations.enqueue(
            self.db, self.second, SETTINGS, automatic=True, now=4001,
        )
        self.assertEqual(state, "skipped")
        self.assertEqual(
            investigations.enqueue(self.db, self.second, SETTINGS, now=4002), (skipped_id, "queued"),
        )
        row = self.db.execute("SELECT attempts, failure FROM investigations WHERE id=?", (skipped_id,)).fetchone()
        self.assertEqual(tuple(row), (0, None))

    def test_recovery_requeues_with_attempts_left_and_fails_exhausted_jobs(self):
        first_id, _ = investigations.enqueue(self.db, self.first, SETTINGS, now=1)
        second_id, _ = investigations.enqueue(self.db, self.second, SETTINGS, now=2)
        self.assertEqual(investigations.claim(self.db)["id"], first_id)
        self.assertEqual(investigations.claim(self.db)["id"], second_id)
        self.db.execute("UPDATE investigations SET attempts=2 WHERE id=?", (second_id,))
        investigations.recover(self.db, SETTINGS)
        self.assertEqual(dict(self.db.execute("SELECT id, state FROM investigations")), {
            first_id: "queued", second_id: "failed",
        })

    def test_automatic_investigation_follows_successful_critical_delivery_only(self):
        warning = seed_alert(self.store, "fixture-warning", priority="Warning")
        self.assertEqual(self.db.execute("SELECT count(*) FROM investigations").fetchone()[0], 0)
        self.store.delivered(warning, channel_id=6, message_id=10, settings=SETTINGS)
        self.store.delivered(self.first, channel_id=5, message_id=11, settings=SETTINGS)
        self.store.delivered(self.second, channel_id=5, message_id=12, settings=dfir.options({}))
        self.assertEqual(
            [tuple(row) for row in self.db.execute("SELECT alert_id, state FROM investigations")],
            [(self.first, "queued")],
        )
        self.assertEqual(self.db.execute("SELECT count(*) FROM notification_messages").fetchone()[0], 3)


class WorkerTests(unittest.TestCase):
    def test_rejects_invalid_timeout_and_oversized_context_before_probing(self):
        for timeout, context in (
            (True, {}),
            (dfir.MAX_TIMEOUT + 1, {}),
            (1, {"padding": "x" * dfir.MAX_CONTEXT}),
        ):
            with self.subTest(timeout=timeout), patch.object(codex_worker, "restricted") as restricted:
                reply = codex_worker.handle(dfir.encode({"timeout": timeout, "context": context}))
                self.assertEqual(reply, {"error": "protocol"})
                restricted.assert_not_called()

    def test_fails_closed_when_confinement_check_fails(self):
        with patch.object(codex_worker, "restricted", return_value=False), \
             patch.object(codex_worker, "launch") as launch:
            reply = codex_worker.handle(dfir.encode({"timeout": 1, "context": {"preflight": True}}))
        self.assertEqual(reply, {"error": "sandbox"})
        launch.assert_not_called()

    def test_auth_cache_requires_private_regular_file_owned_by_worker(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            auth = state / "auth.json"
            target = state / "synthetic"
            target.write_bytes(b"synthetic fixture")
            target.chmod(0o600)
            auth.symlink_to(target)
            self.assertFalse(codex_worker.auth_cache_available(state))
            auth.unlink()
            target.rename(auth)
            auth.chmod(0o640)
            self.assertFalse(codex_worker.auth_cache_available(state))
            auth.chmod(0o600)
            self.assertTrue(codex_worker.auth_cache_available(state))


class InteractionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.bot = Bot(DISCORD_IDS, self.store, SETTINGS)
        self.addAsyncCleanup(self.bot.close)

    def interaction(self, **overrides):
        return SimpleNamespace(**({
            "guild_id": DISCORD_IDS["guild_id"],
            "channel_id": DISCORD_IDS["assistant_channel_id"],
            "user": SimpleNamespace(id=DISCORD_IDS["authorized_user_id"]),
            "response": AsyncMock(),
            "message": None,
        } | overrides))

    async def test_slash_commands_require_the_operator_guild_and_assistant_channel(self):
        for override in (
            {"user": SimpleNamespace(id=99)},
            {"guild_id": None},
            {"channel_id": DISCORD_IDS["critical_alerts_channel_id"]},
        ):
            with self.subTest(override=override):
                interaction = self.interaction(**override)
                self.assertFalse(await self.bot.actions.authorize(interaction))
                self.assertTrue(interaction.response.send_message.await_args.kwargs["ephemeral"])
        permitted = self.interaction()
        self.assertTrue(await self.bot.actions.authorize(permitted))
        permitted.response.send_message.assert_not_awaited()

    async def test_hostinger_is_reported_separately_and_can_be_investigated_manually(self):
        seed_alert(self.store, "ordinary-warning", priority="Warning")
        alert_id = seed_alert(self.store, "hostinger-warning", priority="Warning")
        interaction = self.interaction(followup=AsyncMock())
        with self.store.db:
            self.store.db.execute("UPDATE events SET hostinger_telemetry = 1 WHERE id = ?", (alert_id,))

        await self.bot.actions.report(interaction, SimpleNamespace(value="1h"))
        report = interaction.response.send_message.await_args.args[0]
        self.assertIn("Warning · 1", report)
        self.assertIn("Télémétrie Hostinger filtrée · 1", report)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0], 0)

        await self.bot.actions.slash_investigate(interaction, alert_id)
        interaction.followup.send.assert_awaited_once()
        job = self.store.db.execute("SELECT alert_id, auto_at FROM investigations").fetchone()
        self.assertEqual(tuple(job), (alert_id, None))

    async def test_alert_buttons_require_a_tracked_notification_from_the_bot(self):
        alert_id = seed_alert(self.store, "fixture-message")
        channel_id = DISCORD_IDS["critical_alerts_channel_id"]
        self.store.delivered(alert_id, channel_id=channel_id, message_id=31)
        with patch.object(Bot, "user", new_callable=Mock) as bot_user:
            bot_user.id = 50
            for message_id, author_id, expected in ((31, 50, True), (32, 50, False), (31, 51, False)):
                with self.subTest(message_id=message_id, author_id=author_id):
                    message = SimpleNamespace(id=message_id, author=SimpleNamespace(id=author_id))
                    interaction = self.interaction(channel_id=channel_id, message=message)
                    self.assertEqual(
                        await self.bot.actions.authorize(interaction, button=True), expected,
                    )
