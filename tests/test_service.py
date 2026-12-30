import asyncio
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing, nullcontext, suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import discord

from journal import Journal
from main import (
    Bot, CHANNEL_KEYS, StartupError, Store, deliver, gateway, load_config, make_embed,
)
from notification_policy import HOSTINGER_CONTEXT, POLICY, parse_alert


def alert(priority="Warning", rule="Règle de test", timestamp="2026-03-29T01:03:00.123456789Z", **fields):
    return json.dumps({
        "time": timestamp, "priority": priority, "rule": rule, "source": "syscall", "hostname": "hote-test",
        "output": "Le message original reste dans SQLite", "output_fields": fields,
    })


class StoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "events.sqlite3"
        self.store = Store(self.path)
        self.addCleanup(lambda: self.store.close())
        self.assertIsNone(self.store.checkpoint()["cursor"])

    def test_parser_and_technical_messages(self):
        self.assertEqual(parse_alert(alert())["priority"], "Warning")
        for raw in (None, "not JSON", "[1]", "{}", '{"priority":"Warning","msg":"init"}',
                    alert("Other"), alert(timestamp="2026-03-29T01:00:00"), alert(timestamp="invalid")):
            with self.subTest(raw=raw):
                self.assertIsNone(parse_alert(raw))
        self.store.collect("cursor-init", "journal de démarrage", None, 30)
        self.assertEqual(self.store.checkpoint()["cursor"], "cursor-init")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_routes_duplicates_and_persistence(self):
        for priority in POLICY:
            self.store.collect(priority, alert(priority), None, 30)
        self.store.collect("Warning", alert("Warning"), None, 30)
        self.store.collect("Critical-distinct", alert("Critical"), None, 30)
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.store.checkpoint()["cursor"], "Critical-distinct")
        events = self.store.db.execute("SELECT cursor, raw FROM events").fetchall()
        self.assertEqual(len(events), 9)
        self.assertEqual(next(row["raw"] for row in events if row["cursor"] == "Critical"), alert("Critical"))
        routes = self.store.db.execute("SELECT cursor, route FROM events JOIN outbox USING (id)")
        self.assertEqual(dict(routes), {
            "Emergency": "critical", "Alert": "critical", "Critical": "critical", "Error": "security",
            "Warning": "security", "Notice": "security", "Critical-distinct": "critical",
        })

    def test_cursor_and_event_roll_back_together(self):
        self.store.collect("previous", None, None, 30)
        self.store.db.executescript("""
            CREATE TRIGGER reject_checkpoint BEFORE UPDATE ON checkpoint
            BEGIN SELECT RAISE(ABORT, 'test rejection'); END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.collect("next", alert(), None, 30)
        self.assertEqual(self.store.checkpoint()["cursor"], "previous")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertIsNone(self.store.pending("security"))

    def test_hostinger_requires_the_exact_enabled_profile(self):
        commands = {"proc.cmdline": "fixture binary", "proc.pcmdline": "fixture parent"}
        updated_commands = {key: f"{value} --top-memory 3" for key, value in commands.items()}
        hash_pairs = tuple(
            tuple(hashlib.sha256(variant[key].encode("ascii")).hexdigest() for key in ("proc.cmdline", "proc.pcmdline"))
            for variant in (commands, updated_commands)
        )
        fields = {
            **HOSTINGER_CONTEXT, **commands, "proc.exepath": "/dev/shm/hstgr.aB123z/f",
            "proc.pid": 80, "proc.ppid": 79, "proc.apid[2]": 78, "proc.apid[3]": 77,
        }
        raw = alert(rule="Execution from /dev/shm", **fields)
        updated_fields = fields | updated_commands
        updated_raw = alert(rule="Execution from /dev/shm", **updated_fields)
        with patch("notification_policy.HOSTINGER_COMMAND_HASH_PAIRS", hash_pairs):
            self.store.collect("disabled", raw, None, 30)
            self.store.collect("exact", raw, None, 30, filter_hostinger_telemetry=True)
            self.store.collect("exact", raw, None, 30)
            self.store.collect(None, raw, None, 30, filter_hostinger_telemetry=True)
            self.store.collect("updated", updated_raw, None, 30, filter_hostinger_telemetry=True)
            for key, command in commands.items():
                mixed = updated_fields | {key: command}
                self.store.collect(
                    f"mixed-{key}", alert(rule="Execution from /dev/shm", **mixed), None, 30,
                    filter_hostinger_telemetry=True,
                )
            for index, key in enumerate(fields):
                incomplete = fields.copy()
                del incomplete[key]
                mismatched = fields | {key: "different"}
                for kind, context in (("missing", incomplete), ("changed", mismatched)):
                    self.store.collect(
                        f"{kind}-{index}", alert(rule="Execution from /dev/shm", **context), None, 30,
                        filter_hostinger_telemetry=True,
                    )
            self.store.collect(
                "new-priority", alert("Critical", rule="Execution from /dev/shm", **fields), None, 30,
                filter_hostinger_telemetry=True,
            )
        db = self.store.db
        filtered = db.execute("SELECT cursor, raw FROM events WHERE hostinger_telemetry = 1 ORDER BY rowid")
        self.assertEqual([tuple(row) for row in filtered], [("exact", raw), ("updated", updated_raw)])
        self.assertEqual(self.store.checkpoint()["cursor"], "new-priority")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], len(fields) * 2 + 5)
        for key in commands:
            route = db.execute("SELECT route FROM events JOIN outbox USING (id) WHERE cursor = ?", (f"mixed-{key}",))
            self.assertEqual(route.fetchone()[0], "security")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0], 0)

    def test_hostinger_schema_preserves_old_alerts_and_notifications(self):
        raw = alert()
        self.store.collect("existing", raw, None, 30)
        with self.store.db:
            self.store.db.execute("ALTER TABLE events DROP COLUMN hostinger_telemetry")
        self.store.close()
        self.store = Store(self.path)
        saved = self.store.db.execute("SELECT raw, hostinger_telemetry FROM events").fetchone()
        self.assertEqual(tuple(saved), (raw, 0))
        self.assertEqual(self.store.checkpoint()["cursor"], "existing")
        self.assertEqual(self.store.pending("security")["cursor"], "existing")

    def test_notice_window_and_retention_of_each_group_member(self):
        with patch("main.time.time", return_value=100) as now:
            self.store.collect("one", alert("Notice"), None, 30)
            now.return_value = 110
            self.store.collect("two", alert("Notice"), None, 30)
            self.store.collect("other", alert("Notice", rule="Autre règle"), None, 30)
            self.store.collect("debug", alert("Debug"), None, 30)
            self.assertIsNone(self.store.pending("security"))
            now.return_value = 130
            self.store.collect("after", alert("Notice"), None, 30)
            item = self.store.pending("security")
            self.assertEqual((item["cursor"], item["event_count"]), ("one", 2))
            now.return_value = 90_000
            self.store.prune(1)
            self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 4)
            self.store.delivered(item["id"])
            self.store.prune(1)
            self.assertEqual([row[0] for row in self.store.db.execute("SELECT cursor FROM events ORDER BY cursor")],
                             ["after", "other"])

    def test_embed_uses_allowlist_masks_paths_and_neutralizes_mentions(self):
        fake_token = "une-valeur-confidentielle"
        raw = alert("Critical", rule="Règle @everyone <@123> " + "🚨" * 300, **{
            "user.name": "@here", "user.uid": 0, "user.loginuid": -1, "proc.name": fake_token,
            "proc.exepath": "/usr/bin/python3", "fd.name": "/home/test/.ssh/id_ed25519",
            "container.id": "abc012" * 10, "proc.env": "VAR=valeur-cachee", "proc.args": "ARG_A_EXCLURE",
        })
        self.store.collect("cursor", raw, None, 30)
        item = self.store.pending("critical")
        embed = make_embed(item, fake_token).to_dict()
        fields = {field["name"]: field["value"] for field in embed["fields"]}
        self.assertEqual(fields["Date à Paris"], "2026-03-29 03:03:00+02:00")
        self.assertEqual(fields["UID"], "0")
        self.assertEqual(fields["Login UID"], "-1")
        self.assertEqual(fields["Exécutable"], "/usr/bin/python3")
        self.assertEqual(fields["Fichier"], "[masqué]")
        self.assertEqual(fields["Processus"], "[masqué]")
        self.assertEqual(fields["Utilisateur effectif"], "＠here")
        self.assertIn(item["id"], embed["footer"]["text"])
        for excluded in ("@everyone", "<@123>", "valeur-cachee", "ARG_A_EXCLURE", "message original", fake_token):
            self.assertNotIn(excluded, str(embed))
        def size(value):
            return len(value.encode("utf-16-le")) // 2

        self.assertLessEqual(max(map(size, fields.values())), 1024)
        self.assertLessEqual(sum(map(size, fields.keys())) + sum(map(size, fields.values())) +
                             size(embed["title"]) + size(embed["footer"]["text"]), 6000)


class DiscordTests(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_discord_retries_after_restart_without_changing_nonce(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.sqlite3"
            for attempt in range(2):
                with closing(Store(path)) as store, patch("main.time.time", return_value=100 * (attempt + 1)):
                    if attempt == 0:
                        store.checkpoint()
                        store.collect("c1", alert(), None, 30)
                    called = asyncio.Event()

                    async def send(**_):
                        called.set()
                        if attempt == 0:
                            raise discord.RateLimited(25)
                        return SimpleNamespace(id=123)

                    channel = SimpleNamespace(send=AsyncMock(side_effect=send))
                    bot = SimpleNamespace(verified_channels=lambda: (None, channel))
                    worker = asyncio.create_task(deliver(store, bot, "security", 1, ""))
                    try:
                        with self.assertLogs("agentic-cyber-defense", "WARNING") if attempt == 0 else nullcontext():
                            await asyncio.wait_for(called.wait(), timeout=1)
                    finally:
                        worker.cancel()
                        with suppress(asyncio.CancelledError):
                            await worker
                    payload = channel.send.call_args.kwargs
                    self.assertEqual(payload["allowed_mentions"].to_dict(), {"parse": []})
                    if attempt == 0:
                        nonce = payload["nonce"]
                        saved = store.db.execute("SELECT attempts, next_attempt FROM outbox").fetchone()
                        self.assertEqual(tuple(saved), (1, 125))
                    else:
                        self.assertEqual(payload["nonce"], nonce)
                        self.assertIsNone(store.pending("security"))

    async def test_gateway_rejects_mismatched_application_id(self):
        bot = AsyncMock(spec=Bot)
        bot.__aenter__.return_value = bot
        bot.application_id = 55
        with patch("main.Bot", return_value=bot), self.assertRaises(StartupError):
            await gateway(None, {"application_id": 44}, "test")
        bot.connect.assert_not_awaited()

    async def test_failed_login_closes_client_before_retrying(self):
        first, second = (AsyncMock(spec=Bot) for _ in range(2))
        first.__aenter__.return_value = first
        second.__aenter__.return_value = second
        first.login.side_effect = OSError("temporary failure")
        second.login.side_effect = discord.LoginFailure("invalid test token")

        async def verify_closed(seconds):
            self.assertEqual(seconds, 2)
            first.__aexit__.assert_awaited_once()

        with patch("main.Bot", side_effect=[first, second]), patch("main.asyncio.sleep", side_effect=verify_closed):
            with self.assertLogs("agentic-cyber-defense", "WARNING"), self.assertRaises(StartupError):
                await gateway(None, {}, "test")
        second.__aexit__.assert_awaited_once()

    async def test_all_channels_must_belong_to_configured_guild(self):
        ids = {key: number for number, key in enumerate(CHANNEL_KEYS, 1)} | {"guild_id": 55}
        bot = Bot(ids)
        self.assertEqual(bot.intents, discord.Intents(guilds=True))
        channels = {channel_id: Mock(spec=discord.TextChannel) for channel_id in range(1, 5)}
        for channel in channels.values():
            channel.guild = SimpleNamespace(id=55)
        with patch.object(bot, "is_ready", return_value=True), patch.object(bot, "get_guild") as guild:
            guild.return_value.get_channel.side_effect = channels.get
            self.assertEqual(bot.verified_channels(), tuple(channels.values()))
            channels[4].guild.id = 99
            with self.assertLogs("agentic-cyber-defense", "ERROR"):
                self.assertEqual(bot.verified_channels(), ())


JOURNAL_IMPORTER = (os.environ.get("SYSTEMD_JOURNAL_REMOTE") or shutil.which("systemd-journal-remote")
                    or "/usr/lib/systemd/systemd-journal-remote")


@unittest.skipUnless(os.access(JOURNAL_IMPORTER, os.X_OK), "systemd-journal-remote indisponible (tests de journal natif)")
class NativeJournalTests(unittest.TestCase):
    def write_segment(self, file, rows):
        data = ""
        for second, unit in rows:
            data += (
                f"__REALTIME_TIMESTAMP={1_700_000_000_000_000 + second * 1_000_000}\n"
                f"__MONOTONIC_TIMESTAMP={second * 1_000_000}\n"
                "_BOOT_ID=00000000000000000000000000000001\n_MACHINE_ID=00000000000000000000000000000002\n"
                f"_SYSTEMD_UNIT={unit}.service\n_HOSTNAME=integration-test\nMESSAGE={alert(rule=f'event-{second}')}\n\n"
            )
        subprocess.run([JOURNAL_IMPORTER, f"--output={file}", "-"], input=data, text=True, capture_output=True, check=True)

    def test_start_cutoff_native_resume_and_gap(self):
        with tempfile.TemporaryDirectory() as temporary, closing(Store(Path(temporary) / "test.db")) as store:
            directory = Path(temporary)
            first = directory / "one.journal"
            self.write_segment(first, [(1, "falco-modern-bpf"), (2, "unrelated"), (3, "falco-modern-bpf")])
            with patch("main.time.time_ns", return_value=1_700_000_002_000_000_000):
                initial_cursor, since = store.checkpoint()
            with closing(Journal(directory)) as journal:
                self.assertEqual(journal.seek(initial_cursor, since), (True, False))
                raw = journal.field(b"MESSAGE")
                self.assertEqual(parse_alert(raw)["rule"], "event-3")
                cursor = journal.cursor()
                store.collect(cursor, raw, journal.field(b"_HOSTNAME"), 30)
                self.assertFalse(journal.next())
            next_file = directory / "two.journal"
            self.write_segment(next_file, [(4, "unrelated"), (5, "falco-modern-bpf")])
            with closing(Journal(directory)) as journal:
                self.assertEqual(journal.seek(store.checkpoint()["cursor"], since), (True, False))
                self.assertEqual(parse_alert(journal.field(b"MESSAGE"))["rule"], "event-5")
            first.unlink()
            with closing(Journal(directory)) as journal:
                self.assertEqual(journal.seek(store.checkpoint()["cursor"], since), (True, True))
                self.assertEqual(parse_alert(journal.field(b"MESSAGE"))["rule"], "event-5")


class ConfigurationTests(unittest.TestCase):
    def test_template_requires_real_ids(self):
        with self.assertRaisesRegex(StartupError, "TOML"):
            load_config(Path(__file__).resolve().parents[1] / "config.example.toml")
