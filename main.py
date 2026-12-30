"""Collect Falco events and deliver the SQLite notification queue to Discord."""

import asyncio
import json
import logging
import os
import re
import signal
import time
import tomllib
import unicodedata
from contextlib import closing
from functools import partial
from datetime import datetime, timezone
from pathlib import Path

import discord

import audit_source
import dfir
import evidence
import investigations
import monitoring
from discord_actions import Actions, render
from journal import Journal, consume_batch
from notification_policy import PARIS, POLICY, details
from persistence import Store

LOG = logging.getLogger("agentic-cyber-defense")
CONFIG_PATH = Path("/etc/agentic-cyber-defense/config.toml")
STATE_PATH = Path("/var/lib/agentic-cyber-defense/events.sqlite3")
CHANNEL_KEYS = (
    "critical_alerts_channel_id", "security_alerts_channel_id",
    "investigations_channel_id", "assistant_channel_id",
)
SENSITIVE = re.compile(
    r"(?i)(?:bearer\s|-----BEGIN|://|[?&#]|(?:^|[^a-z0-9])"
    r"(?:pass(?:word|wd)?|pwd|token|secret|credential|(?:api|access|private)[._ -]?key|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)|\.ssh|\.aws|\.gnupg|\.env|\.netrc|\.npmrc|"
    r"shadow|htpasswd|pem|p12|pfx)(?:$|[^a-z0-9])|"
    r"(?:mfa\.)?[\w-]{20,}\.[\w-]{6,}\.[\w-]{20,}|[A-Za-z0-9_+=-]{32,})"
)


class StartupError(RuntimeError):
    pass


def load_config(path):
    try:
        with path.open("rb") as file:
            data = tomllib.load(file)
        ids = data["discord"]
        settings = data["service"]
        required_ids = ("application_id", "guild_id", "authorized_user_id", *CHANNEL_KEYS)
        if any(type(ids[key]) is not int or not 0 < ids[key] < 2**64 for key in required_ids):
            raise ValueError
        if len({ids[key] for key in CHANNEL_KEYS}) != len(CHANNEL_KEYS):
            raise ValueError
        for key in ("notice_window_seconds", "retention_days"):
            if type(settings[key]) is not int or not 0 < settings[key] <= 86_400:
                raise ValueError
        filter_hostinger = settings.get("filter_hostinger_telemetry", False)
        if type(filter_hostinger) is not bool:
            LOG.error("Option de filtrage Hostinger invalide, alertes Hostinger maintenues.")
        settings["filter_hostinger_telemetry"] = filter_hostinger is True
        try:
            settings["investigations"] = dfir.options(data.get("investigations", {}))
        except ValueError:
            LOG.error("Configuration d’investigation invalide, analyses IA désactivées.")
            settings["investigations"] = dfir.options({})
        settings["monitoring"] = monitoring.options(data.get("monitoring", {}))
        return ids, settings
    except (OSError, KeyError, ValueError, TypeError) as error:
        raise StartupError("Configuration TOML invalide ou inaccessible.") from error


def load_token():
    try:
        path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "discord_token"
        token = path.read_text(encoding="utf-8").strip()
    except (KeyError, OSError, UnicodeError) as error:
        raise StartupError("Credential systemd Discord inaccessible.") from error
    if not token:
        raise StartupError("Credential systemd Discord vide.")
    return token


def display_value(label, value, token):
    if not isinstance(value, str) and type(value) is not int:
        return None
    value = str(value).strip()
    if not value or value == "<NA>":
        return None
    if token and token in value:
        return "[masqué]"
    if label in {"UID", "Login UID"}:
        return value if re.fullmatch(r"-?[0-9]{1,10}", value) else None
    if label == "ID du conteneur" and re.fullmatch(r"[a-fA-F0-9]{12,64}", value):
        return value
    value = "".join(" " if unicodedata.category(char).startswith("C") else char for char in value).strip()
    if not value:
        return None
    if SENSITIVE.search(unicodedata.normalize("NFKC", value)):
        return "[masqué]"
    value = value.translate(str.maketrans({"@": "＠", "<": "‹", ">": "›"}))
    # 120 Unicode code points plus Markdown escaping fit under Discord's field limit.
    return discord.utils.escape_markdown(value[:120]) + ("…" if len(value) > 120 else "")


def make_embed(item, token):
    event = json.loads(item["raw"])
    priority = event["priority"]
    local_time = datetime.fromisoformat(event["time"]).astimezone(PARIS)
    raw_source = event.get("source")
    source = {"ssh": "SSH", "auditd": "Auditd", "systemd": "Supervision"}.get(raw_source) if isinstance(raw_source, str) else None
    title = f"Alerte {source}" if source else ("Test de notification" if item["cursor"] is None else "Alerte Falco")
    embed = discord.Embed(title=title, colour=POLICY[priority][1])
    embed.add_field(name="Priorité", value=priority)
    summary = item["summary"] if "summary" in item.keys() else None
    if summary:
        embed.title = "Bilan Netfilter · première alerte incluse"
        embed.add_field(name="Événements", value=str(summary["total"]))
        embed.add_field(name="Processus distincts", value=str(summary["processes"]))
        bounds = [datetime.fromisoformat(summary[k]).astimezone(PARIS).isoformat(sep=" ", timespec="milliseconds")
                  for k in ("start", "end")]
        embed.add_field(name="Période à Paris", value=" → ".join(bounds), inline=False)
        embed.add_field(name="Opérations", value=" · ".join(
            f"{action} × {count}" for action, count in item["operations"] if action in audit_source.NETFILTER_OPS
        ) or "Indéterminées", inline=False)
    else:
        embed.add_field(name="Date à Paris", value=local_time.isoformat(sep=" ", timespec="seconds"))
        if priority == "Notice" or item["event_count"] > 1:
            embed.add_field(name="Événements", value=str(item["event_count"]))
    attempts = event["output_fields"].get("event.count")
    if type(attempts) is int:
        embed.add_field(name="Tentatives SSH", value=str(attempts))
    if item["cursor"] is None and raw_source == "systemd" and event["output_fields"].get("monitor.state") == "gap":
        fields = event["output_fields"]
        previous = fields.get("monitor.previous")
        embed.add_field(name="Rupture", value=fields.get("monitor.reason", "cause inconnue"), inline=False)
        embed.add_field(name="Dernière entrée avant rupture",
                        value=f"<t:{int(previous)}:F>" if previous is not None else "heure inconnue", inline=False)
        embed.add_field(name="Reprise", value="À confirmer dans /status · pertes indéterminées.", inline=False)
    for label, field in details(event, item["journal_host"]).items():
        if summary and label == "Opération Auditd":
            continue
        if summary and label == "Table Netfilter":
            field = field.split(":")[0]
        value = display_value(label, field, token)
        if value:
            embed.add_field(name=label, value=value, inline=False)
    embed.set_footer(text=f"Identifiant · {item['id']}")
    return embed


async def collect_journal(store, settings, test_requested):
    monitors = settings.get("monitoring", monitoring.DEFAULTS)
    while True:
        try:
            await follow_falco(store, settings, test_requested, monitors)
        except OSError:
            if not monitors["health_enabled"]:
                raise
            with store.db:
                monitoring.transition(store, "Collecte Falco", "unavailable", "lecture journald indisponible", monitors)
            await asyncio.sleep(5)


async def follow_falco(store, settings, test_requested, monitors):
    previous_gap = None
    next_prune = 0
    notice_window = settings["notice_window_seconds"]

    def process(entry, cursor, _at):
        store.record_falco(cursor, entry.field(b"MESSAGE"), entry.field(b"_HOSTNAME"),
                           notice_window, settings["filter_hostinger_telemetry"])

    with closing(Journal()) as journal:
        cursor, since_us = store.checkpoint()
        available, lost = journal.seek(cursor, since_us)
        with store.db:
            monitoring.transition(store, "Collecte Falco", "healthy", "lecture journald disponible", monitors)
        while True:
            if lost and cursor != previous_gap:
                LOG.warning("JOURNAL_GAP Falco : curseur introuvable, reprise au prochain événement disponible.")
                if monitors["health_enabled"]:
                    with store.db:
                        monitoring.gap(store, "Collecte Falco", cursor, monitors)
                previous_gap = cursor
            # Only a new seek can establish another gap. Ordinary batches advance the cursor.
            lost = False
            if test_requested.is_set():
                raw = json.dumps({
                    "priority": "Warning", "rule": "Test de la liaison Discord", "source": "diagnostic-local",
                    "time": datetime.now(timezone.utc).isoformat(), "output_fields": {},
                })
                store.collect(None, raw, None, notice_window)
                test_requested.clear()
                LOG.info("Notification de test mise en file.")
            if time.monotonic() >= next_prune:
                store.prune(settings["retention_days"])
                next_prune = time.monotonic() + 3600
            if available:
                with store.db:
                    cursor, timestamp_us, available = consume_batch(journal, process)
                    store.advance_falco(cursor, timestamp_us / 1e6)
            await asyncio.sleep(0 if available else 0.5)
            if journal.invalidated():
                available, lost = journal.seek(cursor, since_us)
            elif not available:
                available = journal.next()


class Bot(discord.Client):
    def __init__(self, ids, store=None, settings=None):
        intents = discord.Intents.none()
        intents.guilds = True
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none(), max_ratelimit_timeout=60)
        self.ids = ids
        self.channels_valid = None
        self.actions = Actions(self, store.db, ids, settings) if store is not None else None

    async def setup_hook(self):
        if self.actions is not None:
            self.add_view(self.actions.view)

    def verified_channels(self, required=(0, 1, 2, 3)):
        if not self.is_ready():
            return ()
        guild = self.get_guild(self.ids["guild_id"])
        looked_up = tuple(guild.get_channel(self.ids[key]) for key in CHANNEL_KEYS) if guild else (None,) * 4
        channels = tuple(
            channel if isinstance(channel, discord.TextChannel) and channel.guild.id == self.ids["guild_id"] else None
            for channel in looked_up
        )
        valid = all(channels)
        if valid != self.channels_valid:
            if valid:
                LOG.info("Application, serveur et quatre salons Discord vérifiés.")
            else:
                LOG.error("Des salons Discord sont indisponibles ou extérieurs au serveur autorisé.")
            self.channels_valid = valid
        return channels if all(channels[index] is not None for index in required) else ()


async def gateway(store, ids, token, settings=None):
    delay = 2
    while True:
        retry_after = delay
        # A fresh client owns its HTTP session for each initial login attempt.
        async with Bot(ids, store, settings) as bot:
            try:
                await bot.login(token)
            except discord.LoginFailure as error:
                raise StartupError("Discord a refusé le credential du bot.") from error
            except Exception as error:
                if isinstance(error, discord.RateLimited):
                    retry_after = max(delay, error.retry_after)
                LOG.warning("Connexion initiale à Discord différée (%s).", type(error).__name__)
            else:
                if bot.application_id != ids["application_id"]:
                    raise StartupError("Le credential Discord ne correspond pas à l’application configurée.")
                async with asyncio.TaskGroup() as workers:
                    actions = bot.actions
                    view = actions.view if actions else None
                    tasks = [
                        workers.create_task(deliver(store, bot, "critical", 0, token, view, settings,
                                                    partial(bot.verified_channels, required=(0,)))),
                        workers.create_task(deliver(store, bot, "security", 1, token, view, settings,
                                                    partial(bot.verified_channels, required=(1,)))),
                    ]
                    if actions:
                        tasks.append(workers.create_task(actions.sync()))
                        tasks.append(workers.create_task(investigations.supervise_publication(
                            store.db, bot, partial(render, ids=ids), settings,
                        )))
                    try:
                        await bot.connect(reconnect=True)
                    finally:
                        for task in tasks:
                            task.cancel()
                raise StartupError("La connexion Discord Gateway s’est terminée.")
        await asyncio.sleep(retry_after)
        delay = min(300, delay * 2)


async def deliver(store, bot, route, channel_index, token, view=None, settings=None, channels_for_route=None):
    verified_channels = channels_for_route or bot.verified_channels
    while True:
        channels = verified_channels()
        item = store.pending(route) if channels else None
        if item is None:
            await asyncio.sleep(0.5)
            continue
        embed = make_embed(item, token)
        channel = channels[channel_index]
        try:
            message = await channel.send(
                embed=embed, nonce=item["id"][:25], allowed_mentions=discord.AllowedMentions.none(),
                **({"view": view} if view is not None else {}),
            )
        except Exception as error:
            status = error.status if isinstance(error, discord.HTTPException) else "–"
            LOG.warning("Envoi Discord différé (%s, HTTP %s, notification %s).",
                        type(error).__name__, status, item["id"])
            minimum_delay = error.retry_after if isinstance(error, discord.RateLimited) else 0
            store.retry(item, minimum_delay)
        else:
            store.delivered(item["id"], channel.id if view is not None else None,
                            message.id if view is not None else None, settings)
            LOG.info("Notification Discord envoyée (alerte %s, message %s).", item["id"], message.id)
        await asyncio.sleep(0)


async def run(ids, settings, token):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    test_requested = asyncio.Event()
    for sig, event in ((signal.SIGTERM, stop), (signal.SIGINT, stop), (signal.SIGUSR1, test_requested)):
        loop.add_signal_handler(sig, event.set)
    with closing(Store(STATE_PATH)) as store:
        options = settings["investigations"]
        tasks = {
            asyncio.create_task(stop.wait()),
            asyncio.create_task(collect_journal(store, settings, test_requested)),
            asyncio.create_task(gateway(store, ids, token, options)),
        }
        monitors = settings.get("monitoring", monitoring.DEFAULTS)
        with store.db:
            for name, enabled in (
                ("Collecte SSH", monitors["ssh_enabled"]),
                ("Collecte Auditd", monitors["audit_enabled"]),
                ("Collecte systemd", monitors["health_enabled"]),
                *((name, monitors["health_enabled"]) for name in monitoring.UNITS.values()),
            ):
                if not enabled:
                    monitoring.transition(store, name, "disabled", "contrôle désactivé", monitors)
        if monitors["ssh_enabled"]:
            tasks.add(asyncio.create_task(monitoring.follow_journal(
                store, "Collecte SSH", (b"_SYSTEMD_UNIT=ssh.service", b"_SYSTEMD_UNIT=sshd.service"),
                monitoring.collect_ssh, monitors,
            )))
        if monitors["health_enabled"]:
            tasks.add(asyncio.create_task(monitoring.follow_journal(
                store, "Collecte systemd", b"_PID=1", monitoring.collect_unit, monitors,
            )))
            tasks.add(asyncio.create_task(monitoring.check_units(store, monitors)))
        if monitors["audit_enabled"]:
            tasks.add(asyncio.create_task(audit_source.follow(store, monitors)))
        if options["enabled"]:
            collect = partial(evidence.collect, STATE_PATH, limit=options["context_bytes"])
            tasks.add(asyncio.create_task(investigations.supervise(store.db, collect, options)))
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("discord").setLevel(logging.CRITICAL + 1)
    try:
        ids, settings = load_config(CONFIG_PATH)
        asyncio.run(run(ids, settings, load_token()))
    except StartupError as error:
        LOG.error("%s", error)
        return 1
    except PermissionError:
        LOG.error("Accès refusé au journal système ou à l’état local.")
        return 1
    except Exception as error:
        LOG.error("Service interrompu (%s).", type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
