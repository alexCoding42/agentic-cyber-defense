"""Private guild commands, persistent alert controls and French investigation embeds."""

import asyncio
import json
import logging
import time
import unicodedata
from collections import Counter

import discord
from discord import app_commands

from audit_source import BATCH_SIZE, QUIET_SECONDS
from dfir import ID
from notification_policy import REPORTABLE_SQL
from persistence import enqueue

LOG = logging.getLogger("agentic-cyber-defense")
HEALTH_STATES = {
    "healthy": "disponible", "unhealthy": "dégradé", "stopped": "arrêté", "failed": "en échec",
    "unavailable": "inaccessible", "unknown": "inconnu", "disabled": "désactivé",
}
REPORT_SOURCES = {"ssh": "SSH", "auditd": "Auditd", "systemd": "Supervision",
                  "diagnostic-local": "Diagnostic", "falco": "Falco"}
PERIODS = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
STATES = {"queued": "en file", "running": "en cours", "done": "terminée",
          "failed": "en échec", "skipped": "écartée par le plafond automatique"}
RISK_LABELS = {"critical": "critique", "high": "élevé", "medium": "moyen",
               "low": "faible", "unknown": "inconnu"}
CONFIDENCE_LABELS = {"low": "faible", "medium": "moyenne", "high": "élevée"}
VERDICT_LABELS = {"malicious": "malveillant", "suspicious": "suspect",
                  "likely_benign": "probablement légitime", "inconclusive": "indéterminé"}
LABELS = {"faits": "Faits observés", "hypotheses": "Hypothèses", "limites": "Limites",
          "actions": "Actions recommandées"}
PLAIN = str.maketrans('@<>[]()`*_~|#:\\', '＠‹›［］（）＇∗＿～｜＃：＼')


def plain(value):
    return "".join(" " if unicodedata.category(char).startswith("C") else char for char in value).translate(PLAIN)


def render(job, ids):
    evidence = json.loads(job["evidence"]) if job["evidence"] else {}
    message_id, channel_id = job["message_id"], job["channel_id"]
    if not message_id and evidence.get("legacy_message_id"):
        message_id = evidence["legacy_message_id"]
        channel_id = ids[f"{evidence['legacy_route']}_alerts_channel_id"]
    lines = [f"Alerte `{job['alert_id']}`"]
    if job["synthetic"]:
        lines.append("Diagnostic synthétique.")
    if channel_id and message_id:
        url = f"https://discord.com/channels/{ids['guild_id']}/{channel_id}/{message_id}"
        lines.append(f"[Notification d’origine]({url})")
    else:
        lines.append("Lien de la notification d’origine indisponible.")
    if job["state"] == "failed":
        lines.append(f"Analyse indisponible · {plain(job['failure'])}.")
    else:
        result = json.loads(job["result"])
        lines.extend((
            f"**Verdict** · {VERDICT_LABELS[result['verdict']]}",
            f"**Risque** · {RISK_LABELS[result['risque']]}",
            f"**Confiance** · {CONFIDENCE_LABELS[result['confiance']]}",
            f"**Résumé** · {plain(result['resume'])}",
        ))
        for key in ("faits", "preuves", "hypotheses", "limites", "actions", "mitre"):
            entries = result[key]
            if key == "preuves":
                label = "Éléments de preuve"
                entries = [f"{item['ref']} · {plain(item['fait'])}" for item in entries]
            elif key == "mitre":
                label = "Techniques MITRE ATT&CK"
                entries = [f"{item['id']} · {plain(item['justification'])}" for item in entries]
            else:
                label = LABELS[key]
                entries = [plain(item) for item in entries]
            lines.append(f"**{label}**")
            lines.extend(f"• {entry}" for entry in entries or ("Aucun élément renseigné.",))
        limits = evidence.get("limites", [])
        if limits:
            lines.append("**Limites de la collecte**")
            lines.extend(f"• {plain(limit)}" for limit in limits)
    embed = discord.Embed(title="Investigation de sécurité", description="\n".join(lines))
    if len(embed.description.encode("utf-16-le")) // 2 > 4096:
        # Keep validated result sections intact. The collector's diagnostics have their own field limit.
        split = lines.index("**Limites de la collecte**")
        embed.description = "\n".join(lines[:split])
        embed.add_field(name="Limites de la collecte", value="\n".join(lines[split + 1:]), inline=False)
    embed.set_footer(text=f"Investigation · {job['id']}")
    return embed


class AlertControls(discord.ui.View):
    def __init__(self, actions):
        super().__init__(timeout=None)
        self.actions = actions

    async def interaction_check(self, interaction):
        return await self.actions.authorize(interaction, button=True)

    @discord.ui.button(label="Investigate", style=discord.ButtonStyle.primary, custom_id="acd:investigate:v1")
    async def investigate(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self.actions.investigate(interaction, self.actions.message_alert(interaction))

    @discord.ui.button(label="Acknowledge", style=discord.ButtonStyle.secondary, custom_id="acd:acknowledge:v1")
    async def acknowledge(self, interaction: discord.Interaction, button: discord.ui.Button):
        db = self.actions.db
        with db:
            changed = db.execute("""
                UPDATE notification_messages SET acknowledged_at = ? WHERE alert_id = ? AND acknowledged_at IS NULL
            """, (time.time(), self.actions.message_alert(interaction))).rowcount
        message = "Alerte acquittée." if changed else "Alerte déjà acquittée."
        await interaction.response.send_message(message, ephemeral=True)


def queue_status(db, now):
    pending, due = db.execute("SELECT count(*), min(due) FROM outbox").fetchone()
    lines = [f"Notifications en attente · {pending}"]
    if due is not None:
        lines.append(f"Retard Discord maximal · {max(0, int(now - due))} s")
    last = db.execute("SELECT delay FROM last_delivery ORDER BY delivered_at DESC LIMIT 1").fetchone()
    if last:
        lines.append(f"Dernière livraison après échéance · {last[0]:.1f} s")
    records, groups, oldest = db.execute("""
        SELECT count(*), count(DISTINCT native_id), min(seen_at) FROM audit_records
    """).fetchone()
    age = max(0, int(now - oldest)) if oldest is not None else 0
    lines.append(f"Auditd en attente · {groups} événements, {records} lignes · plus ancienne {age} s")
    # Two full batches past two quiet periods indicate pressure, not an outage.
    if records >= 2 * BATCH_SIZE and age >= 2 * QUIET_SECONDS:
        lines.append("Auditd · saturation possible")
    return lines


class Actions:
    def __init__(self, bot, db, ids, settings):
        self.bot = bot
        self.db = db
        self.ids = ids
        self.settings = settings
        self.guild = discord.Object(id=ids["guild_id"])
        self.view = AlertControls(self)
        self.tree = app_commands.CommandTree(bot)
        self.tree.add_command(app_commands.Command(name="status", description="État du service et des analyses",
                                                    callback=self.status), guild=self.guild)
        self.tree.add_command(app_commands.Command(name="investigate", description="Analyser une alerte stockée",
                                                    callback=self.slash_investigate), guild=self.guild)
        self.tree.add_command(app_commands.Command(name="report", description="Bilan des alertes d’une période",
                                                    callback=self.report), guild=self.guild)
        self.tree.on_error = self.command_error

    async def sync(self):
        for delay in (2, 10, 30):
            try:
                await self.tree.sync(guild=self.guild)
                return
            except Exception as error:
                LOG.warning("Enregistrement des commandes Discord différé (%s).", type(error).__name__)
                await asyncio.sleep(max(delay, error.retry_after if isinstance(error, discord.RateLimited) else 0))
        LOG.error("Commandes du serveur Discord indisponibles pour cette session.")

    def message_alert(self, interaction):
        message = interaction.message
        if message is None or self.bot.user is None or message.author.id != self.bot.user.id:
            return None
        row = self.db.execute("""
            SELECT alert_id FROM notification_messages WHERE channel_id = ? AND message_id = ?
        """, (str(interaction.channel_id), str(message.id))).fetchone()
        return row[0] if row else None

    async def authorize(self, interaction, *, button=False):
        channels = {self.ids["assistant_channel_id"]}
        if button:
            channels = {self.ids[key] for key in ("critical_alerts_channel_id", "security_alerts_channel_id")}
        allowed = (
            interaction.guild_id == self.ids["guild_id"]
            and interaction.user.id == self.ids["authorized_user_id"]
            and interaction.channel_id in channels
            and (not button or self.message_alert(interaction) is not None)
        )
        if not allowed:
            await interaction.response.send_message("Interaction non autorisée.", ephemeral=True)
        return allowed

    async def slash_investigate(self, interaction: discord.Interaction, alerte: str):
        if await self.authorize(interaction):
            await self.investigate(interaction, alerte.strip().lower())

    async def investigate(self, interaction, alert_id):
        if not self.settings["enabled"]:
            await interaction.response.send_message("Investigation IA désactivée.", ephemeral=True)
            return
        if not alert_id or not ID.fullmatch(alert_id) or not self.db.execute(
            "SELECT 1 FROM events WHERE id = ?", (alert_id,)
        ).fetchone():
            await interaction.response.send_message("Identifiant d’alerte inconnu.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        # Recheck after the network round trip in case retention pruned the alert.
        with self.db:
            exists = self.db.execute("SELECT 1 FROM events WHERE id = ?", (alert_id,)).fetchone()
            job = enqueue(self.db, alert_id, self.settings) if exists else None
        message = f"Investigation `{job[0]}` · {STATES[job[1]]}." if job else "Alerte expirée."
        await interaction.followup.send(message, ephemeral=True)

    async def status(self, interaction: discord.Interaction):
        if not await self.authorize(interaction):
            return
        lines = queue_status(self.db, time.time())
        counts = dict(self.db.execute("SELECT state, count(*) FROM investigations GROUP BY state"))
        failures = self.db.execute(
            "SELECT count(*) FROM investigations WHERE publication_failed = 1"
        ).fetchone()[0]
        last = self.db.execute("""
            SELECT duration, state FROM investigations WHERE duration IS NOT NULL AND state IN ('done','failed')
            ORDER BY rowid DESC LIMIT 1
        """).fetchone()
        lines.append(f"Investigations IA · {'activées' if self.settings['enabled'] else 'désactivées'}")
        lines.extend(f"{label.capitalize()} · {counts.get(state, 0)}" for state, label in STATES.items())
        lines.append(f"Publications en échec · {failures}")
        if last:
            lines.append(f"Dernière analyse (historique) · {STATES[last['state']]} en {last['duration']:.1f} s")
        state = self.db.execute("""
            SELECT component,state,last_gap,last_seen,last_lag FROM source_health ORDER BY component
        """).fetchall()
        active = []
        for component, status, last_gap, last_seen, lag in state:
            outcome = f"{component} · {HEALTH_STATES[status]}"
            if last_seen and status != "disabled":
                outcome += f" · dernière entrée <t:{int(last_seen)}:R>"
            if lag is not None and status != "disabled":
                outcome += f" · délai à la lecture {lag:.1f} s"
            lines.append(outcome)
            if last_gap:
                lines.append(f"Dernière rupture · {component} · <t:{int(last_gap)}:R>")
            if status in ("unavailable", "unhealthy", "stopped", "failed"):
                active.append(component)
        last_alert = self.db.execute(f"""
            SELECT raw ->> '$.rule',collected_at FROM events WHERE {REPORTABLE_SQL}
            ORDER BY collected_at DESC LIMIT 1
        """).fetchone()
        if last_alert:
            lines.append(f"Dernière alerte · {plain(str(last_alert[0])[:100])} · <t:{int(last_alert[1])}:R>")
        retries = self.db.execute("SELECT count(*) FROM outbox WHERE attempts > 0").fetchone()[0]
        if retries or self.bot.channels_valid is False:
            active.append("livraison Discord")
        retrying_ia = self.db.execute("""
            SELECT count(*) FROM investigations WHERE state='queued' AND attempts>0
        """).fetchone()[0]
        if retrying_ia:
            active.append("investigations IA en reprise")
        lines.append("Erreurs actives · " + (", ".join(active) if active else "aucune détectée"))
        content = "\n".join(lines)
        if len(content.encode("utf-16-le")) // 2 > 2000:
            await interaction.response.send_message(embed=discord.Embed(description=content), ephemeral=True)
        else:
            await interaction.response.send_message(content, ephemeral=True)

    @app_commands.choices(periode=[app_commands.Choice(name=value, value=value) for value in PERIODS])
    async def report(self, interaction: discord.Interaction, periode: app_commands.Choice[str]):
        if not await self.authorize(interaction):
            return
        if periode.value not in PERIODS:
            await interaction.response.send_message("Période inconnue.", ephemeral=True)
            return
        since = time.time() - PERIODS[periode.value]
        priorities, sources = Counter(), Counter()
        rows = self.db.execute(f"""
            SELECT raw ->> '$.priority' AS priority,
                   CASE WHEN cursor IS NOT NULL THEN 'falco'
                        WHEN raw ->> '$.source' IN ('ssh','auditd','systemd') THEN raw ->> '$.source'
                        ELSE 'diagnostic-local' END AS source,
                   count(*) AS total
            FROM events WHERE collected_at>=? AND {REPORTABLE_SQL} GROUP BY priority, source
        """, (since,))
        for priority, source, total in rows:
            priorities[priority] += total
            sources[source] += total
        lines = [f"Bilan des {periode.value} · alertes collectées"]
        lines.extend(f"{priority} · {count}" for priority, count in priorities.items())
        if not priorities:
            lines.append("Aucune alerte collectée sur la période.")
        lines.extend(f"Source {REPORT_SOURCES[source]} · {sources[source]}" for source in sorted(sources))
        investigated = self.db.execute("""
            SELECT count(*) FROM investigations WHERE state='done' AND coalesce(completed_at,published_at,due)>=?
        """, (since,)).fetchone()[0]
        lines.append(f"Investigations réalisées · {investigated}")
        hostinger_count, ssh_count = self.db.execute(
            "SELECT count(*) FILTER (WHERE hostinger_telemetry=1), count(*) FILTER (WHERE known_ssh=1) "
            "FROM events WHERE collected_at >= ?", (since,)
        ).fetchone()
        lines.append(f"Télémétrie Hostinger filtrée · {hostinger_count}")
        lines.append(f"Connexions SSH connues · {ssh_count}")
        ack = self.db.execute(
            "SELECT count(*) FROM notification_messages WHERE acknowledged_at >= ?", (since,)
        ).fetchone()[0]
        lines.append(f"Notifications acquittées · {ack}")
        await interaction.response.send_message("\n".join(lines), ephemeral=True)

    async def command_error(self, interaction, error):
        LOG.warning("Interaction Discord en échec (%s).", type(error).__name__)
        response = interaction.followup.send if interaction.response.is_done() else interaction.response.send_message
        await response("Interaction temporairement indisponible.", ephemeral=True)
