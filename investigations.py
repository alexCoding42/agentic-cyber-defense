"""SQLite queue and independent analysis and publication loops."""

import asyncio
import logging
import math
import time

import discord

from dfir import AnalysisError, encode, request, validate
from persistence import enqueue as enqueue

LOG = logging.getLogger("agentic-cyber-defense")

# Only these fixed diagnostics may cross the worker, log and Discord boundaries.
# Match historical SQLite failure labels as well as new failures.
FAILURE_ACTIONS = {
    "délai d’investigation dépassé": "Vérifier la charge du collecteur.",
    "délai Codex dépassé": "Vérifier le délai de réponse du worker.",
    "service IA indisponible": "Vérifier le worker et son socket.",
    "confinement Codex indisponible": "Vérifier le confinement du worker.",
    "connexion ChatGPT du service indisponible": "Vérifier la connexion du worker à ChatGPT.",
    "échec de Codex": "Vérifier le fonctionnement du worker.",
    "réponse du service IA invalide": "Vérifier la version du worker.",
    "résultat JSON invalide": "Vérifier le format de la réponse.",
    "collecte du contexte impossible": "Vérifier les sources de la collecte.",
    "alerte d’origine indisponible": "Vérifier la conservation de l’alerte.",
    "limite de contexte insuffisante pour l’alerte d’origine": "Vérifier la taille du contexte.",
    "interruption du service pendant l’analyse": "Vérifier la stabilité du collecteur.",
    "cause inconnue": "Vérifier le collecteur et le worker.",
}


def safe_failure(reason):
    return reason if reason in FAILURE_ACTIONS else "cause inconnue"


def failure_help(reason):
    reason = safe_failure(reason)
    return f"{reason}. {FAILURE_ACTIONS[reason]} Puis relancer avec /investigate."


def recover(db, settings):
    now = time.time()
    with db:
        db.execute("""
            UPDATE investigations SET state = CASE WHEN attempts >= ? THEN 'failed' ELSE 'queued' END,
                failure = 'interruption du service pendant l’analyse', due = ?,
                completed_at = CASE WHEN attempts >= ? THEN ? END
            WHERE state = 'running'
        """, (settings["analysis_attempts"], now, settings["analysis_attempts"], now))


def claim(db):
    with db:
        return db.execute("""
            UPDATE investigations SET state = 'running', attempts = attempts + 1
            WHERE id = (SELECT id FROM investigations WHERE state = 'queued' AND due <= ?
                        ORDER BY due, rowid LIMIT 1)
            RETURNING id, alert_id, attempts
        """, (time.time(),)).fetchone()


async def analyze(db, collect, settings, runner=request):
    while True:
        job = claim(db)
        if job is None:
            await asyncio.sleep(.5)
            continue
        start = time.monotonic()
        result = evidence = failure = None
        state = "done"
        try:
            timeout = settings["timeout_seconds"]
            async with asyncio.timeout(timeout):
                payload, evidence = await asyncio.to_thread(collect, job["id"], job["alert_id"])
                remaining = max(1, math.ceil(timeout - (time.monotonic() - start)))
                reply = await runner(payload, remaining)
                result = validate(reply, job["id"], job["alert_id"], evidence["references"])
        except Exception as error:
            if isinstance(error, TimeoutError):
                failure = "délai d’investigation dépassé"
            elif isinstance(error, AnalysisError):
                failure = safe_failure(str(error))
            else:
                failure = "collecte du contexte impossible"
            state = "retry" if job["attempts"] < settings["analysis_attempts"] else "failed"
            LOG.warning("Investigation %s, tentative %d, %s.", job["id"], job["attempts"], failure)
        duration = time.monotonic() - start
        finished_at = time.time()
        with db:
            db.execute("""
                UPDATE investigations SET state = ?, due = ?, result = ?, evidence = ?, failure = ?, duration = ?,
                    completed_at = ?
                WHERE id = ?
            """, ("queued" if state == "retry" else state, finished_at + (10 if state == "retry" else 0),
                  encode(result).decode() if result else None, encode(evidence).decode() if evidence else None,
                  failure, duration, finished_at if state != "retry" else None, job["id"]))
        if state == "done":
            LOG.info("Investigation %s validée en %.2f s.", job["id"], duration)
        await asyncio.sleep(0)


async def supervise(db, collect, settings):
    while True:
        try:
            recover(db, settings)
            await analyze(db, collect, settings)
        except Exception as error:
            LOG.error("File d’investigation momentanément indisponible (%s).", type(error).__name__)
            await asyncio.sleep(10)


async def publish(db, bot, render, settings):
    while True:
        channels = bot.verified_channels(required=(2,))
        job = db.execute("""
            SELECT i.*, n.channel_id, n.message_id,
                   e.cursor IS NULL AND coalesce(e.raw ->> '$.source','') NOT IN ('ssh','auditd','systemd') AS synthetic
            FROM investigations i
            JOIN events e ON e.id = i.alert_id
            LEFT JOIN notification_messages n ON n.alert_id = e.notification_id
            WHERE i.state IN ('done', 'failed') AND i.published_at IS NULL
                AND i.publication_failed = 0 AND i.due <= ?
            ORDER BY i.due, i.rowid LIMIT 1
        """, (time.time(),)).fetchone() if channels else None
        if job is None:
            await asyncio.sleep(.5)
            continue
        try:
            await channels[2].send(embed=render(job), nonce=job["id"][:25],
                                   allowed_mentions=discord.AllowedMentions.none())
        except Exception as error:
            count = job["publication_attempts"] + 1
            wait = error.retry_after if isinstance(error, discord.RateLimited) else 0
            with db:
                db.execute("""
                    UPDATE investigations SET publication_attempts = ?, publication_failed = ?, due = ?
                    WHERE id = ? AND state = ? AND completed_at IS ?
                """, (count, count >= settings["publication_attempts"], time.time() + max(wait, 2 ** count),
                      job["id"], job["state"], job["completed_at"]))
            LOG.warning("Publication de l’investigation %s différée (%s).", job["id"], type(error).__name__)
        else:
            with db:
                # A failed analysis could have been retried and failed again during send().
                db.execute("""
                    UPDATE investigations SET published_at = ? WHERE id = ? AND state = ? AND completed_at IS ?
                """, (time.time(), job["id"], job["state"], job["completed_at"]))
        await asyncio.sleep(0)


async def supervise_publication(db, bot, render, settings):
    while True:
        try:
            await publish(db, bot, render, settings)
        except Exception as error:
            LOG.error("Publication des investigations momentanément indisponible (%s).", type(error).__name__)
            await asyncio.sleep(10)
