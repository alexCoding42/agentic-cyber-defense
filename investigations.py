"""SQLite queue and independent analysis and publication loops."""

import asyncio
import logging
import math
import time
import uuid

import discord

from dfir import AnalysisError, encode, request, validate

LOG = logging.getLogger("agentic-cyber-defense")
SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_messages (
    alert_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    message_id TEXT NOT NULL UNIQUE,
    acknowledged_at REAL
);
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL UNIQUE REFERENCES events(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    auto_at REAL,
    due REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    duration REAL,
    result TEXT,
    evidence TEXT,
    failure TEXT,
    publication_attempts INTEGER NOT NULL DEFAULT 0,
    published_at REAL,
    publication_failed INTEGER NOT NULL DEFAULT 0,
    completed_at REAL
);
CREATE INDEX IF NOT EXISTS investigation_due ON investigations(state, due);
CREATE INDEX IF NOT EXISTS investigation_auto ON investigations(auto_at);
"""


def enqueue(db, alert_id, settings, *, automatic=False, now=None):
    now = time.time() if now is None else now
    existing = db.execute("SELECT id, state FROM investigations WHERE alert_id = ?", (alert_id,)).fetchone()
    if existing:
        if not automatic and existing["state"] in {"failed", "skipped"}:
            db.execute("""
                UPDATE investigations SET state = 'queued', due = ?, attempts = 0, duration = NULL,
                    result = NULL, evidence = NULL, failure = NULL, publication_attempts = 0,
                    published_at = NULL, publication_failed = 0
                WHERE id = ?
            """, (now, existing["id"]))
            return existing["id"], "queued"
        return tuple(existing)
    investigation_id = uuid.uuid4().hex
    state, auto_at = "queued", None
    if automatic:
        used = db.execute("SELECT count(*) FROM investigations WHERE auto_at > ?", (now - 3600,)).fetchone()[0]
        if used >= settings["automatic_per_hour"]:
            state = "skipped"
        else:
            auto_at = now
    db.execute("""
        INSERT INTO investigations(id, alert_id, state, auto_at, due, failure)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (investigation_id, alert_id, state, auto_at, now,
          "plafond horaire des analyses automatiques atteint" if state == "skipped" else None))
    return investigation_id, state


def recover(db, settings):
    now = time.time()
    with db:
        db.execute("""
            UPDATE investigations SET state = CASE WHEN attempts >= ? THEN 'failed' ELSE 'queued' END,
                failure = 'interruption du service pendant l’analyse', due = ?
            WHERE state = 'running'
        """, (settings["analysis_attempts"], now))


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
                failure = str(error)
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
                    WHERE id = ? AND state = ?
                """, (count, count >= settings["publication_attempts"], time.time() + max(wait, 2 ** count),
                      job["id"], job["state"]))
            LOG.warning("Publication de l’investigation %s différée (%s).", job["id"], type(error).__name__)
        else:
            with db:
                db.execute("UPDATE investigations SET published_at = ? WHERE id = ? AND state = ?",
                           (time.time(), job["id"], job["state"]))
        await asyncio.sleep(0)


async def supervise_publication(db, bot, render, settings):
    while True:
        try:
            await publish(db, bot, render, settings)
        except Exception as error:
            LOG.error("Publication des investigations momentanément indisponible (%s).", type(error).__name__)
            await asyncio.sleep(10)
