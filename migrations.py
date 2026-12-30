"""Idempotent SQLite bootstrap and additive upgrades for collector databases."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoint (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cursor TEXT,
    since_us INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    cursor TEXT UNIQUE,
    raw TEXT NOT NULL,
    journal_host TEXT,
    collected_at REAL NOT NULL,
    notification_id TEXT,
    hostinger_telemetry INTEGER NOT NULL DEFAULT 0,
    known_ssh INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS outbox (
    id TEXT PRIMARY KEY REFERENCES events(id),
    route TEXT NOT NULL,
    notice_key TEXT,
    due REAL NOT NULL,
    next_attempt REAL NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS last_delivery (
    route TEXT PRIMARY KEY, delay REAL NOT NULL, delivered_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS delivery ON outbox(route, next_attempt);
CREATE INDEX IF NOT EXISTS notice_groups ON outbox(notice_key, due);
CREATE INDEX IF NOT EXISTS event_age ON events(collected_at);
CREATE TABLE IF NOT EXISTS evidence_origins (
    source TEXT NOT NULL, native_id TEXT NOT NULL,
    alert_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY(source,native_id)
);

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

CREATE TABLE IF NOT EXISTS source_cursors (
    source TEXT PRIMARY KEY, cursor TEXT, since_us INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS source_health (
    component TEXT PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL,
    changed_at REAL NOT NULL, checked_at REAL NOT NULL, last_seen REAL, last_gap REAL, incident_rank INTEGER NOT NULL,
    last_lag REAL, gap_reason TEXT, gap_before REAL, gap_resumed REAL
);
CREATE TABLE IF NOT EXISTS ssh_attempts (
    cursor TEXT PRIMARY KEY, address TEXT NOT NULL, at REAL NOT NULL, raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ssh_attempt_window ON ssh_attempts(address, at);
CREATE TABLE IF NOT EXISTS ssh_bursts (
    address TEXT PRIMARY KEY, notified_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS event_evidence (
    alert_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    source TEXT NOT NULL, native_id TEXT NOT NULL, raw BLOB NOT NULL,
    PRIMARY KEY (alert_id, source, native_id)
);

CREATE TABLE IF NOT EXISTS audit_position (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), device INTEGER, inode INTEGER,
    offset INTEGER NOT NULL, anchor BLOB NOT NULL, skipping INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_records (
    native_id TEXT NOT NULL, digest BLOB NOT NULL, raw BLOB NOT NULL,
    kind TEXT NOT NULL, seen_at REAL NOT NULL, PRIMARY KEY(native_id,digest)
);
CREATE INDEX IF NOT EXISTS audit_end ON audit_records(kind) WHERE kind='EOE';
CREATE INDEX IF NOT EXISTS audit_age ON audit_records(seen_at);
CREATE TABLE IF NOT EXISTS netfilter_bursts (
    first_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL, started REAL NOT NULL, deadline REAL NOT NULL,
    summary_id TEXT UNIQUE REFERENCES events(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS burst_window ON netfilter_bursts(group_key, deadline);
CREATE INDEX IF NOT EXISTS notification_members ON events(notification_id);
"""

# New tables already contain these columns. Older installations can lack
# any subset of them, including after a rollback to a previous release.
ADDITIONS = {
    "events": {"hostinger_telemetry": "INTEGER NOT NULL DEFAULT 0", "known_ssh": "INTEGER NOT NULL DEFAULT 0"},
    "investigations": {"completed_at": "REAL"},
    "source_health": {"last_lag": "REAL", "gap_reason": "TEXT", "gap_before": "REAL", "gap_resumed": "REAL"},
}


def migrate(db):
    """Run all DDL atomically, before starting any readers or queue workers."""
    if db.in_transaction:
        raise RuntimeError("Cannot migrate during a transaction")
    with db:
        # executescript commits any implicit transaction before it runs.
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        for table, additions in ADDITIONS.items():
            columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
            for column, definition in additions.items():
                if column not in columns:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
