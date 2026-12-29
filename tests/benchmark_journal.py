"""Offline reader benchmark. Run with PYTHONPATH=. python tests/benchmark_journal.py."""
import asyncio
import statistics
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import monitoring
from main import Store

ENTRIES = 512
RUNS = 5


class Replay:
    """One SSH success per record, with a different cursor for each."""

    def __init__(self):
        self.starts = []

    def seek(self, cursor, since):
        return True, False

    def cursor(self):
        self.starts.append(time.perf_counter())
        return str(len(self.starts))

    def realtime(self):
        return 1_700_000_000_000_000 + len(self.starts)

    def field(self, key):
        return {b"_SYSTEMD_UNIT": "ssh.service", b"_EXE": "/usr/sbin/sshd",
                b"MESSAGE": "Accepted publickey for test from 192.0.2.9 port 1234 ssh2"}.get(key)

    def next(self):
        return len(self.starts) < ENTRIES

    def invalidated(self):
        return False

    def close(self):
        pass


async def replay():
    with tempfile.TemporaryDirectory() as root, closing(Store(Path(root) / "bench.sqlite")) as store:
        journal = Replay()
        latencies, delays = [], []
        with patch("monitoring.Journal", return_value=journal):
            task = asyncio.create_task(monitoring.follow_journal(
                store, "Collecte SSH", b"fixture", monitoring.collect_ssh, monitoring.options({})))
            start = time.perf_counter()
            try:
                while len(latencies) < ENTRIES:
                    before = time.perf_counter()
                    await asyncio.sleep(0)
                    now = time.perf_counter()
                    if task.done():
                        task.result()
                        raise RuntimeError("reader exited early")
                    assert not store.db.in_transaction
                    delays.append((now - before) * 1000)
                    latencies.extend((now - t) * 1000 for t in journal.starts[len(latencies):])
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        assert store.db.execute("SELECT count(*) FROM outbox").fetchone()[0] == ENTRIES
        assert store.db.execute("SELECT count(*) FROM event_evidence").fetchone()[0] == ENTRIES
        assert store.db.execute("SELECT cursor FROM source_cursors").fetchone()[0] == str(ENTRIES)
        return ENTRIES / (now - start), statistics.quantiles(latencies, n=100, method="inclusive")[94], max(delays)


if __name__ == "__main__":
    results = [asyncio.run(replay()) for _ in range(RUNS)]
    for name, values in zip(("events/s", "p95 queue visibility ms", "max loop delay ms"), zip(*results)):
        print(f"{name} · median {statistics.median(values):.2f} · runs", *(round(v, 2) for v in values))
