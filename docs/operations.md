# Operations

## Routine checks

```sh
systemctl is-active falco-modern-bpf.service auditd.service \
  agentic-defense-ai.socket agentic-cyber-defense.service
sudo journalctl -u agentic-cyber-defense.service -n 50 --no-pager
sudo journalctl -u 'agentic-defense-ai@*.service' -n 50 --no-pager
systemctl show agentic-cyber-defense.service -p User -p SupplementaryGroups -p NoNewPrivileges
sudo journalctl -u agentic-cyber-defense.service -g JOURNAL_GAP
```

| Symptom | Check |
| --- | --- |
| Collector fails to start | Confirm all configured IDs, unique channel IDs, TOML readability, and the Discord credential file's owner and mode. |
| No alerts or `JOURNAL_GAP` | Verify Falco emits JSON to stdout under the configured unit and the collector can read its journal. A lost cursor may indicate journal rotation or retention. |
| Discord delivery or commands unavailable | Verify the application ID, channel type and guild, permissions, and network access. Run slash commands as the configured member in the assistant channel. |
| Investigation reports a sandbox error | Verify the socket, worker unit, pinned Codex binary and sandbox helper, and resolver mount. Run the preflight in the installation guide. |
| Investigation reports an authentication error | Arrange a maintenance window, stop the socket and wait for any active worker to exit, then repeat device sign-in under the worker's systemd identity. Resume the socket and recheck preflight. |
| Investigation has little evidence | Check journal retention, audit-event availability in journald and whether events overlap the alert time and process metadata. |

With approval to post a synthetic alert to Discord, run `sudo systemctl kill --kill-whom=main --signal=SIGUSR1 agentic-cyber-defense.service`. This queues the built-in diagnostic for the security-alerts channel.

## Back up

Store backups in an encrypted, access-controlled location outside the checkout. Keep a record of the installed Git SHA, Codex and Falco versions, deployed unit files, local config and audit/rule overrides. Protect `config.toml`, journal exports and SQLite snapshots as incident data. Store the Discord token in the organization's secret store and reauthenticate the worker after restoration.

Use SQLite's backup API for a consistent online snapshot, including committed WAL data. The example creates the snapshot as root inside a directory accessible only to root. Check the database before transferring the snapshot to your backup storage.

```sh
sudo /bin/sh -eu <<'SH'
umask 077
backup_dir=$(mktemp -d /root/agentic-defense-backup.XXXXXXXX)
sqlite3 -readonly /var/lib/agentic-cyber-defense/events.sqlite3 \
  ".backup '$backup_dir/events.sqlite3'"
test "$(sqlite3 -readonly "$backup_dir/events.sqlite3" 'PRAGMA integrity_check;')" = ok
printf 'Verified database backup in %s\n' "$backup_dir"
SH
```

## Restore or roll back

1. Schedule a maintenance window. Record the current unit state, take a fresh backup, and verify both that backup and the snapshot you plan to restore.
2. Stop the collector and then the worker socket. Wait for any active worker instance to exit. No collector process may hold the old SQLite files open.
3. Redeploy the intended Git tag, pinned dependencies, unit files and matching host configuration. Preserve a protected copy of the previous release and settings.
4. For a database restore, move the current database, any `-wal` and `-shm` siblings, and other associated files out of the active directory into protected backup storage. Install the verified snapshot as `/var/lib/agentic-cyber-defense/events.sqlite3` with owner and group `agentic-defense` and mode `0600`. Keep the state directory at `0700`. Treat the schema and queues as part of the release and use a snapshot compatible with the target version.
5. Restore the Discord credential through the approved secret store and authenticate the worker if needed. Run `sudo systemctl daemon-reload`, verify the worker preflight, and start the socket and collector in that order. Check `/status` and the journal. An older snapshot can replay queued Discord notifications, and a journal cursor from another host or outside retention may produce `JOURNAL_GAP`.
6. If the restored release fails validation, repeat the maintenance procedure using the recorded prior Git SHA, settings and the fresh snapshot. Falco and Auditd can remain active during an application-only rollback.
