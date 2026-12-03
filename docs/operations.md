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

## Mission 07 — Hostinger telemetry tuning

This opt-in collector setting is specific to the verified Hostinger telemetry profile. Confirm the full execution context on the target VPS before enabling it.

### VPS findings from 2 December 2026

- The retained Falco journal contained 31 `Execution from /dev/shm` alerts from 1 December at 08:35:54 UTC through 2 December at 14:29:04 UTC. All had a path matching `/dev/shm/hstgr\.[A-Za-z0-9]{6}/f`, for example `/dev/shm/hstgr.2sumxm/f`. The median interval was 1 h 00 min 19 s, with a range of 44 min 43 s to 1 h 06 min 05 s. No matching regular file remained in `/dev/shm` when checked, and Linux IMA held no matching measurement. A payload SHA-256 was therefore unavailable.
- Falco recorded a successful `execve` from the host, with UID and GID 0, audit login UID -1, no controlling terminal, working directory `/`, and an immediate parent named `sh` running `sh -c`. The journal contains the command lines but lacks event-time parent executable paths, ancestor PIDs and capability sets.
- All 31 parent scripts match the script recorded in the immediately preceding QEMU `guest-exec` call byte for byte, using the decoded Falco field and the script substring in the QEMU message. The corresponding journal entries were 21–92 ms earlier. Journald attributes them to the root `/usr/sbin/qemu-ga` process in `qemu-guest-agent.service`. The logged command starts with GNU `timeout` and invokes `sh -c`. The expected chain from the executable back to PID 1 is `f` → `/usr/bin/dash` → `/usr/bin/timeout` → `/usr/sbin/qemu-ga` → `/usr/lib/systemd/systemd`. The live guest agent's parent was PID 1, `/bin/sh` resolved to `/usr/bin/dash`, and the Dash, Coreutils and QEMU guest-agent package verifications produced no discrepancies. The shell and timeout paths in this particular chain still need confirmation at event time.
- The QEMU journal recorded 137 earlier launches naming `/usr/local/sbin/.hstgr-telemetry`. Of those, 135 also used the documented `/hostinger-telemetry-<id>` form. The last was at 07:35:38 UTC on 1 December, about an hour before the first `/dev/shm` event. The current commands omit the old path, and the old file was absent when checked. Hostinger documents periodic root-only security checks via the guest agent and describes the `/hostinger-telemetry-<id>` form. The exact script match, timing and changeover support attribution of the current executions to the same telemetry function. The article gives neither the new path nor a digest for the volatile executable. [Hostinger's VPS telemetry and guest agent documentation](https://www.hostinger.com/support/what-the-hostinger-telemetry-file-and-qemu-guest-agent-do-on-hostinger-vps/)

On 2 December at 15:35:02 UTC, enriched Falco output and an independent `/proc` snapshot agreed on the natural execution `/dev/shm/hstgr.7dd7VZ/f` (PID 778497). The complete chain was `/usr/bin/dash` (778489), `/usr/bin/timeout` (778487), `/usr/sbin/qemu-ga` (759) and `/usr/lib/systemd/systemd` (1). The payload had real and effective UID and GID 0, audit login UID unset, no TTY, and `NoNewPrivs` equal to 0. Its effective and permitted capability masks were both `000001ffffffffff`. It ran in `/system.slice/qemu-guest-agent.service`, and the two command-line hashes matched the prevalent variant below.

### Enable the verified collector profile

Install the [local Falco output configuration](../deploy/falco/95-mission-07-hostinger-context.yaml) in `/etc/falco/config.d/` after validating the merged configuration, including existing `append_output` entries. Reload `falco-modern-bpf.service` in an approved window. Falco adds context to JSON for `Execution from /dev/shm` while the official rule continues producing alerts. Observe a natural recurrence with regular routing before enabling the collector option. [Falco output formatting](https://falco.org/docs/concepts/outputs/formatting/) · [Falco syscall fields](https://falco.org/docs/reference/rules/supported-fields/)

Add this setting to the existing `[service]` section of `/etc/agentic-cyber-defense/config.toml`, then restart `agentic-cyber-defense.service`. Omit it or use `false` for regular routing.

```toml
[service]
filter_hostinger_telemetry = true
```

The collector requires the exact rule, source `syscall`, priority `Warning`, a successful host `execve` and a full path match of `/dev/shm/hstgr\.[A-Za-z0-9]{6}/f`. It also requires exact process names, root UID and GID, audit login UID -1, no TTY, working directory `/`, the executable paths at each ancestor depth through PID 1, the guest agent's service cgroup, the captured capability sets, and exact command-line hashes. Absent or mismatched values follow normal routing. The profile only changes through a deliberate software update. The two early launches with a different parent command follow normal routing.

For the prevalent variant, Falco's decoded `proc.pcmdline` has SHA-256 `d356ff89255ce18af4241d592d909da5cd181021b8ecc4716b1f294407ca5d91` (29 of 31). The decoded `proc.cmdline` has SHA-256 `c05e629321e934d6c085fb8ee54e5f78db5242971a44a6ed6cbff1cd76e3574c` (31 of 31). These hashes identify command lines. The filter cannot verify the SHA-256 of the temporary executable. A modified payload with identical recorded execution metadata could be classified as known activity. The original Falco event remains available in the journal and SQLite for review.

The collector stores the raw Falco JSON, the classification and the journal checkpoint in one SQLite transaction. A classified event bypasses the Discord outbox and generates no automatic investigation. An authorized operator can still submit its event ID to `/investigate`. The ID is available in the local SQLite `events` table where `hostinger_telemetry = 1`. The `/report` command displays the filtered count separately for the selected period. The new column defaults to zero for existing rows, and existing notifications remain queued. Ordinary retention applies.

### Validation and removal

1. Replay sanitized samples in an isolated database. Check origin, ancestry, privilege, command-line and path changes individually, along with missing fields, another rule, and a disabled profile. Confirm raw JSON preservation, checkpoint advancement, report counts, and the absence of both outbox entries and automatic investigations for a classified event.
2. After approval and deployment, wait for a natural Hostinger run. Confirm that Falco emitted the expected enriched alert, SQLite retained the original with the known activity classification, `/report` includes it, and there is no associated Discord notification or automatic investigation. Record the event ID and time locally.
3. On the host, use a unique temporary directory under `/dev/shm` and execute a copy of the system's `true` binary as an unprivileged user. Use a shell exit trap to remove the copy and the directory. Verify the separate event in Falco and SQLite and its delivered notification in the security-alerts channel.
4. To withdraw the exception, set `filter_hostinger_telemetry = false` or remove the setting and restart only the collector during an approved window. Confirm the next natural event follows normal routing. Existing classification markers remain available in reports until ordinary retention expires. Remove the local output enrichment separately if desired and validate the resulting Falco configuration before reloading it. Keep a protected copy of the prior collector config and local Falco config for rollback. Automatic replay of previously classified events is unavailable.

### Validation evidence for 2 December 2026

| Check | Result |
| --- | --- |
| Falco schema and rules | Falco 0.45.2 dry-run succeeded with the production rule set in isolated configuration. The running service loaded the context file and resumed capture. |
| Natural Hostinger execution before activation | The 15:35:02 UTC event matched the full profile. An isolated SQLite replay preserved the raw JSON and produced neither an outbox entry nor an investigation. Removing the parent field and changing the QEMU ancestor each produced a security outbox entry. |
| Application regression suite | 29 passed. The native journal fixture was skipped because `systemd-journal-remote` was unavailable. The report and manual investigation tests passed. |
| Production activation | The collector restarted with the option enabled at 15:37 UTC. The SQLite schema migration and Discord channel verification succeeded. |
| Other execution from `/dev/shm` | Discord accepted the 15:37:15 UTC notification for an unprivileged copy of `true`. |
| Same path pattern with different context | Discord accepted the notification for an unprivileged `true` named `f` in an `hstgr.XXXXXX` directory. The event had a different UID and ancestry. Both control paths were removed. |
| Natural Hostinger execution after activation | Waiting for the next scheduled execution. |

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
