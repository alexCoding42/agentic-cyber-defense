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
| Investigation has little evidence | Check journal retention, the optional Auditd reader and whether events overlap the alert time or process metadata. |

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

The collector requires the exact rule, source `syscall`, priority `Warning`, a successful host `execve` and a full path match of `/dev/shm/hstgr\.[A-Za-z0-9]{6}/f`. It also requires exact process names, root UID and GID, audit login UID -1, no TTY, working directory `/`, the executable paths at each ancestor depth through PID 1, the guest agent's service cgroup, the captured capability sets, and an exact pair of command-line hashes. A pair must come from the same verified variant. Absent or mismatched values follow normal routing. The profile only changes through a deliberate software update. The two early launches with a different parent command follow normal routing.

For the prevalent variant, Falco's decoded `proc.pcmdline` has SHA-256 `d356ff89255ce18af4241d592d909da5cd181021b8ecc4716b1f294407ca5d91` (29 of 31). The decoded `proc.cmdline` has SHA-256 `c05e629321e934d6c085fb8ee54e5f78db5242971a44a6ed6cbff1cd76e3574c` (31 of 31). On 4 December 2026, four natural runs matched the same Falco context, with the single addition of `--top-memory 3` in both command lines. Their parent scripts matched the preceding root QEMU guest-agent records. The verified pair for this variant is `af7f89e5595c374962872829d37459dd314717e170bce90b54ced109f7618f40` for `proc.cmdline` and `cecc8f702f72ea0e92ebdf6461c060587685a36a07100e3ce772c798f8d10e01` for `proc.pcmdline`.

These hashes identify command lines. The filter cannot verify the SHA-256 of the temporary executable. A modified payload with identical recorded execution metadata could be classified as known activity. The original Falco event remains available in the journal and SQLite for review.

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
| Natural Hostinger execution after activation | At 16:29:10 UTC Falco emitted the expected alert for `/dev/shm/hstgr.c1bjHp/f`. SQLite retained the byte-identical JSON and marked it as known. No Discord outbox entry, message, send log or investigation was recorded. The deployed `/report` handler returned a separate count of one using the production database with the Discord response mocked. |

A read-only hash of the running executable for that observation was `9e6e1e2dee8e797916a1db04b8d9291f4fb273ad0b895a740ee49c24d0a788b5`. This is a forensic sample for one run. The profile does not validate the executable digest, and no supplier digest was available.

## Mission 07 — Coverage extensions

Falco keeps its existing notification policy and cursor. The additional readers have their own cursors and are disabled until enabled in `[monitoring]`. The collector keeps normalized events, original evidence, prior cursor positions, active health state and queue state in SQLite. An SSH failure before the threshold is kept locally as evidence. Auditd records are grouped by their timestamp and serial, with a quiet period for records without an end marker. The reader resumes by device, inode, offset and a short comparison of preceding bytes. It follows numeric rotations and reports missing or truncated data. One uniquely matched Falco alert absorbs related Auditd evidence when the time, operation, precise target path, PID and effective UID agree.

| Source | Detection and default routing |
| --- | --- |
| SSH via Journald | Successful OpenSSH logins are `Notice`. Failed authentications are counted across users per address with a rolling threshold of five in five minutes and at most one alert within that window per address. Preliminary “Invalid user” lines do not count as separate failures. Success metadata includes user, source address and authentication method when present. |
| Auditd identity, sudoers and persistence | Successful account or group operations and confirmed changes to identity files, cron, and systemd configuration are `Warning`. Confirmed sudoers changes and explicit grants of sensitive privileges are `Critical`. A successful write-open without a confirmed change produces a separate `Warning`. Failed audit operations do not become confirmed changes. |
| Auditd firewall and logging | Confirmed changes to watched UFW configuration and covered Netfilter operations are `Warning`. See [Mission 08](#mission-08-collection-and-notification-reliability) for Netfilter notification grouping. Confirmed changes to watched logging settings and destructive operations on watched log paths are `Critical`. The current host policy determines which paths can produce evidence. |
| systemd and local health | Trusted PID 1 events and a bounded periodic query track Falco, Auditd, Journald and the worker socket. Falco is also checked through its existing loopback health endpoint. Falco and Auditd stops or verified failures are `Critical`. Collection failures and cursor gaps are `Warning`, and recovery is a `Notice`. The collector emits one notification per outage severity and one on recovery. |
| Falco and Hostinger | The existing Falco policy and exact opt-in Hostinger match continue to apply. |

Critical notifications remain eligible for automatic investigation after delivery under the existing rate limit. Warning investigations are available on request. `/status` distinguishes component failures and work currently retried from previous gaps or failures. A listening worker socket confirms socket availability. Authentication and the remote service are verified through investigation outcomes. `/report` shows totals by priority and source, the known Hostinger count, completed investigations, and acknowledgements. Existing slash commands, buttons, authorization and credential handling apply to the added detections.

### Known SSH logins

The optional `ssh_local_only` list under `[monitoring]` affects Discord delivery for future OpenSSH successes. Keep `ssh_enabled = true`. With an empty or omitted list, all successes continue to notify. Each entry binds a single account to one IP address and one ED25519 public key fingerprint. See the [synthetic example](../config.example.toml). Use the host configuration only. Keep real addresses, fingerprints and journal records out of Git.

1. Verify the source device and the account independently. Compare the public key fingerprint on the approved client with the fingerprint logged by the server. A history of successful logins alone does not establish authorization. Add one entry per approved combination. Avoid wildcards and networks.
2. Before an approved rollout, back up the installed `main.py`, `monitoring.py`, `discord_actions.py`, TOML and live SQLite database using the [backup procedure](#back-up). Install the three modules together with the reviewed configuration and restart only the collector. No OpenSSH changes are required.
3. Check startup logs, source health, and Discord availability. Verify the next expected login appears in `events` with `known_ssh = 1`, a null `notification_id` and linked `event_evidence`. Confirm the separate count in `/report`. The ID remains available for manual investigation. Existing notifications and evidence stay intact.
4. To resume all notifications, remove the option or set it to `[]` and restart the collector in an approved window. For a code rollback restore all three modules and the previous TOML together. Keep the current database. The added column defaults to zero. Earlier code will count historical known logins as alerts in reports. Neither rollback replays these logins to Discord.

The match requires a complete `Accepted publickey` line ending in `ssh2: ED25519 SHA256:…` from the monitored unit and executable. Any recorded authentication failure from that address during `ssh_window_seconds` keeps the success visible, even below the failure threshold. Missing fingerprints, other methods, new keys and new addresses continue to notify. A malformed profile disables the whole exception list and logs a generic error. Invalid TOML can still prevent startup.

The server cannot identify a desktop application from this message. Any client with the matching account, key and source address can match, including a compromised device. Reassess profiles on device or key changes. Auditd, Falco, system health and failure burst detection retain their own routing.

### Optional Auditd access

On the target VPS, `systemd-journald-audit.socket` is disabled and the journal query for `_TRANSPORT=audit` returned zero entries. `/var/log/audit` is owned by `root:adm`, and the collector cannot read its files with its current supplementary groups.

Proposed access for review is a dedicated `acd-audit-read` group, a named read/search ACL on `/var/log/audit`, named read ACLs on the regular `audit.log` files, and a default ACL on the directory for rotation. Keep the existing group and ACL entries. Scope the supplementary group to a drop-in for `agentic-cyber-defense.service` and keep `systemd-journal` in its effective groups. The worker receives no such access. This would give the collector read access to raw audit records, including sensitive data, for the lifetime of the permission.

Before approval, record the exact paths, existing ACLs and modes, proposed commands and rollback. Verify a rotation under the effective service identity in a controlled test, including preservation of `adm` access and denial of writes. If a rotation fails this test, leave the Auditd reader disabled. The other sources can be enabled independently.

### Staged upgrade and rollback

1. Review the selected revision and test the additive SQLite migration on a protected copy. Verify the Falco cursor, Hostinger classification, existing alerts, queues and foreign keys before and after the migration.
2. While the existing collector is running, back up the five Python files being replaced and its current TOML to a root-only directory. Use the online SQLite backup and integrity-check commands below. Preserve the active Discord credential and use the credential-handling procedure in the installation guide for a separate, controlled restore.
3. In an approved window, install the two new Python modules and the five updated Python files. Enable SSH and health first. Verify the Falco rule, Hostinger setting, Gateway channels, the new journal status, and resource usage. Enable Auditd in a second step after the access and controlled rotation checks. Verify the first natural rotation from the saved checkpoint. The collector restart may delay notifications until it reconnects and resumes its cursor.
4. To withdraw only a reader, disable its setting and restart the collector. For a code rollback, restore the previous Python and TOML files and restart only the collector. The additive SQLite migration permits the previous application to continue using the current database. Keep the current database instead of restoring the older backup for a routine rollback. Revert any separately approved Auditd permissions from their own saved state.

#### First upgrade on the reference VPS

These commands are proposed for approval. Run them from the reviewed Mission 07 worktree. The targets are the five existing Python modules in `/opt/agentic-cyber-defense`, two new modules in that directory, and `/etc/agentic-cyber-defense/config.toml`. Restart only the collector. Keep its temporary notification outage within the approved window.

```bash
set -euf
app=/opt/agentic-cyber-defense
config=/etc/agentic-cyber-defense/config.toml
state=/var/lib/agentic-cyber-defense/events.sqlite3
prior="main.py journal.py discord_actions.py evidence.py investigations.py"
backup_dir=$(sudo mktemp -d /root/acd-mission-07.XXXXXXXX)
sudo test ! -e "$app/monitoring.py"
sudo test ! -e "$app/audit_source.py"
for file in $prior; do sudo cp -a -- "$app/$file" "$backup_dir/"; done
sudo cp -a -- "$config" "$backup_dir/config.toml"
sudo sqlite3 -readonly "$state" ".backup '$backup_dir/events.sqlite3'"
test "$(sudo sqlite3 -readonly "$backup_dir/events.sqlite3" 'PRAGMA integrity_check;')" = ok

sudo /usr/bin/python3 -I -B - "$backup_dir" <<'PY'
from pathlib import Path
import sys
import tomllib

where = Path(sys.argv[1])
original = (where / "config.toml").read_text()
data = tomllib.loads(original)
assert "monitoring" not in data
updated = original.rstrip() + "\n\n[monitoring]\nssh_enabled = true\nhealth_enabled = true\naudit_enabled = false\n"
new = tomllib.loads(updated)
assert new.pop("monitoring") == {"ssh_enabled": True, "health_enabled": True, "audit_enabled": False}
assert new == data
(where / "config.next.toml").write_text(updated)
PY

printf 'Protected backup: %s\n' "$backup_dir"
sudo install -o root -g root -m 0644 $prior monitoring.py audit_source.py "$app/"
sudo install -o root -g agentic-defense -m 0640 "$backup_dir/config.next.toml" "$config"
sudo systemctl restart agentic-cyber-defense.service
sudo systemctl is-active agentic-cyber-defense.service falco-modern-bpf.service auditd.service
```

Check the restarted collector journal for Discord channel verification and `/status` for current source availability. Compare CPU, memory, and disk usage against the baseline. Verify an observed SSH success and the next natural Hostinger event. Use captured or synthesized events for failure scenarios.

For application rollback, use the displayed backup directory. Restore the original five files and TOML, archive the two new files, then restart the collector. The live SQLite database remains in place. Restoring an older snapshot for a database incident is a separate operation and can lose alerts received since the backup.

```bash
for file in $prior; do sudo cp -a -- "$backup_dir/$file" "$app/"; done
sudo cp -a -- "$backup_dir/config.toml" "$config"
sudo mv -- "$app/monitoring.py" "$app/audit_source.py" "$backup_dir/"
sudo systemctl restart agentic-cyber-defense.service
sudo systemctl is-active agentic-cyber-defense.service falco-modern-bpf.service auditd.service
```

#### Optional access change on the reference VPS

These are proposed commands for separate approval. The existing beginning state has `root:adm` ownership, no extended ACL on the directory or active file, and no collector drop-in. Recheck that state, including all numbered files, before applying. This change gives the collector access to sensitive raw records and requires a collector restart to adopt the group. Auditd continues running.

```bash
set -eu
audit_acl_backup=$(sudo mktemp -d /root/acd-mission-07-acl.XXXXXXXX)
sudo test ! -e /etc/systemd/system/agentic-cyber-defense.service.d/07-audit-read.conf
if getent group acd-audit-read >/dev/null; then exit 1; fi
sudo sh -euc '
  umask 077
  getfacl -p /var/log/audit > "$1/acl"
  find /var/log/audit -maxdepth 1 -regextype posix-extended -type f \
    -regex "/var/log/audit/audit[.]log([.][0-9]+)?" -exec getfacl -p {} + >> "$1/acl"
' sh "$audit_acl_backup"
sudo groupadd --system acd-audit-read
sudo setfacl -m g:acd-audit-read:r-x,d:g:acd-audit-read:r-x /var/log/audit
sudo find /var/log/audit -maxdepth 1 -regextype posix-extended -type f \
  -regex '/var/log/audit/audit[.]log([.][0-9]+)?' -exec setfacl -m g:acd-audit-read:r-- {} +
sudo mkdir -p /etc/systemd/system/agentic-cyber-defense.service.d
printf '[Service]\nSupplementaryGroups=acd-audit-read\n' | \
  sudo tee /etc/systemd/system/agentic-cyber-defense.service.d/07-audit-read.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart agentic-cyber-defense.service
sudo systemctl show agentic-cyber-defense.service -p SupplementaryGroups
printf 'Protected ACL backup: %s\n' "$audit_acl_backup"
```

Keep `audit_enabled = false` until the service credentials can read the active file and its archives with write access denied. Verify ACL inheritance with a controlled rotation. Enabling the collector option requires a separate approved restart. Verify the first natural rotation after enabling the reader. Roll back by setting `audit_enabled = false` in the TOML, archiving `07-audit-read.conf` in the ACL backup directory, and removing the added ACLs. Use the saved ACL snapshot after checking the state of any newly rotated files. An unused system group can remain after removing all access grants.

```bash
sudo mv -- /etc/systemd/system/agentic-cyber-defense.service.d/07-audit-read.conf "$audit_acl_backup/"
sudo setfacl -k /var/log/audit
sudo find /var/log/audit -maxdepth 1 -regextype posix-extended -type f \
  -regex '/var/log/audit/audit[.]log([.][0-9]+)?' -exec setfacl -x g:acd-audit-read {} +
sudo setfacl --restore="$audit_acl_backup/acl"
sudo systemctl daemon-reload
sudo systemctl restart agentic-cyber-defense.service
```

### Auditd access verification

On 2 December 2026 at 18:00 UTC, the scoped Auditd read access was applied. The successful pre-change ACL backup is `/root/acd-mission-07-acl.JUBZ1rye/acl`. The initial attempt rolled back after the test omitted the collector's primary group from its expected supplementary set. The corrected test compared the runtime group set with its pre-change value plus `acd-audit-read`.

The collector's effective credentials in its mount namespace could read the active file and four rotations. The same credentials could not write those files or the directory. The account outside the service remained unable to read the audit file. The worker received no supplementary group. The collector verified Discord after its restart and Falco and Auditd retained their process IDs.

A controlled rotation using synthetic data and the applied ACL preserved read access for the collector and `adm` without write access. The temporary files were removed. The active Auditd inode remained unchanged during those access checks. The first natural rotation is verified below. The Auditd reader stayed disabled throughout this access check and had no checkpoint.

### Detection rules for separate review

The installed host Auditd policy already watches account files, sudoers, `/etc/cron.d`, `/etc/crontab`, `/var/spool/cron`, `/etc/systemd/system`, `/etc/ufw` and `/etc/audit`. For the next rules review, start with the actual journald and rsyslog config files and drop-in directories. Add existing periodic cron directories or the system-level user-unit directory only after checking their coverage on the target. For log deletion or truncation, consider success-only syscall rules limited to the specific audit, authentication and journal paths. A broad write watch on a live journal directory would also record routine appends. Assess rotation noise using actual retained records before enabling a rule.

On the reference VPS, this candidate extends the stable container-only Falco stream-redirection signal to known shell binaries on the host. A match is a signal for review. The extra shell predicate leaves commands with other process identities and behaviors outside the coverage.

```yaml
- rule: Host Shell Stream Redirected to Network
  desc: Detect a host shell redirecting a standard stream to an IP socket.
  condition: >
    dup and container.id = host and shell_procs
    and evt.rawres in (0, 1, 2) and fd.type in (ipv4, ipv6)
  output: >
    Host shell stream redirected to network |
    proc_exepath=%proc.exepath process=%proc.name parent=%proc.pname
    user=%user.name uid=%user.uid connection=%fd.name evt_type=%evt.type
  priority: WARNING
  source: syscall
  tags: [host, process, network]
```

This candidate is documentation only. Falco 0.45.2 accepted it in an isolated dry-run with the installed stable rules and container extractor. Activation and signal validation remain separate.

### First rollout evidence

On 2 December 2026 at 17:12 UTC, the collector restarted with SSH and health enabled. The installed files matched the reviewed worktree. The config and database backup at `/root/acd-mission-07.9sAaXKMw` include an integrity-checked SQLite snapshot. Falco and Auditd retained their process IDs. The collector verified Discord and its four configured channels. Both new journal readers opened successfully. At the initial check, the collector reported zero restarts and zero warning or error lines. The Auditd reader had no checkpoint and no read permission was granted.

The installed SSH reader, exercised with the collector's effective journal permissions and isolated SQLite, recognized 62 historical successes and created 62 local security queue entries. The deployed report and status handlers were tested on the live database with mocked Discord responses. The existing Codex sandbox preflight passed through its socket without a model request.

| Collector sample | CPU over 20 seconds, one core | Memory | SQLite and WAL |
| --- | ---: | ---: | ---: |
| Before the extension | 0.17% | 33.2 MiB | 328 KiB |
| After activation | 0.54% | 34.6 MiB | 409 KiB |

The archive and active journals occupied 314.6 MiB in both samples. No production Falco or Auditd rules, service permissions, credential files, worker files, or dependencies changed. Recheck resource use after a representative workload and after any later Auditd activation.

At 17:37:33 UTC a natural Hostinger run was classified as known by the upgraded collector. SQLite preserved the Falco JSON exactly. No Discord queue entry, message, send log, or investigation was recorded. SQLite quick integrity checking passed. The initial 30-minute watch recorded no new SSH login. Four subsequent real SSH logins between 17:55:04 and 17:56:21 UTC each produced a delivered Notice in the configured Discord security channel. The original journald message matched its SQLite evidence, and the collector send log matched the stored Discord receipt for all four.

### Auditd activation evidence

On 3 December 2026 at 16:29 UTC, the collector restarted with `audit_enabled = true`. The integrity-checked configuration and SQLite backup is in `/root/acd-mission-07-audit-enable.MxkB3HDK`. Falco and Auditd retained their process IDs. The collector verified its Discord channels. The first cursor started at the active log tail and advanced as new records arrived, with no reported gap. This startup check did not produce a real Auditd alert. An in-memory replay with the installed code and the collector identity grouped 32,831 events from two real archives, resulting in 308 Warning alerts, 1,232 retained raw records and 308 local security queue entries. The replay made no Discord call. The regression suite also covers the Critical route and automatic investigation handoff.

| Collector sample | CPU over 20 seconds, one core | Memory | SQLite and WAL |
| --- | ---: | ---: | ---: |
| SSH and health | 0.54% | 34.6 MiB | 409 KiB |
| SSH, health and Auditd | 0.87% | 34.8 MiB | 1,056 KiB |

The first natural rotation after activation was observed at 16:50 UTC. The previous inode became `audit.log.1` and the collector advanced to the new inode without recording a gap. The collector could read both files and could not write either. Both files retained `adm` ownership. The stored resume bytes matched the new file exactly, and SQLite `quick_check` passed. Falco, Auditd, the collector and the Codex socket remained active. A natural Hostinger event at 16:34 UTC was also classified as known without a notification after Auditd activation.

For an Auditd-only rollback, restore the saved `config.toml` and restart only the collector. Keep the current SQLite database and its evidence. The ACL withdrawal procedure is separate.

### Evidence and remaining coverage

- Historical replay of 169,771 Auditd records grouped them into 70,283 events and found 741 detection candidates, including 723 Netfilter records. SSH replay recognized 62 successful events from the trusted OpenSSH unit and executable. There were no SSH failure matches in that sample.
- The SQLite migration succeeded twice on a protected copy of the running state. It preserved 28 events, 15 delivery receipts, six investigations, the Hostinger marker and the Falco cursor. Integrity and foreign-key checks passed. The copy was removed.
- The local systemd probes and existing Falco endpoint were exercised on the VPS. The regression suite passed 42 tests and skipped the optional native journal fixture. Rotation, outage, threshold, linked evidence and Discord interaction tests use isolated fixtures. The first rollout enabled SSH and component health. A second approved rollout enabled the Auditd reader after the ACL and controlled rotation checks.
- Existing audit watches do not prove coverage for all cron directories, user units, journald and rsyslog configurations, or deletions of journal files. Any additional watches need a separate approved change. A missing cursor or a rewritten audit trail shows a continuity loss. It may not identify which process caused it.
- The installed Falco stream-redirection rule applies to containers. The installed outbound SSH rule covers a limited host case on selected ports. A host-only variant of the stable redirection rule can be reviewed and validated separately from this collector change. [Falco default rules](https://falco.org/docs/reference/rules/default-rules/)
- The audit-file reader supports the target host's raw local format, plain numbered rotations and x86-64 or compat x86 syscall identities. The bounded cross-source match favors separate alerts when the evidence is ambiguous. A same-context replacement of the Hostinger payload remains a classifier limitation.

## Mission 08 collection and notification reliability

### Auditd progress

Every cycle reads up to 128 lines and then processes up to 128 eligible event groups before yielding. Explicit end markers take precedence, including during replay. Groups without an end marker require three seconds of inactivity. While the reader is catching up, the timestamp of the last record read must also be more than three seconds ahead of the group. This extra check protects partial groups when reading older files across a restart. Missing end markers remain a heuristic. Large source clock changes or substantially out-of-order lines can affect grouping.

### Netfilter notifications

The first attributed change enters the security queue immediately after classification. Further changes in the same 15-second window create one summary. Both event time and collection time must fit the window. A summary waits for delivery of the first alert, survives a restart and counts the first event exactly once. It shows the time range, distinct process count and operation totals. The summary identifies the first additional event for investigation. Use the local event and evidence tables to review the full group. The two notification IDs are linked by `netfilter_bursts`. The report still counts each event.

Cross-process grouping requires a single successful matching syscall, a shared non-init parent PID, matching real and effective UIDs, login UID, session, xtables executable, command, network family, standard table and priority. Both login UID and session may be explicitly unset for a service. Numeric suffixes on standard table names are ignored for this comparison. Process ancestry and timing are evidence of related activity, not proof of authorization. Different or incomplete identities stay separate. Standalone Netfilter records without a syscall retain the previous three-second same-PID grouping for identical command, table and family.

### Reading /status

- Each reader reports the delay measured at its latest observation. The sample stays fixed while the source is idle. Check the last entry time alongside it. Clock skew can distort the delay.
- Auditd shows staged event and line counts and the age of the oldest staged line. This excludes unread file data. The advisory saturation indicator requires at least two batches (256 lines) and two quiet periods (six seconds). These initial thresholds reflect the reader limits. Calibrate them against normal traffic before using them as service objectives.
- Discord shows pending notification count, maximum time past the original due time and the last successful delivery delay. Deliberate grouping windows are excluded. Retry time counts toward the delay.

### Upgrade and rollback

After approval, [back up](#back-up) SQLite and the installed modules. Install `audit_source.py`, `monitoring.py`, `main.py` and `discord_actions.py` together and restart only the collector. No additional settings or source permissions are required. Check the four Discord channels, reader progress and queue ages. The schema adds indexes, a nullable read delay, burst metadata and the last delivery time per route. For rollback, let queued summaries drain first where possible. Restore the previous four modules together and restart the collector with the current database. An older collector can send a pending summary as an ordinary grouped event without the full breakdown.

## Mission 09 journal batches and storage

Falco, SSH and systemd journal readers process up to 32 entries in one SQLite transaction. Each reader checks a five-millisecond budget between entries, commits its final cursor with all evidence and queue changes, then yields to the event loop. A single slow entry or disk sync can exceed that budget. Idle polling and the separate Auditd reader retain their existing behavior.

The store keeps WAL, full synchronization and foreign keys enabled. On interruption, the next reader resumes from the last committed cursor. Uncommitted entries must still be available in journald for replay. Check the continuity indicators in `/status` after restart.

Known SSH and Hostinger events retain their stored classification even when profiles change. They remain available for manual investigations and have separate counts in `/report`. Informational and Debug events count toward ordinary event totals but do not enter the delivery queue. Grouped notices count once per original event. The latest alert in `/status` uses the same inclusion rule as those totals.

### Comparing replay performance

Run the synthetic benchmark from the repository root with the collector dependencies installed.

```sh
PYTHONPATH=. .venv/bin/python -B tests/benchmark_journal.py
```

The benchmark uses a fresh temporary SQLite file for each of five runs of 512 SSH successes. It reports throughput, the 95th percentile from entry selection to the next event-loop turn with committed queue data, and the longest delay between observer turns. Compare medians on the same host and filesystem using the same script. These timings exclude Discord network latency. No live journal, account or remote service is required.

### Updating an existing collector

Before an approved rollout, [back up](#back-up) SQLite and the installed collector files. Test the upgrade on a protected copy. Install the complete [collector module list](installation.md#2-install-the-application) together, including `persistence.py`, `migrations.py` and `notification_policy.py`. Earlier mission-specific file lists are historical. The worker, credentials, permissions and TOML need no changes.

Restart only the collector in the approved window. Verify reader progress, continuity, pending notifications and filtered totals. Mission 09 uses the same schema as Mission 08. For rollback, restore the previous collector modules as a set and restart the collector against the current database. Retain the live database to preserve recent evidence and delivery receipts.

## Mission 10 investigation and collection recovery

### Recovering an investigation

Use the configured operator account in the private assistant channel. Run `/status` and use the **alert ID** for retries. The response shows the latest failed analysis and the latest completed result whose publication exhausted its attempts. Both commands require investigations to be enabled.

| Observation | Operator action |
| --- | --- |
| Queued, running or retrying automatically | Wait. Another request preserves the existing job, attempt count and schedule. |
| Analysis timed out | Check collector load or worker response time as indicated. Once automatic retries end, use `/investigate alerte:<alert-id>` to retry the same job. |
| Worker unavailable | Check the worker socket and the approved preflight procedure. Retry the analysis once the worker is available. |
| Analysis failed and its diagnostic could not be published | Check the failure reason in `/status`. Use `/investigate` after correcting the cause. There is no completed result to resend. |
| Analysis completed, publication exhausted | Check the investigations channel and bot access. If the result is absent, use `/republish alerte:<alert-id>`. |

Republication resets only the publication counter and failure flag. It preserves any remaining backoff, the validated result, evidence, completion time and investigation ID. A pending or acknowledged publication cannot be rearmed. A lost Discord acknowledgement can still leave a visible message, so check the channel to avoid duplicates. Ordinary retention applies to exhausted jobs. Failure guidance uses fixed labels and never echoes arbitrary worker errors.

### Reading a gap

A warning identifies the source, cause and last previously observed entry time if available. The warning timestamp is when the reader detected a break. Use `/status` to see whether that source has since committed another observation. A successful health check alone leaves recovery unconfirmed. Silent sources may stay unconfirmed until a new entry arrives.

Journal readers seek the next available entry after a missing cursor. Auditd checks the saved file identity and preceding bytes, then reads from the beginning of the rewritten file or the oldest available file if the original disappeared. An oversized line or an incomplete line in a rotated file also raises a warning. A partial line in the active file can still be completed.

Treat the interval as potentially incomplete during an investigation. The previous entry time comes from the source, while detection and recovery use the collector clock. Replay can encounter older entries. These timestamps cannot establish the exact number of missing events or prove that missing evidence was recovered. Native cursors and file anchors remain local.

### Upgrading from Mission 09

Before an approved rollout, [back up](#back-up) the database and installed modules. Install the [complete collector module list](installation.md#2-install-the-application) together and restart only the collector in the approved window. The startup migration adds three nullable columns to `source_health` for the cause, previous entry time and first confirmed resumption. Earlier gaps have unknown recovery history. No worker, credentials or TOML changes are needed.

Verify `/status`, existing queues and guild registration of `/republish` without triggering a resend. To roll back, restore the Mission 09 modules together and restart the collector. Keep the live database and its additional columns. Already queued publications can still run and messages already delivered cannot be recalled by rolling back.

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
