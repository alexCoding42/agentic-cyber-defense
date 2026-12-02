# Agentic Cyber Defense

Agentic Cyber Defense monitors a Linux server for suspicious activity, routes Falco alerts to a private Discord server, and uses an isolated Codex worker for passive incident analysis. This release covers Missions 01–06.

## Architecture

1. **Falco and journald.** Falco's modern eBPF service emits JSON. The included rules detect changes to standard OpenSSH authorized-key paths and to Falco configuration and systemd units.
2. **Collector and Discord bot.** The Python service reads Falco's journal by cursor, persists events and notification queues in SQLite, suppresses duplicates, groups recurring notices, and retries delivery. Emergency, Alert and Critical go to the critical-alerts channel. Error, Warning and Notice go to the security-alerts channel.
3. **Investigation.** For a stored alert, the collector correlates bounded local context from Falco, audit events visible in journald, SSH, sudo and matching process metadata when available. It sends a minimized and pseudonymized JSON request to a private Unix socket. Successful validated analyses are posted to the investigations channel.
4. **Codex worker.** A socket-activated systemd service runs with a separate dynamic identity and an isolated ChatGPT session. Codex receives the prepared JSON and produces a structured, evidence-referenced assessment in French. Its suggestions are for a human operator to review and execute.

## Prerequisites and setup

The reference deployment uses Ubuntu 24.04 on x86-64, Python 3.12, systemd 255, Falco 0.45.2 in modern eBPF mode, Auditd, and Codex CLI 0.172.0 with its Linux sandbox helper. A compatible kernel, outbound HTTPS for Discord and ChatGPT, a private Discord server, and a ChatGPT account with Codex access are also required.

Follow the [installation guide](docs/installation.md) to install the pinned Python dependencies, configure the local journal sources, register the Discord bot, and sign in to ChatGPT using the isolated worker identity. Use the [operations guide](docs/operations.md) for administration, troubleshooting, backup, restore, and rollback.

## Discord controls

Interactions are restricted to the configured member and guild. Slash commands are accepted in the assistant channel. Buttons are accepted on tracked bot messages in the two alert channels.

| Control | Behavior |
| --- | --- |
| `/status` | Shows queued notifications, investigation status and publication failures. |
| `/investigate alerte:<alert-id>` | Queues an investigation of a stored alert when analysis is enabled. |
| `/report periode:<1h\|6h\|24h\|7d>` | Summarizes collected alerts and acknowledged notifications over the selected period. |
| **Investigate** | Queues an investigation from the original alert. |
| **Acknowledge** | Records acknowledgement of the alert notification. |

Delivered critical alerts can also trigger a rate-limited automatic investigation when enabled. The bot uses guild-scoped application commands and disables mentions in alert and investigation output.

## Security and isolation

- Keep the Discord token in the systemd credential file and keep the worker's ChatGPT session in its own protected systemd state directory. Store both on the host. Restrict access to the four Discord channels.
- The collector needs local journal access and owns the SQLite state. The Codex worker has a different identity, a private socket, no Linux capabilities, and filesystem restrictions. Its Codex tool sandbox denies host data outside the synthetic workspace and denies tool network access. The CLI itself needs outbound service access.
- The worker checks its isolation before processing input. Evidence fields and context size are limited, and the collector checks the output schema, alert identifiers and evidence references before publication. Keep the local database, journal, investigations and backups outside Git.

## Tests

Run from the repository root, using Python 3.12 and the pinned dependencies.

    python3.12 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -B -m unittest discover -s tests -v

Install the `systemd-journal-remote` package on the test host for the native journal fixture, or set `SYSTEMD_JOURNAL_REMOTE` to its absolute executable path. The suite uses synthetic data and mocked Discord and Codex calls.

## Limitations

This is a single-host, single-guild service with one authorized Discord operator and a single concurrent Codex worker. Investigation quality depends on the available journal, retention and correlation evidence. Codex or Discord outages may delay results. Codex requires a valid ChatGPT session and its sandbox preflight. French is the current language for bot messages and analyses. The service provides alerts and passive analysis without automated remediation.
