# Agentic Cyber Defense

**Linux security monitoring. AI-assisted investigations. Human-controlled response.**

Agentic Cyber Defense is a lightweight monitoring system for a single Linux host. Falco detects suspicious activity at runtime. A Python collector can also monitor SSH, Auditd and systemd events. It preserves evidence in SQLite and sends prioritized alerts to a private Discord server.

An isolated Codex worker can help an operator investigate a stored alert. It receives selected metadata, separates observations from hypotheses and suggests checks. **The operator verifies the findings and decides whether to act.** The service never performs remediation.

[In action](#in-action) · [Architecture](#architecture) · [Quick start](#prerequisites-and-quick-start) · [Discord controls](#discord-controls) · [Validation](#testing-and-validation)

## Why Agentic Cyber Defense?

Was a change to a Falco service unit authorized maintenance or an attempt to disable monitoring? Falco and Auditd can both report the operation. When the collector can match the records unambiguously, it keeps both on the host and sends one notification. The operator can then request context without giving an AI agent access to the logs.

## In action

![Synthetic Critical Falco alert and inconclusive assessment citing one linked Auditd record. The hourly report counts one alert and one investigation.](docs/assets/falco-investigation-example.png)

*Offline illustration based on the [correlation fixture](tests/test_mission07.py) and a [mock response](tests/test_mission06.py). The excerpts use English labels for readability. Live bot messages and analyses are in French.*

**Critical** is the rule priority. **Inconclusive** is the assessment. Both records point to the same operation, but neither establishes whether someone approved it.

## What the collector monitors

| Source | Signals | Availability |
| --- | --- | --- |
| Falco via journald | Standard Falco rules plus [local rules](deploy/falco/04-local-tampering.yaml) for changes to standard OpenSSH authorized-key paths, Falco configuration and Falco units | Primary source |
| OpenSSH via journald | Successful logins and repeated authentication failures from one address, defaulting to five failures in five minutes | Opt-in |
| Auditd files | Selected account, privilege, persistence, firewall and logging changes. The collector distinguishes opening a file for writing from confirming a change. | Opt-in, subject to audit policy |
| systemd and health probes | Service failures, recoveries and collection gaps. Checks cover Falco, Auditd, journald and the worker socket. | Opt-in |

By default, every successful SSH login triggers a notification. Optional [SSH profiles](docs/operations.md#known-ssh-logins) keep a matching login local when the account, exact source IP and ED25519 fingerprint agree and no recent failure was recorded from that address. The collector retains the original evidence and reports these logins separately.

**Emergency, Alert and Critical** go to the critical-alerts channel. **Error, Warning and Notice** go to security-alerts. Informational and Debug stay local. The collector groups recurring Falco notices. For [attributed Netfilter bursts](docs/operations.md#mission-08-collection-and-notification-reliability), it queues the first alert immediately and summarizes related changes after 15 seconds. Individual records stay available.

The optional [Hostinger profile](docs/operations.md#mission-07--hostinger-telemetry-tuning) keeps exact matches in SQLite, counts them separately and skips notification and automatic investigation. Manual review remains available. The profile checks execution context and command-line hashes. A replacement payload with identical metadata could still match.

## Architecture

```mermaid
flowchart TB
    subgraph host["Linux telemetry"]
        F["Falco · modern eBPF<br/>JSON via journald"]
        S["SSH and systemd<br/>via journald"]
        A["Auditd files"]
    end
    subgraph local["Collector"]
        C["Python collector<br/>Correlate, deduplicate<br/>and route by priority"]
        DB[("Local SQLite<br/>Raw evidence and queues")]
        B["Discord bot<br/>Manual and automatic<br/>investigation requests"]
        P["Pseudonymize context<br/>and validate replies"]
        C <--> DB
        C <-->|Alerts and requests| B
        C <-->|Jobs and findings| P
    end
    F --> C
    S -->|Opt-in| C
    A -->|Opt-in| C
    subgraph worker["AI worker"]
        W["Socket-activated service<br/>Separate systemd identity<br/>Codex CLI and tool sandbox"]
    end
    P -->|Minimized JSON via<br/>private Unix socket| W
    W -->|Structured reply| P
    subgraph external["External services"]
        M["ChatGPT / Codex"]
        D["Private Discord server"]
    end
    W <-->|HTTPS| M
    B -->|Alerts and<br/>validated findings| D
    D -->|Commands<br/>and buttons| B
    D <--> O["Operator review<br/>and manual response"]
```

Each journal reader tracks its own cursor. During catch-up, the collector commits [bounded batches](docs/operations.md#mission-09-journal-batches-and-storage) before yielding to Discord tasks. The [store](persistence.py) opens SQLite and applies [migrations](migrations.py) independently of Discord startup. The [notification policy](notification_policy.py) defines how stored classifications affect delivery and reports. The Auditd reader groups records by native event ID across numbered rotations. It links evidence to a recent alert from either local Falco rule only if exactly one event matches the operation, path, PID and effective UID within one second. Ambiguous matches produce separate alerts.

## Investigation workflow

Investigations are **disabled by default**. Once enabled, the collector queues automatic analysis after successful delivery to the critical channel, subject to an hourly limit. The diagram shows how an operator can request a skipped investigation. Manual requests also work for other stored alerts, including those without a Discord notification.

```mermaid
sequenceDiagram
    participant F as Falco
    participant C as Collector + SQLite
    participant W as Codex worker
    participant D as Discord
    actor O as Operator
    F->>C: Critical event<br/>via journald
    C->>C: Save evidence and cursor
    C->>C: Link matching Auditd records<br/>and deduplicate
    C->>D: Send critical alert
    D-->>C: Delivery receipt
    alt Automatic investigation within hourly limit
        C->>C: Queue analysis
    else Limit reached, operator requests manual review
        O->>D: Investigate or<br/>/investigate
        D->>C: Forward interaction
        C->>C: Authorize and requeue<br/>the skipped job
    end
    C->>C: Collect bounded context<br/>and pseudonymize
    C->>W: JSON over Unix socket
    W->>W: Check isolation<br/>and call Codex
    W-->>C: JSON or error
    alt Schema, IDs and references valid
        C->>D: Post findings in investigations
        D-->>O: Show assessment
        O->>O: Verify evidence<br/>and decide
    else Invalid output or failure
        C->>C: Retry within limit
        C->>D: Report failure if retries run out
    end
```

The collector searches the five minutes before and after the event. It can include related SSH, sudo and audit journal metadata, plus a snapshot of a live process if its identity is verifiable. For recent alerts, the window may be incomplete. The [example configuration](config.example.toml) sets 30 days of event retention, a 16 KiB context limit and six automatic investigations per hour when enabled.

## Security by design

| Boundary | Control and operational consequence |
| --- | --- |
| Local evidence | The collector owns SQLite and reads the system journal. Direct Auditd access needs a separate [read-only access review](docs/operations.md#optional-auditd-access). Protect the database, journal, investigations and backups outside Git. |
| Discord | A systemd credential supplies the bot token. Mentions are disabled and selected fields are masked, but alerts can still include hostnames, usernames and source addresses. Restrict all four channels. |
| Model input | [Context selection](evidence.py) replaces paths, account names and addresses with per-investigation aliases. Timestamps, numeric IDs and top-level directories can remain. Linked Auditd records contribute a reference and count. Raw messages, commands and the reference map stay local. |
| Worker isolation | A collector-owned [Unix socket](deploy/agentic-defense-ai.socket) uses mode `0600`. The [worker unit](deploy/agentic-defense-ai@.service) runs under a separate dynamic identity with no capabilities, restricted mounts and private ChatGPT state. |
| Tool sandbox | The [worker](codex_worker.py) rejects requests if its isolation checks fail. Tools have a read-only synthetic workspace and no network access. The CLI itself requires outbound HTTPS. |
| Output | The collector [checks](dfir.py) the JSON schema, both IDs, cited evidence references and MITRE technique ID format. A valid reference can still support a mistaken inference. |
| Recovery | SQLite persists checkpoints, delivery receipts and queues. Alert delivery retries independently of analysis. Analysis and result publication have separate attempt limits. |

## Engineering decisions and technology stack

| Choice | Trade-off |
| --- | --- |
| Falco modern eBPF and Auditd | Falco supplies runtime signals on compatible kernels. Auditd can corroborate an operation, but coverage depends on installed watches and access to sensitive logs. |
| Python, asyncio, libsystemd and SQLite | Native journal cursors and a local database let one service coordinate readers and delivery without a separate broker. Evidence and queue durability depend on the monitored host. |
| discord.py and private Discord channels | The operator can move from an alert to a review in the same interface. Delivery depends on Discord availability and channel permissions. |
| systemd socket activation and Codex CLI | A private Unix socket restricts access to the collector account without opening a listening TCP port. One worker handles one request at a time, so bursts can delay results. |
| Passive analysis | The worker can propose checks from limited context. A human must verify the evidence and carry out any response, even for urgent alerts. |

## AI-assisted development and human judgement

**During development**, the [initial implementation](https://github.com/alexCoding42/agentic-cyber-defense/commit/0f8a5868dc841fb4b3ec7eca536d27f9396ac7b1) and merged work on [telemetry filtering](https://github.com/alexCoding42/agentic-cyber-defense/pull/1), [monitoring coverage](https://github.com/alexCoding42/agentic-cyber-defense/pull/2) and [classifier tests](https://github.com/alexCoding42/agentic-cyber-defense/pull/3) credit Codex with implementation, tests and documentation.

**The project owner** retains approval authority over changes to access rights and production rollouts. The [staged rollout](docs/operations.md#staged-upgrade-and-rollback) required separate approval for audit log access. Before activation, [access checks](docs/operations.md#auditd-access-verification) verified that the collector could read rotated files and could not write to them.

**At runtime**, Codex proposes a verdict, risk, confidence, hypotheses, limitations and actions for review. The operator checks the original evidence, considers legitimate explanations and owns the response decision.

## Prerequisites and quick start

The reference deployment uses Ubuntu 24.04 x86-64, Python 3.12, systemd 255, SQLite, libsystemd, systemd-resolved, Auditd and Falco 0.45.2 with a modern eBPF-compatible kernel. Investigations use Codex CLI 0.172.0, its Linux sandbox helper and a ChatGPT account with Codex access. Allow outbound HTTPS to Discord and, for investigations, ChatGPT.

Follow the [installation guide](docs/installation.md) for the full commands and checks.

1. Prepare Falco with its standard rules, container metadata plugin, local rules and JSON output to journald. Install the [pinned dependencies](requirements.txt) and service units under the documented identities.
2. Configure a private Discord server with four restricted text channels. Set all seven IDs in a host-side copy of [the template](config.example.toml). Keep the token in the systemd credential file.
3. For investigations, verify the CLI and sandbox helper, sign in under the worker identity and run the socket preflight before setting `enabled = true` under `[investigations]`.
4. Start the collector and check `/status`. Enable additional readers individually after checking access and rotation. New readers start at the current position.

## Discord controls

Only the configured member of the private server can interact. Use guild-scoped slash commands in the assistant channel and buttons on tracked bot messages in the two alert channels.

| Control | Behavior |
| --- | --- |
| `/status` | Shows source and unit health, read and delivery delays, Auditd backlog, the latest gap per source, the latest alert and [investigation recovery steps](docs/operations.md#mission-10-investigation-and-collection-recovery). A listening socket alone cannot confirm model availability. |
| `/investigate alerte:<alert-id>` | Requests analysis of a stored alert when enabled. Repeated requests return the existing job or requeue a failed or skipped job. |
| `/republish alerte:<alert-id>` | Retries publication of a completed analysis after all automatic attempts failed. Check the investigations channel first. The worker does not run again. |
| `/report periode:<1h\|6h\|24h\|7d>` | Counts alerts by priority and source, known SSH logins, known Hostinger activity, successful investigations and acknowledgements. |
| **Investigate** | Requests analysis of the original alert. |
| **Acknowledge** | Records when the operator first acknowledged the notification. |

## Testing and validation

The [test workflow](.github/workflows/tests.yml) runs on pull requests and pushes to main. It requires the native journal fixture and fails on skipped tests. [Mission 08 tests](tests/test_mission08.py) exercise sustained ingestion, burst summaries, recovery and queue metrics.

The [Mission 09 tests](tests/test_mission09.py) cover interrupted batches, schema upgrades and mixed alert histories. The [Mission 10 tests](tests/test_mission10.py) cover retry authorization, publication failures and continuity after rotation or truncation. Run the Python unittest suite from the repository root.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -B -m unittest discover -s tests -v
```

- **Automated tests** use synthetic events, temporary SQLite databases and mocked Discord and Codex interactions. They exercise [routing and retries](tests/test_service.py), [context limits, worker checks and response validation](tests/test_mission06.py), and [correlation, rotation and recovery](tests/test_mission07.py).
- **Native journal integration** checks cursor resume and gap detection with generated journal files. Install `systemd-journal-remote` on the test host or set `SYSTEMD_JOURNAL_REMOTE` to its absolute executable path. Otherwise this test is skipped.
- **Recorded deployment checks** include [real SSH alerts delivered to Discord and a worker preflight without a model call](docs/operations.md#first-rollout-evidence), plus [natural Auditd rotation](docs/operations.md#auditd-activation-evidence). The Auditd replay used an isolated queue and made no Discord calls.

## Limitations

- One host, one Discord guild, one authorized operator and one concurrent worker. Bot messages and assessments are in French.
- Source retention, missing cursors and the local audit policy limit reconstruction. The Auditd reader targets raw local files, plain numbered rotations and x86-64 or compatible x86 syscall IDs.
- The [proposed host shell rule](docs/operations.md#detection-rules-for-separate-review) is inactive. Existing watches leave [coverage gaps](docs/operations.md#evidence-and-remaining-coverage), including some logging and persistence paths.
- Discord or Codex outages can delay or prevent delivery. Investigations require a valid ChatGPT session and a successful sandbox preflight. Findings can be incomplete or wrong. All remediation is manual.

## Documentation

[Installation](docs/installation.md) · [Operations and troubleshooting](docs/operations.md) · [Detection coverage](docs/operations.md#mission-07--coverage-extensions) · [Backup](docs/operations.md#back-up) · [Restore and rollback](docs/operations.md#restore-or-roll-back)
