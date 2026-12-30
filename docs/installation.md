# Installation

These commands target a fresh Ubuntu 24.04 host. Run them from the checkout. For an existing installation, take a backup and follow the [Mission 10 upgrade procedure](operations.md#mission-10-investigation-and-collection-recovery) before replacing files or restarting units.

## 1. Prepare the host

Install Python 3.12 with `python3.12-venv`, SQLite, libsystemd, systemd-resolved, and Auditd. Install Falco with the modern eBPF driver, its standard rules, and the container metadata plugin enabled. The custom rules use the plugin's container fields. The collector matches `falco-modern-bpf.service` by its exact unit name. The worker unit expects `/run/systemd/resolve/stub-resolv.conf`; verify this path before enabling the socket. [Falco package installation](https://falco.org/docs/setup/packages/)

Install Falco's JSON output configuration and the two project rules. Confirm that the distribution's `rules_files` includes `/etc/falco/rules.d`. The sample health and metrics listener binds to loopback. Apply these files and any Falco restart in a maintenance window.

```sh
sudo install -D -m 0644 deploy/falco/99-agentic-defense.yaml /etc/falco/config.d/99-agentic-defense.yaml
sudo install -D -m 0644 deploy/falco/04-local-tampering.yaml /etc/falco/rules.d/04-local-tampering.yaml
sudo install -D -m 0644 deploy/falco/falco-modern-bpf.service.d/99-journal.conf \
  /etc/systemd/system/falco-modern-bpf.service.d/99-journal.conf
falco -c /etc/falco/falco.yaml -V deploy/falco/04-local-tampering.yaml
```

Review [the generic Auditd rules](../deploy/auditd/forensics.example.rules) against the approved host audit policy. Check watched paths and architecture coverage before changing any rules. Mission 07 can read `/var/log/audit/audit.log` and its numbered rotations directly. The reader is opt-in. Follow the [separate access review](operations.md#optional-auditd-access) before granting it read access. When journald receives `_TRANSPORT=audit`, it can still provide context for investigations.

## 2. Install the application

Create the collector account once. The service uses this account and receives `systemd-journal` as a supplementary group from systemd. The worker account and its directories are managed separately by systemd.

```sh
sudo adduser --system --group --no-create-home agentic-defense
sudo install -d -m 0755 /opt/agentic-cyber-defense /opt/agentic-defense-ai/bin \
  /opt/agentic-defense-ai/codex-resources
sudo install -m 0644 main.py journal.py dfir.py evidence.py investigations.py discord_actions.py monitoring.py audit_source.py \
  persistence.py migrations.py notification_policy.py /opt/agentic-cyber-defense/
sudo install -m 0644 codex_worker.py dfir.py /opt/agentic-defense-ai/
sudo python3.12 -m venv /opt/agentic-cyber-defense/venv
sudo /opt/agentic-cyber-defense/venv/bin/python -m pip install -r requirements.txt
sudo install -m 0644 deploy/*.service deploy/*.socket /etc/systemd/system/
```

Download the official Linux x86-64 Codex CLI 0.172.0 and bwrap assets. Verify them against their published digests or signatures. Extract the Codex and bwrap executables into a temporary directory, then install them as root-owned executable files at `/opt/agentic-defense-ai/bin/codex` and `/opt/agentic-defense-ai/codex-resources/bwrap`. Verify the installed CLI reports `codex-cli 0.172.0`. [Codex CLI 0.172.0 release and assets](https://github.com/openai/codex/releases/tag/rust-v0.172.0)

## 3. Configure Discord

Create a dedicated bot application and install it in a private server with the `bot` and `applications.commands` scopes. Leave privileged gateway intents disabled. Restrict the alert, investigations, and assistant text channels to the operator and the bot. Grant `View Channel` in all four, and `Send Messages` and `Embed Links` in both alert channels and the investigations channel. [Discord OAuth2](https://docs.discord.com/developers/topics/oauth2) · [Discord permissions](https://docs.discord.com/developers/topics/permissions)

Enable Discord Developer Mode and copy the seven IDs into the TOML as integers. Use a hidden terminal prompt to enter the bot token directly on the host. The token command refuses to overwrite an existing file.

```sh
sudo install -d -o root -g agentic-defense -m 0750 /etc/agentic-cyber-defense
sudo install -o root -g agentic-defense -m 0640 config.example.toml \
  /etc/agentic-cyber-defense/config.toml
sudoedit /etc/agentic-cyber-defense/config.toml

sudo /bin/bash --noprofile --norc -c '
  set +x
  set -e -o noclobber
  umask 077
  IFS= read -rs -p "Discord bot token: " discord_setup_token </dev/tty
  printf "\n" >/dev/tty
  [[ -n "$discord_setup_token" ]]
  printf "%s\n" "$discord_setup_token" > /etc/agentic-cyber-defense/discord_token
  unset discord_setup_token
'
```

## 4. Sign in to ChatGPT as the isolated worker

Enable device-code authentication in the ChatGPT account or workspace if required. Sign in from a trusted interactive terminal before the worker socket is enabled. The transient systemd unit uses the same dynamic identity and state directory as the worker. Complete the displayed device flow in your browser and keep the one-time code private. [Codex authentication](https://learn.chatgpt.com/docs/auth#login-on-headless-devices)

```sh
sudo systemd-run --pty --wait --collect --unit=agentic-defense-ai-login \
  --property=DynamicUser=yes --property=User=agentic-defense-ai \
  --property=StateDirectory=agentic-defense-ai --property=StateDirectoryMode=0700 \
  --property=UMask=0077 --property=NoNewPrivileges=yes \
  --setenv=CODEX_HOME=/var/lib/agentic-defense-ai \
  /opt/agentic-defense-ai/bin/codex login --device-auth \
  -c 'forced_login_method="chatgpt"' -c 'cli_auth_credentials_store="file"'
```

The CLI manages the session in `/var/lib/agentic-defense-ai/auth.json`. Keep this file readable only by the worker identity. The socket preflight verifies filesystem and tool-network confinement without a Codex request. Start the reference Falco unit and the isolated socket, then run the preflight as the collector account.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now falco-modern-bpf.service agentic-defense-ai.socket
sudo -u agentic-defense /usr/bin/python3 -I -B - <<'PY'
import socket

with socket.socket(socket.AF_UNIX) as peer:
    peer.settimeout(20)
    peer.connect("/run/agentic-defense-ai.sock")
    peer.sendall(b'{"timeout":12,"context":{"preflight":true}}\n')
    with peer.makefile("rb") as response:
        assert response.readline() == b'{"preflight":true}\n', "Worker preflight failed"
PY
```

Set `enabled = true` in the `[investigations]` table only after preflight and sign-in succeed. The default keeps investigation disabled. Start the collector and verify `/status` in the assistant channel. The collector may send newly collected alerts when started.

```sh
sudo systemctl enable --now agentic-cyber-defense.service
systemctl is-active falco-modern-bpf.service agentic-defense-ai.socket agentic-cyber-defense.service
```

## 5. Enable the additional sources

Enable `ssh_enabled` and `health_enabled` in the existing `[monitoring]` table after checking the SSH and systemd journal sources. Enable `audit_enabled` only after confirming the collector can read the audit trail without write access. First startup starts each new reader at the current position. It keeps the existing Falco cursor and Hostinger setting. Use the [operations guide](operations.md#staged-upgrade-and-rollback) to apply and verify a change to an existing deployment.
