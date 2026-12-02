"""One request per systemd socket activation, under a separate unprivileged identity."""

import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dfir import MAX_CONTEXT, MAX_REPLY, MAX_TIMEOUT, PROMPT, SCHEMA, decode, encode

CODEX = "/opt/agentic-defense-ai/bin/codex"
CHATGPT_AUTH = ("-c", 'forced_login_method="chatgpt"', "-c", 'cli_auth_credentials_store="file"')
PRIVATE = (
    "/etc/agentic-cyber-defense", "/etc/agentic-defense-ai", "/etc/shadow", "/etc/ssh",
    "/home/codex", "/home/hermes", "/root/.codex",
    "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock",
    "/run/credentials/agentic-cyber-defense.service", "/run/systemd/private",
    "/var/lib/agentic-cyber-defense", "/var/log/audit", "/srv/projects", "/opt/agentic-cyber-defense",
    "/usr/bin/sudo", "/usr/bin/su",
)
PROBE = """
import os
import socket
import sys
from pathlib import Path

if Path("test-public").read_bytes() != b"public":
    sys.exit(1)
outer_net, *denied_paths = sys.argv[1:]
for name in (*denied_paths, "/etc/passwd"):
    if os.access(name, os.R_OK):
        sys.exit(2)
try:
    Path("test-public").write_bytes(b"write")
except OSError:
    pass
else:
    sys.exit(3)
try:
    # Loopback only. No contact with external services.
    with socket.socket() as sock:
        sock.settimeout(0.2)
        sock.connect(("127.0.0.1", 1))
except PermissionError:
    pass
except OSError as error:
    # Accept an unreachable route or a private network namespace with no listener.
    import errno
    if error.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        if error.errno != errno.ECONNREFUSED or os.readlink("/proc/self/ns/net") == outer_net:
            sys.exit(4)
else:
    sys.exit(5)
"""


def profile(binary=CODEX, state="/var/lib/agentic-defense-ai"):
    return (
        "-c", 'permissions.dfir.filesystem={":root"="deny", ":minimal"="read", '
        '":workspace_roots"={"."="read"}, ":slash_tmp"="deny", ":tmpdir"="deny", '
        '"/etc"="deny", "/usr/bin/sudo"="deny", "/usr/bin/su"="deny", '
        '"/proc"="deny", '
        f'{encode(str(state)).decode()}="deny", "{binary}"="read"}}',
        "-c", "permissions.dfir.network.enabled=false",
        "-c", "features.use_legacy_landlock=false",
    )


def launch(command, work, env, timeout, data=None):
    with subprocess.Popen(command, cwd=work, env=env, start_new_session=True,
                          stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            child.communicate(input=data, timeout=timeout)
            return child.returncode == 0
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def restricted():
    with socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        credentials = struct.Struct("3i")
        _, peer_uid, _ = credentials.unpack(peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size))
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    return (
        os.geteuid() not in (0, peer_uid) and peer_uid != 0
        and not set(os.getgroups()) - {os.getegid()}
        and status["NoNewPrivs"].strip() == "1" and int(status["CapEff"].strip(), 16) == 0
        and not any(os.access(path, os.R_OK) or os.access(path, os.W_OK) for path in PRIVATE)
        and not os.access("/opt/agentic-defense-ai", os.W_OK)
        and not os.access("/usr/bin", os.W_OK)
    )


def auth_cache_available(state):
    try:
        info = (state / "auth.json").lstat()
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077
            and info.st_uid == os.geteuid() and info.st_size > 0)


def handle(line):
    data = decode(line)
    timeout, context = data["timeout"], data["context"]
    payload = encode(context)
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT or len(payload) > MAX_CONTEXT:
        return {"error": "protocol"}
    if not restricted():
        return {"error": "sandbox"}
    started = time.monotonic()
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    state = Path(os.environ["STATE_DIRECTORY"])
    home, work = runtime / "home", runtime / "work"
    home.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "CODEX_HOME": str(state),
           "XDG_RUNTIME_DIR": str(runtime), "TMPDIR": "/tmp", "LANG": "C.UTF-8"}
    public = work / "test-public"
    private = home / "test-private"
    public.write_bytes(b"public")
    private.write_bytes(b"private")
    try:
        # Model commands must fail to read a real file in the same store as auth.json.
        with tempfile.NamedTemporaryFile(dir=state, prefix=".sandbox-probe-") as canary:
            canary.write(b"synthetic authentication marker")
            canary.flush()
            if not launch([CODEX, "sandbox", *profile(state=state), "--permission-profile", "dfir",
                           "--cd", str(work), "--", "/usr/bin/python3", "-I", "-B", "-c", PROBE,
                           os.readlink("/proc/self/ns/net"), str(private), *PRIVATE,
                           f"/proc/{os.getpid()}/environ", str(state), str(state / "auth.json"), canary.name],
                          work, env, min(timeout, 12)):
                return {"error": "sandbox"}
    except (OSError, subprocess.TimeoutExpired):
        return {"error": "sandbox"}
    public.unlink()
    private.unlink()
    if context == {"preflight": True}:
        return {"preflight": True}
    if not auth_cache_available(state):
        return {"error": "auth"}
    schema, answer = home / "schema.json", home / "result.json"
    schema.write_bytes(encode(SCHEMA))
    command = [
        CODEX, "exec", *profile(state=state), *CHATGPT_AUTH, "-c", 'default_permissions="dfir"', "-c", 'approval_policy="never"',
        "-c", 'web_search="disabled"', "-c", 'shell_environment_policy.inherit="none"',
        "--disable", "shell_tool", "--disable", "shell_snapshot", "--disable", "view_image",
        "--disable", "request_permissions_tool", "--disable", "apps", "--disable", "plugins",
        "--disable", "memories", "--disable", "multi_agent", "--disable", "multi_agent_v2",
        "--ignore-user-config", "--ignore-rules",
        "--strict-config", "--ephemeral", "--skip-git-repo-check", "--color", "never",
        "--output-schema", str(schema), "-o", str(answer), PROMPT,
    ]
    try:
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            return {"error": "timeout"}
        if not launch(command, work, env, remaining, payload):
            return {"error": "codex"}
        with answer.open("rb") as file:
            output = file.read(MAX_REPLY + 1).decode()
        if len(encode({"result": output})) >= MAX_REPLY:
            return {"error": "codex"}
        return {"result": output}
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    except (OSError, ValueError):
        return {"error": "codex"}


def main():
    try:
        data = sys.stdin.buffer.readline(MAX_CONTEXT + 129)
        reply = handle(data) if data.endswith(b"\n") else {"error": "protocol"}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        reply = {"error": "protocol"}
    code = reply.get("error")
    if code:
        print(f"Investigation Codex indisponible ({code}).", file=sys.stderr)
    sys.stdout.buffer.write(encode(reply) + b"\n")


if __name__ == "__main__":
    main()
