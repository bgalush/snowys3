"""Environment, tool discovery, and network helpers for SnowyS3 conformance suites."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CONFORMANCE_DIR.parent.parent
DEFAULT_SNOWY_BIN = REPO_ROOT / "target" / "snowy"


class ConformanceError(RuntimeError):
    """Raised when a conformance precondition, process, or assertion fails."""


def load_dotenv(path: Path | None = None) -> None:
    """Populate unset environment variables from a local `.env` file if present."""
    target = REPO_ROOT / ".env" if path is None else path
    if not target.is_file():
        return
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        parsed = _parse_dotenv_line(raw_line)
        if parsed is not None:
            key, value = parsed
            os.environ.setdefault(key, value)


def _parse_dotenv_line(raw_line: str) -> tuple[str, str] | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("export "):
        line = line[len("export ") :].lstrip()
    if "=" not in line:
        return None
    key, raw_value = line.split("=", 1)
    key = key.strip()
    if not key:
        return None
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return key, value


def resolve_tool(name: str, *, required: bool = False) -> Path | None:
    """Resolve an executable path directly, via `mise which`, or via `PATH`."""
    if "/" in name:
        candidate = Path(name)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        if required:
            raise ConformanceError(f"Required executable not found: {name}")
        return None

    mise_bin = shutil.which("mise")
    if mise_bin:
        proc = subprocess.run(
            [mise_bin, "-C", str(REPO_ROOT), "which", name],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            resolved = Path(proc.stdout.strip())
            if resolved.is_file() and os.access(resolved, os.X_OK):
                return resolved

    found = shutil.which(name)
    if found:
        return Path(found)
    if required:
        raise ConformanceError(f"Required command not found in PATH: {name}")
    return None


def require_executable(path: Path, hint: str) -> Path:
    """Ensure a binary exists and is executable."""
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ConformanceError(f"Binary not executable at {path} ({hint})")
    return path


def pick_free_ports(count: int) -> list[int]:
    """Allocate `count` distinct free loopback TCP ports."""
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        ports: list[int] = []
        for sock in sockets:
            port = sock.getsockname()[1]
            if not isinstance(port, int):
                raise ConformanceError(f"Unexpected socket port type: {port!r}")
            ports.append(port)
        return ports
    finally:
        for sock in sockets:
            sock.close()


def pick_free_port() -> int:
    """Allocate a single free loopback TCP port."""
    return pick_free_ports(1)[0]


def isolated_env(
    home_dir: Path,
    xdg_dir: Path,
    *,
    strip_prefixes: tuple[str, ...] = ("SNOWY_",),
    strip_keys: tuple[str, ...] = (),
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a subprocess environment isolated from host Snowy/AWS config."""
    env = dict(os.environ)
    for key in list(env):
        if key in strip_keys or any(key.startswith(prefix) for prefix in strip_prefixes):
            del env[key]
    env["HOME"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(xdg_dir)
    if extra:
        env.update(extra)
    return env


def git_shallow_checkout(repo_url: str, ref: str, dest: Path) -> str:
    """Shallow-fetch a pinned Git commit SHA into `dest` and return HEAD SHA."""
    git_bin = resolve_tool("git", required=True)
    assert git_bin is not None
    dest.mkdir(parents=True, exist_ok=True)
    for args in (
        ["init", "-q", str(dest)],
        ["-C", str(dest), "remote", "add", "origin", repo_url],
        ["-C", str(dest), "fetch", "--depth", "1", "origin", ref],
        ["-C", str(dest), "checkout", "-q", "FETCH_HEAD"],
    ):
        run_checked([str(git_bin), *args])
    return run_checked([str(git_bin), "-C", str(dest), "rev-parse", "HEAD"]).strip()


SENSITIVE_FLAGS: frozenset[str] = frozenset({"--token", "--secret-key", "--password", "--api-key"})


def redact_command(cmd: list[str]) -> str:
    """Format argv for error output while masking sensitive flag values."""
    redacted: list[str] = []
    mask_next = False
    for arg in cmd:
        if mask_next:
            redacted.append("<redacted>")
            mask_next = False
            continue
        if arg in SENSITIVE_FLAGS:
            redacted.append(arg)
            mask_next = True
            continue
        matched_prefix = next(
            (flag for flag in SENSITIVE_FLAGS if arg.startswith(f"{flag}=")), None
        )
        if matched_prefix is not None:
            redacted.append(f"{matched_prefix}=<redacted>")
        else:
            redacted.append(arg)
    return " ".join(redacted)


def run_checked(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    stdin_text: str | None = None,
) -> str:
    """Run a command, capturing output and raising `ConformanceError` on failure."""
    completed = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise ConformanceError(
            f"Command failed (exit {completed.returncode}): {redact_command(cmd)}\n"
            f"stdout: {completed.stdout}\n"
            f"stderr: {completed.stderr}"
        )
    return completed.stdout
