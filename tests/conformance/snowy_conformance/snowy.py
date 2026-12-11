"""Reusable SnowyS3 server process, CLI, and Control-Plane API harness."""

from __future__ import annotations

import dataclasses
import json
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from snowy_conformance.env import ConformanceError, isolated_env, run_checked
from snowy_conformance.http_client import http_json


@dataclasses.dataclass(frozen=True)
class S3Credentials:
    access_key_id: str
    secret_access_key: str


@dataclasses.dataclass(frozen=True)
class SnowyServerSpec:
    snowy_bin: Path
    work_dir: Path
    listen_addr: str
    admin_username: str
    admin_password: str
    dev: bool = False
    data_dir: Path | None = None
    master_key: str | None = None
    extra_env: dict[str, str] = dataclasses.field(default_factory=dict)
    log_prefix: str = "snowy"


class SnowyServer:
    """Manages an isolated `snowy serve` process alongside CLI and API helpers."""

    def __init__(self, spec: SnowyServerSpec) -> None:
        self.spec = spec
        self.home_dir = spec.work_dir / "home"
        self.xdg_dir = spec.work_dir / "xdg"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.xdg_dir.mkdir(parents=True, exist_ok=True)
        self.base_url = f"http://{spec.listen_addr}"
        self.proc: subprocess.Popen[str] | None = None
        self.log_paths: list[Path] = []
        self._start_count = 0

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return isolated_env(self.home_dir, self.xdg_dir, extra=extra)

    def start(self, *, ready_timeout: float = 20.0) -> None:
        if self.proc is not None:
            raise ConformanceError(f"{self.spec.log_prefix} is already running")

        self._start_count += 1
        log_path = self.spec.work_dir / f"{self.spec.log_prefix}-{self._start_count}.log"
        self.log_paths.append(log_path)

        server_env: dict[str, str] = {
            "SNOWY_SERVER_LISTEN": self.spec.listen_addr,
            "SNOWY_SERVER_LOG_FORMAT": "text",
            "SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME": self.spec.admin_username,
            "SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD": self.spec.admin_password,
        }
        if self.spec.data_dir is not None:
            server_env["SNOWY_SERVER_DATA_DIR"] = str(self.spec.data_dir)
        if self.spec.master_key is not None:
            server_env["SNOWY_SERVER_MASTER_KEY"] = self.spec.master_key
        server_env.update(self.spec.extra_env)

        cmd = [str(self.spec.snowy_bin), "serve"]
        if self.spec.dev:
            cmd.append("--dev")

        with log_path.open("w", encoding="utf-8") as log_file:
            self.proc = subprocess.Popen(
                cmd,
                env=self.env(server_env),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
            )

        self._wait_ready(ready_timeout)

    def _wait_ready(self, timeout_secs: float) -> None:
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            if self.proc is None:
                raise ConformanceError("snowy serve process handle missing")
            rc = self.proc.poll()
            if rc is not None:
                raise ConformanceError(
                    f"{self.spec.log_prefix} exited prematurely (code {rc}) before readyz"
                )
            try:
                if http_json("GET", f"{self.base_url}/snowy/readyz", timeout=1.0).status == 200:
                    return
            except ConformanceError:
                pass
            time.sleep(0.05)
        raise ConformanceError(
            f"Timed out waiting for {self.base_url}/snowy/readyz after {timeout_secs}s"
        )

    def stop(self, *, expect_clean: bool = False, timeout_secs: float = 15.0) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                rc = proc.wait(timeout=timeout_secs)
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                proc.wait()
                if expect_clean:
                    raise ConformanceError(
                        f"{self.spec.log_prefix} did not exit within {timeout_secs}s on SIGTERM"
                    ) from exc
                return
        else:
            rc = proc.returncode
        if expect_clean and rc != 0:
            raise ConformanceError(
                f"{self.spec.log_prefix} exited with non-zero status {rc} on SIGTERM"
            )

    def dump_logs(self, tail_lines: int = 80) -> None:
        for log_path in self.log_paths:
            if not log_path.exists():
                continue
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            print(f"--- {log_path.name} (last {tail_lines} lines) ---", file=sys.stderr)
            for line in lines[-tail_lines:]:
                print(line, file=sys.stderr)

    def login(self, username: str | None = None, password: str | None = None) -> str:
        res = http_json(
            "POST",
            f"{self.base_url}/snowy/api/v1/login",
            payload={
                "username": username or self.spec.admin_username,
                "password": password or self.spec.admin_password,
            },
        )
        if res.status != 200 or not isinstance(res.body, dict):
            raise ConformanceError(f"Control-plane login failed (HTTP {res.status}): {res.body}")
        token = res.body.get("token")
        if not isinstance(token, str) or not token:
            raise ConformanceError(f"Missing token in login response: {res.body}")
        return token

    def api(
        self,
        method: str,
        path: str,
        token: str,
        *,
        payload: Any | None = None,
        expected_status: int = 200,
    ) -> Any:
        res = http_json(
            method,
            f"{self.base_url}{path}",
            payload=payload,
            headers={"Authorization": f"Bearer {token}"},
        )
        if res.status != expected_status:
            raise ConformanceError(
                f"{method} {path} expected HTTP {expected_status}, got {res.status}: {res.body}"
            )
        return res.body

    def cli(
        self,
        args: list[str],
        *,
        token: str | None = None,
        stdin_text: str | None = None,
    ) -> str:
        cmd = [str(self.spec.snowy_bin)]
        if token is not None:
            cmd.extend(["--addr", self.base_url, "--token", token])
        cmd.extend(args)
        return run_checked(cmd, env=self.env(), stdin_text=stdin_text)

    def cli_json(self, args: list[str], *, token: str | None = None) -> Any:
        out = self.cli([*args, "-o", "json"], token=token)
        return json.loads(out)

    def cli_status(self, args: list[str], *, token: str | None = None) -> int:
        cmd = [str(self.spec.snowy_bin)]
        if token is not None:
            cmd.extend(["--addr", self.base_url, "--token", token])
        cmd.extend(args)
        proc = subprocess.run(cmd, env=self.env(), capture_output=True, text=True, check=False)
        return proc.returncode

    def s3(
        self,
        creds: S3Credentials,
        args: list[str],
        *,
        stdin_text: str | None = None,
    ) -> str:
        cmd = [
            str(self.spec.snowy_bin),
            "s3",
            "--addr",
            self.base_url,
            "--access-key",
            creds.access_key_id,
            "--secret-key",
            creds.secret_access_key,
            *args,
        ]
        return run_checked(cmd, env=self.env(), stdin_text=stdin_text)

    def s3_status(self, creds: S3Credentials, args: list[str]) -> int:
        cmd = [
            str(self.spec.snowy_bin),
            "s3",
            "--addr",
            self.base_url,
            "--access-key",
            creds.access_key_id,
            "--secret-key",
            creds.secret_access_key,
            *args,
        ]
        proc = subprocess.run(cmd, env=self.env(), capture_output=True, text=True, check=False)
        return proc.returncode

    def create_key(
        self,
        token: str,
        name: str,
        *,
        extra_args: list[str] | None = None,
    ) -> S3Credentials:
        args = ["key", "create", name, *(extra_args or [])]
        data = self.cli_json(args, token=token)
        return S3Credentials(
            access_key_id=str(data["credential"]["access_key_id"]),
            secret_access_key=str(data["secret_access_key"]),
        )
