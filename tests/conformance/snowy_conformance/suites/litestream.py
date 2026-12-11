"""End-to-end Litestream continuous SQLite replication & snowy restore suite."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from snowy_conformance.env import (
    DEFAULT_SNOWY_BIN,
    ConformanceError,
    isolated_env,
    pick_free_ports,
    require_executable,
    resolve_tool,
    run_checked,
)
from snowy_conformance.http_client import assert_eq
from snowy_conformance.snowy import S3Credentials, SnowyServer, SnowyServerSpec

MASTER_KEY = "hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"


@dataclasses.dataclass(frozen=True)
class LitestreamConfig:
    snowy_bin: Path
    litestream_bin: Path


@dataclasses.dataclass(frozen=True)
class PrimaryContext:
    snowy: SnowyServer
    creds: S3Credentials
    token: str
    data_dir: Path
    sock_path: Path
    cfg_path: Path


class ProcessRegistry:
    """Tracks servers and daemons immediately upon construction for safe teardown."""

    def __init__(self, work_dir: Path) -> None:
        self.work_dir = work_dir
        self.servers: list[SnowyServer] = []
        self.daemons: list[LitestreamDaemon] = []

    def add_server(self, server: SnowyServer) -> SnowyServer:
        self.servers.append(server)
        return server

    def add_daemon(self, daemon: LitestreamDaemon) -> LitestreamDaemon:
        self.daemons.append(daemon)
        return daemon

    def stop_all(self) -> None:
        for daemon in reversed(self.daemons):
            daemon.stop()
        for server in reversed(self.servers):
            server.stop(expect_clean=False)

    def dump_all_logs(self, tail_lines: int = 60) -> None:
        for server in self.servers:
            server.dump_logs(tail_lines=tail_lines)
        for daemon in self.daemons:
            daemon.dump_logs(tail_lines=tail_lines)


class LitestreamDaemon:
    """Manages a `litestream replicate` subprocess and synchronous TXID helpers."""

    def __init__(
        self, litestream_bin: Path, cfg_path: Path, sock_path: Path, work_dir: Path
    ) -> None:
        self.litestream_bin = litestream_bin
        self.cfg_path = cfg_path
        self.sock_path = sock_path
        self.work_dir = work_dir
        self.home_dir = work_dir / "home"
        self.xdg_dir = work_dir / "xdg"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.xdg_dir.mkdir(parents=True, exist_ok=True)
        self.proc: subprocess.Popen[str] | None = None
        self.log_paths: list[Path] = []
        self._start_count = 0

    def _env(self) -> dict[str, str]:
        return isolated_env(self.home_dir, self.xdg_dir)

    def start(self, *, log_prefix: str = "litestream") -> None:
        if self.proc is not None:
            raise ConformanceError("litestream replicate is already running")
        self._start_count += 1
        log_path = self.work_dir / f"{log_prefix}-{self._start_count}.log"
        self.log_paths.append(log_path)
        with log_path.open("w", encoding="utf-8") as log_file:
            self.proc = subprocess.Popen(
                [str(self.litestream_bin), "replicate", "-config", str(self.cfg_path)],
                env=self._env(),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
            )
        self._wait_socket()

    def _wait_socket(self, timeout_secs: float = 10.0) -> None:
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                raise ConformanceError("litestream exited before creating control socket")
            if self.sock_path.is_socket():
                return
            time.sleep(0.05)
        raise ConformanceError(f"Timed out waiting for litestream socket {self.sock_path}")

    def stop(self, timeout_secs: float = 15.0) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=timeout_secs)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def max_ltx_txid(self, db_path: Path) -> int:
        proc = subprocess.run(
            [
                str(self.litestream_bin),
                "ltx",
                "-config",
                str(self.cfg_path),
                "-level",
                "all",
                "-json",
                str(db_path),
            ],
            env=self._env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return 0
        return parse_max_txid(proc.stdout)

    def sync_wait_txid(self, db_path: Path, wall_timeout: float = 30.0) -> int:
        deadline = time.monotonic() + wall_timeout
        txid = 0
        while time.monotonic() < deadline:
            remaining = max(1, int(deadline - time.monotonic()))
            proc = subprocess.run(
                [
                    str(self.litestream_bin),
                    "sync",
                    "-wait",
                    "-timeout",
                    str(remaining),
                    "-json",
                    "-socket",
                    str(self.sock_path),
                    str(db_path),
                ],
                env=self._env(),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                txid = parse_sync_txid(proc.stdout)
                if txid > 0 and self.max_ltx_txid(db_path) >= txid:
                    return txid
            time.sleep(0.1)
        raise ConformanceError(
            f"Timed out after {wall_timeout}s waiting for litestream sync of {db_path} "
            f"(last={txid})"
        )

    def restore(self, db_path: Path, output_path: Path, *, txid_hex: str | None = None) -> None:
        cmd = [str(self.litestream_bin), "restore", "-config", str(self.cfg_path)]
        if txid_hex is not None:
            cmd.extend(["-txid", txid_hex])
        cmd.extend(["-o", str(output_path), "-integrity-check", "full", str(db_path)])
        run_checked(cmd, env=self._env())

    def dump_logs(self, tail_lines: int = 60) -> None:
        for log_path in self.log_paths:
            if not log_path.exists():
                continue
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            print(f"--- {log_path.name} (last {tail_lines} lines) ---", file=sys.stderr)
            for line in lines[-tail_lines:]:
                print(line, file=sys.stderr)


def parse_txid_value(raw: Any) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw:
        try:
            return int(raw, 16)
        except ValueError:
            return 0
    return 0


def parse_sync_txid(raw: str) -> int:
    text = raw.strip()
    if not text:
        return 0
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return 0
    if not isinstance(data, dict):
        return 0
    return parse_txid_value(data.get("txid") or data.get("TXID") or 0)


def parse_max_txid(raw: str) -> int:
    text = raw.strip()
    if not text:
        return 0
    items: list[Any] = []
    try:
        parsed = json.loads(text)
        items = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                items.append(json.loads(stripped))
            except json.JSONDecodeError:
                continue
    best = 0
    for item in items:
        if isinstance(item, dict):
            best = max(best, parse_txid_value(item.get("max_txid") or item.get("MaxTXID") or 0))
    return best


def write_litestream_config(
    cfg_path: Path,
    *,
    target_creds: S3Credentials,
    target_url: str,
    sock_path: Path,
    data_dir: Path,
    replica_prefix: str,
) -> None:
    content = (
        f"access-key-id: {target_creds.access_key_id}\n"
        f"secret-access-key: {target_creds.secret_access_key}\n\n"
        f"socket:\n"
        f"  enabled: true\n"
        f"  path: {sock_path}\n\n"
        f"dbs:\n"
        f"  - path: {data_dir}/db/snowy.sqlite\n"
        f"    replica:\n"
        f"      type: s3\n"
        f"      bucket: litestream-backups\n"
        f"      path: {replica_prefix}/snowy.sqlite\n"
        f"      endpoint: {target_url}\n"
        f"      region: us-east-1\n"
        f"      force-path-style: true\n"
        f"      sync-interval: 1s\n"
        f"  - path: {data_dir}/vectors/vectors.sqlite\n"
        f"    replica:\n"
        f"      type: s3\n"
        f"      bucket: litestream-backups\n"
        f"      path: {replica_prefix}/vectors.sqlite\n"
        f"      endpoint: {target_url}\n"
        f"      region: us-east-1\n"
        f"      force-path-style: true\n"
        f"      sync-interval: 1s\n"
    )
    cfg_path.write_text(content, encoding="utf-8")


def _remove_if_exists(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def _setup_target(
    snowy_bin: Path, registry: ProcessRegistry, port: int
) -> tuple[SnowyServer, S3Credentials]:
    addr = f"127.0.0.1:{port}"
    print(f"=== Setup: Starting SnowyS3 #2 (Backup Target --dev) on {addr} ===")
    target = registry.add_server(
        SnowyServer(
            SnowyServerSpec(
                snowy_bin=snowy_bin,
                work_dir=registry.work_dir,
                listen_addr=addr,
                admin_username="target-admin",
                admin_password="target-password-12345",
                dev=True,
                log_prefix="target",
            )
        )
    )
    target.start()
    token = target.login()
    target.cli(["bucket", "create", "litestream-backups", "--type", "memory"], token=token)
    creds = target.create_key(
        token,
        "litestream-bot",
        extra_args=["--grants", "litestream-backups:read,write,delete,list"],
    )
    return target, creds


def _seed_primary(
    snowy_bin: Path,
    registry: ProcessRegistry,
    port: int,
    target_url: str,
    target_creds: S3Credentials,
) -> PrimaryContext:
    work_dir = registry.work_dir
    data_dir = work_dir / "primary-data"
    sock_path = work_dir / "ls1.sock"
    cfg_path = work_dir / "litestream-primary.yml"
    primary = registry.add_server(
        SnowyServer(
            SnowyServerSpec(
                snowy_bin=snowy_bin,
                work_dir=work_dir,
                listen_addr=f"127.0.0.1:{port}",
                admin_username="primary-admin",
                admin_password="primary-password-12345",
                data_dir=data_dir,
                master_key=MASTER_KEY,
                log_prefix="primary",
            )
        )
    )
    primary.start()
    token = primary.login()
    creds = primary.create_key(token, "app-s3")
    for args in (
        ["bucket", "create", "app-data", "--type", "cas"],
        ["bucket", "versioning", "enable", "app-data"],
        ["bucket", "encryption", "enable", "app-data"],
        ["bucket", "create", "nas-files", "--type", "filetree"],
        [
            "bucket",
            "vectors",
            "index",
            "create",
            "app-data",
            "--index",
            "default",
            "--dimension",
            "3",
            "--metric",
            "cosine",
        ],
    ):
        primary.cli(args, token=token)

    primary.s3(creds, ["cp", "-", "s3://app-data/secret.txt"], stdin_text="encrypted-v1\n")
    primary.s3(creds, ["cp", "-", "s3://nas-files/note.txt"], stdin_text="filetree-note\n")
    primary.cli(
        [
            "bucket",
            "vectors",
            "put",
            "app-data",
            "--key",
            "doc#1",
            "--vector",
            "[0.9, 0.1, 0.0]",
            "--object-key",
            "secret.txt",
            "--metadata",
            '{"phase":"initial"}',
        ],
        token=token,
    )
    write_litestream_config(
        cfg_path,
        target_creds=target_creds,
        target_url=target_url,
        sock_path=sock_path,
        data_dir=data_dir,
        replica_prefix="primary",
    )
    return PrimaryContext(primary, creds, token, data_dir, sock_path, cfg_path)


def _run_scenario_1(ctx: PrimaryContext, daemon: LitestreamDaemon, work_dir: Path) -> str:
    print("=== Scenario 1: Full replication, VACUUM INTO coexistence, clean shutdown & wipe DR ===")
    main_db = ctx.data_dir / "db" / "snowy.sqlite"
    vec_db = ctx.data_dir / "vectors" / "vectors.sqlite"

    daemon.start(log_prefix="litestream")
    daemon.sync_wait_txid(main_db)
    daemon.sync_wait_txid(vec_db)

    ctx.snowy.s3(
        ctx.creds, ["cp", "-", "s3://app-data/secret.txt"], stdin_text="encrypted-v2-live\n"
    )
    ctx.snowy.s3(ctx.creds, ["cp", "-", "s3://nas-files/kept.txt"], stdin_text="filetree-kept\n")
    for idx in range(1, 21):
        ctx.snowy.s3(
            ctx.creds,
            ["cp", "-", f"s3://app-data/burst/item-{idx}.txt"],
            stdin_text=f"burst-{idx}\n",
        )
    ctx.snowy.cli(
        [
            "bucket",
            "vectors",
            "put",
            "app-data",
            "--key",
            "doc#2",
            "--vector",
            "[0.1, 0.9, 0.0]",
            "--object-key",
            "secret.txt",
            "--metadata",
            '{"phase":"live"}',
        ],
        token=ctx.token,
    )
    ctx.snowy.cli_json(["backup", "create"], token=ctx.token)

    tx_main = daemon.sync_wait_txid(main_db)
    tx_vec = daemon.sync_wait_txid(vec_db)
    print(
        f"Scenario 1 replicated cleanly: snowy.sqlite txid={tx_main}, vectors.sqlite txid={tx_vec}"
    )

    ctx.snowy.stop(expect_clean=True)
    daemon.stop()

    for path in (
        main_db,
        ctx.data_dir / "db" / "snowy.sqlite-wal",
        ctx.data_dir / "db" / "snowy.sqlite-shm",
        ctx.data_dir / "db" / ".snowy.sqlite-litestream",
        vec_db,
        ctx.data_dir / "vectors" / "vectors.sqlite-wal",
        ctx.data_dir / "vectors" / "vectors.sqlite-shm",
        ctx.data_dir / "vectors" / ".vectors.sqlite-litestream",
        ctx.data_dir / "buckets" / "nas-files" / "note.txt",
    ):
        _remove_if_exists(path)
    (ctx.data_dir / "buckets" / "nas-files" / "out-of-band.txt").write_text(
        "added-out-of-band\n", encoding="utf-8"
    )

    recovered = work_dir / "recovered-1.sqlite"
    daemon.restore(main_db, recovered)
    daemon.restore(vec_db, vec_db)
    vec_db.chmod(0o600)
    ctx.snowy.cli(["restore", str(recovered), "--data-dir", str(ctx.data_dir), "-y"])

    ctx.snowy.start()
    token2 = ctx.snowy.login()
    _verify_scenario_1_state(ctx.snowy, ctx.creds, token2)
    print("PASS: Scenario 1 verified (SSE-S3, versions, burst, filetree drift, vectors, exit 0).")
    return token2


def _verify_scenario_1_state(snowy: SnowyServer, creds: S3Credentials, token: str) -> None:
    assert_eq(
        snowy.s3(creds, ["cp", "s3://app-data/secret.txt", "-"]).strip(),
        "encrypted-v2-live",
        "restored encrypted secret.txt",
    )
    assert_eq(
        snowy.s3(creds, ["cp", "s3://app-data/burst/item-20.txt", "-"]).strip(),
        "burst-20",
        "restored burst item-20",
    )
    assert_eq(
        snowy.s3(creds, ["cp", "s3://nas-files/out-of-band.txt", "-"]).strip(),
        "added-out-of-band",
        "restored filetree out-of-band file",
    )
    if snowy.s3_status(creds, ["stat", "s3://nas-files/note.txt"]) == 0:
        raise ConformanceError("Deleted filetree note.txt should be pruned during snowy restore")

    vec_hits = snowy.cli_json(
        ["bucket", "vectors", "query", "app-data", "--vector", "[0.1, 0.9, 0.0]", "--top-k", "2"],
        token=token,
    )
    assert_eq(vec_hits[0]["key"], "doc#2", "restored vector top-1")
    assert_eq(len(vec_hits), 2, "restored vector hit count")


def _run_scenario_2(
    ctx: PrimaryContext,
    token2: str,
    daemon: LitestreamDaemon,
    work_dir: Path,
) -> None:
    print("=== Scenario 2: PITR rollback by TXID and post-restore Litestream resume ===")
    main_db = ctx.data_dir / "db" / "snowy.sqlite"
    daemon.start(log_prefix="litestream")
    daemon.sync_wait_txid(main_db)

    ctx.snowy.s3(
        ctx.creds, ["cp", "-", "s3://app-data/before-pitr.txt"], stdin_text="before-pitr\n"
    )
    pitr_txid = daemon.sync_wait_txid(main_db)
    pitr_hex = f"{pitr_txid:016x}"

    ctx.snowy.cli(["bucket", "create", "accidental-bucket", "--type", "cas"], token=token2)
    ctx.snowy.s3(ctx.creds, ["cp", "-", "s3://app-data/after-pitr.txt"], stdin_text="after-pitr\n")
    tx_after_pitr = daemon.sync_wait_txid(main_db)
    if tx_after_pitr <= pitr_txid:
        raise ConformanceError(f"Expected post-mutation txid {tx_after_pitr} > {pitr_txid}")
    print(f"Recorded PITR target txid={pitr_hex}, post-mutation txid={tx_after_pitr}")

    ctx.snowy.stop(expect_clean=True)
    daemon.stop()

    recovered_pitr = work_dir / "recovered-pitr.sqlite"
    daemon.restore(main_db, recovered_pitr, txid_hex=pitr_hex)
    ctx.snowy.cli(["restore", str(recovered_pitr), "--data-dir", str(ctx.data_dir), "-y"])
    if not (ctx.data_dir / "db" / ".snowy.sqlite-litestream").is_dir():
        raise ConformanceError("Expected .snowy.sqlite-litestream directory to remain intact")

    ctx.snowy.start()
    token3 = ctx.snowy.login()
    _verify_pitr_rollback_and_resume(ctx, token3, daemon, tx_after_pitr, work_dir)
    ctx.snowy.stop(expect_clean=True)
    daemon.stop()
    print(f"PASS: Scenario 2 verified (PITR txid={pitr_hex} rollback + post-restore resume).")


def _verify_pitr_rollback_and_resume(
    ctx: PrimaryContext,
    token: str,
    daemon: LitestreamDaemon,
    tx_after_pitr: int,
    work_dir: Path,
) -> None:
    main_db = ctx.data_dir / "db" / "snowy.sqlite"
    assert_eq(
        ctx.snowy.s3(ctx.creds, ["cp", "s3://app-data/before-pitr.txt", "-"]).strip(),
        "before-pitr",
        "pre-PITR object preserved",
    )
    if ctx.snowy.s3_status(ctx.creds, ["stat", "s3://app-data/after-pitr.txt"]) == 0:
        raise ConformanceError("Post-PITR object after-pitr.txt still present after rollback")
    if ctx.snowy.cli_status(["bucket", "get", "accidental-bucket"], token=token) == 0:
        raise ConformanceError("Post-PITR bucket accidental-bucket still present after rollback")

    daemon.start(log_prefix="litestream")
    tx_resume_base = daemon.sync_wait_txid(main_db)
    if tx_resume_base <= tx_after_pitr:
        raise ConformanceError(f"Expected resume baseline txid {tx_resume_base} > {tx_after_pitr}")

    ctx.snowy.s3(
        ctx.creds, ["cp", "-", "s3://app-data/post-resume.txt"], stdin_text="post-resume-write\n"
    )
    tx_post_resume = daemon.sync_wait_txid(main_db)
    if tx_post_resume <= tx_resume_base:
        raise ConformanceError(f"Expected post-resume txid {tx_post_resume} > {tx_resume_base}")

    post_resume_db = work_dir / "recovered-post-resume.sqlite"
    daemon.restore(main_db, post_resume_db)
    _assert_post_resume_sqlite(post_resume_db)


def _assert_post_resume_sqlite(db_path: Path) -> None:
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT key, is_latest FROM objects "
            "WHERE key IN ('secret.txt', 'before-pitr.txt', 'post-resume.txt', 'after-pitr.txt')"
        ).fetchall()
    keys = {row[0] for row in rows}
    if "post-resume.txt" not in keys or "before-pitr.txt" not in keys:
        raise ConformanceError(f"Expected post-resume and before-pitr rows: {rows}")
    if "after-pitr.txt" in keys:
        raise ConformanceError(f"Rolled-back after-pitr.txt unexpectedly present: {rows}")
    secret_versions = [row for row in rows if row[0] == "secret.txt"]
    assert_eq(len(secret_versions), 2, "secret.txt version count after resume")


def _run_scenario_3(
    cfg: LitestreamConfig,
    registry: ProcessRegistry,
    lazy_port: int,
    target_url: str,
    target_creds: S3Credentials,
) -> None:
    print("=== Scenario 3: Lazy vectors/vectors.sqlite pickup under live Litestream ===")
    work_dir = registry.work_dir
    lazy_data = work_dir / "lazy-data"
    lazy_sock = work_dir / "ls-lazy.sock"
    lazy_cfg = work_dir / "litestream-lazy.yml"
    lazy_server = registry.add_server(
        SnowyServer(
            SnowyServerSpec(
                snowy_bin=cfg.snowy_bin,
                work_dir=work_dir,
                listen_addr=f"127.0.0.1:{lazy_port}",
                admin_username="lazy-admin",
                admin_password="lazy-password-12345",
                data_dir=lazy_data,
                log_prefix="lazy-primary",
            )
        )
    )
    lazy_daemon = registry.add_daemon(
        LitestreamDaemon(cfg.litestream_bin, lazy_cfg, lazy_sock, work_dir)
    )
    lazy_server.start()
    if (lazy_data / "vectors" / "vectors.sqlite").exists():
        raise ConformanceError("Expected lazy vectors.sqlite not to exist on fresh server boot")

    write_litestream_config(
        lazy_cfg,
        target_creds=target_creds,
        target_url=target_url,
        sock_path=lazy_sock,
        data_dir=lazy_data,
        replica_prefix="lazy",
    )
    lazy_daemon.start(log_prefix="litestream-lazy")
    lazy_daemon.sync_wait_txid(lazy_data / "db" / "snowy.sqlite")

    token = lazy_server.login()
    lazy_server.cli(["bucket", "create", "lazy-docs", "--type", "cas"], token=token)
    lazy_server.cli(
        [
            "bucket",
            "vectors",
            "index",
            "create",
            "lazy-docs",
            "--dimension",
            "3",
            "--metric",
            "cosine",
        ],
        token=token,
    )
    lazy_server.cli(
        [
            "bucket",
            "vectors",
            "put",
            "lazy-docs",
            "--key",
            "lazy#1",
            "--vector",
            "[0.0, 0.0, 1.0]",
            "--metadata",
            '{"lazy":true}',
        ],
        token=token,
    )

    vec_txid = lazy_daemon.sync_wait_txid(lazy_data / "vectors" / "vectors.sqlite")
    recovered_vec = work_dir / "recovered-lazy-vectors.sqlite"
    lazy_daemon.restore(lazy_data / "vectors" / "vectors.sqlite", recovered_vec)
    with sqlite3.connect(recovered_vec) as conn:
        indexes = conn.execute("SELECT id, bucket_name, name FROM vector_indexes").fetchall()
        assert_eq(len(indexes), 1, "lazy restored vector_indexes count")
        assert_eq((indexes[0][1], indexes[0][2]), ("lazy-docs", "default"), "lazy index identity")
        items = conn.execute(f"SELECT key FROM idx_{indexes[0][0]}_items").fetchall()
        assert_eq(items, [("lazy#1",)], "lazy restored vector items")

    lazy_server.stop(expect_clean=True)
    lazy_daemon.stop()
    print(f"PASS: Scenario 3 verified (lazy vectors.sqlite txid={vec_txid} restored cleanly).")


def run(cfg: LitestreamConfig) -> None:
    require_executable(cfg.snowy_bin, "build with: mise run build")
    # Keep work_dir path short so Unix domain sockets stay well below macOS's 104-byte limit.
    work_dir = Path(tempfile.mkdtemp(prefix="snowy-ls."))
    home_dir = work_dir / "home"
    xdg_dir = work_dir / "xdg"
    home_dir.mkdir(parents=True, exist_ok=True)
    xdg_dir.mkdir(parents=True, exist_ok=True)
    registry = ProcessRegistry(work_dir)
    failed = False
    try:
        ls_version = run_checked(
            [str(cfg.litestream_bin), "version"],
            env=isolated_env(home_dir, xdg_dir),
        ).strip()
        print(f"Using snowy={cfg.snowy_bin}, litestream={cfg.litestream_bin} ({ls_version})")

        target_port, primary_port, lazy_port = pick_free_ports(3)
        target, target_creds = _setup_target(cfg.snowy_bin, registry, target_port)
        primary_ctx = _seed_primary(
            cfg.snowy_bin, registry, primary_port, target.base_url, target_creds
        )
        primary_daemon = registry.add_daemon(
            LitestreamDaemon(
                cfg.litestream_bin, primary_ctx.cfg_path, primary_ctx.sock_path, work_dir
            )
        )

        token2 = _run_scenario_1(primary_ctx, primary_daemon, work_dir)
        _run_scenario_2(primary_ctx, token2, primary_daemon, work_dir)
        _run_scenario_3(cfg, registry, lazy_port, target.base_url, target_creds)
        print("ALL LITESTREAM E2E SCENARIOS PASSED!")
    except BaseException:
        failed = True
        raise
    finally:
        registry.stop_all()
        if failed:
            registry.dump_all_logs(tail_lines=60)
        shutil.rmtree(work_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> LitestreamConfig:
    parser = argparse.ArgumentParser(
        prog="snowy_conformance litestream",
        description="Run SnowyS3 -> Litestream -> SnowyS3 replication and restore E2E suite.",
    )
    parser.add_argument(
        "--snowy-bin",
        type=Path,
        default=Path(os.environ.get("SNOWY_BIN", str(DEFAULT_SNOWY_BIN))),
        help=f"Path to snowy binary (default: {DEFAULT_SNOWY_BIN})",
    )
    parser.add_argument(
        "--litestream-bin",
        default=os.environ.get("LITESTREAM_BIN", "litestream"),
        help="Path or command name for litestream (default: litestream)",
    )
    ns = parser.parse_args(argv)
    litestream_path = resolve_tool(str(ns.litestream_bin), required=True)
    assert litestream_path is not None
    return LitestreamConfig(snowy_bin=Path(ns.snowy_bin), litestream_bin=litestream_path)


def main(argv: list[str]) -> int:
    run(parse_args(argv))
    return 0
