"""Tigris S3 API compatibility suite runner and monotonic pass-list ratchet."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from snowy_conformance.env import (
    CONFORMANCE_DIR,
    DEFAULT_SNOWY_BIN,
    ConformanceError,
    git_shallow_checkout,
    require_executable,
    resolve_tool,
)
from snowy_conformance.http_client import assert_eq
from snowy_conformance.snowy import S3Credentials, SnowyServer, SnowyServerSpec

DEFAULT_PASSLIST = CONFORMANCE_DIR / "tigris_passlist.txt"
DEFAULT_TIGRIS_REPO = "https://github.com/tigrisdata-community/s3-api-compat-tests.git"
# Pinned 40-char commit SHA of upstream Tigris S3 API compatibility suite.
DEFAULT_TIGRIS_REF = "1f5a825b1c0d91c74cdb7bd31d50b38f47deabd3"
DEFAULT_LISTEN_ADDR = "127.0.0.1:19000"

STRIPPED_PROVIDER_ENV: tuple[str, ...] = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "TIGRIS_ACCESS_KEY_ID",
    "TIGRIS_SECRET_ACCESS_KEY",
    "TIGRIS_STS_ENDPOINT",
    "R2_ACCESS_KEY_ID",
    "R2_SECRET_ACCESS_KEY",
    "R2_ENDPOINT",
    "GCS_ACCESS_KEY_ID",
    "GCS_SECRET_ACCESS_KEY",
    "AWS_S3_ACCESS_KEY_ID",
    "AWS_S3_SECRET_ACCESS_KEY",
    "AWS_S3_REGION",
)


@dataclasses.dataclass(frozen=True)
class TigrisConfig:
    snowy_bin: Path
    passlist_file: Path
    suite_repo: str
    suite_ref: str
    suite_dir: Path | None
    tigris_bin: Path | None
    tigris_bin_ref_file: Path | None
    listen_addr: str
    results_out: Path | None
    check_only_results: Path | None


def load_passlist(passlist_path: Path) -> list[str]:
    required: list[str] = []
    seen: set[str] = set()
    for raw_line in passlist_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            raise ConformanceError(f"Duplicate operation in pass-list: {line}")
        seen.add(line)
        required.append(line)
    if not required:
        raise ConformanceError(f"Pass-list {passlist_path} contains no required operations")
    return required


def check_ratchet(results_path: Path, passlist_path: Path) -> None:
    """Enforce monotonic pass-list ratchet against Tigris JSON results."""
    required = load_passlist(passlist_path)
    required_set = set(required)

    try:
        report = json.loads(results_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConformanceError(
            f"Failed to read Tigris results JSON ({results_path}): {exc}"
        ) from exc

    providers = report.get("providers") if isinstance(report, dict) else None
    if not isinstance(providers, list) or not providers:
        raise ConformanceError(f"Tigris report {results_path} contains no provider results")

    provider = providers[0]
    results = provider.get("results") if isinstance(provider, dict) else None
    if not isinstance(results, list) or not results:
        name = provider.get("name") if isinstance(provider, dict) else None
        raise ConformanceError(f"Tigris provider {name!r} reported zero test results")

    by_op: dict[str, dict[str, Any]] = {
        item["operation"]: item
        for item in results
        if isinstance(item, dict) and isinstance(item.get("operation"), str) and item["operation"]
    }
    passed_ops = sorted(op for op, item in by_op.items() if item.get("status") == "pass")
    regressions = _find_regressions(required, by_op)
    newly_passing = [op for op in passed_ops if op not in required_set]

    provider_name = provider.get("name", "unknown") if isinstance(provider, dict) else "unknown"
    print(
        f"Tigris S3 compatibility summary: provider={provider_name} "
        f"total={len(results)} passed={len(passed_ops)} "
        f"ratchet_required={len(required)} regressions={len(regressions)}"
    )
    if newly_passing:
        print("Newly passing operations available to ratchet into tigris_passlist.txt:")
        for op in newly_passing:
            print(f"  + {op}")
    if regressions:
        lines = ["Tigris S3 compatibility ratchet FAILED — regressed operations:"]
        for op, status, detail in regressions:
            suffix = f" ({detail})" if detail else ""
            lines.append(f"  - {op}: status={status}{suffix}")
        raise ConformanceError("\n".join(lines))

    print(f"PASS: all {len(required)} pass-listed Tigris S3 compatibility operations passed.")


def _find_regressions(
    required: list[str], by_op: dict[str, dict[str, Any]]
) -> list[tuple[str, str, str]]:
    regressions: list[tuple[str, str, str]] = []
    for op in required:
        entry = by_op.get(op)
        if entry is None:
            regressions.append((op, "missing", "operation not present in Tigris results"))
            continue
        status = str(entry.get("status", "unknown"))
        if status != "pass":
            detail = str(entry.get("error") or entry.get("notes") or "")
            regressions.append((op, status, detail))
    return regressions


def _can_use_prebaked(cfg: TigrisConfig) -> bool:
    if cfg.tigris_bin is None or not cfg.tigris_bin.is_file():
        return False
    if not os.access(cfg.tigris_bin, os.X_OK):
        return False
    if cfg.tigris_bin_ref_file is None:
        return True
    if not cfg.tigris_bin_ref_file.is_file():
        return False
    return cfg.tigris_bin_ref_file.read_text(encoding="utf-8").strip() == cfg.suite_ref


def _tigris_env(base_url: str, creds: S3Credentials) -> dict[str, str]:
    env = dict(os.environ)
    for key in STRIPPED_PROVIDER_ENV:
        env.pop(key, None)
    env.update(
        {
            "NEON_STORAGE_ENDPOINT": base_url,
            "NEON_STORAGE_REGION": "us-east-1",
            "NEON_STORAGE_ACCESS_KEY_ID": creds.access_key_id,
            "NEON_STORAGE_SECRET_ACCESS_KEY": creds.secret_access_key,
        }
    )
    return env


def _provision_snowy(snowy: SnowyServer) -> S3Credentials:
    print("Authenticating with SnowyS3 Control Plane and minting S3 key...")
    token = snowy.login()
    probe = snowy.api(
        "POST",
        "/snowy/api/v1/buckets",
        token,
        payload={"name": "cas-default-probe"},
        expected_status=201,
    )
    assert_eq(probe["storage_type"], "cas", "default bucket type override")
    snowy.api("DELETE", "/snowy/api/v1/buckets/cas-default-probe", token, expected_status=204)

    key_resp = snowy.api(
        "POST",
        "/snowy/api/v1/keys",
        token,
        payload={"name": "tigris-conformance", "grants": "inherit", "default_bucket_type": "cas"},
        expected_status=201,
    )
    return S3Credentials(
        access_key_id=str(key_resp["credential"]["access_key_id"]),
        secret_access_key=str(key_resp["secret_access_key"]),
    )


def _execute_tigris_suite(
    cfg: TigrisConfig,
    base_url: str,
    creds: S3Credentials,
    work_dir: Path,
    results_file: Path,
) -> None:
    env = _tigris_env(base_url, creds)
    if _can_use_prebaked(cfg):
        assert cfg.tigris_bin is not None
        print(
            f"Running pre-baked Tigris S3 API compatibility suite "
            f"({cfg.tigris_bin} @ {cfg.suite_ref}) against {base_url}..."
        )
        proc = subprocess.run(
            [str(cfg.tigris_bin), f"--output={results_file}"],
            env=env,
            check=False,
        )
    else:
        go_bin = resolve_tool("go", required=True)
        assert go_bin is not None
        suite_dir = cfg.suite_dir
        if suite_dir is None:
            suite_dir = work_dir / "s3-api-compat-tests"
            print(f"Fetching Tigris S3 compatibility suite ({cfg.suite_repo} @ {cfg.suite_ref})...")
            head = git_shallow_checkout(cfg.suite_repo, cfg.suite_ref, suite_dir)
            print(f"Checked out Tigris suite commit: {head}")
        print(f"Running Tigris S3 API compatibility suite against {base_url}...")
        proc = subprocess.run(
            [str(go_bin), "run", ".", f"--output={results_file}"],
            cwd=str(suite_dir),
            env=env,
            check=False,
        )

    if proc.returncode != 0:
        raise ConformanceError(f"Tigris suite exited with non-zero code {proc.returncode}")
    if not results_file.is_file() or results_file.stat().st_size == 0:
        raise ConformanceError(f"Tigris suite exited cleanly without producing {results_file}")


def run(cfg: TigrisConfig) -> None:
    if cfg.check_only_results is not None:
        check_ratchet(cfg.check_only_results, cfg.passlist_file)
        return

    require_executable(cfg.snowy_bin, "build with: mise run build")
    if not cfg.passlist_file.is_file():
        raise ConformanceError(f"Pass-list file not found: {cfg.passlist_file}")

    work_dir = Path(tempfile.mkdtemp(prefix="snowy-tigris."))
    results_file = work_dir / "tigris-results.json"
    snowy = SnowyServer(
        SnowyServerSpec(
            snowy_bin=cfg.snowy_bin,
            work_dir=work_dir,
            listen_addr=cfg.listen_addr,
            admin_username="conformance-admin",
            admin_password="conformance-pass-12345",
            dev=True,
            extra_env={
                "SNOWY_SERVER_DEFAULT_BUCKET_TYPE": "cas",
                "SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS": "false",
            },
            log_prefix="snowy-serve",
        )
    )
    failed = False
    try:
        print(
            f"Starting snowy serve --dev on {snowy.base_url} "
            "with SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas..."
        )
        snowy.start()
        creds = _provision_snowy(snowy)
        _execute_tigris_suite(cfg, snowy.base_url, creds, work_dir, results_file)
        check_ratchet(results_file, cfg.passlist_file)
    except BaseException:
        failed = True
        raise
    finally:
        snowy.stop(expect_clean=False)
        if cfg.results_out is not None and results_file.is_file():
            cfg.results_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(results_file, cfg.results_out)
        if failed:
            snowy.dump_logs(tail_lines=100)
        shutil.rmtree(work_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> TigrisConfig:
    parser = argparse.ArgumentParser(
        prog="snowy_conformance tigris",
        description="Run the Tigris S3 compatibility suite and enforce the pass-list ratchet.",
    )
    parser.add_argument(
        "--check-only",
        type=Path,
        default=None,
        metavar="RESULTS_JSON",
        help="Validate an existing Tigris results JSON against the pass-list and exit",
    )
    parser.add_argument(
        "passlist_override",
        nargs="?",
        type=Path,
        default=None,
        help="Optional pass-list file override when using --check-only",
    )
    parser.add_argument(
        "--snowy-bin",
        type=Path,
        default=Path(os.environ.get("SNOWY_BIN", str(DEFAULT_SNOWY_BIN))),
    )
    parser.add_argument(
        "--passlist",
        type=Path,
        default=Path(os.environ.get("PASSLIST_FILE", str(DEFAULT_PASSLIST))),
    )
    parser.add_argument(
        "--listen",
        default=os.environ.get("SNOWY_LISTEN_ADDR", DEFAULT_LISTEN_ADDR),
    )
    ns = parser.parse_args(argv)
    passlist = ns.passlist_override if ns.passlist_override is not None else ns.passlist
    suite_dir_env = os.environ.get("TIGRIS_SUITE_DIR", "").strip()
    tigris_bin_env = os.environ.get("TIGRIS_BIN", "").strip()
    tigris_ref_env = os.environ.get("TIGRIS_BIN_REF_FILE", "").strip()
    results_out_env = os.environ.get("RESULTS_OUT", "").strip()
    return TigrisConfig(
        snowy_bin=Path(ns.snowy_bin),
        passlist_file=Path(passlist),
        suite_repo=os.environ.get("TIGRIS_SUITE_REPO", DEFAULT_TIGRIS_REPO),
        suite_ref=os.environ.get("TIGRIS_SUITE_REF", DEFAULT_TIGRIS_REF),
        suite_dir=Path(suite_dir_env) if suite_dir_env else None,
        tigris_bin=Path(tigris_bin_env) if tigris_bin_env else None,
        tigris_bin_ref_file=Path(tigris_ref_env) if tigris_ref_env else None,
        listen_addr=str(ns.listen),
        results_out=Path(results_out_env) if results_out_env else None,
        check_only_results=Path(ns.check_only) if ns.check_only is not None else None,
    )


def main(argv: list[str]) -> int:
    run(parse_args(argv))
    return 0
