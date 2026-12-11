"""Ceph s3-tests conformance runner for SnowyS3 (`cas` and `filetree` backends)."""

from __future__ import annotations

import argparse
import configparser
import dataclasses
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from snowy_conformance.env import (
    CONFORMANCE_DIR,
    DEFAULT_SNOWY_BIN,
    ConformanceError,
    git_shallow_checkout,
    isolated_env,
    require_executable,
    run_checked,
)
from snowy_conformance.http_client import assert_eq
from snowy_conformance.snowy import S3Credentials, SnowyServer, SnowyServerSpec
from snowy_conformance.suites.ceph_exclusions import (
    build_exclusion_expr,
    collect_exact_deselects,
    verify_junit_xml,
)

DEFAULT_EXCLUSIONS = CONFORMANCE_DIR / "ceph_s3_tests_exclusions.txt"
DEFAULT_PLUGIN = CONFORMANCE_DIR / "snowy_s3tests_plugin.py"
DEFAULT_CEPH_REPO = "https://github.com/ceph/s3-tests.git"
DEFAULT_CEPH_REF = "5b3987116eca0b4b8fa57d6b10f3db57bab196b6"
DEFAULT_LISTEN_ADDR = "127.0.0.1:19001"
DEFAULT_PYTEST_VERSION = "8.3.5"

STRIPPED_AWS_ENV: tuple[str, ...] = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_PROFILE",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
)

CONF_REQUIRED_KEYS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("DEFAULT", ("host", "port", "is_secure", "ssl_verify")),
    ("fixtures", ("bucket prefix", "iam name prefix", "iam path prefix")),
    ("s3 main", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("s3 alt", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("s3 tenant", ("user_id", "display_name", "tenant", "email", "access_key", "secret_key")),
    ("iam", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("iam root", ("user_id", "display_name", "account_id", "email", "access_key", "secret_key")),
    (
        "iam alt root",
        ("user_id", "display_name", "account_id", "email", "access_key", "secret_key"),
    ),
)


@dataclasses.dataclass(frozen=True)
class CephConfig:
    backend: str
    snowy_bin: Path
    exclusions_file: Path
    ceph_repo: str
    ceph_ref: str
    ceph_dir: Path | None
    listen_addr: str
    junit_out: Path | None
    pytest_version: str
    bootstrap_only: bool
    print_exclusions: bool


@dataclasses.dataclass(frozen=True)
class CephPrincipal:
    user_id: str
    display_name: str
    creds: S3Credentials


def _parse_host_port(listen_addr: str) -> tuple[str, str]:
    if ":" not in listen_addr:
        raise ConformanceError(f"SNOWY_LISTEN_ADDR must be host:port, got: {listen_addr}")
    host, port = listen_addr.rsplit(":", 1)
    if not host or not port:
        raise ConformanceError(f"SNOWY_LISTEN_ADDR must be host:port, got: {listen_addr}")
    return host, port


def _bootstrap_principals(
    snowy: SnowyServer, backend: str
) -> tuple[CephPrincipal, CephPrincipal, CephPrincipal]:
    print("Bootstrapping main, alt, and tenant users and minting S3 credentials via snowy CLI...")
    login_data = snowy.cli_json(
        [
            "login",
            "--addr",
            snowy.base_url,
            "--username",
            "ceph-main",
            "--password",
            "ceph-main-pass-12345",
            "--no-save",
        ]
    )
    token = str(login_data["token"])
    main_id = str(login_data["user"]["id"])

    probe_bucket = f"ceph-{backend}-probe"
    probe = snowy.cli_json(["bucket", "create", probe_bucket], token=token)
    assert_eq(probe["storage_type"], backend, "default bucket type probe")
    snowy.cli(["bucket", "delete", probe_bucket, "--yes"], token=token)

    alt_id = _create_member(snowy, token, "ceph-alt", "ceph-alt-pass-12345")
    tenant_id = _create_member(snowy, token, "ceph-tenant", "ceph-tenant-pass-12345")

    main_creds = snowy.create_key(
        token,
        "ceph-s3tests-main",
        extra_args=["--grants", "inherit", "--default-bucket-type", backend],
    )
    alt_creds = snowy.create_key(
        token,
        "ceph-s3tests-alt",
        extra_args=["--user", "ceph-alt", "--grants", "inherit", "--default-bucket-type", backend],
    )
    tenant_creds = snowy.create_key(
        token,
        "ceph-s3tests-tenant",
        extra_args=[
            "--user",
            "ceph-tenant",
            "--grants",
            "inherit",
            "--default-bucket-type",
            backend,
        ],
    )
    return (
        CephPrincipal(main_id, "ceph-main", main_creds),
        CephPrincipal(alt_id, "ceph-alt", alt_creds),
        CephPrincipal(tenant_id, "ceph-tenant", tenant_creds),
    )


def _create_member(snowy: SnowyServer, token: str, username: str, password: str) -> str:
    data = snowy.cli_json(
        ["user", "create", username, "--kind", "human", "--role", "member", "--password", password],
        token=token,
    )
    return str(data["id"])


def _write_and_validate_s3tests_conf(
    conf_path: Path,
    host: str,
    port: str,
    principals: tuple[CephPrincipal, CephPrincipal, CephPrincipal],
) -> None:
    main, alt, tenant = principals
    content = (
        f"[DEFAULT]\n"
        f"host = {host}\n"
        f"port = {port}\n"
        f"is_secure = no\n"
        f"ssl_verify = False\n\n"
        f"[fixtures]\n"
        f"bucket prefix = s3tests-{{random}}-\n"
        f"iam name prefix = s3tests-{{random}}-\n"
        f"iam path prefix = /s3tests/\n\n"
        f"[s3 main]\n"
        f"api_name =\n"
        f"user_id = {main.user_id}\n"
        f"display_name = {main.display_name}\n"
        f"email = main@snowys3.local\n"
        f"access_key = {main.creds.access_key_id}\n"
        f"secret_key = {main.creds.secret_access_key}\n\n"
        f"[s3 alt]\n"
        f"user_id = {alt.user_id}\n"
        f"display_name = {alt.display_name}\n"
        f"email = alt@snowys3.local\n"
        f"access_key = {alt.creds.access_key_id}\n"
        f"secret_key = {alt.creds.secret_access_key}\n\n"
        f"[s3 tenant]\n"
        f"user_id = {tenant.user_id}\n"
        f"display_name = {tenant.display_name}\n"
        f"tenant = testx\n"
        f"email = tenant@snowys3.local\n"
        f"access_key = {tenant.creds.access_key_id}\n"
        f"secret_key = {tenant.creds.secret_access_key}\n\n"
        f"[iam]\n"
        f"user_id = {main.user_id}\n"
        f"display_name = {main.display_name}\n"
        f"email = iam@snowys3.local\n"
        f"access_key = {main.creds.access_key_id}\n"
        f"secret_key = {main.creds.secret_access_key}\n\n"
        f"[iam root]\n"
        f"user_id = {main.user_id}\n"
        f"display_name = {main.display_name}\n"
        f"account_id = 000000000001\n"
        f"email = iam-root@snowys3.local\n"
        f"access_key = {main.creds.access_key_id}\n"
        f"secret_key = {main.creds.secret_access_key}\n\n"
        f"[iam alt root]\n"
        f"user_id = {alt.user_id}\n"
        f"display_name = {alt.display_name}\n"
        f"account_id = 000000000002\n"
        f"email = iam-alt-root@snowys3.local\n"
        f"access_key = {alt.creds.access_key_id}\n"
        f"secret_key = {alt.creds.secret_access_key}\n"
    )
    conf_path.write_text(content, encoding="utf-8")
    conf_path.chmod(0o600)
    _validate_conf(conf_path)


def _validate_conf(conf_path: Path) -> None:
    parser = configparser.ConfigParser()
    if not parser.read(conf_path, encoding="utf-8"):
        raise ConformanceError(f"Failed to read generated {conf_path}")
    for section, keys in CONF_REQUIRED_KEYS:
        if section != "DEFAULT" and not parser.has_section(section):
            raise ConformanceError(f"Missing section [{section}] in {conf_path}")
        for key in keys:
            if not parser.get(section, key, fallback="").strip():
                raise ConformanceError(f"Empty key {key!r} in section [{section}]")


def _resolve_test_target(suite_dir: Path) -> str:
    for candidate in ("s3tests/functional", "s3tests_boto3/functional"):
        if (suite_dir / candidate).is_dir():
            return candidate
    raise ConformanceError(
        f"Neither s3tests/functional nor s3tests_boto3/functional found under {suite_dir}"
    )


def _run_pytest(
    cfg: CephConfig,
    snowy: SnowyServer,
    work_dir: Path,
    conf_path: Path,
    exclusion_expr: str,
    junit_file: Path,
) -> None:
    suite_dir = cfg.ceph_dir
    if suite_dir is None:
        suite_dir = work_dir / "s3-tests"
        print(f"Fetching Ceph s3-tests ({cfg.ceph_repo} @ {cfg.ceph_ref})...")
        head = git_shallow_checkout(cfg.ceph_repo, cfg.ceph_ref, suite_dir)
        print(f"Checked out Ceph s3-tests commit: {head}")

    test_target = _resolve_test_target(suite_dir)
    venv_dir = work_dir / "venv"
    print("Preparing isolated Python virtualenv for Ceph s3-tests...")
    run_checked([sys.executable, "-m", "venv", str(venv_dir)])
    run_checked(
        [
            str(venv_dir / "bin" / "pip"),
            "install",
            "--quiet",
            "-r",
            str(suite_dir / "requirements.txt"),
            f"pytest=={cfg.pytest_version}",
        ]
    )

    deselect_args: list[str] = []
    for nodeid in collect_exact_deselects(cfg.exclusions_file, test_target, cfg.backend):
        deselect_args.extend(["--snowy-deselect-exact", nodeid])

    pytest_env = isolated_env(
        snowy.home_dir,
        snowy.xdg_dir,
        strip_prefixes=(),
        strip_keys=STRIPPED_AWS_ENV,
        extra={
            "PYTHONPATH": f"{CONFORMANCE_DIR}:{suite_dir}",
            "S3_USE_SIGV4": "1",
            "S3TEST_CONF": str(conf_path),
        },
    )
    print(
        f"Running Ceph s3-tests ({test_target}, backend={cfg.backend}) against {snowy.base_url}..."
    )
    proc = subprocess.run(
        [
            str(venv_dir / "bin" / "python"),
            "-m",
            "pytest",
            "-p",
            "snowy_s3tests_plugin",
            test_target,
            "-m",
            "not fails_on_aws",
            "-k",
            exclusion_expr,
            *deselect_args,
            f"--junitxml={junit_file}",
            "-v",
        ],
        cwd=str(suite_dir),
        env=pytest_env,
        check=False,
    )
    if proc.returncode != 0:
        raise ConformanceError(f"Ceph s3-tests pytest exited with code {proc.returncode}")
    verify_junit_xml(junit_file, cfg.backend)


def run(cfg: CephConfig) -> None:
    if not cfg.exclusions_file.is_file():
        raise ConformanceError(f"Exclusion manifest not found: {cfg.exclusions_file}")
    exclusion_expr = build_exclusion_expr(cfg.exclusions_file, cfg.backend)
    if cfg.print_exclusions:
        print(exclusion_expr)
        return

    require_executable(cfg.snowy_bin, "build with: mise run build")
    if not DEFAULT_PLUGIN.is_file():
        raise ConformanceError(f"Pytest bucket teardown plugin not found: {DEFAULT_PLUGIN}")
    host, port = _parse_host_port(cfg.listen_addr)

    work_dir = Path(tempfile.mkdtemp(prefix="snowy-ceph."))
    conf_path = work_dir / "s3tests.conf"
    junit_file = work_dir / f"ceph-s3tests-{cfg.backend}.xml"
    snowy = SnowyServer(
        SnowyServerSpec(
            snowy_bin=cfg.snowy_bin,
            work_dir=work_dir,
            listen_addr=cfg.listen_addr,
            admin_username="ceph-main",
            admin_password="ceph-main-pass-12345",
            dev=True,
            extra_env={
                "SNOWY_SERVER_DEFAULT_BUCKET_TYPE": cfg.backend,
                "SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS": "false",
                "SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE": "true",
            },
            log_prefix="snowy-serve",
        )
    )
    failed = False
    try:
        print(
            f"Starting snowy serve --dev on {snowy.base_url} "
            f"with SNOWY_SERVER_DEFAULT_BUCKET_TYPE={cfg.backend}..."
        )
        snowy.start(ready_timeout=30.0)
        principals = _bootstrap_principals(snowy, cfg.backend)
        _write_and_validate_s3tests_conf(conf_path, host, port, principals)
        if cfg.bootstrap_only:
            print(
                f"PASS: bootstrap, {cfg.backend} default-bucket probe, "
                "s3tests.conf generation, and exclusion parsing succeeded."
            )
            return
        _run_pytest(cfg, snowy, work_dir, conf_path, exclusion_expr, junit_file)
    except BaseException:
        failed = True
        raise
    finally:
        snowy.stop(expect_clean=False)
        if cfg.junit_out is not None and junit_file.is_file():
            cfg.junit_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(junit_file, cfg.junit_out)
        if failed:
            snowy.dump_logs(tail_lines=100)
        shutil.rmtree(work_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> CephConfig:
    parser = argparse.ArgumentParser(
        prog="snowy_conformance ceph",
        description="Run the pinned Ceph s3-tests conformance suite against SnowyS3.",
    )
    parser.add_argument(
        "--backend",
        choices=("cas", "filetree"),
        default=os.environ.get("STORAGE_BACKEND", "cas"),
        help="SnowyS3 storage backend (env: STORAGE_BACKEND, default: cas)",
    )
    parser.add_argument("--bootstrap-only", action="store_true")
    parser.add_argument("--print-exclusions", action="store_true")
    parser.add_argument(
        "exclusions_override",
        nargs="?",
        type=Path,
        default=None,
        help="Optional exclusions file override when using --print-exclusions",
    )
    parser.add_argument(
        "--snowy-bin",
        type=Path,
        default=Path(os.environ.get("SNOWY_BIN", str(DEFAULT_SNOWY_BIN))),
    )
    parser.add_argument(
        "--exclusions",
        type=Path,
        default=Path(os.environ.get("EXCLUSIONS_FILE", str(DEFAULT_EXCLUSIONS))),
    )
    parser.add_argument(
        "--listen",
        default=os.environ.get("SNOWY_LISTEN_ADDR", DEFAULT_LISTEN_ADDR),
    )
    ns = parser.parse_args(argv)
    exclusions = ns.exclusions_override if ns.exclusions_override is not None else ns.exclusions
    ceph_dir_env = os.environ.get("CEPH_S3TESTS_DIR", "").strip()
    junit_out_env = os.environ.get("JUNIT_OUT", "").strip()
    return CephConfig(
        backend=str(ns.backend),
        snowy_bin=Path(ns.snowy_bin),
        exclusions_file=Path(exclusions),
        ceph_repo=os.environ.get("CEPH_S3TESTS_REPO", DEFAULT_CEPH_REPO),
        ceph_ref=os.environ.get("CEPH_S3TESTS_REF", DEFAULT_CEPH_REF),
        ceph_dir=Path(ceph_dir_env) if ceph_dir_env else None,
        listen_addr=str(ns.listen),
        junit_out=Path(junit_out_env) if junit_out_env else None,
        pytest_version=os.environ.get("PYTEST_VERSION", DEFAULT_PYTEST_VERSION),
        bootstrap_only=bool(ns.bootstrap_only),
        print_exclusions=bool(ns.print_exclusions),
    )


def main(argv: list[str]) -> int:
    run(parse_args(argv))
    return 0
