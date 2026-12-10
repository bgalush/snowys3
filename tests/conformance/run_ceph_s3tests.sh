#!/usr/bin/env bash
set -euo pipefail

# Runs the pinned Ceph `s3-tests` (s3tests/functional) conformance suite
# against an ephemeral `snowy serve --dev` instance configured with either the
# `cas` or `filetree` default bucket backend, enforcing the committed v0.7.0
# exclusion manifest as a ratchet (any unexcluded test failure fails the run).
# Versioning, Object Lock, and SSE-S3/SSE-C/bucket encryption tests run on `cas`
# and are automatically excluded on `filetree` (which intentionally rejects
# PutBucketVersioning, Object Lock, PutBucketEncryption, and SSE headers with
# 400 InvalidBucketState).
#
# Usage:
#   STORAGE_BACKEND=cas ./tests/conformance/run_ceph_s3tests.sh
#   STORAGE_BACKEND=filetree ./tests/conformance/run_ceph_s3tests.sh
#   ./tests/conformance/run_ceph_s3tests.sh --bootstrap-only
#   ./tests/conformance/run_ceph_s3tests.sh --print-exclusions [exclusions.txt]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STORAGE_BACKEND="${STORAGE_BACKEND:-cas}"
SNOWY_BIN="${SNOWY_BIN:-${REPO_ROOT}/target/snowy}"
EXCLUSIONS_FILE="${EXCLUSIONS_FILE:-${SCRIPT_DIR}/ceph_s3_tests_exclusions.txt}"
CEPH_S3TESTS_REPO="${CEPH_S3TESTS_REPO:-https://github.com/ceph/s3-tests.git}"
# Pinned 40-char commit SHA of upstream ceph/s3-tests (final archived master commit).
CEPH_S3TESTS_REF="${CEPH_S3TESTS_REF:-5b3987116eca0b4b8fa57d6b10f3db57bab196b6}"
CEPH_S3TESTS_DIR="${CEPH_S3TESTS_DIR:-}"
SNOWY_LISTEN_ADDR="${SNOWY_LISTEN_ADDR:-127.0.0.1:19001}"
JUNIT_OUT="${JUNIT_OUT:-}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
JQ_BIN="${JQ_BIN:-jq}"
PYTEST_VERSION="${PYTEST_VERSION:-8.3.5}"

resolve_tool() {
	local name="$1"
	if [[ "$name" == */* ]]; then
		if [[ -x "$name" ]]; then
			printf '%s\n' "$name"
			return 0
		fi
		return 1
	fi
	if command -v mise >/dev/null 2>&1; then
		local resolved
		if resolved="$(mise -C "$REPO_ROOT" which "$name" 2>/dev/null)" && [[ -x "$resolved" ]]; then
			printf '%s\n' "$resolved"
			return 0
		fi
	fi
	command -v "$name" 2>/dev/null
}

PYTHON_BIN="$(resolve_tool "$PYTHON_BIN" || true)"
JQ_BIN="$(resolve_tool "$JQ_BIN" || true)"

build_exclusion_expr() {
	local exclusions_path="$1"
	local backend="${2:-$STORAGE_BACKEND}"

	"$PYTHON_BIN" - "$exclusions_path" "$backend" <<'PY'
import re
import sys

path = sys.argv[1]
backend = sys.argv[2]
token_re = re.compile(r"^[A-Za-z0-9_.:/\-]+$")
exact_nodeid_re = re.compile(r"^[A-Za-z0-9_.:/\[\]\-]+$")
base_sentinels = (
    "s3tests/functional/test_s3.py",
    "s3tests_boto3/functional/test_s3.py",
    "s3tests/functional/test_s3.py::test_bucket_listv2_basic",
    "s3tests/functional/test_s3.py::test_bucket_list_delimiter_prefix",
    "s3tests/functional/test_s3.py::test_object_head_not_exists",
    "s3tests/functional/test_s3.py::test_multipart_upload_etags",
    "s3tests/functional/test_s3.py::test_multipart_upload_contents",
    "s3tests/functional/test_s3.py::test_object_write_read_update_read_delete",
    "s3tests/functional/test_s3.py::test_object_set_get_metadata_none_to_good",
    "s3tests/functional/test_s3.py::test_object_write_cache_control",
    "s3tests/functional/test_s3.py::test_object_write_expires",
    "s3tests/functional/test_s3.py::test_presigned_url_expiration",
    "s3tests/functional/test_s3.py::test_set_cors",
    "s3tests/functional/test_s3.py::test_object_copy_same_bucket",
    "s3tests/functional/test_s3.py::test_object_copy_to_itself",
    "s3tests/functional/test_s3.py::test_bucket_delete_nonempty",
    "s3tests/functional/test_s3.py::test_bucket_create_exists_nonowner",
    "s3tests/functional/test_s3.py::test_object_read_range",
    "s3tests/functional/test_s3.py::test_bucket_create_naming_good_starts_alpha",
    "s3tests/functional/test_s3.py::test_put_object_if_match",
    "s3tests/functional/test_s3.py::test_get_object_ifnonematch_good",
    "s3tests/functional/test_s3.py::test_session_token_auth",
    "s3tests/functional/test_s3.py::test_object_accesses_allowed",
    "s3tests/functional/test_s3.py::test_evaluate_conditions",
    "s3tests/functional/test_s3.py::test_set_bucket_tagging",
    "s3tests/functional/test_s3.py::test_get_obj_tagging",
    "s3tests/functional/test_s3.py::test_get_obj_head_tagging",
    "s3tests/functional/test_s3.py::test_set_multipart_tagging",
    "s3tests/functional/test_s3.py::test_lifecycle_set",
    "s3tests/functional/test_s3.py::test_lifecycle_delete",
    "s3tests/functional/test_s3.py::test_lifecycle_set_filter",
    "s3tests/functional/test_s3.py::test_lifecycle_set_multipart",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_put",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_head",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_tags_head",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_and_tags_head",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc32",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc32c",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_sha1",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_sha256",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc64nvme",
    "s3tests/functional/test_s3.py::test_get_object_attributes",
    "s3tests/functional/test_s3.py::test_get_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_get_single_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_get_checksum_object_attributes",
    "s3tests/functional/test_s3.py::test_get_multipart_checksum_object_attributes",
    "s3tests/functional/test_s3.py::test_get_paginated_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_list_buckets_paginated",
    "s3tests/functional/test_s3.py::test_object_content_encoding_aws_chunked",
    "s3tests/functional/test_s3.py::test_put_obj_with_tags",
    "s3tests/functional/test_s3.py::test_get_undefined_public_block",
    "s3tests/functional/test_s3.py::test_put_public_block",
    "s3tests/functional/test_s3.py::test_block_public_policy",
    "s3tests/functional/test_s3.py::test_block_public_restrict_public_buckets",
    "s3tests/functional/test_s3.py::test_put_get_delete_public_block",
    "s3tests/functional/test_s3.py::test_bucket_create_delete_bucket_ownership",
    "s3tests/functional/test_s3.py::test_multipart_upload",
    "s3tests/functional/test_s3.py::test_multipart_upload_small",
    "s3tests/functional/test_s3.py::test_multipart_reupload_checksum_and_etag",
)
versioning_sentinels = (
    "s3tests/functional/test_s3.py::test_versioning_bucket_create_suspend",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_read_remove",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_read_remove_head",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_versions_remove_all",
    "s3tests/functional/test_s3.py::test_versioning_multi_object_delete",
    "s3tests/functional/test_s3.py::test_delete_marker_versioned",
    "s3tests/functional/test_s3.py::test_object_copy_versioned_bucket",
    "s3tests/functional/test_s3.py::test_get_versioned_object_attributes",
)
object_lock_sentinels = (
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_lock",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_lock_enable_after_create",
    "s3tests/functional/test_s3.py::test_object_lock_get_obj_lock",
    "s3tests/functional/test_s3.py::test_object_lock_suspend_versioning",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_retention",
    "s3tests/functional/test_s3.py::test_object_lock_get_obj_retention",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_retention_shorten_period_bypass",
    "s3tests/functional/test_s3.py::test_object_lock_delete_object_with_retention",
    "s3tests/functional/test_s3.py::test_object_lock_multi_delete_object_with_retention",
    "s3tests/functional/test_s3.py::test_object_lock_put_legal_hold",
    "s3tests/functional/test_s3.py::test_object_lock_get_legal_hold",
    "s3tests/functional/test_s3.py::test_object_lock_delete_object_with_legal_hold_on",
    "s3tests/functional/test_s3.py::test_object_lock_uploading_obj",
)
encryption_sentinels = (
    "s3tests/functional/test_s3.py::test_put_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_get_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_delete_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_sse_s3_default_upload_1kb",
    "s3tests/functional/test_s3.py::test_sse_s3_default_method_head",
    "s3tests/functional/test_s3.py::test_sse_s3_default_multipart_upload",
    "s3tests/functional/test_s3.py::test_sse_s3_encrypted_upload_1mb",
    "s3tests/functional/test_s3.py::test_encrypted_transfer_1kb",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_method_head",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_present",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_multipart_upload",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_unaligned_multipart_upload",
    "s3tests/functional/test_s3.py::test_get_sse_c_encrypted_object_attributes",
    "s3tests/functional/test_s3.py::test_put_obj_enc_conflict_c_s3",
    "s3tests/functional/test_s3.py::test_copy_enc[sse-s3-sse-c-STANDARD-STANDARD-1024]",
    "s3tests/functional/test_s3.py::test_copy_enc[sse-c-sse-c-STANDARD-STANDARD-1024]",
    "s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-s3-STANDARD-STANDARD-8388608]",
)
all_sentinels = base_sentinels + versioning_sentinels + object_lock_sentinels + encryption_sentinels
filetree_excluded_tokens = (
    "versioning",
    "version_id",
    "versioned",
    "list_versions",
    "delete_marker",
    "current_object",
    "object_current",
    "object_lock",
    "legal_hold",
    "retention",
    "bypass_governance",
    "sse_",
    "ssec",
    "sse_c",
    "sse_s3",
    "encryption",
    "encrypted",
    "customer_key",
    "copy_enc",
    "copy_part_enc",
    "enc_conflict",
)
patterns = []
exact_deselects = []
seen = set()

with open(path, "r", encoding="utf-8") as fh:
    for lineno, raw_line in enumerate(fh, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        is_exact = "::" in line
        validator = exact_nodeid_re if is_exact else token_re
        if not validator.match(line):
            print(
                f"ERROR: invalid exclusion pattern on line {lineno} of {path}: {line!r}",
                file=sys.stderr,
            )
            sys.exit(2)
        lowered = line.lower()
        for sentinel in all_sentinels:
            matched = (lowered == sentinel.lower()) if is_exact else (lowered in sentinel.lower())
            if matched:
                print(
                    f"ERROR: overly broad exclusion pattern on line {lineno} of {path}: "
                    f"{line!r} matches supported nodeid {sentinel!r}",
                    file=sys.stderr,
                )
                sys.exit(2)
        if line in seen:
            print(
                f"ERROR: duplicate exclusion pattern on line {lineno} of {path}: {line!r}",
                file=sys.stderr,
            )
            sys.exit(2)
        seen.add(line)
        if is_exact:
            exact_deselects.append(line)
        else:
            patterns.append(line)

if backend == "filetree":
    # POSIX filetree buckets intentionally remain unversioned and plain POSIX,
    # rejecting PutBucketVersioning, Object Lock, PutBucketEncryption, and SSE
    # headers with 400 InvalidBucketState; exclude versioning, Object Lock, and
    # SSE/encryption tests only on filetree while preserving all tagging,
    # lifecycle, and core S3 tests.
    for token in filetree_excluded_tokens:
        for sentinel in base_sentinels:
            if token.lower() in sentinel.lower():
                print(
                    f"ERROR: filetree exclusion token {token!r} matches base sentinel {sentinel!r}",
                    file=sys.stderr,
                )
                sys.exit(2)
        if token not in seen:
            seen.add(token)
            patterns.append(token)

if not patterns:
    print(f"ERROR: exclusion manifest {path} contains no patterns", file=sys.stderr)
    sys.exit(2)

print("not (" + " or ".join(patterns) + ")")
PY
}

collect_exact_deselects() {
	local exclusions_path="$1"
	local test_target="$2"

	"$PYTHON_BIN" - "$exclusions_path" "$test_target" <<'PY'
import sys

path, test_target = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    for raw_line in fh:
        line = raw_line.strip()
        if not line or line.startswith("#") or "::" not in line:
            continue
        if line.startswith("s3tests/functional/"):
            line = test_target + "/" + line[len("s3tests/functional/"):]
        print(line)
PY
}

verify_junit_xml() {
	local junit_path="$1"
	local backend="$2"
	local min_executed
	case "$backend" in
	cas) min_executed=362 ;;
	filetree) min_executed=240 ;;
	*) min_executed=1 ;;
	esac

	"$PYTHON_BIN" - "$junit_path" "$backend" "$min_executed" <<'PY'
import sys
import xml.etree.ElementTree as ET

path, backend, min_executed = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    tree = ET.parse(path)
except Exception as exc:
    print(f"ERROR: failed to parse JUnit XML {path}: {exc}", file=sys.stderr)
    sys.exit(1)

root = tree.getroot()
if root.tag == "testsuite":
    suites = [root]
elif root.tag == "testsuites":
    suites = list(root.findall("testsuite"))
else:
    print(f"ERROR: unexpected JUnit XML root element <{root.tag}> in {path}", file=sys.stderr)
    sys.exit(1)

total = sum(int(s.attrib.get("tests", "0")) for s in suites)
skipped = sum(int(s.attrib.get("skipped", "0")) for s in suites)
failures = sum(int(s.attrib.get("failures", "0")) for s in suites)
errors = sum(int(s.attrib.get("errors", "0")) for s in suites)
executed = total - skipped

if total <= 0 or executed <= 0:
    print(
        f"ERROR: Ceph s3-tests ({backend}) executed 0 tests (total={total}, skipped={skipped}); "
        "check test path and exclusion filter.",
        file=sys.stderr,
    )
    sys.exit(1)
if executed < min_executed:
    print(
        f"ERROR: Ceph s3-tests ({backend}) executed {executed} tests, below ratchet floor {min_executed} "
        f"(total={total}, skipped={skipped}); check exclusion tokens for unintended over-filtering.",
        file=sys.stderr,
    )
    sys.exit(1)
if failures != 0 or errors != 0:
    print(
        f"ERROR: Ceph s3-tests ({backend}) reported failures={failures}, errors={errors} "
        f"(executed={executed}, total={total}, skipped={skipped}).",
        file=sys.stderr,
    )
    sys.exit(1)

print(
    f"PASS: Ceph s3-tests ({backend}) executed={executed} (floor={min_executed}) total={total} "
    f"skipped={skipped} failures={failures} errors={errors}."
)
PY
}

case "$STORAGE_BACKEND" in
	cas|filetree)
		;;
	*)
		echo "ERROR: STORAGE_BACKEND must be 'cas' or 'filetree', got: ${STORAGE_BACKEND}" >&2
		exit 2
		;;
esac

BOOTSTRAP_ONLY=0
case "${1:-}" in
	--print-exclusions)
		if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
			echo "ERROR: required command not found in PATH: python3" >&2
			exit 1
		fi
		build_exclusion_expr "${2:-${EXCLUSIONS_FILE}}" "$STORAGE_BACKEND"
		exit 0
		;;
	--bootstrap-only)
		BOOTSTRAP_ONLY=1
		;;
	"")
		;;
	*)
		echo "Usage: $0 [--bootstrap-only | --print-exclusions [exclusions.txt]]" >&2
		exit 2
		;;
esac

required_cmds=(curl)
if [[ "$BOOTSTRAP_ONLY" -eq 0 && -z "$CEPH_S3TESTS_DIR" ]]; then
	required_cmds+=(git)
fi
for cmd in "${required_cmds[@]}"; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "ERROR: required command not found in PATH: $cmd" >&2
		exit 1
	fi
done
if [[ -z "$JQ_BIN" || ! -x "$JQ_BIN" ]]; then
	echo "ERROR: required command not found in PATH: jq" >&2
	exit 1
fi
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
	echo "ERROR: required command not found in PATH: python3" >&2
	exit 1
fi

if [[ ! -x "$SNOWY_BIN" ]]; then
	echo "ERROR: snowy binary not executable at $SNOWY_BIN (build with: CGO_ENABLED=0 go build -o target/snowy ./cmd/snowy)" >&2
	exit 1
fi

if [[ ! -f "$EXCLUSIONS_FILE" ]]; then
	echo "ERROR: exclusion manifest not found: $EXCLUSIONS_FILE" >&2
	exit 1
fi

PLUGIN_FILE="${SCRIPT_DIR}/snowy_s3tests_plugin.py"
if [[ ! -f "$PLUGIN_FILE" ]]; then
	echo "ERROR: pytest bucket teardown plugin not found: $PLUGIN_FILE" >&2
	exit 1
fi

EXCLUSION_EXPR="$(build_exclusion_expr "$EXCLUSIONS_FILE" "$STORAGE_BACKEND")"

SNOWY_HOST="${SNOWY_LISTEN_ADDR%:*}"
SNOWY_PORT="${SNOWY_LISTEN_ADDR##*:}"
if [[ -z "$SNOWY_HOST" || -z "$SNOWY_PORT" || "$SNOWY_HOST" == "$SNOWY_LISTEN_ADDR" ]]; then
	echo "ERROR: SNOWY_LISTEN_ADDR must be host:port, got: ${SNOWY_LISTEN_ADDR}" >&2
	exit 2
fi

WORK_DIR="$(mktemp -d)"
ISOLATED_HOME="${WORK_DIR}/home"
ISOLATED_XDG="${WORK_DIR}/config"
mkdir -p "$ISOLATED_HOME" "$ISOLATED_XDG"

SERVER_LOG="${WORK_DIR}/snowy-serve.log"
S3TEST_CONF="${WORK_DIR}/s3tests.conf"
JUNIT_FILE="${WORK_DIR}/ceph-s3tests-${STORAGE_BACKEND}.xml"
SNOWY_PID=""

cleanup() {
	local exit_code=$?
	if [[ -n "$SNOWY_PID" ]] && kill -0 "$SNOWY_PID" 2>/dev/null; then
		kill -TERM "$SNOWY_PID" 2>/dev/null || true
		wait "$SNOWY_PID" 2>/dev/null || true
	fi
	if [[ -n "$JUNIT_OUT" && -f "$JUNIT_FILE" ]]; then
		mkdir -p "$(dirname "$JUNIT_OUT")"
		cp "$JUNIT_FILE" "$JUNIT_OUT"
	fi
	if [[ $exit_code -ne 0 && -f "$SERVER_LOG" ]]; then
		echo "--- snowy serve stderr/stdout (tail) ---" >&2
		tail -n 100 "$SERVER_LOG" >&2 || true
	fi
	rm -rf "$WORK_DIR"
	exit "$exit_code"
}
trap cleanup EXIT

snowy_cli() {
	HOME="$ISOLATED_HOME" \
	XDG_CONFIG_HOME="$ISOLATED_XDG" \
		"$SNOWY_BIN" "$@"
}

ADMIN_USER="ceph-main"
ADMIN_PASS="ceph-main-pass-12345"
ALT_USER="ceph-alt"
ALT_PASS="ceph-alt-pass-12345"
TENANT_USER="ceph-tenant"
TENANT_PASS="ceph-tenant-pass-12345"

echo "Starting snowy serve --dev on http://${SNOWY_LISTEN_ADDR} with SNOWY_SERVER_DEFAULT_BUCKET_TYPE=${STORAGE_BACKEND}..."
HOME="$ISOLATED_HOME" \
XDG_CONFIG_HOME="$ISOLATED_XDG" \
SNOWY_SERVER_LISTEN="$SNOWY_LISTEN_ADDR" \
SNOWY_SERVER_DEFAULT_BUCKET_TYPE="$STORAGE_BACKEND" \
SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS="false" \
SNOWY_SERVER_ALLOW_MEMBER_BUCKET_CREATE="true" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME="$ADMIN_USER" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PASS" \
	"$SNOWY_BIN" serve --dev >"$SERVER_LOG" 2>&1 &
SNOWY_PID=$!

BASE_URL="http://${SNOWY_LISTEN_ADDR}"
ready=0
for _ in $(seq 1 120); do
	if ! kill -0 "$SNOWY_PID" 2>/dev/null; then
		echo "ERROR: snowy serve exited prematurely before becoming ready" >&2
		exit 1
	fi
	if curl -fsS "${BASE_URL}/snowy/readyz" >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.25
done
if [[ "$ready" -ne 1 ]]; then
	echo "ERROR: snowy serve did not become ready at ${BASE_URL}/snowy/readyz" >&2
	exit 1
fi

echo "Bootstrapping main, alt, and tenant users and minting S3 credentials via snowy CLI..."
LOGIN_JSON="$(snowy_cli login \
	--addr "$BASE_URL" \
	--username "$ADMIN_USER" \
	--password "$ADMIN_PASS" \
	--no-save \
	-o json)"
ADMIN_TOKEN="$(printf '%s' "$LOGIN_JSON" | "$JQ_BIN" -er '.token')"
MAIN_USER_ID="$(printf '%s' "$LOGIN_JSON" | "$JQ_BIN" -er '.user.id | tostring')"

# Verify SNOWY_SERVER_DEFAULT_BUCKET_TYPE genuinely overrode --dev's memory default.
PROBE_BUCKET="ceph-${STORAGE_BACKEND}-probe"
PROBE_JSON="$(snowy_cli bucket create "$PROBE_BUCKET" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	-o json)"
PROBE_TYPE="$(printf '%s' "$PROBE_JSON" | "$JQ_BIN" -er '.storage_type')"
if [[ "$PROBE_TYPE" != "$STORAGE_BACKEND" ]]; then
	echo "ERROR: default bucket type resolved to ${PROBE_TYPE:?}, expected ${STORAGE_BACKEND}" >&2
	exit 1
fi
snowy_cli bucket delete "$PROBE_BUCKET" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--yes >/dev/null

ALT_USER_JSON="$(snowy_cli user create "$ALT_USER" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--kind human \
	--role member \
	--password "$ALT_PASS" \
	-o json)"
ALT_USER_ID="$(printf '%s' "$ALT_USER_JSON" | "$JQ_BIN" -er '.id | tostring')"

TENANT_USER_JSON="$(snowy_cli user create "$TENANT_USER" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--kind human \
	--role member \
	--password "$TENANT_PASS" \
	-o json)"
TENANT_USER_ID="$(printf '%s' "$TENANT_USER_JSON" | "$JQ_BIN" -er '.id | tostring')"

MAIN_KEY_JSON="$(snowy_cli key create "ceph-s3tests-main" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--grants inherit \
	--default-bucket-type "$STORAGE_BACKEND" \
	-o json)"
MAIN_ACCESS_KEY="$(printf '%s' "$MAIN_KEY_JSON" | "$JQ_BIN" -er '.credential.access_key_id')"
MAIN_SECRET_KEY="$(printf '%s' "$MAIN_KEY_JSON" | "$JQ_BIN" -er '.secret_access_key')"

ALT_KEY_JSON="$(snowy_cli key create "ceph-s3tests-alt" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--user "$ALT_USER" \
	--grants inherit \
	--default-bucket-type "$STORAGE_BACKEND" \
	-o json)"
ALT_ACCESS_KEY="$(printf '%s' "$ALT_KEY_JSON" | "$JQ_BIN" -er '.credential.access_key_id')"
ALT_SECRET_KEY="$(printf '%s' "$ALT_KEY_JSON" | "$JQ_BIN" -er '.secret_access_key')"

TENANT_KEY_JSON="$(snowy_cli key create "ceph-s3tests-tenant" \
	--addr "$BASE_URL" \
	--token "$ADMIN_TOKEN" \
	--user "$TENANT_USER" \
	--grants inherit \
	--default-bucket-type "$STORAGE_BACKEND" \
	-o json)"
TENANT_ACCESS_KEY="$(printf '%s' "$TENANT_KEY_JSON" | "$JQ_BIN" -er '.credential.access_key_id')"
TENANT_SECRET_KEY="$(printf '%s' "$TENANT_KEY_JSON" | "$JQ_BIN" -er '.secret_access_key')"

(
	umask 077
	cat >"$S3TEST_CONF" <<EOF
[DEFAULT]
host = ${SNOWY_HOST}
port = ${SNOWY_PORT}
is_secure = no
ssl_verify = False

[fixtures]
bucket prefix = s3tests-{random}-
iam name prefix = s3tests-{random}-
iam path prefix = /s3tests/

[s3 main]
api_name =
user_id = ${MAIN_USER_ID}
display_name = ${ADMIN_USER}
email = main@snowys3.local
access_key = ${MAIN_ACCESS_KEY}
secret_key = ${MAIN_SECRET_KEY}

[s3 alt]
user_id = ${ALT_USER_ID}
display_name = ${ALT_USER}
email = alt@snowys3.local
access_key = ${ALT_ACCESS_KEY}
secret_key = ${ALT_SECRET_KEY}

[s3 tenant]
user_id = ${TENANT_USER_ID}
display_name = ${TENANT_USER}
tenant = testx
email = tenant@snowys3.local
access_key = ${TENANT_ACCESS_KEY}
secret_key = ${TENANT_SECRET_KEY}

[iam]
user_id = ${MAIN_USER_ID}
display_name = ${ADMIN_USER}
email = iam@snowys3.local
access_key = ${MAIN_ACCESS_KEY}
secret_key = ${MAIN_SECRET_KEY}

[iam root]
user_id = ${MAIN_USER_ID}
display_name = ${ADMIN_USER}
account_id = 000000000001
email = iam-root@snowys3.local
access_key = ${MAIN_ACCESS_KEY}
secret_key = ${MAIN_SECRET_KEY}

[iam alt root]
user_id = ${ALT_USER_ID}
display_name = ${ALT_USER}
account_id = 000000000002
email = iam-alt-root@snowys3.local
access_key = ${ALT_ACCESS_KEY}
secret_key = ${ALT_SECRET_KEY}
EOF
)
chmod 600 "$S3TEST_CONF"

# Validate generated INI syntax and required sections/keys matching ceph/s3-tests configure().
"$PYTHON_BIN" - "$S3TEST_CONF" <<'PY'
import configparser
import sys

cfg = configparser.ConfigParser()
read_ok = cfg.read(sys.argv[1], encoding="utf-8")
if not read_ok:
    raise SystemExit("ERROR: failed to read generated s3tests.conf")

for section, keys in (
    ("DEFAULT", ("host", "port", "is_secure", "ssl_verify")),
    ("fixtures", ("bucket prefix", "iam name prefix", "iam path prefix")),
    ("s3 main", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("s3 alt", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("s3 tenant", ("user_id", "display_name", "tenant", "email", "access_key", "secret_key")),
    ("iam", ("user_id", "display_name", "email", "access_key", "secret_key")),
    ("iam root", ("user_id", "display_name", "account_id", "email", "access_key", "secret_key")),
    ("iam alt root", ("user_id", "display_name", "account_id", "email", "access_key", "secret_key")),
):
    if section != "DEFAULT" and not cfg.has_section(section):
        raise SystemExit(f"ERROR: missing section [{section}] in s3tests.conf")
    for key in keys:
        val = cfg.get(section, key, fallback="").strip()
        if not val:
            raise SystemExit(f"ERROR: empty key {key!r} in section [{section}]")
PY

if [[ "$BOOTSTRAP_ONLY" -eq 1 ]]; then
	echo "PASS: bootstrap, ${STORAGE_BACKEND} default-bucket probe, s3tests.conf generation, and exclusion parsing succeeded."
	exit 0
fi

SUITE_DIR="$CEPH_S3TESTS_DIR"
if [[ -z "$SUITE_DIR" ]]; then
	SUITE_DIR="${WORK_DIR}/s3-tests"
	echo "Fetching Ceph s3-tests (${CEPH_S3TESTS_REPO} @ ${CEPH_S3TESTS_REF})..."
	git init -q "$SUITE_DIR"
	git -C "$SUITE_DIR" remote add origin "$CEPH_S3TESTS_REPO"
	git -C "$SUITE_DIR" fetch --depth 1 origin "$CEPH_S3TESTS_REF"
	git -C "$SUITE_DIR" checkout -q FETCH_HEAD
	echo "Checked out Ceph s3-tests commit: $(git -C "$SUITE_DIR" rev-parse HEAD)"
fi

if [[ -d "${SUITE_DIR}/s3tests/functional" ]]; then
	TEST_TARGET="s3tests/functional"
elif [[ -d "${SUITE_DIR}/s3tests_boto3/functional" ]]; then
	TEST_TARGET="s3tests_boto3/functional"
else
	echo "ERROR: neither s3tests/functional nor s3tests_boto3/functional found under ${SUITE_DIR}" >&2
	exit 1
fi

VENV_DIR="${WORK_DIR}/venv"
echo "Preparing isolated Python virtualenv for Ceph s3-tests..."
"$PYTHON_BIN" -m venv "$VENV_DIR"
"${VENV_DIR}/bin/pip" install --quiet -r "${SUITE_DIR}/requirements.txt" "pytest==${PYTEST_VERSION}"

DESELECT_ARGS=()
while IFS= read -r nodeid; do
	if [[ -n "$nodeid" ]]; then
		DESELECT_ARGS+=(--snowy-deselect-exact "$nodeid")
	fi
done < <(collect_exact_deselects "$EXCLUSIONS_FILE" "$TEST_TARGET")

# POSIX filetree buckets enforce SafePath (no trailing-slash keys) and reject
# simultaneous file + directory prefix collisions (e.g. "foo/bar" and
# "foo/bar/xyzzy") with 400 InvalidKey / 409 Conflict by specification; keep
# these tests active on cas while deselecting them on filetree.
if [[ "$STORAGE_BACKEND" == "filetree" ]]; then
	DESELECT_ARGS+=(
		--snowy-deselect-exact "${TEST_TARGET}/test_s3.py::test_bucket_list_delimiter_basic"
		--snowy-deselect-exact "${TEST_TARGET}/test_s3.py::test_bucket_listv2_delimiter_basic"
		--snowy-deselect-exact "${TEST_TARGET}/test_s3.py::test_bucket_list_delimiter_prefix_ends_with_delimiter"
		--snowy-deselect-exact "${TEST_TARGET}/test_s3.py::test_bucket_listv2_delimiter_prefix_ends_with_delimiter"
		--snowy-deselect-exact "${TEST_TARGET}/test_s3.py::test_bucket_list_delimiter_not_skip_special"
	)
fi

echo "Running Ceph s3-tests (${TEST_TARGET}, backend=${STORAGE_BACKEND}) against ${BASE_URL}..."
(
	cd "$SUITE_DIR"
	env \
		-u AWS_ACCESS_KEY_ID \
		-u AWS_SECRET_ACCESS_KEY \
		-u AWS_SESSION_TOKEN \
		-u AWS_ENDPOINT_URL \
		-u AWS_ENDPOINT_URL_S3 \
		-u AWS_PROFILE \
		-u AWS_CONFIG_FILE \
		-u AWS_SHARED_CREDENTIALS_FILE \
		HOME="$ISOLATED_HOME" \
		XDG_CONFIG_HOME="$ISOLATED_XDG" \
		PYTHONPATH="${SCRIPT_DIR}:${SUITE_DIR}" \
		S3_USE_SIGV4=1 \
		S3TEST_CONF="$S3TEST_CONF" \
		"${VENV_DIR}/bin/python" -m pytest \
			-p snowy_s3tests_plugin \
			"$TEST_TARGET" \
			-m "not fails_on_aws" \
			-k "$EXCLUSION_EXPR" \
			"${DESELECT_ARGS[@]}" \
			--junitxml="$JUNIT_FILE" \
			-v
)
verify_junit_xml "$JUNIT_FILE" "$STORAGE_BACKEND"
