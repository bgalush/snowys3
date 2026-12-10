#!/usr/bin/env bash
set -euo pipefail

# Runs the pure-Go Tigris S3 API compatibility suite against an ephemeral
# `snowy serve --dev` instance configured with SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas,
# and enforces the committed monotonic pass-list ratchet.
#
# Usage:
#   ./tests/conformance/run_tigris.sh
#   ./tests/conformance/run_tigris.sh --check-only <results.json> [passlist.txt]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

SNOWY_BIN="${SNOWY_BIN:-${REPO_ROOT}/target/snowy}"
PASSLIST_FILE="${PASSLIST_FILE:-${SCRIPT_DIR}/tigris_passlist.txt}"
TIGRIS_SUITE_REPO="${TIGRIS_SUITE_REPO:-https://github.com/tigrisdata-community/s3-api-compat-tests.git}"
# Pinned 40-char commit SHA of upstream Tigris S3 API compatibility suite.
TIGRIS_SUITE_REF="${TIGRIS_SUITE_REF:-1f5a825b1c0d91c74cdb7bd31d50b38f47deabd3}"
TIGRIS_SUITE_DIR="${TIGRIS_SUITE_DIR:-}"
TIGRIS_BIN="${TIGRIS_BIN:-}"
TIGRIS_BIN_REF_FILE="${TIGRIS_BIN_REF_FILE:-}"
SNOWY_LISTEN_ADDR="${SNOWY_LISTEN_ADDR:-127.0.0.1:19000}"
RESULTS_OUT="${RESULTS_OUT:-}"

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

PYTHON_BIN="$(resolve_tool "${PYTHON_BIN:-python3}" || true)"
JQ_BIN="$(resolve_tool "${JQ_BIN:-jq}" || true)"
GO_BIN="$(resolve_tool "${GO_BIN:-go}" || true)"

check_ratchet() {
	local results_json="$1"
	local passlist_path="$2"

	if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
		echo "ERROR: required command not found in PATH: python3" >&2
		exit 1
	fi

	"$PYTHON_BIN" - "$results_json" "$passlist_path" <<'PY'
import json
import sys

results_path, passlist_path = sys.argv[1], sys.argv[2]

with open(passlist_path, "r", encoding="utf-8") as fh:
    required = []
    seen_req = set()
    for raw_line in fh:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen_req:
            print(f"ERROR: duplicate operation in pass-list: {line}", file=sys.stderr)
            sys.exit(2)
        seen_req.add(line)
        required.append(line)

if not required:
    print(f"ERROR: pass-list {passlist_path} contains no required operations", file=sys.stderr)
    sys.exit(2)

try:
    with open(results_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
except Exception as exc:
    print(f"ERROR: failed to read Tigris results JSON ({results_path}): {exc}", file=sys.stderr)
    sys.exit(1)

providers = report.get("providers")
if not isinstance(providers, list) or len(providers) == 0:
    print(f"ERROR: Tigris report {results_path} contains no provider results", file=sys.stderr)
    sys.exit(1)

provider = providers[0]
results = provider.get("results")
if not isinstance(results, list) or len(results) == 0:
    print(f"ERROR: Tigris provider {provider.get('name')!r} reported zero test results", file=sys.stderr)
    sys.exit(1)

by_op = {}
for item in results:
    op = item.get("operation")
    if isinstance(op, str) and op:
        by_op[op] = item

passed_ops = sorted(op for op, item in by_op.items() if item.get("status") == "pass")
regressions = []
for op in required:
    entry = by_op.get(op)
    if entry is None:
        regressions.append((op, "missing", "operation not present in Tigris results"))
        continue
    status = entry.get("status", "unknown")
    if status != "pass":
        detail = entry.get("error") or entry.get("notes") or ""
        regressions.append((op, status, detail))

newly_passing = [op for op in passed_ops if op not in seen_req]

print(
    f"Tigris S3 compatibility summary: provider={provider.get('name', 'unknown')} "
    f"total={len(results)} passed={len(passed_ops)} "
    f"ratchet_required={len(required)} regressions={len(regressions)}"
)

if newly_passing:
    print("Newly passing operations available to ratchet into tigris_passlist.txt:")
    for op in newly_passing:
        print(f"  + {op}")

if regressions:
    print("ERROR: Tigris S3 compatibility ratchet FAILED — regressed operations:", file=sys.stderr)
    for op, status, detail in regressions:
        suffix = f" ({detail})" if detail else ""
        print(f"  - {op}: status={status}{suffix}", file=sys.stderr)
    sys.exit(1)

print(f"PASS: all {len(required)} pass-listed Tigris S3 compatibility operations passed.")
PY
}

if [[ "${1:-}" == "--check-only" ]]; then
	if [[ $# -lt 2 ]]; then
		echo "Usage: $0 --check-only <results.json> [passlist.txt]" >&2
		exit 2
	fi
	check_ratchet "$2" "${3:-${PASSLIST_FILE}}"
	exit 0
fi

USE_PREBAKED_TIGRIS=0
if [[ -n "$TIGRIS_BIN" && -x "$TIGRIS_BIN" ]]; then
	if [[ -z "$TIGRIS_BIN_REF_FILE" ]]; then
		USE_PREBAKED_TIGRIS=1
	elif [[ -f "$TIGRIS_BIN_REF_FILE" ]] && [[ "$(tr -d '[:space:]' <"$TIGRIS_BIN_REF_FILE")" == "$TIGRIS_SUITE_REF" ]]; then
		USE_PREBAKED_TIGRIS=1
	fi
fi

if ! command -v curl >/dev/null 2>&1; then
	echo "ERROR: required command not found in PATH: curl" >&2
	exit 1
fi
if [[ -z "$JQ_BIN" || ! -x "$JQ_BIN" ]]; then
	echo "ERROR: required command not found in PATH: jq" >&2
	exit 1
fi
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
	echo "ERROR: required command not found in PATH: python3" >&2
	exit 1
fi
if [[ "$USE_PREBAKED_TIGRIS" -ne 1 ]]; then
	if ! command -v git >/dev/null 2>&1; then
		echo "ERROR: required command not found in PATH: git" >&2
		exit 1
	fi
	if [[ -z "$GO_BIN" || ! -x "$GO_BIN" ]]; then
		echo "ERROR: required command not found in PATH: go" >&2
		exit 1
	fi
fi

if [[ ! -x "$SNOWY_BIN" ]]; then
	echo "ERROR: snowy binary not executable at $SNOWY_BIN (build with: CGO_ENABLED=0 go build -o target/snowy ./cmd/snowy)" >&2
	exit 1
fi

if [[ ! -f "$PASSLIST_FILE" ]]; then
	echo "ERROR: pass-list file not found: $PASSLIST_FILE" >&2
	exit 1
fi

WORK_DIR="$(mktemp -d)"
SERVER_LOG="${WORK_DIR}/snowy-serve.log"
RESULTS_FILE="${WORK_DIR}/tigris-results.json"
SNOWY_PID=""

cleanup() {
	local exit_code=$?
	if [[ -n "$SNOWY_PID" ]] && kill -0 "$SNOWY_PID" 2>/dev/null; then
		kill -TERM "$SNOWY_PID" 2>/dev/null || true
		wait "$SNOWY_PID" 2>/dev/null || true
	fi
	if [[ -n "$RESULTS_OUT" && -f "$RESULTS_FILE" ]]; then
		mkdir -p "$(dirname "$RESULTS_OUT")"
		cp "$RESULTS_FILE" "$RESULTS_OUT"
	fi
	if [[ $exit_code -ne 0 && -f "$SERVER_LOG" ]]; then
		echo "--- snowy serve stderr/stdout (tail) ---" >&2
		tail -n 100 "$SERVER_LOG" >&2 || true
	fi
	rm -rf "$WORK_DIR"
	exit "$exit_code"
}
trap cleanup EXIT

ADMIN_USER="conformance-admin"
ADMIN_PASS="conformance-pass-12345"

echo "Starting snowy serve --dev on http://${SNOWY_LISTEN_ADDR} with SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas..."
SNOWY_SERVER_LISTEN="$SNOWY_LISTEN_ADDR" \
SNOWY_SERVER_DEFAULT_BUCKET_TYPE="cas" \
SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS="false" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME="$ADMIN_USER" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD="$ADMIN_PASS" \
	"$SNOWY_BIN" serve --dev >"$SERVER_LOG" 2>&1 &
SNOWY_PID=$!

BASE_URL="http://${SNOWY_LISTEN_ADDR}"
ready=0
for _ in $(seq 1 400); do
	if ! kill -0 "$SNOWY_PID" 2>/dev/null; then
		echo "ERROR: snowy serve exited prematurely before becoming ready" >&2
		exit 1
	fi
	if curl -fsS "${BASE_URL}/snowy/readyz" >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.05
done
if [[ "$ready" -ne 1 ]]; then
	echo "ERROR: snowy serve did not become ready at ${BASE_URL}/snowy/readyz" >&2
	exit 1
fi

echo "Authenticating with SnowyS3 Control Plane and minting S3 key..."
LOGIN_RESP="$(curl -fsS -X POST "${BASE_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}")"
ADMIN_TOKEN="$(printf '%s' "$LOGIN_RESP" | "$JQ_BIN" -er '.token')"

# Verify SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas genuinely overrode --dev's memory default.
PROBE_BUCKET="cas-default-probe"
PROBE_RESP="$(curl -fsS -X POST "${BASE_URL}/snowy/api/v1/buckets" \
	-H "Authorization: Bearer ${ADMIN_TOKEN}" \
	-H "Content-Type: application/json" \
	-d "{\"name\":\"${PROBE_BUCKET}\"}")"
PROBE_TYPE="$(printf '%s' "$PROBE_RESP" | "$JQ_BIN" -er '.storage_type')"
if [[ "$PROBE_TYPE" != "cas" ]]; then
	echo "ERROR: default bucket type resolved to ${PROBE_TYPE:?}, expected cas" >&2
	exit 1
fi
curl -fsS -X DELETE "${BASE_URL}/snowy/api/v1/buckets/${PROBE_BUCKET}" \
	-H "Authorization: Bearer ${ADMIN_TOKEN}" >/dev/null

KEY_RESP="$(curl -fsS -X POST "${BASE_URL}/snowy/api/v1/keys" \
	-H "Authorization: Bearer ${ADMIN_TOKEN}" \
	-H "Content-Type: application/json" \
	-d '{"name":"tigris-conformance","grants":"inherit","default_bucket_type":"cas"}')"
ACCESS_KEY_ID="$(printf '%s' "$KEY_RESP" | "$JQ_BIN" -er '.credential.access_key_id')"
SECRET_ACCESS_KEY="$(printf '%s' "$KEY_RESP" | "$JQ_BIN" -er '.secret_access_key')"

suite_rc=0
if [[ "$USE_PREBAKED_TIGRIS" -eq 1 ]]; then
	echo "Running pre-baked Tigris S3 API compatibility suite (${TIGRIS_BIN} @ ${TIGRIS_SUITE_REF}) against ${BASE_URL}..."
	env \
		-u AWS_ACCESS_KEY_ID \
		-u AWS_SECRET_ACCESS_KEY \
		-u AWS_SESSION_TOKEN \
		-u AWS_ENDPOINT_URL \
		-u AWS_ENDPOINT_URL_S3 \
		-u TIGRIS_ACCESS_KEY_ID \
		-u TIGRIS_SECRET_ACCESS_KEY \
		-u TIGRIS_STS_ENDPOINT \
		-u R2_ACCESS_KEY_ID \
		-u R2_SECRET_ACCESS_KEY \
		-u R2_ENDPOINT \
		-u GCS_ACCESS_KEY_ID \
		-u GCS_SECRET_ACCESS_KEY \
		-u AWS_S3_ACCESS_KEY_ID \
		-u AWS_S3_SECRET_ACCESS_KEY \
		-u AWS_S3_REGION \
		NEON_STORAGE_ENDPOINT="$BASE_URL" \
		NEON_STORAGE_REGION="us-east-1" \
		NEON_STORAGE_ACCESS_KEY_ID="$ACCESS_KEY_ID" \
		NEON_STORAGE_SECRET_ACCESS_KEY="$SECRET_ACCESS_KEY" \
		"$TIGRIS_BIN" --output="$RESULTS_FILE" || suite_rc=$?
else
	SUITE_DIR="$TIGRIS_SUITE_DIR"
	if [[ -z "$SUITE_DIR" ]]; then
		SUITE_DIR="${WORK_DIR}/s3-api-compat-tests"
		echo "Fetching Tigris S3 compatibility suite (${TIGRIS_SUITE_REPO} @ ${TIGRIS_SUITE_REF})..."
		git init -q "$SUITE_DIR"
		git -C "$SUITE_DIR" remote add origin "$TIGRIS_SUITE_REPO"
		git -C "$SUITE_DIR" fetch --depth 1 origin "$TIGRIS_SUITE_REF"
		git -C "$SUITE_DIR" checkout -q FETCH_HEAD
		echo "Checked out Tigris suite commit: $(git -C "$SUITE_DIR" rev-parse HEAD)"
	fi

	echo "Running Tigris S3 API compatibility suite against ${BASE_URL}..."
	(
		cd "$SUITE_DIR"
		env \
			-u AWS_ACCESS_KEY_ID \
			-u AWS_SECRET_ACCESS_KEY \
			-u AWS_SESSION_TOKEN \
			-u AWS_ENDPOINT_URL \
			-u AWS_ENDPOINT_URL_S3 \
			-u TIGRIS_ACCESS_KEY_ID \
			-u TIGRIS_SECRET_ACCESS_KEY \
			-u TIGRIS_STS_ENDPOINT \
			-u R2_ACCESS_KEY_ID \
			-u R2_SECRET_ACCESS_KEY \
			-u R2_ENDPOINT \
			-u GCS_ACCESS_KEY_ID \
			-u GCS_SECRET_ACCESS_KEY \
			-u AWS_S3_ACCESS_KEY_ID \
			-u AWS_S3_SECRET_ACCESS_KEY \
			-u AWS_S3_REGION \
			NEON_STORAGE_ENDPOINT="$BASE_URL" \
			NEON_STORAGE_REGION="us-east-1" \
			NEON_STORAGE_ACCESS_KEY_ID="$ACCESS_KEY_ID" \
			NEON_STORAGE_SECRET_ACCESS_KEY="$SECRET_ACCESS_KEY" \
			"$GO_BIN" run . --output="$RESULTS_FILE"
	) || suite_rc=$?
fi

if [[ "$suite_rc" -ne 0 ]]; then
	echo "ERROR: Tigris suite exited with non-zero code ${suite_rc}" >&2
	exit "$suite_rc"
fi
if [[ ! -s "$RESULTS_FILE" ]]; then
	echo "ERROR: Tigris suite exited cleanly without producing ${RESULTS_FILE}" >&2
	exit 1
fi

check_ratchet "$RESULTS_FILE" "$PASSLIST_FILE"
