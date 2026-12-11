#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification of Litestream continuous SQLite replication and
# disaster recovery for SnowyS3 using a second ephemeral `snowy serve --dev`
# instance as the S3 replica target.
#
# Scenarios verified:
#   1. Full replication of db/snowy.sqlite + vectors/vectors.sqlite alongside
#      SSE-S3 versioned CAS objects, filetree objects, vector upserts, and
#      online `snowy backup create` (VACUUM INTO); clean exit-0 shutdown while
#      Litestream holds WAL read locks; total DB/vectors wipe + filetree drift
#      recovery via `litestream restore -integrity-check full` -> `snowy restore`.
#   2. Point-in-time recovery (PITR by TXID via `litestream restore -txid`)
#      into `snowy restore` with `.snowy.sqlite-litestream` left intact,
#      followed by resuming Litestream and verifying post-restore writes replicate.
#   3. Lazy `vectors/vectors.sqlite` pickup: starting Litestream before
#      `vectors/` exists, lazily creating a persistent vector index, and
#      confirming automatic replication and restore.
#
# Usage:
#   ./tests/conformance/run_litestream.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

SNOWY_BIN="${SNOWY_BIN:-${REPO_ROOT}/target/snowy}"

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

LITESTREAM_BIN="$(resolve_tool "${LITESTREAM_BIN:-litestream}" || true)"
JQ_BIN="$(resolve_tool "${JQ_BIN:-jq}" || true)"
PYTHON_BIN="$(resolve_tool "${PYTHON_BIN:-python3}" || true)"

for pair in \
	"curl:$(command -v curl || true)" \
	"jq:${JQ_BIN}" \
	"python3:${PYTHON_BIN}" \
	"litestream:${LITESTREAM_BIN}"; do
	tool_name="${pair%%:*}"
	tool_path="${pair#*:}"
	if [[ -z "$tool_path" || ! -x "$tool_path" ]]; then
		echo "ERROR: required command not found in PATH: ${tool_name}" >&2
		exit 1
	fi
done

if [[ ! -x "$SNOWY_BIN" ]]; then
	echo "ERROR: snowy binary not executable at ${SNOWY_BIN} (build with: mise run build)" >&2
	exit 1
fi

# Keep WORK_DIR path short so Unix domain sockets stay well below the 104-byte macOS limit.
TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK_DIR="$(mktemp -d "${TMP_BASE}/snowy-ls.XXXXXX")"
export HOME="${WORK_DIR}/home"
export XDG_CONFIG_HOME="${WORK_DIR}/xdg"
mkdir -p "$HOME" "$XDG_CONFIG_HOME"

PRIMARY_PID=""
TARGET_PID=""
LITESTREAM_PID=""
LAZY_PRIMARY_PID=""
LAZY_LS_PID=""

wait_pid_exit() {
	local pid="$1"
	local timeout_secs="${2:-15}"
	local deadline=$(( $(date +%s) + timeout_secs ))
	while kill -0 "$pid" 2>/dev/null; do
		if (( $(date +%s) >= deadline )); then
			echo "ERROR: process ${pid} did not exit within ${timeout_secs}s; sending SIGKILL" >&2
			kill -KILL "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
			return 124
		fi
		sleep 0.1
	done
	local rc=0
	wait "$pid" || rc=$?
	return "$rc"
}

stop_pid() {
	local pid="$1"
	local timeout_secs="${2:-15}"
	if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
		kill -TERM "$pid" 2>/dev/null || true
		wait_pid_exit "$pid" "$timeout_secs" || true
	fi
}

cleanup() {
	local exit_code=$?
	stop_pid "$LAZY_LS_PID"
	stop_pid "$LAZY_PRIMARY_PID"
	stop_pid "$LITESTREAM_PID"
	stop_pid "$PRIMARY_PID"
	stop_pid "$TARGET_PID"
	if [[ $exit_code -ne 0 ]]; then
		echo "=== Litestream E2E FAILED (exit=${exit_code}) ===" >&2
		for f in "${WORK_DIR}"/*.log; do
			if [[ -f "$f" ]]; then
				echo "--- $(basename "$f") (tail) ---" >&2
				tail -n 60 "$f" >&2 || true
			fi
		done
	fi
	rm -rf "$WORK_DIR"
	exit "$exit_code"
}
trap cleanup EXIT

pick_free_ports() {
	"$PYTHON_BIN" - "$1" <<'PY'
import socket, sys
count = int(sys.argv[1])
socks = []
try:
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        socks.append(s)
    print(" ".join(str(s.getsockname()[1]) for s in socks))
finally:
    for s in socks:
        s.close()
PY
}

wait_ready() {
	local url="$1"
	local pid="$2"
	for _ in $(seq 1 300); do
		if ! kill -0 "$pid" 2>/dev/null; then
			echo "ERROR: process ${pid} exited before becoming ready at ${url}" >&2
			return 1
		fi
		if curl -fsS "${url}/snowy/readyz" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.05
	done
	echo "ERROR: timed out waiting for ${url}/snowy/readyz" >&2
	return 1
}

wait_socket() {
	local sock="$1"
	local pid="$2"
	for _ in $(seq 1 200); do
		if ! kill -0 "$pid" 2>/dev/null; then
			echo "ERROR: litestream process ${pid} exited before creating socket ${sock}" >&2
			return 1
		fi
		if [[ -S "$sock" ]]; then
			return 0
		fi
		sleep 0.05
	done
	echo "ERROR: timed out waiting for litestream socket ${sock}" >&2
	return 1
}

max_ltx_txid() {
	local cfg="$1"
	local db_path="$2"
	local raw
	raw="$("$LITESTREAM_BIN" ltx -config "$cfg" -level all -json "$db_path" 2>/dev/null || true)"
	"$PYTHON_BIN" - "$raw" <<'PY'
import json, sys
raw = sys.argv[1].strip()
if not raw:
    print(0)
    sys.exit(0)
best = 0
try:
    data = json.loads(raw)
    items = data if isinstance(data, list) else [data]
except json.JSONDecodeError:
    items = []
    for line in raw.splitlines():
        line = line.strip()
        if line:
            items.append(json.loads(line))
for item in items:
    tx = item.get("max_txid") or item.get("MaxTXID") or 0
    if isinstance(tx, str):
        tx = int(tx, 16)
    if tx > best:
        best = tx
print(best)
PY
}

sync_wait_txid() {
	local sock="$1"
	local cfg="$2"
	local db_path="$3"
	local wall_timeout="${4:-30}"
	local deadline=$(( $(date +%s) + wall_timeout ))
	local out txid=0
	while true; do
		local now remaining
		now="$(date +%s)"
		remaining=$(( deadline - now ))
		if (( remaining <= 0 )); then
			break
		fi
		if out="$("$LITESTREAM_BIN" sync -wait -timeout "$remaining" -json -socket "$sock" "$db_path" 2>/dev/null)"; then
			txid="$("$PYTHON_BIN" - "$out" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
tx = data.get("txid") or data.get("TXID") or 0
if isinstance(tx, str):
    tx = int(tx, 16)
print(tx)
PY
)"
			if (( txid > 0 )); then
				# Verify the remote replica listing observes at least txid.
				local remote_txid
				remote_txid="$(max_ltx_txid "$cfg" "$db_path")"
				if (( remote_txid >= txid )); then
					printf '%s\n' "$txid"
					return 0
				fi
			fi
		fi
		sleep 0.1
	done
	echo "ERROR: timed out after ${wall_timeout}s waiting for synchronous litestream sync of ${db_path} (last txid=${txid})" >&2
	return 1
}

echo "Using snowy=${SNOWY_BIN}, litestream=${LITESTREAM_BIN} ($("$LITESTREAM_BIN" version))"

read -r TARGET_PORT PRIMARY_PORT LAZY_PORT <<< "$(pick_free_ports 3)"
TARGET_ADDR="127.0.0.1:${TARGET_PORT}"
PRIMARY_ADDR="127.0.0.1:${PRIMARY_PORT}"
LAZY_ADDR="127.0.0.1:${LAZY_PORT}"
TARGET_URL="http://${TARGET_ADDR}"
PRIMARY_URL="http://${PRIMARY_ADDR}"
LAZY_URL="http://${LAZY_ADDR}"

echo "=== Setup: Starting SnowyS3 #2 (Backup Target --dev) on ${TARGET_ADDR} ==="
SNOWY_SERVER_LISTEN="$TARGET_ADDR" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME="target-admin" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD="target-password-12345" \
	"$SNOWY_BIN" serve --dev >"${WORK_DIR}/target.log" 2>&1 &
TARGET_PID=$!
wait_ready "$TARGET_URL" "$TARGET_PID"

TARGET_TOKEN="$(curl -fsS -X POST "${TARGET_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d '{"username":"target-admin","password":"target-password-12345"}' | "$JQ_BIN" -er '.token')"

"$SNOWY_BIN" --addr "$TARGET_URL" --token "$TARGET_TOKEN" bucket create litestream-backups --type memory >/dev/null
TARGET_KEY_JSON="$("$SNOWY_BIN" --addr "$TARGET_URL" --token "$TARGET_TOKEN" key create litestream-bot --grants 'litestream-backups:read,write,delete,list' -o json)"
TARGET_AK="$(printf '%s' "$TARGET_KEY_JSON" | "$JQ_BIN" -er '.credential.access_key_id')"
TARGET_SK="$(printf '%s' "$TARGET_KEY_JSON" | "$JQ_BIN" -er '.secret_access_key')"

# ==============================================================================
# Scenario 1: Full replication + VACUUM INTO + clean shutdown + wipe/drift DR
# ==============================================================================
echo "=== Scenario 1: Full replication, VACUUM INTO coexistence, clean shutdown & wipe/drift recovery ==="
MASTER_KEY="hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
PRIMARY_DATA="${WORK_DIR}/primary-data"
PRIMARY_SOCK="${WORK_DIR}/ls1.sock"
PRIMARY_CFG="${WORK_DIR}/litestream-primary.yml"

start_primary() {
	local log_file="$1"
	SNOWY_SERVER_LISTEN="$PRIMARY_ADDR" \
	SNOWY_SERVER_DATA_DIR="$PRIMARY_DATA" \
	SNOWY_SERVER_MASTER_KEY="$MASTER_KEY" \
	SNOWY_SERVER_LOG_FORMAT="text" \
	SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME="primary-admin" \
	SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD="primary-password-12345" \
		"$SNOWY_BIN" serve >"$log_file" 2>&1 &
	PRIMARY_PID=$!
	wait_ready "$PRIMARY_URL" "$PRIMARY_PID"
}

stop_primary_expect_clean() {
	local pid="$PRIMARY_PID"
	PRIMARY_PID=""
	kill -TERM "$pid"
	local rc=0
	wait_pid_exit "$pid" 15 || rc=$?
	if [[ $rc -ne 0 ]]; then
		echo "ERROR: primary snowy serve exited with non-zero status ${rc} under active Litestream!" >&2
		return 1
	fi
}

start_primary "${WORK_DIR}/primary-1.log"

PRIMARY_TOKEN="$(curl -fsS -X POST "${PRIMARY_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d '{"username":"primary-admin","password":"primary-password-12345"}' | "$JQ_BIN" -er '.token')"

PKEY_JSON="$("$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" key create app-s3 -o json)"
PRIMARY_AK="$(printf '%s' "$PKEY_JSON" | "$JQ_BIN" -er '.credential.access_key_id')"
PRIMARY_SK="$(printf '%s' "$PKEY_JSON" | "$JQ_BIN" -er '.secret_access_key')"

"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket create app-data --type cas >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket versioning enable app-data >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket encryption enable app-data >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket create nas-files --type filetree >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket vectors index create app-data --index default --dimension 3 --metric cosine >/dev/null

printf 'encrypted-v1\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://app-data/secret.txt >/dev/null
printf 'filetree-note\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://nas-files/note.txt >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket vectors put app-data \
	--key "doc#1" --vector '[0.9, 0.1, 0.0]' --object-key "secret.txt" --metadata '{"phase":"initial"}' >/dev/null

cat > "$PRIMARY_CFG" <<EOF
access-key-id: ${TARGET_AK}
secret-access-key: ${TARGET_SK}

socket:
  enabled: true
  path: ${PRIMARY_SOCK}

dbs:
  - path: ${PRIMARY_DATA}/db/snowy.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: primary/snowy.sqlite
      endpoint: ${TARGET_URL}
      region: us-east-1
      force-path-style: true
      sync-interval: 1s
  - path: ${PRIMARY_DATA}/vectors/vectors.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: primary/vectors.sqlite
      endpoint: ${TARGET_URL}
      region: us-east-1
      force-path-style: true
      sync-interval: 1s
EOF

"$LITESTREAM_BIN" replicate -config "$PRIMARY_CFG" >"${WORK_DIR}/litestream-1.log" 2>&1 &
LITESTREAM_PID=$!
wait_socket "$PRIMARY_SOCK" "$LITESTREAM_PID"

sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite" >/dev/null
sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/vectors/vectors.sqlite" >/dev/null

# Perform live mutations + online VACUUM INTO backup while Litestream replicates.
printf 'encrypted-v2-live\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://app-data/secret.txt >/dev/null
printf 'filetree-kept\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://nas-files/kept.txt >/dev/null
for i in $(seq 1 20); do
	printf 'burst-%d\n' "$i" | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
		cp - "s3://app-data/burst/item-${i}.txt" >/dev/null
done
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" bucket vectors put app-data \
	--key "doc#2" --vector '[0.1, 0.9, 0.0]' --object-key "secret.txt" --metadata '{"phase":"live"}' >/dev/null
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN" backup create -o json >/dev/null

TX_MAIN_2="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite")"
TX_VEC_2="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/vectors/vectors.sqlite")"
echo "Scenario 1 replicated cleanly: snowy.sqlite txid=${TX_MAIN_2}, vectors.sqlite txid=${TX_VEC_2}"

# Stop Primary while Litestream still holds WAL read locks — MUST exit 0 cleanly!
stop_primary_expect_clean
stop_pid "$LITESTREAM_PID"
LITESTREAM_PID=""

# Simulate total DB + vectors drive loss and filetree drift while cas/ and buckets/ survive.
rm -f "${PRIMARY_DATA}/db/snowy.sqlite" "${PRIMARY_DATA}/db/snowy.sqlite-wal" "${PRIMARY_DATA}/db/snowy.sqlite-shm"
rm -rf "${PRIMARY_DATA}/db/.snowy.sqlite-litestream"
rm -f "${PRIMARY_DATA}/vectors/vectors.sqlite" "${PRIMARY_DATA}/vectors/vectors.sqlite-wal" "${PRIMARY_DATA}/vectors/vectors.sqlite-shm"
rm -rf "${PRIMARY_DATA}/vectors/.vectors.sqlite-litestream"
rm -f "${PRIMARY_DATA}/buckets/nas-files/note.txt"
printf 'added-out-of-band\n' > "${PRIMARY_DATA}/buckets/nas-files/out-of-band.txt"

"$LITESTREAM_BIN" restore -config "$PRIMARY_CFG" -o "${WORK_DIR}/recovered-1.sqlite" -integrity-check full "${PRIMARY_DATA}/db/snowy.sqlite"
"$LITESTREAM_BIN" restore -config "$PRIMARY_CFG" -o "${PRIMARY_DATA}/vectors/vectors.sqlite" -integrity-check full "${PRIMARY_DATA}/vectors/vectors.sqlite"
chmod 600 "${PRIMARY_DATA}/vectors/vectors.sqlite"
"$SNOWY_BIN" restore "${WORK_DIR}/recovered-1.sqlite" --data-dir "$PRIMARY_DATA" -y >/dev/null

start_primary "${WORK_DIR}/primary-2.log"
PRIMARY_TOKEN2="$(curl -fsS -X POST "${PRIMARY_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d '{"username":"primary-admin","password":"primary-password-12345"}' | "$JQ_BIN" -er '.token')"

GOT_SECRET="$("$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" cp s3://app-data/secret.txt -)"
[[ "$GOT_SECRET" == "encrypted-v2-live" ]]
GOT_BURST="$("$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" cp s3://app-data/burst/item-20.txt -)"
[[ "$GOT_BURST" == "burst-20" ]]
GOT_OOB="$("$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" cp s3://nas-files/out-of-band.txt -)"
[[ "$GOT_OOB" == "added-out-of-band" ]]
if "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" stat s3://nas-files/note.txt >/dev/null 2>&1; then
	echo "ERROR: deleted filetree object note.txt should have been pruned during snowy restore" >&2
	exit 1
fi
VEC_JSON="$("$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN2" bucket vectors query app-data --vector '[0.1, 0.9, 0.0]' --top-k 2 -o json)"
VEC_TOP="$(printf '%s' "$VEC_JSON" | "$JQ_BIN" -er '.[0].key')"
VEC_LEN="$(printf '%s' "$VEC_JSON" | "$JQ_BIN" -er 'length')"
[[ "$VEC_TOP" == "doc#2" && "$VEC_LEN" == "2" ]]
echo "PASS: Scenario 1 verified (SSE-S3, versions, burst, filetree drift, vectors, clean exit-0 shutdown)."

# ==============================================================================
# Scenario 2: PITR rollback by TXID + post-restore Litestream resume (stale meta intact)
# ==============================================================================
echo "=== Scenario 2: PITR rollback by TXID and post-restore Litestream resume ==="
"$LITESTREAM_BIN" replicate -config "$PRIMARY_CFG" >"${WORK_DIR}/litestream-2.log" 2>&1 &
LITESTREAM_PID=$!
wait_socket "$PRIMARY_SOCK" "$LITESTREAM_PID"

# Flush startup sync first, then write before-pitr.txt and synchronously flush
# to S3 so PITR_TXID is guaranteed to contain before-pitr.txt.
sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite" >/dev/null

printf 'before-pitr\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://app-data/before-pitr.txt >/dev/null
PITR_TXID="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite")"
PITR_TXID_HEX="$(printf '%016x' "$PITR_TXID")"

# Mutate after PITR_TXID (accidental bucket + object we will roll back).
"$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN2" bucket create accidental-bucket --type cas >/dev/null
printf 'after-pitr\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://app-data/after-pitr.txt >/dev/null
TX_AFTER_PITR="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite")"
if (( TX_AFTER_PITR <= PITR_TXID )); then
	echo "ERROR: expected post-mutation txid (${TX_AFTER_PITR}) > PITR_TXID (${PITR_TXID})" >&2
	exit 1
fi
echo "Recorded PITR target txid=${PITR_TXID_HEX}, post-mutation txid=${TX_AFTER_PITR}"

stop_primary_expect_clean
stop_pid "$LITESTREAM_PID"
LITESTREAM_PID=""

# Roll back specifically to PITR_TXID via snowy restore WITHOUT deleting .snowy.sqlite-litestream.
"$LITESTREAM_BIN" restore -config "$PRIMARY_CFG" -txid "$PITR_TXID_HEX" -o "${WORK_DIR}/recovered-pitr.sqlite" -integrity-check full "${PRIMARY_DATA}/db/snowy.sqlite"
"$SNOWY_BIN" restore "${WORK_DIR}/recovered-pitr.sqlite" --data-dir "$PRIMARY_DATA" -y >/dev/null
[[ -d "${PRIMARY_DATA}/db/.snowy.sqlite-litestream" ]]

start_primary "${WORK_DIR}/primary-3.log"
PRIMARY_TOKEN3="$(curl -fsS -X POST "${PRIMARY_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d '{"username":"primary-admin","password":"primary-password-12345"}' | "$JQ_BIN" -er '.token')"

# Pre-PITR object must exist; post-PITR bucket and object must be rolled back.
GOT_BEFORE="$("$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" cp s3://app-data/before-pitr.txt -)"
[[ "$GOT_BEFORE" == "before-pitr" ]]
if "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" stat s3://app-data/after-pitr.txt >/dev/null 2>&1; then
	echo "ERROR: post-PITR object after-pitr.txt still present after TXID rollback" >&2
	exit 1
fi
if "$SNOWY_BIN" --addr "$PRIMARY_URL" --token "$PRIMARY_TOKEN3" bucket get accidental-bucket >/dev/null 2>&1; then
	echo "ERROR: post-PITR bucket accidental-bucket still present after TXID rollback" >&2
	exit 1
fi

# Resume Litestream with .snowy.sqlite-litestream left intact; verify startup
# sync advances the replica TXID past the pre-rollback TXID, then upload
# post-resume.txt and synchronously flush it to S3.
"$LITESTREAM_BIN" replicate -config "$PRIMARY_CFG" >"${WORK_DIR}/litestream-3.log" 2>&1 &
LITESTREAM_PID=$!
wait_socket "$PRIMARY_SOCK" "$LITESTREAM_PID"

TX_RESUME_BASE="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite")"
if (( TX_RESUME_BASE <= TX_AFTER_PITR )); then
	echo "ERROR: expected post-restore resume baseline txid (${TX_RESUME_BASE}) > pre-rollback txid (${TX_AFTER_PITR})" >&2
	exit 1
fi
printf 'post-resume-write\n' | "$SNOWY_BIN" s3 --addr "$PRIMARY_URL" --access-key "$PRIMARY_AK" --secret-key "$PRIMARY_SK" \
	cp - s3://app-data/post-resume.txt >/dev/null
TX_POST_RESUME="$(sync_wait_txid "$PRIMARY_SOCK" "$PRIMARY_CFG" "${PRIMARY_DATA}/db/snowy.sqlite")"
if (( TX_POST_RESUME <= TX_RESUME_BASE )); then
	echo "ERROR: expected post-resume write txid (${TX_POST_RESUME}) > resume baseline txid (${TX_RESUME_BASE})" >&2
	exit 1
fi

# Confirm the latest Litestream restore captures post-resume.txt and both versions of secret.txt.
"$LITESTREAM_BIN" restore -config "$PRIMARY_CFG" -o "${WORK_DIR}/recovered-post-resume.sqlite" -integrity-check full "${PRIMARY_DATA}/db/snowy.sqlite"
"$PYTHON_BIN" - "${WORK_DIR}/recovered-post-resume.sqlite" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
rows = conn.execute(
    "SELECT key, is_latest FROM objects WHERE key IN ('secret.txt', 'before-pitr.txt', 'post-resume.txt', 'after-pitr.txt')"
).fetchall()
keys = {r[0] for r in rows}
assert "post-resume.txt" in keys, f"post-resume.txt missing after resume: {rows}"
assert "before-pitr.txt" in keys, f"before-pitr.txt missing after resume: {rows}"
assert "after-pitr.txt" not in keys, f"rolled-back after-pitr.txt unexpectedly present: {rows}"
secret_versions = [r for r in rows if r[0] == "secret.txt"]
assert len(secret_versions) == 2, f"expected 2 versions of secret.txt, got {secret_versions}"
PY

stop_primary_expect_clean
stop_pid "$LITESTREAM_PID"
LITESTREAM_PID=""
echo "PASS: Scenario 2 verified (PITR txid=${PITR_TXID_HEX} rollback + resume txid=${TX_POST_RESUME})."

# ==============================================================================
# Scenario 3: Lazy vectors/vectors.sqlite creation under live Litestream
# ==============================================================================
echo "=== Scenario 3: Lazy vectors/vectors.sqlite pickup under live Litestream ==="
LAZY_DATA="${WORK_DIR}/lazy-data"
LAZY_SOCK="${WORK_DIR}/ls-lazy.sock"
LAZY_CFG="${WORK_DIR}/litestream-lazy.yml"

SNOWY_SERVER_LISTEN="$LAZY_ADDR" \
SNOWY_SERVER_DATA_DIR="$LAZY_DATA" \
SNOWY_SERVER_LOG_FORMAT="text" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME="lazy-admin" \
SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD="lazy-password-12345" \
	"$SNOWY_BIN" serve >"${WORK_DIR}/lazy-primary.log" 2>&1 &
LAZY_PRIMARY_PID=$!
wait_ready "$LAZY_URL" "$LAZY_PRIMARY_PID"

if [[ -e "${LAZY_DATA}/vectors/vectors.sqlite" ]]; then
	echo "ERROR: expected lazy vectors/vectors.sqlite not to exist on fresh server boot" >&2
	exit 1
fi

cat > "$LAZY_CFG" <<EOF
access-key-id: ${TARGET_AK}
secret-access-key: ${TARGET_SK}

socket:
  enabled: true
  path: ${LAZY_SOCK}

dbs:
  - path: ${LAZY_DATA}/db/snowy.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: lazy/snowy.sqlite
      endpoint: ${TARGET_URL}
      region: us-east-1
      force-path-style: true
      sync-interval: 1s
  - path: ${LAZY_DATA}/vectors/vectors.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: lazy/vectors.sqlite
      endpoint: ${TARGET_URL}
      region: us-east-1
      force-path-style: true
      sync-interval: 1s
EOF

"$LITESTREAM_BIN" replicate -config "$LAZY_CFG" >"${WORK_DIR}/litestream-lazy.log" 2>&1 &
LAZY_LS_PID=$!
wait_socket "$LAZY_SOCK" "$LAZY_LS_PID"
sync_wait_txid "$LAZY_SOCK" "$LAZY_CFG" "${LAZY_DATA}/db/snowy.sqlite" >/dev/null

LAZY_TOKEN="$(curl -fsS -X POST "${LAZY_URL}/snowy/api/v1/login" \
	-H "Content-Type: application/json" \
	-d '{"username":"lazy-admin","password":"lazy-password-12345"}' | "$JQ_BIN" -er '.token')"

"$SNOWY_BIN" --addr "$LAZY_URL" --token "$LAZY_TOKEN" bucket create lazy-docs --type cas >/dev/null
"$SNOWY_BIN" --addr "$LAZY_URL" --token "$LAZY_TOKEN" bucket vectors index create lazy-docs --dimension 3 --metric cosine >/dev/null
"$SNOWY_BIN" --addr "$LAZY_URL" --token "$LAZY_TOKEN" bucket vectors put lazy-docs \
	--key "lazy#1" --vector '[0.0, 0.0, 1.0]' --metadata '{"lazy":true}' >/dev/null

LAZY_VEC_TXID="$(sync_wait_txid "$LAZY_SOCK" "$LAZY_CFG" "${LAZY_DATA}/vectors/vectors.sqlite")"
"$LITESTREAM_BIN" restore -config "$LAZY_CFG" -o "${WORK_DIR}/recovered-lazy-vectors.sqlite" -integrity-check full "${LAZY_DATA}/vectors/vectors.sqlite"

"$PYTHON_BIN" - "${WORK_DIR}/recovered-lazy-vectors.sqlite" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
indexes = conn.execute("SELECT id, bucket_name, name FROM vector_indexes").fetchall()
assert len(indexes) == 1 and indexes[0][1] == "lazy-docs" and indexes[0][2] == "default", f"unexpected indexes: {indexes}"
idx_id = indexes[0][0]
items = conn.execute(f"SELECT key FROM idx_{idx_id}_items").fetchall()
assert items == [("lazy#1",)], f"unexpected vector items: {items}"
PY

kill -TERM "$LAZY_PRIMARY_PID"
lazy_rc=0
wait_pid_exit "$LAZY_PRIMARY_PID" 15 || lazy_rc=$?
LAZY_PRIMARY_PID=""
if [[ $lazy_rc -ne 0 ]]; then
	echo "ERROR: lazy primary snowy serve exited with non-zero status ${lazy_rc} under active Litestream!" >&2
	exit 1
fi
stop_pid "$LAZY_LS_PID"
LAZY_LS_PID=""

echo "PASS: Scenario 3 verified (lazy vectors.sqlite auto-replicated txid=${LAZY_VEC_TXID} and restored cleanly)."
echo "ALL LITESTREAM E2E SCENARIOS PASSED!"
