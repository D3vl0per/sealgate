#!/usr/bin/env bash
# Smoke test for the container image: scripts/smoke_image.sh IMAGE
# Runs the image with hardened flags, then drives the HTTP API end to end.
# Needs docker, curl, uv and python3 on the host. Nothing is pushed anywhere.
set -euo pipefail

IMAGE="${1:?usage: smoke_image.sh IMAGE}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
NAME="sealgate-smoke-$$"
PORT="${SMOKE_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; docker logs "$NAME" 2>&1 | tail -20 >&2 || true; exit 1; }

mkdir -p "$WORK/secrets" "$WORK/templates" "$WORK/corpus"
cd "$ROOT"

# Secrets: one token with every scope, and a profile key.
TOKEN_OUT="$(uv run sealgate-server gen-token --id smoke --scopes verify,templates:read,templates:write,templates:approve)"
TOKEN="$(printf '%s\n' "$TOKEN_OUT" | sed -n 1p)"
printf '%s\n' "$TOKEN_OUT" | sed -n 2p > "$WORK/secrets/sealgate_tokens"
uv run sealgate keygen "$WORK/secrets/sealgate_profile_key" >/dev/null
chmod 0644 "$WORK/secrets/sealgate_tokens" "$WORK/secrets/sealgate_profile_key"
chmod 0755 "$WORK/secrets"
chmod 0777 "$WORK/templates"
uv run python -m sealgate.tools.fixtures "$WORK/corpus" >/dev/null

docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v "$WORK/secrets:/run/secrets:ro" -v "$WORK/templates:/var/lib/sealgate/templates" \
  "$IMAGE" >/dev/null

for _ in $(seq 1 60); do
  curl -sf "$BASE/readyz" >/dev/null 2>&1 && break
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || fail "container exited"
  sleep 0.5
done
curl -sf "$BASE/readyz" >/dev/null || fail "/readyz not ready"

AUTH=(-H "Authorization: Bearer $TOKEN")

# Container user.
UID_IN="$(docker exec "$NAME" /app/.venv/bin/python -c 'import os;print(os.getuid())')"
[ "$UID_IN" = 10001 ] || fail "uid is $UID_IN, expected 10001"

# /readyz with a templates:read token carries the sandbox features.
READY="$(curl -sf "${AUTH[@]}" "$BASE/readyz")"
printf '%s' "$READY" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert isinstance(d.get("sandbox_features"), dict) and d["sandbox_features"], d' \
  || fail "readyz has no sandbox_features: $READY"

# Template.
code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT "${AUTH[@]}" -H 'Content-Type: application/yaml' \
  --data-binary @examples/templates/inspection-report.yaml "$BASE/v1/templates/inspection-report")"
[ "$code" = 200 ] || [ "$code" = 201 ] || fail "PUT template returned $code"

# Learn from 10 genuine files.
mapfile -t GEN < <(python3 - "$WORK/corpus" <<'PY'
import json, sys
d = sys.argv[1]
m = json.load(open(f"{d}/manifest.json"))
rows = [r for r in m["fixtures"] if r["cls"] == "genuine"]
for r in rows[:10]:
    print(f'{d}/{r["id"]}')
PY
)
HELD="$(python3 - "$WORK/corpus" <<'PY'
import json, sys
d = sys.argv[1]
m = json.load(open(f"{d}/manifest.json"))
rows = [r for r in m["fixtures"] if r["cls"] == "genuine"]
r = rows[10]
print(r["id"], r["expected_file"])
PY
)"
[ "${#GEN[@]}" -eq 10 ] || fail "expected 10 genuine files, got ${#GEN[@]}"
ARGS=()
for f in "${GEN[@]}"; do ARGS+=(-F "samples[]=@$f"); done
LEARN="$(curl -sf -X POST "${AUTH[@]}" "${ARGS[@]}" "$BASE/v1/templates/inspection-report/learn")" || fail "learn failed"
printf '%s' "$LEARN" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["added"]) >= 1 and d["skipped"] in (0, []), d' \
  || fail "learn did not add a candidate from 10 samples: $LEARN"
CAND="$(printf '%s' "$LEARN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["added"][0])')"

# Approve.
VER="$(curl -sf "${AUTH[@]}" "$BASE/v1/templates/inspection-report/versions/$CAND")" || fail "read candidate failed"
DIGEST="$(printf '%s' "$VER" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')"
curl -sf -X POST "${AUTH[@]}" -H 'Content-Type: application/json' \
  -d "{\"as\":\"layout-1\",\"by\":\"Smoke Test\",\"digest\":\"$DIGEST\"}" \
  "$BASE/v1/templates/inspection-report/versions/$CAND/approve" >/dev/null || fail "approve failed"

# Verify one genuine file that was not used for learning, and one attack file.
pick() { python3 - "$WORK/corpus" "$1" <<'PY'
import json, sys
d, want = sys.argv[1], sys.argv[2]
m = json.load(open(f"{d}/manifest.json"))
for r in m["fixtures"]:
    if r["expect_status"] == want:
        print(r["id"], r.get("expected_file") or "")
        break
PY
}
verify() { # file expected_file
  local parts=(-F "file=@$WORK/corpus/$1")
  if [ -n "$2" ]; then parts+=(--form-string "expected=$(cat "$WORK/corpus/$2")"); fi
  curl -sf -X POST "${AUTH[@]}" "${parts[@]}" --form-string template_id=inspection-report "$BASE/v1/verify"
}
status_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])'; }

read -r G GE <<<"$HELD"
S="$(verify "$G" "$GE" | status_of)" || fail "verify genuine failed"
[ "$S" = PASS ] || fail "genuine file gave $S"
read -r A AE < <(pick QUARANTINE)
S="$(verify "$A" "$AE" | status_of)" || fail "verify attack failed"
[ "$S" = QUARANTINE ] || fail "attack file gave $S"

echo "sandbox_features: $(printf '%s' "$READY" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["sandbox_features"]))')"
echo OK
