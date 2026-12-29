#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:18080}"
BASE_URL="${BASE_URL%/}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

BODY_FILE="$TMP_DIR/body.json"

health_ok=false
for attempt in $(seq 1 30); do
  http_code="$(curl -sS -o "$BODY_FILE" -w '%{http_code}' --max-time 5 "${BASE_URL}/health" 2>/dev/null || true)"
  if [[ "$http_code" == "200" ]] && python3 - "$BODY_FILE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
sys.exit(0 if data.get("database") == "ok" else 1)
PY
  then
    health_ok=true
    break
  fi
  if (( attempt < 30 )); then
    sleep 2
  fi
done

if [[ "$health_ok" != "true" ]]; then
  echo "ERROR: health check failed at ${BASE_URL}/health" >&2
  exit 1
fi

# 1) Create item (expect 201)
http_code="$(curl -sS -o "$BODY_FILE" -w '%{http_code}' --max-time 10 \
  -X POST \
  -H 'Content-Type: application/json' \
  -d '{"name":"smoke-item","description":"crud check","quantity":3,"price":9.5}' \
  "${BASE_URL}/api/items")"
if [[ "$http_code" != "201" ]]; then
  echo "ERROR: POST /api/items returned HTTP $http_code" >&2
  exit 1
fi

ITEM_ID="$(python3 - "$BODY_FILE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
item_id = data.get("id")
if not isinstance(item_id, int) or isinstance(item_id, bool):
    sys.exit(1)
print(item_id)
PY
)"
if [[ -z "$ITEM_ID" ]]; then
  echo "ERROR: POST /api/items did not return a numeric id" >&2
  exit 1
fi

# 2) Read created item (expect 200 and matching name)
http_code="$(curl -sS -o "$BODY_FILE" -w '%{http_code}' --max-time 10 \
  "${BASE_URL}/api/items/${ITEM_ID}")"
if [[ "$http_code" != "200" ]]; then
  echo "ERROR: GET /api/items/${ITEM_ID} returned HTTP $http_code" >&2
  exit 1
fi
python3 - "$BODY_FILE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
if data.get("name") != "smoke-item":
    sys.exit(1)
PY

# 3) Update item (expect 200 and updated quantity/price)
http_code="$(curl -sS -o "$BODY_FILE" -w '%{http_code}' --max-time 10 \
  -X PUT \
  -H 'Content-Type: application/json' \
  -d '{"name":"smoke-item","description":"crud updated","quantity":7,"price":12.25}' \
  "${BASE_URL}/api/items/${ITEM_ID}")"
if [[ "$http_code" != "200" ]]; then
  echo "ERROR: PUT /api/items/${ITEM_ID} returned HTTP $http_code" >&2
  exit 1
fi
python3 - "$BODY_FILE" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
if data.get("quantity") != 7 or float(data.get("price", -1)) != 12.25:
    sys.exit(1)
PY

# 4) Delete item (expect 204)
http_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
  -X DELETE \
  "${BASE_URL}/api/items/${ITEM_ID}")"
if [[ "$http_code" != "204" ]]; then
  echo "ERROR: DELETE /api/items/${ITEM_ID} returned HTTP $http_code" >&2
  exit 1
fi

# 5) Confirm deletion (expect 404)
http_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
  "${BASE_URL}/api/items/${ITEM_ID}")"
if [[ "$http_code" != "404" ]]; then
  echo "ERROR: GET /api/items/${ITEM_ID} after DELETE returned HTTP $http_code (expected 404)" >&2
  exit 1
fi

echo "SMOKE_CRUD_OK"
