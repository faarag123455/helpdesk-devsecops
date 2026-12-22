#!/usr/bin/env bash
# Authenticated ZAP scan against the local Kubernetes test deployment.
set -euo pipefail

: "${EMAIL:?define EMAIL}" "${PASSWORD:?define PASSWORD}"

NAME="${1:-helpdesk-scan}"
HOST_TARGET="http://127.0.0.1:5000"
SCAN_TARGET="http://host.docker.internal:5000"

JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

CODE=$(curl -s -c "$JAR" -o /dev/null -w '%{http_code}' \
  --data-urlencode "email=$EMAIL" \
  --data-urlencode "password=$PASSWORD" \
  "$HOST_TARGET/login")

COOKIE=$(awk '$6=="session"{print $7}' "$JAR")

if [ "$CODE" != "302" ] || [ -z "$COOKIE" ]; then
    echo "Login failed (HTTP $CODE or session cookie missing)."
    exit 1
fi

mkdir -p "$HOME/zap-reports"
REPORT_DIR="$(cygpath -m "$HOME/zap-reports")"

echo "Authentication successful."
echo "Starting ZAP scan against $SCAN_TARGET"

docker run --rm \
  --mount "type=bind,source=$REPORT_DIR,target=/zap/wrk" \
  -t zaproxy/zap-stable \
  zap-full-scan.py \
  -t "$SCAN_TARGET" \
  -r "$NAME.html" \
  -J "$NAME.json" \
  -m 3 -I \
  -z "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Cookie -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=session=$COOKIE"
