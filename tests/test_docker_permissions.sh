#!/usr/bin/env bash
# Build a disposable image with a deliberately unreadable source asset.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
tag="logscan-permission-test:$(date +%s)-$$"
cleanup() { docker image rm "$tag" >/dev/null 2>&1 || true; rm -f "$tmp/Dockerfile"; rmdir "$tmp"; }
trap cleanup EXIT
sed '/^COPY logscan_web \.\/logscan_web$/a\RUN chmod 600 /app/logscan_web/static/styles.css /app/logscan_web/static/people_processing.js /app/logscan_web/templates/_people_processing.html' "$root/Dockerfile" > "$tmp/Dockerfile"
docker build -f "$tmp/Dockerfile" -t "$tag" "$root"
docker run --rm --entrypoint python "$tag" -c '
import os
from logscan_web.app import app
assert os.getuid() == 10001
client = app.test_client()
for path in ("/static/styles.css", "/static/people_processing.js", "/people"):
    response = client.get(path)
    assert response.status_code == 200, (path, response.status_code)
assert client.get("/static/styles.css").mimetype == "text/css"
print("Restricted assets and People template are readable by appuser.")
'
