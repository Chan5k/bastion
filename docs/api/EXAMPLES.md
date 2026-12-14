# Customer API examples

The shell examples use Bash, curl, jq and uuidgen. Use a test account and a
JAR you are authorized to process. Set `BASTION_EMAIL` and `BASTION_PASSWORD`
through your local shell or CI secret store. Example requests use a local API.

## Create and use a credential

```bash
BASE=http://localhost:4000
V1="$BASE/api/v1"
COOKIE_JAR=$(mktemp)
chmod 600 "$COOKIE_JAR"

jq -cn --arg email "$BASTION_EMAIL" --arg password "$BASTION_PASSWORD" \
  '{email:$email,password:$password}' |
  curl -fsS -c "$COOKIE_JAR" -H 'Content-Type: application/json' \
    --data-binary @- "$BASE/auth/login" >/dev/null

KEY_RESPONSE=$(curl -fsS -b "$COOKIE_JAR" -H 'Content-Type: application/json' \
  -d '{"name":"Release CI","description":"Protect and scan release JARs","scopes":["project:read","project:write","build:start","build:read","sentinel:read","sentinel:write","sentinel:scan","license:read"]}' \
  "$V1/api-keys")
BASTION_API_KEY=$(jq -r '.secret' <<<"$KEY_RESPONSE")
KEY_ID=$(jq -r '.apiKey.id' <<<"$KEY_RESPONSE")
unset KEY_RESPONSE

AUTH="Authorization: Bearer $BASTION_API_KEY"
curl -fsS -H "$AUTH" "$V1/capabilities"
```

For an MFA-enabled account, use the dashboard's **API** page to create the key.
Rotate with session-authenticated `POST /api/v1/api-keys/{id}/rotate` and revoke
with `POST /api/v1/api-keys/{id}/revoke`. Keep the cookie file private and remove
it when finished.

## Upload and protect a JAR

```bash
JAR=release.jar
PROJECT=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"name":"Release automation"}' "$V1/projects" | jq -r '.project.id')
PROFILE=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"name":"JVM release","config":{"target":"jvm","code":{"stringEncryption":true}}}' \
  "$V1/projects/$PROJECT/profiles" | jq -r '.profile.id')

UPLOAD=$(jq -cn --arg id "$PROJECT" --arg filename "$(basename "$JAR")" \
  --argjson size "$(wc -c <"$JAR")" '{projectId:$id,filename:$filename,sizeBytes:$size}' |
  curl -fsS -H "$AUTH" -H 'Content-Type: application/json' --data-binary @- "$V1/uploads")
UPLOAD_ID=$(jq -r '.uploadId' <<<"$UPLOAD")
SIGNED_PUT=$(jq -r '.upload.url' <<<"$UPLOAD")
CONTENT_TYPE=$(jq -r '.upload.contentType' <<<"$UPLOAD")
curl -fsS -H "Content-Type: $CONTENT_TYPE" --upload-file "$JAR" "$SIGNED_PUT"
unset SIGNED_PUT UPLOAD

SHA=$(sha256sum "$JAR" | cut -d' ' -f1)
jq -cn --arg sha "$SHA" '{sha256:$sha}' |
  curl -fsS -H "$AUTH" -H 'Content-Type: application/json' --data-binary @- \
    "$V1/uploads/$UPLOAD_ID/complete"

BUILD_KEY=$(uuidgen)
BUILD=$(jq -cn --arg u "$UPLOAD_ID" --arg p "$PROFILE" '{uploadId:$u,protectionProfileId:$p}' |
  curl -fsS -H "$AUTH" -H "Idempotency-Key: $BUILD_KEY" -H 'Content-Type: application/json' \
    --data-binary @- "$V1/projects/$PROJECT/builds" | jq -r '.build.id')

for attempt in $(seq 1 120); do
  RESULT=$(curl -fsS -H "$AUTH" "$V1/builds/$BUILD")
  STATE=$(jq -r '.build.status' <<<"$RESULT")
  case "$STATE" in succeeded|failed|cancelled) break ;; esac
  sleep 5
done
if [ "$STATE" != succeeded ]; then
  curl -fsS -H "$AUTH" "$V1/builds/$BUILD/logs"
  exit 1
fi

curl -fsS -H "$AUTH" "$V1/builds/$BUILD/report"
ARTIFACT=$(jq -er '.artifacts[] | select(.kind == "protected_jar") | .id' <<<"$RESULT")
SIGNED_GET=$(curl -fsS -H "$AUTH" "$V1/builds/$BUILD/artifacts/$ARTIFACT/download" | jq -r '.url')
curl -fsS --output protected.jar "$SIGNED_GET"
unset SIGNED_GET
```

For a Minecraft plugin, use a profile with `"target":"minecraft"` and pick
the options appropriate to the worker. The profile response shows persisted
settings after plan limits. The build report records applied, skipped and
rolled-back transformations and the security report records any runtime test.

For a single build without saving a profile, omit `protectionProfileId` and
send an inline config with the upload ID.

```bash
jq -cn --arg id "$UPLOAD_ID" \
  '{uploadId:$id,config:{target:"jvm",code:{stringEncryption:true}}}' |
  curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
    -H "Idempotency-Key: $(uuidgen)" --data-binary @- "$V1/projects/$PROJECT/builds"

curl -fsSN -H "$AUTH" "$V1/builds/$BUILD/events"
```

## Run Sentinel

Sentinel requires an enabled deployment and an organization-wide key with
Sentinel scopes. Protect and Sentinel use separate projects.

```bash
SENTINEL_PROJECT=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"name":"Release scans"}' "$V1/sentinel/projects" | jq -r '.project.id')
SCAN_KEY=$(uuidgen)
SCAN=$(curl -fsS -H "$AUTH" -H "Idempotency-Key: $SCAN_KEY" \
  -H 'Content-Type: application/octet-stream' -H 'X-Sentinel-Kind: jar' \
  -H 'X-Sentinel-Filename: release.jar' --data-binary "@$JAR" \
  "$V1/sentinel/projects/$SENTINEL_PROJECT/scans" | jq -r '.scanId')

curl -fsS -H "$AUTH" "$V1/sentinel/scans/$SCAN"
# After the worker posts a report
curl -fsS -H "$AUTH" "$V1/sentinel/scans/$SCAN/findings?severity=high&limit=50"
curl -fsS -H "$AUTH" "$V1/sentinel/scans/$SCAN/report?format=sarif" -o sentinel.sarif
```

To reuse a completed Protect original, send JSON `{"uploadId":"<uuid>"}`
to the same admission endpoint. For a generated JAR, send
`{"buildId":"<uuid>","artifactId":"<uuid>"}`. The SHA-256 of the bytes read
from storage must match the recorded artifact checksum.

## Read an assigned license

```bash
curl -fsS -H "$AUTH" "$V1/licenses?projectId=$PROJECT"
curl -fsS -H "$AUTH" "$V1/licenses/$LICENSE_ID/validations"
```

An authorized platform operator issues, renews, suspends or revokes
licenses through the existing administrative workflow. Pass an assigned license
UUID as `licenseId` when the selected Protect profile requires one.

## Python

```python
import hashlib
import os
import uuid
from pathlib import Path

import requests

base = os.environ["BASTION_API_BASE"].rstrip("/") + "/api/v1"
project = os.environ["BASTION_PROJECT_ID"]
profile = os.environ["BASTION_PROFILE_ID"]
jar = Path("release.jar")
api = requests.Session()
api.headers["Authorization"] = "Bearer " + os.environ["BASTION_API_KEY"]

def call(method, path, **kwargs):
    response = api.request(method, base + path, timeout=90, **kwargs)
    response.raise_for_status()
    return response.json()

allocation = call("POST", "/uploads", json={
    "projectId": project, "filename": jar.name, "sizeBytes": jar.stat().st_size,
})
signed = allocation["upload"]
with jar.open("rb") as data:
    transfer = requests.put(signed["url"], data=data, timeout=90,
                            headers={"Content-Type": signed["contentType"]})
    transfer.raise_for_status()
with jar.open("rb") as data:
    digest = hashlib.file_digest(data, "sha256").hexdigest()
upload_id = allocation["uploadId"]
call("POST", f"/uploads/{upload_id}/complete", json={"sha256": digest})
job = call("POST", f"/projects/{project}/builds",
           headers={"Idempotency-Key": str(uuid.uuid4())},
           json={"uploadId": upload_id, "protectionProfileId": profile})
print(job["build"]["id"])
```

## JavaScript

```javascript
import { randomUUID } from 'node:crypto';
import { openAsBlob } from 'node:fs';

const base = new URL('/api/v1/', process.env.BASTION_API_BASE);
const sentinelProject = process.env.BASTION_SENTINEL_PROJECT_ID;
const token = process.env.BASTION_API_KEY;
const archive = await openAsBlob('release.jar');
const response = await fetch(new URL(`sentinel/projects/${sentinelProject}/scans`, base), {
  method: 'POST',
  headers: {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/octet-stream',
    'X-Sentinel-Kind': 'jar',
    'X-Sentinel-Filename': 'release.jar',
    'Idempotency-Key': randomUUID(),
  },
  body: archive,
  signal: AbortSignal.timeout(90_000),
});
const result = await response.json();
if (!response.ok) throw new Error(result.error.message);
console.log(result.scanId);
```
