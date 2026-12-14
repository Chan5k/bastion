# Bastion Customer API

The Fastify Customer API is mounted under `/api/v1`. Create an API key in the
dashboard's **API** page or with an authenticated account session. Use the key
to manage your organization's projects, upload and protect artifacts, run Sentinel
scans, read assigned licenses and review usage.

- [Authentication and scopes](AUTHENTICATION.md)
- [Endpoint catalog](ENDPOINTS.md) and [OpenAPI 3.1](OPENAPI.json)
- [curl, Python and JavaScript examples](EXAMPLES.md)
- [Deployment, migrations and troubleshooting](DEPLOYMENT.md)
- [Security and data handling](SECURITY.md)

The running API serves the same OpenAPI document at `GET /api/v1/openapi.json`.
Import it into a compatible API client or a locally hosted OpenAPI viewer. Run
`npm run api:docs` after changing the contract. CI can verify the checked-in copies
with `npm run api:docs -- --check`.

## Resource and status conventions

Protect calls an asynchronous job a **build** and original artifacts **uploads**.
Create a project, select or save a protection profile, allocate and commit an
upload, then queue the build. The response includes the build ID immediately.
Poll status and fetch the recorded report and generated artifact IDs once the
worker publishes a result.

Protect statuses are `queued`, `running`, `succeeded`, `failed` and `cancelled`.
Sentinel also has `uploading`, `partial`, `deleting` and `deleted`. Its detail
endpoint reports static coverage and groups findings by severity and CWE. Poll
with backoff or read `/builds/{id}/events` and `/sentinel/scans/{id}/events`
as server-sent events. The stream starts with the current snapshot, sends
changed status and stage, and closes on terminal states or after 30 seconds.
Reconnect with the bearer header. Protect logs use an opaque decimal cursor.
Worker stages reflect actual progress and elapsed work is generally
unmeasurable in percentage terms.

UUIDs identify customer resources. Date-time values are ISO-8601 UTC. PostgreSQL
bigints and decimals such as artifact sizes, log cursors and credit balances are
serialized as strings where the contract specifies them. Paginated lists
generally accept `limit=1..100` and `offset=0..100000`. Use a larger interval
between polls when the service returns `429` with `Retry-After`.

Committed JAR metadata includes static Java class-version requirements,
declared Minecraft API and dependencies, and analyzer warnings when available.
Protect usage history filters recorded monthly buckets with `from` and `to`
dates in `YYYY-MM-DD` form.

## Retrying job creation

Generate a UUID for `Idempotency-Key` per logical submission and retain it across
network retries. Protect scopes it to the organization and project. A replay
returns HTTP 200 with the original build. Sentinel scopes it to the organization
and returns HTTP 202 with `reused: true`. Changed request data returns HTTP 409.
Retain the returned ID so you can poll directly. Deleting a Protect build
removes its associated idempotency record. A failed Sentinel admission may
still have a persisted scan and usage entry. Retrieve it before using a new key.

Call `POST /builds/{id}/retry` for a Protect build that failed with
`toolchain_unavailable` or `worker_attempts_exhausted` after addressing the
operational cause. It reuses the original input reference and configuration
snapshot, reapplies current entitlements, and queues a new build linked by
`retry_of`. Repeated calls return the same retained retry. Recovery builds
follow their separate retry policy.

For an inline Protect build, provide `config` with the existing
`ProtectionConfig` shape. Provide `protectionProfileId` when using a saved
profile. Each request accepts one of these two inputs, and either option
produces an effective config snapshot after validation and plan limits.

## Errors

```json
{
  "error": {
    "code": "validation_failed",
    "message": "Request validation failed.",
    "details": { "fields": { "projectId": ["Invalid uuid"] }, "form": [] },
    "requestId": "50530d90-ed1b-4d9c-8d93-29916d81d820",
    "correlationId": "release-37"
  }
}
```

- `400 malformed_request` covers malformed transport or JSON. `413 request_too_large`
  and `415 unsupported_media_type` come from route transport limits.
- `401 unauthenticated` covers unusable or missing credentials. `403 forbidden`
  covers scope, role, processing policy and account restrictions.
- `404 not_found` covers an unavailable or inaccessible resource.
- `409 conflict` covers an incompatible resource state or idempotency mismatch.
- `402 plan_limit_exceeded` covers existing Protect/Sentinel entitlements.
- `422 validation_failed`, `upload_rejected` and `unsupported_artifact` cover
  rejected input. Read the server's configured limits from `/capabilities`.
- `429 rate_limited` is retryable with backoff.
- `502 storage_error` and `503 service_unavailable` indicate an unavailable
  dependency. Unexpected failures use `500 internal_error`.

Every versioned response includes `X-Request-Id` and `X-Correlation-Id`. Supply
a correlation ID of up to 80 ASCII letters, digits, periods, underscores or
hyphens to tie calls together. Include the server request ID in support tickets.
