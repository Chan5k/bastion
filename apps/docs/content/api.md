# REST API

Use `/api/v1` on your Bastion API host with `Authorization: Bearer <api-key>`.
Create keys in the dashboard under **API**. Choose the required scopes,
an optional project and expiration. Copy the secret when issued.

See the [OpenAPI 3.1 reference](/api/api/v1/openapi.json) for the full contract.

```
POST   /api/v1/projects
POST   /api/v1/uploads
POST   /api/v1/uploads/:id/complete
POST   /api/v1/projects/:id/builds
GET    /api/v1/builds/:id
GET    /api/v1/builds/:id/logs?after=<cursor>
GET    /api/v1/builds/:id/artifacts/:artifactId/download
POST   /api/v1/sentinel/projects/:id/scans
GET    /api/v1/sentinel/scans/:id/report
GET    /api/v1/licenses
```

All responses use a uniform error envelope:

```json
{ "error": { "code": "plan_limit_exceeded", "message": "...", "suggestion": "..." } }
```

Rate limits are per-organization and set by plan.
Use a UUID `Idempotency-Key` when queuing builds and scans. License issuance,
renewal and revocation require platform authorization.
