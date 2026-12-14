# Infrastructure

Deployment notes for Bastion.

## Components

- **Postgres 16** — primary datastore. Run migrations with `npm run db:migrate`.
- **S3-compatible object storage** — two private buckets:
  - `bastion-uploads` (temporary source; apply a lifecycle rule to expire objects, e.g. 7 days)
  - `bastion-artifacts` (build outputs; retain per your policy)
  Both must be private (no public/anonymous access). Access is always via
  short-lived presigned URLs.
- **API** (`apps/api`) — stateless; scale horizontally behind a load balancer.
- **Protection workers** (`workers/protection-worker`) — scale by replica count.
  Each build runs in an isolated, ephemeral workspace. Give workers CPU/memory
  headroom (Android builds are heavy) and lock them down:
  `no-new-privileges`, read-only root FS where possible, tmpfs for workspaces,
  no shared volumes between tenants.

## Secrets

Never commit secrets. Required at runtime:

- `SESSION_SECRET`, `DATA_ENCRYPTION_KEY` (32 bytes base64), `WORKER_API_TOKEN`
- `DATABASE_URL`
- `S3_*` credentials
- Optional `STRIPE_*` for billing

## Real Android toolchain (workers)

To produce real protected artifacts, provision workers with:

- Android command-line tools at `ANDROID_SDK_ROOT`
- R8 jar at `R8_JAR`
- A Gradle cache at `GRADLE_USER_HOME`

Without these, workers run in labelled simulation mode.

## Scaling the queue

Build claiming uses `SELECT ... FOR UPDATE SKIP LOCKED`, so any number of
workers can poll safely; each queued build is delivered to exactly one worker.
For very high throughput, put a real broker (e.g. Redis/SQS) behind the same
`ApiClient.claim` contract — the worker does not care where jobs come from.
