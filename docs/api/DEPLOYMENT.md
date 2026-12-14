# Deployment

Use Node 22 for the API and a configured JDK for the Protect and Sentinel worker
toolchains. Protect needs the repository's provisioned JVM tools and Android
source builds also need an Android SDK. Use the root [README](../../README.md)
and [Sentinel operations](../SENTINEL_OPERATIONS.md) for provisioning.

## Local with host processes

```bash
node tools/init-local-env.mjs
npm ci
docker compose up -d postgres minio minio-init
npm run db:migrate
npm run dev:api
```

Run `npm run dev:worker` and `npm run dev:dashboard` in separate terminals.
Set `JAVA_HOME` and any tool paths in your local environment. For Sentinel, initialize the separate input and
report buckets, set its enable flag, encryption key and worker token, then run
`npm run dev:sentinel`. See the linked Sentinel runbook for the isolated parser.

## Compose

```bash
node tools/init-local-env.mjs
docker compose up -d postgres minio minio-init
docker compose run --rm --build api npm run db:migrate
docker compose up -d --build api protection-worker
curl --fail http://localhost:4000/api/v1/ready
```

Add `-f docker-compose.yml -f infrastructure/docker/sentinel.compose.yml --profile sentinel`
to Compose commands and start `sentinel-storage-init sentinel-parser sentinel-worker`
to add Sentinel. Configure the overlay's distinct worker credentials and policy
first. The development Compose file binds published ports to loopback. It uses
development service credentials and a local MinIO console.

## Production configuration

The production overlay adds a Caddy HTTPS edge, removes published backend
ports, and bootstraps a scoped MinIO application identity. Merge all three
Compose files in the order below. Fill the [environment example](../../infrastructure/docker/production.env.example)
from the deployment secret store and keep the filled copy outside the checkout.
Point API and storage DNS names to the host and make ports 80 and 443
reachable for certificate issuance. Use an ACME account email for
`BASTION_TLS_MODE`. [Caddy TLS configuration](https://caddyserver.com/docs/caddyfile/directives/tls)

```bash
bastion_compose() {
  docker compose --env-file "$BASTION_PRODUCTION_ENV" \
    -f docker-compose.yml -f infrastructure/docker/sentinel.compose.yml \
    -f infrastructure/docker/production.compose.yml --profile sentinel "$@"
}
bastion_compose config -q
bastion_compose up -d --wait postgres minio
bastion_compose build api protection-worker sentinel-parser sentinel-worker
bastion_compose run --rm --no-deps api npm run db:migrate
bastion_compose up -d api protection-worker sentinel-parser sentinel-worker ingress
```

A new stack needs database and storage credentials before startup. For existing
deployments, use the database and object-store identities provisioned for those
volumes. With a least-privilege application database role, run migrations with
the separately provisioned migration owner before starting or replacing the API.
The dashboard backend uses the private API route for its dashboard and admin
calls. Externally the edge permits the v1 surface, selected account/device
endpoints, and the signed billing webhook. Signed storage uses a dedicated host
so the original hostname and request path reach MinIO.

- Put the API behind an HTTPS reverse proxy. Keep it and object storage on
  private networks. Outside the host, publish only the public paths you need
  and send `/internal/*` and `/admin/*` over their approved private routes.
  Keep existing dashboard and runtime routes reachable through their own
  authorized ingress. Configure `API_TRUST_PROXY` with your proxy's exact IPs or
  CIDRs. The proxy should replace incoming forwarding headers. Keep
  `CORS_ORIGINS` to explicit HTTPS dashboard origins.
- Supply unique `SESSION_SECRET`, `DATA_ENCRYPTION_KEY`, `WORKER_API_TOKEN`,
  PostgreSQL and S3 credentials from the deployment secret store. Set separate
  Sentinel worker, parser and encryption secrets. Keep unsigned plugin and
  Gradle execution flags off on general-purpose workers.
- Set `S3_ENDPOINT` to the internal bucket endpoint and optionally
  `S3_PUBLIC_ENDPOINT` to the HTTPS signing hostname reachable by customers.
  Preserve host, path and query at the storage proxy. Configure private buckets,
  storage encryption, appropriate retention and CORS for any browser PUT.
  Readiness performs a `HeadBucket` check on each required bucket. Permit those
  checks for the API's storage identity.
- `API_ANONYMOUS_RPM`, plan limits and `SENTINEL_API_REQUESTS_PER_MINUTE` govern
  request budgets. The Fastify limiter is per process. Enforce a shared edge
  budget for multiple API replicas. Apply the deployment's body, connection,
  worker and isolation limits at each layer. `API_UPLOAD_VERIFY_CONCURRENCY`
  bounds simultaneous versioned Protect upload verifications per process.
- Use `/api/v1/health` for process liveness and `/api/v1/ready` for API dependency
  readiness. The latter checks PostgreSQL, the customer migration and configured
  object storage buckets. Monitor worker availability and queue age separately.
  Request logs include route template, request ID, status and elapsed time.

## Migrate or roll back

Back up PostgreSQL and confirm restore procedures before production upgrades.
Run `npm run db:migrate` once with the new application release before replacing
API instances. Migration `0022_customer_api.sql` adds nullable metadata,
a defaulted delegation marker and a partial build-idempotency index.
Migration `0023_customer_build_toolchain.sql` marks builds that require a real
toolchain. Upgrade Protect workers before enabling the versioned API. To roll
back application code, leave the additive schema in place. Migration `0024`
adds a nullable Protect retry link and an index that serializes concurrent
requests for a retained retry. Disable or revoke v1 keys before rolling back to an API version
that predates expiry and delegated-scope enforcement.

## Troubleshooting

- A failed readiness probe typically means the migration is missing, a bucket
  is missing, or the service cannot reach PostgreSQL or MinIO.
- For a storage signature error, send the exact `Content-Type` and body size
  returned by upload allocation. Use a fresh signed URL after expiration.
- For a queued build or scan, check worker token configuration, polling logs
  and lease expiry. For failed work, inspect report and stage information.
- Sentinel scans may be partial when parser or dependency coverage is incomplete.
  Check `summary.coverage`, stage details and the separate AI status.

## Isolated integration tests

Start PostgreSQL and MinIO locally, provision the existing R8, String
Protector and Sentinel analyzer toolchains, and use a JDK supported by the
installed workers. The suite creates disposable MinIO buckets and requires a
database whose name starts with `bastion_sentinel_test_customer_api_`.

```bash
docker compose exec -T postgres createdb -U bastion bastion_sentinel_test_customer_api_local
# Use a private local .env generated by tools/init-local-env.mjs.
export DATABASE_URL="$(node --env-file=.env -e 'const url = new URL(process.env.DATABASE_URL); url.pathname = "/bastion_sentinel_test_customer_api_local"; console.log(url.href)')"
export BASTION_CUSTOMER_API_E2E=1
npm test -- apps/api/src/customer-api.test.ts apps/api/src/customer-api.integration.test.ts
```

When the default Java executable differs from the worker JDK, set
`BASTION_TEST_JAVA_HOME` explicitly. The test compiles a fixture with
`javac --release 17`, then exercises the real queues with both workers.

### HTTPS rehearsal

Use a separate Compose project, disposable secrets, and two distinct loopback
hosts. Set `BASTION_API_HOST=localhost`, `BASTION_STORAGE_HOST=127.0.0.1`,
`BASTION_TLS_MODE=internal`, `BASTION_INGRESS_BIND=127.0.0.1`,
`BASTION_HTTP_PORT=8087` and `BASTION_HTTPS_PORT=8447`. Set the corresponding
public URLs and CORS origin with port 8447. Prefix the Compose commands above
with the chosen project name using `-p bastion-release-check` after
`docker compose`. Once the stack is healthy, copy the rehearsal CA and run
the release smoke test. Trust is confined to that Node process.

```bash
docker cp bastion-release-check-ingress-1:/data/caddy/pki/authorities/local/root.crt ./bastion-rehearsal-ca.crt
NODE_EXTRA_CA_CERTS="$PWD/bastion-rehearsal-ca.crt" npx tsx tools/smoke-customer-ingress.ts
```

The smoke test creates a test account on the loopback stack, uploads a
synthetic JAR over HTTPS, checks an unsigned storage request, runs Protect and
Sentinel through their deployed workers, and reads the resulting status streams
and SARIF. Set `BASTION_SMOKE_PAPER_CLASSPATH` to the installed Paper 1.20 API and
its compile dependencies, and `BASTION_SMOKE_OUTPUT` to an empty temporary
directory, to export the original and protected plugin fixtures.

To run both plugin fixtures on an offline Paper server, mount only those JARs,
the provisioned Paper 1.20 server JAR, the matching cached Mojang JAR, and the
test script. Use the built Protect worker image for Java and the existing
loader. The script asserts that the network is disabled and that Paper
enables both fixtures and executes their test marker.

```bash
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 256 --memory 2500m --cpus 2 \
  --tmpfs /tmp:rw,exec,size=1g,mode=1777 \
  --mount "type=bind,source=$BASTION_SMOKE_OUTPUT,target=/fixtures,readonly" \
  --mount "type=bind,source=$BASTION_PAPER_JAR,target=/paper/paper.jar,readonly" \
  --mount "type=bind,source=$BASTION_MOJANG_JAR,target=/paper/mojang.jar,readonly" \
  --mount "type=bind,source=$PWD/tools/smoke-minecraft-runtime.ts,target=/app/tools/smoke-minecraft-runtime.ts,readonly" \
  bastion-release-check-protection-worker \
  node --import tsx /app/tools/smoke-minecraft-runtime.ts
```

### Provider release checks

- Configure a Stripe sandbox secret key, corresponding recurring prices and a
  matching webhook signing secret in an isolated environment. Exercise
  `POST /api/v1/sentinel/billing/checkout` with a billing-authorized session.
  Complete the sandbox flow and verify the signed subscription event updates
  that test organization's plan. Then verify a replay leaves it unchanged.
  [Stripe testing guidance](https://docs.stripe.com/automated-testing)
- Enable production Gemini only after approved processing terms and policy
  configuration. Test it with a public fixture and organization consent.
  Verify that the stored investigation cites scanner evidence and that
  provider failures leave the static report available with separate AI status.
  Local public-test mode remains development-only.

### Temporary dashboard preview

Layer `infrastructure/docker/preview.compose.yml` after the production
overlay in a separate Compose project with fresh PostgreSQL and MinIO volumes.
Set `BASTION_PREVIEW_HOST` to the assigned HTTPS preview hostname. Set
`PUBLIC_APP_URL`, `PUBLIC_API_URL`, `S3_PUBLIC_ENDPOINT` and `CORS_ORIGINS`
to that same HTTPS origin. Choose a separate edge subnet when the production
rehearsal is running on the same Docker host.

Start `dashboard` and `preview-gateway` after the API and workers are healthy.
The preview gateway listens on loopback port 8688 by default for an HTTPS
tunnel. It serves the dashboard, customer API and signed storage paths on
the same origin. Public registration, platform admin, worker and webhook
paths are blocked. Provision a test account through the private API before
opening the gateway. Supply that account with `BASTION_SMOKE_EMAIL` and
`BASTION_SMOKE_PASSWORD`, plus the HTTPS origin in `BASTION_SMOKE_API_URL`,
to run the ingress smoke test from outside the Docker network.

Use synthetic fixtures in the temporary preview. A free localhost.run
hostname can rotate and the tunnel requires its SSH connection to remain
active. Keep the production edge configuration for a stable deployment.
[localhost.run tunnel behavior](https://localhost.run/docs/faq)
