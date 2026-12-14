# Bastion Sentinel operations and release record

Sentinel is a separate Java security product in the existing monorepo. Its scanner is a conservative beta, not an exhaustive security assessment.

## Product and account boundaries

`/products/protect` and `/products/sentinel` describe independent products. Login and registration select a fixed local destination (`/overview` or `/sentinel`), preserving one identity/session system. Product switching does not issue new credentials or alter organization membership. Protect routes, projects, credits, licenses, transformations and plan rows are retained.

Sentinel owns `sentinel_*` tables, API routes, queue leases, permissions, encrypted object prefixes and usage. New organizations enroll in a configurable Developer entitlement on first authorized Sentinel access. This enrollment grants no Protect credits and consumes none. Ordinary session access requires an actual organization membership, including for platform staff. API access requires explicit Sentinel scopes on an organization-wide key; Protect project-scoped keys cannot be reused as Sentinel project credentials. Read-only users cannot upload or mutate findings. Org owners/admins control AI consent and billing; explicit platform permissions control manual entitlement changes.

## Services and isolation

- `apps/api/src/routes/sentinel.ts`: authenticated projects/uploads/scans/findings/export/consent/usage and separately authenticated worker endpoints.
- `packages/sentinel`: bounded archive validation, evidence schemas, authenticated artifact encryption, source/bytecode orchestration, OSV lookup, SARIF and hosted AI contracts.
- `tools/sentinel-analyzer`: read-only ASM analysis and JDK syntax-tree parsing. It never loads uploaded classes, runs static initializers, compiles uploaded code into executable artifacts, runs annotation processors or executes customer build scripts.
- `workers/sentinel-worker`: job claim/heartbeat, encrypted object retrieval, digest validation, independent static results, AI scheduling and retention cleanup.
- `workers/sentinel-parser`: a credential-free parser service. It receives encrypted requests on an internal network, serializes parsing and has no database, object storage or Gemini credentials. Its container is non-root, read-only, capability-free and limited in memory, CPU, PIDs and tmpfs space. The Java subprocess receives a minimal environment and a timeout.

The preferred production configuration uses the separate parser service and an internal Docker network. That container cannot reach the internet or backend services. Only the worker joins both the application and parser networks. Request and response payloads are AES-256-GCM encrypted with a dedicated transport key derived from the parser token, authenticated to a unique request ID. The parser token is separate from worker/API/storage credentials. Do not expose parser ports publicly.

An optional Linux `bwrap` mode creates a separate namespace with no network and read-only trusted runtime/input mounts. It requires functioning user namespaces. It was rejected by the local Docker Desktop kernel; it must fail closed rather than silently downgrade. Windows/local development supports bounded subprocess parsing but does not claim OS sandbox isolation. Production refuses that development mode. `SENTINEL_SANDBOX_CONFIRMED` is a deployment acknowledgement, not evidence by itself; inspect the runtime policy and run the isolation check.

## Migrations and safe upgrades

New migrations are `0019_sentinel.sql`, `0020_sentinel_billing.sql`, and `0021_sentinel_idempotency.sql`. They add product-specific tables and indexes without renaming or editing existing Protect rows. Organization IDs and composite foreign keys prevent cross-tenant parent/child relationships. Scan admission locks entitlements to reserve quota; worker claims use `SKIP LOCKED`, unguessable lease tokens, heartbeats and bounded attempts. An optional `X-Idempotency-Key` UUID prevents double admission; reuse with a different input or project fails.

Before migration, create a verified PostgreSQL backup and preserve object-storage data. Apply migrations once with the existing runner. Run fresh and populated database checks, then deploy API, worker/parser, and dashboard. Roll back application versions by disabling Sentinel and keeping additive tables; do not delete new customer rows to roll back. Protect remains on its existing schema and queue.

The agent's tests use `bastion_sentinel_test_20261015`, a disposable local database. Mutation-heavy tests must never target the active database. `SENTINEL_TEST_DATABASE=true` additionally checks that the database URL contains the dedicated test database prefix. A populated copy was restored to `bastion_sentinel_test_upgrade_20261015_1655`; fingerprints of all rows in 11 existing Protect tables were identical before/after applying the three additive migrations. The active database was backed up under the private, ignored `.bastion/backups/sentinel-20261015/` directory before the same migrations were applied.

## Local development

1. Install dependencies with `npm ci`, then run `infrastructure/scripts/setup-sentinel.ps1` (Windows) or `setup-sentinel.sh` (Linux). Setup fetches pinned ASM 9.9 libraries from official Maven Central and builds the independent helper. Subsequent local Java changes can use `tools/sentinel-analyzer/build.ps1` or `build.sh`. Container builds perform setup themselves; no prebuilt or Protect toolchain binaries are required.
2. Generate a dedicated random `SENTINEL_WORKER_API_TOKEN` (at least 24 characters), a random 32-byte base64 `SENTINEL_ARTIFACT_ENCRYPTION_KEY`, and a separate random `SENTINEL_PARSER_TOKEN` (at least 32 characters). Store them in the private environment/secrets manager. Never commit real values.
3. Back up data and run `npm run db:migrate` against the intended database. Enable `SENTINEL_ENABLED=true` for the API and worker.
4. Keep the existing API/dashboard/Protect worker commands. Start Sentinel with `npm run dev:sentinel`, or use the isolated parser/worker deployment below. Configure `SENTINEL_PARSER_URL` and the matching parser token when using the separate service.
5. Sign in to `/login?product=sentinel`, create a Sentinel project and upload a Java source ZIP or compiled JAR. Minecraft plugin descriptors are recognized, and the user can explicitly request plugin classification.

## Container deployment

Use the existing Compose file plus `infrastructure/docker/sentinel.compose.yml` with the `sentinel` profile. The overlay adds services without changing the Protect worker. Build targets `worker` and `parser` share a trusted runtime and built Java helper. Worker environment variables are explicitly selected rather than importing all application secrets. Set `SENTINEL_DATABASE_URL` to a restricted production worker role. The parser receives only parser configuration and its transport token, never the application's `.env`.

```
docker compose -f docker-compose.yml -f infrastructure/docker/sentinel.compose.yml --profile sentinel build
docker compose -f docker-compose.yml -f infrastructure/docker/sentinel.compose.yml --profile sentinel up -d
```

Set real TLS origins, rotate all development infrastructure passwords, configure database/object-store private networks and encrypted volumes, and restrict worker DB grants to the tables/operations it needs. Production operators must provision least-privilege database roles; the development Compose owner credential is not a production credential. API and worker need backend network access; parser must remain on the internal analysis network. Encrypt external traffic at the ingress and configure trusted proxy hops for that deployment.

Health checks use a periodic worker health timestamp and parser `/health`. Monitor queue age, heartbeat age, abandoned attempts, failure codes, deletion retries, dependency lookup failures and AI provider/quota state. Logs contain scan IDs, stages and safe codes, not artifacts, findings, prompts or provider response bodies. Keep observability agents and access to logs within the tenant-data security boundary.

## Ingestion and retention

Inputs are bounded ZIP/JAR archives with magic, central-directory, streamed size, CRC, entry-count, compression ratio, Unicode/case collision, absolute/traversal/control-character path, symlink/special-file, encryption and cumulative nesting checks. Archive paths are never extracted to disk. Validated source/class bytes are copied to generated private filenames for parsing. Input digest is checked after authenticated decryption, and report digest must match admission.

Artifacts are encrypted before entering dedicated private Sentinel object buckets (`SENTINEL_BUCKET_INPUTS`/`SENTINEL_BUCKET_REPORTS`). AES-GCM associated data binds each object to `organization/scan`; a different tenant identity or modified ciphertext fails authentication. Report/evidence metadata is stored in PostgreSQL, so encrypted DB volumes/backups remain an operator requirement. Do not confuse encrypted uploads with encryption of every database field.

Retention is configurable (default 30 days). The worker marks expired scans for deletion, revokes pending AI work, deletes stored inputs and derived findings/evidence/dependencies/investigations/reports, and retains minimal usage/audit history. Failures retry. Dedicated Sentinel buckets avoid Protect's seven-day upload lifecycle policy. Configure an aligned object-store lifecycle as a defense in depth fallback, without changing Protect's bucket rules. Reports can outlive originals until the configured scan expiry. Do not delete encryption keys until all artifacts encrypted with them have expired or been re-encrypted. Key-ID based rotation and backup erasure remain deployment work.

## Analysis and limitations

Source scanning uses JDK syntax trees with local variable/branch/container taint propagation and owner inference, without whole-project type attribution. Bytecode scanning uses ASM frames to inspect instructions, conservative source-to-sink provenance, calls, class inheritance/interfaces/fields, control-flow edges and exception handlers. Recorded bytecode entrypoint/call reachability is conservative; missing framework dispatch or reflection is not evidence of unreachability.

Current rule families cover untrusted SQL/command/path/network/XML/deserialization/class-selection operations, weak crypto observations, known credential patterns, legacy temporary-file review and privileged Minecraft command handlers without observed local permission checks. Rules are not exhaustive and are context-sensitive candidates. Ordinary risky API use alone is not reported as a proven exploit. XML/YAML configuration inference, reflection, aliases, implicit flows, interprocedural taint and delegated authorization are incomplete. No general authentication/authorization proof is offered. Heavily obfuscated/malformed/unsupported artifacts can yield partial coverage or failure.

Minecraft reports include root `plugin.yml` or `paper-plugin.yml` metadata, declared commands/permissions, main/API/version, class/method counts, code evidence and dependencies. A missing YAML permission alone is not a finding. Multiple descriptors and embedded plugin dependencies do not establish execution behavior. No server or plugin is run during Sentinel analysis.

Source ZIPs, standard/executable/Spring Boot JARs and nested dependencies are recognized. Fat/shaded libraries without exact metadata may not be identified. Java class versions are explicitly bounded and parser failures recorded. Viewer coverage is capped; source calls are syntax summaries, and bytecode constants are withheld. No decompiled pseudocode is generated.

Reports separate severity, confidence, verification and lifecycle status. `observed` means a static fact such as algorithm selection, not confirmed exploitability. `dataflow_supported` requires recorded local provenance. Known OSV advisories are version-metadata matches with unknown application reachability. OSV outages or missing metadata reduce coverage; they never imply safety. JSON/SARIF exports derive from the same stored evidence and current finding status.

## Gemini processing and quotas

AI is off by default. Production requires hosted provider/model/key configuration, approved paid processing terms, an AI-capable plan and recorded organization consent before transmission. The default configurable model is `gemini-3.8-flash`, verified through official documentation, discovery and a real structured investigation on 2026-10-15. Metadata discovery alone is insufficient: `gemini-2.5-flash` returned valid metadata but rejected generation for this new account. An unavailable model must not stop deterministic scanning.

Local development can instead explicitly set `SENTINEL_AI_PUBLIC_TEST_ONLY=true` without claiming paid approval. This mode refuses to start in production, requires organization consent and a separate `aiPublicTestConfirmed` acknowledgement for every AI scan, and excludes confidential, personal and customer data. The API persists the acknowledgement; the worker rechecks it before selecting context and before quota reservation. Older queued scans without it cannot transmit code. Provider data-use and regional restrictions still apply; this developer fixture mode must not be deployed as an end-user free-tier service. The local Developer plan is configured for 20 AI requests/month; shared budgets remain 5/minute, 20/day, 16,000 estimated tokens/minute and concurrency 1. General defaults remain Developer AI 0 and AI disabled.

The queue selects at most five deterministic candidates and bounded method summaries, redacts known credentials and sends no whole project. Source/comments/strings are treated as untrusted data. Gemini has no tools, command execution or internal-network access. Zod validates its structured response, and every returned finding ID, CWE, file, method and evidence ID must resolve to actual supplied candidates. AI cannot invent evidence or confirm vulnerabilities.

Gemini 3 requests use low thinking and a bounded 90-second client timeout, below the 120-second AI lease. Deprecated sampling overrides are omitted. Safe failure metadata distinguishes temporary provider failures, authentication, unavailable models, rejected requests and quota exhaustion without logging provider bodies or prompts. Retryable failures leave report status pending and display the next automatic attempt; reaching the bounded retry limit produces a terminal unavailable state. A successful retry clears the previous error. State updates are guarded by the active lease so an old attempt cannot overwrite a newer result.

PostgreSQL advisory/row locks reserve shared provider-account minute/day/concurrency/token budgets across processes, plus independent organization usage. Development defaults use the observed 5 RPM/20 daily requests/concurrency 1, not universal Google limits. Tokens are conservatively estimated from UTF-8 byte length plus the maximum output allowance and reconciled against provider totals. Keep SENTINEL_AI_ACCOUNT_ID stable across key rotations so shared reservations do not reset. Dispatched/ambiguous requests remain charged; crashes do not reset counters. Quota-deferred investigations retain next-attempt times; transient provider retries are bounded with backoff/jitter. Static results remain persisted when AI is disabled, unavailable, invalid or quota-exhausted. Daily provider budgets use UTC; monthly usage uses the database timezone. Actual provider billing/cost is not inferred from a request count.

## Billing

Developer/Professional/Enterprise limits come from environment configuration and independent Sentinel rows. Protect subscriptions and credit balances are not reused. Optional Stripe checkout uses configured price IDs and server-side keys. Signed raw-body webhooks validate timestamp/HMAC, deduplicate event IDs, verify subscription prices and preserve provider event ordering. Only Sentinel-tagged events can change Sentinel grants. Live payments and paid AI verification require operator credentials and cannot be proven with test signatures alone.

## Backup, recovery and incident response

Back up PostgreSQL and object-store metadata/data with encryption and access separation; keep encryption keys in a separate backed-up secret store. Perform an isolated restore drill and verify input decryption, report retrieval, org boundaries, queue leases and signing-key behavior. Record measured RPO/RTO rather than promising untested values.

For suspected exposure, disable Sentinel admission and AI processing, revoke affected sessions/API/worker/parser tokens, preserve safe audit/lease/provider accounting evidence, and isolate affected workers. Do not put customer source in incident logs. Scope organizations/artifacts and provider transmissions, rotate credentials, notify affected parties under actual contracts and applicable requirements, then redeploy verified images and restore only validated data. Track root cause and regression evidence before re-enabling processing.

## Tests and benchmarks

Unit/security tests cover archive attacks, encrypted tenant binding, real source and compiled JAR/plugin analysis, patched SQL, nested/Spring Boot layouts, unsupported bytecode, malformed source, AI evidence rejection and graceful dependency/provider failures. Disposable PostgreSQL tests cover real encrypted ingestion/worker processing, authorization, every cross-tenant scan/export/mutation path, idempotent admission, leases/cancellation and persistent concurrent quotas. Existing Protect regressions remain required.

`tools/sentinel-benchmark.ts` evaluates an explicit labeled manifest and writes input/config hashes, reports, coverage, duration and rule-level TP/FP/FN to `artifacts/sentinel-benchmark/`. Controlled fixtures are regression checks, not a representative performance benchmark. Real OWASP BenchmarkJava and NIST Juliet samples have been downloaded with upstream provenance; Juliet's archive SHA-256 was checked against NIST. Full-suite evaluation is not claimed. Sample precision/recall, misses and false positives must be reported with their exact sample/unit, never as product-wide detection rates. No AI cost result is fabricated when AI is disabled. Expand samples and method-level labeling before publishing comparative benchmarks.

## Remaining release gates and roadmap

The local beta is operational; production acceptance still requires operator-provisioned TLS, encrypted database/backup volumes, restricted database/object-store credentials, provider processing terms and live Gemini/Stripe validation. These controls cannot be established by enabling a local feature flag.

Next analysis work is whole-project type resolution, interprocedural taint, framework dispatch models, explicit plugin-messaging/update-channel checks and more precise delegated authorization analysis. Expand method-level patched/vulnerable labeling and run complete upstream benchmark suites before publishing accuracy comparisons. Key-ID based artifact-key rotation, independently verified backup erasure and external security assessment remain production hardening work. None of these future capabilities is advertised as implemented.

## Primary references

- Gemini model: https://ai.google.dev/gemini-api/docs/models/gemini-3.8-flash
- Structured responses: https://ai.google.dev/gemini-api/docs/structured-output
- Provider data-use terms: https://ai.google.dev/gemini-api/terms
- OSV API: https://google.github.io/osv.dev/post-v1-query/
- OWASP BenchmarkJava: https://github.com/OWASP-Benchmark/BenchmarkJava
- NIST Juliet Java 1.3: https://samate.nist.gov/SARD/test-suites/111

