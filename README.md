<img src="docs/media/bastion-hero.svg" alt="Bastion — application security, Java and Android protection, and vulnerability intelligence." width="1200">

# Bastion

**Secure the Code. Protect the Application.**

Bastion is an application security platform for developers who build and distribute Java and Android software. It brings artifact protection, commercial licensing, build automation and vulnerability intelligence into one product family.

[Products](#products) · [How it works](#how-it-works) · [Architecture](#architecture) · [Quick start](#quick-start-local) · [CLI](#cli) · [Security posture](#security-posture) · [API documentation](docs/api/README.md)

## Products

<img src="docs/media/bastion-products.svg" alt="Bastion Protect covers application protection and licensing; Bastion Sentinel is an independent Java vulnerability intelligence beta." width="1200">

| Bastion Protect | Bastion Sentinel |
| --- | --- |
| Java/JVM artifact protection and Android source-build workflows. | Independent Java vulnerability intelligence beta. |
| Commercial licensing, build validation and controlled distribution. | Source and JAR analysis, evidence reports and configurable hosted AI. |
| [Customer API](docs/api/README.md) · [Deployment](docs/api/DEPLOYMENT.md) | [Operations and release gates](docs/SENTINEL_OPERATIONS.md) |

Sentinel is disabled by default until its migrations, credentials and isolated worker configuration are ready. Hosted AI and paid checkout require additional provider setup and processing authorization.

## How it works

<img src="docs/media/bastion-workflow.svg" alt="Five-stage conceptual build workflow: upload, configure, protect, validate and download." width="1200">

Bastion is positioned around raising the cost of reverse engineering and tampering, IP protection, commercial licensing, controlled distribution, build automation, compatibility validation and developer experience. **No client-side protection is absolute, and Bastion never claims otherwise.**

See [API documentation](docs/api/README.md) for the public interface and [deployment instructions](docs/api/DEPLOYMENT.md) for development and production setup.

## Product and deployment notes

Bastion is the parent application security company. **Bastion Protect** is the
existing Java/Android protection and licensing product. **Bastion Sentinel** is
an independent Java vulnerability intelligence beta with real source/JAR/Minecraft
analysis, evidence reports, separate usage and configurable hosted AI. Enable it
using `docs/SENTINEL_OPERATIONS.md`; it is disabled by default until migrations,
credentials and worker isolation are configured. AI and paid checkout additionally
require provider setup and processing authorization.

The corporate site lives in the existing dashboard app, with dedicated pages at
`/products/protect` and `/products/sentinel`. Existing authenticated Protect routes,
APIs, sessions, projects, credits and licenses retain their current behavior.
Set
`BASTION_SALES_EMAIL` in the dashboard build environment to enable the sales
email link; otherwise the site offers current plans and documentation.

Sentinel implementation and release gates are documented in
`docs/SENTINEL_OPERATIONS.md`. Its independent scanner lives in `packages/sentinel`,
with dedicated worker/parser services and an ASM/JDK helper under
`tools/sentinel-analyzer`. Run `npm run dev:sentinel` only after setting its private
credentials, applying the additive migrations and configuring isolated parsing.
The existing Protect worker command and billing semantics are unchanged.

For an isolated dashboard release check while a development server is running,
set `BASTION_NEXT_DIST_DIR=.next-release-check` for both `npm run build -w
@bastion/dashboard` and the preview `next start` command. Set the public app URL
to your real deployment origin before building so canonical URLs are correct.

---

## Architecture

Deliberately **not** a monolith. Concerns are separated so each is independently
replaceable:

| Component         | Path                         | Responsibility                                                                       |
| ----------------- | ---------------------------- | ------------------------------------------------------------------------------------ |
| Dashboard         | `apps/dashboard`             | Next.js 16 + Tailwind. Premium, dark-first UI + marketing site + docs.               |
| API               | `apps/api`                   | Fastify. Auth, orgs, projects, uploads, builds, licensing, API keys, audit, billing. |
| Protection worker | `workers/protection-worker`  | Isolated service that processes build jobs.                                          |
| Sentinel scanner  | `packages/sentinel`          | Independent source/JAR analysis, evidence contracts, OSV, SARIF and hosted AI.       |
| Sentinel worker   | `workers/sentinel-worker`    | Scan leases, encrypted storage, persistent AI quotas and retention cleanup.          |
| Sentinel parser   | `workers/sentinel-parser`    | Credential-free bounded Java parsing on an internal container network.              |
| Protection engine | `packages/protection-engine` | Internal release-protection service.                                                 |
| Licensing core    | `packages/licensing`         | License issuance and validation services.                                            |
| Android analyzer  | `packages/android-analyzer`  | Android project compatibility analysis.                                              |
| Android SDK       | `packages/licensing-sdk`     | Android licensing integration.                                                       |
| Database          | `packages/database`          | Postgres schema, migrations, seed, column encryption.                                |
| Storage           | `packages/storage`           | S3-compatible private object storage with signed URLs.                               |
| Shared            | `packages/shared`            | Types, schemas, RBAC, errors, plans, audit taxonomy.                                 |
| CLI               | `cli`                        | `bastion` command for local + CI use.                                                |

### Build flow (asynchronous — never inside an API request)

```
User clicks BUILD PROTECTED APP
      → API creates a queued build job
      → worker claims it
      → downloads encrypted input via signed URL
      → extracts into a private, per-build workspace
      → runs protection pipeline (analyze → optimize → protect → validate → package)
      → uploads artifacts, streams logs, writes the protection report
      → marks build complete; workspace is destroyed
```

---

## Quick start (local)

Prerequisites: **Node 20+**, **Docker** (for Postgres + MinIO).

**macOS / Linux**

```bash
node tools/init-local-env.mjs
npm install
docker compose up -d postgres minio minio-init   # Postgres + private buckets
npm run db:migrate
npm run db:seed                                   # demo org/project/licenses
```

**Windows (PowerShell)** — `cp` and `&` backgrounding differ:

```powershell
node tools/init-local-env.mjs
npm install
docker compose up -d postgres minio minio-init
npm run db:migrate
npm run db:seed
```

Then start the three services, **each in its own terminal**:

```
npm run dev:api          # http://localhost:4000
npm run dev:worker       # polls the API for build jobs
npm run dev:dashboard    # http://localhost:3000
```

On PowerShell you can launch them from one window with
`Start-Process powershell -ArgumentList "npm run dev:api"` (repeat per service).

All services load the repo-root `.env` automatically. Real environment
variables always take precedence over the file, so Docker and CI values win.

For a seeded local database, sign in as `owner@bastion.dev` with the generated `BASTION_SEED_PASSWORD` in your private `.env`.

Public registration never grants platform-wide administration. To bootstrap
operators, first create their accounts, set `PLATFORM_OWNER_EMAILS` to the exact
comma-separated addresses, then run `npm run db:bootstrap-admins`. Remove the
variable afterwards; the command is explicit and safe to re-run.

### Protection toolchain

The protection toolchain is an internal deployment dependency. Its setup,
ordering, implementation and assessment material are intentionally excluded
from public documentation. Operators should use the private deployment runbook
provided through the authorized release channel.

Or run the API, worker, and local infrastructure in containers (the dashboard
still runs with `npm run dev:dashboard`):

```bash
docker compose up -d postgres minio minio-init
docker compose run --rm --build api npm run db:migrate
docker compose up --build api protection-worker
```

In production, workers fail closed when required protection tools are missing.
They also refuse to execute uploaded Gradle scripts or load uploaded plugins in
the worker process unless the corresponding `BASTION_ALLOW_UNSANDBOXED_*` flag
is explicitly enabled. Keep those flags disabled unless the worker itself is
inside a hardened, disposable sandbox with outbound-network and secret access
restricted. Direct JAR/AAR processing does not require either exception.

---

## CLI

Build and install the workspace CLI with Node 22:

```bash
npm install
npm run build -w @bastion/cli
npm link -w @bastion/cli
```

Authenticate with a project-scoped API key. `login` writes
`~/.bastion/config.json` with mode `0600`; environment variables override that
file and are preferred in CI. The key is never printed.

```bash
bastion login --url https://api.bastion.example --key bpk_live_...
bastion projects
bastion profiles <project-id>
bastion protect plugin.jar --project <project-id> --output jar --out protected
```

`--project` may be omitted when the API key exposes exactly one project.
`protect` waits and streams logs by default; use `--no-wait` to return after
queueing. `--profile` defaults to the project's configured default profile.
Use `bastion build <id>`, `bastion logs <id>`, and
`bastion download <id> --out protected` to inspect a queued build later.

For a CI security gate, set credentials through secrets and require a minimum
score:

```bash
BASTION_API_URL=https://api.bastion.example \
BASTION_API_KEY="$BASTION_API_KEY" \
bastion protect android-project.zip --output aab --out protected --fail-on-score 80
```

### GitHub Action

The composite action runs the same CLI flow, downloads the build artifacts,
publishes them with `actions/upload-artifact`, and fails the job when the score
gate is not met.

```yaml
- uses: your-org/bastion/.github/actions/bastion-protect@main
  with:
    api-url: ${{ vars.BASTION_API_URL }}
    api-key: ${{ secrets.BASTION_API_KEY }}
    file: android-project.zip
    output: aab
    out: bastion-artifacts
    fail-on-score: '80'
```

Add `project: ${{ vars.BASTION_PROJECT_ID }}` only for an organization-scoped
key or when it can see multiple projects. The protected files are published as
the `bastion-protected` workflow artifact by default.

Precompiled APK/AAB files can be uploaded for analysis, but production builds
reject binary rewriting because the repository does not contain a complete,
verifiable re-signing pipeline. Use a Gradle source ZIP for Android builds, or a
JAR/AAR for direct JVM processing.

---

## Testing

```bash
npm test          # unit + (DB-gated) integration tests
npm run typecheck # strict TypeScript across all workspaces
```

Security-critical tests (see `apps/api/src/app.integration.test.ts`, run in CI
with Postgres):

- Customer A cannot read Customer B's projects/builds/artifacts (returns 404).
- Unauthenticated / unauthorized API requests fail.
- Revoked and expired licenses cannot activate.
- Invalid license signatures / wrong product / wrong device fail verification.

Cryptographic and engine tests run without a database
(`packages/licensing`, `packages/protection-engine`, `packages/android-analyzer`).

---

## Security posture

- Uploaded source treated as highly sensitive: **encrypted storage, private
  buckets, signed URLs, automatic expiry**.
- **Ephemeral, per-tenant build workspaces**, destroyed after each build. No
  customer source persists on a worker; workspaces are never shared.
- **Strict tenant isolation** enforced on every query (org-scoped).
- **RBAC** (owner/admin/developer/viewer), enforced server-side.
- **Immutable audit log** — append-only, enforced by database triggers.
- Licensing credentials are protected at rest and support controlled rotation.
- API keys hashed at rest, scoped by permission and project. Per-org rate limits.
- MFA-ready schema; httpOnly session cookies.

We do **not** claim any protection is impossible to bypass.

---

## Documentation

Markdown source in `apps/docs/content`, rendered at `/docs` in the dashboard.
Covers quickstart, protection profiles, building, licensing, SDK use, API, CLI,
CI/CD, security reports, and troubleshooting.

The versioned [Customer API guide](docs/api/README.md) documents customer and
credential endpoints, OpenAPI 3.1, machine authentication and worker deployment.

## CI/CD

`.github/workflows/ci.yml` runs typecheck, migrations, tests and a dashboard
build. A reusable action lives at `.github/actions/bastion-protect`, with an
example release workflow in `docs/examples/release-workflow.yml`.

## License / status

First-version foundation intended to grow into increasingly sophisticated
protection techniques **without a platform rewrite** — new transforms are added
to the engine's transform registry; nothing else changes.
