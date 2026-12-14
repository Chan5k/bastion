# CLI

Build and install the CLI from the Bastion workspace:

```bash
npm install
npm run build -w @bastion/cli
npm link -w @bastion/cli
```

Store a project-scoped API key locally:

```bash
bastion login --url https://api.bastion.example --key bpk_live_...
```

Credentials are stored in `~/.bastion/config.json` with mode `0600`. In CI,
set `BASTION_API_URL` and `BASTION_API_KEY`; environment values override the
file. Bastion never prints the key.

```bash
bastion projects
bastion profiles <project-id>
bastion protect android-project.zip --project <project-id> --profile <profile-id> \
  --output aab --out protected --fail-on-score 80
bastion build <build-id>
bastion logs <build-id>
bastion download <build-id> --out protected
```

`protect` performs the signed upload, queues the build, streams logs while it
waits, and downloads every returned artifact when `--out` is set. It waits by
default; pass `--no-wait` to return as soon as the build is queued.

You may omit `--project` when the API key can access exactly one project, which
is the normal behavior for a project-scoped key. If `--profile` is omitted, the
project's default protection profile is used. Supported output selections are
`aab`, `apk`, and `jar`.

Android protection builds take a Gradle source-project ZIP. Precompiled APK/AAB
uploads are analysis-only and are rejected as build inputs until a complete
binary re-signing pipeline is configured. JAR and AAR inputs are processed
directly.

API errors include Bastion's message and suggested action. Build failure,
cancellation, rate limiting, and a failed score gate all return non-zero exit
codes suitable for CI.
