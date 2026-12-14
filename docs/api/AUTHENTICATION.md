# Authentication

Send `Authorization: Bearer $BASTION_API_KEY` over HTTPS to customer resource
endpoints. Issue, list, rotate and revoke keys using the dashboard or an existing
account session. The server records each change in the organization audit log.
Pass `X-Org-Id` with a session when you need to choose an organization of which
you are a member. Each bearer key already belongs to one organization.

Sentinel Checkout also uses an organization session with billing permission.
The route returns a hosted Checkout URL when Stripe is configured. The signed
subscription webhook is responsible for updating the organization's entitlement.

The create and rotate responses include the full secret once. Store it in your
CI or application secret store before ending the session. List responses return
the prefix, scopes, description, expiration and last-used time. Last use may lag
by up to a minute. Omit `expiresAt` for a key your organization intends to revoke
manually. Set a UTC timestamp to bound the credential's lifetime.

Rotation atomically revokes the old credential and creates a replacement with
the same issuer, scopes, project and metadata. Clients must switch secrets
immediately. Use a separate key for overlapping credential migrations. A key
creator or organization owner can rotate or revoke the key. To rotate an
expired key via HTTP, specify a new expiration. If a one-time response is lost,
revoke the issued credential by ID and create another one.

## Scopes

- `project:read` reads Protect projects, profiles, original artifacts and
  project licensing settings.
- `project:write` creates or updates projects and profiles and allocates or
  commits uploads. Project creation requires an organization-wide key.
- `project:delete` moves a project to the trash. This is an admin or owner scope.
- `build:start` queues, cancels and deletes Protect builds.
- `build:read` reads Protect build state, logs, generated artifacts and reports.
  Downloads of raw protection report artifacts also require `license:read`.
- `license:read` reads assigned licenses and runtime history. License codes
  returned by these endpoints should be handled as secrets.
- `security:read` reads organization audit events.
- `billing:read` reads Protect subscription data, usage and credit records.
  This is an admin or owner scope.
- `sentinel:read` reads projects, scans, findings, report exports and usage.
- `sentinel:write` creates Sentinel projects and edits finding triage status.
- `sentinel:scan` queues and cancels Sentinel scans. Reusing a Protect original
  also requires `project:read`. Reusing a generated Protect JAR also requires
  `build:read`.
- `sentinel:delete` schedules scan and artifact deletion. This is an admin or
  owner scope.

Billing, security and all Sentinel scopes require organization-wide credentials.
For Protect automation, supply a project ID at issuance to confine access to that
project. For v1-issued credentials, the issuer must remain a member and scopes
can only be used while permitted by their current role. Platform-only operations
require a platform-authorized interactive account. Existing CLI credentials
continue to resolve with their legacy access policy.
