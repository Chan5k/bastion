# Security

## Identity and isolation

The same account sessions, organization memberships and policy flags govern
the dashboard and key issuance. The API stores SHA-256 verifiers for
high-entropy random API keys. It compares the verifier through an indexed
lookup, and suspended and API-disabled accounts cannot authenticate with their
keys. Worker tokens use their existing constant-time verification. Credential
changes and their audit records commit in the same PostgreSQL transaction.

Customer operations are registered from an explicit catalog. Resource
handlers constrain identifiers by organization and, when applicable, by the
bearer's Protect project. Billing, organization audit and Sentinel require
organization scope. Platform license issuance, signing, recovery protocols,
worker operations, subscription checkout/webhooks, team administration and
consent changes use their existing dedicated authorization.

## Artifact controls

Versioned Protect allocation signs both upload size and content type. Upload
verification bounds storage reads and archive expansion, rejects dangerous
entry metadata, and calculates SHA-256. The verified bytes are committed at a
server-managed object key. The worker verifies the digest again and stages
input under an attempt workspace. Protect's static admission runs without
executing classes. Keep any runtime-validation execution in a hardened worker
environment with restricted credentials and outbound access.

Customer profiles accept inline keep directives and structured selectors.
External rule imports, shorthand or annotation forms containing `@`, and
customer-selected file paths are rejected. Versioned Protect builds require
the existing real toolchain and fail when usable tooling is absent.

Short-lived signed URLs grant direct access to one object. Treat them as
temporary credentials. The API records versioned downloads and returns
`Cache-Control: no-store`. Delete requests follow each product's existing
retention and cleanup model. Protect uses upload-bucket lifecycle policies.
Sentinel uses server-managed encrypted input and report storage and a cleanup
worker.

## Diagnostics and external processing

Public errors carry stable codes and request IDs. Build detail omits worker
lease tokens and internal addresses. Raw worker error messages are withheld
on v1, and v1 log responses redact common credential and URL formats. Treat
customer logs as sensitive content, because tool output may include details
from customer-controlled files. Configure log retention and alerting at the
deployment layer.

Sentinel AI is optional and requires a supported plan, an enabled provider
configuration and organization consent. The worker sends minimized, redacted
context and records provider failures separately from static analysis.
Dependency lookup may contact OSV with package coordinates. Set the
`X-Sentinel-Dependencies: false` request header to disable it for a scan.
See the [Sentinel operations and processing policy](../SENTINEL_OPERATIONS.md).
