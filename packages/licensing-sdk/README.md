# Bastion Android Licensing SDK

Lightweight Kotlin SDK for verifying Bastion licenses on-device.

- **No server secret ships in the app.** Only the per-project Ed25519 *public*
  verification key is embedded. The server holds the private signing key.
- **Offline-first.** A signed license token is verified locally; no network call
  is required on every launch.
- **Optional online activation** binds a device and refreshes entitlements.

## Install (Gradle)

```kotlin
dependencies {
    implementation("dev.bastion:licensing-sdk:0.1.0")
}
```

## Usage

```kotlin
val lm = LicenseManager.initialize(
    context = applicationContext,
    config = LicenseConfig(
        projectId = "your-project-id",
        product = "com.acme.wallet",
        // Base64URL raw Ed25519 public key from the dashboard / JWKS endpoint.
        publicKeys = mapOf("<kid>" to "<publicKeyRaw>"),
        apiBaseUrl = "https://api.your-bastion.example",
    ),
)

when (val r = lm.activate("XXXXX-XXXXX-...")) {
    is LicenseResult.Valid   -> unlockFeatures(r.claims.features)
    is LicenseResult.Expired -> promptRenewal()
    is LicenseResult.Invalid -> restrictAccess(r.reason)
}
```

See `docs/` in the main repository for the full integration guide.
