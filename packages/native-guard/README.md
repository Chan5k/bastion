# Bastion Native Guard (optional)

Optional native-assisted protection (Phase 14). A small C library performs the
APK signing-certificate check and a gating computation, so a single Java/DEX
patch cannot bypass the verification.

## Build (Android NDK)

Add to your app's `build.gradle`:

```kotlin
android {
  externalNativeBuild { cmake { path = file("src/main/cpp/CMakeLists.txt") } }
  ndkVersion = "26.1.10909125"
}
```

The NDK compiles `bastion_guard.c` into `libbastionguard.so` for each ABI.

## Use

```kotlin
val expected = setOf("<sha256-hex-of-your-signing-cert>")
if (!NativeGuard.certificateMatches(context, expected)) restrictFeatures()
val entitlement = NativeGuard.gate(rawEntitlement, ok = licenseValid && signatureOk)
```

Honest limits: native code raises tampering cost but is not unbreakable on a
device the attacker controls. Never embed a private key here.
