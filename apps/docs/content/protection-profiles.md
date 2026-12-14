# Protection profiles

A protection profile is a reusable set of release preferences. Choose the level
that matches the value and compatibility requirements of the project you are
shipping.

- **Standard** — a practical baseline for routine releases.
- **Strong** — broader coverage for commercial plugins and applications.
- **Maximum** — the highest available coverage for sensitive releases.
- **Custom** — organization-managed settings for specialized requirements.

Your plan determines which profile capabilities are available. The build page
shows what was requested, what was applied and whether any item was skipped.

## Choosing a profile

Start with **Strong** for a commercial release. Use **Standard** when maximum
compatibility and build speed matter most. Choose **Maximum** for high-value
code after testing it in your normal deployment environment.

Profiles are saved per project, so your team can use the same approved settings
across releases.

## Control-flow suite

When **Control-flow transformation** is enabled, Bastion applies a deterministic,
verifier-gated suite to eligible methods: exception-range trampolines, masked
equality conditions, opaque exception edges, masked switch keys and the existing
constant/data-flow substitutions. Each changed class is verified before it is
committed; a failed class is restored unchanged and reported as rolled back.

**Flow exception return** is a separate experimental option. It routes normal
returns through narrow synthetic exception handlers and is disabled by default
because it adds runtime overhead. Enable it only after workload and compatibility
testing.

## Polymorphic string protection

String literals are replaced by `invokedynamic` sites. Each site gets a fresh
128-bit salt, 96-bit nonce, random key-schedule selector and AES-GCM
authenticated ciphertext. The key is derived separately for that site from
per-build material. Two uses of the same plaintext therefore have different
encrypted payloads. Modified ciphertext or missing key material fails closed.
The existing key-seal pass can bind the material to the shipped classes.

This raises the cost of **static** string extraction, but it cannot make a
secret safe inside an untrusted client: code running the application can still
observe a decrypted value. Keep real private keys and long-lived credentials
server-side.

## Native driver hardening

On Bastion MAX, **Native driver hardening** compiles eligible JVM methods into a
different JNI library for each build. The selected method calls the native
implementation on the build worker's operating system and CPU architecture.
The original Java body remains available when the artifact runs on a different
platform. On the built platform, a missing, modified or unloadable library
stops execution of that protected method.
Enable `nativeAot.nativeOnly` to remove the Java body entirely; this is stronger
against bytecode inspection, but the protected methods will then run **only** on
the OS and CPU architecture of the build worker and will fail closed elsewhere.

The pass accepts static methods with one to four `int` arguments and an `int`
result, containing only straight-line, side-effect-free integer operations.
Methods with calls, branches, exception handlers, object access or unsupported
bytecode are skipped. With no selectors, it considers private static methods;
administrators can set exact selectors such as `com/example/Secret#mix(II)I`.
Changed classes pass bytecode verification before they are committed. The build
report records how many methods were lifted, the native target and the library
size. The driver is currently for JVM JARs and Minecraft plugins, not Android
APK/AAB artifacts.

Build workers need a JDK with JNI headers and a C compiler. The production Linux
worker image includes them. The generated JAR contains a library for that
worker's target; other operating systems and architectures use the Java path.

## Compatibility

Bastion preserves compatibility-sensitive application behavior where possible.
Review build warnings and validation results before distribution. For Minecraft
plugins, server validation can be enabled as a release gate or explicitly
skipped when you intend to test the artifact yourself.

If a build reports a compatibility warning, use the recommendation shown in the
dashboard or contact your organization administrator. Avoid publishing private
mapping files or detailed build diagnostics.
