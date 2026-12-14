# Bastion Sentinel scanning guide

Sentinel is a conservative Java security analysis beta. Its independent workspace uses your existing Bastion account and organization membership. Protect projects, licenses, subscriptions and credits remain separate.

## Start a scan

1. Choose Sentinel during login/registration, or use the authenticated product switcher.
2. Create a Sentinel project.
3. Upload a Java source ZIP, compiled JAR, or Bukkit/Spigot/Paper plugin JAR.
4. Select dependency lookup and, if authorized and configured, hosted AI investigation.
5. Follow the persisted scan stages and review findings, evidence and analysis limitations.

Sentinel must be enabled and its worker configured by the deployment operator. A disabled deployment reports that status explicitly. No uploads or scan work are authorized merely by choosing a workspace.

## Inputs and analysis

Source ZIPs use Java syntax-tree parsing. JARs use read-only ASM bytecode analysis, including method descriptors, instructions, invocations, class structure and conservative dataflow. Standard, executable, Spring Boot and bounded nested JARs are recognized. Minecraft reports include root plugin descriptors, declared commands/permissions, main class, API/version, coverage and command-handler evidence.

Uploaded applications are not executed. Static scanning does not run Gradle, annotation processors, plugin entrypoints or class initializers. Archive validation limits sizes, inflation ratios, entry counts and nesting, rejects unsafe paths/symlinks/encrypted members and verifies checksums.

Supported rule families include input reaching SQL, process, filesystem, network, XML, deserialization and dynamic-loading operations; weak crypto observations; credential patterns; TLS identity bypasses; temporary-file review; and privileged command handlers without observed local permission checks. This is not exhaustive analysis or a proof of security.

## Reading findings

Severity, confidence, verification and finding status are separate. An observed algorithm or dangerous operation is not a confirmed exploit. Dataflow-supported candidates require recorded input provenance and still need review of sanitization, authorization and preconditions. A missing plugin.yml permission alone is not a finding.

Use severity, CWE, status, confidence, detection source, class, method and dependency filters. Evidence references a source line or original bytecode instruction location. String constant contents are withheld from bytecode views. Source call summaries are syntax-tree reconstructions; no decompiled pseudocode is generated. JSON and SARIF exports contain the same persisted evidence and current finding status.

## Dependency intelligence

Embedded Maven properties and literal POM coordinates identify versions when evidence permits. Optional OSV requests send coordinates/versions, not source code. A known advisory identifies an affected component; application reachability is reported separately and may remain unknown. Metadata-free/shaded libraries can be missed. Lookup failures and missing coordinates reduce coverage and never imply safety.

## Optional Gemini investigations

AI is disabled by default. The operator must configure an approved paid hosted Gemini arrangement and a supported model; your organization must grant explicit consent and have an AI-capable entitlement. Only bounded, redacted candidate/evidence/method context is selected. The provider receives no command-execution tools or internal-network access.

Local development may enable a restricted public/test-code mode. When this mode is displayed, do not submit confidential, personal or customer data. Authorize processing in Sentinel billing, then explicitly confirm the public/test classification for each AI scan. This exception is forbidden in production and does not establish a paid processing arrangement. Provider data-use and regional terms still apply.

Responses must pass schema and exact finding/file/method/evidence checks. AI explanations are separate and cannot independently confirm a vulnerability. Shared persistent request/token/concurrency budgets and organization usage limits apply. Quota exhaustion or provider failure leaves deterministic findings available and marks AI processing pending or unavailable.

## Plans, access and retention

Sentinel Developer, Professional and Enterprise have independently configured project, scan, artifact-size and AI limits. No final price is hardcoded. Checkout is offered only when the deployment's provider and price IDs are configured. Protect credits are never converted into scan credits.

Organization roles govern operations. API keys require explicit Sentinel scopes; existing Protect keys do not acquire them automatically. Uploaded artifacts use authenticated encryption tied to the organization and scan. Retention is configurable by the operator. Scan deletion cancels work and schedules removal of inputs, derived reports, findings and evidence; minimal usage/audit history remains. Copies already transmitted to a provider or exported by a user cannot be recalled by local deletion.

## Limitations

Analysis is primarily intraprocedural. Reflection, dynamic loading, framework dispatch, incomplete type/dependency resolution, implicit flows, obfuscation, branches and aliases can cause misses or false positives. XML/YAML and delegated permission checks require contextual review. TLS and credential rules cover specific authentication weaknesses; they do not prove application-wide authentication or authorization.

Malformed, encrypted or unsupported files can fail or yield partial coverage. Resource limits can cap nested inputs, methods and displayed instructions. Zero findings is not evidence that an application is secure. Benchmark samples are reproducible development evidence, not product-wide detection-rate guarantees or certification claims.
