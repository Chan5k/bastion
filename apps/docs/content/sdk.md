# SDK

The Bastion SDK connects your Minecraft plugin, JVM application or Android app
to the licenses managed for its project.

## Integration

1. Open the project in the Bastion dashboard.
2. Create or select the license policy for the release.
3. Obtain the platform-specific package and project configuration through your
   organization's approved release channel.
4. Add the package to your application using its included setup instructions.
5. Handle the documented outcomes: valid, expired, unavailable or invalid.
6. Test each outcome in a non-production environment before release.

Keep project configuration with the release it belongs to. Do not publish
private mapping files, administrative API keys, support bundles or internal
build diagnostics.

## Runtime behavior

Your application decides which customer-facing action to take for each license
outcome. Prefer clear, recoverable behavior: explain renewal requirements,
preserve customer data and avoid destructive responses.

For exact integration signatures and version-specific examples, use the private
SDK reference supplied by your organization administrator. This public guide
intentionally does not document internal validation behavior.
