# CI/CD

The included composite action runs `bastion protect`, downloads the protected
files, and publishes them as a workflow artifact. Store the project-scoped API
key in the repository secret `BASTION_API_KEY`.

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

The `project` input is optional when the key can access exactly one project.
You can also pass `profile` to override the project's default protection
profile, and `artifact-name` to rename the uploaded workflow artifact.

The action fails when the remote build fails or is cancelled, or when its
security score is below `fail-on-score`. A successfully built artifact is still
uploaded when only the score gate fails, so it can be inspected without being
released.
