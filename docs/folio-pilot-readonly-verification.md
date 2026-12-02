# Folio pilot read-only Azure verification

The reusable workflow verifies the exact Folio pilot App Service, then reads the public readiness and runtime release endpoints. It uses a separate Azure site reader and emits a run-scoped receipt only after all three reads pass. The existing deployment controller and its legacy target remain separate from this check.

## Protected setup

1. Independently review and publish the reusable workflow on a signed, protected verifier commit. Record its full commit SHA.
2. In the public verifier repository, use the main-only protected environment `paperdesk-folio-pilot-readonly` with independent approval and administrator bypass disabled. Use a dedicated Azure workload principal with a role at only the exact pilot site resource scope. Its required Azure permission is `Microsoft.Web/sites/read`. Verify its effective assignments, including inherited roles, before use. Set the three `FOLIO_PILOT_*` configuration variables at that environment scope only. These values are Azure identifiers. No client secret or token is configured. The caller passes only the expected live SHA. The verifier checks the exact pilot subscription against its pinned digest before requesting OIDC. Use a new site reader identity for this check.
3. Bind Entra federation to the exact issuer, audience, immutable environment subject `repo:Sethvirak@202535166/paperdesk-release-verifier@1333353701:environment:paperdesk-folio-pilot-readonly`, repository ID `1333353701`, owner ID `202535166`, and `job_workflow_ref` at the separately reviewed SHA. Have the identity owner read the binding back before dispatch. The standard GitHub subject by itself is insufficient. Follow the official [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) and [Entra flexible federation guidance](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials).
4. In a separate reviewed change, add the caller at `.github/workflows/folio-pilot-readonly-canary.yml` in the verifier repository. Use a manual dispatch on `main` and pin the reusable workflow by the independently reviewed full SHA. Scope `id-token: write` to the reusable call job. The first run uses the exact live SHA confirmed during the Azure preflight.

The verifier caller job uses this shape after the reusable verifier SHA is published.

```yaml
jobs:
  verify-folio-pilot:
    permissions:
      contents: read
      id-token: write
    uses: Sethvirak/paperdesk-release-verifier/.github/workflows/azure-folio-pilot-readonly.yml@REVIEWED_FULL_SHA
    with:
      expected_live_release: OPERATOR_VERIFIED_LIVE_SHA
```

The reusable job binds the protected environment and reads its environment-scoped `vars` values after the job starts. Its preflight matches the caller identity and signed-token claims before the separate Azure login. Entra validates the token and its federated credential. Confirm a wrong-workflow cloud identity cannot authenticate, without handing that test any existing production credential. After the valid readback, retain the exact GitHub run, attempt, verifier SHA and artifact digest. The receipt establishes the read-only identity path and site identity. Candidate promotion still requires its separate recovery, artifact, registry, watchdog and rollback evidence.
