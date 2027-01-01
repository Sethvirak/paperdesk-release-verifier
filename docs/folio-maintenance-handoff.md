# Folio maintenance handoff preflight

A PostgreSQL cutover needs the old runtime and writers held in maintenance while the database changes. In that state the normal readiness and release-marker endpoints return HTTP 503. The read-only handoff verifier checks positive maintenance signals, the exact active deployment, approved packages and evidence of the committed migration. The existing OneDeploy publisher retains its original readiness checks.

## Private approval inputs

Use the [OneDeploy release plan](folio-one-deploy-release-approval.md) for the independently verified forward package, with schema compatibility referring to the expected post-migration database. Store the complete plan and receipts in the private release handoff. Review the authentic receipts and the exact ZIPs before approving the digest. A checksum binds the reviewed bytes and does not establish the issuer or the truth of the underlying observations.

Create the private handoff plan with these exact fields.

| Field | Meaning |
| --- | --- |
| schemaVersion | Integer 1 |
| releasePlan | Exact forward OneDeploy release plan with a window of at most one hour |
| preparedZipSha256, rollbackZipSha256 | The prepared candidate ZIP and independently accepted previous release ZIP |
| migrationPlanSha256 | The exact reviewed PostgreSQL forward and rollback migration pair |
| beforeSchemaContractSha256, afterSchemaContractSha256 | Expected database contracts on either side of the migration |
| baselineReceiptSha256, migrationReceiptSha256, rollbackReceiptSha256 | SHA-256 of each private receipt file's exact bytes |

Each receipt uses integer schemaVersion 1. Supply the following additional fields and derive them from the independently reviewed evidence.

| Receipt | Exact additional fields |
| --- | --- |
| Ready baseline | releaseSha, deploymentId, readyAt, readyOrigins. The origin list contains the default App Service hostname followed by the Folio public hostname. Confirm both origins served the old release while it was ready. |
| Committed migration | baselineReleaseSha, candidateSha, deploymentId, planSha256, beforeSchemaContractSha256, afterSchemaContractSha256, writersPausedSince, committedAt, runtimeSessions, state. Require runtimeSessions equal to integer 0 and state equal to committed. |
| Rollback acceptance | releaseSha, deploymentId, zipSha256, schemaContractSha256, acceptedAt, status. Require status equal to accepted and bind it to the verified previous release and database rollback. |

The baseline observation precedes the writer pause and committed migration. Rollback acceptance precedes the writer pause. All dates are UTC, with seconds and no fractional part. The committed migration observation expires after 20 minutes. Keep writers paused and obtain new independent evidence if the window expires. A separately reviewed production control still needs to enforce the writer hold across upload and activation.

Calculate the digest without making any provider request.

    python -B scripts/folio_maintenance_handoff.py plan-digest PRIVATE-HANDOFF.json

A separately reviewed and signed protected revision can record that digest as approval.planSha256 in .github/folio-maintenance-handoff-approval.json. The initial record has approval set to null, so checks stop before Azure readback. Keep the private plan, receipts, credential material and release ZIPs out of this source repository.

## Observe the handoff

The check command uses an already authenticated, site-scoped read-only Azure principal. The environment uses FOLIO_PILOT_READER_CLIENT_ID, FOLIO_PILOT_AZURE_TENANT_ID and FOLIO_PILOT_AZURE_SUBSCRIPTION_ID. Configure its access separately and use only the required site, deployment and web configuration reads. The command checks the identity and target using the existing Folio Azure reader. It performs no login or token exchange.

    python -B scripts/folio_maintenance_handoff.py check PRIVATE-HANDOFF.json BASELINE.json MIGRATION.json ROLLBACK.json CANDIDATE.zip ROLLBACK.zip

The verifier checks the approval, evidence and ZIP hashes before Azure readback. It checks the active deployment and exact App Service startup command on both sides of the HTTP probes. Both known origins must return a no-store 200 maintenance liveness response and a matching, no-store 503 maintenance response for readiness and the release marker. Redirects, generic failures, stale evidence, an approval change or a deployment change stop the handoff.

Use MAINTENANCE_READBACK_VERIFIED as an observation receipt for an independently reviewed production control. Transfer, configuration changes, activation and the recovery execution each require their existing protected authorization. Azure exposes the startup command in the web configuration read. [Azure App Service Get Configuration](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/get-configuration?view=rest-appservice-2024-11-01)

The [upload and activation checks](folio-maintenance-publish.md) define the separate phase approvals and the evidence required to observe the new deployment.
