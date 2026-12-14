# Folio OneDeploy release approval

The protected verifier branch is the approval record for this route. Its two GitHub reviews, required CI check, and signed merge apply to the exact controller revision that the app caller pins. The private GitHub environment can keep its main-only branch policy. The public verifier records a plan digest and a UTC validity window. The reviewed plan, runtime archive, and verification receipt stay in the private repository or its protected handoff.

## Prepare the private plan

Run **Review** for the selected package. Use its verified archive digest and source run attempt in the plan. Confirm the active deployment ID in the Folio App Service and check that the selected build can run with the current PostgreSQL schema and Google Drive connection. Include the following fields in the private JSON plan.

| Fields | Values |
| --- | --- |
| `schemaVersion`, `repositoryId`, `repositoryOwnerId` | The Folio controller's fixed schema version and immutable caller IDs |
| `resourceGroup`, `appService`, `subscriptionSha256` | The exact target scope defined by the controller |
| `operation` | `deploy` or `rollback` |
| `candidateSha`, `sourceRunId`, `sourceRunAttempt`, `archiveSha256` | The verified package and build coordinates. Run ID and attempt are decimal strings. |
| `expectedLiveSha`, `expectedDeploymentId` | The observed live release and exact active deployment ID |
| `schemaCompatible` | JSON boolean `true` after verifying compatibility |
| `notBefore`, `expiresAt` | The approved window in UTC with seconds, using `YYYY-MM-DDTHH:MM:SSZ` |

Generate the digest with `python3 -B scripts/folio_single_onedeploy.py approval-digest PRIVATE_PLAN.json`. Have the reviewers compare the private plan and its digest. Put the digest and the same validity window in the `approval` entry of `.github/folio-one-deploy-approval.json`, using keys `planSha256`, `notBefore`, and `expiresAt`.

## Review and release hold

Deploy and rollback require a separately reviewed activation. The Azure federated credential must match the exact signed reusable workflow revision, caller repository and owner IDs, and Folio environment subject. The app workflow pins that approved revision. The approval record starts empty, which blocks scheduling the publish job.

The preparation job compares the selected operation, verified archive, source run, runtime baseline, and target to the signed digest before scheduling publish. It has no permission to request an Azure identity token. The publish job checks the approval again before OIDC and immediately before the publish command. GitHub reruns of write operations are refused, and the active deployment ID must match before publishing. If an attempt fails without changing the active deployment ID, the approval can still match a new dispatch until it expires. Reconcile the deployment and retire that approval before retrying.

The production job uploads the app package with target-directory cleaning disabled. App Service still manages the files that belong to a deployment, so confirm that Folio data and backups live outside the deployment root before approving the release. PostgreSQL and Drive settings remain in place, and production DNS stays DNS-only.

A PostgreSQL cutover can keep the app in maintenance while the database contract changes. The [read-only maintenance handoff](folio-maintenance-handoff.md) prepares evidence for a separate cutover approval.
