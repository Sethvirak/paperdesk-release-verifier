# Folio upload and activation checks

Run these checks from the immutable, reviewed verifier revision and a site-scoped Azure reader session. They complement the [maintenance handoff preflight](folio-maintenance-handoff.md). All commands are read-only. The protected production publisher and live workflow caller stay separate.

## Prepare the two approvals

Keep plans and evidence in the private release handoff. Independently review how each receipt was produced. A digest binds the approved bytes, while the issuer and observations must be verified before approval. Each document has integer `schemaVersion` 1. Each phase plan also has `handoffPlanSha256`, `writerReceiptSha256`, `notBefore` and `expiresAt`. Its validity window must fit inside the maintenance handoff window.

| Plan | Additional fields |
| --- | --- |
| Upload | `writerHoldId` is the UUID of the independently observed writer hold. `installedManifestSha256` is the expected expanded payload inventory digest established from the approved candidate ZIP before upload. |
| Activation | `uploadPlanSha256` identifies the approved upload plan. `installedReceiptSha256` binds the independent installed payload receipt. `runtimeStartupSha256` is the SHA-256 of the approved normal App Service startup command in UTF-8, with no added newline. Capture the exact intended command from the previously reviewed runtime configuration. |

Generate phase digests with `python -B scripts/folio_maintenance_publish.py plan-digest upload UPLOAD.json` and `python -B scripts/folio_maintenance_publish.py plan-digest activation ACTIVATION.json`. A protected, separately reviewed signed revision can bind the respective digest in `.github/folio-maintenance-publish-approval.json`. Both entries start at null. Keep the existing handoff approval valid for both phases. Retain the reviewed upload digest when approving activation. Choose the windows and review procedure in advance so the team can refresh observations during the cutover.

## Check upload while the old deployment serves maintenance

```sh
python -B scripts/folio_maintenance_publish.py check-upload UPLOAD.json HANDOFF.json MIGRATION.json UPLOAD-WRITERS.json BASELINE.json ROLLBACK.json CANDIDATE.zip ROLLBACK.zip
```

The command checks both ZIPs, the committed migration, accepted rollback, old deployment ID and the maintenance responses from both origins. The writer receipt must show the expected schema, active writer hold and zero runtime sessions within the previous three minutes. Obtain evidence of a continuing writer hold that covers all application paths, workers and WebJobs. A momentary zero-session count alone is insufficient.

The production transfer verifies this receipt at the authenticated reservation preflight. After independently verifying the reservation it requires a second, separately signed receipt for the same hold, observed after the reader's confirmation and within the same three-minute limit at transfer. See [fresh writer evidence](folio-maintenance-publisher.md#fresh-writer-evidence-after-reservation) for the run-bound submission.

The returned transfer settings specify ZIP upload with clean and restart both disabled. Azure documents these as distinct controls. The separate publisher needs production authorization and must record the provider response and resulting deployment ID. After an ambiguous transfer, reconcile the provider deployment and the installed contents before considering any retry. [Azure App Service ZIP deployment options](https://learn.microsoft.com/en-us/azure/app-service/deploy-zip)

For an archived Folio build, the protected review workflow can use the owner-signed upload path by supplying `--owner-evidence` and `--verified-candidate` to `check-upload`, `reservation-intent`, or `check-reservation`. Resolve the candidate archive and original verification receipt from the independently verified first-party build in the same protected workflow before invoking this path. The owner path rechecks the exact phase and handoff, migration and rollback receipts, both packages, the live maintenance readback, and the fresh writer hold with the old file-based approvals closed. The command uses the independently scoped site reader and returns evidence without publication authority.

## Check production reservation evidence

`check-upload` also returns the production reservation path and the conditional-create headers. The path depends on the exact Folio site and current active deployment. Updating the ZIP, phase plan, or run does not create another slot on that deployment. A separately reviewed terminal-reservation recovery can authorize exactly one deterministic recovery slot for a committed original record and its original candidate and rollback ZIPs. The verifier pins the private caller proof by digest and independently checks the exact prior first-attempt GitHub workflow, successful review and preflight, failed reservation evidence wait, and skipped upload step. Any ambiguous or attempted upload, rerun, or changed proof refuses recovery. Both old and recovery reservations remain immutable. The normal conditional PUT, independent GET, fresh signed writer evidence, active deployment readback and one POST are required for the recovery slot. A second recovery slot cannot be derived from it.

In the protected first-attempt run, use `reservation-intent` with the same arguments as `check-upload` to produce canonical record bytes. Pass those exact bytes to the separate create-only controller after deployment and writer-hold checks. After a single HTTP 201, have the independently scoped reader perform a conditional GET using the returned ETag. Run `check-reservation` with the same upload inputs followed by the create observation JSON, readback observation JSON, and exact downloaded record file. Each observation contains `schemaVersion`, `path`, `principalId`, `requestId`, `etag`, `status`, and `observedAt`.

The protected workflow must authenticate the observation sources and confirm both principals and the approved container. Matching supplied files alone conveys no permission to upload. Both commands return review evidence and issue no storage write or OneDeploy request.

To authenticate the supplied observations, run `check-reservation` with `--provider-scope`, `--writer-execution`, and `--reader-execution` from the separately scoped Azure observer session. The provider scope is reviewed configuration supplied by the protected workflow, with `schemaVersion` 1 and distinct `writer` and `reader` entries containing each Azure `principalId` and digest-pinned `image`. The verifier resolves both execution names through Azure, verifies the private job, identity, successful production command and image for each, and matches the exact observations and record digest to independent Azure console logs. A missing, ambiguous or mismatching receipt fails. It then rechecks the maintenance state and writer freshness. This check still grants no publication authority.

The private reservation reader job has a `production-readback` command for an approved production record. Supply the exact canonical record, creation observation, and a time-limited owner signature in the `folio-maintenance-owner-v1-production-reservation-readback` namespace. The signed document includes `schemaVersion`, `phase`, `account`, `tenantId`, `writerPrincipalId`, `readerPrincipalId`, `recordSha256`, `notBefore`, and `expiresAt`. The command checks the private job identity and makes one conditional GET for the exact production path. It returns the read observation and exact byte digest. Its output grants no publication authority.

The separate create-only job uses `production-reserve`. Its owner scope uses the `folio-maintenance-owner-v1-production-reservation-write` namespace and also binds `preflightSha256` to the independently captured `check-upload` result. It checks the deployment, package and phase bindings, the eight-minute limit for that signed reservation preflight, and freshly authenticated maintenance markers at both Folio origins (the live checks and conditional PUT must fit within 90 seconds), and the managed writer identity. It attempts one conditional PUT for the exact record. A conflict, timeout, incomplete response or expired window requires reconciliation. Only a confirmed HTTP 201 with an ETag and Azure request ID produces a create observation for the separate reader. A confirmed creation response is retained even if it arrives after its deadline so the immutable record can be reconciled; an expired observation cannot authorize upload. The separately signed `production-inspect` operation allows a reader to perform one GET on the exact reviewed recovery slot. Only an authenticated 404 `BlobNotFound` confirms absence. Any existing record, ambiguous response or denied request prevents assuming the slot is unused. It grants no publication authority. Do not start this command as a canary against the real deployment slot.

## Check activation while the candidate is installed under maintenance

```sh
python -B scripts/folio_maintenance_publish.py check-activation ACTIVATION.json HANDOFF.json MIGRATION.json ACTIVATION-WRITERS.json UPLOAD.json INSTALLED.json
```

The installed receipt must come from a separate verification of the deployed payload. Use the same reviewed inventory rules on the verified ZIP and the actual deployment root, including path, file type, and content digest. Review unexpected files and any mode metadata the runtime needs. The upload response, a ZIP checksum on the runner, and the release marker alone cannot establish the installed inventory. Bind the receipt to the provider's completed upload and new deployment ID while Folio remains in maintenance.

| Receipt | Additional fields |
| --- | --- |
| Writer hold | `writerHoldId`, `handoffPlanSha256`, `deploymentId`, `schemaContractSha256`, `observedAt`, `pausedSince`, `runtimeSessions`, `state`. Use UTC timestamps with whole seconds, integer zero sessions, and state `writers-fenced`. Capture fresh evidence for each phase using the same hold. The activation observation must follow the installed observation and the start of the activation window. |
| Installed payload | `uploadPlanSha256`, `previousDeploymentId`, `deploymentId`, `candidateSha`, `candidateZipSha256`, `installedManifestSha256`, `observedAt`, `state`. Use state `installed-under-maintenance` and an observation within the upload window. |

The check observes maintenance and the new active Azure deployment on both sides of the public probes. An absent deployment ID, incomplete inventory, stale writer evidence, or a change to the loaded approval record stops the handoff. Before each production action, the authorized operator must also confirm that the protected approval is still current, recheck the deployment and writer hold, and execute the approved action once. Keep the backup feature disabled during activation and control admission of production traffic outside the app so candidate health can be checked first. Account for background writers when authorizing startup.

## Verify startup before reopening traffic

```sh
python -B scripts/folio_maintenance_publish.py verify-start ACTIVATION.json HANDOFF.json MIGRATION.json ACTIVATION-WRITERS.json UPLOAD.json INSTALLED.json
```

This command verifies the approved startup command, the same deployment ID and the candidate release marker and readiness on both known origins. It reports those observations. The production operator must still verify the traffic and writer controls and the backup setting before reopening access. On failure, retain maintenance protection and follow the independently accepted database and application rollback procedure.
