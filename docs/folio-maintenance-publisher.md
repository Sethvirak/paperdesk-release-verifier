# Folio maintenance publisher source review

This branch contains the reusable maintenance workflow, a caller and closed-approval guard, and a ZIP transfer argument builder. Its workflow accepts review mode only. The publishing job is disabled and has no OIDC permission, Azure login or provider command. The transfer builder verifies the ZIP hash before returning arguments. The review workflow never invokes the builder or transfers a file.

The review job accepts only the dedicated application caller on `main`, a manual dispatch on its first attempt, and this reusable workflow at an exact commit. It checks the existing handoff, phase and legacy approval files and refuses armed records. The normal caller and legacy deployment flags remain outside this change.

## Future activation boundary

- Finish the separately reviewed writer once the exact FIC binding, protected environment and durable one-time execution record are approved. Re-pin the resulting signed activation revision. Keep this source-review revision outside the Azure allowlist.
- A credential-free job validates the exact signed handoff and upload decision before scheduling a job that can request a writer token. The maintenance readback uses an independently scoped Azure reader. The writer binds the live active deployment, candidate and rollback ZIPs, signed digest, fresh writer evidence and one-use reservation to the exact upload. Keep future token claims and the expiration check tied to the correct workflow, run and caller.
- The protected transfer targets only the existing Folio App Service. Cleanup and restart are disabled. The protected workflow must reconcile a completed or uncertain transfer by observing the installed deployment and package before any retry. Startup and any rollback upload need separate authorization and evidence. [Maintenance handoff](folio-maintenance-handoff.md) · [Upload verifier](folio-maintenance-publish.md)

## Offline verification

Run `python3 -B -m unittest discover -s tests -p 'test_folio_maintenance_publisher.py' -v` from the verifier source. The tests use fictional caller context and verify transfer argument construction without executing an Azure command. The normal approval files remain closed.

## Folio-only owner signature review

The Folio owner adopted signed owner approvals for this release path. The read-only workflow mode review-owner-phase checks the upload or activation approval for the first attempt of its exact main-branch caller run. It keeps the original source review and the closed legacy approval records. The publisher job stays disabled during review.

The same-run artifact folio-maintenance-owner-approval holds handoff.json, phase.json, owner-approval.json, and owner-approval.json.sig. Keep the artifact private and short-lived. Use the existing [handoff](folio-maintenance-handoff.md) and [phase plan](folio-maintenance-publish.md) formats. The signature record has these exact fields.

| Fields | Values |
| --- | --- |
| schemaVersion, mode, phase | Integer 1, solo-owner, and either upload or activation |
| repositoryId, repositoryOwnerId | The immutable Folio caller and owner IDs |
| runId, workflowSha | The first maintenance run ID and pinned external workflow commit |
| handoffPlanSha256, phasePlanSha256 | The verifier's canonical plan digests, binding the target, deployment, candidate, rollback, and phase evidence |
| notBefore, expiresAt | The exact phase limits in whole UTC seconds within the approved handoff window |

The enrolled owner signs the exact JSON bytes with SSH Ed25519 and the namespace folio-maintenance-owner-v1-upload or folio-maintenance-owner-v1-activation. The verifier checks an enrolled public key from the pinned verifier source. Enroll or rotate only the owner's public key through reviewed repository changes. Keep the private key with the owner.

An approval review yields a signature receipt with publishAuthorized set to false. A future production executor must still verify independent package and deployment evidence, an ongoing writer hold, and a fresh rollback path. It must require the exact phase signature before requesting any writer token, then reserve the single upload through the approved immutable controller. The protected caller, enrollment of the owner signing key, other maintenance phase controls, and Azure writer activation have separate review and verification.

Run python -B -m unittest discover -s tests -p "test_folio_maintenance*.py" for the handoff, phase and publisher checks. The owner tests generate disposable keys and exercise real OpenSSH signatures, authorization scopes, replay refusal, and expiry without provider access.

## Review a previously verified candidate

The protected application caller can select the review-candidate mode for an already verified main-branch build. Pin the exact candidate commit, first source run, reviewed runtime archive SHA-256, and reviewed OneDeploy ZIP SHA-256 in the application caller. The review checks the candidate's ancestry from the exact caller commit, the successful pinned independent verifier, and the verified runtime and receipt from that source run. It reconstructs the ZIP with the existing archive converter and compares it to the reviewed ZIP digest. The artifact contains only a small review receipt with separate candidate, caller and reusable-workflow revisions.

This package review uses GitHub read permissions and keeps the publishing job disabled. The receipt has publishAuthorized set to false. Owner phase approval, migration, startup, rollback and the Azure one-use receipt continue to have their existing gates.

Use `review-archived-owner-phase` when a protected caller reviews an owner signature for an earlier application build. The signed approval includes the exact `callerSha` in addition to the existing run, workflow, phase and handoff bindings. The reusable workflow resolves the verified archive and verifier receipt from that build, then the owner phase verifier checks the signed plan against the source run, archive and reconstructed OneDeploy ZIP. The existing `review-owner-phase` still requires the application SHA to match the caller SHA. Both paths return `publishAuthorized: false`.

The private app caller submits both evidence bundles through `submit-owner-evidence`. Each dispatch uses the same `owner_evidence_target_run` and supplies `owner_evidence_bundle` as a map of the fixed filenames and their exact bytes, encoded in base64. The first submission contains the eight owner and receipt files and becomes `folio-owner-evidence-RUN_ID`. The second supplies those same files plus the four reservation files and becomes `folio-reservation-evidence-RUN_ID`. Intake verifies the run, build, owner signature and bound receipts. Both artifacts are private, expire after one day, and require only GitHub read access in the intake job.

With `use_submitted_evidence`, the waiting archived-owner review resolves a single unexpired artifact by its exact run-bound name. It rejects ambiguous artifacts and a failed or different producer, verifies the producer's protected first attempt and immutable workflow pin, downloads by exact artifact and producer IDs, and re-verifies the owner signature and reviewed package. The wait is limited to eight minutes. Future publication requires the separate Azure checks and cannot follow from successful evidence delivery alone.

## Protected transfer activation

The separate `folio-maintenance-transfer.yml` publisher is off by default. Its explicit `request_publish` flag calls the archived upload review at the same commit with read-only permissions. The successful review permits the observer preflight job in `paperdesk-folio-maintenance-preflight`. This job checks the published verifier pin, the live maintenance and writer holds, the verified forward package and the reviewed rollback ZIP. It publishes one private `folio-reservation-preflight` artifact on the target run containing `preflight.json` and `reservation-record.json`. Read those exact files before asking the owner to sign the reservation writer request. Deployment authority stays in the separate `paperdesk-folio-maintenance-publish` environment.

The observer login and the Azure publisher are separate identities. The transfer verifies both Azure execution receipts, the current maintenance hold and fresh writer evidence before it exchanges identity credentials for a publisher token. The Entra credential must trust the exact outer transfer workflow, while the inner review remains read-only. The transfer checks the immutable GitHub token claims, then rechecks the pinned Azure site and active deployment before sending one authenticated POST to the existing Folio Kudu host with cleanup and restart disabled. An uncertain response stops the run. Submission always requires an independent installation readback and separate startup approval. The activated source revision, protected environment and exact Entra federation still require production approval.

### Restricted App Service maintenance access

The protected transfer and archived signed upload preflight require an App Service maintenance gate. The environment sets the dedicated single-tenant Entra API URI in `FOLIO_MAINTENANCE_PROBE_AUDIENCE` and the two approved service principal object IDs in `FOLIO_MAINTENANCE_PROBE_PRINCIPALS` as a comma-separated pair. The pair consists of the GitHub Azure observer and the production reservation writer. The storage readback job keeps its separate storage-only access.

The App Service Authentication v2 policy requires authentication over HTTPS, returns HTTP 401 for unauthenticated requests, and admits exactly the two approved object IDs without path exclusions. The Entra API uses v2 access tokens and includes the `idtyp` optional access-token claim. The GitHub observer uses federated sign-in to obtain a bearer for that one API. The private writer gets an API token for its own managed identity using the audience captured in the signed digest of the upload preflight. The uploader still obtains its separate Azure publisher token for the existing SCM request. The site and SCM must retain separate settings.

Give the existing Azure observer an additional OIDC trust for `paperdesk-folio-maintenance-preflight` and the exact reviewed transfer workflow revision. Bind the existing publish environment to the same reviewed revision separately. Set the approved verifier pin, probe audience, probe principals, rollback asset ID and observer coordinates in the preflight environment. Keep the publisher identity and its trust scoped to the publish environment. The GitHub job publishes the read-only preflight before waiting on the reservation jobs. Verify the trust and App Service access before scheduling the production window.

After the preflight completes, the signed reservation writer approval binds the exact preflight SHA-256 and the exact record. The writer logs that preflight hash with the successful Azure request. Submit the reservation evidence back to the same run. Publication downloads the preflight by its exact artifact ID, compares the original and returned evidence bytes, and checks the writer hash against Azure logs before requesting the publishing token. Keep the existing receipt freshness limits. If provider timing prevents proof during the window, stop and reconcile the exact slot.

### Fresh writer evidence after reservation

The initial upload phase still binds its original `writer.json` and requires that receipt to be at most three minutes old at the authenticated preflight. The reservation writer still has to act within three minutes of that preflight. The publish job independently checks the original signed phase, preflight, exact reservation and both Azure executions before waiting for a separate fresh writer submission. This check grants no publication authority.

The review and preflight jobs prepare their candidate artifacts concurrently. The preflight job also prepares the rollback and OneDeploy ZIPs and signs in as the read-only observer before waiting for the owner evidence. Collect the first writer observation only when both `Await evidence from the pinned first-party submission run` and `Await signed owner evidence after package preparation` are running. The preflight still waits for the independent owner review to succeed, verifies the signed phase and exact prepared packages, and requires the original three-minute freshness window. The publisher requires matching owner-evidence and candidate artifact identities from both jobs.

When that check succeeds, observe the same writer hold again. Confirm the candidate schema contract and zero runtime sessions in the same active deployment, with the maintenance startup and background writer holds still in place. Save the existing writer receipt format as `writer-refresh.json`. Its observation must follow the independent reservation reader's observation. Create `writer-refresh-approval.json` with integer `schemaVersion` 1, `phase` equal to `transfer-writer-refresh`, the original repository and owner IDs, first target `runId`, exact `callerSha` and `workflowSha`, and the SHA-256 of the fresh receipt as `writerReceiptSha256`. Bind the exact bytes of the original owner approval, preflight, reservation record, create receipt, read receipt, and Azure execution record through `ownerApprovalSha256`, `preflightSha256`, `reservationRecordSha256`, `createdReceiptSha256`, `observedReceiptSha256`, and `azureExecutionsSha256`. The reviewed `scope` function in `scripts/folio_maintenance_writer_refresh.py` derives these fields from the run and private files.

Sign the exact approval bytes using the enrolled owner key and namespace `folio-maintenance-owner-v1-transfer-writer-refresh`. Submit only the three refresh files (the receipt, approval, and detached signature) through `submit-writer-refresh` for the original target run. This read-only intake verifies the signature without repeating the package download. The publish job independently verifies all original evidence and the new signature, checks the same writer hold and the three-minute age before exchanging the publisher token and again immediately before the one allowed POST. The original migration and phase windows remain in force. The existing reservation record and provider observations are never replaced.

Confirm that anonymous callers receive HTTP 401 on both Folio origins and approved actors get the expected maintenance responses. Verify App Service authentication settings from Azure, keep the baseline configuration for rollback, and restore it only under the separately signed traffic approval. Review and pin the changed verifier and reservation writer image before their use in a production window.
