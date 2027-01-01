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

With `use_submitted_evidence`, the waiting archived-owner review resolves a single unexpired artifact by its exact run-bound name. It rejects ambiguous artifacts and a failed or different producer, verifies the producer's protected first attempt and immutable workflow pin, downloads by exact artifact and producer IDs, and re-verifies the owner signature and reviewed package. The owner and refreshed writer waits are limited to eight minutes. The separate reservation submission wait is limited to eleven minutes to accommodate private Azure execution and receipt delivery. During reservation verification, a missing Azure console log may be queried again within a shared three-minute bound. Duplicate, mismatching or ambiguous logs still fail immediately. The final transfer retains the existing migration and fresh writer time limits. Future publication requires the separate Azure checks and cannot follow from successful evidence delivery alone.

## Protected transfer activation

The separate `folio-maintenance-transfer.yml` publisher is off by default. Its explicit `request_publish` flag calls the archived upload review at the same commit with read-only permissions. The successful review permits the observer preflight job in `paperdesk-folio-maintenance-preflight`. This job checks the published verifier pin, the live maintenance and writer holds, the verified forward package and the reviewed rollback ZIP. It publishes one private `folio-reservation-preflight` artifact on the target run containing `preflight.json` and `reservation-record.json`. Read those exact files before asking the owner to sign the reservation writer request. Deployment authority stays in the separate `paperdesk-folio-maintenance-publish` environment.

The observer login and the Azure publisher are separate identities. The transfer verifies both Azure execution receipts, the current maintenance hold and fresh writer evidence before it exchanges identity credentials for a publisher token. The Entra credential must trust the exact outer transfer workflow, while the inner review remains read-only. The transfer checks the immutable GitHub token claims, then rechecks the pinned Azure site and active deployment before sending one authenticated POST to the existing Folio Kudu host with cleanup and restart disabled. An uncertain response stops the run. Submission always requires an independent installation readback and separate startup approval. The activated source revision, protected environment and exact Entra federation still require production approval.

### Before reservation and after the single POST

1. Review `folio-package-delta/package-delta.json` in the preflight run. It compares both digest-bound archives, identifies previous-only paths and their expected old file hashes, and reports additions and changes. A path in the forecast may already have been removed. Review file/directory conflicts before reserving a transfer.
2. Sign the existing reservation and fresh writer receipts as usual. The publisher requests [asynchronous OneDeploy](https://github.com/projectkudu/kudu/blob/master/Kudu.Services/Deployment/PushDeploymentController.cs) with cleanup and restart disabled. It writes the submission intent before sending one ZIP. The final freshness check still runs immediately before the POST. Never retry a transfer on the same reservation.
3. Watch the job log for `trackingId` and `deploymentId`. The optional SCM tracking header and the actual deployment record have different meanings. The observer compares the site's complete deployment list with the baseline every 20 seconds for up to 35 minutes. It pins one new, recent, non-temporary OneDeploy record and refuses concurrent or replaced IDs. It ignores response URLs. A failed status during an SCM recycle may change while a copy finishes. The monitor continues read-only observation. It requires active, complete status 4 in Azure and confirmation from the exact Kudu deployment endpoint.
4. Review the one-day `folio-transfer-observation` artifact. `transfer.json` records the reservation digest, release, IDs, HTTP result and latest observation. A lost acknowledgement remains a failed run even when the provider later reports success. For any inconclusive result, maintain the hold and reconcile Azure and installed bytes. If the runner was interrupted before artifact upload, start with the job log. Never infer that no upload occurred from a missing receipt.
5. The publisher compares the live release marker and runtime manifest with the candidate. It reads directory listings at the site root, parents of obsolete entries, and the compressed-assets folder when present. `affected-directories.json` separates previous-only names, unlisted compressed assets and hashed unknown paths. It never fetches unknown file contents. A missing expected entry stops the check. The independent observer rechecks the deployment, maintenance and access holds.

**Do not activate from these reports.** They cannot establish the full installed inventory or authorize removal. Verify every installed path, type, digest and required executable permission independently. Investigate extras even if the targeted scan was clear. Preserve any approved obsolete files outside the live root under a separate decision and repeat the full inventory. The longer job timeout only allows observation. It grants no additional time to submit or activate. Use fresh approvals for startup and traffic.

For rollout, review and pin the merged verifier revision in the caller and its protected publisher settings, reconcile the exact Azure federated trust, and confirm the site-scoped publisher can read the specified status and VFS endpoints. Rehearse against a separately approved target before production use. Never grant broad access as a fallback.

### Restricted App Service maintenance access

The protected transfer and archived signed upload preflight require an App Service maintenance gate. The environment sets the dedicated single-tenant Entra API URI in `FOLIO_MAINTENANCE_PROBE_AUDIENCE` and the two approved service principal object IDs in `FOLIO_MAINTENANCE_PROBE_PRINCIPALS` as a comma-separated pair. The pair consists of the GitHub Azure observer and the production reservation writer. The storage readback job keeps its separate storage-only access.

The App Service Authentication v2 policy requires authentication over HTTPS, returns HTTP 401 for unauthenticated requests, and admits exactly the two approved object IDs without path exclusions. The Entra API uses v2 access tokens and includes the `idtyp` optional access-token claim. The GitHub observer uses federated sign-in to obtain a bearer for that one API. The private writer gets an API token for its own managed identity using the audience captured in the signed digest of the upload preflight. The uploader still obtains its separate Azure publisher token for the existing SCM request. The site and SCM must retain separate settings.

Give the existing Azure observer an additional OIDC trust for `paperdesk-folio-maintenance-preflight` and the exact reviewed transfer workflow revision. Bind the existing publish environment to the same reviewed revision separately. Set the approved verifier pin, probe audience, probe principals, rollback asset ID and observer coordinates in the preflight environment. Keep the publisher identity and its trust scoped to the publish environment. The GitHub job publishes the read-only preflight before waiting on the reservation jobs. Verify the trust and App Service access before scheduling the production window.

After the preflight completes, the signed reservation writer approval binds the exact preflight SHA-256 and the exact record. The writer logs that preflight hash with the successful Azure request. Submit the reservation evidence back to the same run. Publication downloads the preflight by its exact artifact ID, compares the original and returned evidence bytes, and checks the writer hash against Azure logs before requesting the publishing token. Keep the existing receipt freshness limits. If provider timing prevents proof during the window, stop and reconcile the exact slot.

### Fresh writer evidence after reservation

The initial upload phase still binds its original `writer.json` and requires that receipt to be at most three minutes old at the authenticated preflight. The signed reservation preflight has an eight-minute lifetime to accommodate human signing and Azure job startup. The writer must independently check both maintenance endpoints and issue the conditional create within a 90-second live-hold window immediately before the storage request. The initial database writer receipt at preflight and the final writer receipt at actual ZIP transfer retain their three-minute limit. The publish job independently checks the original signed phase, preflight, exact reservation and both Azure executions before waiting for a separate fresh writer submission. This check grants no publication authority.

The review and preflight jobs prepare their candidate artifacts concurrently. The preflight job also prepares the rollback and OneDeploy ZIPs and signs in as the read-only observer before waiting for the owner evidence. Collect the first writer observation only when both `Await evidence from the pinned first-party submission run` and `Await signed owner evidence after package preparation` are running. The preflight still waits for the independent owner review to succeed, verifies the signed phase and exact prepared packages, and requires the original three-minute freshness window. The publisher requires matching owner-evidence and candidate artifact identities from both jobs.

When that check succeeds, observe the same writer hold again. Confirm the candidate schema contract and zero runtime sessions in the same active deployment, with the maintenance startup and background writer holds still in place. Save the existing writer receipt format as `writer-refresh.json`. Its observation must follow the independent reservation reader's observation. Create `writer-refresh-approval.json` with integer `schemaVersion` 1, `phase` equal to `transfer-writer-refresh`, the original repository and owner IDs, first target `runId`, exact `callerSha` and `workflowSha`, and the SHA-256 of the fresh receipt as `writerReceiptSha256`. Bind the exact bytes of the original owner approval, preflight, reservation record, create receipt, read receipt, and Azure execution record through `ownerApprovalSha256`, `preflightSha256`, `reservationRecordSha256`, `createdReceiptSha256`, `observedReceiptSha256`, and `azureExecutionsSha256`. The reviewed `scope` function in `scripts/folio_maintenance_writer_refresh.py` derives these fields from the run and private files.

Sign the exact approval bytes using the enrolled owner key and namespace `folio-maintenance-owner-v1-transfer-writer-refresh`. Submit only the three refresh files (the receipt, approval, and detached signature) through `submit-writer-refresh` for the original target run. This read-only intake verifies the signature without repeating the package download. The publish job independently verifies all original evidence and the new signature, checks the same writer hold and the three-minute age before exchanging the publisher token and again immediately before the one allowed POST. The original migration and phase windows remain in force. The existing reservation record and provider observations are never replaced.

Confirm that anonymous callers receive HTTP 401 on both Folio origins and approved actors get the expected maintenance responses. Verify App Service authentication settings from Azure, keep the baseline configuration for rollback, and restore it only under the separately signed traffic approval. Review and pin the changed verifier and reservation writer image before their use in a production window.

### Signed uploads with no database transition

An explicit `schemaMode` of `unchanged` selects a separate, signed maintenance handoff. Omit this field for normal migrations. The legacy approval route rejects this mode. Only an independently verified first-attempt build with an identical schema digest on both sides is eligible. Review non-server dependencies, configuration and storage compatibility separately.

The existing migration evidence slot carries a read-only witness for this mode. Bind the existing applied ledger plan digest, both release identities, the active deployment and the rollback package. Use state `verified-unchanged` and `verifiedAt` in place of a commit timestamp. Require `readOnly` and `probeConnectionClosed` to be true. Two ordered observations during the writer hold must each show zero other client and runtime sessions. Use UTC seconds. No database write or migration is implied. The original freshness, signature, reservation, startup and independent inventory requirements still apply.

The signed preflight compares actual server, SQL and migration file contents from both digest-bound packages. Only the release marker and generated manifest metadata are excluded from the server comparison. Changed, added or removed backend files require separate review. Never reuse an earlier observation or claim a migration was committed for an unchanged schema.

### Independent review of server changes with an unchanged schema

Leave FOLIO_REVIEWED_BACKEND_SHA256 unset for the ordinary identical-backend check.
A release with changed server JavaScript requires a separate private review before maintenance.
Run backend_review over the independently verified forward and rollback ZIPs. Review each
before and after hash against the actual source, including database calls, storage paths,
permissions and rollback compatibility. The report is private and grants no permission.

Only additions and edits of direct server or route JavaScript modules are eligible. Removals,
database modules, SQL, migration files and other server assets fail closed. Both application
versions must pass the same schema contract. The review binds the exact ordered delta, two
commits, both complete ZIPs, first-attempt source run and schema digest. Any changed bytes
require a new review. Do not approve a report using the output of its own capture job.

After independent approval, the protected preflight and publish environment administrators
must each set FOLIO_REVIEWED_BACKEND_SHA256 to the approved review_digest. Never define
this variable at repository or organization scope. Verify the two environment settings
independently before scheduling. Both jobs recompute the digest after checking signed owner
evidence and package bytes. The publish job also compares the preflight receipt. Missing,
stale and conflicting approvals cannot authorize changed files. Clear both settings after
the window. All existing ledger, observation, signature, reservation and installation checks
remain required. Never put private evidence or release coordinates in this repository.
