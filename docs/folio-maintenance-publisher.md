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

The private app caller can stage owner evidence with the reusable `submit-owner-evidence` mode. A separate manual dispatch supplies `owner_evidence_target_run` and `owner_evidence_bundle` in its event. The bundle is base64 JSON mapping the eight fixed evidence filenames to their exact base64 bytes. The intake resolves the target and candidate through GitHub, verifies the upload signature for the waiting first-attempt run and binds the receipt hashes to that approval. It stores a one-day private artifact named `folio-owner-evidence-RUN_ID`. No Azure token or deployment permission is needed to submit the evidence. The publisher must separately verify the artifact source, current reservation and independent Azure receipts before scheduling publication.

With `use_submitted_evidence`, the waiting archived-owner review resolves a single unexpired artifact by its exact run-bound name. It rejects ambiguous artifacts and a failed or different producer, verifies the producer's protected first attempt and immutable workflow pin, downloads by exact artifact and producer IDs, and re-verifies the owner signature and reviewed package. The wait is limited to eight minutes. Future publication requires the separate Azure checks and cannot follow from successful evidence delivery alone.

## Protected transfer activation

The separate `folio-maintenance-transfer.yml` publisher is off by default. Its explicit `request_publish` flag calls the archived upload review at the same commit with read-only permissions. Only the transfer job requests an identity token, and only after an accepted review and an exact match to `FOLIO_ACTIVE_PUBLISHER_SHA` in the protected environment. The evidence bundle also carries the canonical reservation record, the create and read observations, and the two Azure execution names. Scope and identity settings are supplied by the protected environment. The signed rollback ZIP is fetched by the configured private GitHub release asset ID and verified against the handoff digest.

The observer login and the Azure publisher are separate identities. The transfer verifies both Azure execution receipts, the current maintenance hold and fresh writer evidence before it exchanges identity credentials for a publisher token. The Entra credential must trust the exact outer transfer workflow, while the inner review remains read-only. The transfer checks the immutable GitHub token claims, then rechecks the pinned Azure site and active deployment before sending one authenticated POST to the existing Folio Kudu host with cleanup and restart disabled. An uncertain response stops the run. Submission always requires an independent installation readback and separate startup approval. The activated source revision, protected environment and exact Entra federation still require production approval.
