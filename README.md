# PaperDesk release verifier

This public repository is an independent workflow and control root for PaperDesk
release verification. It contains no PaperDesk application source, production
artifact, customer record, persistent cloud credential, or production secret.

## Current status

| Surface | Status | Consequence |
| --- | --- | --- |
| Candidate verifier | Independently pinned, read-only | May verify a hostile producer artifact without cloud identity |
| Private release mailbox V2 | Source-dormant | Every activation field is null; every mutating operation stops before Azure login |
| Watchdog V2 | Source-dormant | Baseline, reconciliation, and deadline workflows stop before OIDC/provider calls |
| Private Defender marker reader | Offline candidate inspection only | Canonical PS256 checks confer no authorization; all admission flags stay false |

The separate [private Defender marker byte contract](docs/provisional-defender-authorization-reader.md)
reuses the mailbox cryptography for offline inspection. It has no issuer,
provider reader, one-use claim or bridge/workflow/runtime entry. Its candidate
allowlist remains empty and authorization admission is unavailable.

Merging dormant source is not deployment authorization. Before S2, the only
Azure mutation exceptions are the separately reviewed, one-shot local bootstrap
provisioning described below and the narrowly bounded existing-signing-key
expiry maintenance in the authoritative operator contract. Each needs its own
fresh external single-use approval and exact reviewed merged source. Existing
bootstrap approval cannot authorize maintenance. Neither exception authorizes a reusable
workflow, mailbox or release operation, production activation or deployment,
accepted-release operation, or caller integration. Those remain blocked until
the exact S2 evidence is accepted, the sole FIC is explicitly repinned to S2,
the activated environment document is exact, and every main caller uses the
exact reviewed S2 SHA.

## Candidate verifier

The reusable verifier:

- runs with read-only caller permissions and no cloud identity;
- checks out the caller's exact release commit without persisted credentials;
- reconstructs the expected package before downloading the producer artifact;
- treats the downloaded artifact as hostile input;
- runs an independently versioned standard-library verifier over archives,
  manifests, release materials, SBOMs, and provenance;
- publishes only a verified artifact and digest-bound receipt into the caller's
  workflow run.

Actions and reusable workflows must always use full immutable commit SHAs. Never
call a production control from a branch or tag.

The reviewed caller supplies the same storage profile it used for packaging.
The optional input defaults to legacy for existing callers. The verifier
accepts only legacy or postgres-drive-blob-free-v1 and selects the expected
input manifest before downloading the candidate. Unknown values fail closed.
The frozen input drives runtime reconstruction. The independent checks still
require exact manifest bytes, contents, provenance and both SBOMs. An artifact
cannot select the profile. This change authorizes no storage or deployment
operation.

## Pull request evidence comparison

The proposed [PR evidence comparison](docs/pr-evidence-comparison.md) checks
PostgreSQL catalog and ASR/MIME evidence in the private caller workflow. The
comparison receipt is for review and grants no release authorization.

## Private release mailbox V2

The authoritative operator and security contract is
[`docs/private-release-mailbox-v2.md`](docs/private-release-mailbox-v2.md). The
single reusable entry is `.github/workflows/azure-production-control.yml`,
including `cleanup-transient`; no standalone cleanup workflow is trusted.

### Exact callers and OIDC

The workflow accepts only these source identities:

- production workflow ID `306965591` at
  `.github/workflows/main_master-data-structure-sea-9c4e0d0d.yml`;
- persistence workflow ID `340547201` at
  `.github/workflows/persist-accepted-release.yml`;
- cleanup workflow ID `334414600` at
  `.github/workflows/production-oidc-canary.yml`.

Name, path, repository/owner IDs, protected-main ref, event, head SHA, run ID,
attempt, source SHA, `job.workflow_ref`, and `job.workflow_sha` are all exact.
The Azure token must also bind exact `appid`, `azp`, `oid`, `sub`,
`job_workflow_ref`, and `job_workflow_sha` claims. The workflow refetches caller
run metadata before Azure login rather than trusting only event text.

### Runner boundary

The GitHub-hosted runner may use the publisher control identity only to validate
fixed control-plane evidence, publish/read the nonce-bound ARM mailbox, serialize
the private bridge, and recover its exact owned transient state. It has no
Storage blob DataActions, OneDeploy authority, production App Settings
write/restart authority, Key Vault sign authority, SAS, account key, or Shared
Key credential. It never directly runs `az storage`, OneDeploy, or a production
App Settings mutation.

The short-lived GitHub token is injected only into a proven-Stopped private V2
bridge, together with its digest-bound control record. The token is removed
during exact full-map cleanup and is never placed in process arguments or durable
receipts.

### Versioned run-from-package chain

The V2 bridge is a separately provisioned private App Service anchored from
creation to a private, content-addressed, versioned WORM package URL and exact
package-reader UAMI. Candidate and rollback deployment packages are create-only,
read back by exact version, and activated using App Service run-from-package.
Production uses its system identity with exact package-container read access.

The package URL is not a secret; it is source-pinned metadata. The runner may
validate it, but receives no SAS, Storage bearer token, account key, or package
write permission. Package, accepted-release, and result containers must be
private and Locked for at least 91 days. Accepted package promotion is complete
only after exact byte readback and a manifest-last commit.

### Release-state read-only accepted-baseline registry preflight

Before a later PaperDesk workflow prepares a candidate or rollback, it reads the
public live-release SHA and invokes the release-state read-only
`registry-bridge-preflight`
operation through the existing trusted production workflow. No fourth trusted
caller is added, and PaperDesk receives no direct Azure or Storage authority.
The private bridge probes exactly
`v2/accepted/<live-sha>/manifest.json` and, only for the immutable bootstrap
source, `v2/accepted/<live-sha>/bootstrap-consumed/manifest.json`; it never lists
the container or follows a mutable current pointer. Both present, neither
present, a source mismatch, an invalid descriptor chain, or a live-production
mismatch fails closed. Its bounded transport transiently acquires the controller
lease, creates the mailbox request/result, installs temporary bridge App
Settings, starts and stops the exact WebJob, and cleans up its transient control
state. Release-state read-only means that it does not mutate the registry,
package store, activation fence, or production configuration.

The retained public control receipt is schema version 6 and carries the exact
five-field `acceptedBaseline`, `pendingRelease`, and `consumedMarker`
descriptors (or operation-appropriate nulls). This makes runner loss and
cross-workflow handoff recoverable without relying on an expiring artifact.
Rollback dispatch is likewise routed through the existing trusted production
workflow; it does not introduce a fourth caller.

Accepted-release persistence never aliases run identities. `sourceRunId` and
`sourceRunAttempt` identify only the verified main-push artifact and provenance;
`candidateRunId` and `candidateRunAttempt` identify the successful production
deployment; acceptance and evidence retain their own run coordinates. The
source-keyed registry prefix remains
`v1/releases/<sha>/<source-run-id>/<acceptance-run-id>/`, while the strict v2
manifest carries separate `source` and `deployment` objects and durably retains
the deployment-coordinate receipt. The private mailbox request is schema
version 2 and exposes candidate coordinates only for accepted-release
persistence; all other operations require exact nulls.

The historical full OneDeploy collection invariant is evidence only. It binds
the historical deployment ID, canonical full-collection semantic digest,
property-ID-set digest, and deployment count. OneDeploy is not the V2 activation
mechanism.

### Production activation and recovery

A finite activation-fence blob lease binds the exact operation, source, release
descriptor, pre-settings digest, desired-settings digest, lease ID, and state
version. Every full-map read/write, restart, and probe renews that fence. State is
classified as old, desired, or third-state; third-state is never overwritten.
After lease expiry, only the exact same plan may rebind under a fresh random
lease and incremented state version. Desired-state recovery repeats only the
durable consume/complete action rather than restoring production because result
delivery was lost.

Before mailbox, Storage, production, or signing work, the bridge performs a live
versioned Key Vault `Get Key` and proves the exact JWK, attributes, version,
digest, and remaining lifetime. The bridge key identity is read-only; a distinct
signer UAMI has only sign permission.

### Cleanup and runner loss

The controller uses a finite 60-second Storage resource-provider container lease
with no blob DataActions. Cleanup retries eight times at ten-second intervals,
so its 70-second busy window exceeds a whole abandoned lease term.

Every terminal result includes a create-only/readback cleanup obligation. A
workflow is not successful while any housekeeping record is pending. Exact
completed-owner proof permits immediate cleanup. If the Actions API is
unavailable, fallback waits at least 120 minutes, beyond the 90-minute owner job
timeout, and still requires exact owner, nonce, run attempt/SHA, transient map,
self-deadline, and lease proof. Active owner, partial map, or third-state means no
mutation.

The main repository must route production, persistence, and cleanup callers
through one literal `paperdesk-production` concurrency group with
`cancel-in-progress: false`. The completed `workflow_run` path and schedule/manual
expiry fallback call the same exact-SHA reusable workflow.

### Authorization evidence

Action-time authorization proof uses the subscription-scope ARM 2022-04-01 List For Scope endpoint with the exact `principalId eq '<principalId>'` filter and the effective `assignedTo(...)` filter. The proof covers direct role assignments at, above, and below the fixed approved subscription only; it cannot inventory unrelated sibling subscriptions, Entra group or transitive grants, or PIM eligibility or activation. Where broader proof is required, use a separate Entra/PIM audit identity and P2/Identity Governance coverage; activation remains blocked until that proof is reviewed. The action-time checks exhaustively inventory both projections for every
automation principal, follows pagination, and canonical-hashes every referenced
role definition. Both inventories must equal the source-pinned allowlist.
Unexpected inherited, conditional, delegated, group-effective, overlapping, or
extra non-Owner access fails closed.

`publisherAuthorizationDecisions` are derived authorization decisions from that
complete inventory. They are not claimed 403 probes, and the system performs no
risky negative write, delete, restart, OneDeploy, listKeys, blob write, or Key
Vault sign merely to manufacture denial evidence. Subscription/resource-group
Owners remain an explicit out-of-band governance boundary.

## Activation trust DAG

The activation sequence is finite:

1. Supersede the earlier S1 with reviewed dormant exact-SHA source **S1-prime**,
   still with null activation.
2. Under a separate external single-use authorization, run only the exact local
   bootstrap plan and bind the sole temporary publisher FIC to S1-prime as its
   final mutation. This bounded provisioning action is the bootstrap pre-S2
   Azure-mutation exception.
3. Commit only the independently reviewable evidence and bootstrap receipts in
   **S2**; its tree must not silently change S1-prime control logic.
4. After S2 evidence acceptance, explicitly repin the sole FIC from S1-prime to
   S2 and prove every stale or extra relevant FIC is absent.
5. Only after independent review, main pins S2 and receives its exact caller
   integration.

At S2, the validated provider provisioning inventory has status `activated`;
the separate caller contract still has status `source-dormant` and all-null
activation coordinates. The workflow contract test checks that caller boundary
without requiring the provider inventory to remain a placeholder. It does not
admit S2 evidence: the original authorization, exact terminal receipts, six-file
S2 diff, sole S1-prime parent, independent reviews and FIC repin remain required
by their existing validators before caller activation.

Apart from the exact one-shot bootstrap in step 2 and the bounded existing-key
expiry maintenance in the authoritative operator contract, no Azure mutation is
authorized before S2 evidence acceptance and FIC repin. Neither exception can
run the reusable workflow, mailbox/release logic, production
activation/deployment, accepted-release operations, or caller integration. Main
pins S2 only after those gates. No impossible S3 self-reference is needed. Any
later drift requires fresh evidence and a new reviewed pin.

## Bootstrap boundary

`scripts/private_release_v2_bootstrap.py` is a separate, explicitly authorized
operator action, not a GitHub runner shortcut. Its default `describe` mode is
local and read-only and stops before credential construction. The source-owned
read-only `observe` path creates a canonical preflight and a deliberately
non-executable authorization template; only the separate `apply` path
requires a canonical external single-use authorization and canonical read-only
preflight bound to the exact reviewed S1-prime head and fresh post-push reviews,
the exact verified merged-main tree, executor and plan digests, deterministic
bridge package, Azure account/subscription/tenant, finite validity, confirmation
phrase digest, resources, mutations, and postconditions. It also consumes an
authorization-specific local directory before Azure and creates a deterministic
subscription-deployment claim as the first cloud mutation; only HTTP 201 is
accepted, HTTP 200 is a replay/update failure, and the claim is never deleted.

The exact plan may temporarily add only:

- the current host's exact public IPv4 `/32` Storage firewall rule; and
- two authorization-specific assignments of the persistent package add/read
  custom definitions on the exact package container;
- an authorization-specific metadata-only Key Vault read definition and
  assignment needed to capture the public JWK;
- an authorization-specific assignment of the persistent
  `bridgeActivationFence` custom definition, limited to reading/writing the
  canonical idle activation-fence blob; and
- an authorization-specific assignment of the provider-owned controller role
  used to read, create, lease, and delete the authorization-specific canary blob.

Every consumed bootstrap attempt derives exactly six authorization-specific role
IDs from its unique authorization ID and the source-controlled UUID namespace and
labels: two package assignment IDs, the key-read definition and assignment IDs,
the fence assignment ID, and the controller assignment ID. The bound runtime also
carries two fixed, preserved definition bindings: the role-matrix
`bridgeActivationFence` custom definition and the provider-owned controller
definition. The two package definitions are separately fixed role-matrix
resources. The reviewed plan digest remains the source contract; the executor
binds a separate in-memory plan, so a later authorization deterministically
receives a disjoint six-ID set without changing authorized resource or mutation
IDs.

Fresh preflight and terminal-boundary reads require all six
authorization-derived definition/assignment resources to return `404` at their
required absence boundaries. New temporary definitions and assignments carry a
canonical marker containing their authorization ID and cleanup key. The
exhaustive unpaginated subscription custom-role and descendant assignment
inventories reject every surviving marker, including one from a prior
authorization whose deployment claim was later deleted. Fixed preserved
definitions are not classified as residual temporary access: their complete
source projections are checked instead. Any residual or reappearing temporary
access stops before a claim or before successful completion.

The activation-fence definition is permanent role-matrix authority. Fresh
preflight accepts only absent or exact state consistent with
`createCustomRoleDefinitions`; that permanent operation creates it when absent or
adopts it when exact. The temporary fence lifecycle never creates, updates, or
deletes the definition. It creates and deletes only the authorization-specific
assignment, checks the definition immediately before and after the grant, and
requires the stable definition to remain exact after cleanup.

The executor keeps these protected role lifecycles contiguous and non-overlapping:
controller proof/canary, package readiness/upload, signing-key public-JWK read,
and activation-fence readiness/create. Each temporary assignment, plus the
temporary key-read definition, reaches exact absence before the next role is
granted; every preserved definition remains exact. This limits failure
compensation to one protected role phase plus the exact temporary IPv4 rule.

The PR55 incident's exact activation-fence creation receipts are source-bound
for restart adoption. When those canonical local receipts match their pinned
hashes, preflight may select `adopt-exact`; execution must then prove the live
idle body, metadata, ETag, and version after the temporary fence role becomes
active. Receipt absence uses the ordinary create path, while receipt or live
state drift stops without overwriting the fence.

If a failed bootstrap already created its exact source-keyed bridge package,
leave that incident package in place for evidence and recovery. Resume release
work from a new reviewed merge, whose different source SHA selects a distinct
package key and the ordinary conditional-create path. Do not overwrite or reuse
the earlier source-keyed package during the new release.

Package upload first performs bounded, read-only GET readiness checks against
the exact source-keyed blob. Only a matching `404 / BlobNotFound` admits the
conditional create phase; recognized authorization-propagation 403s may wait for
up to thirty minutes within the authorization window. Existing blobs, malformed
errors, authentication failures, and expiry fail closed. GET readiness proves
read/network access, not write permission. The create therefore retries only a
durably journaled `403` whose exact Storage code is `AuthorizationFailure` or
`AuthorizationPermissionMismatch`. Every attempt uses the same source-derived
URL and body with `If-None-Match: *` and a fresh client request ID. Transport or
journal ambiguity, a late response, 409/412, 5xx, malformed XML, a mismatched
error header, or any other status/code stops immediately. The final retry starts
no later than the earlier of the thirty-minute propagation boundary and two full
request envelopes before the protected work deadline. The PUT deadline preserves
one final 90-second envelope for exact versioned readback. A separate 1,051-second
window remains before authorization expiry for guarded role deletion and lock
restoration.

The sequential Key Vault and activation-fence roles have their own bounded
readiness checks. The key path retries only exact `Forbidden` / `ForbiddenByRbac`
responses for the exact versioned public-key GET. The fence path retries only the
two recognized Storage authorization-propagation 403s and requires exact
`404 / BlobNotFound` before its conditional create phase. Its PUT uses the same
strict, durably journaled no-effect-403 retry rule as package and controller
creation. Transport ambiguity, unexpected absence, malformed responses, and all
write ambiguity fail closed. The fence path preserves the full 600-second RBAC
readiness interval: its final exact GET may start at the 600-second boundary and
has one 90-second response envelope plus up to one second of scheduler-alignment
slack. Outer work and authorization deadlines, including the two reserved
follow-on request envelopes, may shorten that window but never extend RBAC waiting.
Every Storage XML response is first decoded as strict UTF-8 with either no BOM
or exactly one leading UTF-8 BOM, matching Azure Blob's live error responses.
Double/embedded UTF-8 BOMs, UTF-16/UTF-32 BOMs, and NUL bytes are rejected. DTD
and entity declarations are rejected in the decoded text before the bounded,
operation-specific XML shape is parsed, so alternate encodings cannot bypass
the entity prohibition. Read-only observer requests to Blob Storage always bind
the same exact `x-ms-version: 2023-11-03` used by the executor.

Failed package GET readiness retains a fixed stage and stop reason, elapsed
time, attempt count, last HTTP status, and an allowlisted Storage error code in
stderr and the local failed terminal receipt. An optional Storage request ID
must have the fixed hexadecimal UUID shape; an optional server date must be a
canonical GMT HTTP date. Missing, malformed, or hostile header values become
null. Every Storage request carries a unique canonical `x-ms-client-request-id`.
A failed readiness receipt also retains at most 64 fixed-shape attempt records:
start/completion timestamps, bounded duration, client and provider correlation
IDs, status, allowlisted error code, and response-versus-transport outcome. Raw
response bodies/messages, URLs, IP addresses, credentials and transport
exception text are never retained. These facts diagnose a failed attempt; they
admit a retry only for the exact no-effect conditional-create denial above.

The controller-container empty proof has the same ten-minute global readiness
cap and 64-GET limit. The bootstrap authorization is capped at exactly 5,549
seconds (92 minutes 29 seconds): account validation, fresh preflight, the durable
claim, and reviewed pre-controller operations have a hard 900-second budget; 630
seconds then admit the exact controller role through seven bounded ARM calls;
600 seconds remain available for data-plane propagation; and one 90-second
envelope remains for the conditional canary create. Exact, durably journaled
authorization-propagation 403s may retry within that same readiness boundary.
Another 2,008 seconds reserve the finite-lease canary and every owned cleanup
request, including one safe conditional-DELETE replay and a 30-second local
margin. The next 1,051 seconds protect role cleanup, including a full
120-second lock propagation boundary followed by one 90-second observation
envelope. An additional 270 seconds reserve three adjacent WORM-policy reads
before the package lock and accepted/result retention operations. Natural finite
expiry is accepted only as the exact Storage state `Expired` with `Unlocked`
status and `Fixed` duration; it is
not misreported as `Available`. Backoff is capped at 15 seconds. Only the two
recognized authorization-propagation 403s
may wait; malformed errors, authentication failures, transport ambiguity, a
different target, or a nonempty/paginated inventory stop immediately. Success
still requires the exact source-bound empty-container and private-posture proof.
The 5,549-second limit is the outer one-shot window, not a promise that
every later Azure propagation wait will also finish in the same attempt. The
executor rechecks live authorization before each later mutation. Expiry stops
before the next write and compensates every executor-owned temporary resource;
the exact permanent prefix remains for fresh observation and adopt-exact resume
under a newly reviewed authorization, receipt directory, claim, and temporary
resource IDs. A consumed or expired authorization is never reused.
The authorization-specific bridge App Settings remain executor-owned after
their single no-retry full-map PUT. The authorization binds the complete
preflight settings map and its canonical digest; the final pre-PUT read must
match both. App Service exposes no supported conditional App Settings ETag, so
subscription/resource-group Owners remain an explicit out-of-band concurrency
boundary. A later failure before the validated terminal
source input is durably persisted first proves the bridge Stopped, reads the
complete current settings map once, and restores the exact preflight map only
when the current map is either the preflight state or the exact authorized
desired state. Restoration uses one no-retry full-map PUT and one exact digest
readback. An ambiguous restoration is not replayed, and a third
state is left untouched for explicit operator recovery. Once the durable
terminal source input exists, settings ownership is retired because local-only
finalization reconstructs the same success evidence without another Azure read.
Failure diagnostics retain a fixed stage, elapsed time, attempt count,
HTTP status, allowlisted Storage error code and stop reason in stderr and the
local failed terminal receipt. Controller errors distinguish the ten-minute
readiness limit from expiry of the outer authorization. Both Storage readiness
paths retain only shape-validated provider request IDs and canonical server
dates; response messages, raw bodies, IP addresses and tokens are never copied.

These paths can additionally retain metadata from the credential used for the
last observed response: process-cache reuse versus an Azure CLI request,
bounded token issuance/expiry/observation Unix timestamps, and a successful
account-binding flag. A CLI request does not imply newly issued credentials;
the CLI can return its own cached token. Missing or invalid issuance metadata
stays unknown and does not change token acceptance. A later transport failure
does not pair earlier response headers with a newer credential snapshot.
Role-readback diagnostics contain only SHA-256 digests of the exact definition
and assignment already validated through ARM, not a planned-role declaration
or proof that the data plane has propagated that role. Missing observed
evidence stays null. This instrumentation makes no extra credential or Azure
requests, does not force token refresh, and never broadens permissions,
changes the ten-minute/64-attempt limits or 5,549-second authorization lifetime,
or authorizes another execution. Historical failed
receipts remain immutable; these facts are available only on a later freshly
authorized attempt.

A rejected WebJob history list/detail pair retains a separate local diagnostic
through `scripts/private_release_v2_history_conflict_diagnostics.py`. Its fixed
field order is `web_job_name`, `job_name`, `web_job_id`, `status`, `trigger`,
`start_time`, `end_time`, and `output_url`; the corresponding eight-bit vector
records the unchanged list-present/detail-get inequality. Value classes are
fixed JSON shapes, with only allowlisted nonterminal/success/failure status
classes. The record binds the actual list and detail responses using the
existing canonical-JSON response SHA-256 function, plus hashes of the validated
child/run identity and fixed read stage. It retains no provider values, extra
property names, trigger text, URLs, settings, tokens or raw identifiers.

This pure local module is outside the explicit bridge package source list.
Its diagnostic follows only a bounded explicit exception-cause chain into the
consumed failed terminal receipt, including the canary's existing cleanup
wrapper. A list/detail transition still fails immediately; no extra request,
poll, trigger, retry, lifetime or permission is introduced. A conflict is not a
validated terminal WebJob failure or success and cannot produce S2 evidence.
Receipt-write failure preserves the original rejection; hard process death
cannot guarantee a terminal receipt. Historical failures remain unchanged.

The plan also binds exactly three existing `CanNotDelete` locks and the eight
role-assignment removals they protect. A fresh complete subscription lock
inventory must prove all three reviewed projections and reject any additional lock
affecting a planned deletion before the Azure claim. Each protected deletion
then rechecks that inventory and the authorized assignment, suspends only its
reviewed lock, deletes only its exact assignment, and restores the original lock
in `finally`. Only key-read cleanup subsequently deletes a temporary definition;
the package, fence, and controller definitions are preserved. The journal binds
exact targets, lock bodies, and this order. Only readbacks may retry; required
assignment and definition absence have bounded convergence windows.
Temporary-role cleanup 404s retain the specific assignment/definition absence
proofs and exact lock-restoration evidence before generic absence handling; a
bare 404 cannot stand in for complete cleanup evidence. Terminal receipts call
the lifecycle booleans `roleDefinitionCreatedByTemporaryLifecycle` and
`roleDefinitionRemovedByTemporaryLifecycle`: both are true only for the key-read
definition and false for each preserved definition.

The production App Service lock `paperdesk-protect-app-delete` is bound only
to retirement of legacy sites-read assignment
`784fb5eb-c6ac-41ca-902a-cdae92334ade`. Its suspension does not authorize deleting
or configuring the production site, touching the separately preserved
`b24a4ca5-de40-47c8-90d8-caf08759dfb2` assignment, or suspending the unrelated
production Storage/PostgreSQL locks. The exact app lock must be restored before
that assignment-retirement operation can succeed.

New lock suspension requires an unexpired authorization, including during
compensation. Only restoration of the exact suspended lock may proceed after
expiry. A changed lock is never overwritten. Fresh bootstrap authorization
must explicitly accept the lock-concurrency and interruption residuals in
addition to the existing Storage firewall residuals. If a process dies or a
request/journal result is ambiguous, deletion protection can remain absent;
execution stays NO-GO pending fresh proof and, where necessary, separately
authorized manual cleanup. Consumed authorizations and historical failure
receipts are never reused or rewritten.

It uses Azure AD create-only upload or adopts only an already-present exact
immutable source-keyed version. Evidence says which path occurred: only a
current-authorization create records `If-None-Match:*` and HTTP 201; adoption
records no current write. Both paths verify exact SHA-256/size/ETag/version ID,
then remove only the executor-owned `/32` rule and exact temporary assignment. Fresh
readback must prove both are absent before the V2 site starts. It may not use a
SAS, account key, Shared Key, broad CIDR, stale full-ACL restore, or public
container. The stopped bridge posture requires App Service WebJobs enabled; an
otherwise exact recovered bridge with that flag disabled is repaired by one
adjacent-read-guarded Microsoft.Web identity PATCH followed by an independent
exact stopped/private identity and WebJobs readback before startup. Because that
site update exposes no supported conditional ETag, the exact authorization text
accepts its bounded out-of-band concurrency and recovery residual. A fresh exact
source-and-package-pinned WebJob invocation must start
after the recorded pre-run history boundary and reach terminal `Success` under
the exact canary control and settings. Its ARM invocation ID/start/end/status
and output-URL metadata, package/version/control digests, managed-identity
package-fetch boundary, and activation-fence lease cleanup are retained. The
bootstrap does not claim HTTP index/live/ready/app-health/security responses or
literal stdout-marker bytes; those are later activation/deployment proofs. A
finite-lease canary and exact temporary-access cleanup must succeed through the
reviewed service-endpoint topology. The package container is locked before the
canary; one-way accepted/result retention extensions from 30 to 91 days occur
only after every reversible proof has passed and only when the authorization
explicitly names those mutations. The current production routing projection is
observed but not changed during bootstrap.

The ARM WebJob trigger returns exactly HTTP 200 with an empty body. Because
the [ARM run API](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/run-triggered-web-job?view=rest-appservice-2025-05-01)
does not contract a `Location` header, an absent header is accepted only with
request correlation: the one POST sends an authorization-bound random UUID in
its `User-Agent`, recorded in the durable intent before the request. Kudu records
that agent in history `trigger`; the unique fresh successful run must contain
the exact expected trigger digest. A present `Location` must also bind the same
run; an empty, duplicate, malformed, or foreign header never selects the absent
header path. ARM forwarding of this header is not a documented guarantee, so a
missing or changed history trigger fails closed and follows normal cleanup.

After the stop request and fresh `Stopped` proof, one bounded final history
census must still equal the original history plus the same terminal run before
SCM and public access are restored to disabled. Missing history, pagination,
an extra run, or changed history fails with cleanup. This is uniqueness at the
census observation, not a claim that an out-of-band administrator cannot invoke
Kudu afterward. The trigger is never retried, and the existing control deadline
and one-use authorization remain unchanged.

History detail-response digests remain reader diagnostics. The canonical canary
receipt removes only `detailResponseSha256s` from its boundary and final census;
all run projections, census digests and unknown-field rejection stay intact.
The connected offline qualification exercises actual settings/canary owners and
their emitted journal through receipt builders with synthetic outer resources.
It supplies no provider observation, source acceptance or release permission.

The canary owns one shared allowance of 728 single-attempt history detail reads:
the previous four-read ceiling multiplied by one boundary, at most 180 terminal
polls and one final census. This is a fixed resource count policy, not a measured
provider-load, latency or cost equivalence. Every census remains unfiltered and
every sparse old child is read again. Before the trigger, the complete boundary
universe plus one possible new run must fit both a terminal and a final census;
terminal polls cannot spend the protected final allowance. Credits are charged
before transport and never reset or refunded. Ordinary history callers retain
the four-detail ceiling. The existing 180-second detail/final windows, 300-second
terminal window, 90-second request reserve and immutable authorization still
stop slow or oversized censuses. This source change needs fresh exact-source
review and fresh metered-attempt consent; it does not renew any consumed attempt.
The separate maintenance loader pins four exact LF dependencies, including this
pure budget module, and rejects foreign cached modules or redirected paths
before importing bootstrap. Its preparation-base reference does not assert that
the new bytes existed in that ancestor; the final head is externally reviewed
and bound by any fresh authorization. Historical ceremony/source identifiers,
approved scope, validity and mutation bounds remain unchanged.

The canary's maximum 15-minute lifetime starts just before the final settings
precondition read, rather than at preflight preparation. Its expiry
is still clipped to the unchanged outer bootstrap authorization. Retained
issuance/expiry timestamps reconstruct the exact control and settings digests
and bind to the single settings-PUT journal entry. The control is never refreshed
or replayed; an expired retained control blocks bridge startup and WebJob
triggering. Lease acquisition and renewal also honor that same deadline, while
exact finally-release cleanup remains permitted after expiry.

The production command sequence is explicit. `describe` is the default local,
credential-free view. `observe` is a separate Azure read-only program: it accepts
only GET and the exact App Settings list POST, writes a canonical preflight and a
deliberately non-executable authorization template create-only, and cannot
promote that template into an authorization. After an independent ceremony
creates the separate canonical authorization, `apply` consumes both exact files:

```bash
python -B scripts/private_release_v2_bootstrap.py describe
python -B scripts/private_release_v2_bootstrap_observe.py \
  --source-evidence /external/reviewed-s1-prime-source.json \
  --authorization-id 00000000-0000-4000-8000-000000000000 \
  --receipt-directory /external/paperdesk-private-release-v2-bootstrap-00000000-0000-4000-8000-000000000000 \
  --uploader-ipv4 203.0.113.10/32 \
  --preflight-output /external/bootstrap-preflight.json \
  --authorization-template-output /external/bootstrap-authorization-template.json
python -B scripts/private_release_v2_bootstrap.py apply \
  --authorization /external/bootstrap-authorization.json \
  --preflight /external/bootstrap-preflight.json
```

The exact authorization confirmation also accepts the App Settings concurrency
and hard process-death residuals at the bridge configuration boundary:

> I accept that App Service App Settings exposes no supported conditional ETag,
> so the exact full-map configuration PUT and any restoration cannot atomically
> exclude an out-of-band administrator write
> between their final pre-read and PUT. I also accept that process death after
> the bridge configuration or site-start request can leave a consumed use ledger
> and durable unresolved mutation intent while the bridge site remains changed
> or running. Each settings mutation is issued at most once without retry, and
> definite success requires exact full-map digest readback. The executor never
> deliberately overwrites a third state observed by its final pre-read or
> rollback classification; recovery may require an exact site stop and separately
> authorized source-bound prestate restoration, and every fresh apply must stop
> until that durable intent and live state are fully resolved.

This is a manual operator recovery boundary. Preserve the consumed receipt
directory and mutation journal. Do not run a fresh observation or apply while
the intent is unresolved. Under a separately reviewed recovery authorization,
first prove or restore the exact Stopped site state, then read the complete App
Settings map. Restore the source-bound preflight map with one no-retry full-map
PUT only when the map is the exact desired state from the consumed authorization;
an exact prestate needs no settings write, and any observed third state must remain
untouched for investigation. A fresh bootstrap observation may start only after
the durable intent and both live states have been reconciled.

App Setting JSON uses the same sorted, compact JSON payload as repository
artifacts, but omits the artifact format's one terminal LF. Azure App Service
normalizes that terminal LF away. The bootstrap and bridge self-test therefore
hash and compare the exact no-LF App Setting string while canonical JSON files
continue to end in LF.

The PR55 LF-normalization incident has one dedicated recovery executor. Its
default `describe` mode is credential-free. `observe` accepts only the fixed
incident state, stopped bridge, restored locks, restored Storage firewall, and
absent authorization-specific temporary RBAC. It emits a non-executable
template. `apply` requires the exact user phrase, repeats every read, creates a
one-use journal at the authorization-derived ProgramData path, and can issue
only one no-retry full-map PUT from the exact normalized five-setting digest
to `{}`. The reviewed phrase binds the observation time, expiry, immutable
review commitment, sole ledger path, and separate confirmation-artifact path.
The text request emitted by `observe` is not accepted as confirmation. After
the user returns the exact phrase, the operator must create the canonical
`USER_CONFIRMED_EXACT_PHRASE` JSON artifact at the bound ProgramData path. The
caller cannot choose a second receipt or confirmation path:

```bash
python -B scripts/private_release_v2_bridge_settings_recovery.py describe
python -B scripts/private_release_v2_bridge_settings_recovery.py observe \
  --output-directory /external/recovery-observation
python -B scripts/private_release_v2_bridge_settings_recovery.py apply \
  --observation-directory /external/recovery-observation
```

The recovery executor cannot start the bridge or mutate RBAC, locks, Storage,
production, packages, fences, retention, identities, or legacy resources. Its
last boundary reads the stopped site and then App Settings immediately before
the intent and PUT. Because Azure has no cross-resource atomic guard, the exact
confirmation also accepts that another administrator could start the site after
that stopped-state read; final success repeats and requires the stopped-site
proof.

If Azure execution and full terminal validation completed but the process died
while creating the five S2 files, local finalization may resume without a token,
transport, or credential construction and performs zero Azure requests or mutations. It requires the
same canonical authorization and original authorized preflight, revalidates all
five retained bodies and the full terminal bundle, accepts only byte-identical
existing prefixes, and writes the terminal bundle last:

```bash
python -B scripts/private_release_v2_bootstrap.py resume-finalization \
  --authorization /external/bootstrap-authorization.json \
  --preflight /external/bootstrap-preflight.json
```

The earlier `execution-terminal.json` failure summary is never overwritten after
a crash. A successful local-only resume is instead proven by the fully validated
canonical terminal bundle at the exact reviewed terminal-bundle path.
The authorized receipt parent must be an operator-controlled, access-restricted
real local directory, not a symlink, junction, shared workspace, or path writable
by another same-privilege process. A partial file after an ambiguous write/fsync
failure is retained and conflicts on retry; it requires manual reconciliation
and never reopens the consumed authorization.

## S2 FIC repin and offline activation

After the evidence-only S2 commit has the exact two trusted reviews, the `test`
check, a protected-main merge and the required six-path-only diff from
S1-prime, describe and observe the separate FIC repin ceremony:

```bash
python -B scripts/private_release_v2_fic_repin.py describe
python -B scripts/private_release_v2_fic_repin.py observe \
  --authorization-id 00000000-0000-4000-8000-000000000000 \
  --source-evidence /external/reviewed-s2-source.json \
  --bootstrap-authorization /external/bootstrap-authorization.json \
  --bootstrap-preflight /external/bootstrap-preflight.json \
  --preflight-output /external/s2-fic-repin-preflight.json \
  --authorization-template-output /external/s2-fic-repin-authorization-template.json \
  --receipt-directory /external/paperdesk-private-release-v2-s2-fic-repin-00000000-0000-4000-8000-000000000000
```

`observe` is read-only. It requires the exact sole S1-prime FIC and an absent
authorization-specific ARM claim, and the emitted template is deliberately
non-executable. A separate ceremony must create the finite canonical
authorization and confirmation phrase. The authorized mutation universe is
only the permanent single-use ARM claim, deletion of the exact S1-prime FIC,
and creation of the exact sole S2 FIC. The executor proves an empty intermediate
inventory, never overlaps S1-prime and S2 credentials, and resumes only the same
authorization from the empty or exact-S2 state after an ambiguous process loss:

```bash
printf '%s\n' "$CONFIRMATION_PHRASE" | \
  python -B scripts/private_release_v2_fic_repin.py apply \
    --authorization /external/s2-fic-repin-authorization.json \
    --preflight /external/s2-fic-repin-preflight.json \
    --bootstrap-authorization /external/bootstrap-authorization.json \
    --bootstrap-preflight /external/bootstrap-preflight.json
python -B scripts/private_release_v2_fic_repin.py validate-receipt \
  --receipt /external/paperdesk-private-release-v2-s2-fic-repin-00000000-0000-4000-8000-000000000000/06-terminal-receipt.json \
  --bootstrap-authorization /external/bootstrap-authorization.json \
  --bootstrap-preflight /external/bootstrap-preflight.json
```

Only after that terminal receipt validates, build the strict activation
document offline. This command has no Azure or GitHub transport and writes the
activation document and its descriptor create-only:

```bash
python -B scripts/private_release_v2_activation.py \
  --bootstrap-authorization /external/bootstrap-authorization.json \
  --bootstrap-preflight /external/bootstrap-preflight.json \
  --repin-receipt /external/paperdesk-private-release-v2-s2-fic-repin-00000000-0000-4000-8000-000000000000/06-terminal-receipt.json \
  --activation-output /external/paperdesk-private-release-v2-activation.json \
  --descriptor-output /external/paperdesk-private-release-v2-activation-descriptor.json
```

The strict document binds `mergedControlWorkflowSha` to S2 and
`bridgePackageSourceSha` to S1-prime; equality is rejected. Publishing its exact
bytes to the protected GitHub environment and switching the named publisher
client ID remain separately authorized caller-integration actions, not effects
of the offline builder.

## Local verification

Use a Python runtime with bytecode generation disabled when validating a shared
review checkout:

```bash
PYTHONDONTWRITEBYTECODE=1 python -B tests/test_workflow_contract.py
PYTHONDONTWRITEBYTECODE=1 python -B -m unittest \
  tests.test_private_release_bridge_package \
  tests.test_private_release_bridge_runtime \
  tests.test_private_release_bridge_azure \
  tests.test_private_release_external_controller
python -m py_compile \
  scripts/private_release_mailbox.py \
  scripts/private_release_external_controller.py \
  provider/private_release_bridge_runtime.py \
  provider/private_release_bridge_azure.py
```

`scripts/build_private_release_bridge_package.py` creates the deterministic V2
bridge package for byte-level review. Building the package is not permission to
upload it or mutate Azure.

## Watchdog V2

Watchdog V2 is a separate dormant system. Its deadline, baseline, and
reconciliation workflows stop before OIDC/provider calls. It binds immutable
source bytes, exact provider state, 1,440-minute acceptance deadline, WORM
decision-before-claim ordering, provider-owned rollback dispatch, and fail-closed
reconciliation. The watchdog evidence store's 90-day policy is separate from
the V2 package/accepted/result containers' minimum 91-day Locked policies.

Do not activate watchdog or private release control by filling a placeholder
SHA, weakening a test, broadening a role, adding a public bridge ingress, or
inserting a persistent secret. Activation requires its own exact evidence,
canaries, caller pin, and explicit review.

### Shared recovery control

The next reviewed publisher requires a dedicated owner-signed recovery control
record and a finite Azure Blob lease on the exact configured control blob. The
publisher exchanges its existing verified first-party OIDC identity for a Storage
token. Before its one permitted ZIP POST, it verifies the owner recovery
authorization, binds the exact GitHub run, release, deployment, schema, candidate
ZIP and signed phase digest, then durably records transfer-started. Recovery must
refuse this state even if the HTTP acknowledgment or lease renewal is lost.
Independent provider reconciliation transitions it to transfer-complete only
after a verified provider result. A changed database schema uses the separately
committed database-transition state, which is ineligible for automatic early
recovery.

The control URL is an explicitly reviewed environment variable. The blob must
be provisioned separately and its writer role scoped to the exact blob. The
configuration and external recovery executors must use the same lease and phase
contract. This source change grants no Azure rights. Do not activate its workflow
reference before the private caller, owner-signed control record, scheduled
recovery job, and independent provider canaries are ready. No production
coordinates, owner private key or release evidence are included.
