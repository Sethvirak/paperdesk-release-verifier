# Folio first registry import review

This change proposes the admission and execution order for a one-time import of the exact deployed Folio rollback baseline. Keep production DNS-only and deployment on hold. Leave the production-control workflow’s existing authorization stop in place during this review.

## Evidence to seal before approval

1. Bind the actual Folio site resource ID, deployed SHA, direct Azure DNS, health, B1 capacity, and OneDeploy history. Rehash the original deployed ZIP and verify its internal release marker against the staging rollback receipt. Seal the accepted runtime and its lineage to that ZIP if the accepted registry representation differs.
2. Obtain and verify the historical runtime checksum, verifier receipt, both manifests, both lockfiles, both SBOMs, provenance and acceptance contract for the exact baseline. Use the existing verifier's artifact inventory and provenance validation. Evidence from a later candidate or the retired app cannot establish custody for this release.
3. Use an independent reader over an approved private route to check the two exact manifest paths under `v2/accepted/<live-sha>/`: `manifest.json` and `bootstrap-consumed/manifest.json`. A listing of `v1/releases/` is evidence for the legacy namespace. For a first import, both V2 reads must specifically report missing blobs while the reader independently proves access to the intended container. Any present manifest, unexpected error, or ambiguous result stops the import. Verify locked retention of at least 91 days, private access and disabled Shared Key access.
4. Seal the bundle, operator import authorization and provider observations. Pin the signed reviewed verifier commit, executor digest and exact provider adapter digest in independently controlled review inputs. Preserve all live evidence and approver material in protected evidence storage.

## Production approvals

The proposed independent roles for this import are recovery owner and security owner. The production trust administrator confirms the role assignment and supplies the SHA-256 of the independently administered `paperdesk-production-approvers` trust file. Review the exact role choice and signing packet before issuing it. Use distinct organization-controlled Ed25519 keys. Each approver signs the canonical bytes produced by `approvalBytes`, which bind the authorization digest, role, approver identity, approval decision and signature time. Exchange detached signatures privately and use `verify-approvals` against the same pinned inputs. The authorization has a maximum execution window of one hour.

GitHub source approvals review the exact code head. The two operational signatures approve the separate immutable import payload. Changing the source pins, destination, evidence digests or authorization window requires a new signing packet.

## Executor and provider handoff

`scripts/folio_bootstrap_import.cjs` validates approval signatures, requires fresh independent private observations, calls a single scoped create-only import, and requires separate versioned readback. It has no production transport or workflow entry point in this review. The CLI verifies approvals offline.

The successor V2 adapter must prove provider and reader identity separation, check the complete evidence and its digests before the first write, and atomically claim the authorization ID in durable state. Stage the immutable archive and evidence by exact version, and commit the signed manifest last using create-only writes. Reject a conflicting object, duplicate claim, expired authorization, unvalidated source or change in provider posture. After a partial write, preserve immutable objects and reconcile the exact recorded authorization and versions through the reviewed recovery procedure. The independent reader validates both V2 paths again, the manifest signature and versioned descriptor, and each linked artifact by digest. Return exact ETags, version IDs and digests before using the result as a rollback baseline.

The current V2 bootstrap loader recognizes the retired site's bootstrap binding. Review a Folio-specific successor adapter and loader before wiring this executor into a provider. The successor must admit Folio's actual live baseline without manufacturing a candidate acceptance run or reusing the legacy activation/consumption path. The first-import adapter may write only scoped registry and one-time claim records. It cannot activate a package, change App Service settings, alter federation, or deploy. Validate this boundary and exact immutable reader compatibility in isolation before asking approvers to sign an executable payload.
