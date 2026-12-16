# Live Folio bootstrap source review

The target is [live Folio](https://app.master-data-structure.com), Azure App
Service `paperdesk-folio-pilot-sea-202611` in
`rg-paperdesk-folio-pilot-sea-202611`. Keep a single B1 instance. The
[Folio review plan](../contracts/folio_pilot_bootstrap_review_plan.json) is
review input. Its pending bindings carry no operational authority. The
production-control workflow stops before the protected environment, OIDC token
request, Azure login, or release registry operations. The
[separate read-only workflow](folio-pilot-readonly-verification.md) remains
available under its existing protections.

The [legacy bootstrap plan](../contracts/private_release_bootstrap_plan.json)
and signed evidence remain historical records for the retired app. A successor
must bind Folio's actual resources and baseline with fresh, expiring, single-use
authorization. Follow the [public repository policy](../SECURITY.md) and retain
private topology and receipts in the operator's protected evidence storage.

## Two source approvals

1. Check the app, resource group, origin, B1 capacity, and the failed
   authorization dependency ahead of all production-control steps. Check that the
   existing read-only workflow and historical bootstrap evidence are unchanged.
2. Independently check that the remaining authorization, federation, private
   registry, baseline, and recovery bindings are pending. Review the exact
   signed PR head and require the successful verifier test on that head. Use
   GitHub's protected-branch requirements for the two approvals.

## Follow-up for a separate operator review

Review the [Folio first registry import plan](folio-first-registry-import.md)
and its authorization executor before preparing the operator signing packet.

- Identify the exact existing Folio site, plan and network access for the
  private release bridge. Prepare the Folio-specific signed authorization and
  evidence for a separate review. Stop if the design requires scaling B1 or
  broadening registry access.
- Bind the publisher to the exact reviewed protected verifier commit, issuer,
  Azure audience, immutable repository and owner identity, protected
  environment and full-SHA reusable workflow. The verifier requires the
  immutable environment subject
  `repo:Sethvirak@202535166/MasterDataStructure@1287744543:environment:paperdesk-production-control`.
  Review the caller's claim format and migrate any affected existing OIDC
  integrations before changing the repository's subject setting. Independently
  read back the exact Entra claim match. After operator approval, prove the exact caller is accepted
  and direct, stale-SHA and wrong-environment callers are rejected. Use the
  dedicated publisher rather than Folio's existing read-only identity.
- Independently verify the private route and scoped registry rights. Read
  back the locked 91-day retention and key/public-access posture. Require
  byte-identical signed manifest and artifact readback with exact version
  and digest custody. Use the deployed Folio release as the proposed rollback
  baseline and verify its recoverability, including rollback and cleanup
  evidence, before promoting a new candidate.
- Return the signed Folio authorization, exact baseline and independent
  verification for operator review. Operational activation requires a
  separate reviewed change. Source approvals do not grant Azure or deployment
  approval.
