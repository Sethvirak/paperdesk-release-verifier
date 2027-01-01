# Folio offline manifest signing proposal

This draft covers the signature on a single first-import manifest. The existing Azure signer and production-control workflow remain in place. The module has no CLI, key loader, Azure token acquisition or storage access. No trusted offline host or production key is enrolled by this change.

## Review boundary

The operator must independently authenticate the reviewed code, public key, identity assignments, storage observations and evidence. The proposed host needs a separate signer with protected, non-exportable key custody. Confirm the availability and cost of that hardware before choosing it. Do not reuse an owner approval key or a maintenance key.

1. Verify the [first-import requirements](folio-first-registry-import.md), the two independent Ed25519 approvals and the exact authorization, including its maximum one-hour validity. Retain the existing admission and private preflight requirements.
2. Independently read the source claim and all 16 evidence objects by exact version. Verify the contents, paths, sizes, ETags, version IDs and digests. Check that the manifest binds these exact observations. Use the canonical UTF-8 document with a single final LF. Obtain an independently authenticated review of its SHA-256 and the exact authorization digest.
3. Supply the existing import pins and a protected offline section containing signerId, writerId, readerId, keyId, keyVersion, publicKeySpkiBase64, publicKeySha256, reviewedAuthorizationSha256 and manifestSha256. Use distinct, canonical lowercase identities across the three service roles and the two approvers. Verify the key ID and version against the independent custody record. A request from the writer cannot establish these pins.
4. The host calls signOfflineManifest with the plan, approvals, public trust bytes and manifest bytes. It must supply its own clock, a durable atomic reserveOnce operation keyed by the source SHA and a protected sign operation. The reservation must bind the whole signing request and persist before signing. An interruption or an ambiguous result requires reconciliation with the original claim and versioned objects. Never automatically retry or release the reservation.
5. The signing operation returns raw PS256 signature bytes over the exact manifest using RSA 3072, SHA-256 and a 32-byte salt. The helper verifies the result with the pinned public key and checks the authorization window again before returning the detached signature and bindings. The receiving host must independently validate the response and recheck the time window, exact manifest, approvals, absence of competing manifests and custody before any publication. Keep the create-only manifest-last and independent readback requirements.

## Remaining work before use

The existing provider requires an Azure Vault identity. A separate reviewed integration must establish equivalent independent signer identity and key custody, authenticated transfer, durable reservations, crash recovery, and independent readback. Require a signed revision, two exact-head approvals, successful tests and separate operational authorization. Keep the production-control stop in place until its own prerequisites are satisfied.

The tests use synthetic data, disposable in-memory keys and a test reservation. They cover signature verification, stale or altered bytes, changed evidence and versions, missing approval, identity overlap, the wrong key pin, replay, a bad signature and expiry during signing. They provide no provider or deployment evidence.
