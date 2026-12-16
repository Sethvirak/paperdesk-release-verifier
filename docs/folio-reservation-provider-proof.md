# Folio Azure reservation proof

Use this proof after source review to verify conditional creation on the private Azure reservation container. It submits two conditional Blob requests for the same synthetic record. A separate read-only identity verifies the winning ETag and exact record. The proof path is always `folio-maintenance/verification/v1/<proofId>.json`; the production deployment reservation uses a different path.

Verify the locked container policy and Azure role assignments first. Use two approved private App Service execution contexts with separate system-assigned identities and network access to the same container. Scope the writer to new Blob creation and the reader to Blob read. Confirm both hosts expose the supported loopback App Service identity endpoint and keep public application and SCM access disabled. Review and pin the proof package on both hosts before running it.

Create a private JSON record with integer `schemaVersion` 1, `phase` set to `reservation-proof`, the Azure storage `account` name, a new UUID as `proofId`, and the Entra GUIDs `tenantId`, `writerPrincipalId`, and `readerPrincipalId`. Set UTC `notBefore` and `expiresAt` in whole seconds, at most 15 minutes apart. The enrolled owner signs the exact bytes using SSH signature namespace `folio-maintenance-owner-v1-reservation-proof`. Keep approval files and provider receipts in the private release record.

From the reviewed package root, set `PYTHONPATH=scripts:.` in the Linux execution context. Run these commands on the writer and reader hosts respectively, passing the writer receipt through the approved private channel.

```sh
python -B -m provider.folio_reservation_proof reserve approval.json approval.json.sig > writer-receipt.json
python -B -m provider.folio_reservation_proof readback approval.json approval.json.sig writer-receipt.json
```

Require one Azure HTTP 201 and one recognized conditional or immutability conflict, distinct Azure request IDs, and matching bytes and ETag on independent readback. A refusal, timeout, ambiguous result, or unavailable identity leaves the proof pending. Reconcile the proof key through the reader before a new attempt. The writer logs a separate diagnostic record with each client request ID, any Azure request ID, HTTP status, and Azure error code. A transport failure records only the exception type in place of response fields. Keep these diagnostics with the signed proof in the private release record. The tiny synthetic record follows the container's locked retention policy. The commands contact only the App Service identity endpoint and Blob Storage and grant no permission to publish Folio.

Verify offline with `python -B -m unittest discover -s tests -p 'test_folio_reservation_proof.py' -v`. The tests use disposable SSH keys, simulated identities and simulated storage. Azure execution is a separate observation.

[App Service managed identity endpoint](https://learn.microsoft.com/en-us/azure/app-service/overview-managed-identity#rest-endpoint-reference) · [Azure Blob conditional headers](https://learn.microsoft.com/en-us/rest/api/storageservices/specifying-conditional-headers-for-blob-service-operations)
