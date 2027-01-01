# Folio reservation proof with Azure Container Apps Jobs

Use one internal Consumption environment with separate manual jobs for reservation and readback. Each job has its own system-assigned identity, a single replica and a three-minute limit. The jobs use the signed synthetic proof in [the existing verifier](folio-reservation-provider-proof.md). The proof produces reservation evidence for review. Authorize a live upload through the separately reviewed [Folio publisher](folio-maintenance-publisher.md).

## Prepare the private environment

- Use a dedicated Azure subnet delegated to Container Apps and an approved Storage service endpoint. The reservation storage stays default-deny. Review the new subnet's access rule, retain ingress restrictions, and verify the existing locked container policy. Keep the network allowlist and the two container assignments narrowly scoped.
- Build the proof container from the reviewed verifier revision with `provider/folio-reservation-job.Dockerfile`. Record the resulting registry digest and use that full image reference in `provider/folio-reservation-jobs.arm.json`. Verify the manifest and the deployed image before starting either job. Use the task's existing approved logs destination with receipt-only retention.
- After provisioning read back both job identities. Bind the writer to Blob create permission with an Azure condition for the synthetic proof prefix. Give the reader permission to read individual proof blobs in that prefix. Verify the assignments and absence of additional grants before proof execution. Before signing, verify that both jobs can reach the storage endpoint with their distinct identities using a read-only provider preflight. [Supported Azure Blob conditions](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-auth-abac-attributes)
- Keep the manual start permission with the scoped operator who is trusted to use the particular job identity. Azure job starts can override the execution image or command. Verify the execution configuration and exact image digest. Keep secrets and any publishing permissions outside both jobs.

Azure lists no idle compute charges for Consumption jobs. The environment's managed networking can incur hourly load-balancer and IP charges. Provision it for the authorized proof and release window and retire the dedicated resources after evidence custody is complete. Verify the intended billing resources before provisioning. [Job pricing](https://azure.microsoft.com/en-us/pricing/details/container-apps/) · [Container Apps network charges](https://learn.microsoft.com/en-us/azure/container-apps/custom-virtual-networks)

## Execute the synthetic proof

Obtain the enrolled owner's signature on a current reservation approval that names the two job principal IDs. Use a fresh synthetic proof UUID and the same 15-minute limit as the existing reservation verifier.

Run the `reserve` job with the exact base64-encoded approval bytes in `FOLIO_PROOF_APPROVAL_B64` and the corresponding SSH signature in `FOLIO_PROOF_SIGNATURE_B64`. Collect the one structured receipt associated with that run. Then run the `readback` job with the same two values and the base64-encoded writer receipt in `FOLIO_PROOF_WRITER_RECEIPT_B64`. Require the matching proof ID, approval hash, ETag and distinct Azure request IDs before admitting the proof. Inspect an uncertain result through the separately scoped reader before a new attempt. [Azure job execution options](https://learn.microsoft.com/en-us/azure/container-apps/jobs#override-job-configuration)

GitHub build and package verification remain bound to the candidate source commit. Any new publisher workflow must bind its own exact caller revision and the previously reviewed candidate artifact separately, and must pass the existing package and owner approval checks before obtaining Azure publishing authority. Keep the proof run and production deployment receipts in their respective evidence records.
