# Folio maintenance publisher source review

This branch contains the reusable maintenance workflow, a caller and closed-approval guard, and a ZIP transfer argument builder. Its workflow accepts review mode only. The publishing job is disabled and has no OIDC permission, Azure login or provider command. The transfer builder verifies the ZIP hash before returning arguments. The review workflow never invokes the builder or transfers a file.

The review job accepts only the dedicated application caller on `main`, a manual dispatch on its first attempt, and this reusable workflow at an exact commit. It checks the existing handoff, phase and legacy approval files and refuses armed records. The normal caller and legacy deployment flags remain outside this change.

## Future activation boundary

- Finish the separately reviewed writer once the exact FIC binding, protected environment and durable one-time execution record are approved. Re-pin the resulting signed activation revision. Keep this source-review revision outside the Azure allowlist.
- A credential-free job validates the exact signed handoff and upload decision before scheduling a job that can request a writer token. The maintenance readback uses an independently scoped Azure reader. The writer binds the live active deployment, candidate and rollback ZIPs, signed digest, fresh writer evidence and one-use reservation to the exact upload. Keep future token claims and the expiration check tied to the correct workflow, run and caller.
- The protected transfer targets only the existing Folio App Service. Cleanup and restart are disabled. The protected workflow must reconcile a completed or uncertain transfer by observing the installed deployment and package before any retry. Startup and any rollback upload need separate authorization and evidence. [Maintenance handoff](folio-maintenance-handoff.md) · [Upload verifier](folio-maintenance-publish.md)

## Offline verification

Run `python3 -B -m unittest discover -s tests -p 'test_folio_maintenance_publisher.py' -v` from the verifier source. The tests use fictional caller context and verify transfer argument construction without executing an Azure command. The normal approval files remain closed.
