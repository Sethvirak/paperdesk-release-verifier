"""Exercise the transfer gate and one-request transport without a provider connection."""

import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, MagicMock, Mock

from test_folio_maintenance_publisher import CONTEXT, closed_maintenance_approval_fixtures
from test_folio_maintenance_handoff import DEPLOYMENT, OTHER_DEPLOYMENT, NOW, TARGET, digest, evidence, serialized
import folio_maintenance_transfer as transfer
from verify_folio_pilot_azure import Refusal


class FolioMaintenanceTransferTests(unittest.TestCase):
    def setUp(self):
        closed_maintenance_approval_fixtures(self)
        self.env = {
            **CONTEXT,
            "CONTROL_WORKFLOW_REF": f"{transfer.TRANSFER_WORKFLOW}@{CONTEXT['CONTROL_WORKFLOW_SHA']}",
            "FOLIO_MAINTENANCE_MODE": transfer.ARCHIVED_OWNER_MODE,
            "FOLIO_ACTIVE_PUBLISHER_SHA": CONTEXT["CONTROL_WORKFLOW_SHA"],
            transfer.handoff.PROBE_AUDIENCE_ENV: "api://44444444-4444-4444-8444-444444444444",
            "FOLIO_PILOT_READER_CLIENT_ID": "11111111-1111-4111-8111-111111111111",
            "FOLIO_MAINTENANCE_PUBLISHER_CLIENT_ID": "22222222-2222-4222-8222-222222222222",
            "FOLIO_PILOT_AZURE_TENANT_ID": "33333333-3333-4333-8333-333333333333",
            "FOLIO_PILOT_AZURE_SUBSCRIPTION_ID": "9c4e0d0d-602f-4cde-84bd-337250e5b64c",
        }

    def test_unapproved_workflow_or_same_principal_stops_before_azure(self):
        for env, reason in (
            ({**self.env, "FOLIO_ACTIVE_PUBLISHER_SHA": ""}, "FOLIO_PUBLISHER_REVISION_NOT_APPROVED"),
            ({**self.env, "FOLIO_MAINTENANCE_PUBLISHER_CLIENT_ID": self.env["FOLIO_PILOT_READER_CLIENT_ID"]},
             "UNEXPECTED_FOLIO_PUBLISHER_IDENTITY"),
            ({**self.env, "GITHUB_RUN_ATTEMPT": "2"}, "MAINTENANCE_PUBLISHER_INVALID_REVIEW_CONTEXT"),
            ({**self.env, "CONTROL_WORKFLOW_REF": CONTEXT["CONTROL_WORKFLOW_REF"]},
             "UNEXPECTED_FOLIO_TRANSFER_WORKFLOW"),
            ({**self.env, transfer.handoff.PROBE_AUDIENCE_ENV: ""}, "INVALID_FOLIO_MAINTENANCE_PROBE_AUDIENCE"),
        ):
            with self.subTest(reason=reason), patch.object(transfer, "verify_reservation") as reservation:
                with self.assertRaisesRegex(Refusal, reason):
                    transfer.publish(SimpleNamespace(), env)
                reservation.assert_not_called()

    def test_no_token_exchange_without_independent_execution_evidence(self):
        paths = SimpleNamespace(owner_evidence="evidence", verified_candidate="candidate", provider_scope="scope",
                                writer_execution="writer", reader_execution="reader", preflight="preflight")
        with patch.object(transfer, "verify_reservation", return_value={"publishAuthorized": False}), \
             patch.object(transfer, "publisher_bearer") as bearer, patch.object(transfer, "send_once") as send:
            with self.assertRaisesRegex(Refusal, "FOLIO_TRANSFER_PROVIDER_EVIDENCE_MISSING"):
                transfer.publish(paths, self.env)
            bearer.assert_not_called()
            send.assert_not_called()

    def test_preflight_is_required_before_azure_reservation_checks(self):
        paths = SimpleNamespace(owner_evidence="evidence", verified_candidate="candidate", provider_scope="scope",
                                preflight=None)
        with patch.object(transfer, "verify_reservation") as reservation:
            with self.assertRaisesRegex(Refusal, "FOLIO_TRANSFER_NEEDS_GITHUB_PREFLIGHT"):
                transfer.publish(paths, self.env)
        reservation.assert_not_called()

    def test_workflow_requires_a_separate_observer_preflight_before_publish(self):
        source = (Path(transfer.__file__).resolve().parents[1] / ".github/workflows/folio-maintenance-transfer.yml")
        _, preflight = source.read_text(encoding="utf-8").split("\n  preflight:\n")
        preflight, publish = preflight.split("\n  publish:\n")
        self.assertIn("environment: paperdesk-folio-maintenance-preflight\n", preflight)
        self.assertIn("env: &transfer_inputs", preflight)
        self.assertIn("FOLIO_REVIEWED_BACKEND_SHA256: " + "$" + "{{ vars.FOLIO_REVIEWED_BACKEND_SHA256 }}", preflight)
        self.assertIn("env: *transfer_inputs", publish)
        self.assertIn("folio_maintenance_publish.py prepare-reservation", preflight)
        self.assertNotIn("await-reservation", preflight)
        self.assertNotIn("FOLIO_MAINTENANCE_PUBLISHER_CLIENT_ID", preflight)
        self.assertIn("environment: paperdesk-folio-maintenance-publish\n", publish)
        self.assertIn("needs: [review, preflight]", publish)
        self.assertIn("artifact-ids: " + "$" + "{{ needs.preflight.outputs.artifact_id }}", publish)
        self.assertLess(publish.index("await-reservation"), publish.index("*observer_login"))
        self.assertLess(publish.index("cmp -s"), publish.index("folio_maintenance_transfer.py"))

    def test_preflight_packages_are_prepared_before_the_fresh_writer_receipt(self):
        source = Path(transfer.__file__).resolve().parents[1] / ".github/workflows/folio-maintenance-transfer.yml"
        _, preflight = source.read_text(encoding="utf-8").split("\n  preflight:\n")
        preflight, publish = preflight.split("\n  publish:\n")
        self.assertNotIn("needs: review", preflight)
        self.assertLess(preflight.index("folio_maintenance_candidate.py source"), preflight.index("Prepare reviewed packages"))
        self.assertLess(preflight.index("Prepare reviewed packages"), preflight.index("Await signed owner evidence after package preparation"))
        self.assertLess(preflight.index("Sign in as the separately scoped Azure observer"),
                        preflight.index("Await signed owner evidence after package preparation"))
        self.assertLess(preflight.index("folio_maintenance_evidence.py await"),
                        preflight.index("folio_maintenance_publish.py prepare-reservation"))
        self.assertLess(preflight.index("Require the independent owner review before issuing a reservation"),
                        preflight.index("folio_maintenance_publish.py prepare-reservation"))
        self.assertIn("rollback_digest: ${{ steps.bound_rollback.outputs.digest }}", preflight)
        self.assertLess(preflight.index("folio_maintenance_publish.py prepare-reservation"),
                        preflight.index("id: bound_rollback"))
        self.assertIn("EXPECTED: ${{ needs.preflight.outputs.rollback_digest }}", publish)
        self.assertLess(publish.index("*prepare_packages"), publish.index("sha256sum --check --status"))
        self.assertLess(publish.index("sha256sum --check --status"), publish.index("await-reservation"))
        for output in ("owner_artifact_id", "owner_producer_run_id", "runtime_artifact_id", "receipt_artifact_id"):
            self.assertIn(f"needs.review.outputs.{output} == needs.preflight.outputs.{output}", publish)
        self.assertIn("needs.review.outputs.owner_phase_verified == 'true'", publish)

    def test_one_post_to_exact_kudu_host_for_each_transport_attempt(self):
        for status in (200, 202, 403, 503):
            with self.subTest(status=status), patch.object(transfer, "HTTPSConnection") as dial:
                connection = dial.return_value
                connection.getresponse.return_value.status = status
                connection.getresponse.return_value.getheader.return_value = OTHER_DEPLOYMENT
                archive = io.BytesIO(b"fixture zip")
                self.assertEqual(transfer.send_once("fixture-token", archive, 11), (status, OTHER_DEPLOYMENT))
                connection.getresponse.return_value.getheader.assert_called_once_with("SCM-DEPLOYMENT-ID")
                dial.assert_called_once_with(
                    "paperdesk-folio-mw-20261228-bzexeugth4gfedhx.scm.malaysiawest-01.azurewebsites.net",
                    timeout=1200,
                )
                connection.request.assert_called_once_with(
                    "POST", "/api/publish?type=zip&clean=false&restart=false&async=true&trackDeploymentProgress=true",
                    body=archive,
                    headers={"Authorization": "Bearer fixture-token", "Content-Type": "application/zip",
                             "Content-Length": "11"},
                )
                connection.close.assert_called_once_with()

    def test_verified_transfer_uses_the_signed_zip_without_claiming_activation(self):
        release, _, migration, _, package, _ = evidence()
        handoff_digest = transfer.handoff.handoff_digest(release)
        held = {
            "schemaVersion": 1, "writerHoldId": "33333333-3333-4333-8333-333333333333",
            "handoffPlanSha256": handoff_digest, "deploymentId": DEPLOYMENT,
            "schemaContractSha256": release["afterSchemaContractSha256"], "observedAt": "2026-01-01T12:20:15Z",
            "pausedSince": migration["writersPausedSince"], "runtimeSessions": 0, "state": "writers-fenced",
        }
        phase = {
            "schemaVersion": 1, "handoffPlanSha256": handoff_digest, "writerHoldId": held["writerHoldId"],
            "writerReceiptSha256": digest(serialized(held)), "installedManifestSha256": "e" * 64,
            "notBefore": "2026-01-01T12:20:00Z", "expiresAt": "2026-01-01T12:28:00Z",
        }
        record = {"deploymentId": DEPLOYMENT, "phasePlanSha256": transfer.phase_digest("upload", phase),
                  "handoffPlanSha256": handoff_digest, "candidateZipSha256": digest(package), "candidateSha": TARGET}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = SimpleNamespace(owner_evidence=root, verified_candidate=root, provider_scope=root / "scope",
                                    writer_execution="writer", reader_execution="reader", preflight=root / "preflight",
                                    writer_refresh=root / "refresh", azure_executions=root / "executions",
                                    rollback_zip=root / "rollback.zip", report_dir=root / "observation")
            for name, contents in {"plan": phase, "handoff": release, "writer": held, "migration": migration,
                                   "record": record, "candidate_zip": package}.items():
                path = root / ("verified.zip" if name == "candidate_zip" else f"{name}.json")
                path.write_bytes(contents if isinstance(contents, bytes) else serialized(contents))
                setattr(paths, name, path)
            receipt = {"recordSha256": digest(serialized(record)),
                       "azureExecutionsVerified": {"writer": "writer", "reader": "reader"}}

            def submitted(token, archive, length):
                self.assertEqual(token, "fixture-token")
                self.assertEqual(archive.read(), package)
                self.assertEqual(length, len(package))
                return 202, None

            with patch("builtins.print"), patch.object(transfer, "verify_reservation", return_value=receipt), \
                 patch.object(transfer, "verify_for_transfer",
                              return_value=(held, transfer.handoff.approval_time(phase["notBefore"]))) as refresh, \
                 patch.object(transfer.handoff, "utc_now", return_value=NOW), \
                 patch.object(transfer.handoff, "require_readback") as hold, \
                 patch.object(transfer, "require_writer_site", return_value={DEPLOYMENT}) as site, \
                 patch.object(transfer.inventory, "compare", return_value=(None, {})), \
                 patch.object(transfer, "reconcile", return_value=OTHER_DEPLOYMENT) as observe, \
                 patch.object(transfer, "recovery_control", return_value=MagicMock()) as control_factory, \
                 patch.object(transfer, "claim_transfer"), \
                 patch.object(transfer, "complete_transfer"), \
                 patch.object(transfer, "publisher_bearer", return_value="fixture-token") as bearer, \
                 patch.object(transfer, "send_once", side_effect=submitted) as send:
                control_factory.return_value.fence.return_value.__enter__.return_value = Mock(spec=["assert_held"])
                self.assertEqual(transfer.publish(paths, self.env, check_only=True), receipt)
                refresh.assert_not_called()
                bearer.assert_not_called()
                send.assert_not_called()
                refresh.side_effect = Refusal("WRITER_RECEIPT_EXPIRED")
                with self.assertRaisesRegex(Refusal, "WRITER_RECEIPT_EXPIRED"):
                    transfer.publish(paths, self.env)
                bearer.assert_not_called()
                send.assert_not_called()
                refresh.reset_mock()
                refresh.side_effect = None
                result = transfer.publish(paths, self.env)
                observe.assert_called_once()
                send.assert_called_once()
                bearer.assert_called_once()
                refresh.assert_called_once()
                hold.assert_called_once_with(self.env, DEPLOYMENT)
                site.assert_called_once_with("fixture-token", self.env["FOLIO_PILOT_AZURE_SUBSCRIPTION_ID"], DEPLOYMENT)
                for i, outcome in enumerate([TimeoutError("sensitive"), (504, None), (403, None)]):
                    paths.report_dir = root / str(i)
                    send.reset_mock()
                    observe.reset_mock()
                    send.side_effect = [outcome]
                    with self.assertRaisesRegex(Refusal, "TRANSFER_RESPONSE_UNCONFIRMED"):
                        transfer.publish(paths, self.env)
                    send.assert_called_once()
                    self.assertEqual(observe.call_count, int(i != 2))
                    raw = (paths.report_dir / "transfer.json").read_text()
                    self.assertNotIn("fixture-token", raw)
                    self.assertNotIn("sensitive", raw)
                    self.assertIn("RECONCILIATION_REQUIRED", raw)
            self.assertEqual(result["status"], "FOLIO_PROVIDER_COMPLETE_AWAITING_INDEPENDENT_INVENTORY")
            self.assertEqual(result["candidateSha"], TARGET)
            self.assertFalse(result["activationAuthorized"])
            self.assertFalse(result["retryAuthorized"])
