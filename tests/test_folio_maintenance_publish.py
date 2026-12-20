import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_folio_maintenance_handoff import DEPLOYMENT, NOW, OTHER_DEPLOYMENT, SITE, TARGET, digest, evidence, serialized

import folio_maintenance_publish as gate

HOLD_ID = "33333333-3333-3333-3333-333333333333"


class PublishPhaseTests(unittest.TestCase):
    def setUp(self):
        handoff, baseline, migration, rollback, candidate_zip, rollback_zip = evidence()
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.handoff = handoff
        handoff_digest = gate.handoff.handoff_digest(handoff)
        self.upload_writer = {
            "schemaVersion": 1, "writerHoldId": HOLD_ID, "handoffPlanSha256": handoff_digest,
            "deploymentId": DEPLOYMENT, "schemaContractSha256": handoff["afterSchemaContractSha256"],
            "observedAt": "2026-01-01T12:20:15Z", "pausedSince": migration["writersPausedSince"],
            "runtimeSessions": 0, "state": "writers-fenced",
        }
        self.upload = {
            "schemaVersion": 1, "handoffPlanSha256": handoff_digest, "writerHoldId": HOLD_ID,
            "writerReceiptSha256": digest(serialized(self.upload_writer)), "installedManifestSha256": "e" * 64,
            "notBefore": "2026-01-01T12:20:00Z", "expiresAt": "2026-01-01T12:28:00Z",
        }
        self.installed = {
            "schemaVersion": 1, "uploadPlanSha256": gate.phase_digest("upload", self.upload),
            "previousDeploymentId": DEPLOYMENT, "deploymentId": OTHER_DEPLOYMENT, "candidateSha": TARGET,
            "candidateZipSha256": handoff["preparedZipSha256"], "installedManifestSha256": "e" * 64,
            "observedAt": "2026-01-01T12:21:00Z", "state": "installed-under-maintenance",
        }
        self.activation_writer = {
            **self.upload_writer, "deploymentId": OTHER_DEPLOYMENT, "observedAt": "2026-01-01T12:21:45Z",
        }
        self.activation = {
            "schemaVersion": 1, "handoffPlanSha256": handoff_digest,
            "writerReceiptSha256": digest(serialized(self.activation_writer)),
            "uploadPlanSha256": self.installed["uploadPlanSha256"],
            "installedReceiptSha256": digest(serialized(self.installed)),
            "runtimeStartupSha256": digest(b"npm start"),
            "notBefore": "2026-01-01T12:21:30Z", "expiresAt": "2026-01-01T12:31:00Z",
        }
        common = {
            "handoff": self.write("handoff", handoff),
            "migration": self.write("migration", migration),
        }
        self.upload_paths = SimpleNamespace(
            **common, plan=self.write("upload", self.upload), writer=self.write("upload_writer", self.upload_writer),
            baseline=self.write("baseline", baseline), rollback=self.write("rollback", rollback),
            candidate_zip=self.write("candidate.zip", candidate_zip), rollback_zip=self.write("rollback.zip", rollback_zip),
        )
        self.activation_paths = SimpleNamespace(
            **common, plan=self.write("activation", self.activation),
            writer=self.write("activation_writer", self.activation_writer), upload_plan=self.upload_paths.plan,
            installed=self.write("installed", self.installed),
        )
        self.approval = {
            "schemaVersion": 1, "upload": gate.phase_digest("upload", self.upload),
            "activation": gate.phase_digest("activation", self.activation),
        }
        self.approval_path = self.write("approval", self.approval)
        self.enterContext(patch.object(gate, "APPROVAL", self.approval_path))
        self.enterContext(patch.object(gate.handoff, "APPROVAL", self.write(
            "handoff_approval", {"schemaVersion": 1, "approval": {"planSha256": handoff_digest}},
        )))
        self.clock = self.enterContext(patch.object(gate.handoff, "utc_now", return_value=NOW))
        self.readback = self.enterContext(patch.object(gate.handoff, "require_readback"))

    def write(self, name, value):
        path = self.root / name
        path.write_bytes(value if isinstance(value, bytes) else serialized(value))
        return path

    def approve_fixture_activation(self):
        self.write("activation", self.activation)
        self.approval["activation"] = gate.phase_digest("activation", self.activation)
        self.write("approval", self.approval)

    def test_empty_record_cannot_trigger_provider_readback(self):
        self.write("approval", {"schemaVersion": 1, "upload": None, "activation": None})
        with self.assertRaisesRegex(gate.Refusal, "PHASE_APPROVAL_MISSING"):
            gate.verify_phase("check-upload", self.upload_paths, {})
        self.readback.assert_not_called()

    def test_upload_uses_base_maintenance_gate_and_disallows_clean_and_restart(self):
        result = gate.verify_phase("check-upload", self.upload_paths, {})
        self.readback.assert_called_once_with({}, DEPLOYMENT)
        self.assertEqual(result["expectedTransfer"], {"type": "zip", "clean": False, "restart": False})
        self.assertEqual(result["reservationHeaders"]["If-None-Match"], "*")
        self.assertEqual(result["candidateSha"], TARGET)
        self.assertNotIn("publish_authorized", result)

    def test_signed_upload_runs_full_preflight_with_legacy_approvals_closed(self):
        paths = self.upload_paths
        paths.owner_evidence = self.root / "owner"
        paths.verified_candidate = self.root / "verified-candidate"
        audience = "api://44444444-4444-4444-8444-444444444444"
        env = {"FOLIO_MAINTENANCE_MODE": "review-archived-owner-phase", gate.handoff.PROBE_AUDIENCE_ENV: audience,
               "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "CONTROL_WORKFLOW_SHA": "f" * 40}
        signed = {"phasePlanSha256": self.approval["upload"], "ownerApprovalSha256": "8" * 64}
        self.write("approval", {"schemaVersion": 1, "upload": None, "activation": None})
        self.write("handoff_approval", {"schemaVersion": 1, "approval": None})
        with patch("folio_maintenance_owner_approval.verify_owner_phase", return_value=signed) as signature:
            result = gate.verify_phase("check-upload", paths, env)
            signature.assert_called_once_with("upload", paths.owner_evidence, env, paths.verified_candidate)
            self.readback.assert_called_once_with(env, DEPLOYMENT)
            self.assertEqual(result["ownerApprovalSha256"], signed["ownerApprovalSha256"])
            self.assertEqual(result["maintenanceProbeAudience"], audience)
            self.assertFalse(result["publishAuthorized"])

            record, _ = gate.checked_reservation(paths, env)
            self.assertEqual(record["deploymentId"], DEPLOYMENT)
            self.assertEqual(record["phasePlanSha256"], signed["phasePlanSha256"])

            self.readback.reset_mock()
            signature.return_value = {**signed, "phasePlanSha256": "9" * 64}
            with self.assertRaisesRegex(gate.Refusal, "SIGNED_FOLIO_UPLOAD_PHASE_MISMATCH"):
                gate.verify_phase("check-upload", paths, env)
            self.readback.assert_not_called()

            signature.side_effect = gate.Refusal("FOLIO_OWNER_SIGNATURE_INVALID")
            with self.assertRaisesRegex(gate.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
                gate.verify_phase("check-upload", paths, env)
            self.readback.assert_not_called()

    def test_reservation_path_is_shared_by_all_uploads_for_one_live_deployment(self):
        release = self.handoff["releasePlan"]
        slot = gate.reservation_path(release)
        self.assertRegex(slot, r"^folio-maintenance/used-slots/v1/[a-f0-9]{64}\.json$")
        for changes in ({"operation": "rollback"}, {"archiveSha256": "a" * 64}, {"sourceRunId": "234"}):
            self.assertEqual(gate.reservation_path({**release, **changes}), slot)
        self.assertNotEqual(gate.reservation_path({**release, "expectedDeploymentId": OTHER_DEPLOYMENT}), slot)

    def test_reservation_requires_exact_readback_and_separate_observations(self):
        env = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "CONTROL_WORKFLOW_SHA": "f" * 40}
        record, _ = gate.checked_reservation(self.upload_paths, env)
        self.assertEqual(record["deploymentId"], DEPLOYMENT)
        self.assertEqual(record["operation"], "maintenance-upload")
        self.assertEqual(record["rollbackZipSha256"], self.handoff["rollbackZipSha256"])
        created = {
            "schemaVersion": 1, "path": record["path"], "principalId": DEPLOYMENT, "requestId": HOLD_ID,
            "etag": '"0x0123"', "status": 201, "observedAt": "2026-01-01T12:21:00Z",
        }
        observed = {
            **created, "principalId": OTHER_DEPLOYMENT, "requestId": "44444444-4444-4444-4444-444444444444",
            "status": 200, "observedAt": "2026-01-01T12:21:01Z",
        }
        paths = self.upload_paths
        paths.created = self.write("create", created)
        paths.observed = self.write("readback", observed)
        paths.record = self.write("slot-record", gate.reservation_bytes(record))
        self.assertFalse(gate.verify_reservation(paths, env)["publishAuthorized"])
        for updates, reason in (
            ({"principalId": created["principalId"]}, "RESERVATION_READBACK_NOT_INDEPENDENT"),
            ({"requestId": created["requestId"]}, "RESERVATION_READBACK_NOT_INDEPENDENT"),
            ({"etag": '"0x999"'}, "RESERVATION_READBACK_NOT_INDEPENDENT"),
            ({"path": "folio-maintenance/verification/v1/fixture.json"}, "RESERVATION_OBSERVATION_MISMATCH"),
            ({"observedAt": "2026-01-01T12:20:59Z"}, "RESERVATION_OBSERVATION_OUTSIDE_WINDOW"),
        ):
            with self.subTest(updates=updates):
                self.write("readback", {**observed, **updates})
                with self.assertRaisesRegex(gate.Refusal, reason):
                    gate.verify_reservation(paths, env)
        self.write("readback", observed)
        with self.assertRaisesRegex(gate.Refusal, "RESERVATION_READBACK_MISMATCH"):
            gate.verify_reservation(paths, {**env, "GITHUB_RUN_ID": "234"})
        with self.assertRaisesRegex(gate.Refusal, "INVALID_RESERVATION_RUN"):
            gate.verify_reservation(paths, {**env, "GITHUB_RUN_ATTEMPT": "2"})
        for refused_status in (403, 409, 412, 500):
            self.write("create", {**created, "status": refused_status})
            with self.subTest(refused_status=refused_status):
                with self.assertRaisesRegex(gate.Refusal, "RESERVATION_OBSERVATION_MISMATCH"):
                    gate.verify_reservation(paths, env)

    def test_changed_zip_and_stale_writer_refuse_before_provider_reads(self):
        self.clock.return_value = NOW + timedelta(minutes=2)
        with self.assertRaisesRegex(gate.Refusal, "WRITER_RECEIPT_EXPIRED"):
            gate.verify_phase("check-upload", self.upload_paths, {})
        self.clock.return_value = NOW
        self.upload_paths.candidate_zip.write_bytes(b"changed")
        with self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_PACKAGE_DIGEST_MISMATCH"):
            gate.verify_phase("check-upload", self.upload_paths, {})
        self.readback.assert_not_called()

    def test_transfer_rechecks_original_writer_at_the_exact_provider_bound_preflight(self):
        self.upload["expiresAt"] = "2026-01-01T12:36:00Z"
        self.write("upload", self.upload)
        self.approval["upload"] = gate.phase_digest("upload", self.upload)
        self.write("approval", self.approval)
        paths = self.upload_paths
        paths.owner_evidence = self.root / "owner"
        paths.verified_candidate = self.root / "candidate"
        env = {"FOLIO_MAINTENANCE_MODE": "review-archived-owner-phase",
               gate.handoff.PROBE_AUDIENCE_ENV: "api://44444444-4444-4444-8444-444444444444",
               "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1", "CONTROL_WORKFLOW_SHA": "f" * 40}
        signed = {"phasePlanSha256": self.approval["upload"], "ownerApprovalSha256": "8" * 64}
        with patch("folio_maintenance_owner_approval.verify_owner_phase", return_value=signed):
            preflight, record, _ = gate.reservation_preflight(paths, env)
            paths.preflight = self.write("preflight", preflight)
            paths.record = self.write("record", gate.reservation_bytes(record))
            created = {"schemaVersion": 1, "path": record["path"], "principalId": DEPLOYMENT,
                       "requestId": HOLD_ID, "etag": '"0x0123"', "status": 201, "observedAt": "2026-01-01T12:26:00Z"}
            observed = {**created, "principalId": OTHER_DEPLOYMENT, "status": 200,
                        "requestId": "44444444-4444-4444-8444-444444444444", "observedAt": "2026-01-01T12:26:30Z"}
            paths.created = self.write("created", created)
            paths.observed = self.write("observed", observed)
            paths.provider_scope = self.write("provider_scope", {"schemaVersion": 1, "writer": {}, "reader": {}})
            paths.writer_execution, paths.reader_execution = "writer-job", "reader-job"
            self.clock.return_value = NOW + timedelta(minutes=5)
            with self.assertRaisesRegex(gate.Refusal, "WRITER_RECEIPT_EXPIRED"):
                gate.verify_reservation(paths, env)
            with patch("folio_maintenance_reservation_observer.check_provider_receipts",
                       return_value={"writer": paths.writer_execution, "reader": paths.reader_execution}) as provider:
                receipt = gate.verify_reservation(paths, env, historical_preflight=True)
                self.assertFalse(receipt["publishAuthorized"])
                self.assertEqual(provider.call_args.kwargs["preflight_sha256"], digest(paths.preflight.read_bytes()))
                self.write("preflight", {**preflight, "ownerApprovalSha256": "9" * 64})
                with self.assertRaisesRegex(gate.Refusal, "PREFLIGHT_MISMATCH"):
                    gate.verify_reservation(paths, env, historical_preflight=True)
                self.write("preflight", {**preflight, "checkedAt": "2026-01-01T12:24:00Z"})
                with self.assertRaisesRegex(gate.Refusal, "WRITER_RECEIPT_EXPIRED"):
                    gate.verify_reservation(paths, env, historical_preflight=True)
                self.write("preflight", preflight)
                self.write("created", {**created, "observedAt": "2026-01-01T12:30:01Z"})
                self.write("observed", {**observed, "observedAt": "2026-01-01T12:30:02Z"})
                self.clock.return_value = NOW + timedelta(minutes=9)
                with self.assertRaisesRegex(gate.Refusal, "FOLIO_RESERVATION_PREFLIGHT_EXPIRED"):
                    gate.verify_reservation(paths, env, historical_preflight=True)

    def test_activation_needs_separate_approval_then_reads_new_deployment_in_maintenance(self):
        self.write("approval", {**self.approval, "activation": None})
        with self.assertRaisesRegex(gate.Refusal, "PHASE_APPROVAL_MISSING"):
            gate.verify_phase("check-activation", self.activation_paths, {})
        self.readback.assert_not_called()
        self.write("approval", self.approval)
        result = gate.verify_phase("check-activation", self.activation_paths, {})
        self.readback.assert_called_once_with({}, OTHER_DEPLOYMENT)
        self.assertEqual(result["activeDeploymentId"], OTHER_DEPLOYMENT)
        self.assertNotIn("expectedTransfer", result)

    def test_falsely_matched_installed_receipt_and_same_old_deployment_are_refused(self):
        for key, wrong, error in (
            ("installedManifestSha256", "f" * 64, "INSTALLED_RECEIPT_MISMATCH"),
            ("candidateZipSha256", "f" * 64, "INSTALLED_RECEIPT_MISMATCH"),
            ("previousDeploymentId", OTHER_DEPLOYMENT, "INSTALLED_RECEIPT_MISMATCH"),
            ("deploymentId", DEPLOYMENT, "INSTALLED_DEPLOYMENT_ID_UNCHANGED_OR_INVALID"),
            ("observedAt", "2026-01-01T12:28:00Z", "INSTALLED_RECEIPT_OUTSIDE_WINDOW"),
        ):
            with self.subTest(key=key):
                supplied = {**self.installed, key: wrong}
                self.write("installed", supplied)
                self.activation["installedReceiptSha256"] = digest(serialized(supplied))
                self.approve_fixture_activation()
                with self.assertRaisesRegex(gate.Refusal, error):
                    gate.verify_phase("check-activation", self.activation_paths, {})
        self.readback.assert_not_called()

    def test_activation_requires_same_writer_fence_and_current_target_schema(self):
        for key, wrong, error in (
            ("writerHoldId", OTHER_DEPLOYMENT, "WRITER_HOLD_MISMATCH"),
            ("deploymentId", DEPLOYMENT, "WRITER_HOLD_MISMATCH"),
            ("schemaContractSha256", self.handoff["beforeSchemaContractSha256"], "WRITER_HOLD_MISMATCH"),
            ("runtimeSessions", False, "WRITERS_NOT_FENCED"),
            ("observedAt", "2026-01-01T12:20:00Z", "INVALID_WRITER_RECEIPT_TIME"),
        ):
            with self.subTest(key=key):
                supplied = {**self.activation_writer, key: wrong}
                self.write("activation_writer", supplied)
                self.activation["writerReceiptSha256"] = digest(serialized(supplied))
                self.approve_fixture_activation()
                with self.assertRaisesRegex(gate.Refusal, error):
                    gate.verify_phase("check-activation", self.activation_paths, {})
        self.readback.assert_not_called()

    def test_revoked_or_expired_approval_during_readback_produces_no_receipt(self):
        self.readback.side_effect = lambda *_: self.write("approval", {**self.approval, "activation": None})
        with self.assertRaisesRegex(gate.Refusal, "PHASE_APPROVAL_CHANGED"):
            gate.verify_phase("check-activation", self.activation_paths, {})
        self.readback.side_effect = None
        self.write("approval", self.approval)
        self.clock.side_effect = [NOW, NOW + timedelta(minutes=9)]
        with self.assertRaisesRegex(gate.Refusal, "PHASE_OUTSIDE_WINDOW"):
            gate.verify_phase("check-activation", self.activation_paths, {})

    def test_verify_start_readback_requires_same_deployment_and_reviewed_startup_on_both_sides(self):
        with (
            patch.object(gate, "verify_site", return_value=SITE),
            patch.object(gate, "active_deployment", return_value=OTHER_DEPLOYMENT) as active,
            patch.object(gate.handoff, "read_startup", return_value="npm start") as startup,
            patch.object(gate, "assert_ready") as ready,
        ):
            result = gate.verify_phase("verify-start", self.activation_paths, {})
            self.assertEqual(result["operation"], "verify-start")
            self.assertEqual(active.call_count, 2)
            self.assertEqual(startup.call_count, 2)
            ready.assert_called_once_with(TARGET)
            active.side_effect = [OTHER_DEPLOYMENT, DEPLOYMENT]
            with self.assertRaisesRegex(gate.Refusal, "ACTIVATED_DEPLOYMENT_CHANGED"):
                gate.verify_phase("verify-start", self.activation_paths, {})
            active.side_effect = None
            startup.return_value = gate.handoff.STARTUP
            with self.assertRaisesRegex(gate.Refusal, "ACTIVATED_STARTUP_MISMATCH"):
                gate.verify_phase("verify-start", self.activation_paths, {})
