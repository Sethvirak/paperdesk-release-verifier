import subprocess
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from test_folio_maintenance_handoff import NOW, TARGET, evidence, serialized
from test_folio_maintenance_publisher import CONTEXT, closed_maintenance_approval_fixtures

import folio_maintenance_owner_approval as owner
from folio_maintenance_publish import phase_digest


class OwnerApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = tempfile.TemporaryDirectory()
        cls.addClassCleanup(fixture.cleanup)
        cls.private_keys = [Path(fixture.name) / label for label in ("owner", "other")]
        for key in cls.private_keys:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           capture_output=True, check=True, timeout=10)

    def setUp(self):
        closed_maintenance_approval_fixtures(self)
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.env = {**CONTEXT, "FOLIO_MAINTENANCE_MODE": "review-owner-phase", "GITHUB_SHA": TARGET}
        release, *_ = evidence()
        self.release = release
        self.plan = {
            "schemaVersion": 1,
            "handoffPlanSha256": owner.handoff.handoff_digest(release),
            "writerReceiptSha256": "a" * 64,
            "installedManifestSha256": "b" * 64,
            "writerHoldId": "33333333-3333-3333-3333-333333333333",
            "notBefore": "2026-01-01T12:20:00Z",
            "expiresAt": "2026-01-01T12:28:00Z",
        }
        self.clock = self.enterContext(patch.object(owner.handoff, "utc_now", return_value=NOW))
        self.trust = self.root / "trust.json"
        self.enterContext(patch.object(owner, "TRUST", self.trust))
        key = " ".join(self.private_keys[0].with_suffix(".pub").read_text().split()[:2])
        self.write(self.trust.name, {"schemaVersion": 1, "publicKey": key})
        self.record = {
            "schemaVersion": 1,
            "mode": "solo-owner",
            "phase": "upload",
            "repositoryId": CONTEXT["GITHUB_REPOSITORY_ID"],
            "repositoryOwnerId": CONTEXT["GITHUB_REPOSITORY_OWNER_ID"],
            "runId": CONTEXT["GITHUB_RUN_ID"],
            "workflowSha": CONTEXT["CONTROL_WORKFLOW_SHA"],
            "handoffPlanSha256": self.plan["handoffPlanSha256"],
            "phasePlanSha256": phase_digest("upload", self.plan),
            "notBefore": self.plan["notBefore"],
            "expiresAt": self.plan["expiresAt"],
        }
        self.write("handoff.json", release)
        self.write("phase.json", self.plan)

    def write(self, name, value):
        path = self.root / name
        path.write_bytes(serialized(value))
        return path

    def sign(self, phase="upload", key=0, namespace=None):
        record_file = self.write("owner-approval.json", self.record)
        record_file.with_suffix(".json.sig").unlink(missing_ok=True)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(self.private_keys[key]), "-n",
             namespace or f"{owner.NAMESPACE}-{phase}", str(record_file)],
            capture_output=True, check=True, timeout=10,
        )

    def test_owner_can_sign_each_phase_independently(self):
        self.sign()
        upload = owner.verify_owner_phase("upload", self.root, self.env)
        self.assertEqual(upload["status"], "FOLIO_OWNER_PHASE_SIGNATURE_VERIFIED")
        self.assertFalse(upload["publishAuthorized"])

        activation = {
            key: value for key, value in self.plan.items() if key not in {"installedManifestSha256", "writerHoldId"}
        }
        activation.update(uploadPlanSha256=upload["phasePlanSha256"], installedReceiptSha256="d" * 64,
                          runtimeStartupSha256="e" * 64)
        self.record.update(phase="activation", phasePlanSha256=phase_digest("activation", activation))
        self.write("phase.json", activation)
        self.write("owner-approval.json", self.record)
        with self.assertRaisesRegex(owner.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            owner.verify_owner_phase("activation", self.root, self.env)
        self.sign("activation")
        self.assertEqual(owner.verify_owner_phase("activation", self.root, self.env)["phase"], "activation")

    def test_refuses_other_key_wrong_namespace_and_edited_signed_bytes(self):
        self.sign(key=1)
        with self.assertRaisesRegex(owner.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            owner.verify_owner_phase("upload", self.root, self.env)
        self.sign(namespace="different-operation")
        with self.assertRaisesRegex(owner.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            owner.verify_owner_phase("upload", self.root, self.env)
        self.sign()
        with (self.root / "owner-approval.json").open("ab") as stream:
            stream.write(b" ")
        with self.assertRaisesRegex(owner.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            owner.verify_owner_phase("upload", self.root, self.env)

    def test_refuses_rerun_different_candidate_or_workflow_and_expired_approval(self):
        self.sign()
        cases = (
            ({"GITHUB_RUN_ATTEMPT": "2"}, "MAINTENANCE_PUBLISHER_INVALID_REVIEW_CONTEXT"),
            ({"GITHUB_RUN_ID": "99"}, "FOLIO_OWNER_APPROVAL_SCOPE_MISMATCH"),
            ({"GITHUB_SHA": "a" * 40}, "FOLIO_OWNER_CANDIDATE_DIFFERS_FROM_CALLER"),
            ({"CONTROL_WORKFLOW_SHA": "d" * 40, "CONTROL_WORKFLOW_REF": "unsupported/workflow@refs/heads/main"},
             "MAINTENANCE_PUBLISHER_IMMUTABLE_WORKFLOW_REQUIRED"),
        )
        for env, error in cases:
            with self.subTest(env=env), self.assertRaisesRegex(owner.Refusal, error):
                owner.verify_owner_phase("upload", self.root, {**self.env, **env})
        self.clock.return_value = NOW + timedelta(minutes=7)
        with self.assertRaisesRegex(owner.Refusal, "PHASE_OUTSIDE_WINDOW"):
            owner.verify_owner_phase("upload", self.root, self.env)

    def test_refuses_modified_evidence_and_no_trusted_owner_key(self):
        self.sign()
        self.write("phase.json", {**self.plan, "writerReceiptSha256": "f" * 64})
        with self.assertRaisesRegex(owner.Refusal, "PHASE_APPROVAL_DIGEST_MISMATCH"):
            owner.verify_owner_phase("upload", self.root, self.env)
        self.write("phase.json", self.plan)
        self.write(self.trust.name, {"schemaVersion": 1, "publicKey": None})
        with self.assertRaisesRegex(owner.Refusal, "FOLIO_OWNER_SIGNER_NOT_ENROLLED"):
            owner.verify_owner_phase("upload", self.root, self.env)

    def test_archived_phase_binds_the_signed_caller_and_independently_verified_package(self):
        caller = "c" * 40
        release = self.release["releasePlan"]
        release["sourceRunAttempt"] = "1"
        self.plan["handoffPlanSha256"] = owner.handoff.handoff_digest(self.release)
        self.write("handoff.json", self.release)
        self.write("phase.json", self.plan)
        self.record.update(callerSha=caller, handoffPlanSha256=self.plan["handoffPlanSha256"],
                           phasePlanSha256=phase_digest("upload", self.plan))
        env = {
            **self.env,
            "GITHUB_SHA": caller,
            "FOLIO_MAINTENANCE_MODE": owner.ARCHIVED_OWNER_MODE,
            "FOLIO_CANDIDATE_SHA": release["candidateSha"],
            "FOLIO_CANDIDATE_SOURCE_RUN_ID": release["sourceRunId"],
            "FOLIO_REVIEWED_ARCHIVE_SHA256": release["archiveSha256"],
            "FOLIO_REVIEWED_ZIP_SHA256": self.release["preparedZipSha256"],
        }
        candidate = self.root / "candidate"
        self.sign()

        with patch("folio_maintenance_candidate.review_candidate_package") as verify_package:
            for key, value in (
                ("FOLIO_CANDIDATE_SHA", "d" * 40),
                ("FOLIO_CANDIDATE_SOURCE_RUN_ID", "222"),
                ("FOLIO_REVIEWED_ARCHIVE_SHA256", "2" * 64),
                ("FOLIO_REVIEWED_ZIP_SHA256", "e" * 64),
            ):
                with self.subTest(key=key), self.assertRaisesRegex(owner.Refusal, "ARCHIVED_PACKAGE_SCOPE_MISMATCH"):
                    owner.verify_owner_phase("upload", self.root, {**env, key: value}, candidate)
            with self.assertRaisesRegex(owner.Refusal, "APPROVAL_SCOPE_MISMATCH"):
                owner.verify_owner_phase("upload", self.root, {**env, "GITHUB_SHA": "f" * 40}, candidate)
            with self.assertRaisesRegex(owner.Refusal, "ARCHIVED_PACKAGE_SCOPE_MISMATCH"):
                owner.verify_owner_phase("upload", self.root, env)
            verify_package.assert_not_called()

            verify_package.side_effect = owner.Refusal("FOLIO_REVIEWED_ZIP_DIGEST_MISMATCH")
            with self.assertRaisesRegex(owner.Refusal, "REVIEWED_ZIP_DIGEST_MISMATCH"):
                owner.verify_owner_phase("upload", self.root, env, candidate)
            verify_package.side_effect = None
            result = owner.verify_owner_phase("upload", self.root, env, candidate)
            self.assertFalse(result["publishAuthorized"])
            package_dir, output, context = verify_package.call_args.args
            self.assertEqual(package_dir, candidate)
            self.assertEqual(output.name, "folio-onedeploy.zip")
            self.assertEqual(context, env)


if __name__ == "__main__":
    unittest.main()
