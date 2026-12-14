import base64
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import folio_single_onedeploy as control
from verify_folio_pilot_azure import verify_claims


CANDIDATE = "1" * 40
LIVE = "2" * 40
DEPLOYMENT = "11111111-1111-1111-1111-111111111111"


class OneDeployTests(unittest.TestCase):
    def test_publish_job_waits_for_authentication_free_approval(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/folio-single-onedeploy.yml").read_text(encoding="utf-8")
        preparation, publish_job = workflow.split("\n  publish:\n", 1)
        self.assertNotIn("id-token: write", preparation)
        self.assertIn("publish_authorized: ${{ steps.approval.outputs.publish_authorized }}", preparation)
        self.assertIn("python3 -B scripts/folio_single_onedeploy.py check-release-approval", preparation)
        self.assertIn("needs.prepare.result == 'success'", publish_job)
        self.assertIn("needs.prepare.outputs.publish_authorized == 'true'", publish_job)
        self.assertLess(publish_job.index("folio_single_onedeploy.py preflight"), publish_job.index("azure/login@"))

    def test_prepare_checks_approval_without_an_oidc_request(self):
        with (
            patch.object(sys, "argv", ["folio_single_onedeploy.py", "check-release-approval"]),
            patch.object(control, "read_approval_json", return_value={"schemaVersion": 1, "approval": None}),
            patch.object(control, "preflight") as oidc,
        ):
            with self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_MISSING"):
                control.main()
            oidc.assert_not_called()

        with (
            patch.object(sys, "argv", ["folio_single_onedeploy.py", "check-release-approval"]),
            patch.object(control, "verify_release_approval") as approval,
            patch.object(control, "preflight") as oidc,
        ):
            control.main()
            approval.assert_called_once()
            oidc.assert_not_called()

    def test_missing_release_approval_stops_before_oidc(self):
        with (
            patch.object(sys, "argv", ["folio_single_onedeploy.py", "preflight"]),
            patch.object(control, "verify_release_approval", side_effect=control.Refusal("RELEASE_APPROVAL_MISSING")),
            patch.object(control, "preflight") as oidc,
        ):
            with self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_MISSING"):
                control.main()
            oidc.assert_not_called()

    def test_approval_binds_the_exact_request_and_validity_window(self):
        env = {
            "OPERATION": "deploy",
            "CANDIDATE_SHA": CANDIDATE,
            "SOURCE_RUN": "123",
            "SOURCE_ATTEMPT": "2",
            "ARCHIVE_SHA256": "a" * 64,
            "EXPECTED_LIVE_SHA": LIVE,
            "EXPECTED_DEPLOYMENT_ID": DEPLOYMENT,
            "SCHEMA_COMPATIBLE": "true",
            "GITHUB_RUN_ATTEMPT": "1",
        }
        window = {"notBefore": "2026-12-14T10:00:00Z", "expiresAt": "2026-12-14T11:00:00Z"}
        plan = {
            **control.PLAN_SCOPE,
            "operation": "deploy",
            "candidateSha": CANDIDATE,
            "sourceRunId": "123",
            "sourceRunAttempt": "2",
            "archiveSha256": "a" * 64,
            "expectedLiveSha": LIVE,
            "expectedDeploymentId": DEPLOYMENT,
            "schemaCompatible": True,
            **window,
        }
        approval = {"schemaVersion": 1, "approval": {"planSha256": control.approval_digest(plan), **window}}
        on_time = datetime(2026, 12, 14, 10, 30, tzinfo=timezone.utc)
        control.require_release_approval(env, approval, on_time)
        with self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_MISSING"):
            control.require_release_approval(env, {"schemaVersion": 1, "approval": None}, on_time)
        for field, changed in (
            ("OPERATION", "rollback"),
            ("CANDIDATE_SHA", "3" * 40),
            ("SOURCE_RUN", "124"),
            ("SOURCE_ATTEMPT", "3"),
            ("ARCHIVE_SHA256", "b" * 64),
            ("EXPECTED_LIVE_SHA", "4" * 40),
            ("EXPECTED_DEPLOYMENT_ID", "22222222-2222-2222-2222-222222222222"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_DIGEST_MISMATCH"):
                control.require_release_approval(env | {field: changed}, approval, on_time)
        with self.assertRaisesRegex(control.Refusal, "OPERATION_NOT_CONFIRMED"):
            control.require_release_approval(env | {"SCHEMA_COMPATIBLE": "false"}, approval, on_time)
        with self.assertRaisesRegex(control.Refusal, "RELEASE_RERUN_REFUSED"):
            control.require_release_approval(env | {"GITHUB_RUN_ATTEMPT": "2"}, approval, on_time)
        for hour in (9, 11):
            with self.subTest(hour=hour), self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_OUTSIDE_WINDOW"):
                control.require_release_approval(env, approval, datetime(2026, 12, 14, hour, tzinfo=timezone.utc))

    def test_legacy_subject_keeps_exact_owner_repo_environment_and_workflow_claims(self):
        sha = "3" * 40
        verifier_ref = f"{control.VERIFIER}@{sha}"
        expected = control.expected_claims({
            "CONTROL_WORKFLOW_SHA": sha,
            "CONTROL_WORKFLOW_REF": verifier_ref,
            "GITHUB_SHA": CANDIDATE,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
        })
        self.assertEqual(expected["sub"], "repo:Sethvirak/MasterDataStructure:environment:paperdesk-folio-single-onedeploy")
        self.assertEqual(expected["job_workflow_ref"], verifier_ref)
        self.assertEqual(expected["repository_id"], "1287744543")
        self.assertEqual(expected["repository_owner_id"], "202535166")
        claims = dict(expected, iat=990, nbf=990, exp=1100)

        def token(overrides):
            body = base64.urlsafe_b64encode(json.dumps(claims | overrides).encode()).decode().rstrip("=")
            return {"value": f"header.{body}.signature"}

        verify_claims(token({}), expected, 1000)
        for field, wrong in (
            ("sub", "repo:Sethvirak/MasterDataStructure:environment:production"),
            ("repository_id", "1"),
            ("repository_owner_id", "2"),
            ("environment", "production"),
            ("ref", "refs/heads/release"),
            ("workflow_ref", "Sethvirak/MasterDataStructure/.github/workflows/other.yml@refs/heads/main"),
            ("job_workflow_ref", f"{control.VERIFIER}@refs/heads/main"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(control.Refusal, "UNEXPECTED_OIDC_CLAIMS"):
                verify_claims(token({field: wrong}), expected, 1000)

    def test_convert_preserves_runtime_and_rejects_unsafe_entries(self):
        for unsafe in (None, "../escape", "link"):
            with self.subTest(unsafe=unsafe), tempfile.TemporaryDirectory() as folder:
                archive = Path(folder) / "runtime.tar.gz"
                package = Path(folder) / "runtime.zip"
                with tarfile.open(archive, "w:gz") as tar:
                    for name, body in {
                        "index.html": b"app",
                        "server/production-backend-server.js": b"server",
                        control.MARKER: CANDIDATE.encode("ascii"),
                    }.items():
                        member = tarfile.TarInfo("./" + name)
                        member.size = len(body)
                        member.mode = 0o755
                        tar.addfile(member, io.BytesIO(body))
                    if unsafe:
                        member = tarfile.TarInfo(unsafe)
                        if unsafe == "link":
                            member.type = tarfile.SYMTYPE
                            member.linkname = "index.html"
                        tar.addfile(member)
                digest = control.sha256(archive)
                if unsafe:
                    with self.assertRaisesRegex(control.Refusal, "UNSAFE_TAR_PATH|UNSUPPORTED_TAR_MEMBER"):
                        control.convert_runtime(archive, package, CANDIDATE, digest)
                else:
                    with self.assertRaisesRegex(control.Refusal, "ARCHIVE_DIGEST_MISMATCH"):
                        control.convert_runtime(archive, package, CANDIDATE, "0" * 64)
                    self.assertEqual(control.convert_runtime(archive, package, CANDIDATE, digest),
                                     control.sha256(package))
                    with zipfile.ZipFile(package) as zipped:
                        self.assertEqual(zipped.read(control.MARKER), CANDIDATE.encode("ascii"))
                        self.assertEqual((zipped.getinfo("index.html").external_attr >> 16) & 0o777, 0o755)

    def test_only_rollback_allows_unavailable_marker_and_never_ignores_mismatch(self):
        with patch.object(control, "live_marker", side_effect=URLError("offline")):
            control.assert_baseline("rollback", LIVE)
            with self.assertRaisesRegex(control.Refusal, "LIVE_MARKER_UNAVAILABLE"):
                control.assert_baseline("deploy", LIVE)
        with patch.object(control, "live_marker", return_value="3" * 40):
            with self.assertRaisesRegex(control.Refusal, "UNEXPECTED_LIVE_RELEASE"):
                control.assert_baseline("rollback", LIVE)

    def test_write_occurs_once_and_requires_the_observed_active_deployment(self):
        next_deployment = "33333333-3333-3333-3333-333333333333"
        env = {
            "OPERATION": "rollback",
            "SCHEMA_COMPATIBLE": "true",
            # A failed partial update can leave the old release marker serving.
            "EXPECTED_LIVE_SHA": CANDIDATE,
            "CANDIDATE_SHA": CANDIDATE,
            "EXPECTED_DEPLOYMENT_ID": DEPLOYMENT,
            "PREPARED_ZIP_SHA256": "a" * 64,
        }
        with (
            patch.object(control, "verify_release_approval") as approval,
            patch.object(control, "sha256", return_value=env["PREPARED_ZIP_SHA256"]),
            patch.object(control, "verify_site", return_value="expected-site"),
            patch.object(control, "active_deployment", side_effect=[next_deployment, DEPLOYMENT, next_deployment]),
            patch.object(control, "assert_baseline") as baseline,
            patch.object(control, "assert_ready") as ready,
            patch.object(control.subprocess, "run") as deploy,
        ):
            with self.assertRaisesRegex(control.Refusal, "ACTIVE_DEPLOYMENT_CHANGED"):
                control.publish(env, Path("verified.zip"))
            deploy.assert_not_called()
            self.assertEqual(control.publish(env, Path("verified.zip"))["oneDeployId"], next_deployment)
            baseline.assert_called_once_with("rollback", CANDIDATE)
            ready.assert_called_once_with(CANDIDATE)
            deploy.assert_called_once()
            self.assertEqual(deploy.call_args.args[0][:3], ["az", "webapp", "deploy"])
            self.assertEqual(approval.call_count, 3)
            arguments = deploy.call_args.args[0]
            self.assertEqual(arguments[arguments.index("--clean") + 1], "false")
            self.assertEqual(arguments[arguments.index("--enable-kudu-warmup") + 1], "false")

    def test_expired_release_approval_blocks_publish_after_site_readback(self):
        env = {
            "OPERATION": "deploy",
            "SCHEMA_COMPATIBLE": "true",
            "EXPECTED_LIVE_SHA": LIVE,
            "CANDIDATE_SHA": CANDIDATE,
            "EXPECTED_DEPLOYMENT_ID": DEPLOYMENT,
            "PREPARED_ZIP_SHA256": "a" * 64,
        }
        with (
            patch.object(control, "verify_release_approval", side_effect=[
                None, control.Refusal("RELEASE_APPROVAL_OUTSIDE_WINDOW")
            ]),
            patch.object(control, "sha256", return_value=env["PREPARED_ZIP_SHA256"]),
            patch.object(control, "verify_site", return_value="expected-site"),
            patch.object(control, "active_deployment", return_value=DEPLOYMENT),
            patch.object(control, "assert_baseline"),
            patch.object(control.subprocess, "run") as deploy,
        ):
            with self.assertRaisesRegex(control.Refusal, "RELEASE_APPROVAL_OUTSIDE_WINDOW"):
                control.publish(env, Path("verified.zip"))
            deploy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
