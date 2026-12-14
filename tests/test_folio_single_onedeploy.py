import base64
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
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


if __name__ == "__main__":
    unittest.main()
