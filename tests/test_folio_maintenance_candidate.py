"""Release-candidate review tests use only fictional GitHub and package data."""

from copy import deepcopy
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import folio_maintenance_candidate as review
from folio_maintenance_publisher import ARCHIVED_OWNER_MODE, CLOSED_RECORDS
from folio_single_onedeploy import MARKER, sha256
from test_folio_maintenance_publisher import CONTEXT
from verify_folio_pilot_azure import Refusal


CANDIDATE = "cf" * 20
RUN = "201"
ARCHIVE = "ad" * 32
ZIP = "ab" * 32
REPO_ID = int(review.CALLER_ID)
OWNER_ID = int(review.OWNER_ID)


class CandidateWorkflowTests(unittest.TestCase):
    def test_both_candidate_commands_get_workflow_identity_at_step_scope(self):
        root = Path(__file__).resolve().parents[1]
        step_blocks = []
        for name in ("folio-maintenance-publisher.yml", "folio-maintenance-transfer.yml"):
            workflow = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            job_header, _, steps = workflow.partition("    steps:\n")
            self.assertNotIn("job.workflow_", job_header)
            step_blocks.extend(re.split(r"(?m)^      - name: ", steps))
        for command, expected_count in (("source", 1), ("package", 2)):
            with self.subTest(command=command):
                invocation = f"python3 -B scripts/folio_maintenance_candidate.py {command}"
                matching_steps = [step for step in step_blocks if invocation in step]
                self.assertEqual(len(matching_steps), expected_count)
                for step in matching_steps:
                    environment = re.search(r"(?m)^        env:\n((?:^          [^\n]*\n)+)", step)
                    self.assertIsNotNone(environment)
                    ref = ("          CONTROL_WORKFLOW_REF: ${{ job.workflow_ref }}",
                           "          CONTROL_WORKFLOW_REF: ${{ format('Sethvirak/paperdesk-release-verifier/"
                           ".github/workflows/folio-maintenance-publisher.yml@{0}', job.workflow_sha) }}")
                    self.assertTrue(any(option in environment[1] for option in ref))
                    self.assertIn("          CONTROL_WORKFLOW_SHA: ${{ job.workflow_sha }}", environment[1])


class CandidateReviewTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(CONTEXT, FOLIO_MAINTENANCE_MODE=review.MODE, FOLIO_CANDIDATE_SHA=CANDIDATE,
                        FOLIO_CANDIDATE_SOURCE_RUN_ID=RUN, FOLIO_REVIEWED_ARCHIVE_SHA256=ARCHIVE,
                        FOLIO_REVIEWED_ZIP_SHA256=ZIP)
        closed = patch("folio_maintenance_publisher.read_document",
                       side_effect=lambda path: (CLOSED_RECORDS[path], "fixture"))
        closed.start()
        self.addCleanup(closed.stop)

        self.run_record = {
            "id": int(RUN), "head_sha": CANDIDATE, "run_attempt": 1, "status": "completed",
            "conclusion": "success", "event": "push", "head_branch": "main", "path": review.BUILD_WORKFLOW,
            "repository": {"id": REPO_ID},
            "head_repository": {"id": REPO_ID, "owner": {"id": OWNER_ID}},
            "referenced_workflows": [{"path": review.CANDIDATE_VERIFIER,
                                      "sha": review.CANDIDATE_VERIFIER.split("@")[1]}],
        }
        self.compare = {"status": "ahead", "base_commit": {"sha": CANDIDATE}, "merge_base_commit": {"sha": CANDIDATE}}
        self.jobs = [{"name": review.VERIFICATION_JOB, "conclusion": "success"}]
        artifact_run = {"id": int(RUN), "head_sha": CANDIDATE, "head_branch": "main",
                        "repository_id": REPO_ID, "head_repository_id": REPO_ID}
        self.artifacts = [
            {"id": artifact_id, "name": f"{name}-{CANDIDATE}", "expired": False,
             "workflow_run": dict(artifact_run)}
            for artifact_id, name in ((401, "paperdesk-azure-runtime-verified"),
                                      (402, "paperdesk-candidate-verification-receipt"))
        ]

    def github(self, path, *, pages=False):
        root = f"repos/{review.CALLER_REPO}"
        routes = {
            (f"{root}/compare/{CANDIDATE}...{self.env['GITHUB_SHA']}?per_page=1", False): self.compare,
            (f"{root}/actions/runs/{RUN}", False): self.run_record,
            (f"{root}/actions/runs/{RUN}/attempts/1/jobs?per_page=100", True): [{"jobs": self.jobs}],
            (f"{root}/actions/runs/{RUN}/artifacts?per_page=100", True): [{"artifacts": self.artifacts}],
        }
        return routes[path, pages]

    def test_later_protected_caller_selects_exact_candidate_artifacts(self):
        self.assertNotEqual(self.env["GITHUB_SHA"], CANDIDATE)
        self.assertEqual(review.review_candidate_source(self.env, self.github), {"runtime": "401", "receipt": "402"})
        archived = dict(self.env, FOLIO_MAINTENANCE_MODE=ARCHIVED_OWNER_MODE)
        self.assertEqual(review.review_candidate_source(archived, self.github), {"runtime": "401", "receipt": "402"})

    def test_unprotected_dispatch_is_refused_before_github_requests(self):
        def unexpected_request(*args, **kwargs):
            self.fail("An unprotected dispatch called the GitHub API.")

        with self.assertRaisesRegex(Refusal, "INVALID_REVIEW_CONTEXT"):
            review.review_candidate_source(dict(self.env, GITHUB_REF="refs/heads/feature"), unexpected_request)

    def test_source_must_be_an_ancestor_with_a_successful_pinned_verifier(self):
        self.compare["merge_base_commit"]["sha"] = "cd" * 20
        with self.assertRaisesRegex(Refusal, "NOT_IN_PROTECTED_CALLER_HISTORY"):
            review.review_candidate_source(self.env, self.github)
        self.compare["merge_base_commit"]["sha"] = CANDIDATE
        self.run_record["run_attempt"] = 2
        with self.assertRaisesRegex(Refusal, "VERIFIED_SOURCE_RUN_REQUIRED"):
            review.review_candidate_source(self.env, self.github)
        self.run_record["run_attempt"] = 1
        self.jobs[0]["conclusion"] = "skipped"
        with self.assertRaisesRegex(Refusal, "INDEPENDENT_VERIFICATION_JOB_REQUIRED"):
            review.review_candidate_source(self.env, self.github)
        self.jobs[0]["conclusion"] = "success"
        self.run_record["referenced_workflows"][0]["sha"] = "d0" * 20
        with self.assertRaisesRegex(Refusal, "VERIFIED_SOURCE_RUN_REQUIRED"):
            review.review_candidate_source(self.env, self.github)

    def test_expired_ambiguous_or_cross_run_artifacts_are_refused(self):
        self.artifacts.append(deepcopy(self.artifacts[0]))
        with self.assertRaisesRegex(Refusal, "VERIFIED_ARTIFACT_UNAVAILABLE"):
            review.review_candidate_source(self.env, self.github)
        self.artifacts.pop()
        self.artifacts[0]["expired"] = True
        with self.assertRaisesRegex(Refusal, "VERIFIED_ARTIFACT_UNAVAILABLE"):
            review.review_candidate_source(self.env, self.github)
        self.artifacts[0]["expired"] = False
        self.artifacts[0]["workflow_run"]["id"] = 202
        with self.assertRaisesRegex(Refusal, "ARTIFACT_SOURCE_MISMATCH"):
            review.review_candidate_source(self.env, self.github)

    def test_verified_archive_matches_reviewed_zip_and_never_authorizes_publish(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "runtime").mkdir()
            (folder / "receipt").mkdir()
            archive = folder / "runtime" / f"paperdesk-azure-runtime-{CANDIDATE}.tar.gz"
            with tarfile.open(archive, "w:gz") as file:
                for name, body in ((MARKER, CANDIDATE.encode()), ("index.html", b"fixture"),
                                   ("server/production-backend-server.js", b"fixture")):
                    member = tarfile.TarInfo(name)
                    member.size = len(body)
                    file.addfile(member, io.BytesIO(body))
            archive_sha = sha256(archive)
            zip_sha = review.convert_runtime(archive, folder / "approved.zip", CANDIDATE, archive_sha)
            env = dict(self.env, FOLIO_REVIEWED_ARCHIVE_SHA256=archive_sha, FOLIO_REVIEWED_ZIP_SHA256=zip_sha)
            receipt = {
                "schemaVersion": 1, "status": "candidate-verified", "candidateSha": CANDIDATE,
                "sourceRunId": RUN, "sourceRunAttempt": "1", "verifierRunId": RUN, "verifierRunAttempt": "1",
                "verifiedArtifactName": f"paperdesk-azure-runtime-verified-{CANDIDATE}",
                "verifierWorkflow": review.CANDIDATE_VERIFIER, "verifierJob": "verify_candidate",
                "archiveSha256": archive_sha,
            }
            receipt_file = folder / "receipt" / f"paperdesk-candidate-verification-receipt-{CANDIDATE}.json"
            receipt_file.write_text(json.dumps(receipt), encoding="utf-8")
            output = folder / "checked.zip"
            result = review.review_candidate_package(folder, output, env)
            self.assertEqual(result["preparedZipSha256"], sha256(output))
            self.assertEqual(result["verificationReceiptSha256"], sha256(receipt_file))
            self.assertEqual(result["candidateSha"], CANDIDATE)
            self.assertEqual(result["callerSha"], env["GITHUB_SHA"])
            self.assertFalse(result["publishAuthorized"])

            with self.assertRaisesRegex(Refusal, "REVIEWED_ZIP_DIGEST_MISMATCH"):
                review.review_candidate_package(folder, folder / "wrong.zip", dict(env, FOLIO_REVIEWED_ZIP_SHA256=ZIP))
            receipt["verifierRunAttempt"] = "2"
            receipt_file.write_text(json.dumps(receipt), encoding="utf-8")
            unbound_output = folder / "unbound.zip"
            with self.assertRaisesRegex(Refusal, "VERIFICATION_RECEIPT_MISMATCH"):
                review.review_candidate_package(folder, unbound_output, env)
            self.assertFalse(unbound_output.exists())


if __name__ == "__main__":
    unittest.main()
