import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_folio_maintenance_publisher import CONTEXT, publisher
import folio_maintenance_evidence as intake


class EvidenceIntakeTests(unittest.TestCase):
    def setUp(self):
        self.context = {**CONTEXT, "FOLIO_MAINTENANCE_MODE": publisher.EVIDENCE_INTAKE_MODE}
        self.control = self.context["CONTROL_WORKFLOW_SHA"]
        self.target = {
            "id": 20, "head_sha": self.context["GITHUB_SHA"], "event": "workflow_dispatch", "head_branch": "main",
            "path": intake.CALLER_PATH, "run_attempt": 1, "status": "in_progress",
            "repository": {"id": int(intake.CALLER_ID), "private": True},
            "head_repository": {"id": int(intake.CALLER_ID), "owner": {"id": int(intake.OWNER_ID)}},
            "referenced_workflows": [{"path": f"{intake.WORKFLOW}@{self.control}", "sha": self.control}],
        }
        self.enterContext(patch.object(publisher, "read_document",
                                     side_effect=lambda path: (publisher.CLOSED_RECORDS[path], "fixture")))

    def test_intake_binds_the_pending_first_attempt(self):
        def get(path):
            self.assertEqual(path, f"repos/{intake.CALLER_REPO}/actions/runs/20")
            return self.target

        context = intake.target_context(self.context, "20", get)
        self.assertEqual(context["GITHUB_RUN_ID"], "20")
        self.assertEqual(context["GITHUB_SHA"], self.context["GITHUB_SHA"])
        self.assertEqual(context["FOLIO_MAINTENANCE_MODE"], publisher.ARCHIVED_OWNER_MODE)

    def test_refuses_public_wrong_workflow_and_retried_target_runs(self):
        for extra in (
            {"repository": {**self.target["repository"], "private": False}},
            {"referenced_workflows": []},
            {"path": ".github/workflows/untrusted.yml"},
            {"run_attempt": 2},
            {"status": "completed"},
            {"head_sha": "0" * 40},
        ):
            with self.subTest(extra=extra), self.assertRaises(intake.Refusal):
                intake.target_context(self.context, "20", lambda path: {**self.target, **extra})
        with self.assertRaisesRegex(intake.Refusal, "INVALID_FOLIO_EVIDENCE_TARGET_RUN"):
            intake.target_context(self.context, self.context["GITHUB_RUN_ID"], lambda path: self.fail(path))

    def test_only_fixed_small_evidence_files_are_accepted(self):
        files = {name: "e30=" for name in intake.FILE_NAMES}

        def encode(value):
            return base64.b64encode(json.dumps(value).encode()).decode()

        self.assertEqual(intake.unpack(encode(files)), {name: b"{}" for name in files})
        with self.assertRaisesRegex(intake.Refusal, "INVALID_FOLIO_EVIDENCE_FILES"):
            intake.unpack(encode({**files, "../unexpected": "e30="}))
        with self.assertRaisesRegex(intake.Refusal, "INVALID_FOLIO_EVIDENCE_FILE_SIZE"):
            intake.unpack(encode({**files, "handoff.json": base64.b64encode(b"X" * 8193).decode()}))

    def test_two_submissions_stage_distinct_artifacts_for_the_same_target(self):
        for has_reservation, kind in ((False, "owner"), (True, "reservation")):
            names = intake.FILE_NAMES | (intake.TRANSFER_FILES if has_reservation else set())
            bundle = base64.b64encode(json.dumps(dict.fromkeys(names, "e30=")).encode()).decode()
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                event = root / "event.json"
                event.write_text(json.dumps({"inputs": {"owner_evidence_target_run": "20",
                                                       "owner_evidence_bundle": bundle}}), encoding="utf-8")
                env = {**self.context, "GITHUB_EVENT_PATH": str(event)}
                directory = root / "evidence"
                with patch.object(intake, "verify_owner_phase") as verify, \
                     patch.object(intake.handoff, "read_document") as document, \
                     patch.object(intake.handoff, "read_bound_receipt"):
                    document.return_value = (dict.fromkeys(
                        ("baselineReceiptSha256", "migrationReceiptSha256", "rollbackReceiptSha256",
                         "writerReceiptSha256"), "d" * 64), "fixture")
                    result = intake.stage(env, directory, root, lambda _: self.target)
                verify.assert_called_once()
                self.assertEqual(result, f"folio-{kind}-evidence-20")
                self.assertEqual({path.name for path in directory.iterdir()}, names)

    def test_refresh_intake_is_separate_from_candidate_and_reservation_submissions(self):
        files = dict.fromkeys(intake.REFRESH_FILES, "e30=")
        bundle = base64.b64encode(json.dumps(files).encode()).decode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            event = root / "event.json"
            event.write_text(json.dumps({"inputs": {"owner_evidence_target_run": "20",
                                                    "owner_evidence_bundle": bundle}}), encoding="utf-8")
            env = {**self.context, "GITHUB_EVENT_PATH": str(event),
                   "FOLIO_MAINTENANCE_MODE": intake.WRITER_REFRESH_MODE}
            with patch.object(intake, "verify_submission") as verify, \
                 patch.object(intake, "verify_owner_phase") as candidate:
                result = intake.stage(env, root / "refresh", None, lambda _: self.target, refresh=True)
            self.assertEqual(result, "folio-writer-refresh-evidence-20")
            verify.assert_called_once()
            candidate.assert_not_called()
            with self.assertRaisesRegex(intake.Refusal, "INVALID_FOLIO_EVIDENCE_FILES"):
                intake.unpack(bundle)
            with self.assertRaisesRegex(intake.Refusal, "INVALID_FOLIO_EVIDENCE_FILES"):
                intake.unpack(base64.b64encode(json.dumps(dict.fromkeys(intake.FILE_NAMES, "e30=")).encode()).decode(),
                              refresh=True)

    def test_resolver_accepts_only_one_successful_pinned_submission(self):
        env = {**self.context, "FOLIO_MAINTENANCE_MODE": publisher.ARCHIVED_OWNER_MODE}
        artifact = {"name": "folio-owner-evidence-19", "expired": False, "id": 44, "workflow_run": {"id": 20}}
        listings = [artifact]
        producer = {**self.target, "status": "completed", "conclusion": "success"}

        def get(path, *, pages=False):
            if pages:
                self.assertIn("name=folio-owner-evidence-19", path)
                return [{"artifacts": listings}]
            self.assertTrue(path.endswith("/actions/runs/20"))
            return producer

        self.assertEqual(intake.wait_for_submission(env, get), ("20", "44"))
        producer["conclusion"] = "failure"
        with self.assertRaisesRegex(intake.Refusal, "FOLIO_OWNER_EVIDENCE_PRODUCER_FAILED"):
            intake.find_submission(env, get)
        listings.append({**artifact, "id": 45})
        with self.assertRaisesRegex(intake.Refusal, "AMBIGUOUS_FOLIO_OWNER_EVIDENCE"):
            intake.find_submission(env, get)
