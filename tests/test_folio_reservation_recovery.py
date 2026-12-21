import base64
import copy
import unittest
from unittest.mock import patch

import folio_reservation_recovery as recovery
from folio_single_onedeploy import CALLER_ID
from verify_folio_pilot_azure import OWNER_ID, Refusal


class TerminalReservationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.primary = recovery.PREFIX + "1" * 64 + ".json"
        self.candidate = "a" * 40
        self.package = "b" * 64
        self.rollback = "f" * 64
        self.control = "c" * 40
        self.caller = "d" * 40
        self.prior = "1234"
        self.env = {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "e" * 40, "GITHUB_RUN_ID": "5678"}
        self.proof = {"schemaVersion": 1, "originalCallerSha": self.caller, "originalReservation": {
            "path": self.primary, "operation": "maintenance-upload", "candidateSha": self.candidate,
            "candidateZipSha256": self.package, "rollbackZipSha256": self.rollback,
            "runId": self.prior, "workflowSha": self.control,
        }}
        second = copy.deepcopy(self.proof)
        second["originalReservation"].update(path=recovery.prior_path(self.primary), runId="2345")
        self.raw = recovery.canonical(dict(schemaVersion=2, initial=self.proof, recovery=second))
        self.enterContext(patch.multiple(recovery,
            ORIGINAL_SLOT_SHA256=recovery.digest(self.primary.encode("ascii")),
            RECOVERY_SCOPE_SHA256=recovery.digest(recovery.canonical([self.primary, self.candidate, self.package, self.rollback])),
            RECOVERY_PROOF_SHA256=recovery.digest(self.raw)))
        self.run_data = {"id": self.prior, "run_attempt": 1, "status": "completed", "conclusion": "failure",
                         "event": "workflow_dispatch", "head_branch": "main", "head_sha": self.caller,
                         "path": recovery.CALLER_PATH, "repository": {"private": True, "id": CALLER_ID},
                         "head_repository": {"id": CALLER_ID, "owner": {"id": OWNER_ID}},
                         "referenced_workflows": [
                             {"path": f"Sethvirak/paperdesk-release-verifier/.github/workflows/{name}.yml@{self.control}",
                              "sha": self.control} for name in ("folio-maintenance-transfer", "folio-maintenance-publisher")]}
        self.jobs = [{"name": name, "status": "completed", "conclusion": conclusion} for name, conclusion in (
            ("transfer / review / review", "success"), ("transfer / preflight", "success"), ("transfer / publish", "failure"))]
        self.jobs[-1]["steps"] = [{"name": name, "status": "completed", "conclusion": conclusion} for name, conclusion in (
            ("Wait for the separate signed reservation evidence submission", "failure"),
            ("Download reservation evidence from the verified producer", "skipped"),
            ("Bind the reservation to this run and the reviewed owner evidence", "skipped"),
            ("Sign in as the separately scoped Azure observer", "skipped"),
            ("Verify Azure reservation before requesting a fresh writer receipt", "skipped"),
            ("Wait for fresh signed writer evidence after the verified reservation", "skipped"),
            ("Download the verified fresh writer submission", "skipped"),
            ("Verify fresh evidence and submit one maintenance transfer", "skipped"))]

    def github(self, path, *, pages=False):
        if "/contents/" in path:
            self.assertTrue(path.endswith(f"?ref={self.env['GITHUB_SHA']}"))
            return {"type": "file", "path": recovery.PROOF_PATH, "encoding": "base64", "size": len(self.raw),
                    "content": base64.b64encode(self.raw).decode("ascii")}
        if path.endswith("/runs/2345"):
            return dict(self.run_data, id="2345")
        if path.endswith("/runs/2345/attempts/1/jobs?per_page=100"):
            jobs = copy.deepcopy(self.jobs)
            for step in jobs[-1]["steps"][:4]:
                step["conclusion"] = "success"
            jobs[-1]["steps"][4]["conclusion"] = getattr(self, "verification", "failure")
            return [{"jobs": jobs}]
        if path.endswith(f"/runs/{self.prior}"):
            return self.run_data
        self.assertTrue(pages)
        self.assertTrue(path.endswith(f"/runs/{self.prior}/attempts/1/jobs?per_page=100"))
        return [{"jobs": self.jobs}]

    def verify(self):
        return recovery.verify_terminal(self.primary, self.candidate, self.package, self.rollback, self.env, self.github)

    def test_only_one_recovery_slot_for_exact_original_candidate(self):
        expected = recovery.selected_path(self.primary, self.candidate, self.package, self.rollback)
        self.assertNotEqual(expected, self.primary)
        self.assertNotEqual(expected, recovery.prior_path(self.primary))
        self.assertEqual(self.verify(), expected)
        self.env["GITHUB_RUN_ID"] = "9999"
        self.assertEqual(self.verify(), expected)
        self.assertEqual(recovery.selected_path("unrelated", "other", "other", "other"), "unrelated")
        with self.assertRaisesRegex(Refusal, "RECOVERY_SCOPE_MISMATCH"):
            recovery.selected_path(self.primary, self.candidate, "9" * 64, self.rollback)

    def test_second_run_must_stop_at_the_exact_check(self):
        for self.verification in ("skipped", "success", "cancelled"):
            with self.assertRaisesRegex(Refusal, "UPLOAD_NOT_EXCLUDED"):
                self.verify()

    def test_previous_consumed_slot_cannot_fall_back_to_normal(self):
        with patch.object(recovery, "RETIRED_SLOT_SHA256", recovery.digest(b"retired")):
            with self.assertRaisesRegex(Refusal, "RESERVATION_RETIRED"):
                recovery.selected_path("retired", self.candidate, self.package, self.rollback)

    def test_changed_or_nonterminal_run_and_upload_step_are_refused(self):
        original = copy.deepcopy(self.run_data)
        for changes in ({"run_attempt": 2}, {"status": "in_progress"}, {"conclusion": "success"},
                        {"head_sha": "f" * 40}, {"referenced_workflows": []}):
            with self.subTest(changes=changes), self.assertRaisesRegex(Refusal, "PRIOR_RUN_NOT_TERMINAL"):
                self.run_data = {**original, **changes}
                self.verify()
        self.run_data = original
        self.jobs[-1]["steps"][-1]["conclusion"] = "failure"
        with self.assertRaisesRegex(Refusal, "UPLOAD_NOT_EXCLUDED"):
            self.verify()
        self.jobs[-1]["steps"].pop()
        with self.assertRaisesRegex(Refusal, "UPLOAD_NOT_EXCLUDED"):
            self.verify()

    def test_proof_is_pinned_and_current_run_cannot_be_replayed(self):
        self.env["GITHUB_RUN_ATTEMPT"] = "2"
        with self.assertRaisesRegex(Refusal, "REQUIRES_FIRST_REVIEWED_ATTEMPT"):
            self.verify()
        self.env["GITHUB_RUN_ATTEMPT"] = "1"
        self.raw += b"\n"
        with self.assertRaisesRegex(Refusal, "PROOF_CHANGED"):
            self.verify()
