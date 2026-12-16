import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_folio_reservation_proof import ENV, PROOF_ID, READER, TENANT, WRITER, StorageFixture, current_time
from provider import folio_production_readback as reader
from scripts.private_release_mailbox import Response


class ProductionReaderTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.key = root / "fixture-key"
        self.approval = root / "approval.json"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, capture_output=True)
        public = " ".join(self.key.with_suffix(".pub").read_text().split()[:2])
        trust = root / "trust.json"
        trust.write_text(json.dumps({"schemaVersion": 1, "publicKey": public}), encoding="utf-8")
        self.enterContext(patch("folio_maintenance_owner_approval.TRUST", trust))
        self.path = reader.reservation_path({**reader.PLAN_SCOPE, "expectedDeploymentId": PROOF_ID})
        self.record = {
            "schemaVersion": 1, "operation": "maintenance-upload", "deploymentId": PROOF_ID, "path": self.path,
            "handoffPlanSha256": "1" * 64, "phasePlanSha256": "2" * 64, "candidateSha": "3" * 40,
            "candidateZipSha256": "4" * 64, "rollbackZipSha256": "5" * 64, "runId": "123", "workflowSha": "6" * 40,
        }
        self.body = reader.reservation_bytes(self.record)
        self.approved = {
            "schemaVersion": 1, "phase": reader.PHASE, "account": "fictionalcontrol", "tenantId": TENANT,
            "writerPrincipalId": WRITER, "readerPrincipalId": READER,
            "recordSha256": hashlib.sha256(self.body).hexdigest(),
            "notBefore": "2026-01-01T12:00:00Z", "expiresAt": "2026-01-01T12:10:00Z",
        }
        self.created = {
            "schemaVersion": 1, "status": 201, "path": self.path, "principalId": WRITER,
            "etag": '"0x1A"', "requestId": "44444444-0000-0000-0000-000000000001",
            "observedAt": "2026-01-01T12:01:00Z",
        }
        self.token_fixture = StorageFixture()
        self.token_fixture.principal = READER
        self.requests = []
        self.response_id = "55555555-0000-0000-0000-000000000001"
        self.response_body = self.body
        self.response_status = 200

    def transport(self, method, url, headers, body=None):
        if url.startswith(ENV["IDENTITY_ENDPOINT"] + "?"):
            return self.token_fixture(method, url, headers, body)
        expected_url = f"https://fictionalcontrol.blob.core.windows.net/{reader.proof.CONTAINER}/{self.path}"
        self.assertEqual((method, url, body, headers["If-Match"]), ("GET", expected_url, None, '"0x1A"'))
        self.requests.append(method)
        return Response(self.response_status, url, self.response_body, {
            "ETag": '"0x1A"', "x-ms-request-id": self.response_id,
        })

    def sign(self, phase=reader.PHASE):
        approval = json.dumps(self.approved).encode()
        self.approval.write_bytes(approval)
        sig = self.approval.with_suffix(".json.sig")
        sig.unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n",
                        f"folio-maintenance-owner-v1-{phase}", str(self.approval)], check=True, capture_output=True)
        return approval, sig.read_bytes()

    def test_exact_signed_production_record_uses_one_conditional_get(self):
        result = reader.readback(*self.sign(), self.body, self.created, ENV, now=current_time, http=self.transport)
        self.assertEqual(self.requests, ["GET"])
        self.assertEqual(result["observation"]["principalId"], READER)
        self.assertEqual(result["observation"]["requestId"], self.response_id)
        self.assertEqual(result["recordSha256"], self.approved["recordSha256"])
        self.assertFalse(result["publishAuthorized"])

    def test_wrong_path_is_refused_before_request_even_if_signed(self):
        body = reader.reservation_bytes({**self.record, "path": "folio-maintenance/verification/v1/fixture.json"})
        self.approved["recordSha256"] = hashlib.sha256(body).hexdigest()
        with self.assertRaisesRegex(reader.proof.Refusal, "PRODUCTION_RESERVATION_SCOPE_MISMATCH"):
            reader.readback(*self.sign(), body, self.created, ENV, now=current_time, http=self.transport)
        self.assertEqual(self.token_fixture.token_calls, 0)

    def test_verification_signature_cannot_authorize_production_reading(self):
        with self.assertRaisesRegex(reader.proof.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            reader.readback(*self.sign(reader.proof.PHASE), self.body, self.created, ENV,
                            now=current_time, http=self.transport)
        self.assertEqual(self.token_fixture.token_calls, 0)

    def test_wrong_identity_and_uncertain_responses_never_produce_readback(self):
        approval = self.sign()
        self.token_fixture.principal = WRITER
        with self.assertRaisesRegex(reader.proof.Refusal, "RESERVATION_PROOF_IDENTITY_MISMATCH"):
            reader.readback(*approval, self.body, self.created, ENV, now=current_time, http=self.transport)
        self.assertEqual(self.requests, [])
        self.token_fixture.principal = READER
        for status, body, request_id, reason in (
            (403, self.body, self.response_id, "PRODUCTION_RESERVATION_READBACK_MISMATCH"),
            (200, b"changed", self.response_id, "PRODUCTION_RESERVATION_READBACK_MISMATCH"),
            (200, self.body, self.created["requestId"], "PRODUCTION_RESERVATION_REQUEST_IDS_MUST_DIFFER"),
        ):
            with self.subTest(status=status, body=body, request_id=request_id):
                self.response_status, self.response_body, self.response_id = status, body, request_id
                with self.assertRaisesRegex(reader.proof.Refusal, reason):
                    reader.readback(*approval, self.body, self.created, ENV, now=current_time, http=self.transport)
        self.assertEqual(self.requests, ["GET", "GET", "GET"])
