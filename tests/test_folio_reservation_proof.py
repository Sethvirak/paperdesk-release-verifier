import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from provider import folio_reservation_proof as proof
from scripts.private_release_mailbox import Response


WRITER = "11111111-0000-0000-0000-000000000001"
READER = "11111111-0000-0000-0000-000000000002"
TENANT = "11111111-0000-0000-0000-000000000003"
PROOF_ID = "22222222-0000-4000-8000-000000000001"
ADDRESS = f"https://fictionalcontrol.blob.core.windows.net/{proof.CONTAINER}/{proof.PREFIX}/{PROOF_ID}.json"
ENV = {"IDENTITY_ENDPOINT": "http://127.0.0.1:8081/msi/token", "IDENTITY_HEADER": "fixture-header"}


def current_time():
    return datetime(2026, 1, 1, 12, 5, tzinfo=timezone.utc)


class StorageFixture:
    def __init__(self):
        self.principal = WRITER
        self.lock = threading.Lock()
        self.body = None
        self.calls = []
        self.token_calls = 0
        self.deny = False

    def __call__(self, method, url, headers, body=None):
        if url.startswith(ENV["IDENTITY_ENDPOINT"] + "?"):
            self.token_calls += 1
            claims = {
                "aud": proof.azure.STORAGE, "tid": TENANT, "oid": self.principal,
                "idtyp": "app", "exp": int(current_time().timestamp()) + 3600,
            }
            token = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            return Response(200, url, json.dumps({"access_token": f"header.{token}.signature"}).encode(), {})
        assert url == ADDRESS
        with self.lock:
            self.calls.append(method)
            request = {"x-ms-request-id": f"33333333-0000-0000-0000-{len(self.calls):012d}"}
            if method == "PUT":
                assert headers["If-None-Match"] == "*"
                if self.body is None:
                    self.body = body
                    return Response(201, url, b"", {**request, "etag": '"0x1A"'})
                if self.deny:
                    return Response(403, url, b"", {**request, "x-ms-error-code": "AuthorizationFailure"})
                return Response(412, url, b"", {**request, "x-ms-error-code": "ConditionNotMet"})
            assert method == "GET" and headers["If-Match"] == '"0x1A"'
            return Response(200, url, self.body, {**request, "ETag": '"0x1A"'})


class FolioReservationProofTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.key = cls.root / "key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.key)],
            check=True, capture_output=True,
        )
        public_key = " ".join(cls.key.with_suffix(".pub").read_text().split()[:2])
        trust = cls.root / "trust.json"
        trust.write_text(json.dumps({"schemaVersion": 1, "publicKey": public_key}), encoding="utf-8")
        trust_patch = patch("folio_maintenance_owner_approval.TRUST", trust)
        trust_patch.start()
        cls.addClassCleanup(trust_patch.stop)
        cls.plan = {
            "schemaVersion": 1, "phase": proof.PHASE, "account": "fictionalcontrol",
            "proofId": PROOF_ID, "tenantId": TENANT, "writerPrincipalId": WRITER,
            "readerPrincipalId": READER, "notBefore": "2026-01-01T12:00:00Z",
            "expiresAt": "2026-01-01T12:10:00Z",
        }
        approval = cls.root / "approval.json"
        cls.raw = json.dumps(cls.plan).encode()
        approval.write_bytes(cls.raw)
        subprocess.run([
            "ssh-keygen", "-Y", "sign", "-f", str(cls.key),
            "-n", "folio-maintenance-owner-v1-reservation-proof", str(approval),
        ], check=True, capture_output=True)
        cls.signature = approval.with_suffix(".json.sig").read_bytes()

    def setUp(self):
        self.http = StorageFixture()

    def run_proof(self, mode, receipt=None, *, raw=None, now=current_time):
        return proof.run(mode, raw or self.raw, self.signature, receipt, env=ENV, http=self.http, now=now)

    def test_concurrent_create_and_distinct_readback(self):
        receipt = self.run_proof("reserve")
        self.http.principal = READER
        result = self.run_proof("readback", receipt)
        self.assertEqual(self.http.calls, ["PUT", "PUT", "GET"])
        self.assertEqual(result["etag"], receipt["etag"])
        self.assertFalse(result["publishAuthorized"])
        self.assertNotEqual(result["readRequestId"], receipt["createRequestId"])

    def test_replay_of_proof_fails_closed(self):
        self.run_proof("reserve")
        with self.assertRaisesRegex(proof.Refusal, "AZURE_CONDITIONAL_CREATE_UNPROVEN"):
            self.run_proof("reserve")

    def test_forbidden_is_not_a_duplicate(self):
        self.http.deny = True
        with self.assertRaisesRegex(proof.Refusal, "AZURE_CONDITIONAL_CREATE_UNPROVEN"):
            self.run_proof("reserve")

    def test_writer_cannot_supply_readback(self):
        receipt = self.run_proof("reserve")
        with self.assertRaisesRegex(proof.Refusal, "RESERVATION_PROOF_IDENTITY_MISMATCH"):
            self.run_proof("readback", receipt)
        self.assertEqual(self.http.calls, ["PUT", "PUT"])

    def test_readback_rejects_different_content(self):
        receipt = self.run_proof("reserve")
        self.http.principal = READER
        self.http.body = b"different contents"
        with self.assertRaisesRegex(proof.Refusal, "AZURE_RESERVATION_READBACK_MISMATCH"):
            self.run_proof("readback", receipt)

    def test_expired_or_changed_approval_does_not_request_a_token(self):
        with self.assertRaisesRegex(proof.Refusal, "PHASE_OUTSIDE_WINDOW"):
            self.run_proof("reserve", now=lambda: datetime(2026, 1, 1, 12, 10, tzinfo=timezone.utc))
        with self.assertRaisesRegex(proof.Refusal, "FOLIO_OWNER_SIGNATURE_INVALID"):
            self.run_proof("reserve", raw=self.raw.replace(b"fictionalcontrol", b"otheraccount"))
        self.assertEqual(self.http.token_calls, 0)


if __name__ == "__main__":
    unittest.main()
