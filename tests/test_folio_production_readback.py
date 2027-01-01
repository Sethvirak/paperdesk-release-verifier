import base64
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from test_folio_reservation_proof import ENV, PROOF_ID, READER, TENANT, WRITER, StorageFixture, current_time
from provider import folio_production_reservation as reader
from scripts.private_release_mailbox import Response


AUDIENCE = "api://77777777-0000-4000-8000-000000000001"


class ProductionReservationTests(unittest.TestCase):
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

    def writer_inputs(self, **overrides):
        evidence = {
            "operation": "check-upload",
            "phasePlanSha256": self.record["phasePlanSha256"],
            "handoffPlanSha256": self.record["handoffPlanSha256"],
            "activeDeploymentId": self.record["deploymentId"],
            "reservationPath": self.path,
            "candidateSha": self.record["candidateSha"],
            "preparedZipSha256": self.record["candidateZipSha256"],
            "expectedTransfer": {"type": "zip", "clean": False, "restart": False},
            "checkedAt": "2026-01-01T12:04:00Z",
            "maintenanceProbeAudience": AUDIENCE,
        }
        preflight = json.dumps({**evidence, **overrides}).encode()
        self.approved.update(phase=reader.WRITE_PHASE, preflightSha256=hashlib.sha256(preflight).hexdigest())
        self.token_fixture.principal = WRITER
        self.response_status = 201
        return (*self.sign(reader.WRITE_PHASE), self.body, preflight, ENV)

    def write_transport(self, method, url, headers, body=None):
        if url.startswith(ENV["IDENTITY_ENDPOINT"] + "?"):
            resource = parse_qs(urlsplit(url).query)["resource"]
            if resource == [AUDIENCE]:
                claims = {
                    "aud": AUDIENCE[6:], "tid": TENANT, "oid": self.token_fixture.principal,
                    "ver": "2.0", "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                    "idtyp": "app", "exp": int(current_time().timestamp()) + 3600,
                }
                payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
                return Response(200, url, json.dumps({"access_token": f"header.{payload}.signature"}).encode(), {})
            self.assertEqual(resource, [reader.proof.azure.STORAGE])
            return self.token_fixture(method, url, headers, body)
        self.requests.append(method)
        self.assertEqual(method, "PUT")
        self.assertEqual(url, f"https://fictionalcontrol.blob.core.windows.net/{reader.proof.CONTAINER}/{self.path}")
        self.assertEqual(body, self.body)
        self.assertTrue(all(headers[key] == value for key, value in reader.RESERVATION_HEADERS.items()))
        return Response(self.response_status, url, b"", {"ETag": '"0x1A"', "x-ms-request-id": self.response_id})

    def test_production_create_requires_hold_and_performs_only_one_put(self):
        inputs = self.writer_inputs()
        with patch.object(reader.handoff, "require_maintenance_origins") as hold:
            result = reader.reserve(*inputs, now=current_time, http=self.write_transport)
        hold.assert_called_once()
        self.assertRegex(hold.call_args.args[0], r"^header\.[A-Za-z0-9_-]+\.signature$")
        self.assertEqual(self.requests, ["PUT"])
        self.assertEqual(result["observation"]["principalId"], WRITER)
        self.assertEqual(result["observation"]["status"], 201)
        self.assertEqual(result["preflightSha256"], hashlib.sha256(inputs[3]).hexdigest())
        self.assertFalse(result["publishAuthorized"])

    def test_stale_or_wrong_signed_preflight_never_reaches_azure(self):
        with patch.object(reader.handoff, "require_maintenance_origins") as hold:
            for overrides, reason in (
                ({"checkedAt": "2026-01-01T11:56:59Z"}, "PRODUCTION_RESERVATION_PREFLIGHT_EXPIRED"),
                ({"activeDeploymentId": TENANT}, "PRODUCTION_RESERVATION_PREFLIGHT_MISMATCH"),
                ({"maintenanceProbeAudience": "https://storage.azure.com/"}, "INVALID_FOLIO_MAINTENANCE_PROBE_AUDIENCE"),
            ):
                with self.subTest(overrides=overrides), self.assertRaisesRegex(reader.proof.Refusal, reason):
                    reader.reserve(*self.writer_inputs(**overrides), now=current_time, http=self.write_transport)
        hold.assert_not_called()
        self.assertEqual(self.token_fixture.token_calls, 0)

    def test_record_can_be_signed_and_cold_started_before_fresh_live_hold(self):
        # Reproduce the elapsed 3m10s from the failed production execution.
        inputs = self.writer_inputs(checkedAt="2026-01-01T12:01:50Z")
        now = [current_time()]
        def complete_live_hold(_token):
            now[0] += timedelta(seconds=45)
        with patch.object(reader.handoff, "require_maintenance_origins", side_effect=complete_live_hold) as hold:
            result = reader.reserve(*inputs, now=lambda: now[0], http=self.write_transport)
        hold.assert_called_once()
        self.assertEqual(self.requests, ["PUT"])
        self.assertEqual(result["observation"]["status"], 201)
        self.assertFalse(result["publishAuthorized"])

    def test_stale_actual_live_hold_is_refused_even_with_current_reservation_preflight(self):
        inputs = self.writer_inputs(checkedAt="2026-01-01T12:01:50Z")
        now = [current_time()]
        def delayed_live_hold(_token):
            now[0] += timedelta(seconds=91)
        with patch.object(reader.handoff, "require_maintenance_origins", side_effect=delayed_live_hold):
            with self.assertRaisesRegex(reader.proof.Refusal, "PRODUCTION_RESERVATION_LIVE_HOLD_EXPIRED"):
                reader.reserve(*inputs, now=lambda: now[0], http=self.write_transport)
        self.assertEqual(self.requests, [])

    def test_late_confirmed_create_retains_receipt_without_authorizing_upload(self):
        inputs = self.writer_inputs(checkedAt="2026-01-01T11:57:05Z")
        now = [current_time()]
        def late_response(method, url, headers, body=None):
            response = self.write_transport(method, url, headers, body)
            if method == "PUT":
                now[0] += timedelta(seconds=10)
            return response
        with patch.object(reader.handoff, "require_maintenance_origins"):
            result = reader.reserve(*inputs, now=lambda: now[0], http=late_response)
        self.assertEqual(self.requests, ["PUT"])
        self.assertEqual(result["observation"]["observedAt"], "2026-01-01T12:05:10Z")
        self.assertFalse(result["publishAuthorized"])

    def test_read_only_inspection_accepts_only_exact_recovery_slot_and_provider_absence(self):
        recovery_path = "folio-maintenance/used-slots/v1/" + "a" * 64 + ".json"
        body = reader.reservation_bytes({**self.record, "path": recovery_path})
        self.approved.update(phase=reader.INSPECT_PHASE, recordSha256=hashlib.sha256(body).hexdigest())
        signed = self.sign(reader.INSPECT_PHASE)
        response = [404, b"", {"x-ms-error-code": "BlobNotFound", "x-ms-request-id": self.response_id}]
        def inspect_transport(method, url, headers, data=None):
            if url.startswith(ENV["IDENTITY_ENDPOINT"] + "?"):
                return self.token_fixture(method, url, headers, data)
            self.assertEqual((method, url, data), ("GET", f"https://fictionalcontrol.blob.core.windows.net/{reader.proof.CONTAINER}/{recovery_path}", None))
            self.assertNotIn("If-Match", headers)
            self.requests.append(method)
            return Response(response[0], url, response[1], response[2])
        with patch.object(reader, "selected_path", return_value=recovery_path):
            result = reader.inspect_recovery(*signed, body, ENV, now=current_time, http=inspect_transport)
            self.assertEqual(result["state"], "absent")
            self.assertFalse(result["publishAuthorized"])
            response[:] = [200, body, {"ETag": '"0x1A"', "x-ms-request-id": self.response_id}]
            self.assertEqual(reader.inspect_recovery(*signed, body, ENV, now=current_time, http=inspect_transport)["state"], "present-exact")
            response[1] = b"different"
            self.assertEqual(reader.inspect_recovery(*signed, body, ENV, now=current_time, http=inspect_transport)["state"], "present-different")
            response[:] = [404, b"", {"x-ms-error-code": "ContainerNotFound", "x-ms-request-id": self.response_id}]
            with self.assertRaisesRegex(reader.proof.Refusal, "ABSENCE_UNCONFIRMED"):
                reader.inspect_recovery(*signed, body, ENV, now=current_time, http=inspect_transport)
            response[0] = 403
            with self.assertRaisesRegex(reader.proof.Refusal, "INSPECTION_UNCONFIRMED"):
                reader.inspect_recovery(*signed, body, ENV, now=current_time, http=inspect_transport)
        self.assertEqual(self.requests, ["GET"] * 5)
        self.approved["recordSha256"] = hashlib.sha256(self.body).hexdigest()
        with self.assertRaisesRegex(reader.proof.Refusal, "REQUIRES_RECOVERY_SLOT"):
            reader.inspect_recovery(*self.sign(reader.INSPECT_PHASE), self.body, ENV, now=current_time, http=inspect_transport)
        self.assertEqual(self.requests, ["GET"] * 5)

    def test_wrong_probe_identity_stops_before_the_storage_token(self):
        inputs = self.writer_inputs()
        self.token_fixture.principal = READER
        with patch.object(reader.handoff, "require_maintenance_origins") as hold:
            with self.assertRaisesRegex(reader.proof.Refusal, "FOLIO_MAINTENANCE_PROBE_IDENTITY_MISMATCH"):
                reader.reserve(*inputs, now=current_time, http=self.write_transport)
        hold.assert_not_called()
        self.assertEqual(self.token_fixture.token_calls, 0)
        self.assertEqual(self.requests, [])

    def test_unconfirmed_production_create_is_never_retried(self):
        inputs = self.writer_inputs()
        with patch.object(reader.handoff, "require_maintenance_origins"):
            for status in (403, 409, 412, 500):
                self.response_status = status
                with self.subTest(status=status), self.assertRaisesRegex(
                    reader.proof.Refusal, "PRODUCTION_RESERVATION_CREATE_UNCONFIRMED",
                ):
                    reader.reserve(*inputs, now=current_time, http=self.write_transport)
        self.assertEqual(self.requests, ["PUT", "PUT", "PUT", "PUT"])
