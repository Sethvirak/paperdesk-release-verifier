import base64
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from provider import folio_reservation_job as job


def encode(value):
    return base64.b64encode(value).decode("ascii")


class FolioReservationJobTest(unittest.TestCase):
    def test_unsigned_job_stops_before_calling_the_verifier(self):
        env = {"FOLIO_PROOF_APPROVAL_B64": encode(b"approval")}
        with patch.object(job.proof, "run") as verifier:
            with self.assertRaisesRegex(job.proof.Refusal, "INVALID_FOLIO_JOB_INPUT_SIZE"):
                job.run_job("reserve", env)
        verifier.assert_not_called()

    def test_readback_uses_the_same_signed_bytes_and_writer_receipt(self):
        approval, signature = b"original approval bytes\n", b"signature\n"
        receipt = {"schemaVersion": 1, "proofId": "fictional-proof"}
        env = {
            "FOLIO_PROOF_APPROVAL_B64": encode(approval),
            "FOLIO_PROOF_SIGNATURE_B64": encode(signature),
            "FOLIO_PROOF_WRITER_RECEIPT_B64": encode(json.dumps(receipt).encode()),
        }
        with patch.object(job.proof, "run", return_value={"publishAuthorized": False}) as verifier:
            self.assertEqual(job.run_job("readback", env), {"publishAuthorized": False})
        verifier.assert_called_once_with("readback", approval, signature, receipt, env=env,
                                         report_write_attempts=job.proof.write_attempts_to_stderr)

    def test_inspection_job_requires_the_reader_signature_and_exact_record(self):
        from provider import folio_production_reservation
        env = {"FOLIO_READER_APPROVAL_B64": encode(b"approval"),
               "FOLIO_READER_SIGNATURE_B64": encode(b"signature"),
               "FOLIO_RESERVATION_RECORD_B64": encode(b"record")}
        with patch.object(folio_production_reservation, "inspect_recovery", return_value={"publishAuthorized": False}) as verifier:
            self.assertEqual(job.run_job("production-inspect", env), {"publishAuthorized": False})
            verifier.assert_called_once_with(b"approval", b"signature", b"record", env)
        del env["FOLIO_READER_SIGNATURE_B64"]
        with patch.object(folio_production_reservation, "inspect_recovery") as verifier:
            with self.assertRaisesRegex(job.proof.Refusal, "INVALID_FOLIO_JOB_INPUT_SIZE"):
                job.run_job("production-inspect", env)
            verifier.assert_not_called()

    def test_invalid_encoded_data_is_refused_without_printing_it(self):
        with self.assertRaisesRegex(job.proof.Refusal, "INVALID_FOLIO_JOB_INPUT_ENCODING"):
            job.read_input({"PROOF": "!"}, "PROOF", 32)


if __name__ == "__main__":
    unittest.main()
