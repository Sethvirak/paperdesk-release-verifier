import subprocess
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_folio_maintenance_handoff import DEPLOYMENT, NOW, evidence, serialized
from test_folio_maintenance_publisher import CONTEXT
import folio_maintenance_owner_approval as owner
import folio_maintenance_publish as publish
import folio_maintenance_writer_refresh as refresh


class WriterRefreshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       capture_output=True, timeout=10, check=True)
        public_key = " ".join(self.key.with_suffix(".pub").read_text().split()[:2])
        trust = self.write("trust.json", {"schemaVersion": 1, "publicKey": public_key})
        self.enterContext(patch.object(owner, "TRUST", trust))
        self.release, _, self.migration, *_ = evidence()
        hold = "33333333-3333-4333-8333-333333333333"
        self.phase = {
            "schemaVersion": 1, "handoffPlanSha256": publish.handoff.handoff_digest(self.release),
            "writerHoldId": hold, "writerReceiptSha256": "a" * 64, "installedManifestSha256": "b" * 64,
            "notBefore": "2026-01-01T12:20:00Z", "expiresAt": "2026-01-01T12:35:00Z",
        }
        self.now = NOW + timedelta(minutes=5)
        self.writer = {
            "schemaVersion": 1, "writerHoldId": hold, "handoffPlanSha256": self.phase["handoffPlanSha256"],
            "deploymentId": DEPLOYMENT, "schemaContractSha256": self.release["afterSchemaContractSha256"],
            "observedAt": "2026-01-01T12:26:30Z", "pausedSince": self.migration["writersPausedSince"],
            "runtimeSessions": 0, "state": "writers-fenced",
        }
        self.record = {"deploymentId": DEPLOYMENT}
        self.files = {
            "owner-approval.json": self.write("owner-approval.json", {"fixture": "signed upload"}),
            "preflight.json": self.write("preflight.json", {"checkedAt": "2026-01-01T12:22:00Z"}),
            "reservation-record.json": self.write("reservation-record.json", self.record),
            "created.json": self.write("created.json", {"observedAt": "2026-01-01T12:23:10Z"}),
            "observed.json": self.write("observed.json", {"observedAt": "2026-01-01T12:24:10Z"}),
            "azure-executions.json": self.write("azure-executions.json", {"writer": "writer-job", "reader": "reader-job"}),
        }
        self.paths = SimpleNamespace(writer_refresh=self.root, owner_evidence=self.root,
                                     preflight=self.files["preflight.json"], record=self.files["reservation-record.json"],
                                     created=self.files["created.json"], observed=self.files["observed.json"],
                                     azure_executions=self.files["azure-executions.json"],
                                     writer_execution="writer-job", reader_execution="reader-job")

    def write(self, name, value):
        file = self.root / name
        file.write_bytes(serialized(value))
        return file

    def sign(self, env=CONTEXT, *, phase=refresh.NAMESPACE_PHASE):
        self.write("writer-refresh.json", self.writer)
        approval = self.write("writer-refresh-approval.json", refresh.scope(env, self.root, self.files))
        approval.with_suffix(".json.sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n",
                        f"{owner.NAMESPACE}-{phase}", str(approval)], capture_output=True, check=True, timeout=10)

    def verify(self, env=CONTEXT, now=None):
        return refresh.verify_for_transfer(self.paths, env, self.phase, self.release,
                                           self.migration, self.record, now or self.now)

    def test_fresh_signed_writer_can_follow_a_reservation_older_than_three_minutes(self):
        self.sign()
        writer, _ = self.verify()
        self.assertEqual(writer, self.writer)

    def test_stale_future_or_pre_readback_receipt_is_refused(self):
        for when in ("2026-01-01T12:23:59Z", "2026-01-01T12:24:00Z", "2026-01-01T12:27:01Z"):
            with self.subTest(when=when):
                self.writer["observedAt"] = when
                self.sign()
                with self.assertRaisesRegex(owner.Refusal, "WRITER_RECEIPT_EXPIRED|INVALID_WRITER_RECEIPT_TIME"):
                    self.verify()

    def test_changed_scope_or_active_writers_refuse_even_with_valid_signature(self):
        original = self.writer.copy()
        for change in ({"writerHoldId": "44444444-4444-4444-8444-444444444444"},
                       {"deploymentId": "22222222-2222-2222-2222-222222222222"},
                       {"schemaContractSha256": "d" * 64}, {"pausedSince": "2026-01-01T12:23:00Z"},
                       {"runtimeSessions": 1}, {"state": "writers-running"}):
            with self.subTest(change=change):
                self.writer = {**original, **change}
                self.sign()
                with self.assertRaisesRegex(owner.Refusal, "WRITER_HOLD_MISMATCH|WRITERS_NOT_FENCED"):
                    self.verify()

    def test_exact_run_signature_and_all_reservation_files_are_required(self):
        self.sign()
        with self.assertRaisesRegex(owner.Refusal, "SCOPE_MISMATCH"):
            self.verify({**CONTEXT, "GITHUB_RUN_ID": "999"})
        for name, path in self.files.items():
            with self.subTest(name=name):
                previous = path.read_bytes()
                path.write_bytes(previous + b" ")
                with self.assertRaisesRegex(owner.Refusal, "EVIDENCE_CHANGED"):
                    self.verify()
                path.write_bytes(previous)
        self.sign(phase="upload")
        with self.assertRaisesRegex(owner.Refusal, "SIGNATURE_INVALID"):
            self.verify()
        self.sign()
        (self.root / "writer-refresh-approval.json.sig").unlink()
        with self.assertRaisesRegex(owner.Refusal, "INPUT_NOT_REGULAR"):
            self.verify()
