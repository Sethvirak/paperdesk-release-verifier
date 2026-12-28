"""The unchanged path has its own evidence and cannot stand in for a migration."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
import zipfile

from test_folio_maintenance_handoff import BASE, NOW, TARGET, digest, evidence, serialized
import folio_maintenance_handoff as gate
import folio_maintenance_inventory as inventory


class UnchangedTests(unittest.TestCase):
    def setUp(self):
        plan, baseline, receipt, rollback, *_ = evidence()
        plan["schemaMode"] = "unchanged"
        plan["releasePlan"]["sourceRunAttempt"] = "1"
        receipt["state"] = "verified-unchanged"
        plan["afterSchemaContractSha256"] = receipt["afterSchemaContractSha256"] = plan["beforeSchemaContractSha256"]
        receipt.update(verifiedAt=receipt.pop("committedAt"), readOnly=True, probeConnectionClosed=True,
                       observations=[dict(at=t, otherClientSessions=0, runtimeSessions=0)
                                     for t in ("2026-01-01T12:19:58Z", "2026-01-01T12:19:59Z")])
        plan["migrationReceiptSha256"] = digest(serialized(receipt))
        self.plan, self.baseline, self.receipt, self.rollback = plan, baseline, receipt, rollback

    def test_scope_requires_signed_upload(self):
        gate.require_receipts(self.plan, self.baseline, self.receipt, self.rollback, NOW)
        approval = {"schemaVersion": 1, "approval": {"planSha256": gate.handoff_digest(self.plan)}}
        with self.assertRaisesRegex(gate.Refusal, "REQUIRES_SIGNED_UPLOAD"):
            gate.require_maintenance_approval(self.plan, approval, NOW)
        for change in (dict(schemaMode="other"), dict(afterSchemaContractSha256="c"*64),
                       dict(releasePlan=dict(self.plan["releasePlan"], sourceRunAttempt="2"))):
            with self.subTest(change=change), self.assertRaises(gate.Refusal):
                gate.handoff_digest(dict(self.plan, **change))
        del self.plan["schemaMode"]
        with self.assertRaisesRegex(gate.Refusal, "REQUIRES_SCHEMA_TRANSITION"):
            gate.handoff_digest(self.plan)

    def test_evidence_must_be_read_only_closed_fresh_and_ordered(self):
        samples = self.receipt["observations"]
        for change in (dict(state="committed"), dict(readOnly=False), dict(probeConnectionClosed=False),
                       dict(observations=samples[:1]), dict(observations=samples[::-1]),
                       dict(runtimeSessions=False), dict(verifiedAt="2026-01-01T12:20:40Z"),
                       dict(committedAt=self.receipt["verifiedAt"]), dict(planSha256="1"*64)):
            with self.subTest(change=change), self.assertRaises(gate.Refusal):
                gate.require_receipts(self.plan, self.baseline, dict(self.receipt, **change), self.rollback, NOW)
        for field in ("otherClientSessions", "runtimeSessions"):
            for number in (1, False):
                bad = deepcopy(self.receipt)
                bad["observations"][0][field] = number
                with self.assertRaises(gate.Refusal):
                    gate.require_receipts(self.plan, self.baseline, bad, self.rollback, NOW)
        with self.assertRaisesRegex(gate.Refusal, "EXPIRED"):
            gate.require_receipts(self.plan, self.baseline, self.receipt, self.rollback, NOW + timedelta(minutes=20))
        normal, *_ = evidence()
        with self.assertRaises(gate.Refusal):
            gate.require_receipts(normal, self.baseline, self.receipt, self.rollback, NOW)

    def test_bound_server_bytes_and_file_sets(self):
        def write(path, revision, changes, fake=False):
            files = {"server/production-backend-server.js": b"app", "server/database/module.js": b"db",
                     "ui/index.html": revision.encode(), inventory.MARKER: revision.encode()}
            files.update(changes)
            rows = [{"path": name, "sha256": digest(data)} for name, data in files.items()]
            if fake:
                files["server/database/module.js"] = b"altered"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in files.items():
                    archive.writestr(name, data)
                archive.writestr(inventory.MANIFEST, serialized({"files": rows, "releaseSha": revision}))
            return digest(path.read_bytes())

        with tempfile.TemporaryDirectory() as directory:
            old, new = Path(directory)/"old.zip", Path(directory)/"new.zip"
            self.plan["rollbackZipSha256"] = write(old, BASE, {})
            self.plan["preparedZipSha256"] = write(new, TARGET, {})
            inventory.require_same_backend(new, old, self.plan)
            inventory.require_schema_backend(new, old, self.plan, None)
            with self.assertRaisesRegex(gate.Refusal, "EMPTY_BACKEND_REVIEW"):
                inventory.backend_review(new, old, self.plan)
            for changes in ({"server/database/module.js": b"changed"}, {"schema.sql": b"change"},
                            {"scripts/migrations/new.js": b"new"}, {"server/routes/test.js": b"route"}):
                self.plan["preparedZipSha256"] = write(new, TARGET, changes)
                with self.assertRaisesRegex(gate.Refusal, "BACKEND_DIFFERS"):
                    inventory.require_same_backend(new, old, self.plan)
            self.plan["preparedZipSha256"] = write(new, TARGET, {}, fake=True)
            with self.assertRaisesRegex(gate.Refusal, "MANIFEST_MISMATCH"):
                inventory.require_same_backend(new, old, self.plan)

            self.plan["preparedZipSha256"] = write(new, TARGET, {"server/routes/new.js": b"new",
                                                                 "server/production-backend-server.js": b"updated"})
            review = inventory.backend_review(new, old, self.plan)
            self.assertEqual([row["path"] for row in review["changes"]],
                             ["server/production-backend-server.js", "server/routes/new.js"])
            self.assertIsNone(review["changes"][1]["before"])
            approval = inventory.review_digest(review)
            inventory.require_schema_backend(new, old, self.plan, approval)
            for missing in (None, "", "invalid", "0"*64):
                with self.subTest(approval=missing), self.assertRaises(gate.Refusal):
                    inventory.require_schema_backend(new, old, self.plan, missing)
            with self.assertRaisesRegex(gate.Refusal, "BACKEND_DIFFERS"):
                inventory.require_same_backend(new, old, self.plan)
            for changes in ({"schemaMode": "other"}, {"afterSchemaContractSha256": "c"*64},
                            {"beforeSchemaContractSha256": "d"*64, "afterSchemaContractSha256": "d"*64},
                            {"releasePlan": dict(self.plan["releasePlan"], sourceRunId="999999")},
                            {"releasePlan": dict(self.plan["releasePlan"], sourceRunAttempt="2")}):
                with self.subTest(scope=changes), self.assertRaises(gate.Refusal):
                    inventory.require_schema_backend(new, old, dict(self.plan, **changes), approval)
            self.plan["preparedZipSha256"] = write(new, TARGET, {"server/routes/new.js": b"drift"})
            with self.assertRaisesRegex(gate.Refusal, "REVIEW_MISMATCH"):
                inventory.require_schema_backend(new, old, self.plan, approval)
            for name in ("server/database/module.js", "schema.sql", "scripts/migrations/update.js",
                         "server/schema.js", "server/internal/data.js", "server/api.json"):
                self.plan["preparedZipSha256"] = write(new, TARGET, {name: b"changed"})
                with self.subTest(name=name), self.assertRaisesRegex(gate.Refusal, "OUTSIDE_REVIEW_SCOPE"):
                    inventory.backend_review(new, old, self.plan)
            self.plan["preparedZipSha256"] = write(new, TARGET, {}, fake=True)
            with self.assertRaisesRegex(gate.Refusal, "MANIFEST_MISMATCH"):
                inventory.require_schema_backend(new, old, self.plan, approval)
            self.plan["preparedZipSha256"] = write(new, TARGET, {})
            self.plan["rollbackZipSha256"] = write(old, BASE, {"server/routes/old.js": b"gone"})
            with self.assertRaisesRegex(gate.Refusal, "OUTSIDE_REVIEW_SCOPE"):
                inventory.backend_review(new, old, self.plan)
