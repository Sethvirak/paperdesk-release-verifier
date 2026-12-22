"""Folio maintenance publisher review rules, without provider activity."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import folio_maintenance_publisher as publisher
from verify_folio_pilot_azure import APP, GROUP, OWNER_ID, Refusal

FIXTURE_SHA = "a1" * 20
CALLER_SHA = "c2" * 20
FIXTURE_ZIP_SHA = "b3" * 32
CONTEXT = {
    "GITHUB_REPOSITORY": publisher.CALLER_REPO,
    "GITHUB_REPOSITORY_ID": publisher.CALLER_ID,
    "GITHUB_REPOSITORY_OWNER_ID": OWNER_ID,
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": publisher.CALLER_WORKFLOW,
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_RUN_ID": "19",
    "GITHUB_SHA": CALLER_SHA,
    "CONTROL_WORKFLOW_REF": f"{publisher.WORKFLOW}@{FIXTURE_SHA}",
    "CONTROL_WORKFLOW_SHA": FIXTURE_SHA,
    "FOLIO_MAINTENANCE_MODE": "review",
}

def closed_maintenance_approval_fixtures(test):
    """Model a closed maintenance release without reading a live approval record."""
    root = Path(test.enterContext(tempfile.TemporaryDirectory()))
    records = {}
    paths = {}
    for source, expected in publisher.CLOSED_RECORDS.items():
        fixture = root / source.name
        fixture.write_text(json.dumps(expected), encoding="utf-8")
        records[fixture] = expected
        paths[source] = fixture
    test.enterContext(patch.object(publisher, "CLOSED_RECORDS", records))
    return paths


class MaintenancePublisherReviewTests(unittest.TestCase):
    def test_valid_context_returns_review_only(self):
        with patch.object(publisher, "read_document",
                          side_effect=lambda path: (publisher.CLOSED_RECORDS[path], "fixture")):
            self.assertEqual(publisher.review_source(CONTEXT), {
                "status": "FOLIO_MAINTENANCE_PUBLISHER_REVIEW_ONLY",
                "workflowSha": FIXTURE_SHA,
                "runId": "19",
                "publisherEnabled": False,
            })

    def test_refuses_wrong_context_before_reading_approval(self):
        changes = {
            "GITHUB_REPOSITORY": "sample/fork",
            "GITHUB_REPOSITORY_ID": "8",
            "GITHUB_REPOSITORY_OWNER_ID": "9",
            "GITHUB_REF": "refs/heads/review",
            "GITHUB_WORKFLOW_REF": "sample/fork/.github/workflows/other.yml@refs/heads/main",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_RUN_ATTEMPT": "2",
            "FOLIO_MAINTENANCE_MODE": "publish",
            "CONTROL_WORKFLOW_REF": f"{publisher.WORKFLOW}@refs/heads/main",
            "CONTROL_WORKFLOW_SHA": "main",
            "GITHUB_SHA": "main",
            "GITHUB_RUN_ID": "0",
        }
        with patch.object(publisher, "read_document") as reader:
            for field, changed in changes.items():
                with self.subTest(field=field), self.assertRaises(Refusal):
                    publisher.review_source(dict(CONTEXT, **{field: changed}))
            reader.assert_not_called()

    def test_refuses_any_armed_approval(self):
        for record in publisher.CLOSED_RECORDS:
            def read(path):
                value = dict(publisher.CLOSED_RECORDS[path])
                if path == record:
                    key = next(name for name in value if name != "schemaVersion")
                    value[key] = "armed"
                return value, "fixture"
            with self.subTest(record=record.name), patch.object(publisher, "read_document", side_effect=read):
                with self.assertRaisesRegex(Refusal, "MAINTENANCE_PUBLISHER_EXPECTS_CLOSED_APPROVALS"):
                    publisher.review_source(CONTEXT)

    def test_active_one_deploy_record_refuses_maintenance_publisher(self):
        paths = closed_maintenance_approval_fixtures(self)
        active = {
            "schemaVersion": 1,
            "approval": {
                "planSha256": "8" * 64,
                "notBefore": "2026-12-22T09:29:01Z",
                "expiresAt": "2026-12-22T13:29:01Z",
            },
        }
        paths[publisher.RELEASE_APPROVAL].write_text(json.dumps(active), encoding="utf-8")
        with self.assertRaisesRegex(Refusal, "MAINTENANCE_PUBLISHER_EXPECTS_CLOSED_APPROVALS"):
            publisher.review_source(CONTEXT)

    def test_zip_transfer_uses_exact_target_with_no_clean_or_restart(self):
        package = Path("verified.zip")
        with patch.object(publisher, "require_bound_package") as verify:
            args = publisher.maintenance_zip_args(package, FIXTURE_ZIP_SHA)
        verify.assert_called_once_with(package, FIXTURE_ZIP_SHA)
        self.assertEqual(args[:3], ["az", "webapp", "deploy"])
        for flag, expected in {
            "--resource-group": GROUP,
            "--name": APP,
            "--src-path": str(package.resolve()),
            "--type": "zip",
            "--clean": "false",
            "--restart": "false",
            "--track-status": "true",
            "--enable-kudu-warmup": "false",
        }.items():
            self.assertEqual(args.count(flag), 1)
            self.assertEqual(args[args.index(flag) + 1], expected)

    def test_rejects_bad_package_before_assembling_a_transfer(self):
        with patch.object(publisher, "require_bound_package") as verify:
            for name, digest in (("package.tar", FIXTURE_ZIP_SHA), ("package.zip", "bad")):
                with self.subTest(name=name), self.assertRaises(Refusal):
                    publisher.maintenance_zip_args(Path(name), digest)
            verify.assert_not_called()

if __name__ == "__main__":
    unittest.main()
