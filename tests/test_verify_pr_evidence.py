"""Synthetic tests for the PR evidence comparison."""
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_pr_evidence as verifier


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class FixtureSource:
    def __init__(self, files):
        self.files = files
        self.baseline = files.copy()
        self.modes = dict.fromkeys(files, b"100644")

    def read(self, name):
        return self.files[name]

    def read_baseline(self, commit, name):
        return self.baseline[name]


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.commit = "c" * 40
        row = {"name": "tenant_notes", "rls": False, "forceRls": False, "policies": []}
        baseline = {
            "format": "folio-tenant-schema-policy-v2",
            "version": 2,
            "qualification": {"state": "QUALIFIED"},
            "tables": [row],
            "functions": [],
        }
        candidate = {
            **baseline,
            "tables": [{**row, "rls": True, "forceRls": True, "policies": ["notes_by_tenant"]}],
        }
        owner_digest = "f" * 64
        candidate["qualification"] = {
            "state": "UNREVIEWED_CANDIDATE",
            "ownerSourceSha256": owner_digest,
            "reviewedFixtureReceiptSha256": None,
            "schemaSha256": verifier.sha(encoded({"tables": candidate["tables"], "functions": []})),
        }
        data = encoded(candidate)
        self.source = FixtureSource({
            verifier.CATALOG: encoded(baseline),
            verifier.TENANT_INVENTORY: encoded({"database": {"knownApplicationGuardedTenantTables": ["tenant_notes"]}}),
        })
        self.fixture = {
            "format": "paperdesk-native-postgres-catalog-fixture-v1",
            "sourceCommit": self.commit,
            "postgresMajor": 16,
            "catalogSha256": verifier.sha(data),
            "ownerSourceSha256": owner_digest,
            "forcedRlsRelations": ["tenant_notes"],
            "twoTenantChecks": "passed",
        }
        self.files = {"catalog.json": data, "reproduced-catalog.json": data, "fixture.json": encoded(self.fixture)}

    def test_exact_catalog_comparison(self):
        self.assertEqual(verifier.compare_catalog(self.source, self.files, self.commit, "b" * 40)["newlyForcedRls"], 1)

    def test_mismatched_reproduction_rejected(self):
        self.files["reproduced-catalog.json"] = b"{}"
        with self.assertRaisesRegex(verifier.EvidenceError, "reproduction differ"):
            verifier.compare_catalog(self.source, self.files, self.commit, "b" * 40)

    def test_fixture_for_another_commit_rejected(self):
        self.fixture["sourceCommit"] = "d" * 40
        self.files["fixture.json"] = encoded(self.fixture)
        with self.assertRaisesRegex(verifier.EvidenceError, "scope or pins"):
            verifier.compare_catalog(self.source, self.files, self.commit, "b" * 40)

    def test_changed_baseline_inventory_rejected(self):
        self.source.files[verifier.TENANT_INVENTORY] = b"{}"
        with self.assertRaisesRegex(verifier.EvidenceError, "pinned baseline"):
            verifier.compare_catalog(self.source, self.files, self.commit, "b" * 40)

    def test_unexpected_force_rls_delta_rejected(self):
        altered = encoded({"database": {"knownApplicationGuardedTenantTables": ["unexpected_relation"]}})
        self.source.files[verifier.TENANT_INVENTORY] = altered
        self.source.baseline[verifier.TENANT_INVENTORY] = altered
        with self.assertRaisesRegex(verifier.EvidenceError, "exception list"):
            verifier.compare_catalog(self.source, self.files, self.commit, "b" * 40)


class AsrTests(unittest.TestCase):
    def setUp(self):
        self.commit = "e" * 40
        lock_file = verifier.PORTABLE + "requirements-lock.txt"
        inventory_file = verifier.LICENSES + "inventory.json"
        old_license = verifier.LICENSES + "retired/abcd-LICENSE.txt"
        new_license = verifier.LICENSES + "pinned/abcd-LICENSE.txt"
        history = verifier.HISTORY + "before.txt"
        entrypoint = "tests/fixtures/asr_current_entrypoint_admission.json"
        current_lock = ("pinned==1 --hash=sha256:" + "a" * 64 + "\n").encode()
        old_lock = current_lock + ("retired==1 --hash=sha256:" + "b" * 64 + "\n").encode()
        notice = b"synthetic license"
        inventory = encoded([{"name": "pinned", "version": "1", "files": [{
            "retainedFile": "licenses/pinned/abcd-LICENSE.txt",
            "installedPath": "pinned.dist-info/LICENSE.txt",
            "sha256": verifier.sha(notice),
        }]}])
        source_files = {
            lock_file: current_lock,
            inventory_file: inventory,
            new_license: notice,
            entrypoint: b"{}",
            verifier.CAPTURE_DRIVER: b"capture",
        }
        previous_pins = {
            lock_file: verifier.pin(old_lock),
            inventory_file: verifier.pin(b"[]"),
            entrypoint: verifier.pin(b"{}"),
            old_license: verifier.pin(b"retired notice"),
            history: verifier.pin(b"historical data"),
        }
        predecessor = encoded({
            "directoryInventory": sorted([lock_file, inventory_file, old_license]),
            "inventoryDirectories": ["scripts/local-asr"],
            "inventoryExtensions": [".txt", ".json"],
            "currentInputKeys": [lock_file],
            "currentGuardKeys": [entrypoint],
            "changedOwnerFunctionalGuards": [],
            "immutableLineageSources": {},
            "currentDriverPaths": [verifier.CAPTURE_DRIVER],
            "currentDriverSources": {verifier.CAPTURE_DRIVER: verifier.pin(source_files[verifier.CAPTURE_DRIVER])},
            "sourceClosure": previous_pins,
        })
        self.source = FixtureSource({**source_files, verifier.ASR_PREDECESSOR: predecessor})
        self.package = {
            "scope": "paperdesk-asr-mime-physical-review-candidate",
            "sourceCommit": self.commit,
            "independentAdmissionPin": None,
            "runtimeAcceptance": None,
            "predecessorManifestSha256": verifier.sha(predecessor),
            "proposedManifest": {
                "directoryInventory": sorted([lock_file, inventory_file, new_license]),
                "addedInventory": [new_license],
                "retiredLicensePaths": {old_license: previous_pins[old_license]},
                "retainedHistoricalPins": {history: previous_pins[history]},
                "sourceClosure": {
                    **{name: verifier.pin(source_files[name]) for name in (lock_file, inventory_file, new_license, entrypoint)},
                    history: previous_pins[history],
                },
                "currentDriverSources": {verifier.CAPTURE_DRIVER: verifier.pin(source_files[verifier.CAPTURE_DRIVER])},
                "currentInputs": {lock_file: verifier.pin(current_lock)},
                "currentGuards": {entrypoint: verifier.pin(b"{}")},
                "immutableLineageSources": {},
                "currentSourceAdmissions": {},
            },
        }
        self.files = {history: b"historical data", "previous-wheel-lock.txt": old_lock}

    def compare(self):
        return verifier.compare_asr(self.source, {**self.files, "source-candidate.json": encoded(self.package)}, self.commit, "b" * 40)

    def test_exact_licenses_and_closure(self):
        result = self.compare()
        self.assertEqual(result["retiredNotices"], 1)
        self.assertEqual(result["licenseComparison"]["removedWheelNotice"], 1)
        self.assertEqual(result["retainedHistoricalFiles"], 1)

    def test_changed_source_bytes_rejected(self):
        self.source.files[verifier.PORTABLE + "requirements-lock.txt"] += b"x"
        with self.assertRaisesRegex(verifier.EvidenceError, "source bytes differ"):
            self.compare()

    def test_retired_scope_cannot_be_omitted(self):
        self.package["proposedManifest"]["retiredLicensePaths"] = {}
        with self.assertRaisesRegex(verifier.EvidenceError, "Retired notice pins"):
            self.compare()

    def test_history_content_mismatch_rejected(self):
        history = next(file for file in self.files if file.startswith(verifier.HISTORY))
        self.files[history] = b"unverified data"
        with self.assertRaisesRegex(verifier.EvidenceError, "Retained historical evidence differs"):
            self.compare()

    def test_wheel_post_release_pin_and_whitespace(self):
        hashed = " --hash=sha256:" + "a" * 64
        self.assertEqual(verifier.wheel_versions(("pkg==1.post1" + hashed).encode()), {"pkg": "1.post1"})
        with self.assertRaisesRegex(verifier.EvidenceError, "Invalid pinned wheel"):
            verifier.wheel_versions(("pkg==1 .post1" + hashed).encode())

    def test_predecessor_wheel_lock_mismatch_rejected(self):
        self.files["previous-wheel-lock.txt"] += b"x"
        with self.assertRaisesRegex(verifier.EvidenceError, "Predecessor wheel lock pin differs"):
            self.compare()


class ArchiveTests(unittest.TestCase):
    def test_member_is_read_without_extraction(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("fixture.json", b"{}")
        self.assertEqual(verifier.archive_members(stream.getvalue()), {"fixture.json": b"{}"})

    def test_noncanonical_member_is_refused(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("./fixture.json", b"{}")
        with self.assertRaisesRegex(verifier.EvidenceError, "Unsafe"):
            verifier.archive_members(stream.getvalue())

    def test_duplicate_json_key_is_refused(self):
        with self.assertRaisesRegex(verifier.EvidenceError, "Duplicate JSON"):
            verifier.document(b'{"x": 1, "x": 2}')


if __name__ == "__main__":
    unittest.main()
