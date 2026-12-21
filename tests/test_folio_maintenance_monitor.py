"""Offline OneDeploy timing, fail-closed identity, and archive/VFS inventory checks."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
import zipfile

from test_folio_maintenance_handoff import BASE, DEPLOYMENT, OTHER_DEPLOYMENT, NOW, TARGET, digest, serialized
import folio_maintenance_inventory as inventory
import folio_maintenance_monitor as monitor
import folio_maintenance_transfer as transfer
from verify_folio_pilot_azure import Refusal


def entry(ident=OTHER_DEPLOYMENT, status=4, **kwargs):
    props = dict(id=ident, status=status, active=status == 4, complete=status in (3, 4),
                 received_time="2026-01-01T12:22:10Z", end_time="2026-01-01T12:41:00.0000001Z",
                 deployer="OneDeploy")
    props.update(kwargs)
    return {"name": "app/" + ident, "properties": props}


def listing(*rows):
    return {"value": list(rows)}


class MonitorTests(unittest.TestCase):
    def observe(self, *history):
        self.changes = []
        fetch = Mock(side_effect=history)
        with patch.object(monitor.time, "monotonic", return_value=0) as clock, \
             patch.object(monitor.time, "sleep", side_effect=lambda seconds: setattr(
                 clock, "return_value", clock.return_value + seconds)), patch("builtins.print"):
            return monitor.observe(fetch, {DEPLOYMENT}, DEPLOYMENT, NOW,
                                   lambda **kw: self.changes.append(kw), timeout=20 * len(history))

    def test_transient_failure_then_active_same_operation(self):
        before = entry(DEPLOYMENT)
        history = [listing(before), listing(before, entry("temp-upload", 1, is_temp=True)),
                   listing(before, entry(status=1)), TimeoutError(), listing(before, entry(status=3)),
                   HTTPError("fixture", 503, "", {}, None), listing(before, entry(active=False)),
                   listing(entry(DEPLOYMENT, active=False), entry())]
        self.assertEqual(self.observe(*history), OTHER_DEPLOYMENT)
        self.assertEqual([s["providerStatus"] for s in self.changes], [1, 3, 4, 4])
        self.assertTrue(all(s["deploymentId"] == OTHER_DEPLOYMENT for s in self.changes))

    def test_inactive_partial_or_failed_receipts_never_count_as_success(self):
        for row in (entry(status=3), entry(status=2), entry(complete=False), entry(active=False), entry(DEPLOYMENT)):
            with self.subTest(row=row), self.assertRaisesRegex(Refusal, "RECONCILE"):
                self.observe(listing(row))

    def test_concurrent_stale_replaced_or_invalid_deployments_are_rejected(self):
        other = entry("33333333-3333-3333-3333-333333333333")
        for history in ([listing(entry(), other)], [listing(entry(status=2)), listing(other)],
                        [listing(entry(status=1)), listing()], [listing(entry(), entry(DEPLOYMENT))],
                        [listing(entry(ident="../latest"))], [listing(entry(status=True))],
                        [listing(entry(received_time="2025-12-31T00:00:00Z"))],
                        [listing(entry(deployer="Another"))], [dict(listing(entry()), nextLink="other")],
                        [HTTPError("fixture", 403, "", {}, None)]):
            with self.subTest(history=history), self.assertRaises(Refusal):
                self.observe(*history)

    def test_kudu_reads_retry_only_transient_failures(self):
        with patch.object(monitor.time, "sleep"):
            denied = HTTPError("fixture", 403, "", {}, None)
            fetch = Mock(side_effect=[TimeoutError(), HTTPError("fixture", 503, "", {}, None), b"ok"])
            self.assertEqual(monitor.retry_read(fetch), b"ok")
            fetch = Mock(side_effect=denied)
            with self.assertRaises(HTTPError):
                monitor.retry_read(fetch)
            fetch.assert_called_once()

    def test_transport_never_follows_location_or_persists_untrusted_tracking_text(self):
        with patch.object(transfer, "HTTPSConnection") as dial:
            response = dial.return_value.getresponse.return_value
            response.status = 202
            response.getheader.return_value = "https://untrusted.invalid/"
            self.assertEqual(transfer.send_once("test-token", b"body", 4), (202, None))
            dial.return_value.request.assert_called_once()
            dial.return_value.close.assert_called_once()

    def test_workflow_forecasts_before_reservation_and_saves_failure_evidence(self):
        root = Path(transfer.__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/folio-maintenance-transfer.yml").read_text()
        self.assertLess(workflow.index("prepare-reservation"), workflow.index("folio_maintenance_inventory.py"))
        self.assertLess(workflow.index("folio_maintenance_inventory.py"), workflow.index("await-reservation"))
        self.assertIn("always() && steps.transfer.outcome != 'skipped'", workflow)
        self.assertIn("observation/*.json", workflow)
        self.assertIn("timeout-minutes: 70", workflow)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.old = self.base / "old.zip"
        self.new = self.base / "new.zip"
        self.asset = inventory.COMPRESSED + "/current.br"
        self.plan = {"releasePlan": {"candidateSha": TARGET, "expectedLiveSha": BASE},
                     "rollbackZipSha256": self.archive(self.old, BASE, ["old/a.js", "removed.js"]),
                     "preparedZipSha256": self.archive(self.new, TARGET, [self.asset, "new.js"])}

    @staticmethod
    def archive(path, release, names):
        content = {name: b"example" for name in names}
        content[inventory.MARKER] = release.encode()
        manifest = {"releaseSha": release, "files": [
            {"path": name, "sha256": digest(data)} for name, data in content.items()]}
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in content.items():
                archive.writestr(name, data)
            archive.writestr(inventory.MANIFEST, serialized(manifest))
        return digest(path.read_bytes())

    def test_compare_and_read_affected_parents_without_fetching_unknown_files(self):
        package, delta = inventory.compare(self.new, self.old, self.plan)
        self.assertEqual(delta["previousOnlyDirectories"], ["old"])
        self.assertEqual(set(delta["previousOnlyFiles"]), {"old/a.js", "removed.js"})
        encoded = "a" * 64 + ".gz"
        with zipfile.ZipFile(self.new) as archive:
            contents = {name: archive.read(name) for name in (inventory.MARKER, inventory.MANIFEST)}
        contents.update({"": serialized([{"name": n} for n in
                                         ["removed.js", "server", "assets", "new.js", "unreviewed.txt"]]),
                         inventory.COMPRESSED + "/": serialized([{"name": "current.br"}, {"name": encoded}])})
        live = inventory.inspect_live(package, delta, lambda path, limit: contents[path])
        self.assertEqual(live["previousOnlyFilesPresent"], ["removed.js"])
        self.assertEqual(live["previousOnlyDirectoriesPresent"], [])
        self.assertEqual(live["unlistedCompressedPaths"], [inventory.COMPRESSED + "/" + encoded])
        self.assertNotIn("unreviewed.txt", json.dumps(live))
        self.assertEqual(live["unknownPathDigests"], [digest(b"unreviewed.txt")])
        self.assertFalse(live["activationAuthorized"] or live["cleanupAuthorized"])
        contents[inventory.MANIFEST] = b"wrong"
        with self.assertRaisesRegex(Refusal, "MARKER_MISMATCH"):
            inventory.inspect_live(package, delta, lambda path, limit: contents[path])

    def test_invalid_zip_digest_paths_and_type_conflicts_stop_before_publication(self):
        with self.assertRaisesRegex(Refusal, "DIGEST_MISMATCH"):
            inventory.compare(self.old, self.new, self.plan)
        for names in (["../escape"], ["/absolute"], ["a\\b"], ["old"], ["a", "a/b"]):
            self.plan["preparedZipSha256"] = self.archive(self.new, TARGET, names)
            with self.subTest(names=names), self.assertRaises(Refusal):
                inventory.compare(self.new, self.old, self.plan)

    def test_kudu_identity_and_observer_are_both_required(self):
        package, delta = inventory.compare(self.new, self.old, self.plan)
        delta["previousDeploymentId"] = DEPLOYMENT
        changes = Mock()
        with patch("builtins.print"), patch.object(transfer, "deployment_list", return_value=listing(entry())), \
             patch.object(transfer, "get") as read, patch.object(transfer.handoff, "require_readback") as observer, \
             patch.object(inventory, "inspect_live") as inspect, patch.object(inventory, "report"):
            read.return_value = serialized(entry(DEPLOYMENT)["properties"])
            with self.assertRaisesRegex(Refusal, "KUDU_DEPLOYMENT_MISMATCH"):
                transfer.reconcile("test", "tenant", {DEPLOYMENT}, {}, NOW, changes, package, delta, self.base)
            inspect.assert_not_called()
            observer.assert_not_called()
            read.return_value = serialized(entry()["properties"])
            inspect.return_value = dict(previousOnlyFilesPresent=["removed.js"], previousOnlyDirectoriesPresent=[],
                                        unlistedCompressedPaths=[], unknownPathDigests=[])
            ident = transfer.reconcile("test", "tenant", {DEPLOYMENT}, {}, NOW, changes, package, delta, self.base)
            self.assertEqual(ident, OTHER_DEPLOYMENT)
            self.assertEqual(read.call_args.args[0], f"https://{transfer.SCM_HOST}/api/deployments/{OTHER_DEPLOYMENT}")
            observer.assert_called_once_with({}, OTHER_DEPLOYMENT)
            changes.assert_called_with(maintenanceVerified=True, extraEntries=1)
