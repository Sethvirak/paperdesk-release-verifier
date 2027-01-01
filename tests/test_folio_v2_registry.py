import datetime as dt
import io
import unittest
import zipfile
from unittest import mock

from provider import folio_v2_registry as folio
from provider.private_release_bridge_azure import BlobWorm
from scripts import private_release_mailbox as core


SHA = "a" * 40
STORE_ID = (
    "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/synthetic-rg"
    "/providers/Microsoft.Storage/storageAccounts/synthetictest/blobServices/default/containers/"
)


class Tokens:
    def __init__(self, principal):
        self.principal = principal

    def get(self, resource):
        return "synthetic-token"

    def identity_projection(self, resource):
        return {"principalId": self.principal, "tenantId": "synthetic-tenant"}


class Store:
    def __init__(self, container, operation_log):
        self.base = f"https://synthetictest.blob.core.windows.net/{container}/"
        self.writer_tokens = Tokens("writer")
        self.reader_tokens = Tokens("reader")
        self.records = {}
        self.operation_log = operation_log

    def read_current(self, blob, *, exact_missing):
        if not exact_missing:
            raise AssertionError("Folio requires Azure BlobNotFound")
        if blob not in self.records:
            core.fail("blob-not-found")
        return self.records[blob]

    def create(self, blob, contents, if_none_match):
        if if_none_match != "*" or blob in self.records:
            core.fail("fixture-conditional-create-conflict")
        record = core.WormRecord(blob, contents, '"fixture-etag"', "fixture-version")
        self.records[blob] = record
        self.operation_log.append(blob)
        return record

    def read(self, blob, version_id):
        value = self.records[blob]
        if value.version_id != version_id:
            core.fail("fixture-version")
        return value


class Signer:
    tokens = Tokens("signer")

    def __call__(self, body, **_kwargs):
        return core.digest(body)


class FolioV2RegistryTests(unittest.TestCase):
    def setUp(self):
        self.log = []
        self.registry = Store("accepted-releases", self.log)
        self.packages = Store("deployment-packages", self.log)
        self.adapter = folio.FolioV2Registry(
            self.registry, self.packages, Signer(), key_id="synthetic", key_version="fixture",
            jwk={}, clock=lambda: dt.datetime(2026, 1, 1, 0, 5, tzinfo=dt.timezone.utc),
        )
        self.strict, self.bootstrap = folio.manifest_paths(SHA)
        self.materials = {name: name.encode("ascii") for name in folio.EVIDENCE}
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("server/paperdesk-release-sha.txt", SHA + "\n")
        self.materials["rollbackZip"] = data.getvalue()
        self.plan = {
            "schema": folio.CONTEXT, "operation": "first-registry-import", "sourceSha": SHA,
            "authorizationId": "1" * 32,
            "notBefore": "2026-01-01T00:00:00.000Z", "expiresAt": "2026-01-01T01:00:00.000Z",
            "registry": {
                "strictManifest": self.strict, "bootstrapManifest": self.bootstrap,
                "containerResourceId": STORE_ID + "accepted-releases",
                "packageContainerResourceId": STORE_ID + "deployment-packages",
            },
            "evidence": {name: core.digest(body) for name, body in self.materials.items()},
        }

    def authorization(self):
        return core.digest(core.canonical(self.plan)[:-1])

    def run_import(self, admit=None):
        return self.adapter.import_create_only(
            self.plan, self.materials, authorization_sha256=self.authorization(),
            admit=admit or (lambda *_: self.authorization()),
        )

    def verify_fixture_signature(self, body, signature, *_):
        if signature != core.digest(body):
            core.fail("fixture-signature")

    def test_claim_first_manifest_last_and_independent_versioned_readback(self):
        with mock.patch.object(core, "verify_ps256", side_effect=self.verify_fixture_signature):
            descriptor = self.run_import()
            self.assertEqual(self.log[0], f"v2/bootstrap/folio/{SHA}/claim.json")
            self.assertEqual(self.log[-1], self.bootstrap)
            receipt = self.adapter.verify_accepted(self.plan, descriptor, self.authorization())
            self.assertEqual(receipt["rollbackZipSha256"], self.plan["evidence"]["rollbackZip"])
            with self.assertRaisesRegex(core.MailboxError, "folio-first-import-conflict"):
                self.run_import()
            deployment = next(iter(self.packages.records))
            current = self.packages.records[deployment]
            self.packages.records[deployment] = core.WormRecord(
                deployment, b"drift", current.etag, current.version_id,
            )
            with self.assertRaisesRegex(core.MailboxError, "folio-evidence-readback"):
                self.adapter.verify_accepted(self.plan, descriptor, self.authorization())

    def test_partial_import_keeps_source_claim_and_prevents_replay(self):
        with mock.patch.object(core, "verify_ps256", side_effect=core.MailboxError("signer-down")):
            with self.assertRaisesRegex(core.MailboxError, "signer-down"):
                self.run_import()
        self.assertNotIn(self.bootstrap, self.registry.records)
        self.plan["authorizationId"] = "2" * 32
        with self.assertRaisesRegex(core.MailboxError, "fixture-conditional-create-conflict"):
            self.run_import()

    def test_wrong_evidence_or_missing_admission_cannot_claim(self):
        with self.assertRaisesRegex(core.MailboxError, "folio-protected-admission"):
            self.run_import(admit=lambda *_: None)
        self.materials["widgetSbom"] = b"changed"
        with self.assertRaisesRegex(core.MailboxError, "folio-evidence-digest"):
            self.run_import()
        self.assertEqual(self.log, [])

    def test_exact_reader_requires_azure_blob_not_found_code(self):
        for error_code in ("BlobNotFound", "ContainerNotFound", None):
            with self.subTest(error_code=error_code):
                headers = {"x-ms-error-code": error_code} if error_code else {}
                blob = BlobWorm("synthetictest", "registry", Tokens("w"), Tokens("r"),
                                http=lambda *args: core.Response(404, "", b"", headers))
                expected = "blob-not-found" if error_code == "BlobNotFound" else "blob-read-current"
                with self.assertRaisesRegex(core.MailboxError, expected):
                    blob.read_current(self.bootstrap, exact_missing=True)
