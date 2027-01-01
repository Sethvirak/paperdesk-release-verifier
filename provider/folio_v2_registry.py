"""Dormant Folio first-import store using versioned Azure Blob conditional creates."""

from __future__ import annotations

import datetime as dt
import io
import re
import zipfile
from copy import deepcopy

from provider.private_release_bridge_azure import BlobWorm, NoRedirectHttp, STORAGE, VAULT
from scripts import private_release_mailbox as core


CONTEXT = "paperdesk-folio-first-registry-import/v1"
MANIFEST_TYPE = "paperdesk-folio-v2-bootstrap-manifest/v1"
EVIDENCE = (
    "acceptedRuntime", "rollbackZip", "runtimeChecksum", "verifierReceipt",
    "inputManifest", "runtimeManifest", "rootLockfile", "widgetLockfile",
    "rootSbom", "widgetSbom", "provenance", "acceptanceContract",
    "archiveLineage", "rollbackRehearsal", "providerPreflight", "operatorAuthorization",
)
SMALL_EVIDENCE_MAX = 64 * 1024 * 1024
MAX_TOTAL = 1280 * 1024 * 1024


def manifest_paths(source_sha):
    if not isinstance(source_sha, str) or not core.SHA40.fullmatch(source_sha):
        core.fail("folio-source")
    prefix = f"v2/accepted/{source_sha}"
    return prefix + "/manifest.json", prefix + "/bootstrap-consumed/manifest.json"


def _container_url(resource_id):
    match = re.fullmatch(
        r"/subscriptions/[a-f0-9-]+/resourceGroups/[A-Za-z0-9._()-]+"
        r"/providers/Microsoft\.Storage/storageAccounts/([a-z0-9]{3,24})"
        r"/blobServices/default/containers/([a-z0-9-]{3,63})",
        resource_id,
        re.IGNORECASE,
    )
    if not match:
        core.fail("folio-container")
    return f"https://{match[1]}.blob.core.windows.net/{match[2]}/"


def azure_store(account, container, writer_tokens, reader_tokens):
    """Reuse the bridge's create-only Blob transport with its large-response ceiling."""
    return BlobWorm(account, container, writer_tokens, reader_tokens, http=NoRedirectHttp())


def _current(store, name):
    try:
        return store.read_current(name, exact_missing=True)
    except core.MailboxError as error:
        if str(error) != "blob-not-found":
            raise
        return None


def _zip_marker(data, source_sha):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            markers = [entry for entry in archive.infolist() if entry.filename == "server/paperdesk-release-sha.txt"]
            if len(markers) != 1 or markers[0].file_size != 41:
                core.fail("folio-zip-marker")
            if archive.read(markers[0]) != (source_sha + "\n").encode("ascii"):
                core.fail("folio-zip-marker")
    except zipfile.BadZipFile as error:
        raise core.MailboxError("folio-rollback-zip") from error


def _blob_for(source_sha, authorization_id, name):
    if name == "rollbackZip":
        return f"v1/accepted/{source_sha}/folio-bootstrap/{authorization_id}/deployment.zip"
    return f"v2/accepted/{source_sha}/folio-bootstrap/{authorization_id}/evidence/{name}"


class FolioV2Registry:
    """Require protected admission, an independent reader, and a version-pinned signer."""

    def __init__(self, registry, packages, signer, *, key_id, key_version, jwk, clock=None):
        self.registry = registry
        self.packages = packages
        self.signer = signer
        self.key_id = key_id
        self.key_version = key_version
        self.jwk = jwk
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def inspect(self, source_sha):
        strict, bootstrap = manifest_paths(source_sha)
        return _current(self.registry, strict), _current(self.registry, bootstrap)

    def _stores(self, plan):
        if (self.registry.base != _container_url(plan["registry"]["containerResourceId"])
                or self.packages.base != _container_url(plan["registry"]["packageContainerResourceId"])
                or self.registry.base == self.packages.base):
            core.fail("folio-store-binding")

    def _live_window(self, plan):
        start = core.parse_time(plan["notBefore"], "folio-not-before")
        expiry = core.parse_time(plan["expiresAt"], "folio-expires")
        if not start <= self.clock() < expiry or expiry - start > dt.timedelta(hours=1):
            core.fail("folio-expired")

    def _identity_boundary(self):
        writer = self.registry.writer_tokens.identity_projection(STORAGE)
        reader = self.registry.reader_tokens.identity_projection(STORAGE)
        package_writer = self.packages.writer_tokens.identity_projection(STORAGE)
        package_reader = self.packages.reader_tokens.identity_projection(STORAGE)
        signer = self.signer.tokens.identity_projection(VAULT)
        if (writer != package_writer or reader != package_reader
                or len({item["principalId"] for item in (writer, reader, signer)}) != 3
                or len({item["tenantId"] for item in (writer, reader, signer)}) != 1):
            core.fail("folio-identity-boundary")

    def import_create_only(self, plan, materials, *, authorization_sha256, admit):
        """The protected host's admit callback revalidates the two approvals and full evidence."""
        plan = deepcopy(plan)
        materials = dict(materials)
        sha = plan["sourceSha"]
        strict, bootstrap = manifest_paths(sha)
        authorization_id = plan["authorizationId"]
        if (plan.get("schema") != CONTEXT or plan.get("operation") != "first-registry-import"
                or not isinstance(authorization_id, str) or not re.fullmatch(r"[a-f0-9]{32}", authorization_id)
                or plan["registry"]["strictManifest"] != strict
                or plan["registry"]["bootstrapManifest"] != bootstrap
                or core.digest(core.canonical(plan)[:-1]) != authorization_sha256):
            core.fail("folio-authorization")
        self._stores(plan)
        self._live_window(plan)
        if set(materials) != set(EVIDENCE) or set(plan["evidence"]) != set(EVIDENCE):
            core.fail("folio-evidence-inventory")
        total = 0
        for name, body in materials.items():
            cap = core.MAX_ZIP if name in {"rollbackZip", "acceptedRuntime"} else SMALL_EVIDENCE_MAX
            if not isinstance(body, bytes) or not 0 < len(body) <= cap or core.digest(body) != plan["evidence"][name]:
                core.fail("folio-evidence-digest")
            total += len(body)
        if total > MAX_TOTAL:
            core.fail("folio-evidence-size")
        _zip_marker(materials["rollbackZip"], sha)
        if admit(deepcopy(plan), materials.copy()) != authorization_sha256:
            core.fail("folio-protected-admission")
        self._identity_boundary()
        if self.inspect(sha) != (None, None):
            core.fail("folio-first-import-conflict")

        def create(store, name, contents):
            self._live_window(plan)
            return core._worm_descriptor(core._create_read_exact(store, name, contents))

        # A source-keyed claim prevents another authorization from taking over a partial import.
        claim_path = f"v2/bootstrap/folio/{sha}/claim.json"
        claim = create(self.registry, claim_path, core.canonical({
            "schema": CONTEXT, "sourceSha": sha, "authorizationId": authorization_id,
            "authorizationSha256": authorization_sha256,
        }))
        evidence = {}
        for name in EVIDENCE:
            store = self.packages if name == "rollbackZip" else self.registry
            evidence[name] = create(store, _blob_for(sha, authorization_id, name), materials[name])
        manifest = {
            "schema": MANIFEST_TYPE, "sourceSha": sha, "authorizationId": authorization_id,
            "authorizationSha256": authorization_sha256, "claim": claim, "evidence": evidence,
        }
        signature = self.signer(core.canonical(manifest), key_id=self.key_id,
                                key_version=self.key_version, algorithm="PS256")
        core.verify_ps256(core.canonical(manifest), signature, self.jwk, self.key_id + "/" + self.key_version)
        if self.inspect(sha) != (None, None):
            core.fail("folio-first-import-conflict")
        return create(self.registry, bootstrap, core.canonical({
            "manifest": manifest, "signature": signature, "keyVersion": self.key_version,
        }))

    def verify_accepted(self, plan, descriptor, authorization_sha256):
        if core.digest(core.canonical(plan)[:-1]) != authorization_sha256:
            core.fail("folio-authorization")
        self._stores(plan)
        sha = plan["sourceSha"]
        _, bootstrap = manifest_paths(sha)
        strict, current = self.inspect(sha)
        if strict is not None or current is None or descriptor.get("blob") != bootstrap:
            core.fail("folio-manifest-coordinates")
        if core._worm_descriptor(current) != descriptor:
            core.fail("folio-manifest-current")
        _, envelope = core._read_json(self.registry, descriptor, "folio-manifest")
        if (set(envelope) != {"manifest", "signature", "keyVersion"}
                or envelope["keyVersion"] != self.key_version):
            core.fail("folio-manifest-envelope")
        manifest = envelope["manifest"]
        authorization_id = plan["authorizationId"]
        core.verify_ps256(core.canonical(manifest), envelope["signature"], self.jwk, self.key_id + "/" + self.key_version)
        if (set(manifest) != {"schema", "sourceSha", "authorizationId", "authorizationSha256", "claim", "evidence"}
                or manifest["schema"] != MANIFEST_TYPE or manifest["sourceSha"] != sha
                or manifest["authorizationId"] != authorization_id or manifest["authorizationSha256"] != authorization_sha256
                or set(manifest["evidence"]) != set(EVIDENCE)):
            core.fail("folio-manifest-binding")
        _, claim = core._read_json(self.registry, manifest["claim"], "folio-import-claim")
        if (manifest["claim"]["blob"] != f"v2/bootstrap/folio/{sha}/claim.json"
                or claim != {"schema": CONTEXT, "sourceSha": sha, "authorizationId": authorization_id,
                             "authorizationSha256": authorization_sha256}):
            core.fail("folio-claim-binding")
        for name, item in manifest["evidence"].items():
            if item["blob"] != _blob_for(sha, authorization_id, name) or item["sha256"] != plan["evidence"][name]:
                core.fail("folio-evidence-binding")
            store = self.packages if name == "rollbackZip" else self.registry
            core._read_exact(store, item, "folio-evidence")
        return {
            "complete": True, "sourceSha": sha, "descriptor": descriptor,
            "authorizationSha256": authorization_sha256,
            "rollbackZipSha256": plan["evidence"]["rollbackZip"],
            "acceptedRuntimeSha256": plan["evidence"]["acceptedRuntime"],
        }
