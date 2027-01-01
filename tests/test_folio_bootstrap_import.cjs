"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");
const { approvalBytes, executeImport, verifyApprovals } = require("../scripts/folio_bootstrap_import.cjs");

const now = Date.parse("2026-01-01T00:15:00.000Z");
const sha = (label) => crypto.createHash("sha256").update(label).digest("hex");

function fixture({ sameKey = false } = {}) {
  const sourceSha = "a".repeat(40);
  const evidenceNames = [
    "acceptedRuntime", "rollbackZip", "runtimeChecksum", "verifierReceipt",
    "inputManifest", "runtimeManifest", "rootLockfile", "widgetLockfile",
    "rootSbom", "widgetSbom", "provenance", "acceptanceContract",
    "archiveLineage", "rollbackRehearsal", "providerPreflight", "operatorAuthorization",
  ];
  const plan = {
    schema: "paperdesk-folio-first-registry-import/v1",
    operation: "first-registry-import",
    authorizationId: "1".repeat(32),
    sourceSha,
    app: { resourceId: "/test/site", liveUrl: "https://app.master-data-structure.com" },
    registry: {
      containerResourceId: "/test/registry",
      packageContainerResourceId: "/test/packages",
      strictManifest: "v2/accepted/" + sourceSha + "/manifest.json",
      bootstrapManifest: "v2/accepted/" + sourceSha + "/bootstrap-consumed/manifest.json",
      retentionDays: 91,
    },
    source: {
      verifierCommit: "b".repeat(40),
      executorSha256: sha("executor"),
      adapterSha256: sha("adapter"),
    },
    evidence: Object.fromEntries(evidenceNames.map((name) => [name, sha(name)])),
    notBefore: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-01T01:00:00.000Z",
  };
  const initialKey = crypto.generateKeyPairSync("ed25519");
  const signers = ["recovery-owner", "security-owner"].map((role, index) => ({
    ...((index === 0 || sameKey) ? initialKey : crypto.generateKeyPairSync("ed25519")),
    approverId: "test-" + role, role,
  }));
  const trustBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    trustId: "paperdesk-production-approvers",
    trustedApprovers: signers.map(({ approverId, role, publicKey }) => ({
      approverId, role,
      publicKeySpkiBase64: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    })),
  }));
  const approvals = signers.map(({ approverId, role, privateKey }) => {
    const approval = { approverId, role, decision: "approve", signedAt: "2026-01-01T00:05:00.000Z" };
    return { ...approval, signature: crypto.sign(null, approvalBytes(plan, approval), privateKey).toString("base64url") };
  });
  const pins = {
    sourceSha, appResourceId: plan.app.resourceId, source: structuredClone(plan.source),
    containerResourceId: plan.registry.containerResourceId, packageContainerResourceId: plan.registry.packageContainerResourceId,
    rollbackZipSha256: plan.evidence.rollbackZip, approverTrustSha256: sha(trustBytes),
  };
  return { plan, approvals, trustBytes, pins };
}

test("accepts two independent signatures over the exact import payload", () => {
  const { plan, approvals, trustBytes, pins } = fixture();
  assert.match(verifyApprovals(plan, approvals, trustBytes, { pins, now }), /^[a-f0-9]{64}$/);
  plan.evidence.runtimeChecksum = sha("altered");
  assert.throws(() => verifyApprovals(plan, approvals, trustBytes, { pins, now }), /signature does not authorize/);
});

test("rejects a missing role, reused key, substituted trust, and expired authorization", () => {
  const { plan, approvals, trustBytes, pins } = fixture({ sameKey: true });
  assert.throws(() => verifyApprovals(plan, approvals.slice(0, 1), trustBytes, { pins, now }), /two production/);
  assert.throws(() => verifyApprovals(plan, approvals, trustBytes, { pins, now }), /independent identities and keys/);
  assert.throws(() => verifyApprovals(plan, approvals, Buffer.from("{}"), { pins, now }), /trust pin required/);
  assert.throws(() => verifyApprovals(plan, approvals, trustBytes, { pins, now: now + 3_600_000 }), /execution window/);
});

test("blocks writes unless both exact V2 manifests are absent and checks a separate readback", async () => {
  const input = fixture();
  const { plan } = input;
  const preflight = {
    observedAt: "2026-01-01T00:14:59.000Z", liveSha: plan.sourceSha, dnsOnly: true,
    privateAccessOnly: true, sharedKeyAllowed: false, retentionState: "Locked", retentionDays: 91,
    strictManifestStatus: 404, bootstrapManifestStatus: 200,
    evidenceSha256: plan.evidence.providerPreflight,
  };
  const descriptor = {
    blob: plan.registry.bootstrapManifest, versionId: "fixture-version",
    etag: '"fixture-etag"', sha256: sha("manifest"),
  };
  let writes = 0;
  let complete = false;
  const reader = {
    observe: async () => preflight,
    verifyAccepted: async (_plan, _descriptor, authorizationSha256) => ({
      complete, descriptor, authorizationSha256, sourceSha: plan.sourceSha,
      rollbackZipSha256: plan.evidence.rollbackZip, acceptedRuntimeSha256: plan.evidence.acceptedRuntime,
    }),
  };
  const provider = { importCreateOnly: async () => { writes += 1; return descriptor; } };
  const run = () => executeImport({ ...input, provider, reader, clock: () => now });
  await assert.rejects(run, /independent V2 and Folio preflight/);
  assert.equal(writes, 0);
  preflight.bootstrapManifestStatus = 404;
  await assert.rejects(run, /readback did not match/);
  assert.equal(writes, 1);
  complete = true;
  assert.deepEqual((await run()).descriptor, descriptor);
});
