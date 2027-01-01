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

const { signOfflineManifest } = require("../scripts/folio_offline_manifest.cjs");
const { canonical } = require("../scripts/folio_bootstrap_import.cjs");

function offlineFixture() {
  const { plan, approvals, trustBytes, pins } = fixture();
  const { sourceSha, authorizationId } = plan;
  const authorizationSha256 = sha(canonical(plan));
  const claim = canonical({ schema: plan.schema, sourceSha, authorizationId, authorizationSha256 }) + "\n";
  const record = (blob, sha256, size) => ({ blob, sha256, size, etag: '"test"', versionId: "test-version" });
  const evidence = {};
  for (const [name, hash] of Object.entries(plan.evidence)) {
    const blob = name === "rollbackZip"
      ? "v1/accepted/" + sourceSha + "/folio-bootstrap/" + authorizationId + "/deployment.zip"
      : "v2/accepted/" + sourceSha + "/folio-bootstrap/" + authorizationId + "/evidence/" + name;
    evidence[name] = record(blob, hash, 10);
  }
  const manifest = { schema: "paperdesk-folio-v2-bootstrap-manifest/v1", sourceSha, authorizationId,
    authorizationSha256, claim: record("v2/bootstrap/folio/" + sourceSha + "/claim.json", sha(claim), claim.length),
    evidence };
  const manifestBytes = Buffer.from(canonical(manifest) + "\n");
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  const der = publicKey.export({ type: "spki", format: "der" });
  pins.offline = { signerId: "custodian", writerId: "writer", readerId: "reader", keyId: "test-key",
    keyVersion: "b".repeat(32), publicKeySpkiBase64: der.toString("base64"), publicKeySha256: sha(der),
    reviewedAuthorizationSha256: authorizationSha256, manifestSha256: sha(manifestBytes) };
  const used = new Set();
  const host = {
    clock: () => now,
    reserveOnce: ({ sourceSha: source }) => {
      if (used.has(source)) return false;
      used.add(source);
      return true;
    },
    sign: (data) => crypto.sign("sha256", data, {
      key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
    }),
  };
  return { request: { plan, approvals, trustBytes, manifestBytes }, pins, host, manifest, publicKey, used };
}

test("offline signing binds the exact reviewed bytes and consumes the source once", () => {
  const { request, pins, host, publicKey } = offlineFixture();
  const result = signOfflineManifest(request, pins, host);
  assert.equal(result.keyVersion, pins.offline.keyVersion);
  assert.equal(result.manifestSha256, sha(request.manifestBytes));
  assert.ok(crypto.verify("sha256", request.manifestBytes, {
    key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
  }, Buffer.from(result.signature, "base64url")));
  assert.throws(() => signOfflineManifest(request, pins, host), /reservation refused/);
});

test("offline signing rejects altered evidence, missing approval and identity overlap before reservation", () => {
  const { request, pins, host, manifest, used } = offlineFixture();
  const attempt = (input) => signOfflineManifest(input, pins, host);
  assert.throws(() => attempt({ ...request, approvals: request.approvals.slice(0, 1) }), /two production/);
  assert.throws(() => attempt({ ...request, manifestBytes: Buffer.concat([request.manifestBytes, Buffer.from(" ")]) }),
    /noncanonical/);
  manifest.evidence.rollbackZip.versionId = "changed";
  request.manifestBytes = Buffer.from(canonical(manifest) + "\n");
  assert.throws(() => attempt(request), /review pin mismatch/);
  manifest.evidence.rollbackZip.sha256 = sha("other");
  request.manifestBytes = Buffer.from(canonical(manifest) + "\n");
  pins.offline.manifestSha256 = sha(request.manifestBytes);
  assert.throws(() => attempt(request), /authorized evidence/);
  assert.equal(used.size, 0);
});

test("offline signing rejects conflicting principals and untrusted key pins", () => {
  const { request, pins, host, used } = offlineFixture();
  const attempt = () => signOfflineManifest(request, pins, host);
  pins.offline.signerId = pins.offline.writerId;
  assert.throws(attempt, /independent identities/);
  pins.offline.signerId = "custodian";
  pins.offline.publicKeySha256 = sha("untrusted key");
  assert.throws(attempt, /pinned signing key/);
  assert.equal(used.size, 0);
});

test("interruptions and incorrect signatures leave the reservation consumed", () => {
  const { request, pins, host } = offlineFixture();
  const sign = host.sign;
  host.sign = (bytes) => sign(Buffer.concat([bytes, Buffer.from("changed")]));
  assert.throws(() => signOfflineManifest(request, pins, host), /signature does not match/);
  host.sign = sign;
  assert.throws(() => signOfflineManifest(request, pins, host), /reservation refused/);
});

test("expiry during signing prevents release of the signature", () => {
  const { request, pins, host, used } = offlineFixture();
  const sign = host.sign;
  let time = now;
  host.clock = () => time;
  host.sign = (bytes) => {
    time = Date.parse(request.plan.expiresAt);
    return sign(bytes);
  };
  assert.throws(() => signOfflineManifest(request, pins, host), /execution window/);
  assert.equal(used.size, 1);
});
