"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");

const APPROVAL_CONTEXT = "paperdesk-folio-first-registry-import/v1";
const APPROVER_ROLES = ["recovery-owner", "security-owner"];
const SHA256 = /^[a-f0-9]{64}$/;
const SHA40 = /^[a-f0-9]{40}$/;
const AZURE_HOME = "https://app.master-data-structure.com";
const EVIDENCE = [
  "acceptedRuntime", "rollbackZip", "runtimeChecksum", "verifierReceipt",
  "inputManifest", "runtimeManifest", "rootLockfile", "widgetLockfile",
  "rootSbom", "widgetSbom", "provenance", "acceptanceContract",
  "archiveLineage", "rollbackRehearsal", "providerPreflight", "operatorAuthorization",
];

function invariant(condition, label) {
  if (!condition) throw new Error(label);
}

function exactObject(value, keys, label) {
  invariant(value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)), label);
}

function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort()
      .map((key) => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}

function digest(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function parsedTime(value, label) {
  const time = Date.parse(value);
  invariant(typeof value === "string" && Number.isFinite(time) &&
    new Date(time).toISOString() === value, label);
  return time;
}

function validatePlan(plan, { pins, now = Date.now() }) {
  exactObject(plan, [
    "schema", "operation", "authorizationId", "sourceSha", "app", "registry",
    "source", "evidence", "notBefore", "expiresAt",
  ], "unexpected Folio authorization fields");
  invariant(plan.schema === APPROVAL_CONTEXT && plan.operation === "first-registry-import",
    "authorization must be for the first Folio registry import");
  invariant(typeof plan.authorizationId === "string" && /^[a-f0-9]{32}$/.test(plan.authorizationId),
    "invalid single-use authorization ID");
  invariant(SHA40.test(plan.sourceSha) && plan.sourceSha === pins.sourceSha,
    "baseline differs from reviewed Folio source");
  exactObject(plan.app, ["resourceId", "liveUrl"], "unexpected Folio app fields");
  invariant(plan.app.liveUrl === AZURE_HOME && plan.app.resourceId === pins.appResourceId,
    "live Folio app differs from the reviewed target");
  exactObject(plan.registry, ["containerResourceId", "packageContainerResourceId", "strictManifest", "bootstrapManifest",
    "retentionDays"], "unexpected registry admission fields");
  const prefix = "v2/accepted/" + plan.sourceSha;
  invariant(plan.registry.containerResourceId === pins.containerResourceId &&
    typeof pins.packageContainerResourceId === "string" &&
    plan.registry.packageContainerResourceId === pins.packageContainerResourceId &&
    plan.registry.strictManifest === prefix + "/manifest.json" &&
    plan.registry.bootstrapManifest === prefix + "/bootstrap-consumed/manifest.json" &&
    Number.isSafeInteger(plan.registry.retentionDays) && plan.registry.retentionDays >= 91,
    "registry targets or retention differ from the reviewed plan");
  exactObject(plan.source, ["verifierCommit", "executorSha256", "adapterSha256"],
    "source pins are incomplete");
  invariant(SHA40.test(plan.source.verifierCommit) && SHA256.test(plan.source.executorSha256) &&
    SHA256.test(plan.source.adapterSha256) && canonical(plan.source) === canonical(pins.source),
    "executor source or provider adapter differs from the reviewed pins");
  exactObject(plan.evidence, EVIDENCE, "incomplete baseline evidence");
  invariant(EVIDENCE.every((name) => SHA256.test(plan.evidence[name])),
    "invalid baseline evidence digest");
  invariant(plan.evidence.rollbackZip === pins.rollbackZipSha256,
    "rollback ZIP differs from the reviewed archive");
  const from = parsedTime(plan.notBefore, "invalid authorization start");
  const until = parsedTime(plan.expiresAt, "invalid authorization expiry");
  invariant(now >= from && now < until && until - from <= 60 * 60_000,
    "authorization is outside its single-hour execution window");
  return { from, until };
}

function approvalBytes(plan, approval) {
  return Buffer.from(canonical({
    context: APPROVAL_CONTEXT,
    authorizationSha256: digest(canonical(plan)),
    approverId: approval.approverId,
    role: approval.role,
    decision: approval.decision,
    signedAt: approval.signedAt,
  }) + "\n");
}

function decodeCanonical(value, encoding, label) {
  invariant(typeof value === "string", label);
  const bytes = Buffer.from(value, encoding);
  invariant(bytes.length > 0 && bytes.toString(encoding) === value, label);
  return bytes;
}

function verifyApprovals(plan, approvals, trustBytes, { pins, now = Date.now() }) {
  const { from, until } = validatePlan(plan, { pins, now });
  invariant(Buffer.isBuffer(trustBytes) && trustBytes.length <= 64 * 1024 &&
    digest(trustBytes) === pins.approverTrustSha256, "independent approver trust pin required");
  const trust = JSON.parse(trustBytes);
  exactObject(trust, ["schemaVersion", "trustId", "trustedApprovers"], "unexpected trust root shape");
  invariant(trust.schemaVersion === 1 && trust.trustId === "paperdesk-production-approvers" &&
    Array.isArray(trust.trustedApprovers), "invalid production approver trust root");
  invariant(Array.isArray(approvals) && approvals.length === 2, "two production signatures required");

  const identities = new Set();
  const fingerprints = new Set();
  for (const role of APPROVER_ROLES) {
    const candidates = trust.trustedApprovers.filter((entry) => entry.role === role);
    const signatures = approvals.filter((entry) => entry.role === role);
    invariant(candidates.length === 1 && signatures.length === 1, "approval and trust required for " + role);
    const [trusted] = candidates;
    const [approval] = signatures;
    exactObject(approval, ["approverId", "role", "decision", "signedAt", "signature"], "unexpected approval fields");
    const signedAt = parsedTime(approval.signedAt, "invalid signature timestamp");
    invariant(approval.decision === "approve" && approval.approverId === trusted.approverId &&
      typeof approval.approverId === "string" && approval.approverId.length > 0 &&
      signedAt >= from && signedAt < until && signedAt <= now, "invalid production approval for " + role);

    const der = decodeCanonical(trusted.publicKeySpkiBase64, "base64", "invalid trusted public key");
    const fingerprint = digest(der);
    invariant(!identities.has(trusted.approverId) && !fingerprints.has(fingerprint),
      "production approvers must use independent identities and keys");
    identities.add(trusted.approverId);
    fingerprints.add(fingerprint);
    const key = crypto.createPublicKey({ key: der, type: "spki", format: "der" });
    invariant(key.asymmetricKeyType === "ed25519" &&
      key.export({ type: "spki", format: "der" }).equals(der), "canonical Ed25519 key required");
    const signature = decodeCanonical(approval.signature, "base64url", "invalid approval signature encoding");
    invariant(signature.length === 64 && crypto.verify(null, approvalBytes(plan, approval), key, signature),
      "signature does not authorize the exact Folio payload");
  }
  return digest(canonical(plan));
}

async function executeImport({ plan, approvals, trustBytes, pins, provider, reader, clock = Date.now }) {
  const authorized = structuredClone({ plan, approvals, pins });
  const authorizationSha256 = verifyApprovals(authorized.plan, authorized.approvals, trustBytes,
    { pins: authorized.pins, now: clock() });
  const operations = authorized.plan.registry;
  const preflight = await reader.observe(structuredClone(authorized.plan));
  const observedAt = parsedTime(preflight.observedAt, "independent preflight timestamp required");
  const now = clock();
  invariant(preflight.liveSha === authorized.plan.sourceSha && preflight.dnsOnly === true &&
    observedAt <= now && now - observedAt <= 5 * 60_000 &&
    preflight.privateAccessOnly === true && preflight.sharedKeyAllowed === false &&
    preflight.retentionState === "Locked" && preflight.retentionDays === operations.retentionDays &&
    preflight.strictManifestStatus === 404 && preflight.bootstrapManifestStatus === 404 &&
    preflight.evidenceSha256 === authorized.plan.evidence.providerPreflight,
    "fresh independent V2 and Folio preflight required");
  validatePlan(authorized.plan, { pins: authorized.pins, now });

  // The provider owns durable single-use claim, conditional creates and exact-byte custody.
  // It must validate the sealed material bundle before claiming or performing any write.
  const descriptor = await provider.importCreateOnly(structuredClone(authorized.plan), authorizationSha256);
  invariant(descriptor && descriptor.blob === operations.bootstrapManifest &&
    typeof descriptor.versionId === "string" && descriptor.versionId.length > 0 &&
    typeof descriptor.etag === "string" && descriptor.etag.length > 0 &&
    SHA256.test(descriptor.sha256), "exact versioned Folio manifest descriptor required");
  const observed = await reader.verifyAccepted(
    structuredClone(authorized.plan), structuredClone(descriptor), authorizationSha256,
  );
  invariant(observed && observed.complete === true &&
    canonical(observed.descriptor) === canonical(descriptor) &&
    observed.sourceSha === authorized.plan.sourceSha &&
    observed.rollbackZipSha256 === authorized.plan.evidence.rollbackZip &&
    observed.acceptedRuntimeSha256 === authorized.plan.evidence.acceptedRuntime &&
    observed.authorizationSha256 === authorizationSha256,
    "independent immutable baseline readback did not match");
  return { authorizationSha256, descriptor };
}

function readFile(path) {
  invariant(fs.statSync(path).size <= 64 * 1024, "authorization input exceeds size limit");
  return fs.readFileSync(path);
}

if (require.main === module) {
  try {
    const [command, planPath, approvalsPath, trustPath, pinsPath] = process.argv.slice(2);
    invariant(command === "verify-approvals" && process.argv.length === 7,
      "usage: node folio_bootstrap_import.cjs verify-approvals PLAN APPROVALS TRUST REVIEWED_PINS");
    const authorizationSha256 = verifyApprovals(
      JSON.parse(readFile(planPath)), JSON.parse(readFile(approvalsPath)), readFile(trustPath),
      { pins: JSON.parse(readFile(pinsPath)) },
    );
    process.stdout.write(JSON.stringify({ authorizationSha256, approvalsVerified: 2 }) + "\n");
  } catch (error) {
    process.stderr.write(error.message + "\n");
    process.exitCode = 1;
  }
}

module.exports = { approvalBytes, canonical, digest, exactObject, executeImport, invariant, verifyApprovals };
