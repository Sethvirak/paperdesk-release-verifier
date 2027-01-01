"use strict";

// Review-only offline signing boundary. No key loading, network, storage or deployment.
const crypto = require("node:crypto");
const { canonical, digest, exactObject, invariant, verifyApprovals } = require("./folio_bootstrap_import.cjs");

function checkRecord(record, path, sha256, size) {
  exactObject(record, ["blob", "sha256", "size", "etag", "versionId"], "invalid record");
  invariant(record.blob === path && record.sha256 === sha256 &&
    Number.isSafeInteger(record.size) && record.size > 0 && (size === undefined || record.size === size) &&
    typeof record.etag === "string" && /^"[^"\r\n]+"$/.test(record.etag) &&
    typeof record.versionId === "string" && /^[A-Za-z0-9._=:+/-]{1,256}$/.test(record.versionId),
  "record differs from authorized evidence");
}

function checkManifest(bytes, plan, authorizationSha256) {
  invariant(bytes.length > 0 && bytes.length <= 64 * 1024, "invalid manifest size");
  const manifest = JSON.parse(bytes.toString("utf8"));
  exactObject(manifest, ["schema", "sourceSha", "authorizationId", "authorizationSha256", "claim", "evidence"],
    "invalid manifest");
  invariant(bytes.equals(Buffer.from(canonical(manifest) + "\n")), "noncanonical manifest");
  const { sourceSha, authorizationId } = plan;
  invariant(manifest.schema === "paperdesk-folio-v2-bootstrap-manifest/v1" &&
    manifest.sourceSha === sourceSha && manifest.authorizationId === authorizationId &&
    manifest.authorizationSha256 === authorizationSha256, "manifest authorization mismatch");
  const claim = Buffer.from(canonical({ schema: plan.schema, sourceSha, authorizationId, authorizationSha256 }) + "\n");
  checkRecord(manifest.claim, "v2/bootstrap/folio/" + sourceSha + "/claim.json", digest(claim), claim.length);
  exactObject(manifest.evidence, Object.keys(plan.evidence), "wrong evidence inventory");
  for (const [name, sha256] of Object.entries(plan.evidence)) {
    const path = name === "rollbackZip"
      ? "v1/accepted/" + sourceSha + "/folio-bootstrap/" + authorizationId + "/deployment.zip"
      : "v2/accepted/" + sourceSha + "/folio-bootstrap/" + authorizationId + "/evidence/" + name;
    checkRecord(manifest.evidence[name], path, sha256);
  }
}

// The host must supply independently authenticated pins and a durable atomic
// reservation. The request alone cannot supply either the pins or the signer.
function signOfflineManifest(request, reviewedPins, { reserveOnce, sign, clock = Date.now }) {
  const { plan, approvals, trustBytes, manifestBytes } = structuredClone(request);
  const pins = structuredClone(reviewedPins);
  const trust = Buffer.from(trustBytes);
  const bytes = Buffer.from(manifestBytes);
  const authorize = () => verifyApprovals(plan, approvals, trust, { pins, now: clock() });
  const authorizationSha256 = authorize();
  checkManifest(bytes, plan, authorizationSha256);

  const { signerId, writerId, readerId, keyId, keyVersion, publicKeySpkiBase64, publicKeySha256,
    manifestSha256, reviewedAuthorizationSha256 } = pins.offline;
  const identities = [signerId, writerId, readerId, ...approvals.map((entry) => entry.approverId)];
  invariant(identities.every((id) => typeof id === "string" && /^[a-z0-9][a-z0-9._-]{0,127}$/.test(id)) &&
    new Set(identities).size === identities.length, "independent identities required");
  invariant(typeof keyId === "string" && /^[a-z0-9][a-z0-9._-]{0,127}$/.test(keyId) &&
    typeof keyVersion === "string" && /^[a-f0-9]{32}$/.test(keyVersion), "invalid key coordinates");
  invariant(reviewedAuthorizationSha256 === authorizationSha256 && manifestSha256 === digest(bytes),
    "independent review pin mismatch");
  const der = Buffer.from(publicKeySpkiBase64, "base64");
  const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  invariant(key.asymmetricKeyType === "rsa" && key.asymmetricKeyDetails.modulusLength === 3072 &&
    key.asymmetricKeyDetails.publicExponent === 65537n &&
    key.export({ type: "spki", format: "der" }).equals(der) && digest(der) === publicKeySha256,
  "invalid pinned signing key");

  invariant(typeof reserveOnce === "function" && typeof sign === "function", "protected host required");
  const binding = Object.freeze({ sourceSha: plan.sourceSha, authorizationId: plan.authorizationId,
    authorizationSha256, manifestSha256, signerId, keyId, keyVersion, publicKeySha256 });
  invariant(reserveOnce(binding) === true, "reservation refused");
  authorize();
  const signature = sign(Buffer.from(bytes), binding);
  invariant(Buffer.isBuffer(signature) && signature.length === 384 &&
    crypto.verify("sha256", bytes, { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature),
  "signature does not match the reviewed key and manifest");
  authorize();
  return { ...binding, signature: signature.toString("base64url") };
}

module.exports = { signOfflineManifest };
