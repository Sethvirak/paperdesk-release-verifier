"""Read the exact signed Folio production reservation from the private reader job."""

from email.utils import format_datetime
import hashlib
import re

from provider import folio_reservation_proof as proof
from provider import private_release_bridge_azure as azure
import folio_maintenance_handoff as handoff
from folio_maintenance_publish import OBSERVATION_KEYS, reservation_bytes, reservation_path, require_window
from folio_single_onedeploy import DIGEST, PLAN_SCOPE, POSITIVE_INTEGER, approval_time
from verify_folio_pilot_azure import SHA, require


PHASE = "production-reservation-readback"
APPROVAL_KEYS = {
    "schemaVersion", "phase", "account", "tenantId", "writerPrincipalId", "readerPrincipalId",
    "recordSha256", "notBefore", "expiresAt",
}
RECORD_KEYS = {
    "schemaVersion", "path", "operation", "deploymentId", "handoffPlanSha256", "phasePlanSha256",
    "candidateSha", "candidateZipSha256", "rollbackZipSha256", "runId", "workflowSha",
}


def readback(approval, signature, record_bytes, created, env, *, now=handoff.utc_now, http=None):
    plan = handoff.strict_json(approval)
    handoff.exact_document(plan, APPROVAL_KEYS, "INVALID_PRODUCTION_READER_APPROVAL")
    require(plan["phase"] == PHASE and re.fullmatch(r"[a-z0-9]{3,24}", plan["account"]),
            "INVALID_PRODUCTION_READER_TARGET")
    require(all(proof.GUID.fullmatch(plan[key]) for key in ("tenantId", "writerPrincipalId", "readerPrincipalId"))
            and plan["writerPrincipalId"] != plan["readerPrincipalId"], "INVALID_PRODUCTION_READER_IDENTITIES")
    duration = approval_time(plan["expiresAt"]) - approval_time(plan["notBefore"])
    require(0 < duration.total_seconds() <= 3600, "INVALID_PRODUCTION_READER_WINDOW")
    require_window(plan, now())
    proof.verify_signature(approval, signature, PHASE)
    require_window(plan, now())

    record = handoff.strict_json(record_bytes)
    handoff.exact_document(record, RECORD_KEYS, "INVALID_PRODUCTION_RESERVATION_RECORD")
    require(record["operation"] == "maintenance-upload" and proof.GUID.fullmatch(record["deploymentId"])
            and record["path"] == reservation_path({**PLAN_SCOPE, "expectedDeploymentId": record["deploymentId"]})
            and SHA.fullmatch(record["candidateSha"]) and SHA.fullmatch(record["workflowSha"])
            and POSITIVE_INTEGER.fullmatch(record["runId"])
            and all(DIGEST.fullmatch(record[key]) for key in RECORD_KEYS if key.endswith("Sha256")),
            "PRODUCTION_RESERVATION_SCOPE_MISMATCH")
    digest = hashlib.sha256(record_bytes).hexdigest()
    require(record_bytes == reservation_bytes(record) and digest == plan["recordSha256"],
            "PRODUCTION_RESERVATION_BYTES_NOT_APPROVED")
    handoff.exact_document(created, OBSERVATION_KEYS, "INVALID_PRODUCTION_CREATE_OBSERVATION")
    require(created["status"] == 201 and created["path"] == record["path"]
            and created["principalId"] == plan["writerPrincipalId"]
            and proof.GUID.fullmatch(created["requestId"]) and proof.ETAG.fullmatch(created["etag"])
            and approval_time(plan["notBefore"]) <= approval_time(created["observedAt"]) <= now(),
            "PRODUCTION_CREATE_OBSERVATION_MISMATCH")

    transport = http or azure.Http()
    token = proof.storage_token(plan, plan["readerPrincipalId"], env, transport, now)
    require_window(plan, now())
    url = f"https://{plan['account']}.blob.core.windows.net/{proof.CONTAINER}/{record['path']}"
    response = transport("GET", url, {
        "Authorization": f"Bearer {token}",
        "If-Match": created["etag"],
        "x-ms-version": "2023-11-03",
        "x-ms-date": format_datetime(now(), usegmt=True),
    })
    observed_at = now()
    require_window(plan, observed_at)
    require(response.status == 200 and azure._header(response, "ETag") == created["etag"]
            and response.body == record_bytes, "PRODUCTION_RESERVATION_READBACK_MISMATCH")
    request_id = proof.provider_request_id(response)
    require(request_id != created["requestId"], "PRODUCTION_RESERVATION_REQUEST_IDS_MUST_DIFFER")
    return {
        "observation": {
            "schemaVersion": 1,
            "path": record["path"],
            "principalId": plan["readerPrincipalId"],
            "requestId": request_id,
            "etag": created["etag"],
            "status": response.status,
            "observedAt": observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "recordSha256": digest,
        "publishAuthorized": False,
    }
