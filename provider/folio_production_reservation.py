"""Use separate managed identities to create and read a signed production reservation."""

from datetime import timedelta
from email.utils import format_datetime
import hashlib
import re

from provider import folio_reservation_proof as proof
from provider import private_release_bridge_azure as azure
import folio_maintenance_handoff as handoff
from folio_maintenance_publish import (
    OBSERVATION_KEYS, RESERVATION_HEADERS, RESERVATION_PREFLIGHT_MAX_AGE, reservation_bytes, reservation_path, require_window,
)
from folio_single_onedeploy import DIGEST, PLAN_SCOPE, POSITIVE_INTEGER, approval_time
from folio_reservation_recovery import selected_path
from verify_folio_pilot_azure import SHA, require


PHASE = "production-reservation-readback"
WRITE_PHASE = "production-reservation-write"
INSPECT_PHASE = "production-reservation-inspect"
LIVE_HOLD_MAX_AGE = timedelta(seconds=90)
INSPECTION_MAX_WINDOW = timedelta(minutes=15)
APPROVAL_KEYS = {
    "schemaVersion", "phase", "account", "tenantId", "writerPrincipalId", "readerPrincipalId",
    "recordSha256", "notBefore", "expiresAt",
}
RECORD_KEYS = {
    "schemaVersion", "path", "operation", "deploymentId", "handoffPlanSha256", "phasePlanSha256",
    "candidateSha", "candidateZipSha256", "rollbackZipSha256", "runId", "workflowSha",
}


def approve_record(phase, approval, signature, record_bytes, now, extra_keys=frozenset()):
    plan = handoff.strict_json(approval)
    handoff.exact_document(plan, APPROVAL_KEYS | extra_keys, "INVALID_PRODUCTION_RESERVATION_APPROVAL")
    require(plan["phase"] == phase and re.fullmatch(r"[a-z0-9]{3,24}", plan["account"]),
            "INVALID_PRODUCTION_READER_TARGET")
    require(all(proof.GUID.fullmatch(plan[key]) for key in ("tenantId", "writerPrincipalId", "readerPrincipalId"))
            and plan["writerPrincipalId"] != plan["readerPrincipalId"], "INVALID_PRODUCTION_READER_IDENTITIES")
    duration = approval_time(plan["expiresAt"]) - approval_time(plan["notBefore"])
    require(0 < duration.total_seconds() <= 3600, "INVALID_PRODUCTION_READER_WINDOW")
    require_window(plan, now())
    proof.verify_signature(approval, signature, phase)
    require_window(plan, now())

    record = handoff.strict_json(record_bytes)
    handoff.exact_document(record, RECORD_KEYS, "INVALID_PRODUCTION_RESERVATION_RECORD")
    require(record["operation"] == "maintenance-upload" and proof.GUID.fullmatch(record["deploymentId"])
            and record["path"] == selected_path(
                reservation_path({**PLAN_SCOPE, "expectedDeploymentId": record["deploymentId"]}),
                record["candidateSha"], record["candidateZipSha256"], record["rollbackZipSha256"])
            and SHA.fullmatch(record["candidateSha"]) and SHA.fullmatch(record["workflowSha"])
            and POSITIVE_INTEGER.fullmatch(record["runId"])
            and all(DIGEST.fullmatch(record[key]) for key in RECORD_KEYS if key.endswith("Sha256")),
            "PRODUCTION_RESERVATION_SCOPE_MISMATCH")
    digest = hashlib.sha256(record_bytes).hexdigest()
    require(record_bytes == reservation_bytes(record) and digest == plan["recordSha256"],
            "PRODUCTION_RESERVATION_BYTES_NOT_APPROVED")
    return plan, record, digest


def reserve(approval, signature, record_bytes, preflight_bytes, env, *, now=handoff.utc_now, http=None):
    plan, record, digest = approve_record(WRITE_PHASE, approval, signature, record_bytes, now, {"preflightSha256"})
    require(hashlib.sha256(preflight_bytes).hexdigest() == plan["preflightSha256"],
            "PRODUCTION_RESERVATION_PREFLIGHT_NOT_APPROVED")
    evidence = handoff.strict_json(preflight_bytes)
    expected = {
        "operation": "check-upload",
        "phasePlanSha256": record["phasePlanSha256"],
        "handoffPlanSha256": record["handoffPlanSha256"],
        "activeDeploymentId": record["deploymentId"],
        "reservationPath": record["path"],
        "candidateSha": record["candidateSha"],
        "preparedZipSha256": record["candidateZipSha256"],
        "expectedTransfer": {"type": "zip", "clean": False, "restart": False},
    }
    require(isinstance(evidence, dict) and all(evidence.get(key) == value for key, value in expected.items()),
            "PRODUCTION_RESERVATION_PREFLIGHT_MISMATCH")
    checked_at = approval_time(evidence["checkedAt"])
    audience = handoff.probe_audience(evidence.get("maintenanceProbeAudience"))

    def require_fresh():
        observed_at = now()
        require_window(plan, observed_at)
        require(timedelta(0) <= observed_at - checked_at <= RESERVATION_PREFLIGHT_MAX_AGE,
                "PRODUCTION_RESERVATION_PREFLIGHT_EXPIRED")
        return observed_at

    require_fresh()
    transport = http or azure.Http()
    probe_token = proof.request_identity_token(audience, env, transport)
    handoff.validate_probe_token(probe_token, audience, plan["tenantId"], now(),
                                 principal=plan["writerPrincipalId"])
    hold_started_at = require_fresh()
    handoff.require_maintenance_origins(probe_token)
    require_fresh()
    token = proof.storage_token(plan, plan["writerPrincipalId"], env, transport, now)
    url = f"https://{plan['account']}.blob.core.windows.net/{proof.CONTAINER}/{record['path']}"
    submitted_at = require_fresh()
    require(timedelta(0) <= submitted_at - hold_started_at <= LIVE_HOLD_MAX_AGE,
            "PRODUCTION_RESERVATION_LIVE_HOLD_EXPIRED")
    response = transport("PUT", url, {
        **RESERVATION_HEADERS,
        "Authorization": f"Bearer {token}",
        "x-ms-version": "2023-11-03",
        "x-ms-date": format_datetime(submitted_at, usegmt=True),
    }, record_bytes)
    # Retain an actual confirmed creation even if the response crossed a
    # deadline. The transfer verifier independently refuses expired evidence.
    observed_at = now()
    require(observed_at >= submitted_at, "PRODUCTION_RESERVATION_CLOCK_REVERSED")
    etag = azure._header(response, "ETag")
    require(response.status == 201 and isinstance(etag, str) and proof.ETAG.fullmatch(etag),
            "PRODUCTION_RESERVATION_CREATE_UNCONFIRMED")
    return {
        "observation": {
            "schemaVersion": 1, "path": record["path"], "principalId": plan["writerPrincipalId"],
            "requestId": proof.provider_request_id(response), "etag": etag, "status": response.status,
            "observedAt": observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "recordSha256": digest,
        "publishAuthorized": False,
        "preflightSha256": plan["preflightSha256"],
    }


def readback(approval, signature, record_bytes, created, env, *, now=handoff.utc_now, http=None):
    plan, record, digest = approve_record(PHASE, approval, signature, record_bytes, now)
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


def inspect_recovery(approval, signature, record_bytes, env, *, now=handoff.utc_now, http=None):
    """Reconcile an ambiguous prior recovery reservation without creating or changing it."""
    plan, record, digest = approve_record(INSPECT_PHASE, approval, signature, record_bytes, now)
    original_path = reservation_path({**PLAN_SCOPE, "expectedDeploymentId": record["deploymentId"]})
    require(record["path"] != original_path, "PRODUCTION_RESERVATION_INSPECTION_REQUIRES_RECOVERY_SLOT")
    require(approval_time(plan["expiresAt"]) - approval_time(plan["notBefore"]) <= INSPECTION_MAX_WINDOW,
            "PRODUCTION_RESERVATION_INSPECTION_WINDOW_TOO_LONG")
    transport = http or azure.Http()
    token = proof.storage_token(plan, plan["readerPrincipalId"], env, transport, now)
    require_window(plan, now())
    url = f"https://{plan['account']}.blob.core.windows.net/{proof.CONTAINER}/{record['path']}"
    response = transport("GET", url, {
        "Authorization": f"Bearer {token}",
        "x-ms-version": "2023-11-03",
        "x-ms-date": format_datetime(now(), usegmt=True),
    })
    observed_at = now()
    require_window(plan, observed_at)
    if response.status == 404:
        require(azure._header(response, "x-ms-error-code") == "BlobNotFound",
                "PRODUCTION_RESERVATION_ABSENCE_UNCONFIRMED")
        state = "absent"
        etag = None
    else:
        etag = azure._header(response, "ETag")
        require(response.status == 200 and isinstance(etag, str) and proof.ETAG.fullmatch(etag),
                "PRODUCTION_RESERVATION_INSPECTION_UNCONFIRMED")
        state = "present-exact" if response.body == record_bytes else "present-different"
    return {
        "schemaVersion": 1, "path": record["path"], "recordSha256": digest, "state": state,
        "status": response.status, "etag": etag, "principalId": plan["readerPrincipalId"],
        "requestId": proof.provider_request_id(response),
        "observedAt": observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "publishAuthorized": False,
    }
