"""Verify the independently approved upload and activation phases of a Folio cutover."""

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from urllib.error import URLError

import folio_maintenance_handoff as handoff
from folio_reservation_recovery import verify_terminal
from folio_single_onedeploy import DIGEST, GUID, POSITIVE_INTEGER, active_deployment, approval_time, assert_ready, verify_site
from verify_folio_pilot_azure import SHA, Refusal, require

APPROVAL = Path(__file__).resolve().parents[1] / ".github" / "folio-maintenance-publish-approval.json"
WRITER_MAX_AGE = timedelta(minutes=3)
# The reservation carries no ZIP publication authority. Its signed preflight
# can survive approval and job startup, while actual writer freshness is separate.
RESERVATION_PREFLIGHT_MAX_AGE = timedelta(minutes=8)
COMMON_KEYS = {"schemaVersion", "handoffPlanSha256", "writerReceiptSha256", "notBefore", "expiresAt"}
PHASE_KEYS = {
    "upload": COMMON_KEYS | {"writerHoldId", "installedManifestSha256"},
    "activation": COMMON_KEYS | {"uploadPlanSha256", "installedReceiptSha256", "runtimeStartupSha256"},
}
WRITER_KEYS = {
    "schemaVersion", "writerHoldId", "handoffPlanSha256", "deploymentId", "schemaContractSha256",
    "observedAt", "pausedSince", "runtimeSessions", "state",
}
INSTALLED_KEYS = {
    "schemaVersion", "uploadPlanSha256", "previousDeploymentId", "deploymentId",
    "candidateSha", "candidateZipSha256", "installedManifestSha256", "observedAt", "state",
}
RESERVATION_PREFIX = "folio-maintenance/used-slots/v1/"
RESERVATION_DOMAIN = "folio-app-service-active-deployment-v1"
RESERVATION_HEADERS = {"If-None-Match": "*", "x-ms-blob-type": "BlockBlob", "Content-Type": "application/json"}
RESERVATION_ETAG = re.compile(r'"[A-Za-z0-9]{1,64}"')
OBSERVATION_KEYS = {"schemaVersion", "path", "principalId", "requestId", "etag", "status", "observedAt"}


def phase_digest(phase, plan):
    handoff.exact_document(plan, PHASE_KEYS[phase], "INVALID_PHASE_PLAN")
    require(all(isinstance(value, str) and DIGEST.fullmatch(value)
                for key, value in plan.items() if key.endswith("Sha256")), "INVALID_PHASE_DIGEST")
    if phase == "upload":
        hold_id = plan["writerHoldId"]
        require(isinstance(hold_id, str) and GUID.fullmatch(hold_id), "INVALID_WRITER_HOLD_ID")
    require(approval_time(plan["notBefore"]) < approval_time(plan["expiresAt"]), "INVALID_PHASE_WINDOW")
    canonical = json.dumps(
        {"phase": phase, "plan": plan}, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def phase_approval(phase, plan, handoff_plan, approval):
    handoff.exact_document(approval, {"schemaVersion", *PHASE_KEYS}, "INVALID_PUBLISH_APPROVAL_RECORD")
    reviewed_digest = approval[phase]
    require(isinstance(reviewed_digest, str) and DIGEST.fullmatch(reviewed_digest), "PHASE_APPROVAL_MISSING")
    digest = phase_digest(phase, plan)
    require(hmac.compare_digest(digest, reviewed_digest), "PHASE_APPROVAL_DIGEST_MISMATCH")
    require(plan["handoffPlanSha256"] == handoff.handoff_digest(handoff_plan), "PHASE_HANDOFF_MISMATCH")
    release = handoff_plan["releasePlan"]
    require(approval_time(release["notBefore"]) <= approval_time(plan["notBefore"])
            and approval_time(plan["expiresAt"]) <= approval_time(release["expiresAt"]),
            "PHASE_WINDOW_OUTSIDE_HANDOFF")
    return digest


def require_window(plan, now):
    require(approval_time(plan["notBefore"]) <= now < approval_time(plan["expiresAt"]), "PHASE_OUTSIDE_WINDOW")


def reservation_path(release):
    scope = [RESERVATION_DOMAIN, release["subscriptionSha256"], release["resourceGroup"], release["appService"],
             release["expectedDeploymentId"]]
    key = hashlib.sha256(json.dumps(scope, separators=(",", ":")).encode("ascii")).hexdigest()
    return f"{RESERVATION_PREFIX}{key}.json"


def reservation_record(upload, handoff_plan, env):
    run = env.get("GITHUB_RUN_ID", "")
    workflow = env.get("CONTROL_WORKFLOW_SHA", "")
    require(env.get("GITHUB_RUN_ATTEMPT") == "1" and POSITIVE_INTEGER.fullmatch(run)
            and SHA.fullmatch(workflow), "INVALID_RESERVATION_RUN")
    return {
        "schemaVersion": 1,
        "path": upload["reservationPath"],
        "operation": "maintenance-upload",
        "deploymentId": upload["activeDeploymentId"],
        "handoffPlanSha256": upload["handoffPlanSha256"],
        "phasePlanSha256": upload["phasePlanSha256"],
        "candidateSha": upload["candidateSha"],
        "candidateZipSha256": upload["preparedZipSha256"],
        "rollbackZipSha256": handoff_plan["rollbackZipSha256"],
        "runId": run,
        "workflowSha": workflow,
    }


def checked_reservation(paths, env):
    _, record, plan = reservation_preflight(paths, env)
    return record, plan


def reservation_preflight(paths, env):
    upload = verify_phase("check-upload", paths, env)
    handoff_plan, _ = handoff.read_document(paths.handoff)
    require(handoff.handoff_digest(handoff_plan) == upload["handoffPlanSha256"], "PHASE_HANDOFF_MISMATCH")
    plan, _ = handoff.read_document(paths.plan)
    require(phase_digest("upload", plan) == upload["phasePlanSha256"], "RESERVATION_PHASE_CHANGED")
    record = reservation_record(upload, handoff_plan, env)
    require_window(plan, handoff.utc_now())
    return upload, record, plan


def reservation_bytes(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def verify_reservation(paths, env, *, historical_preflight=False, ingestion_wait_seconds=0):
    # The transfer must independently verify its fresh, separately signed writer
    # receipt before exchange of the publisher token. The original receipt is
    # still checked at the time of the authenticated reservation preflight.
    if historical_preflight:
        require(getattr(paths, "owner_evidence", None) is not None
                and getattr(paths, "provider_scope", None) is not None
                and getattr(paths, "preflight", None) is not None,
                "FOLIO_TRANSFER_NEEDS_GITHUB_PREFLIGHT")
        preflight, _ = handoff.read_document(paths.preflight)
        upload = verify_signed_upload(paths, env, preflight=preflight)
        handoff_plan, _ = handoff.read_document(paths.handoff)
        record = reservation_record(upload, handoff_plan, env)
        plan, _ = handoff.read_document(paths.plan)
    else:
        record, plan = checked_reservation(paths, env)
    created, _ = handoff.read_document(paths.created)
    observed, _ = handoff.read_document(paths.observed)
    for observation, status in ((created, 201), (observed, 200)):
        handoff.exact_document(observation, OBSERVATION_KEYS, "INVALID_RESERVATION_OBSERVATION")
        require(observation["status"] == status and observation["path"] == record["path"]
                and GUID.fullmatch(observation["principalId"]) and GUID.fullmatch(observation["requestId"])
                and RESERVATION_ETAG.fullmatch(observation["etag"]), "RESERVATION_OBSERVATION_MISMATCH")
    require(created["etag"] == observed["etag"] and created["principalId"] != observed["principalId"]
            and created["requestId"] != observed["requestId"], "RESERVATION_READBACK_NOT_INDEPENDENT")
    now = handoff.utc_now()
    require_window(plan, now)
    require(approval_time(plan["notBefore"]) <= approval_time(created["observedAt"])
            <= approval_time(observed["observedAt"]) <= now, "RESERVATION_OBSERVATION_OUTSIDE_WINDOW")
    expected = reservation_bytes(record)
    _, read_digest = handoff.read_document(paths.record)
    require(hmac.compare_digest(hashlib.sha256(expected).hexdigest(), read_digest), "RESERVATION_READBACK_MISMATCH")
    receipt = {
        "status": "FOLIO_RESERVATION_EVIDENCE_MATCHED",
        "path": record["path"],
        "recordSha256": read_digest,
        "publishAuthorized": False,
    }
    provider_config = getattr(paths, "provider_scope", None)
    if provider_config is not None:
        from folio_maintenance_reservation_observer import check_provider_receipts

        scopes, _ = handoff.read_document(provider_config)
        handoff.exact_document(scopes, {"schemaVersion", "writer", "reader"}, "INVALID_FOLIO_RESERVATION_PROVIDER_SCOPE")
        executors = {"writer": paths.writer_execution, "reader": paths.reader_execution}
        observations = {"writer": created, "reader": observed}
        preflight_path = getattr(paths, "preflight", None)
        preflight_digest = None
        if preflight_path is not None:
            preflight, preflight_digest = handoff.read_document(preflight_path)
            require(preflight.get("operation") == "check-upload"
                    and preflight.get("phasePlanSha256") == record["phasePlanSha256"]
                    and preflight.get("handoffPlanSha256") == record["handoffPlanSha256"]
                    and preflight.get("activeDeploymentId") == record["deploymentId"]
                    and preflight.get("reservationPath") == record["path"]
                    and preflight.get("candidateSha") == record["candidateSha"]
                    and preflight.get("preparedZipSha256") == record["candidateZipSha256"]
                    and preflight.get("maintenanceProbeAudience") == env.get(handoff.PROBE_AUDIENCE_ENV),
                    "FOLIO_RESERVATION_PREFLIGHT_MISMATCH")
            preflight_at = approval_time(preflight["checkedAt"])
            written_at = approval_time(created["observedAt"])
            require(approval_time(plan["notBefore"]) <= preflight_at <= written_at
                    and written_at - preflight_at <= RESERVATION_PREFLIGHT_MAX_AGE, "FOLIO_RESERVATION_PREFLIGHT_EXPIRED")
        receipt["azureExecutionsVerified"] = check_provider_receipts(
            env, {role: scopes[role] for role in executors}, executors, observations, read_digest,
            preflight_sha256=preflight_digest, ingestion_wait_seconds=ingestion_wait_seconds,
        )
        handoff.require_readback(env, record["deploymentId"])
        now = handoff.utc_now()
        require_window(plan, now)
        if not historical_preflight:
            writer = handoff.read_bound_receipt(paths.writer, plan["writerReceiptSha256"])
            require(timedelta(0) <= now - approval_time(writer["observedAt"]) <= WRITER_MAX_AGE,
                    "WRITER_RECEIPT_EXPIRED")
    return receipt


def installed_deployment(plan, upload_plan, handoff_plan, installed, not_after):
    handoff.exact_document(installed, INSTALLED_KEYS, "INVALID_INSTALLED_RECEIPT")
    release = handoff_plan["releasePlan"]
    deployment = installed["deploymentId"]
    require(isinstance(deployment, str) and GUID.fullmatch(deployment) and deployment != release["expectedDeploymentId"],
            "INSTALLED_DEPLOYMENT_ID_UNCHANGED_OR_INVALID")
    expected = {
        "uploadPlanSha256": plan["uploadPlanSha256"],
        "previousDeploymentId": release["expectedDeploymentId"],
        "candidateSha": release["candidateSha"],
        "candidateZipSha256": handoff_plan["preparedZipSha256"],
        "installedManifestSha256": upload_plan["installedManifestSha256"],
        "state": "installed-under-maintenance",
    }
    require(all(installed[key] == value for key, value in expected.items()), "INSTALLED_RECEIPT_MISMATCH")
    observed = approval_time(installed["observedAt"])
    require(approval_time(upload_plan["notBefore"]) <= observed < approval_time(upload_plan["expiresAt"])
            and observed <= not_after, "INSTALLED_RECEIPT_OUTSIDE_WINDOW")
    return deployment, observed


def require_writer_hold(plan, upload_plan, handoff_plan, migration, writer, deployment, earliest, now, fresh):
    handoff.exact_document(writer, WRITER_KEYS, "INVALID_WRITER_RECEIPT")
    expected = {
        "writerHoldId": upload_plan["writerHoldId"],
        "handoffPlanSha256": plan["handoffPlanSha256"],
        "deploymentId": deployment,
        "schemaContractSha256": handoff_plan["afterSchemaContractSha256"],
        "pausedSince": migration["writersPausedSince"],
        "state": "writers-fenced",
    }
    require(all(writer[key] == value for key, value in expected.items()), "WRITER_HOLD_MISMATCH")
    require(type(writer["runtimeSessions"]) is int and writer["runtimeSessions"] == 0, "WRITERS_NOT_FENCED")
    observed = approval_time(writer["observedAt"])
    require(handoff.schema_time(handoff_plan, migration) <= observed and earliest <= observed <= now
            and observed < approval_time(plan["expiresAt"]), "INVALID_WRITER_RECEIPT_TIME")
    if fresh:
        require(now - observed <= WRITER_MAX_AGE, "WRITER_RECEIPT_EXPIRED")


def require_runtime_readback(env, deployment, candidate, startup_digest):
    site = verify_site(env)

    def require_identity():
        require(active_deployment(site) == deployment, "ACTIVATED_DEPLOYMENT_CHANGED")
        startup = handoff.read_startup(site)
        require(startup != handoff.STARTUP
                and hmac.compare_digest(hashlib.sha256(startup.encode("utf-8")).hexdigest(), startup_digest),
                "ACTIVATED_STARTUP_MISMATCH")

    require_identity()
    assert_ready(candidate)
    require_identity()


def verify_signed_upload(paths, env, *, preflight=None):
    # Imported here because owner verification reuses the phase helpers in this module.
    from folio_maintenance_owner_approval import verify_owner_phase
    from folio_maintenance_publisher import ARCHIVED_OWNER_MODE

    require(env.get("FOLIO_MAINTENANCE_MODE") == ARCHIVED_OWNER_MODE,
            "EXPECTED_ARCHIVED_FOLIO_OWNER_PHASE")
    require(paths.verified_candidate is not None, "MISSING_INDEPENDENTLY_VERIFIED_CANDIDATE")
    signed = verify_owner_phase("upload", paths.owner_evidence, env, paths.verified_candidate)
    plan, _ = handoff.read_document(paths.plan)
    handoff_plan, _ = handoff.read_document(paths.handoff)
    digest = phase_digest("upload", plan)
    require(digest == signed["phasePlanSha256"], "SIGNED_FOLIO_UPLOAD_PHASE_MISMATCH")
    require(handoff.handoff_digest(handoff_plan) == plan["handoffPlanSha256"], "PHASE_HANDOFF_MISMATCH")
    release = handoff_plan["releasePlan"]
    baseline = handoff.read_bound_receipt(paths.baseline, handoff_plan["baselineReceiptSha256"])
    migration = handoff.read_bound_receipt(paths.migration, handoff_plan["migrationReceiptSha256"])
    rollback = handoff.read_bound_receipt(paths.rollback, handoff_plan["rollbackReceiptSha256"])
    writer = handoff.read_bound_receipt(paths.writer, plan["writerReceiptSha256"])
    earliest = approval_time(plan["notBefore"])
    deployment = release["expectedDeploymentId"]

    def require_live_evidence(now):
        require_window(plan, now)
        handoff.require_receipts(handoff_plan, baseline, migration, rollback, now)
        writer_at = now
        if preflight is not None:
            writer_at = approval_time(preflight["checkedAt"])
            require(earliest <= writer_at <= now, "INVALID_FOLIO_PREFLIGHT_TIME")
        require_writer_hold(plan, plan, handoff_plan, migration, writer, deployment, earliest, writer_at, fresh=True)

    require_live_evidence(handoff.utc_now())
    if handoff.unchanged(handoff_plan):
        from folio_maintenance_inventory import require_schema_backend
        require_schema_backend(paths.candidate_zip, paths.rollback_zip, handoff_plan,
                               env.get("FOLIO_REVIEWED_BACKEND_SHA256"))
    handoff.require_bound_package(paths.candidate_zip, handoff_plan["preparedZipSha256"])
    handoff.require_bound_package(paths.rollback_zip, handoff_plan["rollbackZipSha256"])
    audience = handoff.probe_audience(env.get(handoff.PROBE_AUDIENCE_ENV))
    handoff.require_readback(env, deployment)
    observed_at = handoff.utc_now()
    require_live_evidence(observed_at)
    result = {
        "operation": "check-upload",
        "phasePlanSha256": digest,
        "handoffPlanSha256": plan["handoffPlanSha256"],
        "ownerApprovalSha256": signed["ownerApprovalSha256"],
        "maintenanceProbeAudience": audience,
        "activeDeploymentId": deployment,
        "candidateSha": release["candidateSha"],
        "preparedZipSha256": handoff_plan["preparedZipSha256"],
        "checkedAt": observed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expectedTransfer": {"type": "zip", "clean": False, "restart": False},
        "reservationPath": verify_terminal(reservation_path(release), release["candidateSha"],
                                           handoff_plan["preparedZipSha256"], handoff_plan["rollbackZipSha256"], env),
        "reservationHeaders": RESERVATION_HEADERS.copy(),
        "publishAuthorized": False,
    }
    if handoff.unchanged(handoff_plan) and env.get("FOLIO_REVIEWED_BACKEND_SHA256"):
        result["backendReviewSha256"] = env["FOLIO_REVIEWED_BACKEND_SHA256"]
    if preflight is not None:
        require(preflight == {**result, "checkedAt": preflight["checkedAt"]},
                "FOLIO_RESERVATION_PREFLIGHT_MISMATCH")
    return result


def verify_phase(operation, paths, env):
    require(operation in {"check-upload", "check-activation", "verify-start"}, "INVALID_PHASE_OPERATION")
    if getattr(paths, "owner_evidence", None) is not None:
        require(operation == "check-upload", "FOLIO_SIGNED_PATH_SUPPORTS_UPLOAD_ONLY")
        return verify_signed_upload(paths, env)
    phase = "upload" if operation == "check-upload" else "activation"
    approval, _ = handoff.read_document(APPROVAL)
    handoff_approval, _ = handoff.read_document(handoff.APPROVAL)
    plan, _ = handoff.read_document(paths.plan)
    handoff_plan, _ = handoff.read_document(paths.handoff)
    plan_digest = phase_approval(phase, plan, handoff_plan, approval)
    now = handoff.utc_now()
    require_window(plan, now)
    handoff.require_maintenance_approval(handoff_plan, handoff_approval, now)
    release = handoff_plan["releasePlan"]
    migration = handoff.read_bound_receipt(paths.migration, handoff_plan["migrationReceiptSha256"])
    writer = handoff.read_bound_receipt(paths.writer, plan["writerReceiptSha256"])
    deployment = release["expectedDeploymentId"]
    earliest = approval_time(plan["notBefore"])
    upload_plan = plan
    if phase == "activation":
        upload_plan, _ = handoff.read_document(paths.upload_plan)
        require(phase_approval("upload", upload_plan, handoff_plan, approval) == plan["uploadPlanSha256"],
                "ACTIVATION_UPLOAD_MISMATCH")
        installed = handoff.read_bound_receipt(paths.installed, plan["installedReceiptSha256"])
        deployment, installed_at = installed_deployment(plan, upload_plan, handoff_plan, installed, now)
        earliest = max(earliest, installed_at)

    require_writer_hold(plan, upload_plan, handoff_plan, migration, writer, deployment, earliest, now,
                        fresh=operation != "verify-start")
    if phase == "upload":
        result = handoff.check_handoff(
            paths.handoff, paths.baseline, paths.migration, paths.rollback, paths.candidate_zip, paths.rollback_zip, env,
        )
        require(result["handoffPlanSha256"] == plan["handoffPlanSha256"], "PHASE_HANDOFF_MISMATCH")
    elif operation == "check-activation":
        handoff.require_readback(env, deployment)
    else:
        require_runtime_readback(env, deployment, release["candidateSha"], plan["runtimeStartupSha256"])

    observed_at = handoff.utc_now()
    require(handoff.read_document(APPROVAL)[0] == approval
            and handoff.read_document(handoff.APPROVAL)[0] == handoff_approval, "PHASE_APPROVAL_CHANGED")
    require_window(plan, observed_at)
    require_writer_hold(plan, upload_plan, handoff_plan, migration, writer, deployment, earliest, observed_at,
                        fresh=operation != "verify-start")
    receipt = {
        "operation": operation,
        "phasePlanSha256": plan_digest,
        "handoffPlanSha256": plan["handoffPlanSha256"],
        "activeDeploymentId": deployment,
        "candidateSha": release["candidateSha"],
        "preparedZipSha256": handoff_plan["preparedZipSha256"],
        "checkedAt": observed_at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    if phase == "upload":
        receipt["expectedTransfer"] = {"type": "zip", "clean": False, "restart": False}
        receipt["reservationPath"] = reservation_path(release)
        receipt["reservationHeaders"] = RESERVATION_HEADERS.copy()
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    digest = commands.add_parser("plan-digest")
    digest.add_argument("phase", choices=PHASE_KEYS)
    digest.add_argument("plan", type=Path)
    for operation, extra in {
        "check-upload": ("baseline", "rollback", "candidate_zip", "rollback_zip"),
        "reservation-intent": ("baseline", "rollback", "candidate_zip", "rollback_zip"),
        "prepare-reservation": ("baseline", "rollback", "candidate_zip", "rollback_zip", "output"),
        "check-reservation": ("baseline", "rollback", "candidate_zip", "rollback_zip", "created", "observed", "record"),
        "check-activation": ("upload_plan", "installed"),
        "verify-start": ("upload_plan", "installed"),
    }.items():
        command = commands.add_parser(operation)
        for field in ("plan", "handoff", "migration", "writer", *extra):
            command.add_argument(field, type=Path)
        if operation in {"check-upload", "reservation-intent", "prepare-reservation", "check-reservation"}:
            command.add_argument("--owner-evidence", type=Path)
            command.add_argument("--verified-candidate", type=Path)
        if operation == "check-reservation":
            command.add_argument("--provider-scope", type=Path)
            command.add_argument("--writer-execution")
            command.add_argument("--reader-execution")
            command.add_argument("--preflight", type=Path)
    args = parser.parse_args()
    require(bool(getattr(args, "owner_evidence", None)) == bool(getattr(args, "verified_candidate", None)),
            "EXPECTED_OWNER_AND_CANDIDATE_EVIDENCE")
    if args.operation == "check-reservation":
        provider_args = (args.provider_scope, args.writer_execution, args.reader_execution)
        require(not any(provider_args) or all(provider_args), "EXPECTED_COMPLETE_RESERVATION_PROVIDER_SCOPE")
    if args.operation == "plan-digest":
        print(phase_digest(args.phase, handoff.read_document(args.plan)[0]))
    elif args.operation == "reservation-intent":
        record, _ = checked_reservation(args, dict(os.environ))
        sys.stdout.buffer.write(reservation_bytes(record))
    elif args.operation == "prepare-reservation":
        require(args.owner_evidence is not None, "FOLIO_RESERVATION_PREFLIGHT_REQUIRES_SIGNED_APPROVAL")
        receipt, record, _ = reservation_preflight(args, dict(os.environ))
        args.output.mkdir()
        (args.output / "preflight.json").write_bytes(reservation_bytes(receipt))
        (args.output / "reservation-record.json").write_bytes(reservation_bytes(record))
    elif args.operation == "check-reservation":
        print(json.dumps(verify_reservation(args, dict(os.environ)), sort_keys=True))
    else:
        print(json.dumps(verify_phase(args.operation, args, dict(os.environ)), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (Refusal, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, URLError,
            subprocess.SubprocessError) as error:
        detail = error if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio maintenance publish check stopped: {detail}", file=sys.stderr)
        sys.exit(1)
