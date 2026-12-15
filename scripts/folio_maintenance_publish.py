"""Verify the independently approved upload and activation phases of a Folio cutover."""

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from urllib.error import URLError

import folio_maintenance_handoff as handoff
from folio_single_onedeploy import DIGEST, GUID, active_deployment, approval_time, assert_ready, verify_site
from verify_folio_pilot_azure import Refusal, require

APPROVAL = Path(__file__).resolve().parents[1] / ".github" / "folio-maintenance-publish-approval.json"
WRITER_MAX_AGE = timedelta(minutes=3)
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
    require(approval_time(migration["committedAt"]) <= observed and earliest <= observed <= now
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


def verify_phase(operation, paths, env):
    require(operation in {"check-upload", "check-activation", "verify-start"}, "INVALID_PHASE_OPERATION")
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
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    digest = commands.add_parser("plan-digest")
    digest.add_argument("phase", choices=PHASE_KEYS)
    digest.add_argument("plan", type=Path)
    for operation, extra in {
        "check-upload": ("baseline", "rollback", "candidate_zip", "rollback_zip"),
        "check-activation": ("upload_plan", "installed"),
        "verify-start": ("upload_plan", "installed"),
    }.items():
        command = commands.add_parser(operation)
        for field in ("plan", "handoff", "migration", "writer", *extra):
            command.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.operation == "plan-digest":
        print(phase_digest(args.phase, handoff.read_document(args.plan)[0]))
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
