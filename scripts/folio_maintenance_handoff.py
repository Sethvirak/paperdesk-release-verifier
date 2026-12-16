"""Read-only admission checks for an independently approved Folio maintenance handoff."""

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from folio_single_onedeploy import (
    DIGEST, MAX_PACKAGE, active_deployment, approval_digest, approval_time, sha256, verify_site,
)
from verify_folio_pilot_azure import DEFAULT_HOST, PUBLIC_HOST, NoRedirect, Refusal, az_json, require

APPROVAL = Path(__file__).resolve().parents[1] / ".github" / "folio-maintenance-handoff-approval.json"
STARTUP = "node server/schema-cutover-maintenance-server.js"
HOSTS = (DEFAULT_HOST, PUBLIC_HOST)
PLAN_KEYS = {
    "schemaVersion", "releasePlan", "preparedZipSha256", "migrationPlanSha256",
    "beforeSchemaContractSha256", "afterSchemaContractSha256", "rollbackZipSha256",
    "baselineReceiptSha256", "migrationReceiptSha256", "rollbackReceiptSha256",
}
BASELINE_KEYS = {"schemaVersion", "releaseSha", "deploymentId", "readyAt", "readyOrigins"}
MIGRATION_KEYS = {
    "schemaVersion", "baselineReleaseSha", "candidateSha", "deploymentId", "planSha256",
    "beforeSchemaContractSha256", "afterSchemaContractSha256", "committedAt",
    "writersPausedSince", "runtimeSessions", "state",
}
RECOVERY_KEYS = {
    "schemaVersion", "releaseSha", "deploymentId", "zipSha256", "schemaContractSha256",
    "acceptedAt", "status",
}
RECEIPT_LIMIT = 8192
PROBE_LIMIT = 2048
MIGRATION_EVIDENCE_MAX_AGE = timedelta(minutes=20)
APPROVAL_MAX_WINDOW = timedelta(hours=1)


def utc_now():
    return datetime.now(timezone.utc)


def strict_json(raw):
    def distinct_keys(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "DUPLICATE_JSON_FIELD")
        return result

    def reject_constant(_):
        raise Refusal("INVALID_JSON_NUMBER")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=distinct_keys, parse_constant=reject_constant)


def read_document(path):
    require(path.is_file() and not path.is_symlink(), "INVALID_HANDOFF_DOCUMENT")
    with path.open("rb") as stream:
        raw = stream.read(RECEIPT_LIMIT + 1)
    require(0 < len(raw) <= RECEIPT_LIMIT, "INVALID_HANDOFF_DOCUMENT_SIZE")
    return strict_json(raw), hashlib.sha256(raw).hexdigest()


def exact_document(value, keys, error):
    require(isinstance(value, dict) and set(value) == keys
            and type(value.get("schemaVersion")) is int and value["schemaVersion"] == 1, error)


def handoff_digest(plan):
    exact_document(plan, PLAN_KEYS, "INVALID_MAINTENANCE_PLAN")
    release = plan["releasePlan"]
    approval_digest(release)
    require(release["operation"] == "deploy", "MAINTENANCE_HANDOFF_REQUIRES_FORWARD_PLAN")
    require(all(isinstance(plan[key], str) and DIGEST.fullmatch(plan[key])
                for key in PLAN_KEYS if key.endswith("Sha256")), "INVALID_MAINTENANCE_DIGEST")
    require(plan["beforeSchemaContractSha256"] != plan["afterSchemaContractSha256"],
            "MAINTENANCE_PLAN_REQUIRES_SCHEMA_TRANSITION")
    for candidate_digest in (release["archiveSha256"], plan["preparedZipSha256"]):
        require(plan["rollbackZipSha256"] != candidate_digest, "ROLLBACK_PACKAGE_MUST_BE_DISTINCT")
    require(approval_time(release["expiresAt"]) - approval_time(release["notBefore"]) <= APPROVAL_MAX_WINDOW,
            "MAINTENANCE_PLAN_WINDOW_TOO_LONG")
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def require_maintenance_approval(plan, approval, now):
    exact_document(approval, {"schemaVersion", "approval"}, "INVALID_MAINTENANCE_APPROVAL_RECORD")
    record = approval["approval"]
    require(record is not None, "MAINTENANCE_APPROVAL_MISSING")
    require(isinstance(record, dict) and set(record) == {"planSha256"}
            and isinstance(record["planSha256"], str) and DIGEST.fullmatch(record["planSha256"]),
            "INVALID_MAINTENANCE_APPROVAL_ENTRY")
    digest = handoff_digest(plan)
    require(hmac.compare_digest(digest, record["planSha256"]), "MAINTENANCE_APPROVAL_DIGEST_MISMATCH")
    release = plan["releasePlan"]
    require(approval_time(release["notBefore"]) <= now < approval_time(release["expiresAt"]),
            "MAINTENANCE_APPROVAL_OUTSIDE_WINDOW")
    return digest


def read_bound_receipt(path, expected_sha256):
    evidence, observed_sha256 = read_document(path)
    require(hmac.compare_digest(observed_sha256, expected_sha256), "MAINTENANCE_RECEIPT_DIGEST_MISMATCH")
    return evidence


def require_receipts(plan, baseline, migration, rollback, now):
    release = plan["releasePlan"]
    exact_document(baseline, BASELINE_KEYS, "INVALID_READY_BASELINE_RECEIPT")
    exact_document(migration, MIGRATION_KEYS, "INVALID_MIGRATION_RECEIPT")
    exact_document(rollback, RECOVERY_KEYS, "INVALID_ROLLBACK_ACCEPTANCE_RECEIPT")
    require(baseline["releaseSha"] == release["expectedLiveSha"]
            and baseline["deploymentId"] == release["expectedDeploymentId"]
            and baseline["readyOrigins"] == list(HOSTS), "READY_BASELINE_IDENTITY_MISMATCH")

    expected_migration = {
        "baselineReleaseSha": release["expectedLiveSha"],
        "candidateSha": release["candidateSha"],
        "deploymentId": release["expectedDeploymentId"],
        "planSha256": plan["migrationPlanSha256"],
        "beforeSchemaContractSha256": plan["beforeSchemaContractSha256"],
        "afterSchemaContractSha256": plan["afterSchemaContractSha256"],
        "state": "committed",
    }
    require(all(migration[key] == value for key, value in expected_migration.items()),
            "MIGRATION_RECEIPT_IDENTITY_MISMATCH")
    require(type(migration["runtimeSessions"]) is int and migration["runtimeSessions"] == 0,
            "RUNTIME_WRITERS_NOT_DRAINED")
    require(rollback["releaseSha"] == release["expectedLiveSha"]
            and rollback["deploymentId"] == release["expectedDeploymentId"]
            and rollback["zipSha256"] == plan["rollbackZipSha256"]
            and rollback["schemaContractSha256"] == plan["beforeSchemaContractSha256"]
            and rollback["status"] == "accepted", "ROLLBACK_ACCEPTANCE_IDENTITY_MISMATCH")

    ready = approval_time(baseline["readyAt"])
    paused = approval_time(migration["writersPausedSince"])
    committed = approval_time(migration["committedAt"])
    require(approval_time(rollback["acceptedAt"]) <= paused, "ROLLBACK_ACCEPTED_AFTER_WRITERS_PAUSED")
    require(approval_time(release["notBefore"]) <= ready <= paused <= committed <= now,
            "INVALID_MAINTENANCE_EVIDENCE_ORDER")
    require(now - committed <= MIGRATION_EVIDENCE_MAX_AGE, "MIGRATION_RECEIPT_EXPIRED")


def maintenance_probe(host, path, status, expected):
    require(host in HOSTS and path in {"/api/health/live", "/api/health/ready", "/api/runtime-release-sha"},
            "UNEXPECTED_MAINTENANCE_PROBE_TARGET")
    request = Request(f"https://{host}{path}", headers={"Cache-Control": "no-cache"}, method="GET")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(request, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        require(response.code == status, "UNEXPECTED_MAINTENANCE_HTTP_STATUS")
        headers = response.headers
        cache = {value.strip().lower() for value in headers.get("Cache-Control", "").split(",")}
        require("no-store" in cache and headers.get("Age", "0") == "0"
                and headers.get("X-PaperDesk-Maintenance") == "schema-cutover"
                and headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json",
                "INVALID_MAINTENANCE_HTTP_HEADERS")
        raw = response.read(PROBE_LIMIT + 1)
        require(len(raw) <= PROBE_LIMIT, "MAINTENANCE_HTTP_BODY_TOO_LARGE")
        body = strict_json(raw)
        require(isinstance(body, dict) and all(
            type(body.get(key)) is type(value) and body.get(key) == value for key, value in expected.items()
        ), "INVALID_MAINTENANCE_HTTP_BODY")


def read_startup(site):
    result = az_json(
        "rest", "--method", "get", "--url",
        f"https://management.azure.com{site}/config/web?api-version=2024-11-01",
    )
    require(isinstance(result.get("id"), str) and result["id"].lower() == (site + "/config/web").lower(),
            "MAINTENANCE_CONFIG_SITE_MISMATCH")
    properties = result.get("properties")
    require(isinstance(properties, dict) and isinstance(properties.get("appCommandLine"), str),
            "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    return properties["appCommandLine"]


def require_maintenance_origins():
    held = {"ok": False, "code": "SCHEMA_CUTOVER_MAINTENANCE"}
    for host in HOSTS:
        maintenance_probe(host, "/api/health/live", 200, {"ok": True, "mode": "schema-cutover-maintenance"})
        maintenance_probe(host, "/api/health/ready", 503, held)
        maintenance_probe(host, "/api/runtime-release-sha", 503, held)


def require_readback(env, deployment):
    site = verify_site(env)
    require(active_deployment(site) == deployment, "MAINTENANCE_DEPLOYMENT_CHANGED")
    require(read_startup(site) == STARTUP, "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    require_maintenance_origins()
    require(read_startup(site) == STARTUP, "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    require(active_deployment(site) == deployment, "MAINTENANCE_DEPLOYMENT_CHANGED")


def require_bound_package(path, expected_sha256):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size < MAX_PACKAGE,
            "INVALID_MAINTENANCE_PACKAGE")
    require(hmac.compare_digest(sha256(path), expected_sha256), "MAINTENANCE_PACKAGE_DIGEST_MISMATCH")


def check_handoff(plan_path, baseline_path, migration_path, rollback_path, candidate_zip, rollback_zip, env):
    approval, _ = read_document(APPROVAL)
    plan, _ = read_document(plan_path)
    digest = require_maintenance_approval(plan, approval, utc_now())
    baseline = read_bound_receipt(baseline_path, plan["baselineReceiptSha256"])
    migration = read_bound_receipt(migration_path, plan["migrationReceiptSha256"])
    rollback = read_bound_receipt(rollback_path, plan["rollbackReceiptSha256"])
    require_receipts(plan, baseline, migration, rollback, utc_now())
    require_bound_package(candidate_zip, plan["preparedZipSha256"])
    require_bound_package(rollback_zip, plan["rollbackZipSha256"])
    release = plan["releasePlan"]
    require_readback(env, release["expectedDeploymentId"])
    observed_at = utc_now()
    approval_after, _ = read_document(APPROVAL)
    require(approval_after == approval, "MAINTENANCE_APPROVAL_CHANGED")
    require_maintenance_approval(plan, approval_after, observed_at)
    require_receipts(plan, baseline, migration, rollback, observed_at)
    return {
        "status": "MAINTENANCE_READBACK_VERIFIED",
        "scope": "read-only; transfer and activation require separate authorization",
        "handoffPlanSha256": digest,
        "candidateSha": release["candidateSha"],
        "activeBaselineDeploymentId": release["expectedDeploymentId"],
        "checkedAt": observed_at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("plan-digest").add_argument("plan", type=Path)
    check = commands.add_parser("check")
    for field in ("plan", "baseline", "migration", "rollback", "candidate_zip", "rollback_zip"):
        check.add_argument(field, type=Path)
    arguments = parser.parse_args()
    if arguments.operation == "plan-digest":
        plan, _ = read_document(arguments.plan)
        print(handoff_digest(plan))
    else:
        result = check_handoff(
            arguments.plan, arguments.baseline, arguments.migration, arguments.rollback,
            arguments.candidate_zip, arguments.rollback_zip, dict(os.environ),
        )
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (Refusal, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, URLError, subprocess.SubprocessError) as error:
        detail = error if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio maintenance handoff stopped: {detail}", file=sys.stderr)
        sys.exit(1)
