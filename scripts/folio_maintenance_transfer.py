"""Submit one authenticated Folio ZIP transfer while the verified maintenance hold is active."""

import argparse
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import folio_maintenance_handoff as handoff
import folio_maintenance_inventory as inventory
import folio_maintenance_monitor as monitor
from folio_recovery_control import RecoveryLease, claim_transfer, complete_transfer
from folio_maintenance_publish import phase_digest, require_window, require_writer_hold, verify_reservation
from folio_maintenance_writer_refresh import verify_for_transfer
from folio_maintenance_publisher import ARCHIVED_OWNER_MODE, CALLER_WORKFLOW, WORKFLOW, review_source
from folio_single_onedeploy import CALLER_ID, CALLER_REPO
from verify_folio_pilot_azure import (
    APP, AUDIENCE, DEFAULT_HOST, GROUP, GUID, ISSUER, OWNER_ID, NoRedirect, Refusal,
    azure_coordinates, get, require, token_url, verify_claims,
)


PUBLISH_ENVIRONMENT = "paperdesk-folio-maintenance-publish"
TRANSFER_WORKFLOW = "Sethvirak/paperdesk-release-verifier/.github/workflows/folio-maintenance-transfer.yml"
SCM_HOST = DEFAULT_HOST.replace(".", ".scm.", 1)
TRANSFER_PATH = "/api/publish?type=zip&clean=false&restart=false&async=true&trackDeploymentProgress=true"


def publisher_context(env):
    control = env.get("CONTROL_WORKFLOW_SHA", "")
    require(env.get("CONTROL_WORKFLOW_REF") == f"{TRANSFER_WORKFLOW}@{control}",
            "UNEXPECTED_FOLIO_TRANSFER_WORKFLOW")
    # The inner review is the same accepted commit, but Azure trusts only the outer transfer workflow.
    review_env = {**env, "CONTROL_WORKFLOW_REF": f"{WORKFLOW}@{control}"}
    review_source(review_env, ARCHIVED_OWNER_MODE)
    require(env.get("FOLIO_ACTIVE_PUBLISHER_SHA") == control, "FOLIO_PUBLISHER_REVISION_NOT_APPROVED")
    reader, tenant, subscription = azure_coordinates(env)
    publisher = env.get("FOLIO_MAINTENANCE_PUBLISHER_CLIENT_ID", "")
    require(GUID.fullmatch(publisher) and publisher != reader, "UNEXPECTED_FOLIO_PUBLISHER_IDENTITY")
    expected = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": f"repo:{CALLER_REPO}:environment:{PUBLISH_ENVIRONMENT}",
        "repository": CALLER_REPO, "repository_id": CALLER_ID, "repository_owner_id": OWNER_ID,
        "ref": "refs/heads/main", "workflow_ref": CALLER_WORKFLOW, "event_name": "workflow_dispatch",
        "environment": PUBLISH_ENVIRONMENT, "sha": env["GITHUB_SHA"], "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": "1", "job_workflow_ref": f"{TRANSFER_WORKFLOW}@{control}", "job_workflow_sha": control,
    }
    return publisher, tenant, subscription, expected, review_env


def publisher_bearer(env, context, scope="https://management.azure.com/.default"):
    require(scope in ("https://management.azure.com/.default", "https://storage.azure.com/.default"), "INVALID_PUBLISHER_TOKEN_SCOPE")
    publisher, tenant, _, expected, _ = context
    authorization = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    require(authorization and "\r" not in authorization and "\n" not in authorization, "MISSING_OIDC_AUTHORIZATION")
    oidc = json.loads(get(token_url(env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")), 65536,
                          {"Authorization": f"Bearer {authorization}"}))
    verify_claims(oidc, expected, int(time.time()))
    form = urlencode({
        "client_id": publisher, "scope": scope,
        "grant_type": "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": oidc["value"],
    }).encode("ascii")
    request = Request(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", data=form,
                      headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=15) as response:
        require(response.status == 200, "FOLIO_PUBLISHER_TOKEN_EXCHANGE_REFUSED")
        raw = response.read(65537)
    require(len(raw) <= 65536, "INVALID_FOLIO_PUBLISHER_TOKEN_RESPONSE")
    payload = handoff.strict_json(raw)
    bearer = payload.get("access_token", "")
    require(payload.get("token_type") == "Bearer" and re.fullmatch(r"[A-Za-z0-9_.-]{1,32768}", bearer),
            "INVALID_FOLIO_PUBLISHER_ACCESS_TOKEN")
    return bearer


def recovery_control(env, context):
    url=env.get("FOLIO_RECOVERY_CONTROL_URL", "")
    require(bool(url), "FOLIO_RECOVERY_CONTROL_REQUIRED")
    token=publisher_bearer(env, context, "https://storage.azure.com/.default")
    return RecoveryLease(url, url, lambda:token)


def deployment_list(token, subscription):
    site = f"/subscriptions/{subscription}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    url = f"https://management.azure.com{site}/deployments?api-version=2026-03-15"
    return handoff.strict_json(get(url, 1048576, {"Authorization": f"Bearer {token}", "Cache-Control": "no-cache"}))


def require_writer_site(token, subscription, deployment):
    site = f"/subscriptions/{subscription}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    origin = "https://management.azure.com"
    headers = {"Authorization": f"Bearer {token}"}
    config = handoff.strict_json(get(f"{origin}{site}?api-version=2024-11-01", 524288, headers))
    properties = config["properties"]
    require(config["id"].lower() == site.lower() and properties["defaultHostName"] == DEFAULT_HOST
            and SCM_HOST in properties["enabledHostNames"], "UNEXPECTED_FOLIO_TRANSFER_SITE")
    rows = monitor.snapshot(deployment_list(token, subscription))
    require(monitor.active_ids(rows) == {deployment} and rows[deployment]["status"] == 4
            and all(row.get("complete") is True for row in rows.values()), "FOLIO_TRANSFER_DEPLOYMENT_CHANGED")
    return set(rows)


def send_once(token, source, length):
    connection = HTTPSConnection(SCM_HOST, timeout=1200)
    try:
        connection.request("POST", TRANSFER_PATH, body=source, headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/zip", "Content-Length": str(length),
        })
        response = connection.getresponse()
        # Never forward credentials to Location, which can also point at /latest.
        tracking = response.getheader("SCM-DEPLOYMENT-ID") or ""
        return response.status, tracking if GUID.fullmatch(tracking) else None
    finally:
        connection.close()


def reconcile(token, subscription, before, env, submitted, save, package, delta, output):
    ident = monitor.observe(lambda: deployment_list(token, subscription), before,
                            delta["previousDeploymentId"], submitted, save)
    headers = {"Authorization": f"Bearer {token}", "Cache-Control": "no-cache", "Accept-Encoding": "identity"}
    scm = f"https://{SCM_HOST}/api"
    def read(path, limit):
        return monitor.retry_read(lambda: get(scm + path, limit, headers))

    status = handoff.strict_json(read(f"/deployments/{ident}", 524288))
    require(status["id"] == ident and status["status"] == 4 and status["active"] is True
            and status["complete"] is True and status["deployer"] == "OneDeploy",
            "FOLIO_KUDU_DEPLOYMENT_MISMATCH")
    save(providerConfirmed=True, completedAt=monitor.timestamp(status["end_time"]).isoformat())
    live = inventory.inspect_live(package, delta, lambda path, limit: read("/vfs/site/wwwroot/" + path, limit))
    live.update(deploymentId=ident, candidateSha=package.release, candidateZipSha256=package.digest)
    count = sum(len(live[key]) for key in ("previousOnlyFilesPresent", "previousOnlyDirectoriesPresent",
                                           "unlistedCompressedPaths", "unknownPathDigests"))
    inventory.report(output / "affected-directories.json", live,
                     f"**OneDeploy** `{ident}` completed. **{count} extra entries** in affected directories. "
                     "Keep maintenance active until independent full verification and startup approval.")
    if count:
        print("::warning::Review affected-directories.json before startup. No cleanup is authorized.", flush=True)
    # The separately signed-in observer must still see this deployment under maintenance.
    handoff.require_readback(env, ident)
    save(maintenanceVerified=True, extraEntries=count)
    return ident


def publish(paths, env, *, check_only=False):
    context = publisher_context(env)
    handoff.probe_audience(env.get(handoff.PROBE_AUDIENCE_ENV))
    require(paths.owner_evidence is not None and paths.verified_candidate is not None and paths.provider_scope is not None,
            "FOLIO_TRANSFER_NEEDS_SIGNED_AND_AZURE_EVIDENCE")
    require(paths.preflight is not None, "FOLIO_TRANSFER_NEEDS_GITHUB_PREFLIGHT")
    # Poll only for missing Azure logs before asking for the fresh writer observation.
    # The final submission must find both records immediately and pass every freshness check.
    receipt = verify_reservation(paths, context[4], historical_preflight=True,
                                 ingestion_wait_seconds=600 if check_only else 0)
    require(receipt.get("azureExecutionsVerified") == {"writer": paths.writer_execution, "reader": paths.reader_execution},
            "FOLIO_TRANSFER_PROVIDER_EVIDENCE_MISSING")
    record, record_digest = handoff.read_document(paths.record)
    require(record_digest == receipt["recordSha256"], "FOLIO_TRANSFER_RESERVATION_CHANGED")
    phase, _ = handoff.read_document(paths.plan)
    release, _ = handoff.read_document(paths.handoff)
    require(phase_digest("upload", phase) == record["phasePlanSha256"]
            and handoff.handoff_digest(release) == record["handoffPlanSha256"], "FOLIO_TRANSFER_PLAN_CHANGED")
    migration = handoff.read_bound_receipt(paths.migration, release["migrationReceiptSha256"])
    if check_only:
        require(handoff.utc_now() - handoff.schema_time(release, migration)
                <= handoff.MIGRATION_EVIDENCE_MAX_AGE, "MIGRATION_RECEIPT_EXPIRED")
        return receipt
    require(getattr(paths, "writer_refresh", None) is not None
            and getattr(paths, "azure_executions", None) is not None, "FOLIO_TRANSFER_NEEDS_FRESH_SIGNED_WRITER")
    writer, earliest = verify_for_transfer(paths, context[4], phase, release, migration, record, handoff.utc_now())
    package, delta = inventory.compare(paths.candidate_zip, paths.rollback_zip, release)
    delta["previousDeploymentId"] = record["deploymentId"]
    output = paths.report_dir
    output.mkdir(exist_ok=False)
    receipt_path = output / "transfer.json"
    progress = dict(schemaVersion=1, runId=env["GITHUB_RUN_ID"], candidateSha=record["candidateSha"],
                    candidateZipSha256=record["candidateZipSha256"], previousDeploymentId=record["deploymentId"],
                    reservationSha256=record_digest, activationAuthorized=False, retryAuthorized=False)

    def save(**changes):
        progress.update(changes)
        raw = json.dumps(progress, sort_keys=True)
        temp = receipt_path.with_suffix(".tmp")
        temp.write_text(raw, encoding="ascii")
        temp.replace(receipt_path)
        print(json.dumps(changes, sort_keys=True), flush=True)

    def require_fresh():
        now = handoff.utc_now()
        require_window(phase, now)
        require(now - handoff.schema_time(release, migration) <= handoff.MIGRATION_EVIDENCE_MAX_AGE,
                "MIGRATION_RECEIPT_EXPIRED")
        require_writer_hold(phase, phase, release, migration, writer, record["deploymentId"],
                            earliest, now, fresh=True)

    require_fresh()
    handoff.require_bound_package(paths.candidate_zip, record["candidateZipSha256"])
    with recovery_control(env, context).fence() as control:
        with paths.candidate_zip.open("rb") as archive:
            require(hashlib.file_digest(archive, "sha256").hexdigest() == record["candidateZipSha256"],
                    "FOLIO_TRANSFER_OPEN_PACKAGE_MISMATCH")
            length = archive.seek(0, os.SEEK_END)
            archive.seek(0)
            require_fresh()
            token = publisher_bearer(env, context)
            handoff.require_readback(env, record["deploymentId"])
            before = require_writer_site(token, context[2], record["deploymentId"])
            submitted = handoff.utc_now()
            save(status="FOLIO_SUBMISSION_INTENT", startedAt=submitted.isoformat())
            require_fresh()
            from folio_maintenance_owner_approval import verify_signature
            claim_transfer(control, env, record, phase, release, handoff.utc_now(), verify_signature)
            require_fresh()
            control.assert_held()
            try:
                status, tracking = send_once(token, archive, length)
            except (OSError, HTTPException):
                status, tracking = None, None
        accepted = status in (200, 202)
        save(status="FOLIO_TRANSFER_ACCEPTED" if accepted else "FOLIO_TRANSFER_RESPONSE_UNCONFIRMED",
             httpStatus=status, trackingId=tracking)
        try:
            require(accepted or status in (None, 408, 500, 502, 503, 504), "FOLIO_TRANSFER_RESPONSE_UNCONFIRMED")
            ident = reconcile(token, context[2], before, env, submitted, save, package, delta, output)
            require(accepted, "FOLIO_TRANSFER_RESPONSE_UNCONFIRMED")
        except Exception as error:
            code = str(error) if isinstance(error, Refusal) and re.fullmatch(r"[A-Z0-9_]+", str(error)) else type(error).__name__
            save(status="FOLIO_TRANSFER_RECONCILIATION_REQUIRED", reason=code)
            print("::error::Keep maintenance active. Review transfer.json. Do not resend the ZIP.", flush=True)
            raise
        complete_transfer(control, record, ident)
        save(status="FOLIO_PROVIDER_COMPLETE_AWAITING_INDEPENDENT_INVENTORY", deploymentId=ident)
    return progress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plan", "handoff", "migration", "writer", "baseline", "rollback", "candidate_zip", "rollback_zip",
                 "created", "observed", "record", "owner_evidence", "verified_candidate", "provider_scope"):
        parser.add_argument(name, type=Path)
    parser.add_argument("writer_execution")
    parser.add_argument("reader_execution")
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--azure-executions", type=Path, required=True)
    parser.add_argument("--writer-refresh", type=Path)
    parser.add_argument("--report-dir", type=Path)
    parser.add_argument("--check-reservation-only", action="store_true")
    args = parser.parse_args()
    if not args.check_reservation_only and args.report_dir is None:
        parser.error("--report-dir is required for a transfer")
    try:
        print(json.dumps(publish(args, os.environ, check_only=args.check_reservation_only), sort_keys=True))
    except (Refusal, OSError, ValueError, KeyError, TypeError, AttributeError, HTTPException, zipfile.BadZipFile,
            URLError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio transfer stopped: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
