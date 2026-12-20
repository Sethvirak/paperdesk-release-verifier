"""Submit one authenticated Folio ZIP transfer while the verified maintenance hold is active."""

import argparse
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import folio_maintenance_handoff as handoff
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
TRANSFER_PATH = "/api/publish?type=zip&clean=false&restart=false"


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


def publisher_bearer(env, context):
    publisher, tenant, _, expected, _ = context
    authorization = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    require(authorization and "\r" not in authorization and "\n" not in authorization, "MISSING_OIDC_AUTHORIZATION")
    oidc = json.loads(get(token_url(env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")), 65536,
                          {"Authorization": f"Bearer {authorization}"}))
    verify_claims(oidc, expected, int(time.time()))
    form = urlencode({
        "client_id": publisher, "scope": "https://management.azure.com/.default",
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


def require_writer_site(token, subscription, deployment):
    site = f"/subscriptions/{subscription}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    origin = "https://management.azure.com"
    headers = {"Authorization": f"Bearer {token}"}
    config = handoff.strict_json(get(f"{origin}{site}?api-version=2024-11-01", 524288, headers))
    properties = config["properties"]
    require(config["id"].lower() == site.lower() and properties["defaultHostName"] == DEFAULT_HOST
            and SCM_HOST in properties["enabledHostNames"], "UNEXPECTED_FOLIO_TRANSFER_SITE")
    deployments = handoff.strict_json(get(f"{origin}{site}/deployments?api-version=2026-03-15", 1048576, headers))
    require(not deployments.get("nextLink"), "FOLIO_TRANSFER_DEPLOYMENT_LIST_INCOMPLETE")
    active = [entry["name"].rsplit("/", 1)[-1] for entry in deployments["value"]
              if entry["properties"].get("active") is True]
    require(active == [deployment], "FOLIO_TRANSFER_DEPLOYMENT_CHANGED")


def send_once(token, source, length):
    connection = HTTPSConnection(SCM_HOST, timeout=1200)
    try:
        connection.request("POST", TRANSFER_PATH, body=source, headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/zip", "Content-Length": str(length),
        })
        response = connection.getresponse()
        require(response.status in {200, 202}, "FOLIO_TRANSFER_RESPONSE_UNCONFIRMED")
        return response.status
    finally:
        connection.close()


def publish(paths, env, *, check_only=False):
    context = publisher_context(env)
    handoff.probe_audience(env.get(handoff.PROBE_AUDIENCE_ENV))
    require(paths.owner_evidence is not None and paths.verified_candidate is not None and paths.provider_scope is not None,
            "FOLIO_TRANSFER_NEEDS_SIGNED_AND_AZURE_EVIDENCE")
    require(paths.preflight is not None, "FOLIO_TRANSFER_NEEDS_GITHUB_PREFLIGHT")
    receipt = verify_reservation(paths, context[4], historical_preflight=True,
                                 ingestion_wait_seconds=180 if check_only else 0)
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
        require(handoff.utc_now() - handoff.approval_time(migration["committedAt"])
                <= handoff.MIGRATION_EVIDENCE_MAX_AGE, "MIGRATION_RECEIPT_EXPIRED")
        return receipt
    require(getattr(paths, "writer_refresh", None) is not None
            and getattr(paths, "azure_executions", None) is not None, "FOLIO_TRANSFER_NEEDS_FRESH_SIGNED_WRITER")
    writer, earliest = verify_for_transfer(paths, context[4], phase, release, migration, record, handoff.utc_now())

    def require_fresh():
        now = handoff.utc_now()
        require_window(phase, now)
        require(now - handoff.approval_time(migration["committedAt"]) <= handoff.MIGRATION_EVIDENCE_MAX_AGE,
                "MIGRATION_RECEIPT_EXPIRED")
        require_writer_hold(phase, phase, release, migration, writer, record["deploymentId"],
                            earliest, now, fresh=True)

    require_fresh()
    handoff.require_bound_package(paths.candidate_zip, record["candidateZipSha256"])
    with paths.candidate_zip.open("rb") as archive:
        require(hashlib.file_digest(archive, "sha256").hexdigest() == record["candidateZipSha256"],
                "FOLIO_TRANSFER_OPEN_PACKAGE_MISMATCH")
        length = archive.seek(0, os.SEEK_END)
        archive.seek(0)
        require_fresh()
        token = publisher_bearer(env, context)
        handoff.require_readback(env, record["deploymentId"])
        require_writer_site(token, context[2], record["deploymentId"])
        require_fresh()
        status = send_once(token, archive, length)
    return {"status": "FOLIO_TRANSFER_SUBMITTED_AWAITING_INDEPENDENT_READBACK",
            "candidateSha": record["candidateSha"], "httpStatus": status}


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
    parser.add_argument("--check-reservation-only", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(publish(args, os.environ, check_only=args.check_reservation_only), sort_keys=True))
    except (Refusal, OSError, ValueError, KeyError, TypeError, AttributeError, URLError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio transfer stopped: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
