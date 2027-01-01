"""Run a signed, storage-only Folio reservation check from an approved private host."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from email.utils import format_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

from provider import private_release_bridge_azure as azure
from scripts import private_release_mailbox as mailbox
import folio_maintenance_handoff as handoff
from folio_maintenance_owner_approval import read_small_file, verify_signature
from folio_maintenance_publish import require_window
from folio_single_onedeploy import approval_time
from verify_folio_pilot_azure import Refusal, require


PHASE = "reservation-proof"
CONTAINER = "folio-maintenance-upload-reservations"
PREFIX = "folio-maintenance/verification/v1"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ETAG = re.compile(r'"[A-Za-z0-9]{1,64}"')
KEYS = {
    "schemaVersion", "phase", "account", "proofId", "tenantId", "writerPrincipalId",
    "readerPrincipalId", "notBefore", "expiresAt",
}


def approve(raw, signature, now):
    plan = handoff.strict_json(raw)
    handoff.exact_document(plan, KEYS, "INVALID_RESERVATION_PROOF")
    require(plan["phase"] == PHASE, "RESERVATION_PROOF_PHASE_MISMATCH")
    require(re.fullmatch(r"[a-z0-9]{3,24}", plan["account"]), "INVALID_RESERVATION_PROOF_ACCOUNT")
    for field in ("tenantId", "writerPrincipalId", "readerPrincipalId", "proofId"):
        require(GUID.fullmatch(plan[field]), "INVALID_RESERVATION_PROOF_ID")
    require(plan["writerPrincipalId"] != plan["readerPrincipalId"], "RESERVATION_IDENTITIES_MUST_DIFFER")
    duration = approval_time(plan["expiresAt"]) - approval_time(plan["notBefore"])
    require(0 < duration.total_seconds() <= 900, "INVALID_RESERVATION_PROOF_WINDOW")
    require_window(plan, now())
    verify_signature(raw, signature, PHASE)
    require_window(plan, now())
    return plan


def request_identity_token(resource, env, http):
    endpoint = env.get("IDENTITY_ENDPOINT", "")
    secret = env.get("IDENTITY_HEADER", "")
    location = urlsplit(endpoint)
    require(
        location.scheme == "http" and location.hostname in {"127.0.0.1", "localhost"}
        and location.path == "/msi/token" and not location.username and not location.password
        and not location.query and not location.fragment and bool(location.port),
        "INVALID_APP_SERVICE_IDENTITY_ENDPOINT",
    )
    require(secret and "\r" not in secret and "\n" not in secret, "MISSING_APP_SERVICE_IDENTITY_HEADER")
    query = urlencode({"api-version": "2019-08-01", "resource": resource})
    response = http("GET", f"{endpoint}?{query}", {"X-IDENTITY-HEADER": secret})
    require(response.status == 200 and len(response.body) <= 65536, "MANAGED_IDENTITY_UNAVAILABLE")
    return handoff.strict_json(response.body)["access_token"]


def storage_token(plan, principal, env, http, now):
    token = request_identity_token(azure.STORAGE, env, http)
    claims = azure._claims(token)
    require(
        claims.get("aud") in {azure.STORAGE, azure.STORAGE.rstrip("/")}
        and claims.get("tid") == plan["tenantId"] and claims.get("oid") == principal
        and claims.get("idtyp") == "app" and type(claims.get("exp")) is int
        and claims["exp"] > now().timestamp() + 60,
        "RESERVATION_PROOF_IDENTITY_MISMATCH",
    )
    return token


def provider_request_id(response):
    request_id = azure._header(response, "x-ms-request-id")
    require(isinstance(request_id, str) and GUID.fullmatch(request_id), "MISSING_AZURE_PROOF_REQUEST_ID")
    return request_id


def run(mode, approval, signature, writer_receipt=None, *, env=os.environ, http=None,
        now=handoff.utc_now, report_write_attempts=None):
    require(mode in {"reserve", "readback"}, "INVALID_RESERVATION_PROOF_MODE")
    plan = approve(approval, signature, now)
    http = http or azure.Http()
    url = f"https://{plan['account']}.blob.core.windows.net/{CONTAINER}/{PREFIX}/{plan['proofId']}.json"
    digest = hashlib.sha256(approval).hexdigest()
    body = mailbox.canonical({"proofId": plan["proofId"], "approvalSha256": digest})
    identity_field = "writerPrincipalId" if mode == "reserve" else "readerPrincipalId"
    if mode == "readback":
        handoff.exact_document(writer_receipt, {
            "schemaVersion", "proofId", "approvalSha256", "etag", "createRequestId", "duplicateRequestId",
        }, "INVALID_RESERVATION_WRITE_RECEIPT")
        require(
            writer_receipt["proofId"] == plan["proofId"] and writer_receipt["approvalSha256"] == digest
            and ETAG.fullmatch(writer_receipt["etag"])
            and GUID.fullmatch(writer_receipt["createRequestId"])
            and GUID.fullmatch(writer_receipt["duplicateRequestId"])
            and writer_receipt["createRequestId"] != writer_receipt["duplicateRequestId"],
            "RESERVATION_RECEIPT_SCOPE_MISMATCH",
        )
    token = storage_token(plan, plan[identity_field], env, http, now)
    headers = {"Authorization": f"Bearer {token}", "x-ms-version": "2023-11-03"}

    def request(method, extra, data=None):
        observed_at = now()
        require_window(plan, observed_at)
        return http(method, url, {
            **headers, **extra, "x-ms-date": format_datetime(observed_at, usegmt=True),
        }, data)

    result = {"schemaVersion": 1, "proofId": plan["proofId"], "approvalSha256": digest}
    if mode == "reserve":
        conditions = {
            "If-None-Match": "*", "x-ms-blob-type": "BlockBlob", "Content-Type": "application/json",
        }
        client_ids = [str(uuid4()) for _ in range(2)]
        responses = []
        diagnostics = []
        first_error = None
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(request, "PUT", {**conditions, "x-ms-client-request-id": client_id}, body)
                        for client_id in client_ids]
            for client_id, attempt in zip(client_ids, attempts, strict=True):
                try:
                    response = attempt.result()
                except (Refusal, OSError, ValueError, KeyError, TypeError) as error:
                    if first_error is None:
                        first_error = error
                    diagnostics.append({"clientRequestId": client_id, "failureType": type(error).__name__})
                    continue
                responses.append(response)
                error_code = azure._header(response, "x-ms-error-code")
                request_id = azure._header(response, "x-ms-request-id")
                diagnostics.append({
                    "clientRequestId": client_id,
                    "status": response.status,
                    "errorCode": error_code if isinstance(error_code, str)
                    and re.fullmatch(r"[A-Za-z0-9]{1,64}", error_code) else None,
                    "requestId": request_id if isinstance(request_id, str) and GUID.fullmatch(request_id) else None,
                })
        if report_write_attempts is not None:
            report_write_attempts({
                "event": "reservation-write-diagnostics",
                "proofId": plan["proofId"],
                "attempts": diagnostics,
            })
        if first_error is not None:
            raise first_error
        require_window(plan, now())
        created = [response for response in responses if response.status == 201]
        duplicates = [
            response for response in responses
            if (response.status, azure._header(response, "x-ms-error-code")) in {
                (412, "ConditionNotMet"), (409, "BlobAlreadyExists"), (409, "BlobImmutableDueToPolicy"),
            }
        ]
        require(len(created) == 1 and len(duplicates) == 1, "AZURE_CONDITIONAL_CREATE_UNPROVEN")
        etag = azure._header(created[0], "ETag")
        require(isinstance(etag, str) and ETAG.fullmatch(etag), "MISSING_AZURE_PROOF_ETAG")
        winner = provider_request_id(created[0])
        duplicate = provider_request_id(duplicates[0])
        require(winner != duplicate, "RESERVATION_PROOF_REQUESTS_MUST_DIFFER")
        return {**result, "etag": etag, "createRequestId": winner, "duplicateRequestId": duplicate}

    observed = request("GET", {"If-Match": writer_receipt["etag"]})
    require_window(plan, now())
    require(
        observed.status == 200 and azure._header(observed, "ETag") == writer_receipt["etag"]
        and observed.body == body,
        "AZURE_RESERVATION_READBACK_MISMATCH",
    )
    readback = provider_request_id(observed)
    require(readback not in {writer_receipt["createRequestId"], writer_receipt["duplicateRequestId"]},
            "RESERVATION_PROOF_REQUESTS_MUST_DIFFER")
    return {**writer_receipt, "readRequestId": readback, "publishAuthorized": False}


def write_attempts_to_stderr(diagnostics):
    print(json.dumps(diagnostics, sort_keys=True), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("reserve", "readback"))
    parser.add_argument("approval", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("writer_receipt", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        require((args.mode == "readback") == bool(args.writer_receipt), "RESERVATION_RECEIPT_ARGUMENT_MISMATCH")
        receipt = handoff.read_document(args.writer_receipt)[0] if args.writer_receipt else None
        result = run(args.mode, read_small_file(args.approval), read_small_file(args.signature), receipt,
                     report_write_attempts=write_attempts_to_stderr)
        print(json.dumps(result, sort_keys=True))
    except (Refusal, mailbox.MailboxError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print(f"Folio reservation proof stopped: {reason}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
