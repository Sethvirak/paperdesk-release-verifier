"""Bind fresh writer evidence to one previously approved Folio reservation."""

import hashlib
from datetime import timedelta

import folio_maintenance_handoff as handoff
from folio_maintenance_owner_approval import read_small_file, verify_signature
from folio_maintenance_publish import WRITER_KEYS, WRITER_MAX_AGE, require_writer_hold
from folio_single_onedeploy import CALLER_ID, DIGEST, approval_time
from verify_folio_pilot_azure import OWNER_ID, require


NAMESPACE_PHASE = "transfer-writer-refresh"
FILES = {"writer-refresh.json", "writer-refresh-approval.json", "writer-refresh-approval.json.sig"}
BOUND_FILES = {
    "ownerApprovalSha256": "owner-approval.json",
    "preflightSha256": "preflight.json",
    "reservationRecordSha256": "reservation-record.json",
    "createdReceiptSha256": "created.json",
    "observedReceiptSha256": "observed.json",
    "azureExecutionsSha256": "azure-executions.json",
}
SCOPE_KEYS = {
    "schemaVersion", "phase", "repositoryId", "repositoryOwnerId", "runId", "workflowSha",
    "callerSha", "writerReceiptSha256", *BOUND_FILES,
}


def scope(env, directory, files):
    """Build the exact signed scope from the reviewed files, never from supplied digests."""
    result = {
        "schemaVersion": 1,
        "phase": NAMESPACE_PHASE,
        "repositoryId": CALLER_ID,
        "repositoryOwnerId": OWNER_ID,
        "runId": env["GITHUB_RUN_ID"],
        "workflowSha": env["CONTROL_WORKFLOW_SHA"],
        "callerSha": env["GITHUB_SHA"],
        "writerReceiptSha256": hashlib.sha256(read_small_file(directory / "writer-refresh.json")).hexdigest(),
    }
    for key, name in BOUND_FILES.items():
        result[key] = hashlib.sha256(read_small_file(files[name])).hexdigest()
    return result


def verify_submission(directory, env, now):
    raw = read_small_file(directory / "writer-refresh-approval.json")
    approval = handoff.strict_json(raw)
    handoff.exact_document(approval, SCOPE_KEYS, "INVALID_FOLIO_WRITER_REFRESH_APPROVAL")
    writer, digest = handoff.read_document(directory / "writer-refresh.json")
    handoff.exact_document(writer, WRITER_KEYS, "INVALID_WRITER_RECEIPT")
    expected = {
        "phase": NAMESPACE_PHASE, "repositoryId": CALLER_ID, "repositoryOwnerId": OWNER_ID,
        "runId": env["GITHUB_RUN_ID"], "workflowSha": env["CONTROL_WORKFLOW_SHA"],
        "callerSha": env["GITHUB_SHA"], "writerReceiptSha256": digest,
    }
    require(all(approval[key] == value for key, value in expected.items())
            and all(isinstance(approval[key], str) and DIGEST.fullmatch(approval[key]) for key in BOUND_FILES),
            "FOLIO_WRITER_REFRESH_SCOPE_MISMATCH")
    verify_signature(raw, read_small_file(directory / "writer-refresh-approval.json.sig"), NAMESPACE_PHASE)
    require(timedelta(0) <= now - approval_time(writer["observedAt"]) <= WRITER_MAX_AGE,
            "WRITER_RECEIPT_EXPIRED")
    return approval, writer


def verify_for_transfer(paths, env, phase, release, migration, record, now):
    directory = paths.writer_refresh
    approval, writer = verify_submission(directory, env, now)
    files = {
        "owner-approval.json": paths.owner_evidence / "owner-approval.json",
        "preflight.json": paths.preflight,
        "reservation-record.json": paths.record,
        "created.json": paths.created,
        "observed.json": paths.observed,
        "azure-executions.json": paths.azure_executions,
    }
    require(approval == scope(env, directory, files), "FOLIO_WRITER_REFRESH_EVIDENCE_CHANGED")
    executions, _ = handoff.read_document(paths.azure_executions)
    require(executions == {"writer": paths.writer_execution, "reader": paths.reader_execution},
            "FOLIO_WRITER_REFRESH_EXECUTIONS_MISMATCH")
    observed, _ = handoff.read_document(paths.observed)
    earliest = max(approval_time(phase["notBefore"]), approval_time(observed["observedAt"]))
    require_writer_hold(phase, phase, release, migration, writer, record["deploymentId"], earliest, now, fresh=True)
    return writer, earliest
