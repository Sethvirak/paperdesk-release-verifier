"""Review the held Folio maintenance publisher. No provider requests run here."""

import json
import os
import re
import sys
from pathlib import Path

from folio_maintenance_handoff import APPROVAL as HANDOFF_APPROVAL
from folio_maintenance_handoff import read_document, require_bound_package
from folio_maintenance_publish import APPROVAL as PHASE_APPROVAL
from folio_single_onedeploy import CALLER_ID, CALLER_REPO, RELEASE_APPROVAL
from verify_folio_pilot_azure import APP, GROUP, OWNER_ID, SHA, Refusal, require

CALLER_WORKFLOW = f"{CALLER_REPO}/.github/workflows/folio-maintenance-upload.yml@refs/heads/main"
WORKFLOW = "Sethvirak/paperdesk-release-verifier/.github/workflows/folio-maintenance-publisher.yml"
ARCHIVED_OWNER_MODE = "review-archived-owner-phase"
EVIDENCE_INTAKE_MODE = "submit-owner-evidence"
WRITER_REFRESH_MODE = "submit-writer-refresh"
CLOSED_RECORDS = {
    HANDOFF_APPROVAL: {"schemaVersion": 1, "approval": None},
    PHASE_APPROVAL: {"schemaVersion": 1, "upload": None, "activation": None},
    RELEASE_APPROVAL: {"schemaVersion": 1, "approval": None},
}

def review_source(env, mode="review"):
    require(mode in {"review", "review-owner-phase", "review-candidate", ARCHIVED_OWNER_MODE, EVIDENCE_INTAKE_MODE,
                     WRITER_REFRESH_MODE},
            "INVALID_MAINTENANCE_REVIEW_MODE")
    expected_context = {
        "GITHUB_REPOSITORY": CALLER_REPO,
        "GITHUB_REPOSITORY_ID": CALLER_ID,
        "GITHUB_REPOSITORY_OWNER_ID": OWNER_ID,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": CALLER_WORKFLOW,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_RUN_ATTEMPT": "1",
        "FOLIO_MAINTENANCE_MODE": mode,
    }
    require(all(env.get(key) == value for key, value in expected_context.items()),
            "MAINTENANCE_PUBLISHER_INVALID_REVIEW_CONTEXT")
    sha = env.get("CONTROL_WORKFLOW_SHA", "")
    require(SHA.fullmatch(sha) and env.get("CONTROL_WORKFLOW_REF") == f"{WORKFLOW}@{sha}",
            "MAINTENANCE_PUBLISHER_IMMUTABLE_WORKFLOW_REQUIRED")
    require(SHA.fullmatch(env.get("GITHUB_SHA", ""))
            and re.fullmatch(r"[1-9][0-9]*", env.get("GITHUB_RUN_ID", "")),
            "MAINTENANCE_PUBLISHER_INVALID_RUN_COORDINATES")
    for path, expected in CLOSED_RECORDS.items():
        record, _ = read_document(path)
        require(record == expected and type(record["schemaVersion"]) is int,
                "MAINTENANCE_PUBLISHER_EXPECTS_CLOSED_APPROVALS")
    return {
        "status": "FOLIO_MAINTENANCE_PUBLISHER_REVIEW_ONLY",
        "workflowSha": sha,
        "runId": env["GITHUB_RUN_ID"],
        "publisherEnabled": False,
    }

def maintenance_zip_args(package, expected_sha256):
    """Build the maintenance transfer arguments without executing the upload."""
    require(isinstance(expected_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", expected_sha256),
            "MAINTENANCE_PUBLISHER_EXPECTS_VERIFIED_ZIP_SHA")
    require(package.suffix == ".zip", "MAINTENANCE_PUBLISHER_EXPECTS_ZIP")
    require_bound_package(package, expected_sha256)
    return [
        "az", "webapp", "deploy", "--resource-group", GROUP, "--name", APP,
        "--src-path", str(package.resolve()), "--type", "zip", "--clean", "false",
        "--restart", "false", "--track-status", "true", "--enable-kudu-warmup", "false",
        "--timeout", "1200000", "--only-show-errors", "--output", "none",
    ]

if __name__ == "__main__":
    try:
        if len(sys.argv) != 1:
            raise Refusal("MAINTENANCE_PUBLISHER_REVIEW_EXPECTS_NO_ARGUMENTS")
        print(json.dumps(review_source(os.environ, os.environ.get("FOLIO_MAINTENANCE_MODE")), sort_keys=True))
    except (OSError, ValueError, Refusal) as error:
        print(f"Maintenance publisher review refused: {error}", file=sys.stderr)
        sys.exit(1)
