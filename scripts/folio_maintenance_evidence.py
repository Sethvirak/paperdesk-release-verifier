"""Stage an owner-signed Folio evidence bundle for another protected first-attempt run."""

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import folio_maintenance_handoff as handoff
from folio_maintenance_candidate import github_json, RUN_ID
from folio_maintenance_owner_approval import verify_owner_phase
from folio_maintenance_publisher import ARCHIVED_OWNER_MODE, EVIDENCE_INTAKE_MODE, WRITER_REFRESH_MODE, WORKFLOW, review_source
from folio_maintenance_writer_refresh import FILES as REFRESH_FILES, verify_submission
from folio_single_onedeploy import CALLER_ID, CALLER_REPO
from verify_folio_pilot_azure import OWNER_ID, Refusal, require


CALLER_PATH = ".github/workflows/folio-maintenance-upload.yml"
FILE_NAMES = {
    "handoff.json", "phase.json", "owner-approval.json", "owner-approval.json.sig",
    "baseline.json", "migration.json", "rollback.json", "writer.json",
}
TRANSFER_FILES = {"reservation-record.json", "created.json", "observed.json", "azure-executions.json"}
ARTIFACT_PREFIX = {"owner": "folio-owner-evidence", "reservation": "folio-reservation-evidence",
                   "refresh": "folio-writer-refresh-evidence"}
MAX_BUNDLE = 60000
WAIT_SECONDS = 480
RESERVATION_WAIT_SECONDS = 660


def paired_run(env, run_id, github):
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id) and run_id != env["GITHUB_RUN_ID"],
            "INVALID_FOLIO_EVIDENCE_TARGET_RUN")
    run = github(f"repos/{CALLER_REPO}/actions/runs/{run_id}")
    control = env["CONTROL_WORKFLOW_SHA"]
    require(str(run["id"]) == run_id and run["head_sha"] == env["GITHUB_SHA"]
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["path"] == CALLER_PATH and run["run_attempt"] == 1
            and str(run["repository"]["id"]) == str(run["head_repository"]["id"]) == CALLER_ID
            and str(run["head_repository"]["owner"]["id"]) == OWNER_ID
            and any(item["path"] == f"{WORKFLOW}@{control}" and item["sha"] == control
                    for item in run["referenced_workflows"]), "UNEXPECTED_FOLIO_EVIDENCE_TARGET_RUN")
    require(run["repository"]["private"] is True, "FOLIO_EVIDENCE_REQUIRES_PRIVATE_REPOSITORY")
    return run


def target_context(env, run_id, github=github_json, *, mode=EVIDENCE_INTAKE_MODE):
    review_source(env, mode)
    run = paired_run(env, run_id, github)
    require(run["status"] in {"queued", "in_progress", "waiting"}, "FOLIO_EVIDENCE_TARGET_NOT_WAITING")
    return {**env, "FOLIO_MAINTENANCE_MODE": ARCHIVED_OWNER_MODE, "GITHUB_RUN_ID": run_id}


def unpack(encoded, *, refresh=False):
    require(isinstance(encoded, str) and 0 < len(encoded) <= MAX_BUNDLE, "INVALID_FOLIO_EVIDENCE_SIZE")
    files = handoff.strict_json(base64.b64decode(encoded, validate=True))
    expected = (REFRESH_FILES,) if refresh else (FILE_NAMES, FILE_NAMES | TRANSFER_FILES)
    require(isinstance(files, dict) and set(files) in expected,
            "INVALID_FOLIO_EVIDENCE_FILES")
    result = {}
    for name, contents in files.items():
        require(isinstance(contents, str), "INVALID_FOLIO_EVIDENCE_ENCODING")
        raw = base64.b64decode(contents, validate=True)
        require(0 < len(raw) <= handoff.RECEIPT_LIMIT, "INVALID_FOLIO_EVIDENCE_FILE_SIZE")
        result[name] = raw
    return result


def stage(env, directory, candidate_directory, github=github_json, *, refresh=False):
    event_file = Path(env["GITHUB_EVENT_PATH"])
    with event_file.open("rb") as source:
        data = source.read(262145)
    require(len(data) <= 262144, "INVALID_FOLIO_EVIDENCE_EVENT_SIZE")
    inputs = handoff.strict_json(data)["inputs"]
    target = inputs["owner_evidence_target_run"]
    context = target_context(env, target, github, mode=WRITER_REFRESH_MODE if refresh else EVIDENCE_INTAKE_MODE)
    files = unpack(inputs["owner_evidence_bundle"], refresh=refresh)
    directory.mkdir()
    for name, raw in files.items():
        (directory / name).write_bytes(raw)
    if refresh:
        verify_submission(directory, context, handoff.utc_now())
        return f"{ARTIFACT_PREFIX['refresh']}-{target}"
    verify_owner_phase("upload", directory, context, candidate_directory)
    release, _ = handoff.read_document(directory / "handoff.json")
    phase, _ = handoff.read_document(directory / "phase.json")
    for name in ("baseline", "migration", "rollback"):
        handoff.read_bound_receipt(directory / f"{name}.json", release[f"{name}ReceiptSha256"])
    handoff.read_bound_receipt(directory / "writer.json", phase["writerReceiptSha256"])
    kind = "reservation" if TRANSFER_FILES <= files.keys() else "owner"
    return f"{ARTIFACT_PREFIX[kind]}-{target}"


def find_submission(env, github, *, kind="owner"):
    name = f"{ARTIFACT_PREFIX[kind]}-{env['GITHUB_RUN_ID']}"
    pages = github(f"repos/{CALLER_REPO}/actions/artifacts?name={name}&per_page=100", pages=True)
    candidates = [artifact for page in pages for artifact in page["artifacts"]
                  if artifact["name"] == name and artifact["expired"] is False]
    require(len(candidates) <= 1, "AMBIGUOUS_FOLIO_OWNER_EVIDENCE")
    if not candidates:
        return None
    artifact = candidates[0]
    artifact_id = str(artifact["id"])
    producer_id = str(artifact["workflow_run"]["id"])
    require(RUN_ID.fullmatch(artifact_id), "INVALID_FOLIO_EVIDENCE_ARTIFACT_ID")
    producer = paired_run(env, producer_id, github)
    if producer["status"] != "completed":
        return None
    require(producer["conclusion"] == "success", "FOLIO_OWNER_EVIDENCE_PRODUCER_FAILED")
    return producer_id, artifact_id


def wait_for_submission(env, github=github_json, *, kind="owner", clock=time.monotonic, pause=time.sleep):
    review_source(env, ARCHIVED_OWNER_MODE)
    deadline = clock() + (RESERVATION_WAIT_SECONDS if kind == "reservation" else WAIT_SECONDS)
    while clock() < deadline:
        result = find_submission(env, github, kind=kind)
        if result is not None:
            return result
        pause(10)
    raise Refusal("FOLIO_OWNER_EVIDENCE_WAIT_EXPIRED")


def main():
    try:
        if sys.argv[1:] in (["await"], ["await-reservation"], ["await-writer-refresh"]):
            kind = {"await": "owner", "await-reservation": "reservation", "await-writer-refresh": "refresh"}[sys.argv[1]]
            producer, artifact = wait_for_submission(os.environ, kind=kind)
            values = {"producer_run_id": producer, "artifact_id": artifact}
        elif len(sys.argv) == 3 and sys.argv[1] == "stage-writer-refresh":
            artifact = stage(os.environ, Path(sys.argv[2]), None, refresh=True)
            values = {"artifact_name": artifact}
        else:
            require(len(sys.argv) == 3, "EXPECTED_FOLIO_EVIDENCE_DIRECTORIES")
            artifact = stage(os.environ, Path(sys.argv[1]), Path(sys.argv[2]))
            values = {"artifact_name": artifact}
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            for name, value in values.items():
                output.write(f"{name}={value}\n")
    except (Refusal, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, Refusal) else type(error).__name__
        print(json.dumps({"status": "FOLIO_EVIDENCE_INTAKE_REFUSED", "reason": detail}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
