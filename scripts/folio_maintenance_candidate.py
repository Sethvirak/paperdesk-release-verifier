"""Bind a maintenance review to a previously verified GitHub build."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from folio_maintenance_handoff import read_document, strict_json
from folio_maintenance_publisher import ARCHIVED_OWNER_MODE, EVIDENCE_INTAKE_MODE, review_source
from folio_single_onedeploy import CALLER_ID, CALLER_REPO, DIGEST, convert_runtime
from verify_folio_pilot_azure import OWNER_ID, Refusal, SHA, require


MODE = "review-candidate"
BUILD_WORKFLOW = ".github/workflows/main_master-data-structure-sea-9c4e0d0d.yml"
CANDIDATE_VERIFIER = (
    "Sethvirak/paperdesk-release-verifier/.github/workflows/verify-candidate.yml@"
    "a92b0f46346a84b7c530e6fc740d7bbdaf94765b"
)
VERIFICATION_JOB = "Verify candidate through immutable external trust root / Verify hostile candidate from an exact caller commit"
RUN_ID = re.compile(r"[1-9][0-9]{0,19}")


def review_inputs(env):
    mode = env.get("FOLIO_MAINTENANCE_MODE")
    require(mode in {MODE, ARCHIVED_OWNER_MODE, EVIDENCE_INTAKE_MODE}, "INVALID_FOLIO_CANDIDATE_REVIEW_MODE")
    review_source(env, mode=mode)
    candidate = env.get("FOLIO_CANDIDATE_SHA", "")
    run_id = env.get("FOLIO_CANDIDATE_SOURCE_RUN_ID", "")
    require(SHA.fullmatch(candidate) and RUN_ID.fullmatch(run_id), "INVALID_FOLIO_CANDIDATE_COORDINATES")
    require(all(DIGEST.fullmatch(env.get(name, "")) for name in
                ("FOLIO_REVIEWED_ARCHIVE_SHA256", "FOLIO_REVIEWED_ZIP_SHA256")),
            "INVALID_FOLIO_REVIEWED_PACKAGE_DIGEST")
    return candidate, run_id


def github_json(path, *, pages=False):
    command = ["gh", "api"]
    if pages:
        command.extend(["--paginate", "--slurp"])
    result = subprocess.run(command + [path], check=True, capture_output=True, timeout=45)
    return strict_json(result.stdout)


def review_candidate_source(env, github=github_json):
    candidate, run_id = review_inputs(env)
    repo = f"repos/{CALLER_REPO}"
    compare = github(f"{repo}/compare/{candidate}...{env['GITHUB_SHA']}?per_page=1")
    require(compare["status"] in {"ahead", "identical"}
            and compare["base_commit"]["sha"] == compare["merge_base_commit"]["sha"] == candidate,
            "FOLIO_CANDIDATE_NOT_IN_PROTECTED_CALLER_HISTORY")
    run = github(f"{repo}/actions/runs/{run_id}")
    require(str(run["id"]) == run_id and run["head_sha"] == candidate and run["run_attempt"] == 1
            and run["status"] == "completed" and run["conclusion"] == "success" and run["event"] == "push"
            and run["head_branch"] == "main" and run["path"] == BUILD_WORKFLOW
            and str(run["repository"]["id"]) == str(run["head_repository"]["id"]) == CALLER_ID
            and str(run["head_repository"]["owner"]["id"]) == OWNER_ID
            and any(item["path"] == CANDIDATE_VERIFIER and item["sha"] == CANDIDATE_VERIFIER.split("@")[1]
                    for item in run["referenced_workflows"]), "FOLIO_VERIFIED_SOURCE_RUN_REQUIRED")
    jobs = github(f"{repo}/actions/runs/{run_id}/attempts/1/jobs?per_page=100", pages=True)
    require(any(job["name"] == VERIFICATION_JOB and job["conclusion"] == "success"
                for page in jobs for job in page["jobs"]), "FOLIO_INDEPENDENT_VERIFICATION_JOB_REQUIRED")
    pages = github(f"{repo}/actions/runs/{run_id}/artifacts?per_page=100", pages=True)
    artifacts = [item for page in pages for item in page["artifacts"]]
    selected = {}
    for role, prefix in (("runtime", "paperdesk-azure-runtime-verified"),
                         ("receipt", "paperdesk-candidate-verification-receipt")):
        matches = [artifact for artifact in artifacts if artifact["name"] == f"{prefix}-{candidate}"]
        require(len(matches) == 1 and matches[0]["expired"] is False, "FOLIO_VERIFIED_ARTIFACT_UNAVAILABLE")
        artifact = matches[0]
        source = artifact["workflow_run"]
        require(str(source["id"]) == run_id and source["head_sha"] == candidate and source["head_branch"] == "main"
                and str(source["repository_id"]) == str(source["head_repository_id"]) == CALLER_ID
                and RUN_ID.fullmatch(str(artifact["id"])) is not None, "FOLIO_ARTIFACT_SOURCE_MISMATCH")
        selected[role] = str(artifact["id"])
    require(selected["runtime"] != selected["receipt"], "FOLIO_ARTIFACT_IDS_MUST_BE_DISTINCT")
    return selected


def review_candidate_package(directory, output, env):
    candidate, run_id = review_inputs(env)
    archive_digest = env["FOLIO_REVIEWED_ARCHIVE_SHA256"]
    receipt, receipt_digest = read_document(
        directory / "receipt" / f"paperdesk-candidate-verification-receipt-{candidate}.json")
    expected = {
        "schemaVersion": 1,
        "status": "candidate-verified",
        "candidateSha": candidate,
        "sourceRunId": run_id,
        "sourceRunAttempt": "1",
        "verifiedArtifactName": f"paperdesk-azure-runtime-verified-{candidate}",
        "verifierRunId": run_id,
        "verifierRunAttempt": "1",
        "verifierWorkflow": CANDIDATE_VERIFIER,
        "verifierJob": "verify_candidate",
        "archiveSha256": archive_digest,
    }
    require(isinstance(receipt, dict) and type(receipt.get("schemaVersion")) is int
            and all(receipt.get(field) == value for field, value in expected.items()),
            "FOLIO_CANDIDATE_VERIFICATION_RECEIPT_MISMATCH")
    prepared_digest = convert_runtime(
        directory / "runtime" / f"paperdesk-azure-runtime-{candidate}.tar.gz", output, candidate, archive_digest)
    require(prepared_digest == env["FOLIO_REVIEWED_ZIP_SHA256"], "FOLIO_REVIEWED_ZIP_DIGEST_MISMATCH")
    return {
        "schemaVersion": 1,
        "status": "FOLIO_CANDIDATE_PACKAGE_REVIEWED",
        "candidateSha": candidate,
        "callerSha": env["GITHUB_SHA"],
        "workflowSha": env["CONTROL_WORKFLOW_SHA"],
        "reviewRunId": env["GITHUB_RUN_ID"],
        "sourceRunId": run_id,
        "sourceRunAttempt": "1",
        "verificationReceiptSha256": receipt_digest,
        "archiveSha256": archive_digest,
        "preparedZipSha256": prepared_digest,
        "publishAuthorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("source")
    package = commands.add_parser("package")
    package.add_argument("directory", type=Path)
    package.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "source":
            artifacts = review_candidate_source(os.environ)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                for kind, artifact_id in artifacts.items():
                    output.write(f"{kind}_id={artifact_id}\n")
        else:
            print(json.dumps(review_candidate_package(args.directory, args.output, os.environ), sort_keys=True))
    except (OSError, Refusal, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio candidate review refused: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
