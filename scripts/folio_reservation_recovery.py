"""Admit exactly one reviewed recovery slot for a terminal, unuploaded reservation."""

import base64
import hashlib
import json
import re

from folio_single_onedeploy import CALLER_ID, CALLER_REPO
from verify_folio_pilot_azure import OWNER_ID, require


# Commitments to the private caller's independently reviewed original reservation.
# No provider identifiers or private run metadata are published in this repository.
RETIRED_SLOT_SHA256 = "181a14e58210a266988d80db160db988a0b482ed505bfce1fc868f1be76d13e0"
ORIGINAL_SLOT_SHA256 = "585d73244f3dc1310f243213936e4d2ce9cb3b4251132a984c9681e928ee2732"
RECOVERY_SCOPE_SHA256 = "70f1b81d3da4e2c15494bac49d76e5a15fbc05e00f2cc8c22b56913453b41922"
RECOVERY_PROOF_SHA256 = "38bbd77b4fc7d7810305cb2a49634b345d0acc43ba9411d4aa0b34efa7ab28a9"
PROOF_PATH = ".github/folio-reservation-recovery.json"
CALLER_PATH = ".github/workflows/folio-maintenance-upload.yml"
PREFIX = "folio-maintenance/used-slots/v1/"
DOMAIN = "folio-terminal-reservation-recovery-v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def prior_path(original):
    return f"{PREFIX}{digest(canonical([DOMAIN, original]))}.json"


def selected_path(original, candidate, package, rollback):
    """The recovery path is invariant across all attempts for the exact consumed slot."""
    slot = digest(original.encode("ascii"))
    require(slot != RETIRED_SLOT_SHA256, "FOLIO_RESERVATION_RETIRED")
    if slot != ORIGINAL_SLOT_SHA256:
        return original
    require(digest(canonical([original, candidate, package, rollback])) == RECOVERY_SCOPE_SHA256,
            "FOLIO_RESERVATION_RECOVERY_SCOPE_MISMATCH")
    return prior_path(prior_path(original))


def verify_terminal(original, candidate, package, rollback, env, github=None):
    path = selected_path(original, candidate, package, rollback)
    if path == original:
        return path
    if github is None:
        from folio_maintenance_candidate import github_json
        github = github_json
    from folio_maintenance_handoff import strict_json

    repo = f"repos/{CALLER_REPO}"
    require(env.get("GITHUB_RUN_ATTEMPT") == "1" and re.fullmatch(r"[a-f0-9]{40}", env.get("GITHUB_SHA", "")),
            "FOLIO_RESERVATION_RECOVERY_REQUIRES_FIRST_REVIEWED_ATTEMPT")
    source = github(f"{repo}/contents/{PROOF_PATH}?ref={env['GITHUB_SHA']}")
    require(source.get("type") == "file" and source.get("path") == PROOF_PATH
            and source.get("encoding") == "base64" and 0 < source.get("size", 0) <= 8192,
            "FOLIO_RESERVATION_RECOVERY_PROOF_MISSING")
    raw = base64.b64decode(source["content"].replace("\n", ""), validate=True)
    require(digest(raw) == RECOVERY_PROOF_SHA256, "FOLIO_RESERVATION_RECOVERY_PROOF_CHANGED")
    chain = strict_json(raw)
    require(set(chain) == {"schemaVersion", "initial", "recovery"} and chain["schemaVersion"] == 2,
            "INVALID_FOLIO_RESERVATION_RECOVERY_CHAIN")
    require(chain["initial"]["originalReservation"]["runId"] != chain["recovery"]["originalReservation"]["runId"],
            "FOLIO_RESERVATION_RECOVERY_DUPLICATE_RUN")
    for position, slot in (("initial", original), ("recovery", prior_path(original))):
        check_prior(chain[position], slot, candidate, package, rollback, env, github, repo, position)
    return path


def check_prior(proof, original, candidate, package, rollback, env, github, repo, position):
    require(set(proof) == {"schemaVersion", "originalCallerSha", "originalReservation"}
            and proof["schemaVersion"] == 1, "INVALID_FOLIO_RESERVATION_RECOVERY_PROOF")
    record = proof["originalReservation"]
    prior = record["runId"]
    control = record["workflowSha"]
    require(record["path"] == original and record["candidateSha"] == candidate
            and record["candidateZipSha256"] == package and record["rollbackZipSha256"] == rollback
            and record["operation"] == "maintenance-upload"
            and prior != env.get("GITHUB_RUN_ID") and re.fullmatch(r"[1-9][0-9]{0,19}", prior)
            and re.fullmatch(r"[a-f0-9]{40}", control), "FOLIO_RESERVATION_RECOVERY_ORIGINAL_MISMATCH")
    run = github(f"{repo}/actions/runs/{prior}")
    expected_workflows = {
        f"Sethvirak/paperdesk-release-verifier/.github/workflows/{name}.yml@{control}"
        for name in ("folio-maintenance-publisher", "folio-maintenance-transfer")
    }
    require(str(run["id"]) == prior and run["run_attempt"] == 1 and run["status"] == "completed"
            and run["conclusion"] == "failure" and run["event"] == "workflow_dispatch"
            and run["head_branch"] == "main" and run["head_sha"] == proof["originalCallerSha"]
            and run["path"] == CALLER_PATH and run["repository"]["private"] is True
            and str(run["repository"]["id"]) == str(run["head_repository"]["id"]) == CALLER_ID
            and str(run["head_repository"]["owner"]["id"]) == OWNER_ID
            and {item["path"] for item in run["referenced_workflows"] if item["sha"] == control} == expected_workflows
            and len(run["referenced_workflows"]) == len(expected_workflows),
            "FOLIO_RESERVATION_RECOVERY_PRIOR_RUN_NOT_TERMINAL")
    pages = github(f"{repo}/actions/runs/{prior}/attempts/1/jobs?per_page=100", pages=True)
    jobs = [job for page in pages for job in page["jobs"]]
    for name, conclusion in (("transfer / review / review", "success"), ("transfer / preflight", "success"),
                             ("transfer / publish", "failure")):
        matching = [job for job in jobs if job["name"] == name]
        require(len(matching) == 1 and matching[0]["status"] == "completed"
                and matching[0]["conclusion"] == conclusion, "FOLIO_RESERVATION_RECOVERY_JOB_MISMATCH")
    publish = next(job for job in jobs if job["name"] == "transfer / publish")
    expected_steps = {
        "Wait for the separate signed reservation evidence submission": "failure",
        "Download reservation evidence from the verified producer": "skipped",
        "Bind the reservation to this run and the reviewed owner evidence": "skipped",
        "Sign in as the separately scoped Azure observer": "skipped",
        "Verify Azure reservation before requesting a fresh writer receipt": "skipped",
        "Wait for fresh signed writer evidence after the verified reservation": "skipped",
        "Download the verified fresh writer submission": "skipped",
        "Verify fresh evidence and submit one maintenance transfer": "skipped",
    }
    if position == "recovery":
        expected_steps.update({
            "Wait for the separate signed reservation evidence submission": "success",
            "Download reservation evidence from the verified producer": "success",
            "Bind the reservation to this run and the reviewed owner evidence": "success",
            "Sign in as the separately scoped Azure observer": "success",
            "Verify Azure reservation before requesting a fresh writer receipt": "failure",
        })
    for name, conclusion in expected_steps.items():
        matching = [step for step in publish["steps"] if step["name"] == name]
        require(len(matching) == 1 and matching[0]["status"] == "completed"
                and matching[0]["conclusion"] == conclusion, "FOLIO_RESERVATION_RECOVERY_UPLOAD_NOT_EXCLUDED")
