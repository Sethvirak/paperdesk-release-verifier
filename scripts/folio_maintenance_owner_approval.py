"""Review an owner-signed Folio phase without requesting provider authority."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import folio_maintenance_handoff as handoff
from folio_maintenance_publish import phase_approval, require_window
from folio_maintenance_publisher import review_source
from folio_single_onedeploy import CALLER_ID
from verify_folio_pilot_azure import OWNER_ID, Refusal, require


TRUST = Path(__file__).resolve().parents[1] / ".github" / "folio-maintenance-owner-trust.json"
PRINCIPAL = "folio-production-owner"
NAMESPACE = "folio-maintenance-owner-v1"
PHASES = {"upload", "activation"}


def read_small_file(path):
    require(path.is_file() and not path.is_symlink(), "OWNER_APPROVAL_INPUT_NOT_REGULAR")
    with path.open("rb") as stream:
        raw = stream.read(handoff.RECEIPT_LIMIT + 1)
    require(0 < len(raw) <= handoff.RECEIPT_LIMIT, "OWNER_APPROVAL_INPUT_SIZE_INVALID")
    return raw


def verify_signature(record, signature, phase):
    trust, _ = handoff.read_document(TRUST)
    handoff.exact_document(trust, {"schemaVersion", "publicKey"}, "INVALID_FOLIO_OWNER_TRUST")
    key = trust["publicKey"]
    require(key is not None, "FOLIO_OWNER_SIGNER_NOT_ENROLLED")
    require(isinstance(key, str) and re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", key),
            "INVALID_FOLIO_OWNER_KEY")

    namespace = f"{NAMESPACE}-{phase}"
    with tempfile.TemporaryDirectory(prefix="folio-owner-approval-") as directory:
        allowed = Path(directory) / "allowed_signers"
        signed = Path(directory) / "record.sig"
        allowed.write_bytes(f'{PRINCIPAL} namespaces="{namespace}" {key}\n'.encode("ascii"))
        signed.write_bytes(signature)
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", PRINCIPAL, "-n", namespace, "-s", str(signed)],
            input=record, capture_output=True, timeout=10, check=False,
        )
    require(result.returncode == 0, "FOLIO_OWNER_SIGNATURE_INVALID")


def verify_owner_phase(phase, directory, env):
    review_source(env, mode="review-owner-phase")
    require(phase in PHASES, "INVALID_FOLIO_OWNER_PHASE")
    require(directory.is_dir() and not directory.is_symlink(), "INVALID_FOLIO_OWNER_EVIDENCE_DIRECTORY")
    release_plan, _ = handoff.read_document(directory / "handoff.json")
    plan, _ = handoff.read_document(directory / "phase.json")
    record = read_small_file(directory / "owner-approval.json")
    approval = handoff.strict_json(record)

    require(isinstance(approval, dict), "INVALID_FOLIO_OWNER_APPROVAL_RECORD")
    digest = phase_approval(phase, plan, release_plan, {
        "schemaVersion": 1, "upload": None, "activation": None,
        phase: approval.get("phasePlanSha256"),
    })
    release = release_plan["releasePlan"]
    require(release["candidateSha"] == env["GITHUB_SHA"], "FOLIO_OWNER_CANDIDATE_DIFFERS_FROM_CALLER")
    expected = {
        "schemaVersion": 1,
        "mode": "solo-owner",
        "phase": phase,
        "repositoryId": CALLER_ID,
        "repositoryOwnerId": OWNER_ID,
        "runId": env["GITHUB_RUN_ID"],
        "workflowSha": env["CONTROL_WORKFLOW_SHA"],
        "handoffPlanSha256": plan["handoffPlanSha256"],
        "phasePlanSha256": digest,
        "notBefore": plan["notBefore"],
        "expiresAt": plan["expiresAt"],
    }
    handoff.exact_document(approval, set(expected), "INVALID_FOLIO_OWNER_APPROVAL_RECORD")
    require(approval == expected, "FOLIO_OWNER_APPROVAL_SCOPE_MISMATCH")
    require_window(plan, handoff.utc_now())
    verify_signature(record, read_small_file(directory / "owner-approval.json.sig"), phase)
    require_window(plan, handoff.utc_now())
    return {
        "status": "FOLIO_OWNER_PHASE_SIGNATURE_VERIFIED",
        "phase": phase,
        "ownerApprovalSha256": hashlib.sha256(record).hexdigest(),
        "phasePlanSha256": digest,
        "publishAuthorized": False,
    }


def main():
    try:
        require(len(sys.argv) == 2, "EXPECTED_FOLIO_OWNER_EVIDENCE_DIRECTORY")
        print(json.dumps(verify_owner_phase(os.environ.get("FOLIO_OWNER_PHASE", ""), Path(sys.argv[1]), os.environ),
                         sort_keys=True))
    except (Refusal, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        detail = error if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio owner approval review stopped: {detail}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
