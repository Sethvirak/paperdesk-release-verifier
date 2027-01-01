"""Pass signed proof inputs from a one-shot job to the existing verifier."""

import argparse
import base64
import binascii
import json
import os
import subprocess
import sys

from provider import folio_reservation_proof as proof
from scripts import private_release_mailbox as mailbox


def read_input(env, name, limit):
    value = env.get(name, "")
    proof.require(0 < len(value) <= 4 * ((limit + 2) // 3), "INVALID_FOLIO_JOB_INPUT_SIZE")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise proof.Refusal("INVALID_FOLIO_JOB_INPUT_ENCODING") from None
    proof.require(0 < len(decoded) <= limit, "INVALID_FOLIO_JOB_INPUT_SIZE")
    return decoded


def run_job(mode, env):
    limit = proof.handoff.RECEIPT_LIMIT
    if mode == "production-reserve":
        from provider import folio_production_reservation

        return folio_production_reservation.reserve(
            read_input(env, "FOLIO_WRITER_APPROVAL_B64", limit),
            read_input(env, "FOLIO_WRITER_SIGNATURE_B64", limit),
            read_input(env, "FOLIO_RESERVATION_RECORD_B64", limit),
            read_input(env, "FOLIO_RESERVATION_PREFLIGHT_B64", limit),
            env,
        )
    if mode == "production-inspect":
        from provider import folio_production_reservation

        return folio_production_reservation.inspect_recovery(
            read_input(env, "FOLIO_READER_APPROVAL_B64", limit),
            read_input(env, "FOLIO_READER_SIGNATURE_B64", limit),
            read_input(env, "FOLIO_RESERVATION_RECORD_B64", limit),
            env,
        )
    if mode == "production-readback":
        from provider import folio_production_reservation

        return folio_production_reservation.readback(
            read_input(env, "FOLIO_READER_APPROVAL_B64", limit),
            read_input(env, "FOLIO_READER_SIGNATURE_B64", limit),
            read_input(env, "FOLIO_RESERVATION_RECORD_B64", limit),
            proof.handoff.strict_json(read_input(env, "FOLIO_RESERVATION_CREATE_B64", limit)),
            env,
        )
    approval = read_input(env, "FOLIO_PROOF_APPROVAL_B64", limit)
    signature = read_input(env, "FOLIO_PROOF_SIGNATURE_B64", limit)
    receipt = None
    if mode == "readback":
        receipt = proof.handoff.strict_json(read_input(env, "FOLIO_PROOF_WRITER_RECEIPT_B64", limit))
    return proof.run(mode, approval, signature, receipt, env=env,
                     report_write_attempts=proof.write_attempts_to_stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("reserve", "readback", "production-reserve", "production-readback", "production-inspect"))
    args = parser.parse_args()
    try:
        result = run_job(args.mode, os.environ)
    except (proof.Refusal, mailbox.MailboxError, OSError, ValueError, KeyError, TypeError,
            subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, proof.Refusal) else type(error).__name__
        print(json.dumps({"event": "reservation-proof-refused", "reason": reason}), file=sys.stderr)
        return 1
    print(json.dumps({"event": args.mode, "receipt": result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
