"""Prepare and publish an independently verified Folio runtime."""

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.error import URLError

from verify_folio_pilot_azure import (
    APP, AUDIENCE, DEFAULT_HOST, GROUP, GUID, ISSUER, OWNER_ID, PUBLIC_HOST, PILOT_SUBSCRIPTION_SHA256,
    SHA, Refusal, az_json, azure_coordinates, get, preflight, require,
)

CALLER_REPO = "Sethvirak/MasterDataStructure"
CALLER_ID = "1287744543"
CALLER = f"{CALLER_REPO}/.github/workflows/folio-single-onedeploy-review.yml@refs/heads/main"
VERIFIER = "Sethvirak/paperdesk-release-verifier/.github/workflows/folio-single-onedeploy.yml"
ENVIRONMENT = "paperdesk-folio-single-onedeploy"
MARKER = "server/paperdesk-release-sha.txt"
MAX_PACKAGE = 2_000_000_000
RELEASE_APPROVAL = Path(__file__).resolve().parents[1] / ".github" / "folio-one-deploy-approval.json"
PLAN_SCOPE = {
    "schemaVersion": 1,
    "repositoryId": CALLER_ID,
    "repositoryOwnerId": OWNER_ID,
    "resourceGroup": GROUP,
    "appService": APP,
    "subscriptionSha256": PILOT_SUBSCRIPTION_SHA256,
}
PLAN_ENV = {
    "operation": "OPERATION",
    "candidateSha": "CANDIDATE_SHA",
    "sourceRunId": "SOURCE_RUN",
    "sourceRunAttempt": "SOURCE_ATTEMPT",
    "archiveSha256": "ARCHIVE_SHA256",
    "expectedLiveSha": "EXPECTED_LIVE_SHA",
    "expectedDeploymentId": "EXPECTED_DEPLOYMENT_ID",
}
DIGEST = re.compile(r"[0-9a-f]{64}")
POSITIVE_INTEGER = re.compile(r"[1-9][0-9]*")
UTC_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def read_approval_json(path):
    def distinct_keys(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "DUPLICATE_APPROVAL_FIELD")
        return result

    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8192, "INVALID_APPROVAL_FILE")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=distinct_keys)


def approval_time(value):
    require(isinstance(value, str) and UTC_DATE.fullmatch(value) is not None, "INVALID_APPROVAL_TIME")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def approval_digest(plan):
    require(isinstance(plan, dict) and set(plan) == set(PLAN_SCOPE) | set(PLAN_ENV) |
            {"notBefore", "expiresAt", "schemaCompatible"}, "INVALID_RELEASE_PLAN_FIELDS")
    require(type(plan["schemaVersion"]) is int and all(plan[key] == value for key, value in PLAN_SCOPE.items()),
            "INVALID_RELEASE_PLAN_SCOPE")
    require(plan["schemaCompatible"] is True and plan["operation"] in ("deploy", "rollback"), "OPERATION_NOT_CONFIRMED")
    require(all(isinstance(plan[key], str) for key in PLAN_ENV), "INVALID_RELEASE_PLAN_INPUTS")
    require(SHA.fullmatch(plan["candidateSha"]) and SHA.fullmatch(plan["expectedLiveSha"])
            and (plan["operation"] == "rollback" or plan["candidateSha"] != plan["expectedLiveSha"])
            and POSITIVE_INTEGER.fullmatch(plan["sourceRunId"]) and POSITIVE_INTEGER.fullmatch(plan["sourceRunAttempt"])
            and DIGEST.fullmatch(plan["archiveSha256"]) and GUID.fullmatch(plan["expectedDeploymentId"]),
            "INVALID_RELEASE_PLAN_INPUTS")
    require(approval_time(plan["notBefore"]) < approval_time(plan["expiresAt"]), "INVALID_APPROVAL_WINDOW")
    encoded = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def require_release_approval(env, record, now):
    require(isinstance(record, dict) and set(record) == {"schemaVersion", "approval"}
            and type(record["schemaVersion"]) is int and record["schemaVersion"] == 1, "INVALID_APPROVAL_RECORD")
    entry = record["approval"]
    require(entry is not None, "RELEASE_APPROVAL_MISSING")
    require(isinstance(entry, dict) and set(entry) == {"planSha256", "notBefore", "expiresAt"}
            and isinstance(entry["planSha256"], str) and DIGEST.fullmatch(entry["planSha256"]) is not None,
            "INVALID_APPROVAL_ENTRY")
    require(env.get("GITHUB_RUN_ATTEMPT") == "1", "RELEASE_RERUN_REFUSED")
    plan = {
        **PLAN_SCOPE,
        **{key: env.get(variable, "") for key, variable in PLAN_ENV.items()},
        "schemaCompatible": env.get("SCHEMA_COMPATIBLE") == "true",
        "notBefore": entry["notBefore"],
        "expiresAt": entry["expiresAt"],
    }
    require(hmac.compare_digest(approval_digest(plan), entry["planSha256"]), "RELEASE_APPROVAL_DIGEST_MISMATCH")
    require(approval_time(entry["notBefore"]) <= now < approval_time(entry["expiresAt"]), "RELEASE_APPROVAL_OUTSIDE_WINDOW")


def verify_release_approval(env):
    require_release_approval(env, read_approval_json(RELEASE_APPROVAL), datetime.now(timezone.utc))


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def convert_runtime(archive, output, expected_sha, expected_archive_digest):
    require(SHA.fullmatch(expected_sha) is not None, "INVALID_CANDIDATE")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_archive_digest) is not None, "INVALID_ARCHIVE_DIGEST")
    require(archive.is_file() and not archive.is_symlink(), "INVALID_ARCHIVE")
    require(sha256(archive) == expected_archive_digest, "ARCHIVE_DIGEST_MISMATCH")
    entries = set()
    files = set()
    total = 0
    with tarfile.open(archive, "r|gz") as source, zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as target:
        for member in source:
            require(member.isdir() or member.isfile(), "UNSUPPORTED_TAR_MEMBER")
            name = PurePosixPath(member.name)
            require(not name.is_absolute() and ".." not in name.parts and "\\" not in member.name
                    and ":" not in member.name and not any(ord(char) < 32 for char in member.name),
                    "UNSAFE_TAR_PATH")
            if not name.parts and member.isdir():
                continue
            require(bool(name.parts) and name.as_posix() not in entries, "DUPLICATE_OR_EMPTY_TAR_PATH")
            entries.add(name.as_posix())
            total += member.size
            require(0 <= total <= 4_000_000_000 and len(entries) <= 200_000, "RUNTIME_TOO_LARGE")
            info = zipfile.ZipInfo(name.as_posix() + ("/" if member.isdir() else ""))
            info.create_system = 3
            info.external_attr = ((stat.S_IFDIR if member.isdir() else stat.S_IFREG) | (member.mode & 0o777)) << 16
            if member.isdir():
                target.writestr(info, b"")
                continue
            files.add(name.as_posix())
            info.compress_type = zipfile.ZIP_DEFLATED
            info.file_size = member.size
            with source.extractfile(member) as data, target.open(info, "w") as sink:
                if name.as_posix() == MARKER:
                    require(member.size <= 128, "INVALID_RUNTIME_MARKER")
                    marker = data.read()
                    require(marker.decode("ascii").strip() == expected_sha, "RUNTIME_MARKER_MISMATCH")
                    sink.write(marker)
                else:
                    shutil.copyfileobj(data, sink)
        require({MARKER, "index.html", "server/production-backend-server.js"} <= files, "MISSING_RUNTIME_FILES")
    require(output.stat().st_size < MAX_PACKAGE, "ZIP_TOO_LARGE")
    return sha256(output)


def expected_claims(env):
    verifier_sha = env.get("CONTROL_WORKFLOW_SHA", "")
    require(SHA.fullmatch(verifier_sha) is not None and SHA.fullmatch(env["GITHUB_SHA"]) is not None, "INVALID_SHA")
    verifier_ref = f"{VERIFIER}@{verifier_sha}"
    require(env["CONTROL_WORKFLOW_REF"] == verifier_ref, "INVALID_VERIFIER_REF")
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        # The caller uses the legacy subject format. GitHub's immutable
        # owner and repository IDs are checked in their separate claims.
        "sub": f"repo:{CALLER_REPO}:environment:{ENVIRONMENT}",
        "repository": CALLER_REPO,
        "repository_id": CALLER_ID,
        "repository_owner_id": OWNER_ID,
        "ref": "refs/heads/main",
        "workflow_ref": CALLER,
        "event_name": "workflow_dispatch",
        "environment": ENVIRONMENT,
        "sha": env["GITHUB_SHA"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "job_workflow_ref": verifier_ref,
        "job_workflow_sha": verifier_sha,
    }


def verify_site(env):
    client, tenant, subscription = azure_coordinates(env)
    account = az_json("account", "show")
    require(account.get("id") == subscription and account.get("tenantId") == tenant
            and account.get("state") == "Enabled"
            and account.get("user") == {"name": client, "type": "servicePrincipal"}, "UNEXPECTED_AZURE_SESSION")
    site_id = f"/subscriptions/{subscription}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    site = az_json("rest", "--method", "get", "--url",
                   f"https://management.azure.com{site_id}?api-version=2024-11-01")
    properties = site["properties"]
    require(site.get("id", "").lower() == site_id.lower()
            and properties.get("defaultHostName") == DEFAULT_HOST
            and PUBLIC_HOST in properties.get("hostNames", []), "UNEXPECTED_AZURE_SITE")
    return site_id


def active_deployment(site_id):
    records = az_json("rest", "--method", "get", "--url",
                      f"https://management.azure.com{site_id}/deployments?api-version=2026-03-15")
    active = [record["name"].rsplit("/", 1)[-1] for record in records["value"]
              if record["properties"].get("active") is True]
    require(len(active) == 1 and GUID.fullmatch(active[0]) is not None, "ACTIVE_DEPLOYMENT_UNKNOWN")
    return active[0]


def live_marker():
    return get(f"https://{DEFAULT_HOST}/api/runtime-release-sha", 128).decode("ascii").strip()


def assert_baseline(operation, expected_sha):
    try:
        release = live_marker()
    except (URLError, TimeoutError):
        require(operation == "rollback", "LIVE_MARKER_UNAVAILABLE")
        return
    require(release == expected_sha, "UNEXPECTED_LIVE_RELEASE")
    if operation == "deploy":
        assert_ready(expected_sha)


def assert_ready(expected_sha):
    for host in (DEFAULT_HOST, PUBLIC_HOST):
        require(get(f"https://{host}/api/runtime-release-sha", 128).decode("ascii").strip() == expected_sha,
                "POSTDEPLOY_SHA_MISMATCH")
        readiness = json.loads(get(f"https://{host}/api/health/ready", 16384))
        require(readiness.get("ok") is True and readiness.get("status") == "ready", "FOLIO_NOT_READY")


def publish(env, package):
    verify_release_approval(env)
    operation = env["OPERATION"]
    baseline = env["EXPECTED_LIVE_SHA"]
    target = env["CANDIDATE_SHA"]
    expected_deployment = env["EXPECTED_DEPLOYMENT_ID"]
    require(operation in {"deploy", "rollback"} and env["SCHEMA_COMPATIBLE"] == "true", "OPERATION_NOT_CONFIRMED")
    require(SHA.fullmatch(baseline) is not None and SHA.fullmatch(target) is not None
            and (operation == "rollback" or target != baseline),
            "INVALID_RELEASE_TRANSITION")
    require(GUID.fullmatch(expected_deployment) is not None, "INVALID_ACTIVE_DEPLOYMENT_ID")
    require(sha256(package) == env["PREPARED_ZIP_SHA256"], "PREPARED_ZIP_DIGEST_MISMATCH")
    site_id = verify_site(env)
    require(active_deployment(site_id) == expected_deployment, "ACTIVE_DEPLOYMENT_CHANGED")
    assert_baseline(operation, baseline)
    verify_release_approval(env)
    subprocess.run(
        ["az", "webapp", "deploy", "--resource-group", GROUP, "--name", APP,
         "--src-path", str(package), "--type", "zip", "--clean", "false", "--restart", "true",
         "--track-status", "true", "--enable-kudu-warmup", "false",
         "--timeout", "1200000", "--only-show-errors", "--output", "none"],
        check=True, timeout=1260,
    )
    for attempt in range(12):
        try:
            assert_ready(target)
            deployment = active_deployment(site_id)
            require(deployment != expected_deployment, "DEPLOYMENT_ID_UNCHANGED")
            return {"operation": operation, "release": target, "oneDeployId": deployment}
        except (Refusal, URLError, TimeoutError):
            if attempt == 11:
                raise
            time.sleep(10)


def main():
    command, *arguments = sys.argv[1:]
    env = dict(os.environ)
    env["FOLIO_PILOT_READER_CLIENT_ID"] = env.get("FOLIO_ONEDEPLOY_CLIENT_ID", "")
    if command == "prepare":
        archive, package = map(Path, arguments)
        print(convert_runtime(archive, package, env["CANDIDATE_SHA"], env["ARCHIVE_SHA256"]))
    elif command == "review":
        assert_ready(env["EXPECTED_LIVE_SHA"])
    elif command == "approval-digest":
        plan_file, = map(Path, arguments)
        print(approval_digest(read_approval_json(plan_file)))
    elif command == "check-release-approval":
        require(not arguments, "UNEXPECTED_APPROVAL_ARGUMENTS")
        verify_release_approval(env)
    elif command == "preflight":
        verify_release_approval(env)
        preflight(env, expected_claims(env))
    elif command == "publish":
        package, = map(Path, arguments)
        print(json.dumps(publish(env, package), sort_keys=True))
    else:
        raise Refusal("UNSUPPORTED_OPERATION")


if __name__ == "__main__":
    try:
        main()
    except (Refusal, OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"Single OneDeploy stopped: {error if isinstance(error, Refusal) else type(error).__name__}", file=sys.stderr)
        sys.exit(1)
