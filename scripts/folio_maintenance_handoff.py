"""Read-only admission checks for an independently approved Folio maintenance handoff."""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from folio_single_onedeploy import (
    DIGEST, MAX_PACKAGE, active_deployment, approval_digest, approval_time, sha256, verify_site,
)
from verify_folio_pilot_azure import (
    DEFAULT_HOST, GUID, PUBLIC_HOST, NoRedirect, Refusal, az_json, azure_coordinates, require,
)

APPROVAL = Path(__file__).resolve().parents[1] / ".github" / "folio-maintenance-handoff-approval.json"
STARTUP = "node server/schema-cutover-maintenance-server.js"
HOSTS = (DEFAULT_HOST, PUBLIC_HOST)
PROBE_AUDIENCE_ENV = "FOLIO_MAINTENANCE_PROBE_AUDIENCE"
PROBE_PRINCIPALS_ENV = "FOLIO_MAINTENANCE_PROBE_PRINCIPALS"
PROBE_PATHS = ("/api/health/live", "/api/health/ready", "/api/runtime-release-sha")
PLAN_KEYS = {
    "schemaVersion", "releasePlan", "preparedZipSha256", "migrationPlanSha256",
    "beforeSchemaContractSha256", "afterSchemaContractSha256", "rollbackZipSha256",
    "baselineReceiptSha256", "migrationReceiptSha256", "rollbackReceiptSha256",
}
BASELINE_KEYS = {"schemaVersion", "releaseSha", "deploymentId", "readyAt", "readyOrigins"}
MIGRATION_KEYS = {
    "schemaVersion", "baselineReleaseSha", "candidateSha", "deploymentId", "planSha256",
    "beforeSchemaContractSha256", "afterSchemaContractSha256", "committedAt",
    "writersPausedSince", "runtimeSessions", "state",
}
RECOVERY_KEYS = {
    "schemaVersion", "releaseSha", "deploymentId", "zipSha256", "schemaContractSha256",
    "acceptedAt", "status",
}
RECEIPT_LIMIT = 8192
PROBE_LIMIT = 2048
MIGRATION_EVIDENCE_MAX_AGE = timedelta(minutes=20)
APPROVAL_MAX_WINDOW = timedelta(hours=1)


def utc_now():
    return datetime.now(timezone.utc)


def strict_json(raw):
    def distinct_keys(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "DUPLICATE_JSON_FIELD")
        return result

    def reject_constant(_):
        raise Refusal("INVALID_JSON_NUMBER")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=distinct_keys, parse_constant=reject_constant)


def read_document(path):
    require(path.is_file() and not path.is_symlink(), "INVALID_HANDOFF_DOCUMENT")
    with path.open("rb") as stream:
        raw = stream.read(RECEIPT_LIMIT + 1)
    require(0 < len(raw) <= RECEIPT_LIMIT, "INVALID_HANDOFF_DOCUMENT_SIZE")
    return strict_json(raw), hashlib.sha256(raw).hexdigest()


def exact_document(value, keys, error):
    require(isinstance(value, dict) and set(value) == keys
            and type(value.get("schemaVersion")) is int and value["schemaVersion"] == 1, error)


def unchanged(plan):
    return isinstance(plan, dict) and plan.get("schemaMode") == "unchanged"


def schema_time(plan, receipt):
    return approval_time(receipt["verifiedAt" if unchanged(plan) else "committedAt"])


def handoff_digest(plan):
    keys = PLAN_KEYS | {"schemaMode"} if unchanged(plan) else PLAN_KEYS
    exact_document(plan, keys, "INVALID_MAINTENANCE_PLAN")
    release = plan["releasePlan"]
    approval_digest(release)
    require(release["operation"] == "deploy", "MAINTENANCE_HANDOFF_REQUIRES_FORWARD_PLAN")
    require(all(isinstance(plan[key], str) and DIGEST.fullmatch(plan[key])
                for key in PLAN_KEYS if key.endswith("Sha256")), "INVALID_MAINTENANCE_DIGEST")
    if unchanged(plan):
        require(plan["beforeSchemaContractSha256"] == plan["afterSchemaContractSha256"]
                and release["sourceRunAttempt"] == "1", "INVALID_UNCHANGED_SCHEMA_SCOPE")
    else:
        require(plan["beforeSchemaContractSha256"] != plan["afterSchemaContractSha256"],
                "MAINTENANCE_PLAN_REQUIRES_SCHEMA_TRANSITION")
    for candidate_digest in (release["archiveSha256"], plan["preparedZipSha256"]):
        require(plan["rollbackZipSha256"] != candidate_digest, "ROLLBACK_PACKAGE_MUST_BE_DISTINCT")
    require(approval_time(release["expiresAt"]) - approval_time(release["notBefore"]) <= APPROVAL_MAX_WINDOW,
            "MAINTENANCE_PLAN_WINDOW_TOO_LONG")
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def require_maintenance_approval(plan, approval, now):
    exact_document(approval, {"schemaVersion", "approval"}, "INVALID_MAINTENANCE_APPROVAL_RECORD")
    require(not unchanged(plan), "UNCHANGED_SCHEMA_REQUIRES_SIGNED_UPLOAD")
    record = approval["approval"]
    require(record is not None, "MAINTENANCE_APPROVAL_MISSING")
    require(isinstance(record, dict) and set(record) == {"planSha256"}
            and isinstance(record["planSha256"], str) and DIGEST.fullmatch(record["planSha256"]),
            "INVALID_MAINTENANCE_APPROVAL_ENTRY")
    digest = handoff_digest(plan)
    require(hmac.compare_digest(digest, record["planSha256"]), "MAINTENANCE_APPROVAL_DIGEST_MISMATCH")
    release = plan["releasePlan"]
    require(approval_time(release["notBefore"]) <= now < approval_time(release["expiresAt"]),
            "MAINTENANCE_APPROVAL_OUTSIDE_WINDOW")
    return digest


def read_bound_receipt(path, expected_sha256):
    evidence, observed_sha256 = read_document(path)
    require(hmac.compare_digest(observed_sha256, expected_sha256), "MAINTENANCE_RECEIPT_DIGEST_MISMATCH")
    return evidence


def require_receipts(plan, baseline, migration, rollback, now):
    release = plan["releasePlan"]
    exact_document(baseline, BASELINE_KEYS, "INVALID_READY_BASELINE_RECEIPT")
    if unchanged(plan):
        handoff_digest(plan)
        keys = (MIGRATION_KEYS - {"committedAt"}) | {
            "verifiedAt", "readOnly", "probeConnectionClosed", "observations",
        }
        exact_document(migration, keys, "INVALID_UNCHANGED_SCHEMA_RECEIPT")
        require(migration["readOnly"] is True and migration["probeConnectionClosed"] is True,
                "READ_ONLY_SCHEMA_WITNESS_REQUIRED")
        samples = migration["observations"]
        require(isinstance(samples, list) and len(samples) == 2, "TWO_SCHEMA_OBSERVATIONS_REQUIRED")
        for sample in samples:
            require(isinstance(sample, dict) and set(sample) == {"at", "otherClientSessions", "runtimeSessions"}
                    and all(type(sample[k]) is int and sample[k] == 0
                            for k in ("otherClientSessions", "runtimeSessions")), "SCHEMA_PEERS_PRESENT")
        first, last = [approval_time(sample["at"]) for sample in samples]
        require(approval_time(migration["writersPausedSince"]) <= first < last
                <= schema_time(plan, migration) <= first + timedelta(seconds=20),
                "INVALID_SCHEMA_OBSERVATION_TIME")
    else:
        exact_document(migration, MIGRATION_KEYS, "INVALID_MIGRATION_RECEIPT")
    exact_document(rollback, RECOVERY_KEYS, "INVALID_ROLLBACK_ACCEPTANCE_RECEIPT")
    require(baseline["releaseSha"] == release["expectedLiveSha"]
            and baseline["deploymentId"] == release["expectedDeploymentId"]
            and baseline["readyOrigins"] == list(HOSTS), "READY_BASELINE_IDENTITY_MISMATCH")

    expected_migration = {
        "baselineReleaseSha": release["expectedLiveSha"],
        "candidateSha": release["candidateSha"],
        "deploymentId": release["expectedDeploymentId"],
        "planSha256": plan["migrationPlanSha256"],
        "beforeSchemaContractSha256": plan["beforeSchemaContractSha256"],
        "afterSchemaContractSha256": plan["afterSchemaContractSha256"],
        "state": "verified-unchanged" if unchanged(plan) else "committed",
    }
    require(all(migration[key] == value for key, value in expected_migration.items()),
            "MIGRATION_RECEIPT_IDENTITY_MISMATCH")
    require(type(migration["runtimeSessions"]) is int and migration["runtimeSessions"] == 0,
            "RUNTIME_WRITERS_NOT_DRAINED")
    require(rollback["releaseSha"] == release["expectedLiveSha"]
            and rollback["deploymentId"] == release["expectedDeploymentId"]
            and rollback["zipSha256"] == plan["rollbackZipSha256"]
            and rollback["schemaContractSha256"] == plan["beforeSchemaContractSha256"]
            and rollback["status"] == "accepted", "ROLLBACK_ACCEPTANCE_IDENTITY_MISMATCH")

    ready = approval_time(baseline["readyAt"])
    paused = approval_time(migration["writersPausedSince"])
    checked = schema_time(plan, migration)
    require(approval_time(rollback["acceptedAt"]) <= paused, "ROLLBACK_ACCEPTED_AFTER_WRITERS_PAUSED")
    require(approval_time(release["notBefore"]) <= ready <= paused <= checked <= now,
            "INVALID_MAINTENANCE_EVIDENCE_ORDER")
    require(now - checked <= MIGRATION_EVIDENCE_MAX_AGE, "MIGRATION_RECEIPT_EXPIRED")


def probe_audience(value):
    require(isinstance(value, str) and value.startswith("api://") and GUID.fullmatch(value[6:]),
            "INVALID_FOLIO_MAINTENANCE_PROBE_AUDIENCE")
    return value


def require_probe_token(token):
    require(isinstance(token, str) and len(token) <= 16384
            and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token),
            "INVALID_FOLIO_MAINTENANCE_PROBE_TOKEN")


def validate_probe_token(token, audience, tenant, now, *, client=None, principal=None):
    require_probe_token(token)
    _, payload, _ = token.split(".")
    claims = strict_json(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    require(isinstance(claims, dict) and claims.get("ver") == "2.0" and claims.get("aud") == audience[6:]
            and claims.get("iss") == f"https://login.microsoftonline.com/{tenant}/v2.0"
            and claims.get("tid") == tenant and claims.get("idtyp") == "app"
            and (client is None or claims.get("azp") == client)
            and (principal is None or claims.get("oid") == principal)
            and type(claims.get("exp")) is int and claims["exp"] > now.timestamp() + 60,
            "FOLIO_MAINTENANCE_PROBE_IDENTITY_MISMATCH")
    return token


def observer_probe_token(env):
    client, tenant, subscription = azure_coordinates(env)
    audience = probe_audience(env.get(PROBE_AUDIENCE_ENV))
    result = az_json("account", "get-access-token", "--resource", audience, "--subscription", subscription)
    return validate_probe_token(result.get("accessToken"), audience, tenant, utc_now(), client=client)


def require_restricted_auth(site, env):
    audience = probe_audience(env.get(PROBE_AUDIENCE_ENV))
    principals = env.get(PROBE_PRINCIPALS_ENV, "").split(",")
    require(len(set(principals)) == 2 and len(principals) == 2
            and all(GUID.fullmatch(principal) for principal in principals),
            "INVALID_FOLIO_MAINTENANCE_PROBE_PRINCIPALS")
    recovery = env.get("FOLIO_RECOVERY_PROBE_PRINCIPAL", "")
    if recovery:
        require(GUID.fullmatch(recovery) and recovery not in principals,
                "INVALID_FOLIO_RECOVERY_PROBE_PRINCIPAL")
        principals.append(recovery)
    _, tenant, _ = azure_coordinates(env)
    config = az_json(
        "rest", "--method", "get", "--url",
        f"https://management.azure.com{site}/config/authsettingsV2?api-version=2025-05-01",
    )
    require(config.get("id", "").lower() == (site + "/config/authsettingsV2").lower(),
            "FOLIO_MAINTENANCE_AUTH_SITE_MISMATCH")
    props = config["properties"]
    global_validation = props["globalValidation"]
    providers = props["identityProviders"]
    entra = providers["azureActiveDirectory"]
    validation = entra["validation"]
    policy = validation["defaultAuthorizationPolicy"]
    require(props["platform"]["enabled"] is True and not props["platform"].get("configFilePath")
            and global_validation["requireAuthentication"] is True
            and global_validation["unauthenticatedClientAction"] == "Return401"
            and not global_validation.get("excludedPaths")
            and props["httpSettings"]["requireHttps"] is True
            and entra["enabled"] is True and not providers.get("customOpenIdConnectProviders")
            and all(item.get("enabled") in (None, False) for name, item in providers.items()
                    if name not in {"azureActiveDirectory", "customOpenIdConnectProviders"})
            and entra["registration"]["openIdIssuer"] == f"https://login.microsoftonline.com/{tenant}/v2.0"
            and entra["registration"]["clientId"] == audience[6:]
            and set(validation["allowedAudiences"]) <= {audience, audience[6:]}
            and bool(validation["allowedAudiences"])
            and set(policy["allowedPrincipals"]["identities"]) == set(principals)
            and not policy["allowedPrincipals"].get("groups"), "FOLIO_MAINTENANCE_AUTH_POLICY_MISMATCH")


def open_probe(host, path, token=None):
    require(host in HOSTS and (path in PROBE_PATHS or (path == "/" and token is None)),
            "UNEXPECTED_MAINTENANCE_PROBE_TARGET")
    headers = {"Cache-Control": "no-cache"}
    if token is not None:
        require_probe_token(token)
        headers["Authorization"] = f"Bearer {token}"
    request = Request(f"https://{host}{path}", headers=headers, method="GET")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        return opener.open(request, timeout=15)
    except HTTPError as error:
        return error


def maintenance_probe(host, path, status, expected, token=None):
    with open_probe(host, path, token) as response:
        require(response.code == status, "UNEXPECTED_MAINTENANCE_HTTP_STATUS")
        headers = response.headers
        cache = {value.strip().lower() for value in headers.get("Cache-Control", "").split(",")}
        require("no-store" in cache and headers.get("Age", "0") == "0"
                and headers.get("X-PaperDesk-Maintenance") == "schema-cutover"
                and headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json",
                "INVALID_MAINTENANCE_HTTP_HEADERS")
        raw = response.read(PROBE_LIMIT + 1)
        require(len(raw) <= PROBE_LIMIT, "MAINTENANCE_HTTP_BODY_TOO_LARGE")
        body = strict_json(raw)
        require(isinstance(body, dict) and all(
            type(body.get(key)) is type(value) and body.get(key) == value for key, value in expected.items()
        ), "INVALID_MAINTENANCE_HTTP_BODY")


def read_startup(site):
    result = az_json(
        "rest", "--method", "get", "--url",
        f"https://management.azure.com{site}/config/web?api-version=2024-11-01",
    )
    require(isinstance(result.get("id"), str) and result["id"].lower() == (site + "/config/web").lower(),
            "MAINTENANCE_CONFIG_SITE_MISMATCH")
    properties = result.get("properties")
    require(isinstance(properties, dict) and isinstance(properties.get("appCommandLine"), str),
            "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    return properties["appCommandLine"]


def require_maintenance_origins(token=None):
    held = {"ok": False, "code": "SCHEMA_CUTOVER_MAINTENANCE"}
    for host in HOSTS:
        if token is not None:
            for path in ("/", *PROBE_PATHS):
                with open_probe(host, path) as response:
                    require(response.code == 401, "FOLIO_MAINTENANCE_ORIGIN_NOT_RESTRICTED")
        maintenance_probe(host, PROBE_PATHS[0], 200, {"ok": True, "mode": "schema-cutover-maintenance"}, token)
        maintenance_probe(host, PROBE_PATHS[1], 503, held, token)
        maintenance_probe(host, PROBE_PATHS[2], 503, held, token)


def require_readback(env, deployment):
    site = verify_site(env)
    require(active_deployment(site) == deployment, "MAINTENANCE_DEPLOYMENT_CHANGED")
    require(read_startup(site) == STARTUP, "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    token = None
    if PROBE_AUDIENCE_ENV in env:
        require_restricted_auth(site, env)
        token = observer_probe_token(env)
    require_maintenance_origins(token)
    require(read_startup(site) == STARTUP, "MAINTENANCE_STARTUP_COMMAND_MISMATCH")
    require(active_deployment(site) == deployment, "MAINTENANCE_DEPLOYMENT_CHANGED")


def require_bound_package(path, expected_sha256):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size < MAX_PACKAGE,
            "INVALID_MAINTENANCE_PACKAGE")
    require(hmac.compare_digest(sha256(path), expected_sha256), "MAINTENANCE_PACKAGE_DIGEST_MISMATCH")


def check_handoff(plan_path, baseline_path, migration_path, rollback_path, candidate_zip, rollback_zip, env):
    approval, _ = read_document(APPROVAL)
    plan, _ = read_document(plan_path)
    digest = require_maintenance_approval(plan, approval, utc_now())
    baseline = read_bound_receipt(baseline_path, plan["baselineReceiptSha256"])
    migration = read_bound_receipt(migration_path, plan["migrationReceiptSha256"])
    rollback = read_bound_receipt(rollback_path, plan["rollbackReceiptSha256"])
    require_receipts(plan, baseline, migration, rollback, utc_now())
    require_bound_package(candidate_zip, plan["preparedZipSha256"])
    require_bound_package(rollback_zip, plan["rollbackZipSha256"])
    release = plan["releasePlan"]
    require_readback(env, release["expectedDeploymentId"])
    observed_at = utc_now()
    approval_after, _ = read_document(APPROVAL)
    require(approval_after == approval, "MAINTENANCE_APPROVAL_CHANGED")
    require_maintenance_approval(plan, approval_after, observed_at)
    require_receipts(plan, baseline, migration, rollback, observed_at)
    return {
        "status": "MAINTENANCE_READBACK_VERIFIED",
        "scope": "read-only; transfer and activation require separate authorization",
        "handoffPlanSha256": digest,
        "candidateSha": release["candidateSha"],
        "activeBaselineDeploymentId": release["expectedDeploymentId"],
        "checkedAt": observed_at.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("plan-digest").add_argument("plan", type=Path)
    check = commands.add_parser("check")
    for field in ("plan", "baseline", "migration", "rollback", "candidate_zip", "rollback_zip"):
        check.add_argument(field, type=Path)
    arguments = parser.parse_args()
    if arguments.operation == "plan-digest":
        plan, _ = read_document(arguments.plan)
        print(handoff_digest(plan))
    else:
        result = check_handoff(
            arguments.plan, arguments.baseline, arguments.migration, arguments.rollback,
            arguments.candidate_zip, arguments.rollback_zip, dict(os.environ),
        )
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (Refusal, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, URLError, subprocess.SubprocessError) as error:
        detail = error if isinstance(error, Refusal) else type(error).__name__
        print(f"Folio maintenance handoff stopped: {detail}", file=sys.stderr)
        sys.exit(1)
