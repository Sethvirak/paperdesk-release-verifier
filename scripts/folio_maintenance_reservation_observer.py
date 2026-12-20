"""Authenticate reservation evidence against the two private Azure job executions."""

from datetime import datetime, timedelta
import re
import time

import folio_maintenance_handoff as handoff
from folio_single_onedeploy import approval_time
from verify_folio_pilot_azure import GROUP, GUID, az_json, azure_coordinates, require


ENVIRONMENT = "folio-proof-review"
WORKSPACE = "law-folio-pilot-sea-20261204"
REGISTRY_IMAGE = re.compile(r"folioproofsea261216\.azurecr\.io/reservation-proof@sha256:[0-9a-f]{64}")
JOBS = {"writer": (f"{ENVIRONMENT}-reserve", "production-reserve"),
        "reader": (f"{ENVIRONMENT}-readback", "production-readback")}


def azure_time(value):
    stamp = datetime.fromisoformat(value)
    require(stamp.utcoffset() == timedelta(0), "INVALID_AZURE_RESERVATION_TIME")
    return stamp


def read_execution(azure, group, environment, role, scope, name, level):
    job, mode = JOBS[role]
    require(re.fullmatch(f"{job}-[a-z0-9]{{1,24}}", name), "UNEXPECTED_FOLIO_RESERVATION_EXECUTION")
    require(GUID.fullmatch(scope["principalId"]) and REGISTRY_IMAGE.fullmatch(scope["image"]),
            "INVALID_FOLIO_RESERVATION_PROVIDER_SCOPE")
    job_id = f"{group}/providers/Microsoft.App/jobs/{job}"
    host = "https://management.azure.com"
    definition = azure("rest", "--method", "get", "--url", f"{host}{job_id}?api-version=2025-01-01")
    properties = definition["properties"]
    config = properties["configuration"]
    require(definition["id"].lower() == job_id.lower()
            and definition["identity"]["type"] == "SystemAssigned"
            and definition["identity"]["principalId"] == scope["principalId"]
            and properties["environmentId"].lower() == environment.lower()
            and config["triggerType"] == "Manual" and config["replicaRetryLimit"] == 0
            and config["manualTriggerConfig"]["parallelism"] == 1
            and config["manualTriggerConfig"]["replicaCompletionCount"] == 1,
            "UNEXPECTED_FOLIO_RESERVATION_JOB")

    execution_id = f"{job_id}/executions/{name}"
    revision = azure("rest", "--method", "get", "--url", f"{host}{execution_id}?api-version=2025-01-01")
    run = revision["properties"]
    template = run["template"]
    containers = template["containers"]
    require(revision["id"].lower() == execution_id.lower() and revision["name"] == name
            and run["status"] == "Succeeded" and len(containers) == 1 and not template.get("initContainers"),
            "UNVERIFIED_FOLIO_RESERVATION_EXECUTION")
    container = containers[0]
    require(container["name"] == "reservation-proof" and container["image"] == scope["image"]
            and container["args"] == [mode] and not container.get("command")
            and level["principalId"] == scope["principalId"], "UNEXPECTED_FOLIO_RESERVATION_EXECUTION_SCOPE")
    start = azure_time(run["startTime"])
    end = azure_time(run["endTime"])
    receipt_time = approval_time(level["observedAt"])
    require(start - timedelta(seconds=1) <= receipt_time <= end and start <= end,
            "FOLIO_RESERVATION_EXECUTION_TIME_MISMATCH")
    return name, job, mode, start, end


def check_provider_receipts(env, scopes, names, observations, record_digest, azure=az_json, *,
                            preflight_sha256=None, ingestion_wait_seconds=0, clock=time.monotonic, pause=time.sleep):
    for field in (scopes, names, observations):
        require(isinstance(field, dict) and field.keys() == JOBS.keys(), "INVALID_FOLIO_RESERVATION_PROVIDER_INPUT")
    for scope in scopes.values():
        require(isinstance(scope, dict) and set(scope) == {"image", "principalId"},
                "INVALID_FOLIO_RESERVATION_PROVIDER_SCOPE")
    require(scopes["writer"]["principalId"] != scopes["reader"]["principalId"],
            "FOLIO_RESERVATION_PROVIDER_IDENTITIES_MATCH")
    _, _, subscription = azure_coordinates(env)
    group = f"/subscriptions/{subscription}/resourceGroups/{GROUP}"
    environment = f"{group}/providers/Microsoft.App/managedEnvironments/{ENVIRONMENT}"
    workspace = azure("monitor", "log-analytics", "workspace", "show", "--resource-group", GROUP,
                      "--workspace-name", WORKSPACE, "--subscription", subscription)
    require(workspace["id"].lower() == f"{group}/providers/Microsoft.OperationalInsights/workspaces/{WORKSPACE}".lower()
            and GUID.fullmatch(workspace["customerId"]), "UNEXPECTED_FOLIO_RESERVATION_LOG_WORKSPACE")

    deadline = clock() + ingestion_wait_seconds
    verified = {}
    for role in JOBS:
        expected = observations[role]
        name, job, mode, start, end = read_execution(azure, group, environment, role, scopes[role], names[role], expected)
        # All interpolated values are fixed identifiers, validated names or parsed timestamps.
        tail = end + timedelta(minutes=1)
        query = (
            f"ContainerAppConsoleLogs | where TimeGenerated between "
            f"(datetime({start:%Y-%m-%dT%H:%M:%S}Z)..datetime({tail:%Y-%m-%dT%H:%M:%S}Z)) "
            f"| where _ResourceId =~ '{environment}' and JobName == '{job}' "
            f"and ContainerName == 'reservation-proof' and ContainerImage == '{scopes[role]['image']}' "
            f"| where ContainerGroupName == '{name}' or ContainerGroupName startswith '{name}-' "
            f"| where Stream == 'stdout' and Log contains_cs '{mode}' | project Log | take 2"
        )
        while True:
            entries = azure("monitor", "log-analytics", "query", "--workspace", workspace["customerId"],
                            "--analytics-query", query)
            require(isinstance(entries, list) and len(entries) <= 1, "FOLIO_AZURE_RESERVATION_LOG_NOT_UNIQUE")
            if entries:
                break
            remaining = deadline - clock()
            require(remaining > 0, "FOLIO_AZURE_RESERVATION_LOG_NOT_UNIQUE")
            pause(min(10, remaining))
        raw = entries[0]["Log"].encode("utf-8")
        require(len(raw) <= handoff.RECEIPT_LIMIT, "FOLIO_AZURE_RESERVATION_LOG_TOO_LARGE")
        event = handoff.strict_json(raw)
        expected_receipt = {"observation": expected, "recordSha256": record_digest, "publishAuthorized": False}
        if role == "writer" and preflight_sha256 is not None:
            expected_receipt["preflightSha256"] = preflight_sha256
        require(event == {"event": mode, "receipt": expected_receipt}, "FOLIO_AZURE_RESERVATION_RECEIPT_MISMATCH")
        verified[role] = name
    return verified
