"""Read only the exact Folio pilot site, readiness, and release marker."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

APP = "paperdesk-folio-pilot-sea-202611"
GROUP = "rg-paperdesk-folio-pilot-sea-202611"
DEFAULT_HOST = f"{APP}-d8d4g2bzf3deakef.southeastasia-01.azurewebsites.net"
PUBLIC_HOST = "app.master-data-structure.com"
REPOSITORY = "Sethvirak/paperdesk-release-verifier"
REPOSITORY_ID = "1333353701"
OWNER_ID = "202535166"
CALLER = f"{REPOSITORY}/.github/workflows/folio-pilot-readonly-canary.yml@refs/heads/main"
VERIFIER = f"{REPOSITORY}/.github/workflows/azure-folio-pilot-readonly.yml"
ENVIRONMENT = "paperdesk-folio-pilot-readonly"
OWNER, REPO_NAME = REPOSITORY.split("/")
SUBJECT = f"repo:{OWNER}@{OWNER_ID}/{REPO_NAME}@{REPOSITORY_ID}:environment:{ENVIRONMENT}"
ISSUER = "https://token.actions.githubusercontent.com"
AUDIENCE = "api://AzureADTokenExchange"
PILOT_SUBSCRIPTION_SHA256 = "8f18f05019fa860443fc3503d60acb69bad58f76148f581463a75901d6d00130"
SHA = re.compile(r"[0-9a-f]{40}")
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class Refusal(ValueError):
    """A preflight or readback condition failed."""


def require(condition, code):
    if not condition:
        raise Refusal(code)


def exact_context(env):
    caller_sha = env.get("GITHUB_SHA", "")
    verifier_sha = env.get("CONTROL_WORKFLOW_SHA", "")
    release = env.get("EXPECTED_LIVE_RELEASE", "")
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    require(all(SHA.fullmatch(value) for value in (caller_sha, verifier_sha, release)), "INVALID_SHA")
    require(all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run, attempt)), "INVALID_RUN")
    verifier_ref = f"{VERIFIER}@{verifier_sha}"
    expected = {
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": REPOSITORY_ID,
        "GITHUB_REPOSITORY_OWNER_ID": OWNER_ID,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": CALLER,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "CONTROL_WORKFLOW_REF": verifier_ref,
    }
    require(all(env.get(key) == value for key, value in expected.items()), "UNEXPECTED_CALLER_OR_VERIFIER")
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": SUBJECT,
        "repository": REPOSITORY,
        "repository_id": expected["GITHUB_REPOSITORY_ID"],
        "repository_owner_id": expected["GITHUB_REPOSITORY_OWNER_ID"],
        "ref": expected["GITHUB_REF"],
        "workflow_ref": CALLER,
        "event_name": expected["GITHUB_EVENT_NAME"],
        "environment": ENVIRONMENT,
        "sha": caller_sha,
        "run_id": run,
        "run_attempt": attempt,
        "job_workflow_ref": verifier_ref,
        "job_workflow_sha": verifier_sha,
    }


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get(url, limit, headers=None):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(Request(url, headers=headers or {}, method="GET"), timeout=15) as response:
        require(response.status == 200, "HTTP_STATUS")
        body = response.read(limit + 1)
    require(len(body) <= limit, "HTTP_BODY_TOO_LARGE")
    return body


def token_url(url):
    parsed = urlsplit(url)
    require(
        parsed.scheme == "https"
        and re.fullmatch(r"[a-z0-9-]+\.actions\.githubusercontent\.com", parsed.netloc) is not None
        and bool(parsed.path)
        and not parsed.fragment
        and "audience" not in parse_qs(parsed.query, keep_blank_values=True),
        "UNEXPECTED_TOKEN_URL",
    )
    new_query = "&".join(filter(None, (parsed.query, urlencode({"audience": AUDIENCE}))))
    return urlunsplit(parsed._replace(query=new_query))


def verify_claims(payload, expected, now):
    require(isinstance(payload, dict) and set(payload) == {"value"}, "INVALID_OIDC_RESPONSE")
    token = payload["value"]
    require(isinstance(token, str) and len(token) < 32768, "INVALID_OIDC_TOKEN")
    parts = token.split(".")
    require(len(parts) == 3 and all(re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in parts), "INVALID_OIDC_TOKEN")
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    require(isinstance(claims, dict), "INVALID_OIDC_CLAIMS")
    require(all(claims.get(key) == value for key, value in expected.items()), "UNEXPECTED_OIDC_CLAIMS")
    issued, from_time, expires = (claims.get(key) for key in ("iat", "nbf", "exp"))
    require(
        all(type(value) is int for value in (issued, from_time, expires))
        and issued <= now + 30 and from_time <= now + 30 and now < expires
        and 0 < expires - issued <= 900 and from_time < expires,
        "INVALID_OIDC_TIME",
    )


def preflight(env, expected):
    azure_coordinates(env)
    url = token_url(env.get("ACTIONS_ID_TOKEN_REQUEST_URL", ""))
    authorization = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    require(bool(authorization) and not any(char in authorization for char in "\r\n"), "MISSING_OIDC_AUTHORIZATION")
    payload = json.loads(get(url, 65536, {"Authorization": f"Bearer {authorization}"}))
    # This checks claim binding. Entra validates the issuer signature and federation at login.
    verify_claims(payload, expected, int(time.time()))


def az_json(*arguments):
    return json.loads(subprocess.check_output(
        ["az", *arguments, "--only-show-errors", "--output", "json"],
        stderr=subprocess.DEVNULL,
        timeout=30,
    ))


def azure_coordinates(env):
    client_id = env.get("FOLIO_PILOT_READER_CLIENT_ID", "")
    tenant = env.get("FOLIO_PILOT_AZURE_TENANT_ID", "")
    subscription = env.get("FOLIO_PILOT_AZURE_SUBSCRIPTION_ID", "")
    require(all(GUID.fullmatch(value) for value in (client_id, tenant, subscription)), "INVALID_AZURE_COORDINATES")
    require(
        hashlib.sha256(subscription.encode("ascii")).hexdigest() == PILOT_SUBSCRIPTION_SHA256,
        "UNEXPECTED_AZURE_SUBSCRIPTION",
    )
    return client_id, tenant, subscription


def readback(env, expected):
    client_id, tenant, subscription = azure_coordinates(env)
    account = az_json("account", "show")
    require(
        account.get("id") == subscription and account.get("state") == "Enabled"
        and account.get("tenantId") == tenant
        and account.get("user") == {"name": client_id, "type": "servicePrincipal"},
        "UNEXPECTED_AZURE_SESSION",
    )
    site_id = f"/subscriptions/{subscription}/resourceGroups/{GROUP}/providers/Microsoft.Web/sites/{APP}"
    site = az_json(
        "rest", "--method", "get",
        "--url", f"https://management.azure.com{site_id}?api-version=2024-11-01",
        "--query", "{id:id,name:name,state:properties.state,defaultHost:properties.defaultHostName,hostNames:properties.hostNames}",
    )
    require(
        isinstance(site.get("id"), str) and site["id"].lower() == site_id.lower()
        and site.get("name") == APP and site.get("state") == "Running"
        and site.get("defaultHost") == DEFAULT_HOST
        and isinstance(site.get("hostNames"), list) and PUBLIC_HOST in site["hostNames"],
        "UNEXPECTED_AZURE_SITE",
    )
    readiness = json.loads(get(f"https://{PUBLIC_HOST}/api/health/ready", 16384))
    require(readiness.get("ok") is True and readiness.get("status") == "ready", "FOLIO_NOT_READY")
    release = get(f"https://{PUBLIC_HOST}/api/runtime-release-sha", 128).decode("ascii").strip()
    require(release == env["EXPECTED_LIVE_RELEASE"], "UNEXPECTED_LIVE_RELEASE")
    return {
        "status": "FOLIO_PILOT_READONLY_VERIFIED",
        "app": APP,
        "group": GROUP,
        "publicHost": PUBLIC_HOST,
        "readyHttpStatus": 200,
        "liveRelease": release,
        "callerSha": expected["sha"],
        "runId": expected["run_id"],
        "runAttempt": expected["run_attempt"],
        "verifierRef": expected["job_workflow_ref"],
    }


def main():
    operations = {"preflight": preflight, "readback": readback}
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in operations, "UNSUPPORTED_OPERATION")
        result = operations[sys.argv[1]](os.environ, exact_context(os.environ))
        if result is not None:
            print(json.dumps(result, sort_keys=True))
    except Refusal as error:
        print(f"Folio pilot verification refused: {error}", file=sys.stderr)
        return 1
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        print("Folio pilot verification refused: INVALID_OR_UNAVAILABLE_READBACK", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
