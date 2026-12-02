"""Exercise the exact canary entry points with inert provider responses."""

import base64
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_folio_pilot_azure as canary


class PilotReadOnlyWorkflowContext(unittest.TestCase):
    def test_verifier_job_identity_is_resolved_inside_steps(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / ".github/workflows/azure-folio-pilot-readonly.yml").read_text(encoding="utf-8")
        job, steps = source.split("\n    steps:\n", 1)
        self.assertNotIn("job.workflow_", job)
        blocks = steps.split("\n      - name: ")
        for command in ("preflight", "readback"):
            matching = [block for block in blocks if f"scripts/verify_folio_pilot_azure.py {command}" in block]
            self.assertEqual(len(matching), 1)
            self.assertIn("\n          CONTROL_WORKFLOW_SHA: ${{ job.workflow_sha }}", matching[0])
            self.assertIn("\n          CONTROL_WORKFLOW_REF: ${{ job.workflow_ref }}", matching[0])


class PilotReadOnlyVerification(unittest.TestCase):
    def setUp(self):
        self.verifier_sha = "b" * 40
        self.release = "c" * 40
        self.env = {
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REPOSITORY": "Sethvirak/paperdesk-release-verifier",
            "GITHUB_REPOSITORY_ID": "1333353701",
            "GITHUB_REPOSITORY_OWNER_ID": "202535166",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": canary.CALLER,
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_RUN_ID": "91000",
            "GITHUB_RUN_ATTEMPT": "1",
            "CONTROL_WORKFLOW_SHA": self.verifier_sha,
            "CONTROL_WORKFLOW_REF": f"{canary.VERIFIER}@{self.verifier_sha}",
            "EXPECTED_LIVE_RELEASE": self.release,
            "FOLIO_PILOT_READER_CLIENT_ID": "11111111-1111-1111-1111-111111111111",
            "FOLIO_PILOT_AZURE_TENANT_ID": "22222222-2222-2222-2222-222222222222",
            "FOLIO_PILOT_AZURE_SUBSCRIPTION_ID": "33333333-3333-3333-3333-333333333333",
        }
        subscription_digest = hashlib.sha256(self.env["FOLIO_PILOT_AZURE_SUBSCRIPTION_ID"].encode()).hexdigest()
        self.enterContext(patch.object(canary, "PILOT_SUBSCRIPTION_SHA256", subscription_digest))
        self.claims = canary.exact_context(self.env)
        self.claims["sub"] = "repo:Sethvirak@202535166/paperdesk-release-verifier@1333353701:environment:paperdesk-folio-pilot-readonly"
        self.account = {
            "id": self.env["FOLIO_PILOT_AZURE_SUBSCRIPTION_ID"],
            "tenantId": self.env["FOLIO_PILOT_AZURE_TENANT_ID"],
            "state": "Enabled",
            "user": {"name": self.env["FOLIO_PILOT_READER_CLIENT_ID"], "type": "servicePrincipal"},
        }
        self.site = {
            "id": f"/subscriptions/{self.account['id']}/resourceGroups/{canary.GROUP}/providers/Microsoft.Web/sites/{canary.APP}",
            "name": canary.APP,
            "state": "Running",
            "defaultHost": canary.DEFAULT_HOST,
            "hostNames": [canary.DEFAULT_HOST, canary.PUBLIC_HOST],
        }

    def token(self, overrides=None):
        claims = dict(self.claims, iat=990, nbf=990, exp=1200)
        claims.update(overrides or {})
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        return {"value": f"test.{payload}.signature"}

    def test_refuses_wrong_context_before_oidc(self):
        for key, value in {
            "GITHUB_REPOSITORY": "Sethvirak/MasterDataStructure", "GITHUB_REPOSITORY_ID": "1287744543",
            "GITHUB_REPOSITORY_OWNER_ID": "3", "GITHUB_REF": "refs/heads/other",
            "GITHUB_WORKFLOW_REF": "other/workflow", "GITHUB_EVENT_NAME": "push",
            "GITHUB_RUN_ATTEMPT": "0", "CONTROL_WORKFLOW_REF": f"{canary.VERIFIER}@main",
            "CONTROL_WORKFLOW_SHA": "f" * 40, "EXPECTED_LIVE_RELEASE": "abcdef",
        }.items():
            with self.subTest(key=key), self.assertRaises(canary.Refusal):
                canary.exact_context(dict(self.env, **{key: value}))

    def test_accepts_exact_claims_and_refuses_each_mutation(self):
        expected = canary.exact_context(self.env)
        canary.verify_claims(self.token(), expected, 1000)
        for subject in (
            "repo:Sethvirak/paperdesk-release-verifier:environment:paperdesk-folio-pilot-readonly",
            "repo:Sethvirak@202535166/MasterDataStructure@1287744543:environment:paperdesk-folio-pilot-readonly",
        ):
            with self.subTest(subject=subject), self.assertRaises(canary.Refusal):
                canary.verify_claims(self.token({"sub": subject}), expected, 1000)
        for key in self.claims:
            with self.subTest(key=key), self.assertRaises(canary.Refusal):
                canary.verify_claims(self.token({key: "wrong"}), self.claims, 1000)
        for delta in ({"nbf": 1100}, {"exp": 999}, {"iat": True}, {"iat": 10}):
            with self.subTest(delta=delta), self.assertRaises(canary.Refusal):
                canary.verify_claims(self.token(delta), self.claims, 1000)

    def test_pinned_token_endpoint_and_audience(self):
        endpoint = "https://pipelinesghubeus6.actions.githubusercontent.com/abc?x=y"
        expected_url = endpoint + "&audience=api%3A%2F%2FAzureADTokenExchange"
        with patch.object(canary, "get", return_value=json.dumps(self.token()).encode()) as get:
            with patch.object(canary.time, "time", return_value=1000):
                canary.preflight(dict(self.env, ACTIONS_ID_TOKEN_REQUEST_URL=endpoint,
                                      ACTIONS_ID_TOKEN_REQUEST_TOKEN="test"), self.claims)
            get.assert_called_once_with(expected_url, 65536, {"Authorization": "Bearer test"})
        for endpoint in ("http://pipelines.actions.githubusercontent.com/x",
                         "https://untrusted.example/x",
                         "https://user@pipelines.actions.githubusercontent.com/x",
                         "https://pipelines.actions.githubusercontent.com/x?audience=",
                         "https://pipelines.actions.githubusercontent.com/x#fragment"):
            with self.subTest(endpoint=endpoint), self.assertRaises(canary.Refusal):
                canary.token_url(endpoint)

    def test_refuses_wrong_subscription_before_oidc_or_azure(self):
        wrong_sub = dict(self.env, FOLIO_PILOT_AZURE_SUBSCRIPTION_ID="99999999-9999-9999-9999-999999999999")
        with patch.object(canary, "get") as get, patch.object(canary, "az_json") as az:
            for operation in (canary.preflight, canary.readback):
                with self.subTest(op=operation), self.assertRaisesRegex(canary.Refusal, "UNEXPECTED_AZURE_SUBSCRIPTION"):
                    operation(wrong_sub, self.claims)
            get.assert_not_called()
            az.assert_not_called()

    def test_exact_azure_get_and_two_fixed_https_reads(self):
        with patch.object(canary, "az_json", side_effect=[self.account, self.site]) as az:
            with patch.object(canary, "get", side_effect=[b'{"ok":true,"status":"ready"}', self.release.encode()]) as get:
                receipt = canary.readback(self.env, self.claims)
        self.assertEqual(receipt["status"], "FOLIO_PILOT_READONLY_VERIFIED")
        self.assertEqual(receipt["liveRelease"], self.release)
        self.assertEqual(len(az.call_args_list), 2)
        self.assertEqual(az.call_args_list[0].args, ("account", "show"))
        self.assertEqual(az.call_args_list[1].args[:5], (
            "rest", "--method", "get", "--url",
            f"https://management.azure.com{self.site['id']}?api-version=2024-11-01",
        ))
        self.assertEqual([call.args[0] for call in get.call_args_list], [
            "https://app.master-data-structure.com/api/health/ready",
            "https://app.master-data-structure.com/api/runtime-release-sha",
        ])

    def test_refuses_wrong_session_or_site_before_public_requests(self):
        for key, value in {"id": "wrong", "user": {"type": "user"}, "tenantId": "other"}.items():
            with self.subTest(key=key), patch.object(canary, "az_json", return_value=dict(self.account, **{key: value})) as az:
                with patch.object(canary, "get") as get, self.assertRaisesRegex(canary.Refusal, "UNEXPECTED_AZURE_SESSION"):
                    canary.readback(self.env, self.claims)
            az.assert_called_once_with("account", "show")
            get.assert_not_called()
        changes = {
            "id": "/other/resource", "name": "master-data-structure-sea-9c4e0d0d", "state": "Stopped",
            "defaultHost": "master-data-structure-sea-9c4e0d0d.azurewebsites.net", "hostNames": [canary.DEFAULT_HOST],
        }
        for key, value in changes.items():
            with self.subTest(key=key), patch.object(canary, "az_json", side_effect=[self.account, dict(self.site, **{key: value})]):
                with patch.object(canary, "get") as get, self.assertRaisesRegex(canary.Refusal, "UNEXPECTED_AZURE_SITE"):
                    canary.readback(self.env, self.claims)
            get.assert_not_called()

    def test_refuses_unready_or_wrong_release(self):
        responses = [(b'{"ok":false,"status":"starting"}', self.release.encode(), "FOLIO_NOT_READY"),
                     (b'{"ok":true,"status":"ready"}', b"d" * 40, "UNEXPECTED_LIVE_RELEASE")]
        for ready, release, reason in responses:
            with self.subTest(reason=reason), patch.object(canary, "az_json", side_effect=[self.account, self.site]):
                with patch.object(canary, "get", side_effect=[ready, release]), self.assertRaisesRegex(canary.Refusal, reason):
                    canary.readback(self.env, self.claims)

    def test_http_redirect_is_not_followed(self):
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                paths.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/other")
                self.end_headers()

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                with self.assertRaises(HTTPError) as refused:
                    canary.get(f"http://127.0.0.1:{server.server_port}/read", 1024)
                self.assertEqual(refused.exception.code, 302)
                refused.exception.close()
                self.assertEqual(paths, ["/read"])
            finally:
                server.shutdown()
                worker.join()

    def test_mutation_operations_refuse_at_entry(self):
        for operation in ("deploy-candidate", "rollback-accepted-release", "persist-accepted-release"):
            with self.subTest(operation=operation), patch.object(sys, "argv", ["canary", operation]):
                with patch.object(canary, "az_json") as az, patch.object(sys, "stderr"):
                    self.assertEqual(canary.main(), 1)
                az.assert_not_called()
