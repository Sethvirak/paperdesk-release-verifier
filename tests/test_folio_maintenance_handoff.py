import hashlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import folio_maintenance_handoff as gate
from folio_single_onedeploy import PLAN_SCOPE

BASE = "1" * 40
TARGET = "2" * 40
DEPLOYMENT = "11111111-1111-1111-1111-111111111111"
OTHER_DEPLOYMENT = "22222222-2222-2222-2222-222222222222"
NOW = datetime(2026, 1, 1, 12, 22, tzinfo=timezone.utc)
SITE = "/subscriptions/fixture/resourceGroups/fixture/providers/Microsoft.Web/sites/fixture"


def serialized(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def evidence():
    candidate_zip, rollback_zip = b"synthetic candidate ZIP bytes", b"synthetic rollback ZIP bytes"
    baseline = {
        "schemaVersion": 1, "releaseSha": BASE, "deploymentId": DEPLOYMENT,
        "readyAt": "2026-01-01T12:01:00Z", "readyOrigins": list(gate.HOSTS),
    }
    migration = {
        "schemaVersion": 1, "baselineReleaseSha": BASE, "candidateSha": TARGET, "deploymentId": DEPLOYMENT,
        "planSha256": "a" * 64, "beforeSchemaContractSha256": "b" * 64, "afterSchemaContractSha256": "c" * 64,
        "committedAt": "2026-01-01T12:20:00Z", "writersPausedSince": "2026-01-01T12:05:00Z",
        "runtimeSessions": 0, "state": "committed",
    }
    rollback = {
        "schemaVersion": 1, "releaseSha": BASE, "deploymentId": DEPLOYMENT,
        "zipSha256": digest(rollback_zip), "schemaContractSha256": "b" * 64,
        "acceptedAt": "2026-01-01T11:55:00Z", "status": "accepted",
    }
    plan = {
        "schemaVersion": 1, "releasePlan": {
            **PLAN_SCOPE, "operation": "deploy", "candidateSha": TARGET, "expectedLiveSha": BASE,
            "expectedDeploymentId": DEPLOYMENT, "schemaCompatible": True, "sourceRunId": "100",
            "sourceRunAttempt": "2", "archiveSha256": "d" * 64,
            "notBefore": "2026-01-01T12:00:00Z", "expiresAt": "2026-01-01T12:40:00Z",
        },
        "preparedZipSha256": digest(candidate_zip), "rollbackZipSha256": digest(rollback_zip),
        "migrationPlanSha256": "a" * 64, "beforeSchemaContractSha256": "b" * 64,
        "afterSchemaContractSha256": "c" * 64, "baselineReceiptSha256": digest(serialized(baseline)),
        "migrationReceiptSha256": digest(serialized(migration)), "rollbackReceiptSha256": digest(serialized(rollback)),
    }
    return plan, baseline, migration, rollback, candidate_zip, rollback_zip


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.baseline, self.migration, self.rollback, self.candidate_zip, self.rollback_zip = evidence()
        self.approval = {"schemaVersion": 1, "approval": {"planSha256": gate.handoff_digest(self.plan)}}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.files = [
            self.write("plan.json", serialized(self.plan)), self.write("baseline.json", serialized(self.baseline)),
            self.write("migration.json", serialized(self.migration)), self.write("rollback.json", serialized(self.rollback)),
            self.write("candidate.zip", self.candidate_zip), self.write("rollback.zip", self.rollback_zip),
        ]
        self.approval_file = self.write("checked-in-approval.json", serialized(self.approval))

    def write(self, name, raw):
        file = self.root / name
        file.write_bytes(raw)
        return file

    def test_exact_approval_and_every_private_file_before_readback(self):
        with (
            patch.object(gate, "APPROVAL", self.approval_file),
            patch.object(gate, "utc_now", return_value=NOW),
            patch.object(gate, "require_readback") as readback,
        ):
            result = gate.check_handoff(*self.files, {"reader": "fixture"})
        readback.assert_called_once_with({"reader": "fixture"}, DEPLOYMENT)
        self.assertEqual(result["status"], "MAINTENANCE_READBACK_VERIFIED")
        self.assertEqual(result["scope"], "read-only; transfer and activation require separate authorization")
        self.assertNotIn("publish_authorized", result)

    def test_null_approval_cannot_trigger_readback(self):
        empty = self.write("empty-approval.json", serialized({"schemaVersion": 1, "approval": None}))
        with (
            patch.object(gate, "APPROVAL", empty),
            patch.object(gate, "require_readback") as readback,
            self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_APPROVAL_MISSING"),
        ):
            gate.check_handoff(*self.files, {})
        readback.assert_not_called()

    def test_every_changed_receipt_and_package_stops_before_readback(self):
        with patch.object(gate, "APPROVAL", self.approval_file), patch.object(gate, "utc_now", return_value=NOW):
            for position in range(1, len(self.files)):
                with self.subTest(position=position), patch.object(gate, "require_readback") as readback:
                    supplied = self.files.copy()
                    supplied[position] = self.write("different", b"{}")
                    with self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_(RECEIPT|PACKAGE)_DIGEST_MISMATCH"):
                        gate.check_handoff(*supplied, {})
                    readback.assert_not_called()

    def test_previous_ready_state_writer_drain_schema_and_rollback_are_all_bound(self):
        for document, field, wrong, refused in [
            (self.baseline, "releaseSha", TARGET, "READY_BASELINE_IDENTITY_MISMATCH"),
            (self.baseline, "readyOrigins", list(reversed(gate.HOSTS)), "READY_BASELINE_IDENTITY_MISMATCH"),
            (self.migration, "deploymentId", OTHER_DEPLOYMENT, "MIGRATION_RECEIPT_IDENTITY_MISMATCH"),
            (self.migration, "state", "prepared", "MIGRATION_RECEIPT_IDENTITY_MISMATCH"),
            (self.migration, "afterSchemaContractSha256", "a" * 64, "MIGRATION_RECEIPT_IDENTITY_MISMATCH"),
            (self.migration, "runtimeSessions", 1, "RUNTIME_WRITERS_NOT_DRAINED"),
            (self.migration, "runtimeSessions", False, "RUNTIME_WRITERS_NOT_DRAINED"),
            (self.rollback, "releaseSha", TARGET, "ROLLBACK_ACCEPTANCE_IDENTITY_MISMATCH"),
            (self.rollback, "status", "proposed", "ROLLBACK_ACCEPTANCE_IDENTITY_MISMATCH"),
            (self.rollback, "acceptedAt", "2026-01-01T12:12:00Z", "ROLLBACK_ACCEPTED_AFTER_WRITERS_PAUSED"),
            (self.migration, "writersPausedSince", "2026-01-01T12:00:00Z", "INVALID_MAINTENANCE_EVIDENCE_ORDER"),
        ]:
            with self.subTest(field=field, wrong=wrong):
                old = document[field]
                document[field] = wrong
                try:
                    with self.assertRaisesRegex(gate.Refusal, refused):
                        gate.require_receipts(self.plan, self.baseline, self.migration, self.rollback, NOW)
                finally:
                    document[field] = old

    def test_signed_plan_must_be_exact_and_cannot_extend_window(self):
        changed = {**self.plan, "preparedZipSha256": "9" * 64}
        with self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_APPROVAL_DIGEST_MISMATCH"):
            gate.require_maintenance_approval(changed, self.approval, NOW)
        with self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_PLAN_WINDOW_TOO_LONG"):
            gate.handoff_digest({**self.plan, "releasePlan": {
                **self.plan["releasePlan"], "expiresAt": "2026-01-01T13:01:00Z",
            }})
        with self.assertRaisesRegex(gate.Refusal, "ROLLBACK_PACKAGE_MUST_BE_DISTINCT"):
            gate.handoff_digest({**self.plan, "rollbackZipSha256": self.plan["preparedZipSha256"]})

    def test_evidence_expiring_during_readback_cannot_succeed(self):
        with (
            patch.object(gate, "APPROVAL", self.approval_file),
            patch.object(gate, "utc_now", side_effect=[NOW, NOW, datetime(2026, 1, 1, 12, 40, tzinfo=timezone.utc)]),
            patch.object(gate, "require_readback") as readback,
            self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_APPROVAL_OUTSIDE_WINDOW"),
        ):
            gate.check_handoff(*self.files, {})
        readback.assert_called_once()

    def test_revoking_approval_during_observation_stops_admission(self):
        def revoke(_env, _deployment):
            self.approval_file.write_bytes(serialized({"schemaVersion": 1, "approval": None}))

        with (
            patch.object(gate, "APPROVAL", self.approval_file),
            patch.object(gate, "utc_now", return_value=NOW),
            patch.object(gate, "require_readback", side_effect=revoke),
            self.assertRaisesRegex(gate.Refusal, "MAINTENANCE_APPROVAL_CHANGED"),
        ):
            gate.check_handoff(*self.files, {})

    def test_migration_receipt_age_is_checked_even_inside_the_plan_window(self):
        self.migration["committedAt"] = "2026-01-01T12:09:00Z"
        later = datetime(2026, 1, 1, 12, 30, tzinfo=timezone.utc)
        with self.assertRaisesRegex(gate.Refusal, "MIGRATION_RECEIPT_EXPIRED"):
            gate.require_receipts(self.plan, self.baseline, self.migration, self.rollback, later)

    def test_duplicate_json_member_is_rejected(self):
        file = self.write("duplicate.json", b'{"schemaVersion":1,"approval":null,"approval":{}}')
        with self.assertRaisesRegex(gate.Refusal, "DUPLICATE_JSON_FIELD"):
            gate.read_document(file)


def azure_config(startup=gate.STARTUP, site=SITE):
    return {"id": site + "/config/web", "properties": {"appCommandLine": startup}}


class ReadbackTests(unittest.TestCase):
    def test_both_origins_and_both_sides_of_readback_are_checked(self):
        with (
            patch.object(gate, "verify_site", return_value=SITE),
            patch.object(gate, "active_deployment", return_value=DEPLOYMENT) as deployment,
            patch.object(gate, "az_json", return_value=azure_config()) as azure,
            patch.object(gate, "maintenance_probe") as probe,
        ):
            gate.require_readback({}, DEPLOYMENT)
        self.assertEqual(deployment.call_count, 2)
        self.assertEqual(azure.call_count, 2)
        self.assertTrue(all(call.args[:3] == ("rest", "--method", "get") for call in azure.call_args_list))
        self.assertEqual(
            [call.args[:3] for call in probe.call_args_list],
            [(host, path, status) for host in gate.HOSTS for path, status in
             [("/api/health/live", 200), ("/api/health/ready", 503), ("/api/runtime-release-sha", 503)]],
        )

    def test_startup_and_active_deployment_drift_are_refused(self):
        for configs, deployments, refused in (
            ([azure_config(startup="npm start")], [DEPLOYMENT], "MAINTENANCE_STARTUP_COMMAND_MISMATCH"),
            ([azure_config(site=SITE + "-other")], [DEPLOYMENT], "MAINTENANCE_CONFIG_SITE_MISMATCH"),
            ([azure_config(), azure_config(startup="npm start")], [DEPLOYMENT], "MAINTENANCE_STARTUP_COMMAND_MISMATCH"),
            ([azure_config()] * 2, [DEPLOYMENT, OTHER_DEPLOYMENT], "MAINTENANCE_DEPLOYMENT_CHANGED"),
        ):
            with (
                self.subTest(refused=refused),
                patch.object(gate, "verify_site", return_value=SITE),
                patch.object(gate, "az_json", side_effect=configs),
                patch.object(gate, "active_deployment", side_effect=deployments),
                patch.object(gate, "maintenance_probe"),
                self.assertRaisesRegex(gate.Refusal, refused),
            ):
                gate.require_readback({}, DEPLOYMENT)

    def test_probe_checks_the_503_response_instead_of_accepting_unavailability(self):
        response_headers = Message()
        response_headers["X-PaperDesk-Maintenance"] = "schema-cutover"
        response_headers["Content-Type"] = "application/json"
        response_headers["Cache-Control"] = "no-store"
        maintenance = {"ok": False, "code": "SCHEMA_CUTOVER_MAINTENANCE"}
        url = f"https://{gate.DEFAULT_HOST}/api/health/ready"
        for status, body, header_change, refused in (
            (503, maintenance, {}, None),
            (503, {"ok": False, "code": "upstream-failure"}, {}, "INVALID_MAINTENANCE_HTTP_BODY"),
            (503, {**maintenance, "ok": 0}, {}, "INVALID_MAINTENANCE_HTTP_BODY"),
            (503, maintenance, {"Age": "20"}, "INVALID_MAINTENANCE_HTTP_HEADERS"),
            (500, maintenance, {}, "UNEXPECTED_MAINTENANCE_HTTP_STATUS"),
        ):
            headers = Message()
            for name, value in list(response_headers.items()) + list(header_change.items()):
                headers[name] = value
            response = HTTPError(url, status, "fixture", headers, io.BytesIO(serialized(body)))
            with self.subTest(status=status, refused=refused), patch.object(gate, "build_opener") as opener:
                opener.return_value.open.side_effect = response
                if refused:
                    with self.assertRaisesRegex(gate.Refusal, refused):
                        gate.maintenance_probe(gate.DEFAULT_HOST, "/api/health/ready", 503, maintenance)
                else:
                    gate.maintenance_probe(gate.DEFAULT_HOST, "/api/health/ready", 503, maintenance)
                    request = opener.return_value.open.call_args.args[0]
                    self.assertEqual(request.get_method(), "GET")
                    self.assertEqual(request.full_url, url)

    def test_restricted_policy_binds_the_exact_site_audience_and_allowed_identities(self):
        tenant = "55555555-0000-0000-0000-000000000001"
        app = "55555555-0000-0000-0000-000000000002"
        principals = ["55555555-0000-0000-0000-000000000003", "55555555-0000-0000-0000-000000000004"]
        env = {gate.PROBE_AUDIENCE_ENV: f"api://{app}", gate.PROBE_PRINCIPALS_ENV: ",".join(principals)}
        policy = {"allowedPrincipals": {"identities": principals}}
        config = {"id": SITE + "/config/authsettingsV2", "properties": {
            "platform": {"enabled": True},
            "globalValidation": {"requireAuthentication": True, "unauthenticatedClientAction": "Return401"},
            "httpSettings": {"requireHttps": True},
            "identityProviders": {"azureActiveDirectory": {
                "enabled": True, "registration": {"clientId": app,
                                                   "openIdIssuer": f"https://login.microsoftonline.com/{tenant}/v2.0"},
                "validation": {"allowedAudiences": [app], "defaultAuthorizationPolicy": policy},
            }},
        }}
        with patch.object(gate, "azure_coordinates", return_value=(None, tenant, None)), \
             patch.object(gate, "az_json", return_value=config):
            gate.require_restricted_auth(SITE, env)
            for values in (principals[:1], [*principals, app]):
                policy["allowedPrincipals"]["identities"] = values
                with self.assertRaisesRegex(gate.Refusal, "FOLIO_MAINTENANCE_AUTH_POLICY_MISMATCH"):
                    gate.require_restricted_auth(SITE, env)
            recovery = "33333333-3333-4333-8333-333333333333"
            policy["allowedPrincipals"]["identities"] = [*principals, recovery]
            gate.require_restricted_auth(SITE, dict(env, FOLIO_RECOVERY_PROBE_PRINCIPAL=recovery))
            with self.assertRaisesRegex(gate.Refusal, "FOLIO_MAINTENANCE_AUTH_POLICY_MISMATCH"):
                gate.require_restricted_auth(SITE, env)


    def test_recovery_principal_is_exact_and_independently_enrolled(self):
        env = {gate.PROBE_PRINCIPALS_ENV: "11111111-1111-4111-8111-111111111111,22222222-2222-4222-8222-222222222222",
               "FOLIO_RECOVERY_PROBE_PRINCIPAL":"11111111-1111-4111-8111-111111111111"}
        with patch.object(gate, "probe_audience", return_value="fixture"):
            with self.assertRaisesRegex(gate.Refusal,"INVALID_FOLIO_RECOVERY_PROBE_PRINCIPAL"):
                gate.require_restricted_auth(SITE,env)

    def test_restricted_probes_keep_the_bearer_off_anonymous_requests(self):
        with patch.object(gate, "open_probe") as open_probe, patch.object(gate, "maintenance_probe") as marker:
            open_probe.return_value.__enter__.return_value.code = 401
            gate.require_maintenance_origins("head.body.signature")
        self.assertEqual([call.args for call in open_probe.call_args_list],
                         [(host, path) for host in gate.HOSTS for path in ("/", *gate.PROBE_PATHS)])
        self.assertEqual([call.args[0:2] for call in marker.call_args_list],
                         [(host, path) for host in gate.HOSTS for path in gate.PROBE_PATHS])
        self.assertTrue(all(call.args[-1] == "head.body.signature" for call in marker.call_args_list))

    def test_any_unrestricted_origin_stops_before_its_authorized_requests(self):
        with patch.object(gate, "open_probe") as open_probe, patch.object(gate, "maintenance_probe") as marker:
            statuses = iter([401] * 4 + [200])
            context = open_probe.return_value
            context.__enter__.side_effect = lambda: Mock(code=next(statuses))
            with self.assertRaisesRegex(gate.Refusal, "FOLIO_MAINTENANCE_ORIGIN_NOT_RESTRICTED"):
                gate.require_maintenance_origins("head.body.signature")
        self.assertEqual([call.args[0] for call in marker.call_args_list], [gate.HOSTS[0]] * 3)

    def test_bearer_is_limited_to_pinned_health_targets_and_redirects_fail(self):
        with patch.object(gate, "build_opener") as opener:
            for host, path in (("unapproved.invalid", gate.PROBE_PATHS[0]), (gate.DEFAULT_HOST, "/")):
                with self.assertRaisesRegex(gate.Refusal, "UNEXPECTED_MAINTENANCE_PROBE_TARGET"):
                    gate.open_probe(host, path, "head.body.signature")
            opener.assert_not_called()
            response = HTTPError("https://fixture.invalid", 302, "fixture", Message(), io.BytesIO())
            opener.return_value.open.side_effect = response
            with self.assertRaisesRegex(gate.Refusal, "UNEXPECTED_MAINTENANCE_HTTP_STATUS"):
                gate.maintenance_probe(gate.DEFAULT_HOST, gate.PROBE_PATHS[0], 200, {}, "head.body.signature")
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer head.body.signature")
            self.assertIsInstance(opener.call_args.args[1], gate.NoRedirect)

    def test_transport_failure_never_counts_as_maintenance(self):
        with patch.object(gate, "build_opener", return_value=Mock(open=Mock(side_effect=URLError("fixture")))):
            with self.assertRaises(URLError):
                gate.maintenance_probe(gate.DEFAULT_HOST, "/api/health/ready", 503, {"ok": False})


if __name__ == "__main__":
    unittest.main()
