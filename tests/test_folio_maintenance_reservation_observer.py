import json
import unittest
from unittest.mock import patch

from test_folio_maintenance_publisher import publisher
import folio_maintenance_reservation_observer as observer
from verify_folio_pilot_azure import Refusal


class ReservationProviderTests(unittest.TestCase):
    def setUp(self):
        self.sub = "9c4e0d0d-602f-4cde-84bd-337250e5b64c"
        self.group = f"/subscriptions/{self.sub}/resourceGroups/{publisher.GROUP}"
        self.environment = f"{self.group}/providers/Microsoft.App/managedEnvironments/{observer.ENVIRONMENT}"
        self.digest = "e" * 64
        self.scopes = {}
        self.names = {}
        self.observations = {}
        self.definitions = {}
        self.executions = {}
        self.results = {}
        self.log_queries = 0
        for role, (job, mode) in observer.JOBS.items():
            principal = f"11111111-0000-4000-8000-{'1' if role == 'writer' else '2'}00000000000"
            image = f"folioproofsea261216.azurecr.io/reservation-proof@sha256:{'1' if role == 'writer' else '2'}{'f' * 63}"
            job_id = f"{self.group}/providers/Microsoft.App/jobs/{job}"
            self.scopes[role] = {"image": image, "principalId": principal}
            self.names[role] = f"{job}-abcd123"
            self.observations[role] = {"principalId": principal, "observedAt": "2026-12-16T12:25:40Z"}
            self.definitions[job] = {
                "id": job_id, "identity": {"type": "SystemAssigned", "principalId": principal},
                "properties": {"environmentId": self.environment, "configuration": {
                    "triggerType": "Manual", "replicaRetryLimit": 0,
                    "manualTriggerConfig": {"parallelism": 1, "replicaCompletionCount": 1},
                }},
            }
            self.executions[self.names[role]] = {
                "name": self.names[role], "id": f"{job_id}/executions/{self.names[role]}",
                "properties": {
                    "status": "Succeeded", "startTime": "2026-12-16T12:25:25+00:00",
                    "endTime": "2026-12-16T12:26:25+00:00",
                    "template": {"containers": [{"name": "reservation-proof", "image": image, "args": [mode]}]},
                },
            }
            self.results[role] = [{
                "Log": json.dumps({"event": mode, "receipt": {"observation": self.observations[role],
                                                             "recordSha256": self.digest, "publishAuthorized": False}}),
            }]

    def azure(self, *args):
        if args[:3] == ("monitor", "log-analytics", "workspace"):
            return {"id": f"{self.group}/providers/Microsoft.OperationalInsights/workspaces/{observer.WORKSPACE}",
                    "customerId": "11111111-0000-4000-8000-300000000000"}
        if args[0] == "rest":
            name = args[-1].split("?")[0].rsplit("/", 1)[-1]
            return self.executions.get(name) or self.definitions[name]
        self.assertEqual(args[:3], ("monitor", "log-analytics", "query"))
        self.log_queries += 1
        query = args[-1]
        role = next(role for role, name in self.names.items() if name in query)
        self.assertIn(f"JobName == '{observer.JOBS[role][0]}'", query)
        self.assertIn(self.environment, query)
        self.assertIn(self.scopes[role]["image"], query)
        return self.results[role]

    def check(self, preflight_sha256=None):
        with patch.object(observer, "azure_coordinates", return_value=("fixture", "fixture", self.sub)):
            return observer.check_provider_receipts(
                {}, self.scopes, self.names, self.observations, self.digest, self.azure,
                preflight_sha256=preflight_sha256,
            )

    def test_genuine_provider_sources_match_both_records(self):
        self.assertEqual(self.check(), self.names)
        self.assertEqual(self.log_queries, 2)

    def test_writer_log_must_bind_the_exact_preflight(self):
        recorded = "b" * 64
        with self.assertRaisesRegex(Refusal, "FOLIO_AZURE_RESERVATION_RECEIPT_MISMATCH"):
            self.check(recorded)
        event = json.loads(self.results["writer"][0]["Log"])
        event["receipt"]["preflightSha256"] = recorded
        self.results["writer"] = [{"Log": json.dumps(event)}]
        self.assertEqual(self.check(recorded), self.names)
        with self.assertRaisesRegex(Refusal, "FOLIO_AZURE_RESERVATION_RECEIPT_MISMATCH"):
            self.check("c" * 64)

    def test_test_mode_or_mutable_execution_image_is_not_a_production_source(self):
        writer = self.executions[self.names["writer"]]["properties"]["template"]["containers"][0]
        writer["args"] = ["reserve"]
        with self.assertRaisesRegex(Refusal, "UNEXPECTED_FOLIO_RESERVATION_EXECUTION_SCOPE"):
            self.check()
        writer["args"] = ["production-reserve"]
        writer["image"] = "folioproofsea261216.azurecr.io/reservation-proof:latest"
        with self.assertRaisesRegex(Refusal, "UNEXPECTED_FOLIO_RESERVATION_EXECUTION_SCOPE"):
            self.check()
        self.assertEqual(self.log_queries, 0)

    def test_missing_duplicate_or_mismatched_azure_receipts_do_not_pass(self):
        correct = self.results["reader"]
        for result, reason in (
            ([], "FOLIO_AZURE_RESERVATION_LOG_NOT_UNIQUE"),
            (correct * 2, "FOLIO_AZURE_RESERVATION_LOG_NOT_UNIQUE"),
            ([{"Log": "{}"}], "FOLIO_AZURE_RESERVATION_RECEIPT_MISMATCH"),
        ):
            self.results["reader"] = result
            with self.subTest(result=result), self.assertRaisesRegex(Refusal, reason):
                self.check()

    def test_delayed_ingestion_retries_empty_only_with_a_shared_deadline(self):
        correct = self.results["reader"]
        self.results["reader"] = []
        elapsed = [0]

        def pause(seconds):
            elapsed[0] += seconds
            self.results["reader"] = correct

        with patch.object(observer, "azure_coordinates", return_value=("fixture", "fixture", self.sub)):
            result = observer.check_provider_receipts(
                {}, self.scopes, self.names, self.observations, self.digest, self.azure,
                ingestion_wait_seconds=20, clock=lambda: elapsed[0], pause=pause,
            )
        self.assertEqual(result, self.names)
        self.assertEqual(elapsed[0], 10)
        self.assertEqual(self.log_queries, 3)

        self.results["reader"] = []
        elapsed[0] = 0
        with patch.object(observer, "azure_coordinates", return_value=("fixture", "fixture", self.sub)):
            with self.assertRaisesRegex(Refusal, "FOLIO_AZURE_RESERVATION_LOG_NOT_UNIQUE"):
                observer.check_provider_receipts(
                    {}, self.scopes, self.names, self.observations, self.digest, self.azure,
                    ingestion_wait_seconds=20, clock=lambda: elapsed[0],
                    pause=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds),
                )
        self.assertEqual(elapsed[0], 20)
    def test_inspection_execution_is_never_a_production_reader_receipt(self):
        reader = self.executions[self.names["reader"]]["properties"]["template"]["containers"][0]
        reader["args"] = ["production-inspect"]
        with self.assertRaisesRegex(Refusal, "UNEXPECTED_FOLIO_RESERVATION_EXECUTION_SCOPE"):
            self.check()

    def test_case_escaped_or_unrelated_execution_names_never_reach_logs(self):
        self.names["writer"] = "folio-proof-review-reserve-abc' | project Log"
        with self.assertRaisesRegex(Refusal, "UNEXPECTED_FOLIO_RESERVATION_EXECUTION"):
            self.check()
        self.assertEqual(self.log_queries, 0)
