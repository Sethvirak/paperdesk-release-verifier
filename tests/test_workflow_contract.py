from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
SELF_TEST = ROOT / ".github" / "workflows" / "self-test.yml"
CONTROL = ROOT / ".github" / "workflows" / "azure-production-control.yml"
VERIFY = ROOT / ".github" / "workflows" / "verify-candidate.yml"
WATCHDOG = ROOT / ".github" / "workflows" / "accepted-release-deadline-watchdog.yml"
BASELINE = ROOT / ".github" / "workflows" / "initialize-watchdog-rollback-baseline.yml"
RECONCILIATION = ROOT / ".github" / "workflows" / "reconcile-watchdog-dispatch.yml"
CONTRACT = ROOT / "contracts" / "private_release_mailbox_contract.json"
PROVISIONING = ROOT / "evidence" / "private-release-provisioning-evidence.json"
LIVE_BOOTSTRAP_EVIDENCE = (
    ROOT
    / "evidence"
    / "live-production-baseline-70f3ac3065e3dfbf2cc49f8dff60840711348335.json"
)
MAILBOX = ROOT / "scripts" / "private_release_mailbox.py"
CONTROLLER = ROOT / "scripts" / "private_release_external_controller.py"
BRIDGE_RUNTIME = ROOT / "provider" / "private_release_bridge_runtime.py"
BRIDGE_AZURE = ROOT / "provider" / "private_release_bridge_azure.py"
V2_DOC = ROOT / "docs" / "private-release-mailbox-v2.md"
README = ROOT / "README.md"


MAPPING_ENTRY = re.compile(
    r"^(?P<indent> *)(?P<key>[A-Za-z0-9_-]+):(?:[ ]*(?P<value>.*))?$"
)


def mapping_block(source, path):
    """Return the bounds and indentation for one strict YAML mapping path."""
    lines = source.splitlines()
    start = 0
    end = len(lines)
    parent_indent = -2
    for key in path:
        expected_indent = parent_indent + 2
        matches = []
        for index in range(start, end):
            line = lines[index]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
                raise AssertionError("workflow mappings must use spaces, not tabs")
            match = MAPPING_ENTRY.match(line)
            if (
                match
                and len(match.group("indent")) == expected_indent
                and match.group("key") == key
            ):
                matches.append((index, match))
        if len(matches) != 1:
            raise AssertionError(
                f"expected one mapping key {'/'.join(path)!r}; found {len(matches)} for {key!r}"
            )
        index, match = matches[0]
        if (match.group("value") or "").strip():
            raise AssertionError(f"workflow key {'/'.join(path)!r} must contain a mapping")
        block_end = end
        for candidate in range(index + 1, end):
            line = lines[candidate]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if len(line) - len(line.lstrip(" ")) <= expected_indent:
                block_end = candidate
                break
        start = index + 1
        end = block_end
        parent_indent = expected_indent
    return lines, start, end, parent_indent


def direct_mapping(source, path, *, require_scalar_values=False):
    lines, start, end, parent_indent = mapping_block(source, path)
    result = {}
    child_indent = parent_indent + 2
    for index in range(start, end):
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = MAPPING_ENTRY.match(line)
        if not match or len(match.group("indent")) != child_indent:
            continue
        key = match.group("key")
        if key in result:
            raise AssertionError(f"duplicate workflow mapping key {'/'.join((*path, key))!r}")
        value = (match.group("value") or "").strip()
        if require_scalar_values and not value:
            raise AssertionError(f"workflow mapping key {'/'.join((*path, key))!r} must be scalar")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        result[key] = value or None
    if not result:
        raise AssertionError(f"workflow mapping {'/'.join(path)!r} must not be empty")
    return result


def workflow_step(source, name):
    match = re.search(
        rf"(?s)^      - name: {re.escape(name)}\n.*?(?=^      - name:|\Z)",
        source,
        flags=re.M,
    )
    if match is None:
        raise AssertionError(f"workflow step {name!r} was not found")
    return match.group(0)


def operation_coordinate_guard(source, operation):
    step = workflow_step(
        source, "Validate immutable caller and operation coordinates before OIDC"
    )
    match = re.search(
        rf"(?ms)^            {re.escape(operation)}\)\n(?P<body>.*?)^              ;;$",
        step,
    )
    if match is None:
        raise AssertionError(f"workflow operation {operation!r} guard was not found")
    return "set -euo pipefail\n" + textwrap.dedent(match.group("body"))


def function_source(source, name):
    match = re.search(
        rf"(?ms)^def {re.escape(name)}\(.*?(?=^def |^class |\Z)", source
    )
    if match is None:
        raise AssertionError(f"function {name!r} was not found")
    return match.group(0)


class WorkflowContractTests(unittest.TestCase):
    def workflow(self, path):
        source = path.read_text(encoding="utf-8")
        self.assertTrue(direct_mapping(source, ("jobs",)), path)
        return source

    def test_all_actions_are_immutable_full_sha_pinned(self):
        for path in (CONTROL, VERIFY, WATCHDOG, BASELINE, RECONCILIATION):
            source = self.workflow(path)
            actions = re.findall(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", source, flags=re.M)
            self.assertTrue(actions, path)
            for action in actions:
                self.assertRegex(action, r"^[^@\s]+@[0-9a-f]{40}$", action)

    def test_self_test_credential_scan_is_fail_closed(self):
        source = self.workflow(SELF_TEST)
        step = workflow_step(source, "Reject application/data/credential material")
        self.assertIn(
            "git grep --quiet --extended-regexp -e '-----BEGIN",
            step,
        )
        self.assertNotRegex(step, r"git grep[^\n]*\|\| true")
        self.assertNotIn("credential_matches", step)
        self.assertNotIn("printf '%s", step)
        self.assertIn("echo 'credential material detected' >&2", step)
        self.assertIn('test "${grep_status}" -eq 1', step)

    def test_artifact_verifier_remains_read_only_and_cloud_free(self):
        source = self.workflow(VERIFY)
        self.assertEqual(
            direct_mapping(source, ("permissions",), require_scalar_values=True),
            {"actions": "read", "contents": "read"},
        )
        for forbidden in ("id-token", "azure/login", "environment:", "az ", "Microsoft.Web"):
            self.assertNotIn(forbidden, source)

    def test_candidate_profile_is_selected_before_hostile_download(self):
        source = self.workflow(VERIFY)
        declaration = direct_mapping(source, ("on", "workflow_call", "inputs", "storage_profile"))
        self.assertEqual(declaration["type"], "string")
        self.assertEqual(declaration["default"], "legacy")
        step = workflow_step(source, "Reconstruct isolated expected runtime before hostile download")
        self.assertIn("STORAGE_PROFILE: ${{ inputs.storage_profile }}", step)
        self.assertLess(source.index(step), source.index("Download unverified producer artifact as hostile input"))
        self.assertIn('--capture-input-manifest "${expected_input}" ' + chr(92) + '\n'
                      '            --storage-profile "${STORAGE_PROFILE}"', step)
        self.assertIn('--input-manifest "${expected_input}"', step)
        self.assertIn("--no-execute-dependencies", step)
        self.assertNotIn("paperdesk-hostile-candidate", step)
        guard = re.search(r'(?ms)^          case "\$\{STORAGE_PROFILE\}" in.*?^          esac$', step)
        self.assertIsNotNone(guard)
        self.assertLess(step.index(guard.group(0)), step.index("--capture-input-manifest"))
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        for profile, success in (("legacy", True), ("postgres-drive-blob-free-v1", True),
                                 ("", False), ("other", False), ("legacy\n", False), ("legacy; exit 0", False)):
            with self.subTest(profile=profile):
                result = subprocess.run([bash, "-c", guard.group(0)],
                                        env={**os.environ, "STORAGE_PROFILE": profile},
                                        capture_output=True, check=False)
                self.assertEqual(result.returncode == 0, success)

    def test_candidate_receipt_verifier_ref_tracks_the_exact_control_workflow_sha(self):
        source = self.workflow(CONTROL)
        dynamic_ref = (
            "Sethvirak/paperdesk-release-verifier/.github/workflows/"
            "verify-candidate.yml@${{ job.workflow_sha }}"
        )
        self.assertEqual(source.count(dynamic_ref), 2)
        self.assertIsNone(
            re.search(
                r"verify-candidate\.yml@[0-9a-f]{40}",
                source,
            )
        )

    def test_registry_preflight_reuses_production_caller_and_exact_path_resolution(self):
        source = self.workflow(CONTROL)
        self.assertIn(
            "Release-state read-only registry bridge preflight", source
        )
        self.assertNotIn("description: Read-only registry bridge preflight", source)
        coordinate = workflow_step(
            source, "Validate immutable caller and operation coordinates before OIDC"
        )
        self.assertIn("registry-bridge-preflight)", coordinate)
        self.assertIn('test "${GITHUB_WORKFLOW_REF}" = "${production_workflow_ref}"', coordinate)
        self.assertEqual(
            set(re.findall(r'expected_caller_workflow_id="([0-9]+)"', coordinate)),
            {"306965591", "340547201", "334414600"},
        )

        mailbox = MAILBOX.read_text(encoding="utf-8")
        resolver = function_source(mailbox, "resolve_current_accepted")
        self.assertIn('strict_blob=f"v2/accepted/{source_sha}/manifest.json"', resolver)
        self.assertIn(
            'bootstrap_blob=f"v2/accepted/{source_sha}/bootstrap-consumed/manifest.json"',
            resolver,
        )
        self.assertEqual(resolver.count("_read_current("), 2)
        for forbidden in ("list_blobs", ".list(", "walk_blobs", "iter_blobs"):
            self.assertNotIn(forbidden, resolver.lower())
        self.assertIn("accepted-current-ambiguous", resolver)
        self.assertIn("accepted-current-absent", resolver)

        external = CONTROLLER.read_text(encoding="utf-8")
        self.assertIn(
            'request["operation"]=="registry-bridge-preflight" and activate', external
        )
        runtime = BRIDGE_RUNTIME.read_text(encoding="utf-8")
        preflight_branch = runtime.split(
            'if operation=="registry-bridge-preflight":', 1
        )[1].split('elif operation=="bootstrap-prepare":', 1)[0]
        self.assertIn("production_activation.observe", preflight_branch)
        self.assertNotIn("activation_fence", preflight_branch)

        for document in (
            README.read_text(encoding="utf-8"),
            V2_DOC.read_text(encoding="utf-8"),
        ):
            normalized_document = " ".join(document.split())
            self.assertIn("release-state read-only", normalized_document)
            for transient in (
                "controller lease",
                "mailbox request/result",
                "temporary bridge App Settings",
                "starts and stops the exact WebJob",
            ):
                self.assertIn(transient, normalized_document)

    def test_activation_variable_preserves_exact_canonical_bytes(self):
        source = self.workflow(CONTROL)
        exact_write = (
            "printf '%s' \"${PRIVATE_RELEASE_ACTIVATION_JSON}\" > \"${activation}\""
        )
        newline_write = (
            "printf '%s\\n' \"${PRIVATE_RELEASE_ACTIVATION_JSON}\" > \"${activation}\""
        )
        self.assertEqual(source.count(exact_write), 2)
        self.assertNotIn(newline_write, source)

        external = CONTROLLER.read_text(encoding="utf-8")
        self.assertIn(
            'activation_raw=Path(args.activation).read_text(encoding="utf-8")',
            external,
        )
        self.assertGreaterEqual(external.count("raw_document=activation_raw"), 2)

    def test_public_receipt_retains_exact_release_descriptors(self):
        source = self.workflow(CONTROL)
        receipt = workflow_step(source, "Create bounded control receipt")
        self.assertIn("--arg schemaVersion '6'", receipt)
        self.assertIn('--arg candidateRunId "${CANDIDATE_RUN_ID}"', receipt)
        self.assertIn('--arg candidateRunAttempt "${CANDIDATE_RUN_ATTEMPT}"', receipt)
        for field in ("acceptedBaseline", "pendingRelease", "consumedMarker"):
            self.assertIn(f"--argjson {field}", receipt)
            self.assertIn(field, receipt)
        self.assertIn('keys == ["acceptedBaseline","consumedMarker","pendingRelease"]', receipt)
        self.assertIn('keys == ["blob","etag","sha256","size","versionId"]', receipt)
        self.assertIn(
            "A successful registry operation must retain exact accepted/pending/consumed descriptors.",
            receipt,
        )
        self.assertIn("registry-bridge-preflight", receipt)
        self.assertIn("bootstrap-consumed/manifest.json", receipt)
        self.assertIn(
            'or .acceptedBaseline.blob == "v2/accepted/70f3ac3065e3dfbf2cc49f8dff60840711348335/bootstrap-consumed/manifest.json"',
            receipt,
        )
        self.assertNotIn('(bootstrap-consumed/)?manifest', receipt)

    def test_candidate_and_rollback_accept_only_exact_bootstrap_or_strict_paths(self):
        bash = shutil.which("bash")
        if bash is None and os.name == "nt":
            git_bash = Path("C:/Program Files/Git/bin/bash.exe")
            if git_bash.is_file():
                bash = str(git_bash)
        if bash is None:
            self.skipTest("Bash is required to exercise the actual workflow guards")

        workflow = self.workflow(CONTROL)
        bootstrap_sha = "70f3ac3065e3dfbf2cc49f8dff60840711348335"
        candidate_sha = "a" * 40
        strict_sha = "b" * 40
        bootstrap = f"v2/accepted/{bootstrap_sha}/bootstrap-consumed/manifest.json"
        strict = f"v2/accepted/{strict_sha}/manifest.json"
        workflow_ref = (
            "Sethvirak/MasterDataStructure/.github/workflows/"
            "main_master-data-structure-sea-9c4e0d0d.yml@refs/heads/main"
        )

        def check(operation, *, source_sha, accepted_blob, accepted_run="", **changes):
            values = {
                "GITHUB_WORKFLOW_REF": workflow_ref,
                "production_workflow_ref": workflow_ref,
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "SOURCE_SHA": source_sha,
                "SOURCE_RUN_ID": "31845287909" if source_sha == bootstrap_sha else "12345",
                "SOURCE_RUN_ATTEMPT": "1",
                "VERIFIED_ARTIFACT_NAME": f"paperdesk-azure-runtime-verified-{source_sha}",
                "VERIFICATION_RECEIPT_NAME": f"paperdesk-candidate-verification-receipt-{source_sha}",
                "VERIFICATION_RECEIPT_SHA256": "0" * 64,
                "LOGICAL_OPERATION_ID": "1" * 64,
                "ACCEPTED_MANIFEST_BLOB": accepted_blob,
                "ACCEPTED_MANIFEST_VERSION_ID": "20260929",
                "ACCEPTED_MANIFEST_SHA256": "2" * 64,
                "ACCEPTED_MANIFEST_SIZE": "123",
                "ACCEPTED_MANIFEST_ETAG": '"etag"',
                "ACCEPTANCE_RUN_ID": accepted_run,
                "ACCEPTANCE_RUN_ATTEMPT": "1" if accepted_run else "",
                "ACCEPTANCE_WORKFLOW_REF": (
                    "Sethvirak/MasterDataStructure/.github/workflows/"
                    f"main_master-data-structure-sea-9c4e0d0d.yml@{source_sha}"
                ) if accepted_run else "",
                "PRODUCTION_ACCEPTANCE_RECEIPT_NAME": (
                    f"paperdesk-production-acceptance-receipt-{source_sha}"
                ) if accepted_run else "",
                "PRODUCTION_ACCEPTANCE_RECEIPT_SHA256": "3" * 64 if accepted_run else "",
            }
            values.update(changes)
            result = subprocess.run(
                [bash, "-c", operation_coordinate_guard(workflow, operation)],
                env={**os.environ, **values},
                capture_output=True,
                text=True,
                check=False,
            )
            return result.returncode == 0

        self.assertTrue(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=bootstrap))
        self.assertTrue(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=strict))
        self.assertFalse(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=f"v2/accepted/{strict_sha}/bootstrap-consumed/manifest.json"))
        self.assertFalse(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=f"v2/accepted/{strict_sha}/extra/manifest.json"))
        self.assertFalse(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=bootstrap, ACCEPTED_MANIFEST_VERSION_ID=""))
        self.assertFalse(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=bootstrap, ACCEPTED_MANIFEST_VERSION_ID="a" * 257))
        self.assertFalse(check("deploy-candidate", source_sha=candidate_sha, accepted_blob=bootstrap, ACCEPTED_MANIFEST_SHA256="bad"))

        self.assertTrue(check("rollback-accepted-release", source_sha=bootstrap_sha, accepted_blob=bootstrap))
        self.assertFalse(check("rollback-accepted-release", source_sha=bootstrap_sha, accepted_blob=bootstrap, accepted_run="45678"))
        self.assertFalse(check("rollback-accepted-release", source_sha=bootstrap_sha, accepted_blob=bootstrap, SOURCE_RUN_ID="12345"))
        self.assertFalse(check("rollback-accepted-release", source_sha=strict_sha, accepted_blob=bootstrap))
        self.assertTrue(check("rollback-accepted-release", source_sha=strict_sha, accepted_blob=strict, accepted_run="45678"))
        self.assertFalse(check("rollback-accepted-release", source_sha=strict_sha, accepted_blob=strict))
        self.assertFalse(check("rollback-accepted-release", source_sha=strict_sha, accepted_blob=strict, accepted_run="12345"))
        self.assertFalse(check("rollback-accepted-release", source_sha=strict_sha, accepted_blob=f"v2/accepted/{strict_sha}/nested/manifest.json", accepted_run="45678"))

    def test_persistence_keeps_source_deployment_acceptance_and_evidence_runs_distinct(self):
        source = self.workflow(CONTROL)
        inputs = direct_mapping(source, ("on", "workflow_call", "inputs"))
        self.assertIn("candidate_run_id", inputs)
        self.assertIn("candidate_run_attempt", inputs)

        coordinate = workflow_step(
            source, "Validate immutable caller and operation coordinates before OIDC"
        )
        for marker in (
            '[[ "${CANDIDATE_RUN_ID}" =~ ^[1-9][0-9]*$ ]]',
            '[[ "${CANDIDATE_RUN_ATTEMPT}" =~ ^[1-9][0-9]*$ ]]',
            'test "${CANDIDATE_RUN_ID}" != "${SOURCE_RUN_ID}"',
            'test "${CANDIDATE_RUN_ID}" != "${ACCEPTANCE_RUN_ID}"',
            'test "${EVIDENCE_RUN_ID}" != "${CANDIDATE_RUN_ID}"',
            'test "${GITHUB_RUN_ID}" != "${CANDIDATE_RUN_ID}"',
            'test -z "${CANDIDATE_RUN_ID}${CANDIDATE_RUN_ATTEMPT}"',
        ):
            self.assertIn(marker, coordinate)

        resolver = workflow_step(
            source, "Resolve exact accepted-release artifact identities and digests"
        )
        self.assertIn(
            'resolve_artifact "${CANDIDATE_RUN_ID}" "${CANDIDATE_RUN_ATTEMPT}" "paperdesk-deployment-coordinate-receipt-${SOURCE_SHA}" deployment',
            resolver,
        )
        self.assertIn("Deploy exact candidate pending final acceptance", resolver)

        deployment_download = workflow_step(
            source, "Download exact deployment-coordinate receipt"
        )
        self.assertIn("run-id: ${{ inputs.candidate_run_id }}", deployment_download)
        deployment_validation = workflow_step(
            source, "Validate deployment-coordinate receipt before registry bridge activation"
        )
        for field in (
            "candidateSourceRunId", "candidateSourceRunAttempt",
            "deploymentRunId", "deploymentRunAttempt", "candidateRuntimeSha256",
        ):
            self.assertIn(field, deployment_validation)
        self.assertIn('cmp --silent "${receipt}" "${expected}"', deployment_validation)

        acceptance_validation = workflow_step(
            source, "Validate production-acceptance receipt before registry bridge activation"
        )
        self.assertIn('and .candidateRunId == $candidateRunId', acceptance_validation)
        self.assertIn('and .candidateRunAttempt == $candidateRunAttempt', acceptance_validation)
        self.assertNotIn('and .candidateRunId == $sourceRunId', acceptance_validation)

        builder = workflow_step(source, "Build deterministic bounded registry transfer request")
        for flag in (
            "--candidate-run-id", "--candidate-run-attempt", "--deployment-workflow-ref",
            "--deployment-coordinate-receipt", "--deployment-coordinate-artifact-id",
            "--deployment-coordinate-artifact-name", "--deployment-coordinate-artifact-digest",
        ):
            self.assertIn(flag, builder)

        mailbox = workflow_step(
            source, "Persist or recover release exclusively through the signed private mailbox"
        )
        self.assertIn('"schemaVersion":2', mailbox)
        self.assertIn('"candidateRunId":os.environ["CANDIDATE_RUN_ID"] if operation=="persist-accepted-release" else None', mailbox)
        self.assertIn('"candidateRunAttempt":os.environ["CANDIDATE_RUN_ATTEMPT"] if operation=="persist-accepted-release" else None', mailbox)

    def test_private_release_v2_is_dormant_until_s2_evidence_and_fic_repin(self):
        contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
        # This is the caller gate. Genuine S2 provisioning is already
        # "activated" while this separate contract stays dormant; the terminal
        # receipt and FIC validators admit that evidence, not this static guard.
        self.assertEqual(contract["status"], "source-dormant")
        self.assertTrue(contract["activation"])
        self.assertTrue(all(value is None for value in contract["activation"].values()))
        self.assertIsNone(contract["activation"]["mergedControlWorkflowSha"])
        self.assertIsNone(contract["activation"]["bridgePackageSourceSha"])

        baseline = contract["fixed"]["bootstrapBaseline"]
        self.assertIn("oneDeployInvariant", baseline)
        self.assertNotIn("activeOneDeployId", baseline)

        source = self.workflow(CONTROL)
        coordinate = workflow_step(
            source, "Validate immutable caller and operation coordinates before OIDC"
        )
        login = source.index("      - name: Azure login from the immutable reusable-workflow identity")
        self.assertLess(source.index(coordinate), login)
        self.assertIn(".activation.mergedControlWorkflowSha == $workflowSha", coordinate)
        self.assertIn("([.activation[] | select(. == null)] | length) == 0", coordinate)
        self.assertIn("RUNTIME_CONTROL_WORKFLOW_SHA: ${{ job.workflow_sha }}", coordinate)

        readme = README.read_text(encoding="utf-8")
        operator = V2_DOC.read_text(encoding="utf-8")
        for document, heading, exception_policy in (
            (readme, "## Activation trust DAG", (
                "Before S2, the only Azure mutation exceptions are the separately reviewed, "
                "one-shot local bootstrap provisioning described below and the narrowly bounded "
                "existing-signing-key expiry maintenance in the authoritative operator contract.",
                "Each needs its own fresh external single-use approval and exact reviewed merged source.",
                "Existing bootstrap approval cannot authorize maintenance.",
                "Neither exception authorizes a reusable workflow, mailbox or release operation, "
                "production activation or deployment, accepted-release operation, or caller integration.",
                "Those remain blocked until the exact S2 evidence is accepted, the sole FIC is "
                "explicitly repinned to S2, the activated environment document is exact, and every "
                "main caller uses the exact reviewed S2 SHA.",
                "Apart from the exact one-shot bootstrap in step 2 and the bounded existing-key "
                "expiry maintenance in the authoritative operator contract, no Azure mutation is "
                "authorized before S2 evidence acceptance and FIC repin.",
            )),
            (operator, "## Trust DAG and activation sequence", (
                "Before S2, the only exceptions are separately reviewed, external single-use "
                "authorization for the exact local bootstrap plan from superseding **S1-prime** "
                "source and the bounded existing-key expiry maintenance specified below.",
                "Each exception has separate source, evidence and human approval gates.",
                "Mutating execution requires the final helper and plan to be committed byte-for-byte "
                "at both local HEAD and exact merged `origin/main`, fresh exact PR and merged-main CI, "
                "both named human source reviews, a complete preflight no older than 300 seconds, "
                "and a separate direct human single-use approval bound to source, helper, plan and "
                "source-acceptance hashes.",
                "The earlier bootstrap approval, failed consumed authorization, and a successful "
                "maintenance receipt cannot authorize another bootstrap or stand in for S2, recovery, "
                "provider scan evidence, activation or release GO.",
                "Neither authorizes the reusable workflow, mailbox or release operations, "
                "production activation or deployment, accepted-release operations, or caller integration.",
                "Apart from the one-shot bootstrap in step 2 and the bounded existing-key maintenance "
                "below, no Azure mutation is authorized until S2 evidence is accepted, the FIC is "
                "repinned, the activated environment document is exact/non-null, and the caller is pinned.",
                "The only mutating modes allowed before S2 are the exact separately authorized "
                "one-shot bootstrap and bounded existing-key expiry maintenance specified above; "
                "every reusable-workflow, mailbox/release, accepted-release, production "
                "activation/deployment, and caller-integration mode must stop before Azure login.",
            )),
        ):
            for required in (
                "S1-prime",
                "S2",
                "external single-use authorization",
                "reusable workflow",
                "mailbox",
                "production activation",
                "accepted-release",
                "caller integration",
            ):
                self.assertIn(required, document)
            sequence = document[document.index(heading):]
            self.assertLess(sequence.index("S1-prime"), sequence.index("S2"))
            self.assertLess(
                sequence.index("external single-use authorization"),
                sequence.index("S2"),
            )
            self.assertLess(sequence.index("S2"), sequence.index("repin"))

            # Allow line wrapping, while requiring both exact bounded exceptions
            # and rejecting contradictory compatibility wording elsewhere.
            normalized = " ".join(document.split())
            self.assertNotIn("sole pre-S2 Azure-mutation exception", normalized)
            for required in exception_policy:
                self.assertIn(required, normalized)

        contradictory = (
            "No Azure mutation is authorized before S2 evidence acceptance",
            "every mutating mode must stop before Azure login",
        )
        for phrase in contradictory:
            self.assertNotIn(phrase, readme)
            self.assertNotIn(phrase, operator)

    def test_bootstrap_baseline_matches_observed_live_source_and_workflow(self):
        from scripts import private_release_mailbox as mailbox

        baseline = json.loads(CONTRACT.read_text(encoding="utf-8"))["fixed"]["bootstrapBaseline"]
        evidence_bytes = LIVE_BOOTSTRAP_EVIDENCE.read_bytes()
        evidence = json.loads(evidence_bytes)
        self.assertEqual(
            evidence_bytes,
            (json.dumps(evidence, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
        self.assertEqual(hashlib.sha256(evidence_bytes).hexdigest(), baseline["localEvidenceSha256"])
        self.assertEqual(mailbox.BOOTSTRAP_BASELINE, baseline)
        self.assertEqual(evidence["status"], "source-observation-only")
        self.assertEqual(evidence["source"]["sha"], baseline["sourceSha"])
        self.assertEqual(evidence["source"]["runId"], baseline["sourceRunId"])
        self.assertEqual(evidence["source"]["runAttempt"], baseline["sourceRunAttempt"])
        self.assertEqual(evidence["source"]["runConclusion"], "success")
        self.assertEqual(evidence["verifiedArtifact"]["id"], baseline["artifactId"])
        self.assertEqual(evidence["verifiedArtifact"]["outerSha256"], baseline["artifactSha256"])
        self.assertEqual(evidence["verifiedArtifact"]["member"], baseline["artifactMember"])
        self.assertEqual(evidence["verifiedArtifact"]["memberSha256"], baseline["artifactMemberSha256"])
        self.assertEqual(evidence["verificationReceipt"]["archiveSha256"], baseline["artifactMemberSha256"])
        self.assertEqual(evidence["live"]["kuduReleaseMarker"], baseline["sourceSha"])
        self.assertEqual(evidence["live"]["servedIndexSha256"], baseline["servedIndexSha256"])
        self.assertEqual(evidence["verifiedArtifact"]["archiveIndexSha256"], baseline["servedIndexSha256"])
        self.assertEqual(evidence["live"]["oneDeployInvariant"], baseline["oneDeployInvariant"])
        self.assertEqual(evidence["live"]["readyProbe"], {
            "status": baseline["readinessHttpStatus"],
            "code": baseline["readinessCode"],
        })
        self.assertFalse(evidence["verificationReceipt"]["historicalVerifierCommitVerified"])

        workflow = CONTROL.read_text(encoding="utf-8")
        source_sha = baseline["sourceSha"]
        source_run_id = baseline["sourceRunId"]
        self.assertIn(f'test "${{SOURCE_SHA}}" = "{source_sha}"', workflow)
        self.assertIn(f'test "${{SOURCE_RUN_ID}}" = "{source_run_id}"', workflow)
        self.assertEqual(workflow.count(f'$sha == "{source_sha}"'), 2)

    def test_public_evidence_exception_is_narrow_and_secret_material_is_forbidden(self):
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("narrow exception", security)
        self.assertIn("canonical, non-secret", security)
        for forbidden_material in (
            "raw IP addresses",
            "bearer or refresh tokens",
            "SAS query strings",
            "Shared Key/account keys",
            "GitHub/OIDC claim tokens",
            "customer records",
        ):
            self.assertIn(forbidden_material, security)
        for receipt_boundary in (
            "operator-controlled, access-restricted real directory",
            "Same-privilege replacement",
            "file and directory durability barriers",
            "requires manual reconciliation",
        ):
            self.assertIn(receipt_boundary, security)

    def test_bootstrap_observe_apply_and_local_resume_are_real_fail_closed_paths(self):
        readme = README.read_text(encoding="utf-8")
        operator = V2_DOC.read_text(encoding="utf-8")
        executor = (ROOT / "scripts/private_release_v2_bootstrap.py").read_text(
            encoding="utf-8"
        )
        observer = (
            ROOT / "scripts/private_release_v2_bootstrap_observe.py"
        ).read_text(encoding="utf-8")
        for document in (readme, operator):
            for required in (
                "private_release_v2_bootstrap.py describe",
                "private_release_v2_bootstrap.py apply",
                "private_release_v2_bootstrap.py resume-finalization",
                "private_release_v2_bootstrap_observe.py",
                "deliberately non-executable authorization template",
                "original authorized preflight",
                "terminal bundle last",
                "zero Azure requests or mutations",
            ):
                self.assertIn(required, document)
        self.assertIn(
            'choices=("describe", "apply", "resume-finalization")', executor
        )
        self.assertIn("resume_local_finalization_from_snapshot(", executor)
        self.assertIn("receipts.validate_receipt_bundle(", executor)
        self.assertIn('READ_METHODS = {"GET", "POST"}', observer)
        self.assertIn("class AzureCliReadOnlySession:", observer)
        self.assertIn('if __name__ == "__main__":', observer)
        self.assertNotIn("Future apply", readme)
        self.assertNotIn("Future apply", operator)

    def test_s2_repin_and_offline_activation_are_documented_as_separate_gates(self):
        readme = README.read_text(encoding="utf-8")
        operator = V2_DOC.read_text(encoding="utf-8")
        for required in (
            "private_release_v2_fic_repin.py describe",
            "private_release_v2_fic_repin.py observe",
            "private_release_v2_fic_repin.py apply",
            "private_release_v2_fic_repin.py validate-receipt",
            "private_release_v2_activation.py",
            "deliberately non-executable",
            "empty intermediate",
            "mergedControlWorkflowSha",
            "bridgePackageSourceSha",
            "separately authorized caller-integration",
        ):
            self.assertIn(required, readme)
        for required in (
            "S2 repin and activation ceremony",
            "authorization-specific empty ARM deployment claim",
            "exact sole S2 credential",
            "06-terminal-receipt.json",
            "offline-only, create-only builder",
            "separate exact ledger",
            "caller-integration mutations require",
            "authorization after the activation output",
        ):
            self.assertIn(required, operator)
        self.assertNotIn("S1-prime and S2 credentials overlap", readme)
        self.assertNotIn("publishes the activation document", operator)

    def test_exact_callers_and_reusable_workflow_identity_are_cross_bound(self):
        source = self.workflow(CONTROL)
        coordinate = workflow_step(
            source, "Validate immutable caller and operation coordinates before OIDC"
        )
        for required in (
            'expected_caller_workflow_id="306965591"',
            'expected_caller_workflow_id="340547201"',
            'expected_caller_workflow_id="334414600"',
            'production_workflow_path=".github/workflows/main_master-data-structure-sea-9c4e0d0d.yml"',
            'persist_workflow_path=".github/workflows/persist-accepted-release.yml"',
            'cleanup_workflow_path=".github/workflows/production-oidc-canary.yml"',
            'test "${JOB_WORKFLOW_FILE_PATH}" = ".github/workflows/azure-production-control.yml"',
            'test "${JOB_WORKFLOW_REF}" = "${CONTROL_WORKFLOW_REF}"',
        ):
            self.assertIn(required, coordinate)

        claims = workflow_step(
            source, "Prove exact reusable-workflow and caller claims before Azure login"
        )
        for claim in (
            ".sub",
            ".job_workflow_ref",
            ".job_workflow_sha",
            ".repository_id",
            ".repository_owner_id",
            ".run_id",
            ".run_attempt",
        ):
            self.assertIn(claim, claims)

        controller = CONTROLLER.read_text(encoding="utf-8")
        for claim in (
            'claims.get("appid")!=self.activation.publisher_client_id',
            'claims.get("azp")!=self.activation.publisher_client_id',
            'claims.get("oid")!=self.activation.publisher_principal_id',
            'claims.get("sub")!=self.activation.publisher_principal_id',
        ):
            self.assertIn(claim, controller)

        revalidate = workflow_step(
            source, "Revalidate exact caller workflow identity before Azure login"
        )
        for field in (".workflow_id", ".name", ".path", ".head_sha", ".head_branch", ".event"):
            self.assertIn(field, revalidate)

    def test_production_control_targets_current_paperdesk_folio_app(self):
        source = self.workflow(CONTROL)
        for marker in (
            'production_workflow_name="Build and deploy Node.js app to Azure Web App: paperdesk-folio-mw-20261228"',
            'test "${EXPECTED_APP_NAME}" = "paperdesk-folio-mw-20261228"',
            'test "${EXPECTED_RESOURCE_GROUP}" = "rg-paperdesk-folio-pilot-sea-202611"',
            'test "${EXPECTED_LIVE_URL}" = "https://app.master-data-structure.com"',
        ):
            self.assertIn(marker, source)
        for retired in (
            'test "${EXPECTED_APP_NAME}" = "master-data-structure-sea-9c4e0d0d"',
            'test "${EXPECTED_RESOURCE_GROUP}" = "rg-master-data-structure-sea"',
            'test "${EXPECTED_LIVE_URL}" = "https://master-data-structure-sea-9c4e0d0d.azurewebsites.net"',
        ):
            self.assertNotIn(retired, source)

    def test_production_oidc_requires_immutable_subject_and_exact_workflow(self):
        source = self.workflow(CONTROL)
        subject_checks = re.findall(
            r"^\s*assert\.equal\(claims\.sub, '([^']+)'\);$", source, re.M,
        )
        self.assertEqual(subject_checks, [
            "repo:Sethvirak@202535166/MasterDataStructure@1287744543:"
            "environment:paperdesk-production-control",
        ])
        for check in (
            "assert.equal(String(claims.repository_id), '1287744543');",
            "assert.equal(String(claims.repository_owner_id), '202535166');",
            "assert.equal(claims.job_workflow_ref, process.env.CONTROL_WORKFLOW_REF);",
            "assert.equal(claims.job_workflow_sha, process.env.CONTROL_WORKFLOW_SHA);",
            "assert.equal(claims.environment, process.env.EXPECTED_ENVIRONMENT);",
        ):
            self.assertIn(check, source)

    def test_folio_review_plan_matches_pinned_target_and_has_no_activation_evidence(self):
        review_plan = ROOT / "contracts" / "folio_pilot_bootstrap_review_plan.json"
        plan = json.loads(review_plan.read_text(encoding="utf-8"))
        self.assertEqual(plan["status"], "source-review-only")
        self.assertEqual(plan["target"], {
            "appName": "paperdesk-folio-mw-20261228",
            "resourceGroup": "rg-paperdesk-folio-pilot-sea-202611",
            "liveUrl": "https://app.master-data-structure.com",
            "appServiceSku": "B1",
            "instanceCount": 1,
        })
        self.assertEqual(plan["productionControlWorkflow"], CONTROL.relative_to(ROOT).as_posix())
        self.assertEqual(plan["registryRequirements"], {
            "privateAccessOnly": True,
            "sharedKeyAllowed": False,
            "lockedRetentionDays": 91,
        })
        self.assertEqual(plan["pendingBindings"], dict.fromkeys((
            "signedFolioBootstrapAuthorization",
            "protectedVerifierCommit",
            "federationReadback",
            "privateBridgeAndRegistryReadback",
            "acceptedFolioRollbackBaseline",
            "independentRecoveryAndRollbackEvidence",
            "operatorApproval",
        )))
        self.assertEqual(plan["githubSourceApprovalsRequired"], 2)

    def test_folio_review_gate_blocks_production_job_before_azure_or_oidc(self):
        source = self.workflow(CONTROL)
        job_names = direct_mapping(source, ("jobs",))
        self.assertEqual(set(job_names), {"folio_bootstrap_authorization", "azure_production_control"})
        gate = direct_mapping(source, ("jobs", "folio_bootstrap_authorization"))
        self.assertEqual(gate, {
            "name": "Require a reviewed Folio bootstrap authorization",
            "runs-on": "ubuntu-24.04",
            "timeout-minutes": "1",
            "permissions": "{}",
            "steps": None,
        })
        production = direct_mapping(source, ("jobs", "azure_production_control"))
        self.assertEqual(production["needs"], "folio_bootstrap_authorization")
        self.assertNotIn("if", production)
        self.assertNotIn("continue-on-error", production)
        lines, start, end, _ = mapping_block(source, ("jobs", "folio_bootstrap_authorization"))
        steps = lines.index("    steps:", start, end)
        self.assertEqual("\n".join(lines[steps + 1:end]).rstrip(), (
            "      - name: Refuse review-only Folio production control\n"
            "        run: |\n"
            "          echo 'Folio production control is review-only pending a separately authorized Folio bootstrap.' >&2\n"
            "          exit 1"
        ))

    def test_runner_has_no_direct_storage_onedeploy_or_production_setting_mutation(self):
        source = self.workflow(CONTROL)
        for forbidden in (
            "az storage ",
            "az webapp deploy",
            "az webapp start",
            "az webapp stop",
            "az webapp restart",
            "az webapp config appsettings",
            "/extensions/onedeploy",
            "/config/appsettings?api-version=2025-03-01",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIn("scripts/private_release_external_controller.py", source)

    def test_bridge_token_is_transient_stopped_private_bridge_state(self):
        source = CONTROLLER.read_text(encoding="utf-8")
        lease = source.split("class BridgeLease:", 1)[1].split("def _stamp", 1)[0]
        self.assertIn('"PAPERDESK_TRANSIENT_GITHUB_TOKEN"', lease)
        self.assertIn('"githubTokenSha256":core.digest(self.github_token.encode())', lease)
        self.assertIn("self.assert_stopped()", lease)
        self.assertLess(lease.index("self.assert_stopped()"), lease.index("self.settings.put_if_digest"))
        self.assertIn("bridge-transient-preexisting", lease)
        self.assertIn("bridge-settings-acquire-third-state", lease)
        for forbidden in ("sig=", "listKeys", "SharedKey"):
            self.assertNotIn(forbidden, source)

    def test_run_from_package_uses_versioned_worm_bytes_and_manifest_last(self):
        contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
        baseline = contract["fixed"]["bootstrapBaseline"]
        invariant = baseline["oneDeployInvariant"]
        self.assertEqual(
            set(invariant),
            {
                "historicalActiveDeploymentId",
                "collectionSemanticProjectionSha256",
                "propertyIdSetSha256",
                "deploymentCount",
            },
        )

        mailbox = MAILBOX.read_text(encoding="utf-8")
        runtime = BRIDGE_RUNTIME.read_text(encoding="utf-8")
        self.assertIn("?versionid={descriptor['versionId']}", mailbox)
        self.assertIn('"WEBSITE_RUN_FROM_PACKAGE":package_url', mailbox)
        self.assertIn('"WEBSITE_RUN_FROM_PACKAGE_BLOB_MI_RESOURCE_ID":activation["registryReaderManagedIdentityResourceId"]', mailbox)
        self.assertIn('desired["WEBSITE_RUN_FROM_PACKAGE_BLOB_MI_RESOURCE_ID"]="SystemAssigned"', runtime)
        self.assertIn('item["immutabilityPeriodSinceCreationInDays"]<91', mailbox)

        persist = function_source(mailbox, "persist_accepted_release")
        self.assertLess(persist.index("accepted_bundle=_create_or_read_exact"), persist.index("manifest=_create_or_read_exact"))
        self.assertLess(persist.index("result=_create_or_read_exact"), persist.index("manifest=_create_or_read_exact"))
        self.assertIn('_load_accepted(boundary,request["acceptedBaseline"],package_boundary)', mailbox)

    def test_historical_onedeploy_is_full_collection_evidence_not_activation(self):
        mailbox = MAILBOX.read_text(encoding="utf-8")
        azure = BRIDGE_AZURE.read_text(encoding="utf-8")
        docs = V2_DOC.read_text(encoding="utf-8")
        for required in (
            "historicalActiveDeploymentId",
            "collectionSemanticProjectionSha256",
            "propertyIdSetSha256",
            "deploymentCount",
        ):
            self.assertIn(required, mailbox)
            self.assertIn(required, azure)
        self.assertNotIn("activeOneDeployId", mailbox)
        self.assertNotIn("active OneDeploy ID", docs)
        self.assertIn("historical full OneDeploy collection invariant", " ".join(docs.split()))

    def test_live_versioned_key_get_and_jwk_match_precede_privileged_work(self):
        runtime = BRIDGE_RUNTIME.read_text(encoding="utf-8")
        mailbox = MAILBOX.read_text(encoding="utf-8")
        azure = BRIDGE_AZURE.read_text(encoding="utf-8")
        process = function_source(runtime, "process_request")
        self.assertLess(process.index("live_key=key_reader()"), process.index("validate_request"))
        self.assertIn("validate_live_signing_key(live_key,activation,now=now)", process)
        self.assertIn("keyDataPlaneGetUrl", azure)
        self.assertIn("kv-read-coordinate", azure)
        for required in (
            "live-key-projection",
            "live-key-expiry",
            "live-key-jwk",
            'attributes.get("enabled") is not True',
            'attributes.get("exportable") is not False',
        ):
            self.assertIn(required, mailbox)

    def test_controller_and_activation_leases_are_finite_and_fail_closed(self):
        controller = CONTROLLER.read_text(encoding="utf-8")
        azure = BRIDGE_AZURE.read_text(encoding="utf-8")
        cleanup_acquire = function_source(controller, "acquire_cleanup_controller_lease")
        self.assertIn("attempts=8", cleanup_acquire)
        self.assertIn("interval_seconds=10", cleanup_acquire)
        self.assertIn("(attempts-1)*interval_seconds<=60", cleanup_acquire)
        self.assertIn('"leaseDuration":60', controller)
        self.assertIn("controller-lease-lost", controller)
        self.assertIn('properties.get("leaseStatus")!="Unlocked"', controller)

        fence = azure.split("class BlobActivationFence:", 1)[1].split("class ProductionActivation:", 1)[0]
        for required in (
            '"stateVersion"',
            '"pendingRelease"',
            '"preSettingsSha256"',
            '"desiredSettingsSha256"',
            '"x-ms-lease-duration":"60"',
            "fence-busy",
            "fence-completion-binding",
        ):
            self.assertIn(required, fence)

        mailbox = MAILBOX.read_text(encoding="utf-8")
        for required in (
            "activation-recovery-third-state",
            "activation-rollback-third-state",
            "rollback-third-state",
            "activation-consumption-indeterminate",
        ):
            self.assertIn(required, mailbox)

    def test_cleanup_has_exact_provenance_durable_obligation_and_runner_loss_path(self):
        source = self.workflow(CONTROL)
        controller = CONTROLLER.read_text(encoding="utf-8")
        mailbox = MAILBOX.read_text(encoding="utf-8")
        runtime = BRIDGE_RUNTIME.read_text(encoding="utf-8")

        cleanup = workflow_step(
            source, "Clean only exact terminal-owner private bridge transient state"
        )
        for required in (
            'OWNER_WORKFLOW_ID: ${{ github.event.workflow_run.workflow_id }}',
            'OWNER_RUN_ATTEMPT: ${{ github.event.workflow_run.run_attempt }}',
            'OWNER_HEAD_SHA: ${{ github.event.workflow_run.head_sha }}',
            'OWNER_PATH: ${{ github.event.workflow_run.path }}',
            'OWNER_EVENT: ${{ github.event.workflow_run.event }}',
            "--cleanup-stale",
        ):
            self.assertIn(required, cleanup)

        self.assertIn("acquire_cleanup_controller_lease", controller)
        self.assertIn("expired-owner-api-unavailable", controller)
        self.assertIn("controller-cleanup-active", controller)
        self.assertIn("controller-cleanup-third-state", controller)
        self.assertIn("attach_cleanup_obligation", runtime)
        self.assertIn('"cleanupState":"required-after-terminal-result"', mailbox)
        self.assertIn("external-cleanup-pending", controller)
        self.assertIn('all(.housekeeping[]; .status == "complete" and .failures == [])', source)

        workflow_names = {path.name for path in (ROOT / ".github" / "workflows").glob("*.yml")}
        self.assertNotIn("private-release-cleanup.yml", workflow_names)
        self.assertNotIn("cleanup-private-release.yml", workflow_names)

    def test_mailbox_logical_create_only_and_authenticated_provenance(self):
        source = MAILBOX.read_text(encoding="utf-8")
        mailbox_class = source.split("class MailboxClient:", 1)[1].split("def cleanup_mailbox", 1)[0]
        for required in (
            'if response.status!=201: fail("mailbox-create")',
            "mailbox-create-readback",
            'system.get("createdBy")!=expected',
            'system.get("lastModifiedBy")!=expected',
            'system.get("createdAt")!=system.get("lastModifiedAt")',
            'state!="Succeeded"',
        ):
            self.assertIn(required, mailbox_class)
        self.assertIn("HTTP 200 is an", mailbox_class)
        self.assertIn("update and is always rejected", mailbox_class)

    def test_authorization_decisions_are_derived_without_risky_negative_writes(self):
        mailbox = MAILBOX.read_text(encoding="utf-8")
        docs = V2_DOC.read_text(encoding="utf-8") + README.read_text(encoding="utf-8")
        self.assertIn("publisherAuthorizationDecisions", mailbox)
        self.assertIn('deny=evidence.get("publisherAuthorizationDecisions")', mailbox)
        self.assertNotIn("publisherDenyMatrix", mailbox)
        self.assertNotIn("live negative canary", docs)
        self.assertIn("derived authorization decisions", docs)
        self.assertIn("no risky negative write", docs)

    def test_package_url_is_bound_metadata_not_a_secret(self):
        docs = V2_DOC.read_text(encoding="utf-8") + README.read_text(encoding="utf-8")
        self.assertNotIn("runner never receives a package URL", docs)
        self.assertIn("package URL is not a secret", docs)
        self.assertIn("no SAS", docs)

    def test_watchdog_v2_workflows_remain_source_dormant(self):
        cases = (
            (WATCHDOG, "enforce_deadline", "Source-dormant hard stop before GitHub OIDC or provider calls"),
            (BASELINE, "initialize_baseline", "Source-dormant hard stop before baseline OIDC or state creation"),
            (RECONCILIATION, "reconcile_dispatch", "Source-dormant hard stop before protected reconciliation OIDC"),
        )
        for path, job, step_name in cases:
            with self.subTest(path=path.name):
                source = self.workflow(path)
                self.assertEqual(
                    direct_mapping(source, ("jobs", job, "permissions"), require_scalar_values=True),
                    {"contents": "read", "id-token": "write"},
                )
                self.assertIn("ref: ${{ github.workflow_sha }}", source)
                self.assertIn("exit 1", workflow_step(source, step_name))

    def test_watchdog_digest_bound_sources_match_checked_out_bytes(self):
        expected_paths = {
            WATCHDOG: {
                "scripts/check_deadline.py",
                "scripts/watchdog_evidence.py",
                "scripts/watchdog_contract.py",
                "provider/watchdog_state_provider.py",
                "scripts/watchdog_users_closed_baseline_candidate.py",
                "provider/accepted_release_manifest.py",
                "contracts/production_release_watchdog_contract.json",
            },
            BASELINE: {
                "scripts/watchdog_evidence.py",
                "provider/watchdog_state_provider.py",
                "scripts/watchdog_users_closed_baseline_candidate.py",
                "contracts/production_release_watchdog_contract.json",
            },
            RECONCILIATION: {
                "scripts/watchdog_evidence.py",
                "provider/watchdog_state_provider.py",
                "scripts/watchdog_users_closed_baseline_candidate.py",
            },
        }
        for workflow_path, required in expected_paths.items():
            source = self.workflow(workflow_path)
            bindings = dict(
                re.findall(
                    r"echo '([0-9a-f]{64})  ([A-Za-z0-9_./-]+)' \| sha256sum --check --strict",
                    source,
                )
            )
            self.assertEqual(set(bindings.values()), required)
            by_path = {path: digest for digest, path in bindings.items()}
            for relative in required:
                actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
                self.assertEqual(by_path[relative], actual, relative)


if __name__ == "__main__":
    unittest.main()
