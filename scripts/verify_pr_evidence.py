"""Read-only checks for exact-commit PaperDesk PR evidence.

The receipt describes automated evidence checks. It cannot authorize a release.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import zipfile

CATALOG = "server/database/tenant-logical-v2-schema-current.json"
TENANT_INVENTORY = "architecture/tenant_isolation_inventory.json"
ASR_PREDECESSOR = "tests/fixtures/asr_actual_current_behavior_manifest.json"
CAPTURE_DRIVER = "scripts/capture-asr-current-audit.js"
PORTABLE = "scripts/local-asr/portable-assets/"
LICENSES = PORTABLE + "licenses/"
HISTORY = "artifacts/folio-test-repair/multipart-retirement/"
HEX = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
MEMBER_LIMIT = 8 * 1024 * 1024
ARCHIVE_LIMIT = 16 * 1024 * 1024


class EvidenceError(ValueError):
    """A required, bounded evidence check failed."""


def require(test: bool, message: str) -> None:
    if not test:
        raise EvidenceError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pin(data: bytes) -> dict:
    return {"bytes": len(data), "sha256": sha(data)}


def unique_object(pairs: list[tuple]) -> dict:
    value = dict(pairs)
    require(len(value) == len(pairs), "Duplicate JSON object key")
    return value


def document(data: bytes) -> dict:
    value = json.loads(data, object_pairs_hook=unique_object)
    require(isinstance(value, dict), "Object evidence required")
    return value


def safe_name(name: str) -> bool:
    path = PurePosixPath(name)
    return (name == path.as_posix() and not path.is_absolute() and "\\" not in name
            and ":" not in name and ".." not in path.parts and bool(path.parts))


class Source:
    """Read tracked regular files from the exact caller checkout."""

    def __init__(self, root: Path, commit: str):
        self.root = root.resolve(strict=True)
        require(bool(COMMIT.fullmatch(commit)), "Invalid source commit")
        require(self.git("rev-parse", "HEAD").decode().strip() == commit, "Caller checkout commit mismatch")
        require(not self.git("status", "--porcelain", "--untracked-files=no"), "Caller checkout has tracked edits")
        self.modes = {}
        for entry in self.git("ls-files", "--stage", "-z").split(b"\0"):
            if not entry:
                continue
            metadata, name = entry.split(b"\t", 1)
            mode, _, stage = metadata.split(b" ")
            require(stage == b"0", "Caller checkout contains unmerged files")
            self.modes[name.decode("utf-8")] = mode

    def git(self, *args: str) -> bytes:
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.DEVNULL, timeout=30)

    def check_baseline(self, commit: str, baseline: str) -> None:
        require(bool(COMMIT.fullmatch(baseline)) and baseline != commit, "Invalid independently pinned baseline commit")
        self.git("merge-base", "--is-ancestor", baseline, commit)

    def read_baseline(self, baseline: str, name: str) -> bytes:
        require(bool(COMMIT.fullmatch(baseline)) and safe_name(name), "Invalid baseline evidence path")
        object_name = f"{baseline}:{name}"
        require(self.git("cat-file", "-t", object_name).strip() == b"blob", "Baseline evidence must be a Git blob")
        require(int(self.git("cat-file", "-s", object_name)) <= MEMBER_LIMIT, "Baseline evidence file is too large")
        return self.git("cat-file", "blob", object_name)

    def read(self, name: str, limit: int = MEMBER_LIMIT) -> bytes:
        require(safe_name(name) and self.modes.get(name) in (b"100644", b"100755"), "Evidence path is not a tracked regular file")
        physical = self.root / name
        require(physical.resolve(strict=True) == physical and physical.is_file(), "Linked source evidence is refused")
        require(physical.stat().st_size <= limit, "Source evidence file is too large")
        return physical.read_bytes()


def archive_members(archive: bytes) -> dict[str, bytes]:
    require(len(archive) <= ARCHIVE_LIMIT, "Evidence archive is too large")
    with zipfile.ZipFile(io.BytesIO(archive)) as compressed:
        infos = compressed.infolist()
        require(0 < len(infos) <= 16, "Unexpected evidence archive member count")
        require(sum(item.file_size for item in infos) <= ARCHIVE_LIMIT, "Evidence archive expands beyond its limit")
        files = {}
        for item in infos:
            file_mode = stat.S_IFMT(item.external_attr >> 16)
            require(safe_name(item.filename) and not item.is_dir() and file_mode in (0, stat.S_IFREG),
                    "Unsafe evidence archive member")
            require(item.filename not in files and item.file_size <= MEMBER_LIMIT, "Duplicate or oversized evidence member")
            files[item.filename] = compressed.read(item)
        return files


def catalog_rows(catalog: dict) -> dict:
    require(catalog["format"] == "folio-tenant-schema-policy-v2" and catalog["version"] == 2,
            "Unsupported PostgreSQL catalog format")
    rows = catalog["tables"]
    by_name = {row["name"]: row for row in rows}
    require(0 < len(rows) == len(by_name), "Empty or duplicate PostgreSQL relations")
    for row in rows:
        require(isinstance(row["forceRls"], bool) and isinstance(row["rls"], bool), "Invalid RLS state")
        if row["forceRls"]:
            require(row["rls"] and isinstance(row["policies"], list) and bool(row["policies"]),
                    "Forced RLS relation lacks active policies")
    return by_name


def compare_catalog(source: Source, files: dict, commit: str, baseline_commit: str) -> dict:
    require(set(files) == {"catalog.json", "reproduced-catalog.json", "fixture.json"}, "Invalid catalog evidence members")
    require(files["catalog.json"] == files["reproduced-catalog.json"], "Catalog and fixture reproduction differ")
    candidate = document(files["catalog.json"])
    catalog_bytes = source.read_baseline(baseline_commit, CATALOG)
    inventory_bytes = source.read_baseline(baseline_commit, TENANT_INVENTORY)
    require(source.read(CATALOG) == catalog_bytes and source.read(TENANT_INVENTORY) == inventory_bytes,
            "The catalog and exception inventory must match the pinned baseline before qualification")
    baseline = document(catalog_bytes)
    expected = set(document(inventory_bytes)["database"]["knownApplicationGuardedTenantTables"])
    require(baseline["qualification"]["state"] == "QUALIFIED", "A checked-in qualified baseline is required")
    before, after = catalog_rows(baseline), catalog_rows(candidate)
    require(before.keys() == after.keys(), "PostgreSQL relation list changed")
    require(expected and expected <= after.keys(), "Invalid expected RLS exception list")
    gained = {name for name in after if after[name]["forceRls"] and not before[name]["forceRls"]}
    lost = {name for name in after if before[name]["forceRls"] and not after[name]["forceRls"]}
    require(gained == expected and not lost, "Forced RLS delta differs from the exact exception list")
    qualification = candidate["qualification"]
    require(qualification["state"] == "UNREVIEWED_CANDIDATE" and qualification["reviewedFixtureReceiptSha256"] is None,
            "Only unqualified catalog candidates are accepted here")
    require(bool(HEX.fullmatch(qualification["ownerSourceSha256"])), "Invalid schema owner digest")
    metadata = {"tables": candidate["tables"], "functions": candidate["functions"]}
    serialized = json.dumps(metadata, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    require(sha(serialized) == qualification["schemaSha256"], "PostgreSQL metadata digest mismatch")
    fixture = document(files["fixture.json"])
    require(fixture == {
        "format": "paperdesk-native-postgres-catalog-fixture-v1",
        "sourceCommit": commit,
        "postgresMajor": 16,
        "catalogSha256": sha(files["catalog.json"]),
        "ownerSourceSha256": qualification["ownerSourceSha256"],
        "forcedRlsRelations": sorted(gained),
        "twoTenantChecks": "passed",
    }, "Fixture report scope or pins differ")
    return {
        "catalogSha256": sha(files["catalog.json"]),
        "ownerSourceSha256": qualification["ownerSourceSha256"],
        "relations": len(after),
        "newlyForcedRls": len(gained),
        "changedRelationDefinitions": sum(before[name] != after[name] for name in after),
        "changedFunctionDefinitions": len(set(baseline["functions"]) ^ set(candidate["functions"])),
    }


def distribution(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def wheel_versions(lock: bytes) -> dict[str, str]:
    versions = {}
    for line in lock.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        entry = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s]+)(?: --hash=sha256:[a-f0-9]{64})+", line)
        require(entry is not None, "Invalid pinned wheel requirement")
        name = distribution(entry[1])
        require(name not in versions, "Duplicate wheel requirement")
        versions[name] = entry[2]
    require(bool(versions), "Empty wheel lock")
    return versions


def check_license_retirements(source: Source, old_lock: bytes, retired: dict, previous: dict) -> dict:
    lock_name = PORTABLE + "requirements-lock.txt"
    current_lock = source.read(lock_name)
    inventory_bytes = source.read(LICENSES + "inventory.json")
    require(pin(old_lock) == previous["sourceClosure"][lock_name], "Predecessor wheel lock pin differs")
    old_versions, current_versions = wheel_versions(old_lock), wheel_versions(current_lock)
    packages = json.loads(inventory_bytes, object_pairs_hook=unique_object)
    by_name = {distribution(package["name"]): package for package in packages}
    require(len(packages) == len(by_name) and current_versions.keys() <= by_name.keys(),
            "A locked wheel is missing a retained notice inventory entry")
    notices = set()
    for name, package in by_name.items():
        if name in current_versions:
            require(package["version"] == current_versions[name], "Retained notice has the wrong wheel version")
        for notice in package["files"]:
            file = PORTABLE + notice["retainedFile"]
            require(file.startswith(LICENSES) and file not in notices, "Invalid or duplicate retained notice path")
            notices.add(file)
            require(sha(source.read(file)) == notice["sha256"], "Retained license notice bytes differ")
    counts = {"sameNoticeBytes": 0, "updatedWheelNotice": 0, "removedWheelNotice": 0}
    for name, prior in retired.items():
        notice_path = PurePosixPath(name)
        owner = distribution(notice_path.parent.name)
        require(owner in old_versions, "Retired notice has no predecessor locked wheel")
        retained = by_name.get(owner, {}).get("files", [])
        if any(notice["sha256"] == prior["sha256"] for notice in retained):
            counts["sameNoticeBytes"] += 1
        elif owner not in current_versions and owner not in by_name:
            counts["removedWheelNotice"] += 1
        else:
            require(owner in current_versions and old_versions[owner] != current_versions[owner]
                    and any(PurePosixPath(notice["installedPath"]).name == notice_path.name.split("-", 1)[-1]
                            for notice in retained), "Unaccounted retired license notice")
            counts["updatedWheelNotice"] += 1
    return {**counts, "retainedNotices": len(notices), "requirementsLockSha256": sha(current_lock),
            "noticeInventorySha256": sha(inventory_bytes)}


def compare_asr(source: Source, files: dict, commit: str, baseline_commit: str) -> dict:
    package = document(files["source-candidate.json"])
    previous_bytes = source.read_baseline(baseline_commit, ASR_PREDECESSOR)
    require(source.read(ASR_PREDECESSOR) == previous_bytes, "ASR/MIME predecessor differs from the pinned baseline")
    previous = document(previous_bytes)
    require(package["scope"] == "paperdesk-asr-mime-physical-review-candidate" and package["sourceCommit"] == commit,
            "ASR/MIME source capture commit mismatch")
    require(package["independentAdmissionPin"] is None and package["runtimeAcceptance"] is None,
            "Only unadmitted ASR/MIME evidence is accepted here")
    require(package["predecessorManifestSha256"] == sha(previous_bytes), "ASR/MIME predecessor digest mismatch")
    candidate = package["proposedManifest"]
    drivers = set(previous["currentDriverPaths"]) | {CAPTURE_DRIVER}
    prefixes = tuple(directory + "/" for directory in previous["inventoryDirectories"])
    extensions = set(previous["inventoryExtensions"])
    live_inventory = {name for name in source.modes
                      if name.startswith(prefixes) and PurePosixPath(name).suffix.lower() in extensions
                      and name not in drivers}
    old_inventory = set(previous["directoryInventory"])
    require(candidate["directoryInventory"] == sorted(live_inventory), "Current ASR/MIME inventory mismatch")
    require(candidate["addedInventory"] == sorted(live_inventory - old_inventory), "Unexpected added ASR/MIME paths")
    retired = old_inventory - live_inventory
    protected = (set(previous["currentInputKeys"]) | set(previous["currentGuardKeys"])
                 | set(previous["changedOwnerFunctionalGuards"]) | set(previous["immutableLineageSources"]))
    require(retired and not retired & protected and all(name.startswith(LICENSES) and name not in source.modes for name in retired),
            "ASR/MIME removals must be portable license notices outside the required owner and guard sets")
    require(candidate["retiredLicensePaths"] == {name: previous["sourceClosure"][name] for name in retired},
            "Retired notice pins differ from the predecessor")
    closure = candidate["sourceClosure"]
    expected_paths = (set(previous["sourceClosure"]) | live_inventory | protected) - retired - drivers
    require(closure.keys() == expected_paths, "ASR/MIME source closure is incomplete")
    history = candidate["retainedHistoricalPins"]
    expected_history = expected_paths - source.modes.keys()
    require(history.keys() == expected_history and all(name.startswith(HISTORY) for name in history),
            "Unexpected source paths are absent from the caller checkout")
    require(set(files) == {"source-candidate.json", "previous-wheel-lock.txt", *history}, "Invalid ASR/MIME evidence members")
    require(candidate["immutableLineageSources"] == previous["immutableLineageSources"], "Immutable lineage changed")
    for name, expected in closure.items():
        if name in history:
            require(pin(files[name]) == expected == history[name] == previous["sourceClosure"][name],
                    "Retained historical evidence differs from the immutable predecessor pin")
        else:
            require(pin(source.read(name)) == expected, "Tracked ASR/MIME source bytes differ from the capture")
    driver_names = set(previous["currentDriverSources"]) | {CAPTURE_DRIVER}
    require(candidate["currentDriverSources"].keys() == driver_names, "ASR/MIME driver list changed")
    for name, expected in candidate["currentDriverSources"].items():
        require(pin(source.read(name)) == expected, "ASR/MIME driver bytes differ from the capture")
    for key, pins in (("currentInputKeys", "currentInputs"), ("currentGuardKeys", "currentGuards")):
        require(candidate[pins] == {name: closure[name] for name in previous[key]}, "ASR/MIME input or guard pins differ")
    require(candidate["currentSourceAdmissions"] == document(source.read(
        "tests/fixtures/asr_current_entrypoint_admission.json")), "ASR/MIME source admissions differ")
    licenses = check_license_retirements(source, files["previous-wheel-lock.txt"], candidate["retiredLicensePaths"], previous)
    review = {
        "format": "paperdesk-asr-license-retirement-review-v1",
        "predecessorManifestSha256": sha(previous_bytes),
        "requirementsLockSha256": licenses["requirementsLockSha256"],
        "noticeInventorySha256": licenses["noticeInventorySha256"],
        "retiredPaths": [{"path": name, **previous["sourceClosure"][name]} for name in sorted(retired)],
    }
    return {
        "candidateSha256": sha(files["source-candidate.json"]),
        "sourceFiles": len(expected_paths),
        "retiredNotices": len(retired),
        "retainedHistoricalFiles": len(history),
        "licenseComparison": licenses,
        "retirementReviewInput": review,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("catalog", "asr-mime"), required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--baseline-commit", required=True)
    parser.add_argument("--verifier-commit", required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    try:
        require(bool(COMMIT.fullmatch(options.verifier_commit)), "Invalid verifier commit")
        require(options.archive.stat().st_size <= ARCHIVE_LIMIT, "Evidence archive is too large")
        raw = options.archive.read_bytes()
        require(sha(raw) == options.archive_sha256, "Evidence archive SHA-256 mismatch")
        files = archive_members(raw)
        source = Source(options.source, options.commit)
        source.check_baseline(options.commit, options.baseline_commit)
        check = compare_catalog if options.kind == "catalog" else compare_asr
        details = check(source, files, options.commit, options.baseline_commit)
        receipt = {
            "format": "paperdesk-pr-evidence-comparison-v1",
            "kind": options.kind,
            "sourceCommit": options.commit,
            "baselineCommit": options.baseline_commit,
            "verifierCommit": options.verifier_commit,
            "artifactSha256": sha(raw),
            "authorizesRelease": False,
            "details": details,
        }
        with options.output.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(receipt, output, indent=2, sort_keys=True)
            output.write("\n")
        print("Evidence comparison passed. Review the JSON receipt for scope and digests.")
        return 0
    except EvidenceError as error:
        print(f"Evidence comparison failed. {error}", file=sys.stderr)
        return 1
    except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile, RuntimeError):
        print("Evidence comparison failed. Input is invalid or unavailable.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
