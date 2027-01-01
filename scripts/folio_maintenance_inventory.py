"""Forecast retained release files and check affected directories without downloading site data."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from urllib.parse import quote
import zipfile

import folio_maintenance_handoff as handoff
from folio_single_onedeploy import DIGEST, MARKER
from verify_folio_pilot_azure import Refusal, require


MANIFEST = "server/internal-manifests/runtime-file-manifest.json"
COMPRESSED = "assets/static-representations"


def report(output, value, message):
    output.parent.mkdir(exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
    print(message, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            print(message, end="\n\n", file=stream)


def parent(path):
    return path.rpartition("/")[0]


@dataclass
class Package:
    files: dict
    directories: set
    release: str
    digest: str


def package(path, digest, release):
    handoff.require_bound_package(path, digest)
    with zipfile.ZipFile(path) as archive:
        names, files, directories = set(), set(), set()
        require(len(archive.infolist()) <= 200_000, "FOLIO_INVENTORY_TOO_LARGE")
        for member in archive.infolist():
            name = member.filename.removesuffix("/")
            parts = PurePosixPath(name)
            kind = stat.S_IFMT(member.external_attr >> 16)
            require(parts.parts and not parts.is_absolute() and ".." not in parts.parts
                    and parts.as_posix() == name and member.orig_filename == member.filename
                    and not re.search(r"[:\\\x00-\x1f\x7f]", name) and name not in names
                    and kind in (0, stat.S_IFDIR if member.is_dir() else stat.S_IFREG),
                    "FOLIO_INVENTORY_UNSAFE_ENTRY")
            names.add(name)
            (directories if member.is_dir() else files).add(name)
            folder = parent(name)
            while folder and folder not in directories:
                directories.add(folder)
                folder = parent(folder)
        require(not files.intersection(directories) and {MARKER, MANIFEST} <= files
                and archive.getinfo(MANIFEST).file_size <= 64 * 1024 * 1024
                and archive.getinfo(MARKER).file_size <= 128, "FOLIO_INVENTORY_INVALID_MANIFEST")
        raw = archive.read(MANIFEST)
        manifest = handoff.strict_json(raw)
        require(archive.read(MARKER).decode("ascii").strip() == release == manifest["releaseSha"],
                "FOLIO_INVENTORY_WRONG_RELEASE")
        entries = {entry["path"]: entry["sha256"] for entry in manifest["files"]}
        require(len(entries) == len(manifest["files"]) and set(entries) == files - {MANIFEST}
                and all(DIGEST.fullmatch(value) for value in entries.values()),
                "FOLIO_INVENTORY_MANIFEST_MISMATCH")
        entries[MANIFEST] = hashlib.sha256(raw).hexdigest()
        return Package(entries, directories, release, digest)


def _backend_pair(candidate_path, rollback_path, plan):
    """Compare actual server and SQL bytes in both bound ZIPs before reservation."""
    release = plan["releasePlan"]

    def backend(path, digest, revision):
        pkg = package(path, digest, revision)
        excluded = {MARKER, MANIFEST, "server/internal-manifests/package-input-manifest.json"}
        names = {name for name in pkg.files if name not in excluded and
                 (name.startswith(("server/", "scripts/migrations/")) or name.lower().endswith(".sql"))}
        require("server/production-backend-server.js" in names
                and any(name.startswith("server/database/") for name in names), "MISSING_BACKEND")
        with zipfile.ZipFile(path) as archive:
            for name in names:
                with archive.open(name) as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest() == pkg.files[name],
                            "BACKEND_MANIFEST_MISMATCH")
        return {name: pkg.files[name] for name in names}

    current = backend(rollback_path, plan["rollbackZipSha256"], release["expectedLiveSha"])
    proposed = backend(candidate_path, plan["preparedZipSha256"], release["candidateSha"])
    return current, proposed


def require_same_backend(candidate_path, rollback_path, plan):
    current, proposed = _backend_pair(candidate_path, rollback_path, plan)
    require(current == proposed, "UNCHANGED_SCHEMA_BACKEND_DIFFERS")


def backend_review(candidate_path, rollback_path, plan):
    """Construct private review data only. This function never grants upload permission."""
    current, proposed = _backend_pair(candidate_path, rollback_path, plan)
    require(handoff.unchanged(plan) and plan["releasePlan"]["sourceRunAttempt"] == "1"
            and DIGEST.fullmatch(plan["beforeSchemaContractSha256"])
            and plan["beforeSchemaContractSha256"] == plan["afterSchemaContractSha256"],
            "INVALID_UNCHANGED_SCHEMA_SCOPE")
    release = plan["releasePlan"]
    changes = []
    for path in sorted(current.keys() | proposed.keys()):
        if current.get(path) == proposed.get(path):
            continue
        # Never exempt removals, database modules, migrations, SQL or non-JavaScript assets.
        require(path in proposed and re.fullmatch(r"server/(?:routes/)?[a-z0-9_-]+[.]js", path)
                and not re.search(r"database|postgres|migrat|schema|sqlite|ledger", path),
                "BACKEND_CHANGE_OUTSIDE_REVIEW_SCOPE")
        changes.append({"path": path, "before": current.get(path), "after": proposed[path]})
    require(changes, "EMPTY_BACKEND_REVIEW")
    return {"scope": "folio-reviewed-backend-v1", "sourceRunId": release["sourceRunId"],
            "candidateSha": release["candidateSha"], "baselineSha": release["expectedLiveSha"],
            "candidateZip": plan["preparedZipSha256"], "baselineZip": plan["rollbackZipSha256"],
            "schema": plan["beforeSchemaContractSha256"], "changes": changes}


def review_digest(review):
    raw = json.dumps(review, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def require_schema_backend(candidate_path, rollback_path, plan, approval):
    """Require byte identity by default, or an independently admitted exact review."""
    if not approval:
        return require_same_backend(candidate_path, rollback_path, plan)
    require(isinstance(approval, str) and DIGEST.fullmatch(approval), "INVALID_BACKEND_REVIEW")
    review = backend_review(candidate_path, rollback_path, plan)
    require(review_digest(review) == approval, "BACKEND_REVIEW_MISMATCH")


def compare(candidate_path, rollback_path, plan):
    release = plan["releasePlan"]
    old = package(rollback_path, plan["rollbackZipSha256"], release["expectedLiveSha"])
    new = package(candidate_path, plan["preparedZipSha256"], release["candidateSha"])
    require(not (old.files.keys() & new.directories or new.files.keys() & old.directories),
            "FOLIO_INVENTORY_FILE_DIRECTORY_CONFLICT")
    removed = old.files.keys() - new.files.keys()
    delta = {
        "schemaVersion": 1, "candidateSha": new.release, "candidateZipSha256": new.digest,
        "baselineSha": old.release, "rollbackZipSha256": old.digest,
        "expectedFiles": len(new.files), "expectedDirectories": len(new.directories),
        "newFiles": len(new.files.keys() - old.files.keys()),
        "changedFiles": sum(new.files[p] != old.files[p] for p in new.files.keys() & old.files.keys()),
        "previousOnlyFiles": {p: old.files[p] for p in removed},
        "previousOnlyDirectories": sorted(old.directories - new.directories),
        "scope": "archive comparison only", "cleanupAuthorized": False, "activationAuthorized": False,
    }
    _, parents = affected_folders(new, delta)
    delta["affectedDirectories"] = len(parents)
    return new, delta


def forecast(base):
    plan, _ = handoff.read_document(base / "evidence/handoff.json")
    _, delta = compare(base / "folio-onedeploy.zip", base / "rollback.zip", plan)
    report(base / "inventory/package-delta.json", delta,
           f"**Before transfer** — {len(delta['previousOnlyFiles'])} files and "
           f"{len(delta['previousOnlyDirectories'])} directories exist only in the previous ZIP. "
           "Check the inventory artifact before startup. No deletion is authorized.")


def affected_folders(new, delta):
    removed = set(delta["previousOnlyFiles"]) | set(delta["previousOnlyDirectories"])
    parents = {parent(name) for name in removed} | {""}
    if COMPRESSED in new.directories:
        parents.add(COMPRESSED)
    require(len(parents) <= 512, "FOLIO_INVENTORY_REQUIRES_OFFLINE_SCAN")
    return removed, parents


def inspect_live(new, delta, read):
    # Only query directories from the reviewed packages, never follow links from a listing.
    removed, parents = affected_folders(new, delta)
    marker = read(quote(MARKER), 128)
    manifest = read(quote(MANIFEST), 64 * 1024 * 1024)
    require(marker.decode("ascii").strip() == new.release
            and hashlib.sha256(manifest).hexdigest() == new.files[MANIFEST], "FOLIO_INSTALLED_MARKER_MISMATCH")
    retained, retained_dirs, unknown, compressed = [], [], [], []
    expected = {}
    for path in new.files.keys() | new.directories:
        if parent(path) in parents:
            expected.setdefault(parent(path), set()).add(path)
    absent = set()
    previous_dirs = set(delta["previousOnlyDirectories"])
    for folder in sorted(parents):
        if folder in absent or parent(folder) in absent:
            absent.add(folder)
            continue
        listing = handoff.strict_json(read(quote(folder + "/") if folder else "", 16 * 1024 * 1024))
        require(isinstance(listing, list), "FOLIO_INVENTORY_INVALID_LISTING")
        seen = set()
        for row in listing:
            name = row["name"]
            require(isinstance(name, str) and name and name not in (".", "..")
                    and not re.search(r"[/\\\x00-\x1f]", name), "FOLIO_INVENTORY_INVALID_NAME")
            path = f"{folder}/{name}" if folder else name
            require(path not in seen, "FOLIO_INVENTORY_DUPLICATE_ENTRY")
            seen.add(path)
            if path in removed:
                (retained if path in delta["previousOnlyFiles"] else retained_dirs).append(path)
            elif path not in new.files and path not in new.directories:
                if folder == COMPRESSED and re.fullmatch(r"[a-f0-9]{64}\.(br|gz)", name):
                    compressed.append(path)
                else:
                    unknown.append(hashlib.sha256(path.encode()).hexdigest())
        require(expected.get(folder, set()) <= seen, "FOLIO_INVENTORY_MISSING_ENTRIES")
        absent.update(p for p in previous_dirs if parent(p) == folder and p not in seen)
    return {
        "scope": "affected directory names and release markers only",
        "previousOnlyFilesPresent": sorted(retained), "previousOnlyDirectoriesPresent": sorted(retained_dirs),
        "unlistedCompressedPaths": sorted(compressed), "unknownPathDigests": sorted(unknown),
        "fullInventoryRequired": True, "cleanupAuthorized": False, "activationAuthorized": False,
    }


if __name__ == "__main__":
    try:
        forecast(Path(sys.argv[1]))
    except (KeyError, TypeError, ValueError, OSError, zipfile.BadZipFile) as error:
        print(str(error) if isinstance(error, Refusal) else "FOLIO_INVENTORY_UNAVAILABLE", file=sys.stderr)
        sys.exit(1)
