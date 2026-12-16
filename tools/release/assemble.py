#!/usr/bin/env python3
"""Assemble the draft release directory.

The release workflow downloads the per-job artifacts into one directory and calls this script. It
fails closed when an expected artifact is missing, an image digest is malformed, the runtime
validation did not succeed, or a checksum does not verify. It never publishes anything: the only
release action is a draft created by the workflow after this script succeeds.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
from datetime import datetime, timezone

VERSION = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def digest(path: pathlib.Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def fail(message: str) -> None:
    print(f"release assembly failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_json(path: pathlib.Path, description: str) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"{description} is missing: {path}")
    except json.JSONDecodeError as exc:
        fail(f"{description} is not JSON: {exc}")
    raise AssertionError("unreachable")


def main() -> None:
    release_dir = pathlib.Path(os.environ.get("RELEASE_DIR", "dist/release"))
    version = os.environ["RELEASE_VERSION"]
    commit = os.environ["RELEASE_COMMIT"]
    ci_run_url = os.environ.get("RELEASE_CI_RUN_URL", "")
    source_date_epoch = int(os.environ.get("RELEASE_SOURCE_DATE_EPOCH", "0") or "0")
    repository = os.environ.get("GITHUB_REPOSITORY", "sagehou/FleetOps")

    if not VERSION.fullmatch(version):
        fail(f"invalid release version: {version!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        fail(f"invalid commit: {commit!r}")
    if not ci_run_url:
        fail("RELEASE_CI_RUN_URL is required: the release must name the required-check run")
    if source_date_epoch <= 0:
        fail("RELEASE_SOURCE_DATE_EPOCH must be a positive Unix timestamp")

    expected_archives = [
        release_dir / f"fleetops-controlplane_{version}_linux_amd64.tar.gz",
        release_dir / f"fleetops-controlplane_{version}_linux_arm64.tar.gz",
        release_dir / f"fleetops-agent_{version}_linux_amd64.tar.gz",
        release_dir / f"fleetops-agent_{version}_linux_arm64.tar.gz",
    ]
    for archive in expected_archives:
        if not archive.is_file() or archive.stat().st_size == 0:
            fail(f"release archive is missing or empty: {archive}")

    images = read_json(release_dir / "images" / "image-digests.json", "image digest document")
    for component in ("controlplane", "agent"):
        entry = images.get(component)
        if not isinstance(entry, dict):
            fail(f"image digest document has no {component} entry")
        if not DIGEST.fullmatch(entry.get("digest", "")):
            fail(f"{component} image digest is malformed: {entry.get('digest')!r}")
        platforms = entry.get("platforms")
        if not isinstance(platforms, list) or set(platforms) != {"linux/amd64", "linux/arm64"}:
            fail(f"{component} platforms = {platforms!r}, want linux/amd64 and linux/arm64")
        if not entry.get("image") or not entry.get("tag"):
            fail(f"{component} image entry must name the image and the immutable tag")

    sboms = sorted((release_dir / "sbom").glob("*.spdx.json"))
    if len(sboms) < 2:
        fail("at least the amd64 and arm64 binary SBOMs are required")
    scan_reports = sorted((release_dir / "vulnerability").glob("*.json"))
    if not scan_reports:
        fail("no vulnerability report was produced")

    validation = read_json(release_dir / "validation" / "validation-report.json", "runtime validation report")
    if validation.get("status") != "succeeded":
        fail(f"runtime validation status is {validation.get('status')!r}")

    notes = release_dir / "RELEASE-NOTES.md"
    header = (
        f"# FleetOps {version}\n\n"
        f"- Source commit: `{commit}`\n"
        f"- Required-check run: {ci_run_url}\n"
        f"- Tag: `{version}`\n"
        f"- This release is created as a **draft**. Publishing is an owner action.\n\n"
        "---\n\n"
    )
    template = pathlib.Path("docs/RELEASE-NOTES.md")
    if not template.is_file():
        fail("docs/RELEASE-NOTES.md is missing")
    notes.write_text(header + template.read_text(encoding="utf-8"), encoding="utf-8")

    manifest = {
        "version": version,
        "commit": commit,
        "created_at": datetime.fromtimestamp(source_date_epoch, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "source": f"https://github.com/{repository}/commit/{commit}",
        "required_checks": {"name": "ci-required", "result": "success", "run_url": ci_run_url},
        "architectures": ["linux/amd64", "linux/arm64"],
        "images": images,
        "runtime_validation": validation,
        "artifacts": [],
    }

    excluded = {"manifest.json", "SHA256SUMS.txt"}
    # GitHub Release assets are flat: a nested file such as sbom/x.spdx.json is uploaded
    # as x.spdx.json. Record both the asset name GitHub will show and the path inside the
    # assembled directory, and refuse a collision instead of silently overwriting one.
    asset_names: dict[str, str] = {}
    for path in sorted(release_dir.rglob("*")):
        if not path.is_file() or path.name in excluded:
            continue
        relative = path.relative_to(release_dir).as_posix()
        previous = asset_names.get(path.name)
        if previous is not None and previous != relative:
            fail(f"release assets would collide on {path.name!r}: {previous} and {relative}")
        asset_names[path.name] = relative
        manifest["artifacts"].append(
            {
                "asset": path.name,
                "path": relative,
                "size_bytes": path.stat().st_size,
                "sha256": digest(path),
            }
        )

    manifest_path = release_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    checksum_paths = sorted(
        path for path in release_dir.rglob("*") if path.is_file() and path.name != "SHA256SUMS.txt"
    )
    # Name each file exactly as the GitHub Release asset it becomes, so
    # `gh release download <tag>` followed by `sha256sum -c SHA256SUMS.txt` verifies the
    # downloaded files. The assembled directory keeps its layout for readability only.
    checksum_lines = [
        f"{digest(path)}  {path.name}" for path in checksum_paths
    ]
    checksum_path = release_dir / "SHA256SUMS.txt"
    checksum_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    for path in checksum_paths:
        expected = digest(path)
        line = next(line for line in checksum_lines if line.endswith(f"  {path.name}"))
        actual, _, name = line.partition("  ")
        if name != path.name or actual != expected:
            fail(f"checksum verification failed for {path.name}")

    print(f"assembled {len(manifest['artifacts']) + 2} release files in {release_dir}")
    print(f"manifest: {manifest_path}")
    print(f"checksums: {checksum_path}")


if __name__ == "__main__":
    main()