#!/usr/bin/env python3
# Copyright 2026 Adobe. All rights reserved.
# This file is licensed to you under the Apache License,
# Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
# or the MIT license (http://opensource.org/licenses/MIT),
# at your option.

# Unless required by applicable law or agreed to in writing,
# this software is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
# implied. See the LICENSE-MIT and LICENSE-APACHE files for the
# specific language governing permissions and limitations under
# each license.

"""Reject all release patches and git dependencies."""

import json
from pathlib import Path
import subprocess
import sys
import tomllib


def validate_dependencies(metadata, root, manifest_paths=()):
    """Validate manifests and the all-features, all-platforms Cargo dependency graph."""
    root = root.resolve()
    root_manifest = root / "Cargo.toml"
    packages = {package["id"]: package for package in metadata["packages"]}
    members = metadata["workspace_members"]
    manifests = {root_manifest, *(Path(path).resolve() for path in manifest_paths)}
    manifests.update(Path(packages[member]["manifest_path"]).resolve() for member in members)
    errors = []

    for path in sorted(manifests):
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
        for source, patches in manifest.get("patch", {}).items():
            if not patches:
                errors.append(f"Unapproved empty patch table in {path}: {source}")
            for name in patches:
                errors.append(f"Unapproved patch in {path}: {source}.{name}")

    for package in packages.values():
        sources = [package.get("source")]
        sources.extend(dep.get("source") for dep in package["dependencies"])
        if any(source and source.startswith("git+") for source in sources):
            errors.append(f"Git dependency in {package['name']}; publish it before releasing")

    if metadata.get("resolve") is None:
        errors.append("A complete Cargo dependency graph is required to verify release dependencies")
        return errors

    nodes = {node["id"] for node in metadata["resolve"]["nodes"]}
    for package_id in packages.keys() - nodes:
        errors.append(f"Incomplete dependency graph for {packages[package_id]['name']}: {package_id}")
    return errors


def main():
    root = Path(__file__).resolve().parents[2]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--manifest-path", str(root / "Cargo.toml"),
         "--format-version=1", "--all-features"],
        cwd=root,
    ))
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "Cargo.toml", "**/Cargo.toml"], cwd=root,
    ).decode().split("\0")
    # git ls-files also lists unstaged deletions; validate the working-tree manifests.
    manifests = [root / path for path in tracked if path and (root / path).is_file()]
    errors = validate_dependencies(metadata, root, manifests)
    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    if errors:
        return 1
    print("Release dependencies verified: no git dependencies or patches.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
