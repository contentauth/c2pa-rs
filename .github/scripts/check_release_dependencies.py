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

"""Reject release patches/git dependencies except the verified dev-only RNG adapter."""

import json
from pathlib import Path
import subprocess
import sys
import tomllib

ADAPTER_PATH = Path("support/getrandom-03/Cargo.toml")
ADAPTER_PATCH = {"package": "getrandom", "path": "support/getrandom-03"}


def validate_dependencies(metadata, root, manifest_paths=()):
    """Validate manifests and the all-features, all-platforms Cargo dependency graph."""
    root = root.resolve()
    root_manifest = root / "Cargo.toml"
    adapter_manifest = root / ADAPTER_PATH
    packages = {package["id"]: package for package in metadata["packages"]}
    members = metadata["workspace_members"]
    manifests = {root_manifest, *(Path(path).resolve() for path in manifest_paths)}
    manifests.update(Path(packages[member]["manifest_path"]).resolve() for member in members)
    errors = []
    has_adapter_patch = False

    for path in sorted(manifests):
        with path.open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
        for source, patches in manifest.get("patch", {}).items():
            if not patches:
                errors.append(f"Unapproved empty patch table in {path}: {source}")
            for name, patch in patches.items():
                if (
                    path == root_manifest
                    and source == "crates-io"
                    and name == "getrandom_03"
                    and patch == ADAPTER_PATCH
                ):
                    has_adapter_patch = True
                else:
                    errors.append(f"Unapproved patch in {path}: {source}.{name}")

    for package in packages.values():
        sources = [package.get("source")]
        sources.extend(dep.get("source") for dep in package["dependencies"])
        if any(source and source.startswith("git+") for source in sources):
            errors.append(f"Git dependency in {package['name']}; publish it before releasing")

    if not has_adapter_patch:
        return errors

    adapters = [
        package for package in packages.values()
        if Path(package["manifest_path"]).resolve() == adapter_manifest.resolve()
    ]
    if (
        not adapter_manifest.resolve().is_relative_to(root)
        or len(adapters) != 1
        or adapters[0]["id"] not in members
        or adapters[0]["name"] != "getrandom"
        or adapters[0]["version"] != "0.3.4"
        or adapters[0].get("publish") != []
    ):
        errors.append("The allowed getrandom adapter must be an unpublished 0.3.4 workspace member")
        return errors

    if metadata.get("resolve") is None:
        errors.append("A complete Cargo dependency graph is required to verify the adapter")
        return errors

    adapter_id = adapters[0]["id"]
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    for member in members:
        package = packages[member]
        if package.get("publish") == []:
            continue
        pending = [member]
        visited = set()
        while pending:
            package_id = pending.pop()
            if package_id in visited:
                continue
            visited.add(package_id)
            if package_id == adapter_id:
                errors.append(f"{package['name']} reaches the adapter via normal/build dependencies")
                break
            if package_id not in nodes:
                errors.append(f"Incomplete dependency graph for {package['name']}: {package_id}")
                break
            for dep in nodes[package_id]["deps"]:
                if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
                    pending.append(dep["pkg"])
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
    errors = validate_dependencies(metadata, root, [root / path for path in tracked if path])
    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    if errors:
        return 1
    print("Release dependencies verified: no git/unapproved patches; adapter is dev-only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
