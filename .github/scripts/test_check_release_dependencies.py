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

"""Regression tests for the release dependency guard; no network or Cargo needed."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_release_dependencies
from check_release_dependencies import validate_dependencies


class ReleaseDependenciesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.joinpath("sdk").mkdir()
        self.write_manifest("Cargo.toml", "[workspace]\n")
        self.write_manifest("sdk/Cargo.toml", "[package]\nname = 'c2pa'\n")
        self.metadata = {
            "workspace_members": ["sdk"],
            "packages": [
                self.package("sdk", "c2pa", "sdk/Cargo.toml"),
                self.package("schema", "jsonschema", "registry/schema/Cargo.toml"),
            ],
            "resolve": {"nodes": [
                self.node("sdk", self.edge("schema", "dev")),
                self.node("schema"),
            ]},
        }

    def write_manifest(self, path, contents):
        self.root.joinpath(path).write_text(contents)

    def package(self, package_id, name, path, publish=None):
        return {"id": package_id, "name": name, "version": "1.0.0", "publish": publish,
                "manifest_path": str(self.root / path), "source": None, "dependencies": []}

    @staticmethod
    def edge(package_id, kind, target=None):
        return {"pkg": package_id, "dep_kinds": [{"kind": kind, "target": target}]}

    @staticmethod
    def node(package_id, *deps):
        return {"id": package_id, "deps": list(deps)}

    def validate(self, *manifests):
        return validate_dependencies(self.metadata, self.root, manifests)

    def test_allows_no_patches(self):
        self.assertEqual(self.validate(), [])

    def test_rejects_other_patches(self):
        self.write_manifest("Cargo.toml", """[patch.crates-io]
c2pa_cbor = { git = "https://example.com/cbor", branch = "main" }
""")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_path_patch(self):
        self.write_manifest("Cargo.toml", """[patch.crates-io]
other = { path = "other", version = "1.0" }
""")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_registry_patch(self):
        self.write_manifest("Cargo.toml", "[patch.crates-io]\nother = { version = '=1.0.0' }\n")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_empty_patch_table(self):
        self.write_manifest("Cargo.toml", "[patch.crates-io]\n")
        self.assertIn("Unapproved empty patch", self.validate()[0])

    def test_rejects_alternate_source_patch(self):
        self.write_manifest("Cargo.toml", "[patch.'https://example.com/other']\nother = { path = 'other' }\n")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_patch_outside_root(self):
        self.write_manifest("sdk/Cargo.toml", """[patch.crates-io]
other = { path = "other" }
""")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_patch_in_non_workspace_manifest(self):
        path = self.root / "other.toml"
        path.write_text("[patch.crates-io]\nother = { path = 'other' }\n")
        self.assertIn("Unapproved patch", self.validate(path)[0])

    def test_checks_all_workspace_members(self):
        self.root.joinpath("ffi").mkdir()
        self.write_manifest("ffi/Cargo.toml", "[package]\nname = 'ffi'\n")
        self.metadata["workspace_members"].append("ffi")
        self.metadata["packages"].append(self.package("ffi", "ffi", "ffi/Cargo.toml"))
        self.metadata["resolve"]["nodes"].append(self.node("ffi"))
        self.write_manifest("ffi/Cargo.toml", "[patch.crates-io]\nother = { path = 'other' }\n")
        self.assertIn("Unapproved patch", self.validate()[0])

    def test_rejects_git_dependency_declarations(self):
        self.metadata["packages"][0]["dependencies"] = [{"source": "git+https://example.com/sdk"}]
        self.assertIn("Git dependency", self.validate()[0])

    def test_rejects_target_specific_git_dependency(self):
        self.metadata["packages"][0]["dependencies"] = [{
            "source": "git+https://example.com/sdk",
            "target": 'cfg(target_os = "wasi")',
            "kind": "dev",
        }]
        self.assertIn("Git dependency", self.validate()[0])

    def test_rejects_transitive_git_packages(self):
        self.metadata["packages"][1]["source"] = "git+https://example.com/schema"
        self.assertIn("Git dependency", self.validate()[0])

    def test_rejects_incomplete_metadata(self):
        self.metadata["resolve"] = None
        self.assertIn("complete Cargo dependency graph", self.validate()[0])

    def test_rejects_missing_graph_nodes(self):
        self.metadata["resolve"]["nodes"] = []
        self.assertIn("Incomplete dependency graph", self.validate()[0])

    def test_main_ignores_deleted_tracked_manifests(self):
        script = self.root / ".github/scripts/check_release_dependencies.py"
        tracked = b"Cargo.toml\0sdk/Cargo.toml\0deleted/Cargo.toml\0"
        with (
            patch.object(check_release_dependencies, "__file__", str(script)),
            patch.object(check_release_dependencies.subprocess, "check_output",
                         side_effect=[json.dumps(self.metadata).encode(), tracked]),
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(check_release_dependencies.main(), 0)


if __name__ == "__main__":
    unittest.main()
