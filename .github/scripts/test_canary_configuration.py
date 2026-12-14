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

"""Exercise the canary's real shell block without fetching or building remote code."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest


class CanaryConfigurationTests(unittest.TestCase):
    def test_overrides_apply_to_every_command_without_editing_manifest(self):
        self.assert_overrides_apply(b"")

    def test_overrides_coexist_with_development_patch(self):
        self.assert_overrides_apply(b'\n[patch.crates-io]\ncanary_probe = { path = "probe" }\n')

    def assert_overrides_apply(self, extra_patch):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/canary-extracted-crates.yml").read_text()
        block = workflow.split("      - name: Build and test\n        run: |\n", 1)[1]
        block = textwrap.dedent(block.split("      - name:", 1)[0])
        log_command = """import json, os, sys
with open(os.environ['CANARY_COMMAND_LOG'], 'a') as log:
    log.write(json.dumps(sys.argv[1:]) + '\\n')
if 'metadata' in sys.argv[1:]:
    print('{"packages": []}')
"""
        mock_commands = f"""cargo() {{
  {shlex.quote(sys.executable)} -c {shlex.quote(log_command)} "$@"
}}
jq() {{ cat >/dev/null; printf '%s\\n' file_io; }}
"""
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            manifest = directory / "Cargo.toml"
            # Keep covering coexistence with a development patch, even though
            # release manifests must not contain any patches.
            original = (root / "Cargo.toml").read_bytes() + extra_patch
            manifest.write_bytes(original)
            log = directory / "commands.jsonl"
            subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", mock_commands + block],
                cwd=directory,
                env={**os.environ, "CANARY_COMMAND_LOG": str(log)},
                check=True,
            )
            commands = [json.loads(line) for line in log.read_text().splitlines()]
            expected_override = [
                "--config", 'patch.crates-io.c2pa_cbor.git="https://github.com/contentauth/c2pa-cbor"',
                "--config", 'patch.crates-io.c2pa_cbor.branch="main"',
            ]
            self.assertEqual(len(commands), 3)
            for command, action in zip(commands, ["metadata", "build", "test"]):
                self.assertEqual(command[:4], expected_override)
                self.assertEqual(command[4], action)
            self.assertEqual(manifest.read_bytes(), original)
            parsed = tomllib.loads(manifest.read_text())
            if extra_patch:
                self.assertEqual(parsed["patch"]["crates-io"]["canary_probe"]["path"], "probe")
            else:
                self.assertNotIn("patch", parsed)


if __name__ == "__main__":
    unittest.main()
