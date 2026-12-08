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
            original = (root / "Cargo.toml").read_bytes()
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
            self.assertEqual(parsed["patch"]["crates-io"]["getrandom_03"]["package"], "getrandom")


if __name__ == "__main__":
    unittest.main()
