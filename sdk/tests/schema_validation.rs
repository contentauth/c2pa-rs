// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! Exercise the schema validator at runtime on native, WASI, and browser targets.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

fn validator() -> jsonschema::Validator {
    jsonschema::validator_for(&serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": {"name": {"type": "string", "minLength": 1}},
        "type": "object",
        "properties": {"name": {"$ref": "#/$defs/name"}},
        "required": ["name"],
        "additionalProperties": false
    }))
    .expect("local schema references must compile on every supported target")
}

#[test]
fn compiles_bundled_crjson_schema() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/schemas/crJSON-schema.json"))
            .expect("bundled schema must be JSON");
    jsonschema::validator_for(&schema).expect("bundled schema must compile");
}

#[test]
fn accepts_valid_referenced_value() {
    assert!(validator().is_valid(&serde_json::json!({"name": "c2pa"})));
}

#[test]
fn rejects_invalid_referenced_values() {
    let validator = validator();
    for value in [
        serde_json::json!({}),
        serde_json::json!({"name": ""}),
        serde_json::json!({"name": 42}),
        serde_json::json!({"name": "c2pa", "unexpected": true}),
    ] {
        assert!(!validator.is_valid(&value), "unexpectedly accepted {value}");
        assert!(validator.iter_errors(&value).next().is_some());
    }
}
