# Schema-test randomness compatibility

This unpublished workspace crate adapts the `getrandom` 0.3 API used by
`jsonschema` and `referencing` to `getrandom` 0.4.4 or later. Version 0.3.4
rejects `wasm32-wasip3`; version 0.4 supports it. The workspace patch keeps
schema-validation tests enabled on WASI without copying RNG implementations,
providing custom entropy, or using the unsupported backend.

The adapter re-exports `fill`, `fill_uninit`, `u32`, `u64`, and `Error`, and forwards
the `std` and `wasm_js` features. It uses the platform backend selected by
`getrandom` 0.4. It does not preserve the old custom-backend ABI or the UEFI-specific
error representation, and is not a general-purpose replacement for 0.3.

The SDK's normal dependency graph uses `getrandom` 0.4 directly. Workspace patches
are not inherited by consumers of the published SDK. Remove this crate and its
workspace patch when the schema-test dependencies support WASIp3 themselves.
