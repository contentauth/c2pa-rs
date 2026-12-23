Unmodified fixture from c2pa-org/conformance PR #504, commit
9837e21771b546a1d7ce63db5143b92b1b87a90b, tests/validation/assets/.

https://github.com/c2pa-org/conformance/pull/504

Tests isolate ingredient structure validation from historical times and trust roots.

SDK sync/async and C API regressions require the malformed ingredient to remain
exportable, without fabricated validation results. Ingredient generation remains
strict. C API export-error contract coverage separately injects an error into the
shared result conversion; it does not represent a genuine asset export failure.
