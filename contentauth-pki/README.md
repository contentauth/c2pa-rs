# PKI extraction experiment

`contentauth-pki` is an **unpublished, provisional**
workspace crate. The acquisition foundation implements host-driven RFC 3161
timestamp acquisition. Subsequent layers add deterministic timestamp
cryptographic verification, X.509 certificate/profile/chain mechanics,
deterministic OCSP responder discovery, request encoding, and signature/CertID
verification, and certificate-backed COSE Sign1 signing mechanics and verification. Application roles,
profile policy selection, trust, OCSP acceptance, and COSE
host policy remain in the C2PA SDK.

`ParsedCertificate::issuer_candidate` performs ordered, lazy, name-only issuer
discovery with the parsed certificate's strict or explicit SDK-compatible DER
rules. A name match is not issuance, signature verification, CA authority, or
trust. `is_valid_at` checks only an inclusive validity interval at a host-supplied
time. The SDK shares fetched/stapled responder authorization while retaining
historical credential time versus current fetched-responder time, delegated
responder role checks, explicit-trust exceptions, and source-specific log
commit behavior. Network transport, OCSP status windows, and source precedence
remain SDK policy. `ocsp::acquisition::acquire` prepares request DER/base64 once
per subject/issuer pair and yields progress/cancellation and HTTP operations
through `contentauth-sans-io-core`. AIA order, duplicates, URL filtering, and URL
join behavior are preserved. Non-200 and oversized replies advance to the next
responder; transport/read failures and cancellation stop that acquisition.
The host bounds response reads to 1,000,001 bytes, and acquisition accepts at
most 1,000,000 bytes. It returns unchanged, **unverified** bytes, including empty
or malformed bodies; successful acquisition never means cryptographic validity.

`ocsp::checking::check_chain` yields fetch and check operations for each issuing
CA, then the leaf. The SDK composes checking and acquisition with the core
`Nested` adapter: its combined sans-I/O workflow suspends directly on each
progress or HTTP request, rather than asking the host to run an entire fetch.
The host supplies its existing accepted
revocation verdict after checking signatures, issuer binding, responder
authorization, trust, and time. A missing CA response continues; an accepted
revoked CA stops before the leaf. The final self-signed anchor has no in-chain
issuer and is not fetched. Cancelling one acquisition remains no response, not
global workflow cancellation. Empty and singleton chains complete without a
fetch. The original DER collection supplies the chain length without eagerly
parsing unused certificates or changing SDK compatibility error precedence.

The SDK shares `verify.max_ocsp_requests` (default 16) across all CA, leaf, and
fallback-responder HTTP requests for one chain check. A zero allowance prevents
all requests. The host signals a typed request-limit result to acquisition and
checking, stopping further traversal without asserting revocation or
non-revocation. It reports the local limit as informational unavailable evidence:
`signingCredential.ocsp.inaccessible`, with an explicit request-limit diagnostic.
Embedded evidence remains eligible under the existing source-precedence policy;
accepted revocation still stops checking. The allowance counts requests issued
to the host resolver; any resolver-internal redirects or retries remain
transport-owned.

`Context`, HTTP/body I/O, SDK settings, policy,
diagnostics, and final response objects remain SDK-owned. Neither workflow adds
retries or concurrency, or changes supplied-issuer and fallback selection rules.

The OCSP consolidation also includes a bounded correctness change: when the
credential omits its issuer, SDK fallback selection continues past same-name
wrong-key candidates and requires actual leaf issuance before inserting one.
An explicitly supplied issuer is never replaced from the trust list; invalid
issuance makes the OCSP evidence unusable. Delegated authorization requires that
same leaf-to-issuer binding before either path trust or the explicit-responder
trust exception can authorize status. Signature verification and CertID hashes
alone do not establish this binding. Other profile, trust, time, status, source,
and logging rules are unchanged. Same-key reissuance and general multipath
selection are not addressed.

`ParsedCertificate::extended_key_usage` exposes decoded `Eku` values without
parser types or acceptance policy. Missing and present-empty extensions remain
distinct; malformed or duplicate extensions are errors. Standard purposes,
including `ANY`, are descriptive, and custom purposes retain their relative
encoded order. The SDK retains matching precedence, legacy email-protection
fallback, role exclusions, and per-list configuration. Its configured typed
sets preserve legacy OID spelling and parsing tolerance rather than normalizing
previously inert values. `ParsedChain::from_leaf` reuses a parsed leaf while
retaining its strict or SDK-compatible parsing mode and native encoding checks.

The scope is public key infrastructure (PKI) workflows for content authenticity.
COSE is supporting machinery, not a general-purpose COSE environment.

`cose::SigningHeader` constructs protected algorithm/x5chain/content-type headers.
Its `prepare` method returns a `SigningRequest` retaining that immutable header,
payload, and the signing input encoded with the supplied external AAD. The host
signs `request.as_bytes()` and returns the raw signature to
`request.with_signature`, consuming the request and performing certificate-aware
ECDSA DER-to-P1363 normalization. The resulting `PreparedSignature` alone can
serialize an envelope. `PayloadStorage::Embedded` uses the retained payload;
`Detached` omits it. Callers cannot substitute another header or payload during
serialization or bypass normalization with raw signature bytes.
No new public signing type exposes codec types. Certificates retain
their original bytes and order; only DER ECDSA normalization parses the leaf,
retaining legacy trailing-byte acceptance without profile, key/algorithm, or
trust enforcement. Non-DER and non-ECDSA signatures pass through unchanged.
Preparation does not prove that the host signed the supplied input or that its
signature is valid. Those guarantees require separate cryptographic verification.

`cose::signing::workflow::sign` uses `contentauth-sans-io-core::Workflow` to
request certificates, a raw signature, optional timestamp metadata, and optional
OCSP responses. `SigningEnvelope` owns the related payload, external AAD, and
signing order, retaining the exact bytes through suspension and completion.
The host can suspend at every operation without an executor.
V1 requests timestamp and OCSP evidence before signing; V2 signs and normalizes
before requesting a timestamp over the CBOR-encoded signature and collecting
OCSP responses. Timestamp operations contain the exact CounterSignature input,
not an RFC 3161 request body, preserving custom timestamp providers.
`SignatureInput` and `TimestampInput` are distinct opaque types whose `as_bytes`
methods expose the workflow-generated Sign1 and CounterSignature encodings.
`SigningReply::Timestamp` accepts only optional `TimestampMetadata`, containing
a `TimestampContainer` and an explicit `sigTst` or `sigTst2` choice. It cannot
carry arbitrary headers or `rVals`; OCSP collection alone adds the one optional
`rVals` entry. Container bytes remain unverified, and hosts retain response/token
selection and timestamp acceptance policy.
Provider failure stops the workflow; `None` timestamp metadata or an empty OCSP
list represents absence, not failure. `SigningOutput` retains the prepared signature and
unverified metadata, without asserting signature validity or evidence trust.

`UnprotectedHeader::from_cbor` structurally decodes the host's metadata;
`UnprotectedHeader::new` creates an empty map. `PreparedSignature::to_tagged_vec`
accepts this typed header, not interchangeable CBOR/signature byte arrays.
Structural decoding does not interpret timestamps, OCSP, or padding policy.
The SDK drives the same workflow through sync/async signer/custom-provider
invocation, retaining timestamp acquisition and acceptance, `Context`, JUMBF reservation estimates, and
`pad`/`pad2` policy. `cose::headers::TimestampContainer` encodes and decodes
opaque timestamp tokens without enforcing token counts or interpreting DER.
`cose::headers::ProtectedHeaderBytes::countersignature_input` preserves exact
protected bytes and byte-string payload encoding; `encode_ocsp_responses` preserves response order,
duplicates, and empty values. `ParsedSign1::ocsp_response` borrows unverified
stapled bytes. The SDK retains first-header/version selection, single-token
acceptance, `sigTst` response versus `sigTst2` token selection, OCSP fetch
precedence, and diagnostics. Narrow `sdk-compat` bridges operate directly on
mutable legacy decoded headers without reparsing an envelope.
Plain timestamp and OCSP CBOR encoding uses `c2pa_cbor`, with differential
tests against the legacy encoder across byte-string length boundaries.
Timestamp decoding retains the legacy codec: `c2pa_cbor` currently differs
on sequence-shaped structs, text token values, trailing-byte acceptance, and
diagnostic strings.
Tests pin those differences rather than silently changing SDK acceptance.
The borrowed `ProtectedHeaderBytes` receiver distinguishes encoded headers from
message bytes, preventing accidental argument swaps without parsing or changing
legacy acceptance. Timestamp bridge tests round-trip real CMS tokens and
arbitrary binary bytes through containers and tagged COSE headers.
These operations are pure deterministic encoding/conversion, not a new
host-driven async workflow: there is no private callback state machine or
executor. Existing timestamp acquisition continues to use
`contentauth-sans-io-core` as described below.

The crate uses `std` but has no HTTP client, executor, ambient clock, random
number generator, SDK dependency, or implicit I/O. It uses
`contentauth-sans-io-core` 0.2.0 to yield an owned HTTP request and accept an
owned response. The host supplies a fresh nonce and performs all external
effects. Native, browser WebAssembly, and WASI hosts drive the same workflow.

## Current contract

The `timestamp::acquisition` module contains the timestamp acquisition API;
workflow APIs are not re-exported at the crate root. Call
`timestamp::acquisition::acquire` with a message and host-supplied nonce, or
`timestamp::acquisition::acquire_with_body`
with a customized DER request. Drive `Workflow::advance`, inspect its
`outstanding_requests`, perform the `AcquisitionRequest::HttpPost`, and call
`fulfill` with that operation's ID and an `AcquisitionReply::Http`. After
`Step::Complete`, `finish` returns `UnverifiedTimeStampResponse`. No task or
network operation starts merely by constructing a workflow.

Both constructors accept `http::Uri` and `http::HeaderMap`, so malformed URI
and header text is rejected at the host boundary. Repeated header values are
preserved. Standard requests accept `timestamp::acquisition::Nonce::new(value)`;
the host supplies the random value. This type makes the input explicit without
claiming freshness or attaching a clock. Custom DER nonces retain their
original ASN.1 representation, including absence and values wider than 64 bits.
Hosts can keep acquisition times or other metadata alongside their workflow;
neither a nonce nor its reflection establishes timestamp validity.

The workflow is useful even for this single POST: it separates deterministic
request/response processing from transport and scheduling, so blocking, async,
browser, and WASI drivers share the same protocol checks without an executor
dependency. A host may stop driving it to cancel. Later multi-operation PKI
workflows can use the same host loop, but no future complexity is required to
justify this boundary.

```mermaid
stateDiagram-v2
    [*] --> Constructed: acquire / acquire_with_body
    Constructed --> RequestingTimestamp: advance
    RequestingTimestamp --> AwaitHost: yield HttpPost
    AwaitHost --> CheckingTimestampResponse: fulfill response, then advance
    AwaitHost --> Failed: fulfill transport failure, then advance
    CheckingTimestampResponse --> Failed: HTTP envelope, size, DER, or nonce error
    CheckingTimestampResponse --> Complete: return original unverified bytes
    Complete --> [*]: finish
    Failed --> [*]: report error
```

These are conceptual states; `RequestingTimestamp` and
`CheckingTimestampResponse` are the workflow's one-word phase labels.
Constructors can fail before a workflow exists. `Complete` means acquired, not
cryptographically verified.

The workflow preserves the SDK's decode/re-encode treatment of custom request
bodies, additional headers, HTTP 200 requirement, and exact
`application/timestamp-reply` content type (parameters are not accepted).
It checks reflected nonces when a granted response contains timestamp
information, including missing or unexpected nonces. Non-granted responses and
missing tokens are deliberately passed to the verifier rather
than mistaken for verified results. Original response bytes are retained;
signed CMS data is not re-encoded for return to the verifier.

Hosts **must bound response reads to `MAX_RESPONSE_BYTES + 1` (1,000,001 bytes)**,
using the exported `timestamp::acquisition::MAX_RESPONSE_BYTES` constant.
Never reserve memory from an untrusted `Content-Length`, and retain typed transport/body-read errors
where their host API supports them. Acquisition rejects bodies larger than
1,000,000 bytes explicitly. This replaces the SDK's historical silent truncation.
The SDK adapter does not read error bodies, preserving HTTP-error precedence.

The host owns networking and resolver policy, credentials, clocks/time inputs,
entropy/nonces, retries, timeout, cancellation, and bounded streaming reads.
The SDK retains `Settings`/`Context` interpretation and its current sync-only
retry/backoff behavior, including the browser exception. Every attempt receives
the configured timeout. Async acquisition does not introduce new retries.
Resolver errors and read errors remain typed SDK errors, not strings sent
through the generic workflow transport-error path.
The SDK also supplies the host request scheduler with a limit of 1,000,001 bytes,
so scheduler buffering is bounded while acquisition can detect one-byte overflow.
Any stricter host-selected scheduler limit still takes precedence.

`AcquisitionError::HttpErrorResponse` retains the HTTP status and original
headers through its `status()` and `headers()` accessors, including `Retry-After`.
The workflow does not interpret delay-seconds or HTTP dates or schedule retries.
The SDK adapter deliberately preserves its existing error variant and
settings-based backoff; this layer does not change its retry policy.

Request/reply debug output omits URI, headers, body contents, and transport
diagnostics; acquired-response debug output reports only its byte count.
HTTP failure metadata omits headers from both debug and display output.
Accessing or logging the raw data is an explicit host action: sanitize any
headers or transport diagnostics before displaying them. In particular,
`AcquisitionError::Transport` retains the host-provided diagnostic string.

Provider and signer customization APIs are unchanged. In particular, the
historical behavior that suppresses a provider request-body failure as `None`
remains host-side; it is not a new success or fallback in this crate.

## Legacy SDK helpers

The following SDK helpers are deprecated since 0.93.0 and scheduled for removal
in 0.94.0 (mid-March):

| Legacy helper | PKI replacement |
| --- | --- |
| `timestamptoken_from_timestamprsp` (crate-internal COSE helper) | `timestamp::verification::token_from_response` |
| `crypto::time_stamp::tsa_signer_cert_der_from_token` | `timestamp::verification::signer_certificate_from_token` |
| `crypto::time_stamp::default_rfc3161_message` | `timestamp::acquisition::request_body` with a fresh host-supplied nonce |

Existing wrappers preserve their SDK error mappings and request nonce generation
until removal. Internal SDK adapters use crate-private helpers instead of the
deprecated entry points. This does not publish this provisional crate or establish
a supported SDK packaging contract.

The SDK timestamp namespace is now `c2pa::pki::time_stamp`. The old public
`c2pa::crypto::time_stamp` paths are deprecated aliases on the same schedule,
not a change to this crate's boundary. Rust warns for imports of the deprecated
module, but does not currently propagate reexport deprecations to direct item
imports; the previously deprecated helpers still warn.
Those helpers remain only in `c2pa::crypto::time_stamp`, keeping the new SDK
`pki::time_stamp` namespace free of legacy deprecations.

The SDK's `pki::time_stamp::verify_time_stamp`/`verify_time_stamp_async`,
`default_rfc3161_request`/`default_rfc3161_request_async`, and provider/signer
customization APIs are not deprecated: they still own SDK policy, reporting,
`Context`, and external effects, rather than merely forwarding relocated parsing
or encoding.

## Outcomes and policy boundaries

`x509::pem` shares structural PEM decoding and deterministic certificate-chain
encoding without validating labels or certificate DER. Encoding preserves order,
duplicates, padded Base64, 64-column lines, LF endings, and empty blocks. Decoding
is incremental so hosts retain their own partial-update and error behavior.
Decoded blocks use `CertificateDer`; encoded sequences use `CertificateChainPem`.
These distinct types identify the intended encoding without claiming certificate
validity. Both borrow bytes through `AsRef<[u8]>` and transfer ownership through
`into_bytes()` at host boundaries.
JSON-escaped newline normalization, mixed credential/hash lists, private-credential
acceptance, and trust-list metadata remain SDK policy.

`ParsedCertificate::candidate_chain` assembles an untrusted sequence using decoded
issuer/subject name equality and the first unused matching candidate. It preserves
duplicate occurrences, omits unrelated entries, and terminates cycles; it does not
authenticate issuance or establish a valid path. Its `CertificateChain` result is
nonempty, exposes the starting `leaf()` and ordered `certificates()`, and is distinct
from the `ParsedChain` context used for backend evaluation.
The OCSP `issuer_candidate` method
continues to use raw-name matching and lazy, malformed-candidate skipping instead.
Timestamp signature results retain their parsed signer for metadata, profile checks,
and candidate assembly. Candidate assembly checks every remaining certificate before
ordering, including unrelated entries. Envelope parsing still eagerly rejects malformed
embedded certificates before message-imprint or trust decisions. Normal parsed contexts
remain strict; the SDK explicitly opts reused contexts into its legacy profile rules
through `sdk_compat::legacy_certificate`, without decoding their DER again.
SDK profile adapters accept either DER or a parsed certificate as one exclusive
input, never independent encodings that could identify different certificates.
DER decoding stays at its existing validation stage, preserving error precedence.

Trust evaluation still owns its parsed-chain context and backend preflights. The SDK
does not reuse timestamp candidate ordering as trust evidence, eagerly parse unused
OCSP candidates, or retain native objects across raw-crypto lock scopes.

| Outcome | Meaning in this layer |
| --- | --- |
| Parsed | ASN.1 structure decoded; no authenticity claim. Codecs are private. |
| Acquired/unverified | HTTP envelope, structure, and available reflected nonce checked; original bytes returned. |
| Signature-verified | `SignatureVerifiedTimestamp`: CMS signature and signed-attribute digest checked; not yet bound to the host message. |
| Cryptographically verified | `VerifiedTimestamp`: signature plus message imprint checked. Not an accepted signing time. |
| Certificate-signature-verified | `SignatureVerifiedChain`: each certificate signature checked against the next key; not CA authorization or trust. |
| Profile-valid | `ProfileValidCertificate`: supplied profile constraints and host time satisfied; no signature or trust check. |
| Anchor-associated | `AnchorAssociation`: valid path to one explicitly supplied anchor set at the supplied time; not role authorization or host trust. |
| OCSP signature-verified | `SignatureVerifiedOcspResponse`: responder ID and signature checked; candidate path is not trusted or profile-valid. |
| OCSP certificate-bound | `CertificateBoundResponse`: authenticated claim matches the supplied leaf serial and both issuer hashes; not a revocation verdict. |
| Trusted | Not produced here. SDK trust policy and C2PA/CAWG reporting remain authoritative. |

These are distinct claims, not interchangeable booleans. The crate accepts
explicit facts and policy inputs chosen by the host, rather than inferring
SDK policy, configuring resolvers, consulting settings, or emitting C2PA status
codes.

## OCSP boundary

SDK `crypto::ocsp::OcspResponse` is deprecated since 0.93.0 for removal in
0.94.0 (scheduled for mid-March 2027). Like the legacy COSE verifier and error
types, this retirement uses the pre-1.0 deprecation policy's best-effort
exception: there is no drop-in replacement for this SDK policy-bearing result.
Its public path, fields, `Default`, and the deprecated
`crypto::cose::check_ocsp_status`/`check_ocsp_status_async` return type remain
unchanged. Use `c2pa::Reader` for high-level manifest validation. Independent
consumers can use `ocsp::ParsedOcspResponse` and signature/certificate-bound
evidence, but must explicitly apply freshness, responder authorization, trust,
revocation acceptance, and reporting policy. Those evidence types are not
equivalent to the SDK result. No replacement public SDK type is introduced,
and the deprecated type is not moved into SDK `pki`.

`x509::ParsedCertificate::ocsp_responder_uris` returns
ordered OCSP URI facts, including duplicates and syntactically invalid URLs.
Missing or empty AIA, or no OCSP URI, produces an empty vector; duplicate
certificate extensions and malformed AIA produce typed `DiscoveryError` failures.
`ocsp::request_der` encodes one unsigned, nonce-free SHA-1 CertID request with
explicit NULL algorithm parameters. It shares the response-binding core's
certificate decoding, issuer-name re-encoding, key-bit hashing, and signed serial
semantics; parsed-chain binding reuses those inputs without DER reparsing.
Both response-binding iterators prepare certificate inputs lazily once per
iterator, rather than rebuilding them for each response's CertID.
Request construction does not enforce issuer linkage or certificate policy. Request
inputs must contain a complete certificate without trailing bytes, matching
the pinned main migration; discovery retains the opaque certificate parser's
trailing-byte compatibility through the explicit SDK certificate parsing bridge.
Normal certificate parsing is strict.
Request bytes for canonical fixtures are unchanged.
`RequestError` distinguishes malformed subject, malformed issuer, and encoding
failures. Both new error enums are non-exhaustive.

Neither discovery nor request construction establishes response validity,
responder authorization, trusted revocation status, or acceptance. URL parsing,
scheme handling, responder ordering/selection, base64 HTTP transport encoding,
and fetching remain SDK-side. The adapter deliberately preserves its historical
skip/fallback behavior for malformed inputs, rather than changing reporting or
resource policy. There is no new HTTP dependency or OCSP workflow.

`ocsp::ParsedOcspResponse::from_der` decodes claims without authenticating them.
`verify_signature(&ParsedChain)` returns a distinct
`SignatureVerifiedOcspResponse`, selecting
an embedded responder by ID and signature rather than certificate order. An
issuing CA can sign without embedded certificates; its direct issuance of the
host's leaf, signature, and CA authority are checked with
`x509::ParsedCertificate::is_issued_by`. That check is reusable for delegated
issuance, but establishes no profile, validity time, path trust, or role policy.

`responses_for_chain(&ParsedChain)` returns `CertificateBoundResponse` values only for
matching serial numbers, issuer-name hashes, and issuer-key hashes (the existing
SHA-1/SHA-256 support). Unverified `SingleResponse` claims cannot construct that
evidence. Neither evidence type means Good is accepted, fresh, trusted, or valid
for a host-selected role. ASN.1 codecs remain private. The SDK's delegated-issuance
adapter uses the existing feature-gated `sdk_compat::parse_certificate` to retain
legacy trailing-certificate-byte acceptance; normal `ParsedCertificate::from_der`
remains strict.

Both entry points reuse the parsed signing leaf and issuer. Responder candidates
remain DER collections, not a `ParsedChain`: their order does not establish a
certificate path. The SDK uses the feature-gated
`sdk_compat::verify_ocsp_signature` bridge where eagerly constructing a chain
would change missing/malformed-input handling or error precedence. Raw
signing-chain verification is not part of the normal OCSP API. The slice-based
`responses_for_certificate` entry point remains available for compatibility.

OCSP `ParseError` and `VerificationError` are non-exhaustive. Hosts must handle
future categories without treating them as authenticated evidence or acceptance.
The SDK retains unknown verification errors as failures with their diagnostics;
its mappings for known categories remain unchanged.

OCSP uses RustCrypto DER models and `time::OffsetDateTime`, retaining signed,
unrestricted-length serial numbers and pre-epoch dates. Signatures cover the
received response-data bytes, not a reconstruction; trailing bytes after a
complete envelope or basic response remain compatible. Fractional status times
fail lazily when the matching claim is inspected, retaining SDK filtering order.
Embedded certificates remain opaque until verification with `x509-parser`.
`InvalidEmbeddedCertificate` lets the SDK ignore a malformed embedded certificate
with its existing informational diagnostic, distinct from a malformed supplied
issuer's `InvalidCertificate` failure.

Production response codecs are private to this crate. The SDK retains its request
codec and test-only response builders/calendar regressions, without adding public
low-level types or a response-codec compatibility bridge.

```rust
use contentauth_pki::{ocsp::ParsedOcspResponse, x509::chain::ParsedChain};

fn inspect(response: &[u8], signing_chain: &ParsedChain<'_>)
    -> Result<(), Box<dyn std::error::Error>>
{
    let parsed = ParsedOcspResponse::from_der(response)?;
    let signed = parsed.verify_signature(signing_chain)?;

    for bound in signed.responses_for_chain(signing_chain) {
        let claim = bound.claims();
        let _status = claim.status()?;
        let _this_update = claim.this_update()?;
        let _next_update = claim.next_update()?;

        // Apply host responder/profile/trust and temporal policy before acceptance.
    }

    Ok(())
}
```

Status times are decoded lazily, preserving the SDK's error precedence and
whole-second status-time compatibility. The SDK filters future responses before
interpreting status and retains stale-Good/inconclusive, missing-nextUpdate
(`producedAt + 24 hours`), revocation-reason, and signing-time rules. Its isolated
diagnostics, source precedence, and issuer/delegated authorization paths are
unchanged. Authentication does not add revocation or resource-budget rules;
verification budgets remain the separate unresolved #3026 scope.

`Settings`/`Context`, HTTP resolvers, allocation-bounded response reads, fallback,
retries, timeouts, cancellation, evidence collection, trust-list composition,
and C2PA/CAWG status reporting remain SDK-side. There is no OCSP acquisition
workflow or general-purpose COSE API in this layer.

## X.509 boundary

`x509::ParsedCertificate::from_der` parses DER once, borrowing the original bytes
and keeping the parser representation private. Parsing establishes no signature,
profile, or trust guarantee. Only original DER and purpose-presence facts are
exposed; purpose exclusions are checked with `ParsedCertificate::check_disallowed_ekus`.
Allowed, mandatory, forbidden and inspected purposes all use `x509::eku::Eku`.
Named standard purposes and validated custom dotted-decimal OIDs share one value
type; ASN.1 metadata and representation remain private.

`x509::profile::ProfilePolicy::check_certificate` takes a borrowed
`ParsedCertificate` and host-selected `time::OffsetDateTime`.
`ProfilePolicy::new(allowed, mandatory)` enables end-entity constraints and
disables both specialty-purpose and empty-list emailProtection bypasses; all
fields are overrideable. No clock or configuration is consulted. Validity
remains inclusive at Unix-second resolution, converted at the backend boundary.
Returned evaluation times identify host inputs, not verified timestamps.
Parsing and profile rejections include explicit diagnostics while retaining
`ProfileError`'s constructible `kind` and `diagnostic: Option<&'static str>` shape
and rejection precedence;
SDK error/status mapping remains host-side.

Reuse the same parsed certificate for purpose and profile checks:

```rust
let certificate = contentauth_pki::x509::ParsedCertificate::from_der(der)?;
certificate.check_disallowed_ekus(&disallowed)?;
let profile_valid = policy.check_certificate(&certificate, validation_time)?;
```

Default parsing rejects trailing certificate DER. Strict RSA-PSS checking
validates ordered hash/MGF parameters and legitimate nonnegative salt lengths
and trailer field 1, rather than rejecting all optional fields. Only the
feature-gated, provisional `sdk_compat::parse_certificate` bridge opts into the
SDK's existing trailing-DER and legacy RSA-PSS acceptance. Original signed bytes
are never reconstructed. CMS timestamp strictness and verification ordering are
unchanged. The profile-valid result borrows the exact parsed certificate, not
its policy, so that certificate must remain alive after the check.
The SDK bridge caches intermediate parsing in evaluation order to preserve
legacy rejection precedence; OpenSSL path evaluation does not add an
`x509-parser` admission check for intermediates. Out-of-range legacy Unix times
use a narrow compatibility check returning no dated association proof.

The hidden SDK `check_certificate_profile` and
`check_end_entity_certificate_profile` compatibility APIs are deprecated in
favor of this method. Select `end_entity = false` or `true`, respectively, and
parse with `ParsedCertificate::from_der`. Keep role selection, time, and reporting
host-side, including mapping parsing and profile failures. The hidden SDK
`tsa_signer_cert_der_from_token` lookup is also deprecated in favor of
`timestamp::verification::signer_certificate_from_token`, which returns an
unverified certificate and crate-specific errors. SDK-specific timestamp
verification, trust, and acquisition orchestration are not deprecated: those
still apply host policy beyond the extracted primitives.

These three compatibility APIs are deprecated since 0.93.0 and will be removed
in 0.94.0, scheduled for mid-March 2027.

The SDK's certificate-policy family now lives in the directory module
`c2pa::pki::x509`: `CertificateTrustPolicy`, `TrustAnchorType`, `TrustAnchor`,
`CertificateTrustError`, `InvalidCertificateError`, and `CertificateProfileError`,
alongside `CertificateInfo`. Replace the old `c2pa::crypto::cose` imports with
these canonical paths. The externally public old names remain direct,
identity-preserving aliases, deprecated since 0.93.0 for removal in 0.94.0
(scheduled for mid-March 2027). Rust currently does not reliably propagate
deprecations on direct `pub use` aliases to downstream uses; the canonical types
are not deprecated and no wrappers are introduced to force warnings.
`TrustAnchor` is the existing type returned by all three public policy getters;
it now has a canonical name, not a newly invented legacy reexport.
`CertificateProfileError` remains the exact
`contentauth_pki::x509::profile::CertificateProfileError` type.

This is a namespace/organization move only. Application trust, EKU roles and
configuration, settings defaults, `Context`, and reporting remain SDK-owned.
Private profile and trust adapters and their source-local tests move with the
policy; shared crypto test fixtures remain in place. Legacy `CoseError`,
`Verifier`, signing, parsing, and timestamp wrappers remain in `crypto::cose`.

Low-level trust policy is not an intended public SDK use case. Configure trust
through `c2pa::Settings`/`c2pa::Context` and use high-level manifest validation.
`CertificateTrustPolicy::check_certificate_trust` and
`check_certificate_trust_for` (including both generated async variants),
`add_trust_anchors`, `retain_trust_anchors`, `signing_trust_anchors`,
`tsa_trust_anchors`, and `cawg_trust_anchors` are deprecated since 0.93.0,
with the intention of making them crate-private in 0.94.0 (scheduled for
mid-March 2027), after the 0.93 release. The public `TrustAnchor::trust_anchor_type`
field has the same deprecation and intended visibility transition.
Their current public visibility, behavior, return identities and errors remain
unchanged during the compatibility period. These canonical method/field
deprecations are separate from the old namespace-alias deprecations and do
produce compiler warnings.

The `From<settings::TrustListKind>` conversion into `TrustAnchorType` is retained
and its intended departure from the public SDK contract in 0.94.0 is documented.
Rust cannot effectively deprecate `From`/`Into` implementations or make a trait
implementation crate-private independently, so no compiler warning is claimed
and the implementation is not removed in this change.

Relocation to `pki::x509` does not endorse these low-level methods as new public
SDK APIs. Constructors, unlisted methods, canonical types and SDK error
constituents are not blanket-deprecated by this transition.
The retained trust methods are not replaced by the chain APIs below: they select eligible
anchor sets, apply passthrough and private-credential policy, and return SDK
trust-list associations. Application trust, EKU configuration and reporting
remain SDK-owned, not relocated mechanics to replace with a chain result.
`c2pa::pki::x509::CertificateInfo` and `CertificateProfileError` are unchanged.

The SDK carries `CertificateInfo` and `AsyncCoseSigner` forward at
`c2pa::pki::x509::CertificateInfo` and `c2pa::pki::cose::AsyncCoseSigner`.
Replace imports from
`c2pa::crypto::cose` with these paths; fields, trait methods, supertraits,
platform-specific async behavior, and CAWG credential-holder integration are
unchanged. The canonical APIs are not deprecated. The old paths are direct,
identity-preserving reexports deprecated since 0.93.0 for removal in 0.94.0
(scheduled for mid-March 2027). Rust currently does not reliably propagate
`#[deprecated]` on these `pub use` aliases to downstream uses; the annotations
and this migration notice do not guarantee compiler warnings.

`x509::chain::ParsedChain::from_der(leaf, intermediates)` binds and parses a leaf
and its supplied intermediates once. A byte-identical leaf at the beginning of
the sequence is not duplicated. Profile checks borrow `context.leaf()`;
`context.verify_chain_signatures()` and
`context.validate_chain_to_anchors(&anchors, validation_time)` borrow the same
context, with no second independent leaf-DER argument. Their opaque results
retain that association and expose only facts, not parser metadata. The checks
are independent; neither requires a proof from another check.

`x509::chain::AnchorList::from_der(anchor_ders)` borrows an ordered anchor list
without copying DER or applying trust policy. A host may retain one list across
many chain evaluations. Rust-native evaluation lazily caches parseable anchors;
malformed entries are skipped at the original evaluation stage. OpenSSL retains
its rejection of malformed entries and parses anchors during each evaluation.
Construction is infallible so it cannot move an anchor failure ahead of existing
certificate, signature, or time failures. Empty lists establish no association;
entry order, duplicates, and legacy trailing-DER acceptance are preserved.

Parsed certificates, chains, anchor lists, and the borrowed evaluation results
are `Send + Sync`. Lazy Rust caches use `OnceLock`, so a shared chain or anchor
list can be evaluated concurrently without reparsing its Rust representation.
No public holder retains OpenSSL objects or a lock guard. Each direct OpenSSL
operation acquires the existing `c2pa_raw_crypto::OpenSslMutex`; construction,
use, error formatting, and destruction all occur before release, including
failure paths. Chain construction checks OpenSSL encodings in the original
order, then discards those native objects; path evaluation deliberately reparses
inside its own guarded scope. This trades repeated OpenSSL parsing for complete
lock coverage without a fallible, potentially poisoned lock acquisition in
`Drop`. Raw-crypto signature validators acquire that same non-reentrant lock
themselves, so they are called only outside these guarded scopes.

`ParsedChain::verify_chain_signatures` is explicitly cryptographic: it checks
signatures only, not issuer names or CA authorization.
`ParsedChain::validate_chain_to_anchors` checks the existing backend's
chain/CA-authorization and validity mechanics against exactly one supplied
anchor set. The SDK filters anchor sets by list type and their own effective
EKUs before calling it, then
associates the returned result with its trust-list URI. Private credential
membership and passthrough remain separate host decisions, not chain proofs.
No trust anchors or clock are selected inside the crate, including OpenSSL's
evaluation time: the host always supplies it explicitly. Chain failures wrap the
unchanged non-exhaustive `ChainError` in `ChainFailure`, with an explicit
diagnostic. `AnchorAssociation::anchors()` identifies the supplied `AnchorList`,
not matched anchors or a reconstructed path. Matched-path metadata remains
unavailable through this backend-neutral API; configured candidates must not be
presented as matched anchors.

The SDK is the current in-repository host for these X.509 mechanics. This is not
intended to be a general-purpose PKI crate. Future extraction may introduce
other C2PA/CAWG-specific callers that reuse an `AnchorList`, parse each chain
once, and compose profile/purpose and anchor-association checks at a host-selected
time. The full trust check remains the responsibility of this crate together
with its callers, including signature/message binding, revocation requirements,
role-specific trust, and application acceptance. This unpublished crate does not
provide a universal full-trust pipeline or claim another production consumer.

The SDK retains `CertificateRole` and selects the settled #3040 policy: claim
signers explicitly reject timeStamping/OCSPSigning through
`ParsedCertificate::check_disallowed_ekus`; TSA/delegated OCSP roles clear
configured purposes and require their respective mandatory EKU. CAWG identity profiles deliberately do
not inherit claim exclusions. CAWG documentSigning, interim S/MIME policies,
cutoff, and trusted associated timestamps remain unchanged; #3077 is separate.
The generic SDK profile APIs retain their existing compatibility contract.
Issuer-signed OCSP still uses its separate issuing-CA authorization path.

Defaults, absent/empty/explicit lists, and anchor-local additions are interpreted
by the SDK, not migrated into this crate. A nonempty configured list still
selects supported alternate claim purposes rather than universally requiring
claimSigning; an explicitly selected empty-list emailProtection fallback is
preserved. Mixed-specialty/anyExtendedKeyUsage restrictions, CA constraints,
algorithm checks, and existing failure precedence are retained. Existing
OpenSSL/Rust-native path-building differences are not silently harmonized:
OpenSSL uses strict/partial-chain path building and operation-local native
representations; Rust-native reuses parsed certificates, checks issuer/subject
linkage in the supplied linear path, and searches its existing anchor
relationships. The provisional SDK chain bridge retains the SDK's original
native signature/CA-only linkage rule and legacy parsing. The SDK also retains
its original supported-standard/custom-EKU matching rules, so typed standard
purposes do not broaden its configured accepted purposes. Its configuration
adapter retains tolerated inert OID spellings (including invalid initial arcs)
without dropping or canonicalizing them; unparseable values produce the
repository-standard `InvalidEku` error. Supported PKI constructors validate OID
arc constraints. An association is
never a full certificate-profile or revocation verdict.

Certificate parsers, signature-algorithm helpers, and strict SKI decoding remain
crate-private and shared with timestamp verification. No public ASN.1 type or
codec API, general settings migration, OCSP fetch, or revocation-budget policy is
introduced.

The crate has no direct `nom` dependency. The shared certificate RSA-PSS parser
uses fallible ASN.1 decoding without constructing `nom` errors; legacy
certificate parameter acceptance, including ignored trailing parameters, is
confined to the SDK bridge. ASN.1/X.509 dependencies still bring `nom` transitively; migrating
those dependencies is a separate effort.

## Verifying a timestamp

The public API stays under `timestamp::verification`. `ParsedTimestamp::parse`
accepts a granted RFC 3161 response or a legacy bare token and retains the received
CMS encoding for signed-attribute verification. No I/O suspension is necessary.

```rust
use contentauth_pki::timestamp::verification::ParsedTimestamp;

fn verify_first_signer(token: &[u8], message: &[u8])
    -> Result<(), Box<dyn std::error::Error>>
{
    let parsed = ParsedTimestamp::parse(token)?;

    let signed = parsed.verify_signatures().next().ok_or("no timestamp signer")??;

    // Host temporal policy: use the attested time, certificate bounds, and
    // accuracy, not the current clock or a CMS signingTime attribute.
    let time = signed.generation_time().timestamp();
    let (start, end) = signed.signer_validity();
    let margin = signed.accuracy_seconds();

    if time < start.saturating_sub(margin) || time > end.saturating_add(margin) {
        return Err("timestamp outside signer validity".into());
    }

    let verified = signed.verify_message_imprint(message)?;
    let signer_certificate_der = verified.signature().signer_certificate();

    // Validate this certificate's TSA profile and chain against host TSA
    // anchors before treating verified.generation_time() as accepted time.
    let _ = signer_certificate_der;

    // These are only cryptographic and temporal checks, not a trust verdict.
    Ok(())
}
```

Hosts trying multiple signers iterate `verify_signatures`, retaining failures
according to their reporting policy. Certificate lookup uses the first match in
decoded certificate order, including strict SKI decoding; it does not try every
certificate sharing an identifier. Duplicate signature values are rejected even
when a SET OF decoder would collapse identical SignerInfos. RSA-PSS parameters
and SPKI restrictions remain strict PS256/384/512, with legacy PKCS#1 v1.5
compatibility. CMS SHA-1 digests remain distinct from SHA-256/384/512-only message
imprints. No supported algorithm profile is expanded by this layer.

`VerificationError` carries a typed failure kind, stage, and diagnostic, without
SDK status codes. `VerificationErrorKind` is non-exhaustive: downstream matches
must include a wildcard arm. The SDK maps unknown future kinds to an internal
error retaining the kind's display text, stage, and diagnostic; known mappings
remain unchanged. The public `VerificationError` struct remains constructible.
The SDK preserves signer iteration, temporal-before-imprint
failure precedence, C2PA/CAWG reporting, and timestamp-only diagnostic isolation.
It still chooses profile/EKU policy, orders candidate chains, uses only TSA trust
anchors (not private/claim anchors), and decides legacy acceptance. Successful
cryptography alone never enables trusted CAWG signing-time association.

`signer_certificate_from_token` is explicitly **unverified** certificate lookup.
`token_from_response` only extracts/re-encodes a bare token for `sigTst2`; legacy
`sigTst` keeps the original response bytes. Both packaging and validation reuse
the relocated private codecs. RFC 3161 uses CMS; its verifier does not call COSE
verification or expose a public X.509 codec API.

The independent crate defaults to `rust_native_crypto`. Hosts may instead use
`default-features = false` with `openssl`; the SDK forwards its selected backend
without enabling the independent crate's defaults. Both sync/async SDK adapters
use the same deterministic verifier. Browser verification uses Rust-native
primitives; no browser executor or clock is introduced.

## COSE verification boundary

`crypto::cose::Verifier`, `crypto::cose::CoseError`, and
`identity::x509::X509SignatureVerifier` are
deprecated since SDK 0.93.0 for removal in 0.94.0 (scheduled for mid-March 2027).
This is a leading edge of public API retirement, using the pre-1.0 policy's
best-effort exception: there is no drop-in replacement for their configurable
SDK or CAWG acceptance/reporting contracts. Their existing behavior and public
paths remain available during the transition. Use high-level SDK validation
for C2PA manifests. For independent mechanics, use `ParsedSign1` and
`ParsedSign1::verify_signature`, then explicitly implement the host's role,
profile, trust, timestamp, revocation, CAWG acceptance, and reporting requirements.
Signature verification alone is not equivalent to either SDK verifier.

SDK `crypto::cose::CosePayload` and `crypto::cose::TimeStampStorage` are also
deprecated since 0.93.0 for removal in 0.94.0 (scheduled for mid-March 2027).
This retires public SDK configuration exposure, not internal signing or
verification capabilities, and follows the same pre-1.0 best-effort precedent.
Their public paths, original enum identities, variants, and behavior remain
unchanged during the grace period. They are not relocated into `c2pa::pki`.
For C2PA signing, use `c2pa::Builder`, which selects the detached payload and
timestamp format. Independent COSE applications can use this crate's
`cose::PayloadStorage` and timestamp/header mechanics with explicit host policy
and reporting; these are not drop-in SDK replacements or a supported packaging
contract for this unpublished crate. Internal embedded/detached payload support,
legacy `sigTst` signing and verification, and `sigTst2` support remain intact.

The `From<CoseError> for c2pa::Error` and `From<c2pa::Error> for CoseError`
conversions are documentation-deprecated on the same schedule. Rust cannot
mark trait implementations so that downstream `From`/`Into` calls independently warn;
references to the deprecated `CoseError` type do warn. The conversion
mappings remain unchanged. Keep errors typed at the COSE or SDK boundary, or
explicitly map the relevant variants into host errors/reporting rather than
relying on these lossy compatibility conversions.

`Verifier`, its implementation and tests, and the shared `CoseError` type now
live in the private SDK `crypto/cose/deprecated.rs` module with the other legacy
shims, without duplicate types or extra public re-export hops. `CoseError` is
also deprecated: independent COSE consumers should use operation-specific
`cose::VerificationError` or `cose::SigningError` and explicitly map failures
into host errors/reporting. These are not drop-in replacements for the combined
SDK error type. Existing variants and conversions remain unchanged, and no
other identity API is deprecated by this change.

SDK validation preserves existing acceptance and reporting, but direct users of
the SDK's codec-exposing APIs have an explicit deprecation transition described
below. This unpublished crate's provisional API covers certificate-backed Sign1
verification, not general-purpose COSE signing or key management. No public SDK
parsed-signature wrapper is introduced. Future codec changes should remain
internal to the opaque independent API rather than expose replacement codec
types to callers.

`cose::ParsedSign1::from_tagged_slice` decodes tagged Sign1 without authenticating
its payload or headers. The opaque parser retains the original protected-header
bytes, including accepted noncanonical encodings. Algorithm decoding accepts the
same ES256/384/512, PS256/384/512, and Ed25519 labels as the SDK, including its
legacy private-label representation; unprotected algorithms are not selected.

The host must explicitly select `CertificateHeaderPolicy::C2pa`. This preserves
integer label 33 over text `x5chain` in either header; duplicate same labels across
protected/unprotected headers are rejected before value decoding, even when
malformed. A single certificate byte string (including a legacy empty byte string)
or nonempty array of byte strings is decoded without skipping malformed members.
Certificate decoding and signature verification are subsequent, separate checks.
No new header/profile acceptance rules are introduced.

`verify_signature` selects `Payload::Embedded` or `Payload::Detached(bytes)` and
external AAD, constructs the exact Sign1 signature input, checks the leaf key's
algorithm/EC curve, and invokes the existing raw verifier. Detached bytes override
any encoded payload, preserving SDK behavior. ECDSA remains P1363, not DER;
algorithm, certificate, encoding, and raw-verifier failures remain distinct.
`SignatureVerifiedPayload` exposes the exact verified payload, algorithm, and
parsed certificate whose key verified it. This is **not** certificate issuance,
chain/profile validity, trust, revocation, or application acceptance.

The independent verifier uses strict certificate DER parsing. The provisional
SDK bridge explicitly preserves legacy certificate parsing, including tolerated
trailing certificate bytes; it does not switch SDK acceptance to the strict
host API. Certificate-key checks run on the parsed certificate, and raw
validators retain their existing locking boundaries. No native OpenSSL object
or guard is retained by COSE verification.

Unprotected headers are not authenticated, even after payload verification.
Timestamps and OCSP claims still require their own checks. The SDK retains role/
EKU selection, trust/profile/time policy, CAWG acceptance, timestamp and OCSP
orchestration, settings/context, I/O, and C2PA/CAWG status reporting.
The SDK does not add a public parsed-signature wrapper or raw-signature accessor.
Independent COSE consumers use this crate's `ParsedSign1`; SDK consumers use
high-level validation and its certificate, timestamp, and revocation reporting.

Existing public APIs that expose `coset` retain their signatures for compatibility:
`parse_cose_sign1`, `signing_alg_from_sign1`, `cert_chain_from_sign1`,
`signing_time_from_sign1` and its async counterpart, `get_ocsp_der`,
`check_ocsp_status` and its async counterpart, and
`X509SignatureInfo::cose_sign1`. All are deprecated since 0.93.0 and will be
removed in 0.94.0 (scheduled for mid-March 2027). Parse original tagged bytes with
`ParsedSign1::from_tagged_slice` for independent mechanics, then use
`signing_algorithm` or `certificate_chain` with `CertificateHeaderPolicy::C2pa`;
decoded values remain unverified. Hosts manage payload binding and reporting.
Use high-level SDK validation for timestamp and OCSP policy, and
`X509SignatureInfo::cert_info` for certificate and signature reporting.
Raw signature and OCSP-header access have no replacement SDK API.
The legacy shims live together in the SDK's private `crypto/cose/deprecated.rs`
module and retain their existing public re-exports. They therefore remain
temporarily visible, not immediately source-breaking. SDK-internal consumers use
private helpers with unchanged typed errors and owned chain bytes.
The SDK verifier reuses its decoded Sign1 for encoding and signature checks
through the existing provisional compatibility bridge instead of decoding the
same bytes into a second representation. The independent opaque API remains
available without exposing codec types; migrating SDK-internal representation
does not require another public SDK wrapper.
`Verifier` and other codec-independent trust/status orchestration are not
deprecated. Previous error/status mappings and check ordering remain in the SDK
adapter.

The ICA `From<coset::CoseError>` conversion for
`ValidationError<IcaValidationError>` is also documented as deprecated since
0.93.0 for removal in 0.94.0 (mid-March 2027). Rust does not support compiler
deprecation of trait implementations. Construct the existing string-carrying
`SignatureError(IcaValidationError::CoseDecodeError(message))` explicitly instead.
This conversion is unlikely to be useful outside the SDK. Its migration notice
also appears on the public `IcaValidationError` type and in the changelog because
the implementation-level comment alone is easy to miss.

We intend to replace the internal `coset` codec with the optional COSE module in
`c2pa_cbor`. Its current strict parsing applies header-policy rejections before
the SDK's diagnostic stages, and its string-based COSE errors cannot preserve
typed SDK mappings without duplicating logic. Upstream requests
[contentauth/c2pa-cbor#44](https://github.com/contentauth/c2pa-cbor/issues/44) and
[contentauth/c2pa-cbor#45](https://github.com/contentauth/c2pa-cbor/issues/45)
track structural/host-policy separation and typed diagnostics. Migration also
requires both-backend acceptance, signing-input, timestamp, and error-ordering
regressions; this layer does not switch dependencies.

COSE verification errors are non-exhaustive: downstream matches must retain an
unknown-error arm. The SDK preserves every known category and reports future
unmapped categories as internal errors rather than accepting verification.
The SDK's existing `CoseError` is also non-exhaustive; downstream exhaustive
matches require an additional arm.

See the `cose` module's host-independent example. The embedded unit tests reuse
existing signing fixtures for every supported algorithm and independently encode
a noncanonical protected-header signature input; SDK claim, CAWG, profile, and
reporting regressions continue to run on both backends.

## Private codecs and compatibility

The existing ASN.1 codec implementation has moved, not been copied into a
parallel production codec. Its inputs were unchanged between the old #2918
base (`9acd466c28f415088a308c5fda76603e88310401`) and this layer's main
base (`29251acf1a15e67e842fbfc2062bb618dffad190`). The earlier experiment's
documented codec visibility and feature-gating refinements were reused from
`4edfb5be5f5fd23994497a6d701c964511790938`; acquisition and SDK adapters
were reconstructed against current main. Codec test certificates travel with
this crate and do not depend on the SDK fixture directory.

The current-main refresh preserves the upstream RustCrypto CMS migration and
`time::OffsetDateTime` date APIs; it does not restore `rasn`, `chrono`, or the
removed temporary Chrono advisory acceptance. Timestamp acquisition and extracted
verification share the upstream-compatible opaque-certificate CMS models,
preserving pre-1970 certificate dates, signed serials, and exact signature-input
bytes without adding a parallel production codec. Certificate decoding uses the
same `x509-parser` representation as the upstream verifier; verification facts
expose `time::OffsetDateTime`, not Chrono dates.

`asn1` and `timestamp::response` are private. Timestamp response interpretation
lives alongside acquisition, rather than in the shared ASN.1 codec layer.
The opt-in `sdk-compat` bridge exposes legacy timestamp facts, request structures,
and issuer-name/DER helpers still needed by SDK timestamp/OCSP
consumers and acquisition adapters. It retains the foundation's opaque-certificate
CMS models for SDK acceptance-regression fixtures, not as a supported codec API.
Response wrappers and legacy token/response codecs are no longer exported.
`verified_timestamp_info` adapts a `VerifiedTimestamp` to the existing SDK
`TstInfo` contract; it does not validate trust.
Its `cose` module offers `VerificationInput` for SDK verification paths that
already decoded a raw Sign1. It borrows that envelope immutably, caches its
certificate-header selection, and produces a `PreparedVerification` after checking
the algorithm, signature encoding, and certificate headers. Role-aware SDK calls
can inspect the same cached chain before preparation; direct calls prepare first
to retain algorithm/encoding-before-chain failure precedence. Verification then
reuses the bound algorithm and chain without repeating those checks. Certificate
DER parsing remains deferred until after SDK trust/profile reporting and retains
trailing-byte compatibility. These deterministic steps are synchronous; role,
time, trust, custom-provider, and status-reporting policy remain SDK-owned.

The module also retains `check_parsed_signature_encoding` and
`verify_parsed_signature` over the opaque `ParsedSign1`; the latter narrowly
preserves the SDK's legacy certificate-parsing behavior. The five original
codec-taking/returning bridge functions retain their signatures but are deprecated
on the same SDK 0.93.0/0.94.0 schedule. The independent COSE API and all new bridge
functions except the SDK-decoded `VerificationInput` constructor keep the mutable
parser representation private. `VerificationInput` does not expose or mutate its
borrowed envelope. SDK-internal unprotected metadata remains unverified.
The bridge is provisional, not a supported codec API. Legacy CMS decoding is
compiled only for codec tests. Original MPL-2.0 source notices are retained
in the codec files; surrounding code uses the repository's MIT/Apache licensing.
Unsupported legacy attribute-certificate and revocation choices remain explicit
decoding errors, represented by uninhabited types rather than unreachable
placeholder data structures.

**Release blocker:** the SDK uses a path-only dependency on this unpublished
crate. SDK packaging/publication is intentionally unsupported on this branch.
No release automation, crate publication, or repository move is authorized.
The crate's name, API, and compatibility feature are experimental.

**Source-breaking SDK changes:** `TimeStampError` and `CoseError` are now
`#[non_exhaustive]`, as are the new crate's public error enums. Downstream
exhaustive matches must add a wildcard arm. Existing variants and their typed
mappings remain unchanged; unknown future failures are surfaced as SDK errors
with their diagnostics, not treated as success. Constructible public error
structs (`timestamp::verification::VerificationError`, `x509::profile::ProfileError`,
and `ocsp::InvalidStatusTime`) retain their existing fields and construction syntax.

## Subsequent bounded layers

1. Add host-driven OCSP acquisition atop the extracted parsing and verification.
   Preserve issuer-signed responses, authoritative
   status reporting, and bounded reads. #3026 verification-resource budgets remain
   unresolved; this layer neither invents budgets nor claims they are solved.
2. Consider bounded COSE signing/assembly extraction separately. Verification
   orchestration, C2PA/CAWG mapping, settings, resolver wiring, application roles,
   and SDK acceptance policy remain host-side; no generic signing API is added.

Each layer depends on the shared codec/fact boundary below it and should carry
its own focused host-independent and SDK parity regressions. C API suspension/
resumption and response-header plumbing are separate integrations, not delivered
by this foundation. `trust.allowed_list` (#2893) is outside this extraction.

## Focused checks

Run default and bridge-enabled crate tests and Clippy separately; feature
unification in SDK tests is not proof of the default private-codec boundary.
Run SDK timestamp regressions for both crypto backends, plus the SDK crypto
regressions preserving current certificate, OCSP, and COSE behavior. Check the
crate on `wasm32-unknown-unknown` and `wasm32-wasip2`; check the SDK's
Rust-native browser build. Format with
`cargo +nightly-2026-07-12 fmt --all -- --check`.

No live TSA or broad workspace test run is required for these fixture-driven
contracts; broader platform and workspace validation belongs on remote CI.
