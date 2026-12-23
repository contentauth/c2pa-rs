# Using the CAWG identity assertion

The CAI Rust library includes an implementation of the [Creator Assertions Working Group (CAWG) identity assertion specification](https://cawg.io/identity/1.1-draft).

## Trusting identity claims aggregation issuers

An identity claims aggregation (ICA) credential is signed by an issuer identified by a DID (for example a `did:web` or `did:jwk`). A valid signature only proves that the credential was signed by whoever controls that DID: it does **not**, on its own, establish that the issuer is trustworthy. In particular, a self-issued `did:jwk` can be minted by anyone, so accepting it as trusted would let an attacker assert any identity.

For this reason, the library treats ICA issuers as untrusted unless they appear on an explicit allow-list. Configure the allow-list by adding a new CAWG specific trust anchor. `trust.anchors[].trusted_ica_issuers` setting, which is a list of exact DID strings (any DID method):

```json
{
  "trust": 
    "anchors": [
      {
          "trusted_ica_issuers": [
            "did:web:issuer.example.com"
        ]
      }
    ]
  }
}
```

The DID of the credential's `issuer` (with any fragment removed) is compared, using exact string matching, against this list.

* If the issuer is on the list, validation can proceed to the success code `cawg.ica.credential_valid`.
* If the issuer is **not** on the list, the informational code `cawg.ica.untrusted_issuer` is reported for that identity assertion and `cawg.ica.credential_valid` is withheld. Treat the absence of `cawg.ica.credential_valid` as the signal that the identity was not validated.

The default value is empty, meaning that **no** ICA issuer is trusted. This is a deliberate secure default; populate the list with the issuers you trust.

The `cawg.ica.untrusted_issuer` result is scoped to the individual identity assertion and is recorded informationally: it does not make the enclosing manifest's `validation_state` `Invalid`, nor does it downgrade a manifest that is otherwise `Trusted` on the basis of its own C2PA signer.

These settings are read from the [`Context`](https://docs.rs/c2pa/latest/c2pa/struct.Context.html) under which validation is performed. When using the explicit post-validation API, construct the validator with that context via `CawgValidator::new(&context)`.

## Known limitations

When reading with identity decoding enabled, an assertion whose CBOR can be
decoded but does not match the identity schema is retained in its raw decoded
form. The reader reports `cawg.identity.cbor.invalid` against that assertion
instead of dropping the enclosing manifest. This does not make the identity
valid or recover CBOR bytes that cannot be decoded.

The library does not currently support the following optional fields from the CAWG identity assertion:
* `expected_partial_claim`
* `expected_claim_generator`
* `expected_countersigners`

## Asynchronous remote X.509 signing

Implement `c2pa::crypto::cose::AsyncCoseSigner` and
`c2pa::crypto::time_stamp::AsyncTimeStampProvider`, then construct
`AsyncX509CredentialHolder::from_async_cose_signer(Box::new(signer), context)`.
The holder implements `AsyncCredentialHolder`, so it can sign a `SignerPayload`
directly or be passed to `AsyncIdentityAssertionBuilder::for_credential_holder`.
Use `async_trait` on native targets and `async_trait(?Send)` on `wasm32`.

The SDK constructs detached COSE, protects the certificate chain, and converts
ECDSA DER signatures to the fixed-width COSE encoding. The provider signs the
supplied `Sig_structure` bytes with the declared algorithm; use a remote key
provider's **message/raw-input** mode, or hash once with the algorithm's digest
when its API requires a precomputed digest. Do not send an unhashed message in
digest mode or hash a digest again.

`cert_chain()` returns locally available DER certificates, end-entity first.
`reserve_size()` reports a synchronous upper bound for the **complete encoded
COSE result**, not just the raw signature. Include the maximum signature,
certificate chain, timestamp token, every stapled OCSP response, and CBOR/COSE
overhead. The holder captures this bound at construction and returns
`IdentityBuilderError::BoxSizeTooSmall` if the result exceeds it. Optional data
must be budgeted even when a custom timestamp client has no service URL.

### Timestamp and revocation behavior

- The holder awaits signing, timestamping, and OCSP acquisition. Do not perform
  blocking network I/O in provider methods or use `block_on` bridges.
- The default timestamp provider uses the supplied `Context`'s async HTTP
  resolver, network policy, and timeouts. Override `send_time_stamp_request`
  to use an existing shared client with connection pooling, authentication,
  tracing, and custom timeout policy. It receives the same `Context`.
- A custom timestamp provider returns `Some(Ok(response))` with an RFC 3161
  **TimeStampResp**, `None` when disabled, and `Some(Err(error))` on failure.
  Configured failures and malformed responses fail signing; there is no
  untimestamped retry. The SDK extracts the token and stores assertion-local
  **`sigTst2`**, not legacy `sigTst`.
- `ocsp_responses()` can return cached DER responses or await acquisition.
  Return them signing-certificate first, followed by intermediate responses.
  Return an error if required acquisition fails; an empty vector means no
  stapling. The SDK stores the responses in COSE `rVals.ocspVals`.

This API does not change the CAWG trust model. Signing successfully does not
establish certificate trust or prove that stapled OCSP data is valid. Configure
CAWG and TSA trust anchors and validate the resulting assertion using the
appropriate verification context. Omitting timestamps or OCSP can affect the
validation result.

In particular, the interim `emailProtection` rules require the applicable
certificate policies and enforce the interim cutoff. Only a trusted, associated
timestamp can establish historical signing time. Standalone
`X509SignatureVerifier` calls cannot use an enclosing manifest's timestamp;
preserve assertion-local `sigTst2` when standalone validation needs that
evidence. Manifest-associated verification can use the supported manifest
timestamp path. Do not silently relocate or drop timestamps during migration.

### Migration and example

Asynchronous remote signers no longer need an `AsyncRawSigner` implementation.
Move asynchronous signing into the SDK-level `AsyncCoseSigner` implementation;
`c2pa-raw-crypto` remains synchronous. The existing
`AsyncX509CredentialHolder::from_async_raw_signer(signer, cert_chain)` constructor
is unchanged and remains appropriate for local CPU-bound signing without
timestamp or OCSP acquisition.

[`sdk/examples/async_cawg_signing.rs`](../sdk/examples/async_cawg_signing.rs)
demonstrates the public API with an asynchronous HTTP signing endpoint, a public
certificate chain, a complete-signature size bound, and an optional TSA URL:

```sh
cargo run -p c2pa --example async_cawg_signing -- \
  https://signer.example/sign es256 chain.pem payload.json 32768 signature.cose \
  https://tsa.example/timestamp
```

The endpoint protocol is illustrative; adapt its transport to the remote key
provider. The application never needs the private key or handwritten COSE.

## Example

The code in [`sdk/examples/cawg.rs`](https://github.com/contentauth/c2pa-rs/blob/main/sdk/examples/cawg.rs) provides a minimal example of signing and verifying a claim including a CAWG identity assertion. Run it by entering the command:

```sh
cargo run --example cawg -- <SOURCE_FILE> <OUTPUT_FILE>
```

Where `<SOURCE_FILE>` is the relative path to the input asset file and `<OUTPUT_FILE>` is the relative path where the example saves the resulting asset file containing the CAWG identity assertion.

```sh
cargo run --example cawg -- ./sdk/tests/fixtures/CA.jpg cawg-out.jpg
```

Example assertion:

```json
...
"assertions": [
  {
    "label": "c2pa.actions",
    "data": {
      "actions": [
        {
          "action": "c2pa.opened"
        }
      ]
    }
  },
  {
    "label": "cawg.identity",
    "data": {
      "signer_payload": {
        "referenced_assertions": [
          {
            "url": "self#jumbf=c2pa.assertions/c2pa.hash.data",
            "hash": "Vw/g3K8zOlhOOEk1GZmMLgqXVZKUbaxUxRLWvm0C30s="
          }
        ],
        "sig_type": "cawg.x509.cose"
      },
      "signature_info": {
        "alg": "Ed25519",
        "issuer": "C2PA Test Signing Cert",
        "cert_serial_number": "638838410810235485828984295321338730070538954823"
      }
    }
  },
  ...
]
```

The `revocation_status` field is omitted when certificate revocation has not been
checked. Its absence means the revocation status is unknown, not that the
certificate is known to be not revoked.

C2PA Tool also displays CAWG identity assertions.
