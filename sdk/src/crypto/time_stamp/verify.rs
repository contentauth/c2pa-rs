// Copyright 2022 Adobe. All rights reserved.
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

use std::str::FromStr;

use async_generic::async_generic;
use bcder::OctetString;
use c2pa_raw_crypto::validator_for_sig_and_hash_algs;
use der::{
    asn1::{Any, AnyRef, ObjectIdentifier, OctetString as DerOctetString},
    Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::FromDer;

use crate::{
    crypto::{
        asn1::rfc3161::{Accuracy, TstInfo},
        cose::{CertificateRole, CertificateTrustPolicy, TrustAnchorType},
        time_stamp::{
            response::{
                signed_data_and_bytes_from_time_stamp_response,
                signed_data_from_time_stamp_response, tst_info_from_signed_data, SignedData,
                SignerIdentifier, SignerInfo,
            },
            TimeStampError,
        },
    },
    log_item,
    status_tracker::StatusTracker,
    validation_status::{
        TIMESTAMP_MALFORMED, TIMESTAMP_MISMATCH, TIMESTAMP_OUTSIDE_VALIDITY, TIMESTAMP_TRUSTED,
        TIMESTAMP_UNTRUSTED, TIMESTAMP_VALIDATED,
    },
};

#[cfg(all(test, feature = "openssl", not(target_arch = "wasm32")))]
const TIMESTAMP_OID_STR: &str = "1.3.6.1.5.5.7.3.8";

// when signed attributes are present the digest is the DER
// encoding of the SignerInfo SignedAttributes
#[cfg(test)]
fn signed_attributes_digested_content(
    signer_info: &SignerInfo,
) -> Result<Option<Vec<u8>>, der::Error> {
    if let Some(signed_attributes) = &signer_info.signed_attrs {
        match signed_attributes.to_der() {
            Ok(encoded) => Ok(Some(encoded)),
            Err(e) => Err(e),
        }
    } else {
        Ok(None)
    }
}

// Decode raw SignerInfo entries from the same SignedData bytes used for validation.
// Preserve duplicates independently of the SET OF decoder.
fn received_signer_infos(sd_bytes: &[u8]) -> Option<Vec<AnyRef<'_>>> {
    let sd = AnyRef::from_der(sd_bytes).ok()?;
    if sd.tag() != Tag::Sequence {
        return None;
    }
    let signer_infos = timestamp_asn1_children(sd.value())?.pop()?;
    if signer_infos.tag() != Tag::Set {
        return None;
    }
    let entries = timestamp_asn1_children(signer_infos.value())?;
    for entry in &entries {
        if entry.tag() != Tag::Sequence {
            return None;
        }
        raw_signature(entry)?;
    }
    Some(entries)
}

fn raw_signature<'a>(signer_info: &AnyRef<'a>) -> Option<&'a [u8]> {
    timestamp_asn1_children(signer_info.value())?
        .into_iter()
        .find(|field| field.tag() == Tag::OctetString)
        .map(|field| field.value())
}

// A signature value must identify exactly one SignerInfo. Check the decoded
// entries and, when available, the raw entries, without relying on SET OF decoding.
fn has_duplicate_signatures(sd: &SignedData, raw_signer_infos: Option<&[AnyRef<'_>]>) -> bool {
    let mut decoded = std::collections::HashSet::new();
    if !sd
        .signer_infos
        .0
        .iter()
        .all(|si| decoded.insert(si.signature.as_bytes()))
    {
        return true;
    }

    let mut raw = std::collections::HashSet::new();
    raw_signer_infos.is_some_and(|entries| {
        !entries
            .iter()
            .all(|entry| raw_signature(entry).is_some_and(|sig| raw.insert(sig)))
    })
}

fn timestamp_asn1_children(data: &[u8]) -> Option<Vec<AnyRef<'_>>> {
    let mut reader = SliceReader::new(data).ok()?;
    let mut items = Vec::new();
    while !reader.is_finished() {
        items.push(AnyRef::decode(&mut reader).ok()?);
    }
    Some(items)
}

// RFC 5652 section 5.4 requires DER-encoded signed attributes (including sorted
// SET OF order). Accepting an unsorted encoding is an interoperability allowance
// for nonconforming tokens, not an alternative permitted by that RFC.
//
// Replace the IMPLICIT [0] tag with a SET OF header, and require the located bytes
// to decode to the attributes whose message digest was checked.
// Signature values are unique because verify_time_stamp rejects duplicates.
fn received_signed_attributes(
    signer_infos: &[AnyRef<'_>],
    signer_info: &SignerInfo,
) -> Option<Vec<u8>> {
    let signature = signer_info.signature.as_bytes();
    let expected = signer_info.signed_attrs.as_ref()?;
    let mut found: Option<&[u8]> = None;
    for si in signer_infos {
        let fields = timestamp_asn1_children(si.value())?;
        let matches = fields
            .iter()
            .any(|f| f.tag() == Tag::OctetString && f.value() == signature);
        if !matches {
            continue;
        }
        if found.is_some() {
            return None;
        }
        // signedAttrs is a constructed [0]. A subjectKeyIdentifier sid is a
        // primitive [0] and must not be mistaken for the attributes.
        let attrs = fields.iter().find(|f| {
            f.tag()
                == Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(0),
                }
        })?;
        found = Some(attrs.value());
    }
    let attrs_body = found?;
    let out = crate::crypto::asn1::reconstruct_der_bytes(0x31, attrs_body).ok()?;

    let decoded = cms::signed_data::SignedAttributes::from_der(&out).ok()?;
    if &decoded != expected {
        return None;
    }
    Some(out)
}

/// Decode the TimeStampToken info and verify it against the supplied data and trust policy
///
/// RSA-PSS signatures must use PS256, PS384, or PS512 parameters. Legacy RSA
/// PKCS#1 v1.5 timestamps remain supported. The CMS signature algorithm selects
/// the scheme independently of the TSA certificate's public key algorithm.
#[async_generic]
pub fn verify_time_stamp(
    ts: &[u8],
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    validation_log: &mut StatusTracker,
    verify_trust: bool,
) -> Result<TstInfo, TimeStampError> {
    // Get the signed data and the exact bytes supplied to its decoder.
    let Ok(Some((sd, sd_bytes))) = signed_data_and_bytes_from_time_stamp_response(ts) else {
        log_item!("", "could not parse timestamp data", "verify_time_stamp")
            .validation_status(TIMESTAMP_MALFORMED)
            .informational(validation_log);

        return Err(TimeStampError::DecodeError(
            "unable to find signed data".to_string(),
        ));
    };

    // Reject ambiguous signatures before trying any signer, including identical
    // SignerInfo entries that a SET OF decoder might otherwise collapse.
    let raw_signer_infos = received_signer_infos(&sd_bytes);
    if has_duplicate_signatures(&sd, raw_signer_infos.as_deref()) {
        log_item!(
            "",
            "timestamp signer infos contain duplicate signatures",
            "verify_time_stamp"
        )
        .validation_status(TIMESTAMP_MALFORMED)
        .informational(validation_log);

        return Err(TimeStampError::DecodeError(
            "timestamp signer infos contain duplicate signatures".to_string(),
        ));
    }

    // Grab the list of certs used in signing this timestamp
    let Some(certs) = &sd.certificates else {
        log_item!("", "could not parse timestamp data", "verify_time_stamp")
            .validation_status(TIMESTAMP_UNTRUSTED)
            .informational(validation_log);

        return Err(TimeStampError::DecodeError(
            "time stamp contains no certificates".to_string(),
        ));
    };
    let certs_vec = certs.as_slice();

    // Convert certs to DER format
    let cert_ders: Vec<Vec<u8>> = certs_vec.iter().filter_map(certificate_der).collect();

    if cert_ders.len() != certs.len() {
        log_item!("", "could not parse timestamp data", "verify_time_stamp")
            .validation_status(TIMESTAMP_UNTRUSTED)
            .informational(validation_log);

        return Err(TimeStampError::DecodeError(
            "time stamp certificate could not be processed".to_string(),
        ));
    }

    let mut last_err = TimeStampError::InvalidData;
    let mut current_validation_log = StatusTracker::default();

    // Look for any valid signer.
    for signer_info in sd.signer_infos.0.iter() {
        current_validation_log = StatusTracker::default(); // reset for latest results

        // Preserve the existing first-match lookup for this SignerInfo. Unrelated
        // certificates cannot win; only a matching issuer/serial or SKI can.
        // If distinct certificates share that identifier, decoded SET OF order
        // selects the candidate; this loop does not try every matching certificate.
        let cert_pos = match certs_vec
            .iter()
            .position(|cc| signer_certificate_matches(cc, &signer_info.sid))
        {
            Some(c) => c,
            None => continue,
        };
        let (_, cert) = x509_parser::parse_x509_certificate(&cert_ders[cert_pos])
            .map_err(|error| TimeStampError::DecodeError(error.to_string()))?;

        // get the cert common name, use different crate since x509-certificate does
        // not parse the common name correctly
        let mut common_name = String::new();
        if let Ok((_, new_c)) =
            x509_parser::certificate::X509Certificate::from_der(&cert_ders[cert_pos])
        {
            for rdn in new_c.subject().iter_common_name() {
                if let Ok(cn) = rdn.as_str() {
                    common_name.push_str(cn);
                }
            }
        }

        // Load TstInfo. We will verify its contents below against signed
        // values.
        let Ok(Some(tst)) = tst_info_from_signed_data(&sd) else {
            log_item!("", "timestamp response had no TstInfo", "verify_time_stamp")
                .validation_status(TIMESTAMP_MALFORMED)
                .informational(&mut current_validation_log);

            last_err = TimeStampError::InvalidData;
            continue;
        };

        let mi = &tst.message_imprint;

        // Check for time stamp expiration.
        // The attested time is the TSTInfo genTime (C2PA validation, RFC 3161). A CMS
        // signingTime attribute is not the attested time and is not used.
        let signing_time = generalized_time_to_datetime(tst.gen_time.clone()).unix_timestamp();

        // Check the signer info's signed attributes.
        if let Some(attributes) = &signer_info.signed_attrs {
            // Check that the mandatory signed message digest is self-consistent.
            match attributes
                .iter()
                .find(|attr| attr.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"))
            {
                Some(message_digest) => {
                    // message digest attribute MUST have exactly 1 value.
                    if message_digest.values.len() != 1 {
                        log_item!(
                            "",
                            "timestamp response contained multiple message digests",
                            "verify_time_stamp"
                        )
                        .validation_status(TIMESTAMP_MALFORMED)
                        .informational(&mut current_validation_log);

                        last_err = TimeStampError::DecodeError(format!(
                            "message digest attribute has {n} values, should have one",
                            n = message_digest.values.len()
                        ));

                        continue;
                    }

                    // Get signed message digest.
                    let signed_message_digest = match message_digest.values.get(0) {
                        Some(a) => match a.decode_as::<DerOctetString>() {
                            Ok(os) => os.as_bytes().to_vec(),
                            Err(_) => {
                                log_item!(
                                    "",
                                    "timestamp could not decode signed message data",
                                    "verify_time_stamp"
                                )
                                .validation_status(TIMESTAMP_MALFORMED)
                                .informational(&mut current_validation_log);

                                last_err = TimeStampError::DecodeError(
                                    "unable to decode signed message data".to_string(),
                                );
                                continue;
                            }
                        },
                        None => {
                            log_item!("", "timestamp bad message digest", "verify_time_stamp")
                                .validation_status(TIMESTAMP_MALFORMED)
                                .informational(&mut current_validation_log);

                            last_err = TimeStampError::DecodeError(
                                "unable to decode message digest".to_string(),
                            );
                            continue;
                        }
                    };

                    // Get message digest hash algorithm.
                    let Ok(di_oid) = bcder::Oid::from_str(&signer_info.digest_alg.oid.to_string())
                    else {
                        log_item!(
                            "",
                            "timestamp bad message digest algorithm",
                            "verify_time_stamp"
                        )
                        .validation_status(TIMESTAMP_MALFORMED)
                        .informational(&mut current_validation_log);

                        last_err =
                            TimeStampError::DecodeError("unsupported digest algorithm".to_string());
                        continue;
                    };

                    let digest_algorithm = match DigestAlgorithm::try_from(&di_oid) {
                        Ok(d) => d,
                        Err(_) => {
                            log_item!(
                                "",
                                "timestamp bad message digest algorithm",
                                "verify_time_stamp"
                            )
                            .validation_status(TIMESTAMP_MALFORMED)
                            .informational(&mut current_validation_log);

                            last_err = TimeStampError::DecodeError(
                                "unsupported digest algorithm".to_string(),
                            );
                            continue;
                        }
                    };

                    let mut h = digest_algorithm.digester();
                    if let Some(content) = &sd.encap_content_info.econtent {
                        h.update(content.as_bytes());
                    }

                    let digest = h.finish();

                    if signed_message_digest != digest.as_ref() {
                        log_item!("", "timestamp bad message digest", "verify_time_stamp")
                            .validation_status(TIMESTAMP_MISMATCH)
                            .informational(&mut current_validation_log);

                        last_err = TimeStampError::InvalidData;
                        continue;
                    }
                }

                None => {
                    log_item!("", "timestamp no message digest", "verify_time_stamp")
                        .validation_status(TIMESTAMP_MALFORMED)
                        .informational(&mut current_validation_log);

                    last_err = TimeStampError::DecodeError("no message imprint".to_string());
                    continue;
                }
            }
        }

        // Build CMS TBS structure to verify.  If SignedAttributes are available then
        // use those as the TBS else the TBS is the value of the ContentInfo
        let tbs = if signer_info.signed_attrs.is_some() {
            match raw_signer_infos
                .as_deref()
                .and_then(|raw| received_signed_attributes(raw, signer_info))
            {
                Some(received) => received,
                None => {
                    log_item!(
                        "",
                        "timestamp signer attributes malformed",
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_MALFORMED)
                    .informational(&mut current_validation_log);

                    last_err =
                        TimeStampError::DecodeError("timestamp signer info malformed".to_string());
                    continue;
                }
            }
        } else {
            match &sd.encap_content_info.econtent {
                Some(content) => content.as_bytes().to_vec(),
                None => {
                    log_item!("", "timestamp no message digest", "verify_time_stamp")
                        .validation_status(TIMESTAMP_MALFORMED)
                        .informational(&mut current_validation_log);

                    last_err = TimeStampError::DecodeError(
                        "time stamp does not contain digested content".to_string(),
                    );
                    continue;
                }
            }
        };

        // hash used for signature
        let Ok(hash_alg) = bcder::Oid::from_str(&signer_info.digest_alg.oid.to_string()) else {
            log_item!("", "timestamp bad hash alg", "verify_time_stamp")
                .validation_status(TIMESTAMP_MALFORMED)
                .informational(&mut current_validation_log);

            last_err = TimeStampError::DecodeError("timestamp bad tbs certificate".to_string());
            continue;
        };

        // grab signature value.
        let sig_val = bcder::OctetString::new(bytes::Bytes::copy_from_slice(
            signer_info.signature.as_bytes(),
        ));

        // grab the signing key
        let signing_key_der = cert.public_key().raw;
        let signing_key_der_results = spki::SubjectPublicKeyInfoOwned::from_der(signing_key_der);

        let Ok(signing_key) = signing_key_der_results else {
            log_item!("", "timestamp bad signing key", "verify_time_stamp")
                .validation_status(TIMESTAMP_MALFORMED)
                .informational(&mut current_validation_log);

            last_err = TimeStampError::DecodeError("timestamp bad tbs certificate".to_string());
            continue;
        };

        let sig_alg = match timestamp_signature_algorithm(signer_info, &signing_key.algorithm) {
            Ok(algorithm) => algorithm,
            Err(error) => {
                log_item!(
                    "",
                    "timestamp invalid signature algorithm or parameters",
                    "verify_time_stamp"
                )
                .validation_status(TIMESTAMP_MALFORMED)
                .informational(&mut current_validation_log);

                last_err = error;
                continue;
            }
        };

        // Verify signature of time stamp signature.
        if validate_timestamp_sig(&sig_alg, &hash_alg, &sig_val, &tbs, signing_key_der).is_err() {
            log_item!(
                "",
                "timestamp signed data did not match signature",
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_UNTRUSTED)
            .informational(&mut current_validation_log);

            last_err = TimeStampError::Untrusted;
            continue;
        }

        // Make sure the time stamp's cert was valid for the stated signing time.
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let accuracy_margin = tst_accuracy_seconds(tst.accuracy.as_ref());

        if !(signing_time >= not_before.saturating_sub(accuracy_margin)
            && signing_time <= not_after.saturating_add(accuracy_margin))
        {
            log_item!(
                "",
                "timestamp signer outside of certificate validity",
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_OUTSIDE_VALIDITY)
            .informational(&mut current_validation_log);

            last_err = TimeStampError::ExpiredCertificate;
            continue;
        }

        // Make sure the time stamp is valid for the specified data.
        let digest_algorithm =
            match DigestAlgorithm::for_message_imprint(&mi.hash_algorithm.algorithm) {
                Some(d) => d,
                None => {
                    log_item!(
                        "",
                        "timestamp unknown message digest algorithm",
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_UNTRUSTED)
                    .informational(&mut current_validation_log);

                    last_err = TimeStampError::UnsupportedAlgorithm;
                    continue;
                }
            };

        let mut h = digest_algorithm.digester();
        h.update(data);

        let digest = h.finish();
        if digest.as_ref() == mi.hashed_message.to_bytes() {
            log_item!(
                "",
                format!("timestamp message digest matched: {}", &common_name),
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_VALIDATED)
            .success(&mut current_validation_log);
        } else {
            log_item!(
                "",
                format!("timestamp message digest did not match: {}", &common_name),
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_MISMATCH)
            .informational(&mut current_validation_log);

            last_err = TimeStampError::InvalidData;
            continue;
        }

        // the certificate must be on the trust list to be considered valid
        if verify_trust {
            // Order certificates from leaf to root before trust validation
            let ordered_cert_ders = order_certificates_leaf_to_root(&cert_ders, cert_pos)?;

            let mut profile_log = StatusTracker::default();

            let profile_result = CertificateRole::TimestampSigner.check_profile(
                &ordered_cert_ders[0],
                &CertificateTrustPolicy::new(),
                &mut profile_log,
                Some(&tst),
            );

            let profile_failed = profile_result.is_err()
                || profile_log
                    .logged_items()
                    .iter()
                    .any(|item| item.kind == crate::status_tracker::LogKind::Failure);

            // The shared profile checker uses claim-signer failure codes. TSA
            // failures reject only the timestamp (C2PA 2.5, section 14.8.2).
            for item in profile_log.logged_items_mut() {
                item.kind = crate::status_tracker::LogKind::Informational;
                item.validation_status = Some(
                    if item.validation_status.as_deref()
                        == Some(crate::validation_status::SIGNING_CREDENTIAL_EXPIRED)
                    {
                        TIMESTAMP_OUTSIDE_VALIDITY
                    } else {
                        TIMESTAMP_UNTRUSTED
                    }
                    .into(),
                );
            }

            current_validation_log.append(&profile_log);

            if profile_failed {
                log_item!(
                    "",
                    format!("timestamp cert untrusted: {}", &common_name),
                    "verify_time_stamp"
                )
                .validation_status(TIMESTAMP_UNTRUSTED)
                .informational(&mut current_validation_log);

                last_err = TimeStampError::Untrusted;
                continue;
            }

            // Per C2PA §14.4.3, the private credential store applies only to
            // manifest signers, never to time-stamps; drop it before checking
            // timestamp trust so a private entry cannot act as a TSA. C2PA also
            // keeps TSA anchors separate from signer anchors, so restrict the
            // check to TSA anchors - a signer anchor must not vouch for a token.
            let mut ts_ctp = ctp.clone();
            ts_ctp.clear_end_entity_credentials();

            match ts_ctp.check_certificate_trust_for(
                Some(TrustAnchorType::TSA),
                &ordered_cert_ders[0..],
                &ordered_cert_ders[0],
                Some(signing_time),
            ) {
                Err(_) => {
                    log_item!(
                        "",
                        format!("timestamp cert untrusted: {}", &common_name),
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_UNTRUSTED)
                    .informational(&mut current_validation_log);

                    last_err = TimeStampError::Untrusted;
                    continue;
                }
                Ok((_trust_type, trust_uri)) => {
                    log_item!(
                        "",
                        format!(
                            "timestamp cert trusted: {}, trust list: {}",
                            &common_name, &trust_uri
                        ),
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_TRUSTED)
                    .set_trust_list_uri(&trust_uri)
                    .success(&mut current_validation_log);

                    validation_log.append(&current_validation_log);
                    return Ok(tst);
                }
            }
        } else {
            // this is the 1.x backward compatibility case, since there were no trust lists for timestamps
            log_item!(
                "",
                format!("legacy timestamp cert trusted: {}", &common_name),
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_TRUSTED)
            .success(&mut current_validation_log);

            // If we find a valid value, we're done.
            validation_log.append(&current_validation_log);
            return Ok(tst);
        }
    }

    validation_log.append(&current_validation_log);
    Err(last_err)
}

/// Extract the TSA signer certificate (DER) from an RFC 3161 timestamp token.
/// Does not verify the token; only parses it and returns the first signer's certificate.
/// Supports both issuer-and-serial-number and subject-key-identifier signer IDs.
pub fn tsa_signer_cert_der_from_token(ts: &[u8]) -> Result<Option<Vec<u8>>, TimeStampError> {
    let Some(sd) = signed_data_from_time_stamp_response(ts)? else {
        return Ok(None);
    };
    let Some(certs) = &sd.certificates else {
        return Ok(None);
    };
    let certs_vec = certs.as_slice();
    let cert_ders: Vec<Vec<u8>> = certs_vec.iter().filter_map(certificate_der).collect();
    if cert_ders.len() != certs_vec.len() {
        return Err(TimeStampError::DecodeError(
            "time stamp certificate could not be processed".to_string(),
        ));
    }
    let Some(signer_info) = sd.signer_infos.0.iter().next() else {
        return Ok(None);
    };
    let Some(cert_pos) = certs_vec
        .iter()
        .position(|cc| signer_certificate_matches(cc, &signer_info.sid))
    else {
        return Ok(None);
    };
    Ok(Some(cert_ders[cert_pos].clone()))
}

fn certificate_der(choice: &Any) -> Option<Vec<u8>> {
    if choice.tag() != der::Tag::Sequence {
        return None;
    }

    let bytes = choice.to_der().ok()?;
    let (rest, _) = x509_parser::parse_x509_certificate(&bytes).ok()?;

    rest.is_empty().then_some(bytes)
}

fn signer_certificate_matches(choice: &Any, sid: &SignerIdentifier) -> bool {
    let Some(bytes) = certificate_der(choice) else {
        return false;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&bytes) else {
        return false;
    };

    match sid {
        SignerIdentifier::IssuerAndSerialNumber(sn) => {
            sn.issuer.to_der().is_ok_and(|issuer| {
                crate::crypto::asn1::canonical_name_der(cert.issuer().as_raw())
                    .is_ok_and(|expected| issuer == expected)
            }) && x509_parser::num_bigint::BigInt::from_signed_bytes_be(sn.serial_number.as_bytes())
                == x509_parser::num_bigint::BigInt::from_signed_bytes_be(cert.raw_serial())
        }

        SignerIdentifier::SubjectKeyIdentifier(ski) => cert.extensions().iter().any(|extension| {
            extension.oid.to_id_string() == "2.5.29.14"
                && subject_key_identifier_matches(extension.value, ski.0.as_bytes())
        }),
    }
}

fn subject_key_identifier_matches(encoded: &[u8], identifier: &[u8]) -> bool {
    DerOctetString::from_der(encoded).is_ok_and(|value| value.as_bytes() == identifier)
}

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const ED25519_SIGNATURE: &str = "1.3.101.112";
const SHA1_DIGEST: &str = "1.3.14.3.2.26";
const SHA256_DIGEST: &str = "2.16.840.1.101.3.4.2.1";
const SHA384_DIGEST: &str = "2.16.840.1.101.3.4.2.2";
const SHA512_DIGEST: &str = "2.16.840.1.101.3.4.2.3";
const RSA_PKCS1_SHA1: &str = "1.2.840.113549.1.1.5";
const RSA_PKCS1_SHA256: &str = "1.2.840.113549.1.1.11";
const RSA_PKCS1_SHA384: &str = "1.2.840.113549.1.1.12";
const RSA_PKCS1_SHA512: &str = "1.2.840.113549.1.1.13";
const ECDSA_SHA1: &str = "1.2.840.10045.4.1";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";

struct PssParameters {
    hash: String,
    mgf_hash: String,
    salt_length: u64,
    trailer: u64,
}

fn pss_parameters(parameters: &Any) -> Result<PssParameters, TimeStampError> {
    let invalid = || TimeStampError::DecodeError("invalid timestamp RSA-PSS parameters".into());
    if parameters.tag() != Tag::Sequence {
        return Err(invalid());
    }

    // RFC 4055 defaults apply to fields omitted within the required sequence.
    let mut result = PssParameters {
        hash: SHA1_DIGEST.into(),
        mgf_hash: SHA1_DIGEST.into(),
        salt_length: 20,
        trailer: 1,
    };
    let fields = timestamp_asn1_children(parameters.value()).ok_or_else(invalid)?;
    let mut previous = None;

    for field in fields {
        let tag = match field.tag() {
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(0),
            } => 0,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(1),
            } => 1,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(2),
            } => 2,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            } => 3,
            _ => return Err(invalid()),
        };

        if previous.is_some_and(|previous| tag <= previous) {
            return Err(invalid());
        }

        previous = Some(tag);
        AnyRef::from_der(field.value()).map_err(|_| invalid())?;

        match tag {
            0 => result.hash = pss_hash_algorithm(field.value())?,
            1 => {
                let mgf = spki::AlgorithmIdentifierOwned::from_der(field.value())
                    .map_err(|_| invalid())?;

                if mgf.oid.to_string() != MGF1 {
                    return Err(TimeStampError::UnsupportedAlgorithm);
                }

                let hash = mgf.parameters.ok_or_else(invalid)?;
                result.mgf_hash = pss_hash_algorithm(&hash.to_der().map_err(|_| invalid())?)?;
            }
            2 => {
                result.salt_length = pss_unsigned_integer(field.value())?;
            }
            3 => result.trailer = pss_unsigned_integer(field.value())?,
            _ => return Err(invalid()),
        }
    }

    Ok(result)
}

fn pss_unsigned_integer(bytes: &[u8]) -> Result<u64, TimeStampError> {
    <u64 as Decode>::from_der(bytes)
        .map_err(|_| TimeStampError::DecodeError("invalid timestamp RSA-PSS integer".into()))
}

fn pss_hash_algorithm(bytes: &[u8]) -> Result<String, TimeStampError> {
    let invalid =
        || TimeStampError::DecodeError("invalid timestamp RSA-PSS hash parameters".into());
    let algorithm = spki::AlgorithmIdentifierOwned::from_der(bytes).map_err(|_| invalid())?;

    if algorithm
        .parameters
        .is_some_and(|parameters| parameters != Any::null())
    {
        return Err(invalid());
    }

    Ok(algorithm.oid.to_string())
}

fn timestamp_signature_algorithm(
    signer: &SignerInfo,
    key: &spki::AlgorithmIdentifierOwned,
) -> Result<bcder::Oid, TimeStampError> {
    let signature = signer.signature_algorithm.oid.to_string();
    let digest = signer.digest_alg.oid.to_string();
    let key_algorithm = key.oid.to_string();
    let mut validator_algorithm = signature.as_str();

    if signature == RSA_PSS {
        if key_algorithm != RSA_ENCRYPTION && key_algorithm != RSA_PSS {
            return Err(TimeStampError::UnsupportedAlgorithm);
        }

        let parameters = signer
            .signature_algorithm
            .parameters
            .as_ref()
            .ok_or_else(|| {
                TimeStampError::DecodeError("missing timestamp RSA-PSS parameters".into())
            })?;
        let pss = pss_parameters(parameters)?;
        let salt_length = match pss.hash.as_str() {
            SHA256_DIGEST => 32,
            SHA384_DIGEST => 48,
            SHA512_DIGEST => 64,
            _ => return Err(TimeStampError::UnsupportedAlgorithm),
        };

        if pss.hash != digest
            || pss.mgf_hash != digest
            || pss.salt_length != salt_length
            || pss.trailer != 1
        {
            return Err(TimeStampError::UnsupportedAlgorithm);
        }

        if key_algorithm == RSA_PSS {
            if let Some(parameters) = &key.parameters {
                let restrictions = pss_parameters(parameters)?;

                // A PSS key's saltLength is a minimum, not an exact signature salt length.
                if restrictions.hash != pss.hash
                    || restrictions.mgf_hash != pss.mgf_hash
                    || restrictions.salt_length > pss.salt_length
                    || restrictions.trailer != pss.trailer
                {
                    return Err(TimeStampError::UnsupportedAlgorithm);
                }
            }
        }
    } else {
        let compatible = match signature.as_str() {
            RSA_ENCRYPTION => key_algorithm == RSA_ENCRYPTION,
            RSA_PKCS1_SHA1 => key_algorithm == RSA_ENCRYPTION && digest == SHA1_DIGEST,
            RSA_PKCS1_SHA256 => key_algorithm == RSA_ENCRYPTION && digest == SHA256_DIGEST,
            RSA_PKCS1_SHA384 => key_algorithm == RSA_ENCRYPTION && digest == SHA384_DIGEST,
            RSA_PKCS1_SHA512 => key_algorithm == RSA_ENCRYPTION && digest == SHA512_DIGEST,
            ECDSA_SHA1 => key_algorithm == EC_PUBLIC_KEY && digest == SHA1_DIGEST,
            ECDSA_SHA256 => key_algorithm == EC_PUBLIC_KEY && digest == SHA256_DIGEST,
            ECDSA_SHA384 => key_algorithm == EC_PUBLIC_KEY && digest == SHA384_DIGEST,
            ECDSA_SHA512 => key_algorithm == EC_PUBLIC_KEY && digest == SHA512_DIGEST,
            ED25519_SIGNATURE => key_algorithm == signature,
            _ => false,
        };

        if !compatible {
            return Err(TimeStampError::UnsupportedAlgorithm);
        }

        if key_algorithm == RSA_ENCRYPTION {
            validator_algorithm = RSA_ENCRYPTION;
        }
    }

    bcder::Oid::from_str(validator_algorithm).map_err(|_| TimeStampError::UnsupportedAlgorithm)
}

fn generalized_time_to_datetime<T: Into<time::OffsetDateTime>>(gt: T) -> time::OffsetDateTime {
    gt.into()
}

/// Digest algorithm enum compatible with bcder OIDs
#[derive(Clone, Copy, Debug)]
enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    fn digester(self) -> Hasher {
        match self {
            // `Sha1` follows the `digest` 0.10 traits, while `Sha2*` follows
            // `digest` 0.11, so each `new()` must be fully qualified to the
            // matching `Digest` trait.
            DigestAlgorithm::Sha1 => Hasher::Sha1(<Sha1 as sha1::Digest>::new()),
            DigestAlgorithm::Sha256 => Hasher::Sha256(<Sha256 as sha2::Digest>::new()),
            DigestAlgorithm::Sha384 => Hasher::Sha384(<Sha384 as sha2::Digest>::new()),
            DigestAlgorithm::Sha512 => Hasher::Sha512(<Sha512 as sha2::Digest>::new()),
        }
    }

    // C2PA 13.1/15.8.2: a messageImprint must use SHA-256/384/512. SHA-1 is only tolerated for the CMS digest.
    fn for_message_imprint(oid: &bcder::Oid) -> Option<Self> {
        Self::try_from(oid)
            .ok()
            .filter(|d| !matches!(d, DigestAlgorithm::Sha1))
    }
}

impl TryFrom<&bcder::Oid> for DigestAlgorithm {
    type Error = ();

    fn try_from(oid: &bcder::Oid) -> Result<Self, Self::Error> {
        // Using der::asn1 instead of oids defined in oid.rs, because this is faster and we intend to remove x509_parser eventually.
        // Convert bcder::Oid to string, then parse as ObjectIdentifier for comparison
        let oid_str = oid.to_string();
        let const_oid = ObjectIdentifier::new(&oid_str).map_err(|_| ())?;

        // SHA-1: 1.3.14.3.2.26
        const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
        // SHA-256: 2.16.840.1.101.3.4.2.1
        const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        // SHA-384: 2.16.840.1.101.3.4.2.2
        const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
        // SHA-512: 2.16.840.1.101.3.4.2.3
        const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

        if const_oid == SHA1_OID {
            Ok(DigestAlgorithm::Sha1)
        } else if const_oid == SHA256_OID {
            Ok(DigestAlgorithm::Sha256)
        } else if const_oid == SHA384_OID {
            Ok(DigestAlgorithm::Sha384)
        } else if const_oid == SHA512_OID {
            Ok(DigestAlgorithm::Sha512)
        } else {
            Err(())
        }
    }
}

/// Hasher enum to hold different digest types
enum Hasher {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => {
                h.update(data);
            }
            Hasher::Sha256(h) => {
                h.update(data);
            }
            Hasher::Sha384(h) => {
                h.update(data);
            }
            Hasher::Sha512(h) => {
                h.update(data);
            }
        }
    }

    fn finish(self) -> HasherOutput {
        match self {
            Hasher::Sha1(h) => HasherOutput(h.finalize().to_vec()),
            Hasher::Sha256(h) => HasherOutput(h.finalize().to_vec()),
            Hasher::Sha384(h) => HasherOutput(h.finalize().to_vec()),
            Hasher::Sha512(h) => HasherOutput(h.finalize().to_vec()),
        }
    }
}

/// Wrapper for hash output that implements AsRef<[u8]>
struct HasherOutput(Vec<u8>);

impl AsRef<[u8]> for HasherOutput {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Order certificates from leaf to root based on the signer certificate position
fn order_certificates_leaf_to_root(
    cert_ders: &[Vec<u8>],
    leaf_cert_pos: usize,
) -> Result<Vec<Vec<u8>>, TimeStampError> {
    if leaf_cert_pos >= cert_ders.len() {
        return Err(TimeStampError::DecodeError(
            "invalid leaf certificate position".to_string(),
        ));
    }

    let parsed_certs: Result<Vec<_>, _> = cert_ders
        .iter()
        .map(|cert_der| x509_parser::certificate::X509Certificate::from_der(cert_der))
        .collect();

    let parsed_certs = match parsed_certs {
        Ok(certs) => certs,
        Err(_) => {
            return Err(TimeStampError::DecodeError(
                "failed to parse certificates".to_string(),
            ));
        }
    };

    let mut ordered_certs = Vec::new();
    let mut used_indices = std::collections::HashSet::new();

    // Start with the provided signer certificate position
    ordered_certs.push(cert_ders[leaf_cert_pos].clone());
    used_indices.insert(leaf_cert_pos);

    let mut current_cert_index = leaf_cert_pos;

    for _ in 0..cert_ders.len() {
        let current_cert = &parsed_certs[current_cert_index].1;
        let mut found_next = false;

        // Find the next certificate in the chain (try to match issuer and subject name)
        for (i, (_, next_cert)) in parsed_certs.iter().enumerate() {
            if used_indices.contains(&i) {
                continue;
            }

            if current_cert.issuer() == next_cert.subject() {
                ordered_certs.push(cert_ders[i].clone());
                used_indices.insert(i);
                current_cert_index = i;
                found_next = true;
                break;
            }
        }

        if !found_next {
            // No more certificates could be included in this chain.
            break;
        }
    }

    Ok(ordered_certs)
}

/// bcder is non-negative and big-endian
fn integer_to_i64(int: &bcder::Integer) -> i64 {
    let bytes = int.as_slice();
    if bytes.is_empty() || bytes.len() > 8 {
        return 0;
    }
    let mut result = 0i64;
    for &b in bytes {
        result = (result << 8) | (b as i64);
    }
    result
}

/// Convert a TSTInfo Accuracy value to a whole-second margin (ceiling).
fn tst_accuracy_seconds(accuracy: Option<&Accuracy>) -> i64 {
    let Some(acc) = accuracy else {
        return 0;
    };
    let secs = acc.seconds.as_ref().map(integer_to_i64).unwrap_or(0);
    let millis = acc.millis.as_ref().map(integer_to_i64).unwrap_or(0);
    let micros = acc.micros.as_ref().map(integer_to_i64).unwrap_or(0);
    let total_micros = secs
        .saturating_mul(1_000_000)
        .saturating_add(millis.saturating_mul(1_000))
        .saturating_add(micros);
    // ceiling division to full seconds
    total_micros.saturating_add(999_999) / 1_000_000
}

fn validate_timestamp_sig(
    sig_alg: &bcder::Oid,
    hash_alg: &bcder::Oid,
    sig_val: &OctetString,
    tbs: &[u8],
    signing_key_der: &[u8],
) -> Result<(), TimeStampError> {
    let Some(validator) = validator_for_sig_and_hash_algs(
        &c2pa_raw_crypto::Oid::new(sig_alg.as_ref()),
        &c2pa_raw_crypto::Oid::new(hash_alg.as_ref()),
    ) else {
        return Err(TimeStampError::UnsupportedAlgorithm);
    };

    validator
        .validate(&sig_val.to_bytes(), tbs, signing_key_der)
        .map_err(|_| TimeStampError::InvalidData)
}

#[cfg(test)]
#[path = "rsa_pss_ski_regression.rs"]
mod rsa_pss_ski_regression;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::str::FromStr;

    use bcder::{decode::Constructed, Mode};

    use super::{integer_to_i64, tst_accuracy_seconds, Accuracy, DigestAlgorithm, *};
    use crate::crypto::asn1::rfc5652::Time;

    fn oid(s: &str) -> bcder::Oid {
        bcder::Oid::from_str(s).expect("valid OID")
    }

    #[test]
    fn message_imprint_rejects_sha1_and_unlisted_algorithms() {
        for o in [
            "1.3.14.3.2.26",          // SHA-1
            "2.16.840.1.101.3.4.2.4", // SHA-224
            "2.16.840.1.101.3.4.2.8", // SHA3-256
            "1.2.840.113549.2.5",     // MD5
        ] {
            assert!(
                DigestAlgorithm::for_message_imprint(&oid(o)).is_none(),
                "{o}"
            );
        }
    }

    #[test]
    fn message_imprint_accepts_sha2() {
        for o in [
            "2.16.840.1.101.3.4.2.1",
            "2.16.840.1.101.3.4.2.2",
            "2.16.840.1.101.3.4.2.3",
        ] {
            assert!(DigestAlgorithm::for_message_imprint(&oid(o)).is_some());
        }
    }

    #[test]
    fn cms_digest_still_accepts_sha1() {
        assert!(DigestAlgorithm::try_from(&oid("1.3.14.3.2.26")).is_ok());
    }

    #[test]
    fn digesters_match_published_abc_vectors_across_updates() {
        for (algorithm, expected) in [
            (DigestAlgorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (DigestAlgorithm::Sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (DigestAlgorithm::Sha384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
            (DigestAlgorithm::Sha512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        ] {
            let mut hasher = algorithm.digester();
            hasher.update(b"a");
            hasher.update(b"bc");
            assert_eq!(hex::encode(hasher.finish().as_ref()), expected);
        }
    }

    #[test]
    fn accuracy_rounds_up_subseconds_and_saturates() {
        assert_eq!(tst_accuracy_seconds(None), 0);
        let mut accuracy = Accuracy {
            seconds: None,
            millis: None,
            micros: None,
        };

        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 0);
        accuracy.micros = Some(1.into());
        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 1);
        accuracy.seconds = Some(2.into());
        accuracy.millis = Some(999.into());
        accuracy.micros = Some(999.into());
        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 3);
        accuracy.seconds = Some(i64::MAX.into());
        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), i64::MAX / 1_000_000);
        assert_eq!(integer_to_i64(&bcder::Integer::from(-1)), 255);
    }

    #[test]
    fn timestamp_conversions_preserve_utc_and_generalized_dates() {
        let expected =
            time::OffsetDateTime::from_unix_timestamp(1_577_836_800).expect("valid date");
        for encoded in [
            b"\x17\x0d200101000000Z".as_slice(),
            b"\x18\x0f20200101000000Z".as_slice(),
        ] {
            let value =
                Constructed::decode(encoded, Mode::Der, Time::take_from).expect("valid ASN.1 date");
            let actual: time::OffsetDateTime = value.into();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn malformed_tokens_are_reported_and_empty_chains_are_rejected() {
        let mut log = StatusTracker::default();
        assert!(matches!(
            verify_time_stamp(
                b"not DER",
                b"",
                &CertificateTrustPolicy::default(),
                &mut log,
                false
            ),
            Err(TimeStampError::DecodeError(_))
        ));
        assert!(log.has_status(TIMESTAMP_MALFORMED));
        assert!(matches!(
            order_certificates_leaf_to_root(&[], 0),
            Err(TimeStampError::DecodeError(_))
        ));
        assert!(matches!(
            order_certificates_leaf_to_root(&[vec![0x30, 0]], 0),
            Err(TimeStampError::DecodeError(_))
        ));
        // A non-SEQUENCE is treated as an absent optional token by lookup.
        assert!(tsa_signer_cert_der_from_token(b"not DER")
            .expect("non-SEQUENCE is treated as an absent token")
            .is_none());
    }
}

/// Builds a signed RFC 3161 token locally so `verify_time_stamp` is exercised end to end.
#[cfg(all(test, feature = "openssl", not(target_arch = "wasm32")))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod message_imprint_regression {
    use std::io::Cursor;

    use bcder::{decode::Constructed, encode::Values, Mode};
    use coset::{cbor::value::Value, Label, SignatureContext, TaggedCborSerializable};
    use der::{asn1::ObjectIdentifier, Any, Decode, Encode};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::{hash, MessageDigest},
        nid::Nid,
        pkey::PKey,
        sign::Signer,
        x509::{
            extension::{AuthorityKeyIdentifier, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
            X509Builder, X509NameBuilder, X509,
        },
    };
    use x509_cert::{der::Decode as DerDecode, time::Time, Certificate};

    use super::{
        generalized_time_to_datetime, tsa_signer_cert_der_from_token, verify_time_stamp, SignedData,
    };
    use crate::{
        crypto::{
            asn1::rfc5652::{
                ContentInfo, SignedData as LegacySignedData, SignerInfo as LegacySignerInfo,
            },
            cose::{
                parse_cose_sign1, sign, trusted_cawg_timestamp, CertificateTrustPolicy,
                RawSignerCoseSigner, TimeStampStorage, TrustAnchorType,
            },
            time_stamp::{
                response::{SignerIdentifier, SignerInfos},
                TimeStampError,
            },
        },
        status_tracker::StatusTracker,
        utils::{
            test::{create_test_store, create_test_streams},
            test_signer::test_signer,
        },
        validation_status::{
            CLAIM_SIGNATURE_MISMATCH, SIGNING_CREDENTIAL_INVALID, TIMESTAMP_MALFORMED,
            TIMESTAMP_MISMATCH, TIMESTAMP_OUTSIDE_VALIDITY, TIMESTAMP_TRUSTED, TIMESTAMP_UNTRUSTED,
            TIMESTAMP_VALIDATED,
        },
        Context, Reader, SigningAlg, ValidationState,
    };

    const OID_MD5: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
    pub(crate) const OID_SHA1: &[u8] = &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const OID_SHA224: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
    ];
    pub(crate) const OID_SHA256: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    const OID_SHA384: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    ];
    const OID_SHA512: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    const OID_SHA3_256: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
    ];
    const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_SIGNED_DATA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    const OID_TST_INFO: &[u8] = &[
        0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    const OID_POLICY: &[u8] = &[0x06, 0x03, 0x2a, 0x03, 0x04];

    // DER integer 1
    const INT_1: &[u8] = &[0x02, 0x01, 0x01];

    const DATA: &[u8] = b"claim signature bytes";

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend([0x81, len as u8]);
        } else {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// Returns a signed time-stamp token (genTime 2020-01-01) whose messageImprint
    /// covers `data` using the given digest.
    pub(crate) fn build_token(
        imprint_oid: &[u8],
        imprint_md: MessageDigest,
        data: &[u8],
    ) -> Vec<u8> {
        build_token_with(imprint_oid, imprint_md, data, TokenOptions::default())
    }

    pub(crate) fn build_token_at(data: &[u8], gen_time: &[u8]) -> Vec<u8> {
        build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            data,
            TokenOptions {
                gen_time: Some(gen_time),
                profile_extensions: true,
                signed_attrs: true,
                ..Default::default()
            },
        )
    }

    #[derive(Default)]
    struct TokenOptions<'a> {
        gen_time: Option<&'a [u8]>,
        certificate_validity: Option<(i64, i64)>,
        certificate_serial: Option<&'a openssl::bn::BigNumRef>,
        accuracy: Option<&'a [u8]>,
        signed_time: Option<(u8, &'a [u8])>,
        signed_attrs: bool,
        profile_extensions: bool,
        signer_eku: Option<&'a str>,
        omit_eku: bool,
        cms_digest: Option<(&'a [u8], MessageDigest)>,
        signer_curve: Option<Nid>,
    }

    fn test_certificate(
        purpose: Option<&str>,
        profile_extensions: bool,
        not_before: i64,
        not_after: i64,
        serial: Option<&openssl::bn::BigNumRef>,
        curve: Nid,
    ) -> (PKey<openssl::pkey::Private>, openssl::x509::X509) {
        let group = EcGroup::from_curve_name(curve).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Test TSA")
            .unwrap();
        let name = name.build();

        let mut cb = X509Builder::new().unwrap();
        cb.set_version(2).unwrap();
        let default_serial = BigNum::from_u32(1).unwrap();
        cb.set_serial_number(&serial.unwrap_or(&default_serial).to_asn1_integer().unwrap())
            .unwrap();
        cb.set_subject_name(&name).unwrap();
        cb.set_issuer_name(&name).unwrap();
        cb.set_pubkey(&key).unwrap();
        // Windows' Unix-time conversion rejects pre-epoch dates.
        let asn1_time = |seconds| {
            let date = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
            Asn1Time::from_str_x509(
                &date
                    .format(time::macros::format_description!(
                        "[year][month][day][hour][minute][second]Z"
                    ))
                    .unwrap(),
            )
            .unwrap()
        };
        cb.set_not_before(&asn1_time(not_before)).unwrap();
        cb.set_not_after(&asn1_time(not_after)).unwrap();

        if let Some(purpose) = purpose {
            let mut eku = ExtendedKeyUsage::new();
            eku.other(purpose);
            cb.append_extension(eku.build().unwrap()).unwrap();
        }

        if profile_extensions {
            cb.append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            let ski = SubjectKeyIdentifier::new()
                .build(&cb.x509v3_context(None, None))
                .unwrap();
            cb.append_extension(ski).unwrap();
            let aki = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&cb.x509v3_context(None, None))
                .unwrap();
            cb.append_extension(aki).unwrap();
        }

        cb.sign(&key, MessageDigest::sha256()).unwrap();
        (key, cb.build())
    }

    fn build_token_with(
        imprint_oid: &[u8],
        imprint_md: MessageDigest,
        data: &[u8],
        options: TokenOptions<'_>,
    ) -> Vec<u8> {
        let purpose = if options.omit_eku {
            None
        } else {
            Some(options.signer_eku.unwrap_or(super::TIMESTAMP_OID_STR))
        };
        let (not_before, not_after) = options
            .certificate_validity
            .unwrap_or((1_500_000_000, 1_900_000_000));

        let (key, cert) = test_certificate(
            purpose,
            options.profile_extensions,
            not_before,
            not_after,
            options.certificate_serial,
            options.signer_curve.unwrap_or(Nid::X9_62_PRIME256V1),
        );

        let imprint_hash = hash(imprint_md, data).unwrap();
        let message_imprint = tlv(
            0x30,
            &cat(&[
                &tlv(0x30, &cat(&[imprint_oid, &[0x05, 0x00]])),
                &tlv(0x04, &imprint_hash),
            ]),
        );
        let tst_info = tlv(
            0x30,
            &cat(&[
                INT_1,
                OID_POLICY,
                &message_imprint,
                INT_1,
                &tlv(0x18, options.gen_time.unwrap_or(b"20200101000000Z")),
                options.accuracy.unwrap_or_default(),
            ]),
        );

        let (cms_oid, cms_md) = options
            .cms_digest
            .unwrap_or((OID_SHA256, MessageDigest::sha256()));
        let attributes = if options.signed_attrs {
            let mut attrs = vec![
                tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
                        ],
                        &tlv(0x31, OID_TST_INFO),
                    ]),
                ),
                tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
                        ],
                        &tlv(0x31, &tlv(0x04, &hash(cms_md, &tst_info).unwrap())),
                    ]),
                ),
            ];
            if let Some((tag, time)) = options.signed_time {
                attrs.push(tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05,
                        ],
                        &tlv(0x31, &tlv(tag, time)),
                    ]),
                ));
            }
            attrs.sort();
            Some(attrs.concat())
        } else {
            None
        };

        let tbs = attributes
            .as_ref()
            .map(|attrs| tlv(0x31, attrs))
            .unwrap_or_else(|| tst_info.clone());
        let signature = Signer::new(cms_md, &key)
            .unwrap()
            .sign_oneshot_to_vec(&tbs)
            .unwrap();

        let cert_der = cert.to_der().unwrap();
        let (_, parsed_cert) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
        let issuer_and_serial = tlv(
            0x30,
            &cat(&[
                &cert.issuer_name().to_der().unwrap(),
                &tlv(0x02, parsed_cert.raw_serial()),
            ]),
        );
        let signature_oid: &[u8] = match cms_oid {
            OID_SHA1 => &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1],
            OID_SHA384 => &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3],
            OID_SHA512 => &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4],
            _ => OID_ECDSA_SHA256,
        };

        let signer_info = tlv(
            0x30,
            &cat(&[
                INT_1,
                &issuer_and_serial,
                &tlv(0x30, cms_oid),
                &attributes
                    .as_ref()
                    .map(|attrs| tlv(0xa0, attrs))
                    .unwrap_or_default(),
                &tlv(0x30, signature_oid),
                &tlv(0x04, &signature),
            ]),
        );
        let signed_data = tlv(
            0x30,
            &cat(&[
                &[0x02, 0x01, 0x03],
                &tlv(0x31, &tlv(0x30, cms_oid)),
                &tlv(
                    0x30,
                    &cat(&[OID_TST_INFO, &tlv(0xa0, &tlv(0x04, &tst_info))]),
                ),
                &tlv(0xa0, &cert.to_der().unwrap()),
                &tlv(0x31, &signer_info),
            ]),
        );

        tlv(0x30, &cat(&[OID_SIGNED_DATA, &tlv(0xa0, &signed_data)]))
    }

    #[test]
    fn certificates_with_utc_and_generalized_time_validity_are_accepted() {
        for (not_after, generalized) in [(2_524_607_999, false), (2_524_608_000, true)] {
            for signed_attrs in [false, true] {
                let token = build_token_with(
                    OID_SHA256,
                    MessageDigest::sha256(),
                    DATA,
                    TokenOptions {
                        certificate_validity: Some((0, not_after)),
                        signed_attrs,
                        ..Default::default()
                    },
                );

                let cert_der = super::tsa_signer_cert_der_from_token(&token)
                    .unwrap()
                    .unwrap();
                let cert = Certificate::from_der(&cert_der).unwrap();
                let validity = cert.tbs_certificate.validity;

                assert!(matches!(&validity.not_before, Time::UtcTime(_)));
                assert_eq!(
                    matches!(&validity.not_after, Time::GeneralTime(_)),
                    generalized
                );
                assert_eq!(validity.not_before.to_unix_duration().as_secs(), 0);
                assert_eq!(
                    validity.not_after.to_unix_duration().as_secs(),
                    not_after as u64
                );

                let mut log = StatusTracker::default();
                let tst = verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut log,
                    false,
                )
                .unwrap();

                assert_eq!(
                    generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                    1_577_836_800
                );
                assert!(log.has_status(TIMESTAMP_VALIDATED));
                assert!(log.has_status(TIMESTAMP_TRUSTED));
            }
        }
    }

    #[test]
    fn certificates_with_pre_epoch_utc_validity_are_accepted() {
        for signed_attrs in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_validity: Some((-631_152_000, 2_524_608_000)),
                    signed_attrs,
                    ..Default::default()
                },
            );
            let certificate = super::tsa_signer_cert_der_from_token(&token)
                .unwrap()
                .unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
            assert_eq!(parsed.validity().not_before.timestamp(), -631_152_000);

            let mut log = StatusTracker::default();
            let tst = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            )
            .unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_TRUSTED));
        }
    }

    #[test]
    fn allowed_message_imprint_algorithms_are_accepted() {
        for (name, oid, md) in [
            ("SHA-256", OID_SHA256, MessageDigest::sha256()),
            ("SHA-384", OID_SHA384, MessageDigest::sha384()),
            ("SHA-512", OID_SHA512, MessageDigest::sha512()),
        ] {
            let token = build_token(oid, md, DATA);
            let mut log = StatusTracker::default();

            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );
            assert!(result.is_ok(), "{name}: {result:?}");
            let tst = result.unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time.clone()).unix_timestamp(),
                1_577_836_800,
                "{name}"
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED), "{name}");
            assert!(log.has_status(TIMESTAMP_TRUSTED), "{name}");
        }
    }

    #[test]
    fn disallowed_message_imprint_algorithms_are_untrusted_and_ignored() {
        // Each token has a valid signature and a matching imprint; only the algorithm is
        // disallowed (C2PA 15.8.2: anything other than SHA-256/384/512).
        for (name, oid, md) in [
            ("SHA-1", OID_SHA1, MessageDigest::sha1()),
            ("SHA-224", OID_SHA224, MessageDigest::sha224()),
            ("SHA3-256", OID_SHA3_256, MessageDigest::sha3_256()),
            ("MD5", OID_MD5, MessageDigest::md5()),
        ] {
            let token = build_token(oid, md, DATA);
            let mut log = StatusTracker::default();

            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );

            assert!(
                matches!(result, Err(TimeStampError::UnsupportedAlgorithm)),
                "{name}: {result:?}"
            );
            assert!(log.has_status(TIMESTAMP_UNTRUSTED), "{name}");
            assert!(!log.has_status(TIMESTAMP_VALIDATED), "{name}");
            assert!(!log.has_status(TIMESTAMP_TRUSTED), "{name}");
        }
    }

    #[test]
    fn mismatched_imprint_is_rejected() {
        // Guards against the positive tests passing without the imprint being compared.
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        let mut log = StatusTracker::default();

        let result = verify_time_stamp(
            &token,
            b"different data",
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        );

        assert!(matches!(result, Err(TimeStampError::InvalidData)));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
    }

    /// Regression for the private-credential-store timestamp-authority bypass.
    ///
    /// Per C2PA §14.4.3 the private credential store "shall not apply to
    /// validating time-stamps". A verifier that privately trusts a signer's
    /// own certificate must not thereby accept that certificate as a trusted
    /// time-stamping authority, whose attested time could otherwise suppress
    /// the signer certificate's expiry.
    #[test]
    fn private_credential_store_is_not_a_timestamp_authority() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..TokenOptions::default()
            },
        );
        let signer_der = tsa_signer_cert_der_from_token(&token)
            .unwrap()
            .expect("token carries its signer certificate");
        let signer_pem = X509::from_der(&signer_der).unwrap().to_pem().unwrap();

        // The TSA signer certificate is present only in the private credential
        // store, with no trust anchors. It must NOT be accepted for time-stamps.
        let mut ctp = CertificateTrustPolicy::default();
        ctp.add_end_entity_credentials(&signer_pem).unwrap();

        let mut log = StatusTracker::default();
        let result = verify_time_stamp(&token, DATA, &ctp, &mut log, true);
        assert!(
            matches!(result, Err(TimeStampError::Untrusted)),
            "private-store signer must not be a trusted TSA: {result:?}"
        );
        assert!(log.has_status(TIMESTAMP_UNTRUSTED));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));

        // Positive control: the same certificate on the TSA trust list is
        // legitimately accepted, so the fix does not over-block real TSAs.
        let mut trusted_ctp = CertificateTrustPolicy::default();
        trusted_ctp
            .add_trust_anchors(
                &signer_pem,
                "http://tsa_trust_list",
                TrustAnchorType::TSA,
                None,
            )
            .unwrap();

        let mut trusted_log = StatusTracker::default();
        let trusted = verify_time_stamp(&token, DATA, &trusted_ctp, &mut trusted_log, true);
        assert!(
            trusted.is_ok(),
            "a TSA on the trust list must verify: {trusted:?}"
        );
        assert!(trusted_log.has_status(TIMESTAMP_TRUSTED));
    }

    /// A time-stamp must validate against the TSA trust list, not signer
    /// anchors: C2PA keeps those lists separate, so a token chaining only to a
    /// manifest (signer) trust anchor must not be reported trusted.
    #[test]
    fn manifest_trust_anchor_is_not_a_timestamp_authority() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..TokenOptions::default()
            },
        );
        let signer_der = tsa_signer_cert_der_from_token(&token)
            .unwrap()
            .expect("token carries its signer certificate");
        let signer_pem = X509::from_der(&signer_der).unwrap().to_pem().unwrap();

        // The TSA signer certificate is trusted only as a manifest-signer
        // anchor; it must not thereby be accepted for time-stamps.
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            &signer_pem,
            "http://manifest_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let mut log = StatusTracker::default();
        let result = verify_time_stamp(&token, DATA, &ctp, &mut log, true);
        assert!(
            matches!(result, Err(TimeStampError::Untrusted)),
            "a signer anchor must not vouch for a time-stamp: {result:?}"
        );
        assert!(log.has_status(TIMESTAMP_UNTRUSTED));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
    }

    fn decode_token(token: &[u8]) -> SignedData {
        super::signed_data_from_time_stamp_response(token)
            .unwrap()
            .unwrap()
    }

    fn encode_token(sd: &SignedData) -> Vec<u8> {
        tlv(
            0x30,
            &cat(&[OID_SIGNED_DATA, &tlv(0xa0, &sd.to_der().unwrap())]),
        )
    }

    fn check_error(token: &[u8], status: &str) -> TimeStampError {
        let mut log = StatusTracker::default();
        let error = verify_time_stamp(
            token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap_err();
        assert!(log.has_status(status), "{error:?}: {log:?}");
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
        error
    }

    #[test]
    fn signed_attributes_validate_all_supported_cms_digests() {
        for (oid, md, curve, valid) in [
            (
                OID_SHA1,
                MessageDigest::sha1(),
                Nid::X9_62_PRIME256V1,
                false,
            ),
            (
                OID_SHA256,
                MessageDigest::sha256(),
                Nid::X9_62_PRIME256V1,
                true,
            ),
            (OID_SHA384, MessageDigest::sha384(), Nid::SECP384R1, true),
            (OID_SHA512, MessageDigest::sha512(), Nid::SECP521R1, true),
            (
                OID_SHA384,
                MessageDigest::sha384(),
                Nid::X9_62_PRIME256V1,
                false,
            ),
            (
                OID_SHA512,
                MessageDigest::sha512(),
                Nid::X9_62_PRIME256V1,
                false,
            ),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    signed_attrs: true,
                    cms_digest: Some((oid, md)),
                    signer_curve: Some(curve),
                    ..Default::default()
                },
            );
            let mut log = StatusTracker::default();
            assert_eq!(
                verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut log,
                    false
                )
                .is_ok(),
                valid,
                "{log:?}"
            );
            // SHA-1 is accepted as a CMS content digest, but EC/SHA-1
            // signatures and mismatched EC curves are not supported.
            assert_eq!(log.has_status(TIMESTAMP_VALIDATED), valid);
        }
    }

    #[test]
    fn signed_signing_time_does_not_override_expired_tst_info_time() {
        for (tag, time) in [
            (0x17, b"210102030405Z".as_slice()),
            (0x18, b"20210102030405Z".as_slice()),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(b"20400101000000Z"),
                    signed_attrs: true,
                    signed_time: Some((tag, time)),
                    ..Default::default()
                },
            );
            let mut log = StatusTracker::default();
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );
            assert!(matches!(result, Err(TimeStampError::ExpiredCertificate)));
            assert!(log.has_status(crate::validation_status::TIMESTAMP_OUTSIDE_VALIDITY));
        }
        // An invalid signing-time value is ignored, not a malformed-token error.
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                signed_attrs: true,
                signed_time: Some((0x04, b"not a time")),
                ..Default::default()
            },
        );
        let tst = verify_time_stamp(
            &token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut StatusTracker::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
            1_577_836_800
        );
    }

    #[test]
    fn signed_message_digest_failures_have_distinct_statuses() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                signed_attrs: true,
                ..Default::default()
            },
        );
        for case in 0..6 {
            let mut sd = decode_token(&token);
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            let mut attrs: Vec<_> = signer
                .signed_attrs
                .take()
                .unwrap()
                .iter()
                .cloned()
                .collect();
            let pos = attrs
                .iter()
                .position(|a| a.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"))
                .unwrap();
            match case {
                0 => {
                    attrs.remove(pos);
                }
                1 => {
                    attrs[pos].values = vec![
                        Any::from_der(&[0x04, 0x01, 1]).unwrap(),
                        Any::from_der(&[0x04, 0x01, 2]).unwrap(),
                    ]
                    .try_into()
                    .unwrap()
                }
                2 => {
                    attrs[pos].values = vec![Any::from_der(&[0x02, 0x01, 1]).unwrap()]
                        .try_into()
                        .unwrap()
                }
                3 => {
                    attrs[pos].values = vec![Any::from_der(&[0x04, 0x01, 1]).unwrap()]
                        .try_into()
                        .unwrap()
                }
                5 => attrs[pos].values = Default::default(),
                _ => signer.digest_alg.oid = ObjectIdentifier::new_unwrap("1.2.3.4"),
            }
            signer.signed_attrs = Some(attrs.try_into().unwrap());
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let status = if case == 3 {
                TIMESTAMP_MISMATCH
            } else {
                TIMESTAMP_MALFORMED
            };

            let error = check_error(&encode_token(&sd), status);
            if case == 5 {
                // The cardinality guard rejects an empty SET before the
                // subsequent first-value lookup can return None.
                assert!(matches!(&error, TimeStampError::DecodeError(message)
                    if message == "message digest attribute has 0 values, should have one"));
            }

            assert!(if case == 3 {
                matches!(error, TimeStampError::InvalidData)
            } else {
                matches!(error, TimeStampError::DecodeError(_))
            });
        }
    }

    #[test]
    fn token_structure_and_signature_failures_are_not_trusted() {
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        let sd = decode_token(&token);
        let mut missing = sd.clone();
        missing.certificates = None;
        assert!(matches!(
            check_error(&encode_token(&missing), TIMESTAMP_UNTRUSTED),
            TimeStampError::DecodeError(_)
        ));
        assert!(
            super::tsa_signer_cert_der_from_token(&encode_token(&missing))
                .unwrap()
                .is_none()
        );
        for content in [None, Some(der::asn1::OctetString::new([0x30, 0]).unwrap())] {
            let mut broken = sd.clone();
            broken.encap_content_info.econtent = content;
            assert!(matches!(
                check_error(&encode_token(&broken), TIMESTAMP_MALFORMED),
                TimeStampError::InvalidData
            ));
        }

        let mut bad_signature = sd.clone();
        let mut signer = bad_signature.signer_infos.0.iter().next().unwrap().clone();
        signer.signature = der::asn1::OctetString::new([0]).unwrap();
        bad_signature.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
        assert!(matches!(
            check_error(&encode_token(&bad_signature), TIMESTAMP_UNTRUSTED),
            TimeStampError::Untrusted
        ));
        let mut no_signers = sd;
        no_signers.signer_infos = SignerInfos(Default::default());
        let mut log = StatusTracker::default();
        assert!(matches!(
            verify_time_stamp(
                &encode_token(&no_signers),
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false
            ),
            Err(TimeStampError::InvalidData)
        ));
        assert!(
            super::tsa_signer_cert_der_from_token(&encode_token(&no_signers))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn certificate_validity_and_accuracy_boundaries() {
        for time in [b"20170101000000Z".as_slice(), b"20310101000000Z".as_slice()] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(time),
                    ..Default::default()
                },
            );
            assert!(matches!(
                check_error(&token, TIMESTAMP_OUTSIDE_VALIDITY),
                TimeStampError::ExpiredCertificate
            ));
        }
        // notBefore is 2017-07-14T02:40:00Z; one microsecond of accuracy
        // deliberately rounds up to a one-second validation margin.
        for (time, accuracy, valid) in [
            (b"20170714024000Z".as_slice(), None, true),
            (b"20300317174640Z".as_slice(), None, true),
            (b"20170714023959Z".as_slice(), None, false),
            (
                b"20170714023959Z".as_slice(),
                Some([0x30, 3, 0x81, 1, 1].as_slice()),
                true,
            ),
            (
                b"20170714023958Z".as_slice(),
                Some([0x30, 3, 0x81, 1, 1].as_slice()),
                false,
            ),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(time),
                    accuracy,
                    ..Default::default()
                },
            );
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            );
            assert_eq!(result.is_ok(), valid, "{time:?}: {result:?}");
        }
    }

    #[test]
    fn certificates_with_pre_epoch_and_generalized_time_validity_are_accepted() {
        for signed_attrs in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_validity: Some((-631_152_000, 2_524_608_000)),
                    signed_attrs,
                    ..Default::default()
                },
            );

            let tst = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            )
            .unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
        }
    }

    #[test]
    fn signer_lookup_matches_issuer_serial_and_decoded_ski() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..Default::default()
            },
        );
        let expected = super::tsa_signer_cert_der_from_token(&token)
            .unwrap()
            .unwrap();
        for raw_extension in [false, true] {
            let mut sd = decode_token(&token);
            let raw = sd
                .certificates
                .as_ref()
                .unwrap()
                .iter()
                .next()
                .expect("test token contains a certificate");
            let cert = x509_cert::Certificate::from_der(&raw.to_der().unwrap()).unwrap();
            let ski = cert
                .tbs_certificate
                .extensions
                .as_ref()
                .unwrap()
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.14")
                .unwrap()
                .extn_value
                .clone();
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                (if raw_extension {
                    der::asn1::OctetString::new(ski.as_bytes()).unwrap()
                } else {
                    der::asn1::OctetString::from_der(ski.as_bytes()).unwrap()
                })
                .into(),
            );
            signer.version = cms::content_info::CmsVersion::V3;
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let token = encode_token(&sd);
            assert_eq!(
                super::tsa_signer_cert_der_from_token(&token).unwrap(),
                if raw_extension {
                    None
                } else {
                    Some(expected.clone())
                }
            );
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            );
            assert_eq!(result.is_ok(), !raw_extension);
        }
    }

    #[test]
    fn timestamp_trust_requires_timestamp_signing_eku() {
        for purpose in [
            Some("1.3.6.1.4.1.62558.2.1"),
            Some("1.3.6.1.5.5.7.3.1"),
            Some("1.3.6.1.5.5.7.3.4"),
            Some("1.3.6.1.5.5.7.3.9"),
            Some(super::TIMESTAMP_OID_STR),
            None,
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    profile_extensions: true,
                    signer_eku: purpose,
                    omit_eku: purpose.is_none(),
                    ..Default::default()
                },
            );
            let cert = super::tsa_signer_cert_der_from_token(&token)
                .unwrap()
                .unwrap();
            let pem = openssl::x509::X509::from_der(&cert)
                .unwrap()
                .to_pem()
                .unwrap();
            let mut policy = CertificateTrustPolicy::default();
            policy
                .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();
            let mut log = StatusTracker::default();
            let result = verify_time_stamp(&token, DATA, &policy, &mut log, true);
            assert!(log.has_status(TIMESTAMP_VALIDATED));

            if purpose == Some(super::TIMESTAMP_OID_STR) {
                assert!(result.is_ok(), "{result:?}: {log:?}");
                assert!(log.has_status(TIMESTAMP_TRUSTED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));
            } else {
                assert!(matches!(result, Err(TimeStampError::Untrusted)));
                assert!(log.has_status(TIMESTAMP_UNTRUSTED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));
                assert!(!log.has_status(TIMESTAMP_TRUSTED));
            }

            let mut assertion_log = StatusTracker::default();
            assert_eq!(
                crate::crypto::cose::trusted_cawg_timestamp_token(
                    &token,
                    DATA,
                    &policy,
                    &mut assertion_log,
                )
                .is_some(),
                purpose == Some(super::TIMESTAMP_OID_STR),
            );
            assert!(!assertion_log.has_status(SIGNING_CREDENTIAL_INVALID));
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn rejected_tsa_does_not_invalidate_trusted_manifest() {
        let (format, mut input, mut output) = create_test_streams("earth_apollo17.jpg");
        let mut store = create_test_store().unwrap();
        store
            .save_to_stream(
                format,
                &mut input,
                &mut output,
                test_signer(SigningAlg::Es256).as_ref(),
                &Context::new(),
            )
            .unwrap();

        const ATTESTED: i64 = 1_577_836_800; // 2020-01-01T00:00:00Z
        const START: i64 = 1_500_000_000;
        const END: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z

        for (claim_case, not_before, not_after, valid_now, valid_then) in [
            ("valid", START, END, true, true),
            ("expired", START, ATTESTED + 1, false, true),
            ("future", END - 1, END, false, false),
            ("at_not_before", ATTESTED, END, true, true),
            ("before_not_before", ATTESTED + 1, END, true, false),
            ("after_not_after", START, ATTESTED - 1, false, false),
            ("bad_claim_eku", START, END, false, false),
            ("bad_claim_signature", START, END, false, false),
            ("untrusted_claim", START, END, true, true),
        ] {
            let purpose = if claim_case == "bad_claim_eku" {
                "1.3.6.1.5.5.7.3.1"
            } else {
                "1.3.6.1.4.1.62558.2.1"
            };
            let (key, cert) = test_certificate(
                Some(purpose),
                true,
                not_before,
                not_after,
                None,
                Nid::X9_62_PRIME256V1,
            );

            let raw_signer = c2pa_raw_crypto::signer_from_private_key(
                &key.private_key_to_pem_pkcs8().unwrap(),
                SigningAlg::Es256,
            )
            .unwrap();

            let chain = vec![cert.to_der().unwrap()];
            let data = store.provenance_claim().unwrap().data().unwrap();
            let signature = sign(
                &RawSignerCoseSigner::new(raw_signer.as_ref(), &chain),
                &data,
                None,
                TimeStampStorage::V2_sigTst2_CTT,
                &Context::new(),
            )
            .unwrap();

            for timestamp_case in [
                "wrong_eku",
                "missing_eku",
                "trusted",
                "bad_imprint",
                "untrusted",
                "bad_signature",
                "absent",
            ] {
                let mut sign1 =
                    parse_cose_sign1(&signature, &data, &mut StatusTracker::default()).unwrap();

                if claim_case == "bad_claim_signature" {
                    sign1.signature[0] ^= 1;
                }

                let mut signature_cbor = Vec::new();
                coset::cbor::into_writer(
                    &Value::Bytes(sign1.signature.clone()),
                    &mut signature_cbor,
                )
                .unwrap();

                let tbs = coset::sig_structure_data(
                    SignatureContext::CounterSignature,
                    sign1.protected.clone(),
                    None,
                    &[],
                    &signature_cbor,
                );

                let mut token = build_token_with(
                    OID_SHA256,
                    MessageDigest::sha256(),
                    if timestamp_case == "bad_imprint" {
                        b"unrelated"
                    } else {
                        &tbs
                    },
                    TokenOptions {
                        profile_extensions: true,
                        signer_eku: (timestamp_case == "wrong_eku").then_some("1.3.6.1.5.5.7.3.1"),
                        omit_eku: timestamp_case == "missing_eku",
                        ..Default::default()
                    },
                );

                let tsa = super::tsa_signer_cert_der_from_token(&token)
                    .unwrap()
                    .unwrap();

                let tsa_pem = openssl::x509::X509::from_der(&tsa)
                    .unwrap()
                    .to_pem()
                    .unwrap();

                if timestamp_case == "bad_signature" {
                    let mut signed_data = decode_token(&token);
                    let mut signer = signed_data.signer_infos.0.iter().next().unwrap().clone();
                    let mut signature = signer.signature.as_bytes().to_vec();
                    *signature.last_mut().unwrap() ^= 1;
                    signer.signature = der::asn1::OctetString::new(signature).unwrap();
                    signed_data.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
                    token = encode_token(&signed_data);
                }

                if timestamp_case != "absent" {
                    sign1.unprotected.rest.push((
                        Label::Text("sigTst2".into()),
                        Value::Map(vec![(
                            Value::Text("tstTokens".into()),
                            Value::Array(vec![Value::Map(vec![(
                                Value::Text("val".into()),
                                Value::Bytes(token),
                            )])]),
                        )]),
                    ));
                }

                let mut policy = CertificateTrustPolicy::default();
                let mut anchors = Vec::new();

                if claim_case != "untrusted_claim" {
                    anchors.push(serde_json::json!({
                        "trust_anchors": String::from_utf8(cert.to_pem().unwrap()).unwrap(),
                        "trust_kind": "manifest",
                        "trust_uri": "test:claim"
                    }));
                }

                if timestamp_case != "untrusted" {
                    policy
                        .add_trust_anchors(&tsa_pem, "test:tsa", TrustAnchorType::TSA, None)
                        .unwrap();
                    anchors.push(serde_json::json!({
                        "trust_anchors": String::from_utf8(tsa_pem).unwrap(),
                        "trust_kind": "tsa",
                        "trust_uri": "test:tsa"
                    }));
                }

                assert_eq!(
                    trusted_cawg_timestamp(&sign1, &data, &policy, &mut StatusTracker::default())
                        .is_some(),
                    timestamp_case == "trusted",
                    "{claim_case}/{timestamp_case}: CAWG association",
                );

                store
                    .provenance_claim_mut()
                    .unwrap()
                    .set_signature_val(sign1.to_tagged_vec().unwrap());

                let manifest = store.to_jumbf_internal(0).unwrap();
                let context = Context::new()
                    .with_settings_value("verify.ocsp_fetch", false)
                    .unwrap()
                    .with_settings_value("verify.verify_timestamp_trust", true)
                    .unwrap()
                    .with_settings_value("verify.verify_trust", true)
                    .unwrap()
                    .with_settings_value("trust.anchors", anchors)
                    .unwrap();

                for asynchronous in [false, true] {
                    let reader = Reader::from_context(
                        Context::new()
                            .with_settings(context.settings().clone())
                            .unwrap(),
                    );

                    let stream = Cursor::new(output.get_ref().clone());
                    let reader = if asynchronous {
                        reader
                            .with_manifest_data_and_stream_async(&manifest, format, stream)
                            .await
                    } else {
                        reader.with_manifest_data_and_stream(&manifest, format, stream)
                    }
                    .unwrap();

                    let expected_valid = if timestamp_case == "trusted" {
                        valid_then
                    } else {
                        valid_now
                    };

                    assert_eq!(
                        reader.validation_state(),
                        if expected_valid {
                            if claim_case == "untrusted_claim" {
                                ValidationState::Valid
                            } else {
                                ValidationState::Trusted
                            }
                        } else {
                            ValidationState::Invalid
                        },
                        "{claim_case}/{timestamp_case}, async={asynchronous}: {reader}",
                    );

                    let results =
                        serde_json::to_value(reader.validation_results().unwrap()).unwrap();

                    let active = &results["activeManifest"];
                    let has = |kind: &str, code: &str| {
                        active[kind]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|s| s["code"] == code)
                    };

                    assert_eq!(
                        has("success", TIMESTAMP_TRUSTED),
                        timestamp_case == "trusted"
                    );

                    assert_eq!(
                        has("failure", SIGNING_CREDENTIAL_INVALID),
                        claim_case == "bad_claim_eku"
                    );

                    if claim_case == "untrusted_claim" {
                        assert!(has(
                            "failure",
                            crate::validation_status::SIGNING_CREDENTIAL_UNTRUSTED
                        ));
                        assert!(!has(
                            "success",
                            crate::validation_status::SIGNING_CREDENTIAL_TRUSTED
                        ));
                    }

                    if matches!(
                        timestamp_case,
                        "wrong_eku" | "missing_eku" | "untrusted" | "bad_signature"
                    ) {
                        assert!(has("informational", TIMESTAMP_UNTRUSTED));
                    }

                    if timestamp_case == "bad_imprint" {
                        assert!(
                            has(
                                "informational",
                                crate::validation_status::TIMESTAMP_MISMATCH
                            ),
                            "{claim_case}/{timestamp_case}: {reader}",
                        );
                    }

                    if !expected_valid
                        && claim_case != "bad_claim_eku"
                        && claim_case != "bad_claim_signature"
                    {
                        // The claim signer's expiry is reported with the spec code.
                        assert!(has(
                            "failure",
                            crate::validation_status::CLAIM_SIGNATURE_OUTSIDE_VALIDITY
                        ));
                    }

                    if claim_case == "bad_claim_signature" {
                        assert!(has("failure", CLAIM_SIGNATURE_MISMATCH));
                    }
                }
            }
        }
    }

    #[test]
    fn timestamp_trust_respects_tsa_anchor_list() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..Default::default()
            },
        );
        let cert = super::tsa_signer_cert_der_from_token(&token)
            .unwrap()
            .unwrap();
        let pem = openssl::x509::X509::from_der(&cert)
            .unwrap()
            .to_pem()
            .unwrap();

        for kind in [TrustAnchorType::Manifest, TrustAnchorType::CAWG] {
            let mut policy = CertificateTrustPolicy::new();
            policy
                .add_trust_anchors(&pem, "test:legacy", kind, None)
                .unwrap();

            let mut log = StatusTracker::default();
            assert!(matches!(
                verify_time_stamp(&token, DATA, &policy, &mut log, true),
                Err(TimeStampError::Untrusted)
            ));
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));

            policy
                .add_trust_anchors(
                    include_bytes!(
                        "../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
                    ),
                    "test:unrelated_tsa",
                    TrustAnchorType::TSA,
                    None,
                )
                .unwrap();
            let mut log = StatusTracker::default();
            assert!(matches!(
                verify_time_stamp(&token, DATA, &policy, &mut log, true),
                Err(TimeStampError::Untrusted)
            ));
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));

            policy
                .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();
            let mut log = StatusTracker::default();
            let trusted_tst = verify_time_stamp(&token, DATA, &policy, &mut log, true).unwrap();
            assert_eq!(
                generalized_time_to_datetime(trusted_tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
            assert!(log.has_status(TIMESTAMP_TRUSTED));
            assert!(!log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(log
                .logged_items()
                .iter()
                .any(|item| item.description.contains("test:tsa")));
        }
    }

    #[test]
    fn trust_is_separate_from_signature_and_profile_validation() {
        for valid_profile in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    profile_extensions: valid_profile,
                    ..Default::default()
                },
            );
            let mut policy = CertificateTrustPolicy::default();
            policy.clear();
            let mut log = StatusTracker::default();
            assert!(
                matches!(
                    verify_time_stamp(&token, DATA, &policy, &mut log, true),
                    Err(TimeStampError::Untrusted)
                ),
                "{log:?}"
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            if valid_profile {
                let cert = super::tsa_signer_cert_der_from_token(&token)
                    .unwrap()
                    .unwrap();
                let pem = openssl::x509::X509::from_der(&cert)
                    .unwrap()
                    .to_pem()
                    .unwrap();
                policy
                    .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                    .unwrap();
                let mut log = StatusTracker::default();
                assert!(
                    verify_time_stamp(&token, DATA, &policy, &mut log, true).is_ok(),
                    "{log:?}"
                );
                assert!(log.has_status(TIMESTAMP_TRUSTED));
            }
        }
    }

    #[test]
    fn legacy_cms_decoder_preserves_signed_attribute_signature_input() {
        for signed_attrs in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    signed_attrs,
                    ..Default::default()
                },
            );
            let content =
                Constructed::decode(token.as_slice(), Mode::Der, ContentInfo::take_opt_from)
                    .unwrap()
                    .unwrap();
            let legacy = Constructed::decode(
                content.content.as_slice(),
                Mode::Der,
                LegacySignedData::take_from,
            )
            .unwrap();
            let current = decode_token(&token);
            assert_eq!(legacy.signer_infos.len(), 1);
            assert_eq!(legacy.digest_algorithms.len(), 1);
            let mut signer = legacy.signer_infos[0].clone();
            let expected = super::signed_attributes_digested_content(
                current.signer_infos.0.iter().next().unwrap(),
            )
            .unwrap();
            assert_eq!(
                signer.signed_attributes_digested_content().unwrap(),
                expected
            );
            signer.signed_attributes_data = None;
            if signed_attrs {
                // The legacy encoder wraps Attribute's complete SEQUENCE in
                // another primitive SEQUENCE tag. Captured input is lossless;
                // regenerating it is currently not.
                assert_ne!(
                    signer.signed_attributes_digested_content().unwrap(),
                    expected
                );
            } else {
                assert_eq!(signer.signed_attributes_digested_content().unwrap(), None);
            }

            let mut encoded = Vec::new();
            signer
                .encode_ref()
                .write_encoded(Mode::Der, &mut encoded)
                .unwrap();
            let roundtrip = Constructed::decode(
                encoded.as_slice(),
                Mode::Der,
                LegacySignerInfo::take_opt_from,
            );
            if signed_attrs {
                assert!(roundtrip.is_err());
                continue;
            }

            let roundtrip = roundtrip.unwrap().unwrap();
            assert_eq!(roundtrip.signature, signer.signature);
            assert_eq!(roundtrip.sid, signer.sid);
            assert_eq!(
                roundtrip.signed_attributes_digested_content().unwrap(),
                expected
            );
        }
    }

    #[test]
    fn signer_lookup_preserves_signed_and_long_legacy_serials() {
        for (magnitude, negative) in [
            (vec![0x80], false),
            (vec![0x80], true),
            (vec![0x01; 32], false),
        ] {
            let mut serial = BigNum::from_slice(&magnitude).unwrap();
            serial.set_negative(negative);
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_serial: Some(&serial),
                    ..Default::default()
                },
            );
            assert!(super::tsa_signer_cert_der_from_token(&token)
                .unwrap()
                .is_some());
            assert!(verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            )
            .is_ok());

            if magnitude.len() == 1 {
                let mut sd = decode_token(&token);
                let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
                let id = match &mut signer.sid {
                    SignerIdentifier::IssuerAndSerialNumber(id) => Some(id),
                    _ => None,
                }
                .expect("issuer/serial signer");
                let opposite = if negative {
                    &[0x00, 0x80][..]
                } else {
                    &[0x80][..]
                };
                id.serial_number = der::asn1::Int::new(opposite).unwrap();
                sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
                assert!(super::tsa_signer_cert_der_from_token(&encode_token(&sd))
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[test]
    fn signer_lookup_handles_missing_serial_ski_and_unsupported_cert_choices() {
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        for ski in [false, true] {
            let mut sd = decode_token(&token);
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            if ski {
                signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                    der::asn1::OctetString::new([1, 2, 3]).unwrap().into(),
                );
            } else if let SignerIdentifier::IssuerAndSerialNumber(sn) = &mut signer.sid {
                sn.serial_number = der::asn1::Int::new(&[99]).unwrap();
            }
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let token = encode_token(&sd);
            assert!(super::tsa_signer_cert_der_from_token(&token)
                .unwrap()
                .is_none());
            assert!(matches!(
                verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut StatusTracker::default(),
                    false
                ),
                Err(TimeStampError::InvalidData)
            ));
        }

        let mut sd = decode_token(&token);
        let other = der::Any::from_der(&tlv(0xa3, &cat(&[OID_POLICY, &[0x05, 0]]))).unwrap();
        sd.certificates = Some(vec![other].try_into().unwrap());
        let token = encode_token(&sd);
        assert!(super::tsa_signer_cert_der_from_token(&token).is_err());
        assert!(matches!(
            check_error(&token, TIMESTAMP_UNTRUSTED),
            TimeStampError::DecodeError(_)
        ));
    }

    #[test]
    fn certificate_ordering_follows_names_and_omits_unrelated_certificates() {
        fn cert(subject: &str, issuer: &str, serial: u32) -> Vec<u8> {
            let key = PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
            )
            .unwrap();
            let name = |value: &str| {
                let mut name = X509NameBuilder::new().unwrap();
                name.append_entry_by_nid(Nid::COMMONNAME, value).unwrap();
                name.build()
            };

            let mut cert = X509Builder::new().unwrap();
            cert.set_version(2).unwrap();
            cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            cert.set_subject_name(&name(subject)).unwrap();
            cert.set_issuer_name(&name(issuer)).unwrap();
            cert.set_pubkey(&key).unwrap();
            cert.set_not_before(&Asn1Time::from_unix(1_500_000_000).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::from_unix(1_900_000_000).unwrap())
                .unwrap();
            cert.sign(&key, MessageDigest::sha256()).unwrap();
            cert.build().to_der().unwrap()
        }

        let leaf = cert("leaf", "intermediate", 1);
        let intermediate = cert("intermediate", "root", 2);
        let root = cert("root", "root", 3);
        let unrelated = cert("unrelated", "unrelated", 4);
        let shuffled = vec![root.clone(), unrelated, leaf.clone(), intermediate.clone()];
        assert_eq!(
            super::order_certificates_leaf_to_root(&shuffled, 2).unwrap(),
            vec![leaf.clone(), intermediate, root]
        );
        assert_eq!(
            super::order_certificates_leaf_to_root(std::slice::from_ref(&leaf), 0).unwrap(),
            vec![leaf]
        );
        let cycle_a = cert("a", "b", 5);
        let cycle_b = cert("b", "a", 6);
        assert_eq!(
            super::order_certificates_leaf_to_root(&[cycle_a.clone(), cycle_b.clone()], 0).unwrap(),
            vec![cycle_a, cycle_b]
        );
    }
}

#[cfg(test)]
mod signed_attrs_tests {
    #![allow(clippy::unwrap_used)]

    #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
    use sha2::Digest;
    use x509_parser::extensions::ParsedExtension;

    use super::*;

    const DATA: &[u8] = b"some sample content to sign";

    #[test]
    fn verifies_signed_attributes_in_encoded_order() {
        // The signer wrote its signed attributes in an order other than DER's
        // sorted order, and signed that encoding.
        let ts =
            include_bytes!("../../../tests/fixtures/crypto/time_stamp/unsorted_signed_attrs.tst");
        let mut log = StatusTracker::default();

        verify_time_stamp(
            ts,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap();

        assert!(log.has_status(TIMESTAMP_VALIDATED));
        assert!(!log.has_status(TIMESTAMP_UNTRUSTED));
    }

    #[test]
    fn verifies_signed_attributes_in_timestamp_response() {
        let mut response = tlv(0x30, &tlv(0x02, &[0]));
        response.extend_from_slice(TOKEN);
        let mut log = StatusTracker::default();
        verify_time_stamp(
            &tlv(0x30, &response),
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap();
        assert!(log.has_status(TIMESTAMP_VALIDATED));
    }

    // Returns the TLV for `tag` wrapping `body`.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let lb: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            out.push(0x80 | lb.len() as u8);
            out.extend_from_slice(&lb);
        }
        out.extend_from_slice(body);
        out
    }

    const TOKEN: &[u8] =
        include_bytes!("../../../tests/fixtures/crypto/time_stamp/unsorted_signed_attrs.tst");
    const FORGED_DATA: &[u8] = b"attacker-controlled content";

    // Preserve each SignerInfo's original attribute order when rebuilding the
    // envelope; re-encoding SignedData would sort those attributes.
    fn rebuild_token(token: &[u8], content: Option<&[u8]>, signer_infos: &[Vec<u8>]) -> Vec<u8> {
        let outer = AnyRef::from_der(token).unwrap();
        let ci = timestamp_asn1_children(outer.value()).unwrap();
        let sd = AnyRef::from_der(ci[1].value()).unwrap();
        let sd_items = timestamp_asn1_children(sd.value()).unwrap();
        let (_, head) = sd_items.split_last().unwrap();
        let mut sd_body = Vec::new();
        for (i, item) in head.iter().enumerate() {
            if let (2, Some(content)) = (i, content) {
                let eci = timestamp_asn1_children(item.value()).unwrap();
                let mut body = tlv_of(&eci[0]);
                body.extend(tlv(0xa0, &tlv(0x04, content)));
                sd_body.extend(tlv(0x30, &body));
            } else {
                sd_body.extend(tlv_of(item));
            }
        }
        sd_body.extend(tlv(0x31, &signer_infos.concat()));
        let mut ci_body = tlv_of(&ci[0]);
        ci_body.extend(tlv(0xa0, &tlv(0x30, &sd_body)));
        tlv(0x30, &ci_body)
    }

    fn original_signer_info(token: &[u8]) -> Vec<u8> {
        let (_, bytes) = signed_data_and_bytes_from_time_stamp_response(token)
            .unwrap()
            .unwrap();
        tlv_of(&received_signer_infos(&bytes).unwrap()[0])
    }

    fn replace_hash(bytes: &mut [u8], old: &[u8], new: &[u8]) {
        let positions: Vec<_> = bytes
            .windows(old.len())
            .enumerate()
            .filter_map(|(i, window)| (window == old).then_some(i))
            .collect();
        assert_eq!(positions.len(), 1);
        let start = positions[0];
        bytes[start..start + old.len()].copy_from_slice(new);
    }

    // Change the imprint and the second signer's messageDigest without access
    // to the TSA key. Both SignerInfos retain the genuine signature bytes.
    fn forged_token(token: &[u8], keep_original: bool, original_first: bool) -> Vec<u8> {
        let sd = signed_data_from_time_stamp_response(token)
            .unwrap()
            .unwrap();
        let original_content = sd.encap_content_info.econtent.unwrap().as_bytes().to_vec();
        let mut forged_content = original_content.clone();
        replace_hash(
            &mut forged_content,
            &Sha256::digest(DATA),
            &Sha256::digest(FORGED_DATA),
        );
        let original = original_signer_info(token);
        let mut forged = original.clone();
        replace_hash(
            &mut forged,
            &Sha256::digest(&original_content),
            &Sha256::digest(&forged_content),
        );
        let mut signers = vec![forged];
        if keep_original {
            signers.push(original);
            if original_first {
                signers.reverse();
            }
        }
        rebuild_token(token, Some(&forged_content), &signers)
    }

    fn assert_rejected(token: &[u8], data: &[u8]) {
        let mut log = StatusTracker::default();
        let result = verify_time_stamp(
            token,
            data,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        );
        assert!(
            result.is_err(),
            "unexpected timestamp validation: {result:?}"
        );
        assert!(!log.has_status(TIMESTAMP_VALIDATED));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
    }

    fn tlv_of(item: &AnyRef<'_>) -> Vec<u8> {
        item.to_der().unwrap()
    }

    #[test]
    fn rejects_token_with_duplicated_signature() {
        let si = original_signer_info(TOKEN);
        let token = rebuild_token(TOKEN, None, &[si.clone(), si]);
        assert_rejected(&token, DATA);
    }

    #[test]
    fn rejects_forged_timestamp_with_copied_signature() {
        for original_first in [false, true] {
            let token = forged_token(TOKEN, true, original_first);
            // Ensure the attack passes the messageDigest check for the forged
            // signer; rejection must not merely be an imprint mismatch.
            let sd = signed_data_from_time_stamp_response(&token)
                .unwrap()
                .unwrap();
            let content = sd.encap_content_info.econtent.as_ref().unwrap();
            let digest = DigestAlgorithm::Sha256;
            let mut hasher = digest.digester();
            hasher.update(content.as_bytes());
            let expected = hasher.finish();
            assert!(sd.signer_infos.0.iter().any(|si| {
                si.signed_attrs.as_ref().unwrap().iter().any(|attr| {
                    attr.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4")
                        && attr
                            .values
                            .get(0)
                            .unwrap()
                            .decode_as::<DerOctetString>()
                            .unwrap()
                            .as_bytes()
                            == expected.as_ref()
                })
            }));
            assert_rejected(&token, FORGED_DATA);
        }
    }

    #[test]
    fn rejects_forged_timestamp_with_only_modified_signer() {
        assert_rejected(&forged_token(TOKEN, false, false), FORGED_DATA);
    }

    // A valid, sorted token would pass the old DER fallback even with duplicate
    // signatures. Re-sign with the existing fixture key to cover that path.
    #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
    #[test]
    fn rejects_duplicate_signatures_in_der_sorted_token() {
        let sd = signed_data_from_time_stamp_response(TOKEN)
            .unwrap()
            .unwrap();
        let si = sd.signer_infos.0.get(0).unwrap();
        let attrs = si.signed_attrs.as_ref().unwrap().to_der().unwrap();
        let key = PKey::private_key_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.priv"
        ))
        .unwrap();
        let signature = Signer::new(MessageDigest::sha256(), &key)
            .unwrap()
            .sign_oneshot_to_vec(&attrs)
            .unwrap();
        let original = original_signer_info(TOKEN);
        let raw_si = AnyRef::from_der(&original).unwrap();
        let fields = timestamp_asn1_children(raw_si.value()).unwrap();
        let raw_attrs = AnyRef::from_der(&attrs).unwrap();
        let mut body = Vec::new();
        for (i, field) in fields.iter().enumerate() {
            match i {
                3 => body.extend(tlv(0xa0, raw_attrs.value())),
                5 => body.extend(tlv(0x04, &signature)),
                _ => body.extend(tlv_of(field)),
            }
        }
        let sorted_si = tlv(0x30, &body);
        let valid = rebuild_token(TOKEN, None, std::slice::from_ref(&sorted_si));
        let mut log = StatusTracker::default();
        verify_time_stamp(
            &valid,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap();
        assert!(log.has_status(TIMESTAMP_VALIDATED));
        assert_rejected(
            &rebuild_token(&valid, None, &[sorted_si.clone(), sorted_si]),
            DATA,
        );
        for original_first in [false, true] {
            assert_rejected(&forged_token(&valid, true, original_first), FORGED_DATA);
        }
    }

    // A version 3 SignerInfo identifies its signer by subjectKeyIdentifier, a
    // primitive [0] that precedes the constructed [0] signedAttrs.
    #[test]
    fn locates_unsorted_attributes_with_subject_key_identifier() {
        let (_, pem) = x509_parser::pem::parse_x509_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ))
        .unwrap();
        let cert = pem.parse_x509().unwrap();
        let ski = cert
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                _ => None,
            })
            .unwrap();

        let original = original_signer_info(TOKEN);
        let raw_si = AnyRef::from_der(&original).unwrap();
        let fields = timestamp_asn1_children(raw_si.value()).unwrap();
        let mut body = tlv(0x02, &[3]);
        body.extend(tlv(0x80, &ski));
        for field in &fields[2..] {
            body.extend(tlv_of(field));
        }
        let token = rebuild_token(TOKEN, None, &[tlv(0x30, &body)]);

        let (sd, bytes) = signed_data_and_bytes_from_time_stamp_response(&token)
            .unwrap()
            .unwrap();
        let si = sd.signer_infos.0.get(0).unwrap();
        assert!(matches!(si.sid, SignerIdentifier::SubjectKeyIdentifier(_)));
        let raw = received_signer_infos(&bytes).unwrap();
        let encoded = received_signed_attributes(&raw, si).unwrap();
        assert_ne!(encoded, si.signed_attrs.as_ref().unwrap().to_der().unwrap());

        let expected = tsa_signer_cert_der_from_token(TOKEN).unwrap().unwrap();
        assert_eq!(
            tsa_signer_cert_der_from_token(&token).unwrap(),
            Some(expected)
        );
        let mut log = StatusTracker::default();
        verify_time_stamp(
            &token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap();
        assert!(log.has_status(TIMESTAMP_VALIDATED));
    }

    // Duplicate signatures must be detected from the decoded SignerInfos even
    // when the raw entries cannot be parsed.
    #[test]
    fn detects_duplicate_signatures_without_raw_signer_infos() {
        let genuine = signed_data_from_time_stamp_response(TOKEN)
            .unwrap()
            .unwrap();
        assert!(!has_duplicate_signatures(&genuine, None));

        let forged = signed_data_from_time_stamp_response(&forged_token(TOKEN, true, false))
            .unwrap()
            .unwrap();
        assert!(has_duplicate_signatures(&forged, None));
    }

    #[test]
    fn rejects_encoded_attributes_that_differ_from_signer_info() {
        let ts =
            include_bytes!("../../../tests/fixtures/crypto/time_stamp/unsorted_signed_attrs.tst");
        let (sd, bytes) = signed_data_and_bytes_from_time_stamp_response(ts)
            .unwrap()
            .unwrap();
        let raw = received_signer_infos(&bytes).unwrap();
        let mut si = sd.signer_infos.0.get(0).unwrap().clone();
        assert!(received_signed_attributes(&raw, &si).is_some());

        // Attributes the caller checked are not the ones that were encoded.
        si.signed_attrs = si.signed_attrs.map(|a| {
            let mut v = a.into_vec();
            v.pop();
            der::asn1::SetOfVec::try_from(v).unwrap()
        });
        assert!(received_signed_attributes(&raw, &si).is_none());
    }

    #[test]
    fn uses_gen_time_not_cms_signing_time() {
        // genTime is within the signing certificate's validity; the CMS
        // signingTime attribute is after the certificate expires.
        let ts = include_bytes!(
            "../../../tests/fixtures/crypto/time_stamp/signing_time_after_expiry.tst"
        );
        let mut log = StatusTracker::default();

        let tst = verify_time_stamp(
            ts,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap();

        let gen_time = generalized_time_to_datetime(tst.gen_time).unix_timestamp();
        assert_eq!(gen_time, 1_735_689_600); // 2025-01-01T00:00:00Z
        assert!(log.has_status(TIMESTAMP_VALIDATED));
        assert!(!log.has_status(TIMESTAMP_OUTSIDE_VALIDITY));
    }
}
