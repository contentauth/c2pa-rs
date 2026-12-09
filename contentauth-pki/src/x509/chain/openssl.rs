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

use c2pa_raw_crypto::OpenSslMutex;
use openssl::{
    error::ErrorStack,
    stack::Stack,
    x509::{verify::X509VerifyFlags, X509StoreContext, X509},
};

use crate::x509::chain::{AnchorList, ChainError, ParsedChain};

// OpenSSL X509_V_ERR_CERT_NOT_YET_VALID and X509_V_ERR_CERT_HAS_EXPIRED.
const CERT_NOT_YET_VALID: i32 = 9;
const CERT_HAS_EXPIRED: i32 = 10;

pub(super) fn check_chain_encoding(leaf: &[u8], chain: &[Vec<u8>]) -> Result<(), ChainError> {
    let openssl = OpenSslMutex::acquire()?;

    // Drop every native object, including partial parses, before the guard.
    parse_chain(&openssl, leaf, chain)
        .map(|_| ())
        .map_err(|error| ChainError::CryptoLibraryError(error.to_string()))
}

fn parse_chain(
    _openssl: &OpenSslMutex<'_>,
    leaf: &[u8],
    chain: &[Vec<u8>],
) -> Result<(X509, Vec<X509>), ErrorStack> {
    // Retain the SDK's original parser and untrusted-stack order, including
    // a duplicate leaf when it was supplied in the untrusted sequence.
    let certificates = chain
        .iter()
        .map(|der| X509::from_der(der))
        .collect::<Result<Vec<_>, _>>()?;

    Ok((X509::from_der(leaf)?, certificates))
}

impl ParsedChain<'_> {
    pub(super) fn check_backend_anchor_association(
        &self,
        anchors: &AnchorList<'_>,
        validation_time: i64,
    ) -> Result<(), ChainError> {
        let openssl = OpenSslMutex::acquire()?;

        // This scope cannot call raw-crypto signature validators: they acquire
        // the same non-reentrant lock. No native object or error outlives the guard.
        let result = (|| -> Result<_, ErrorStack> {
            let mut ca_outside_validity = false;

            let (cert, certificates) =
                parse_chain(&openssl, self.leaf.certificate_der(), self.supplied_chain)?;

            let mut cert_chain = Stack::new()?;

            for certificate in certificates {
                cert_chain.push(certificate)?;
            }

            let mut builder = openssl::x509::store::X509StoreBuilder::new()?;
            builder.set_flags(X509VerifyFlags::X509_STRICT)?;

            let mut verify_param = openssl::x509::verify::X509VerifyParam::new()?;
            verify_param.set_flags(X509VerifyFlags::X509_STRICT)?;

            // Allow intermediates to be on the anchor list.
            verify_param.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
            verify_param.set_time(validation_time);
            builder.set_param(&verify_param)?;

            // Add trust anchors.
            for der in anchors.certificate_ders() {
                let root_cert = X509::from_der(der)?;
                builder.add_cert(root_cert)?;
            }

            let store = builder.build();

            // Try trust anchors.
            let mut store_ctx = X509StoreContext::new()?;

            let verified = store_ctx.init(&store, cert.as_ref(), &cert_chain, |f| {
                let verified = f.verify_cert()?;
                let error = f.error().as_raw();

                if !verified
                    && f.error_depth() > 0
                    && (error == CERT_NOT_YET_VALID || error == CERT_HAS_EXPIRED)
                {
                    ca_outside_validity = true;
                }

                Ok(verified)
            })?;

            Ok((verified, ca_outside_validity))
        })();

        // ErrorStack formatting also calls OpenSSL; do it before releasing the lock.
        let (verified, ca_outside_validity) =
            result.map_err(|error| ChainError::CryptoLibraryError(error.to_string()))?;

        if verified {
            return Ok(());
        }

        if ca_outside_validity {
            return Err(ChainError::CaCertificateOutsideValidity);
        }

        Err(ChainError::NoAnchorAssociation)
    }
}
