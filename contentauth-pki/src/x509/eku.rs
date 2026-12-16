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

//! Extended key purposes, independent of application roles.

use std::{borrow::Cow, str::FromStr};

use thiserror::Error;
use x509_parser::extensions::ExtendedKeyUsage;

/// A named standard purpose or a validated custom extended-key-purpose OID.
///
/// The representation is private. Configuration adapters retain the supplied
/// spelling rather than silently canonicalizing legacy string-based policy.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Eku(Cow<'static, str>);

impl Eku {
    /// Any extended key usage (rejected by the certificate profile).
    pub const ANY: Self = Self(Cow::Borrowed("2.5.29.37.0"));
    /// TLS client authentication.
    pub const CLIENT_AUTH: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.2"));
    /// Code signing.
    pub const CODE_SIGNING: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.3"));
    /// Email protection.
    pub const EMAIL_PROTECTION: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.4"));
    /// OCSP response signing.
    pub const OCSP_SIGNING: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.9"));
    /// TLS server authentication.
    pub const SERVER_AUTH: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.1"));
    /// Timestamp signing.
    pub const TIME_STAMPING: Self = Self(Cow::Borrowed("1.3.6.1.5.5.7.3.8"));

    /// Validate a dotted-decimal purpose OID, including custom purposes.
    pub fn new(oid: &str) -> Result<Self, EkuError> {
        let mut arcs = oid.split('.');

        let first = arcs
            .next()
            .and_then(|arc| arc.parse::<u64>().ok())
            .ok_or(EkuError::InvalidOid)?;

        let second = arcs
            .next()
            .and_then(|arc| arc.parse::<u64>().ok())
            .ok_or(EkuError::InvalidOid)?;

        if first > 2
            || second.checked_add(first * 40).is_none()
            || (first < 2 && second > 39)
            || oid
                .split('.')
                .any(|arc| arc.is_empty() || !arc.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(EkuError::InvalidOid);
        }

        Self::from_config(oid)
    }

    pub(crate) fn from_config(oid: &str) -> Result<Self, EkuError> {
        x509_parser::oid_registry::Oid::from_str(oid).map_err(|_| EkuError::InvalidOid)?;

        Ok(Self(Cow::Owned(oid.to_owned())))
    }

    /// Dotted-decimal purpose OID.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn decode(eku: &ExtendedKeyUsage<'_>) -> Vec<Self> {
        [
            (eku.any, Self::ANY),
            (eku.server_auth, Self::SERVER_AUTH),
            (eku.client_auth, Self::CLIENT_AUTH),
            (eku.code_signing, Self::CODE_SIGNING),
            (eku.email_protection, Self::EMAIL_PROTECTION),
            (eku.time_stamping, Self::TIME_STAMPING),
            (eku.ocsp_signing, Self::OCSP_SIGNING),
        ]
        .into_iter()
        .filter_map(|(present, purpose)| present.then_some(purpose))
        .chain(
            eku.other
                .iter()
                .map(|oid| Self(Cow::Owned(oid.to_id_string()))),
        )
        .collect()
    }

    pub(super) fn is_present(&self, eku: &ExtendedKeyUsage<'_>) -> bool {
        match self.as_str() {
            "1.3.6.1.5.5.7.3.1" => eku.server_auth,
            "1.3.6.1.5.5.7.3.2" => eku.client_auth,
            "1.3.6.1.5.5.7.3.3" => eku.code_signing,
            "1.3.6.1.5.5.7.3.4" => eku.email_protection,
            "1.3.6.1.5.5.7.3.8" => eku.time_stamping,
            "1.3.6.1.5.5.7.3.9" => eku.ocsp_signing,
            "2.5.29.37.0" => eku.any,
            _ => eku
                .other
                .iter()
                .any(|other| other.to_id_string() == self.as_str()),
        }
    }

    pub(super) fn is_legacy_profile_purpose(&self) -> bool {
        self != &Self::SERVER_AUTH
            && self != &Self::CLIENT_AUTH
            && self != &Self::CODE_SIGNING
            && self != &Self::ANY
    }
}

impl FromStr for Eku {
    type Err = EkuError;

    fn from_str(oid: &str) -> Result<Self, Self::Err> {
        Self::new(oid)
    }
}

/// Invalid host-supplied extended key purpose.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum EkuError {
    /// The supplied string is not a dotted-decimal OID.
    #[error("invalid extended key purpose OID")]
    InvalidOid,
}
