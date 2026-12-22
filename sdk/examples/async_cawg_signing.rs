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

//! Sign a CAWG SignerPayload using an asynchronous HTTP signing endpoint.
//!
//! The endpoint accepts COSE Sig_structure bytes as application/octet-stream
//! and returns a raw signature (ECDSA DER or P1363, or RSA-PSS). Adapt the
//! transport to your remote key provider's authentication and wire protocol.
//! No private key or COSE construction is needed in this application.
//!
//! ```sh
//! cargo run -p c2pa --example async_cawg_signing -- \
//!   https://signer.example/sign es256 chain.pem payload.json 32768 signature.cose \
//!   https://tsa.example/timestamp
//! ```
//!
//! The numeric bound must include COSE, certificates, and the maximum timestamp
//! size. Omitting the last argument disables timestamps, not trust checks.

#[cfg(not(target_arch = "wasm32"))]
mod example {
    use std::{io::Read, sync::Arc};

    use anyhow::{bail, Result};
    use async_trait::async_trait;
    use c2pa::{
        crypto::cose::AsyncCoseSigner,
        http::http::{header, Request},
        identity::{
            builder::AsyncCredentialHolder, x509::AsyncX509CredentialHolder, SignerPayload,
        },
        pki::time_stamp::AsyncTimeStampProvider,
        Context, RawSignerError, SigningAlg,
    };

    struct HttpSigner {
        url: String,
        alg: SigningAlg,
        certs: Vec<Vec<u8>>,
        reserve: usize,
        timestamp_url: Option<String>,
        context: Arc<Context>,
    }

    #[async_trait]
    impl AsyncTimeStampProvider for HttpSigner {
        fn time_stamp_service_url(&self) -> Option<String> {
            self.timestamp_url.clone()
        }
    }

    #[async_trait]
    impl AsyncCoseSigner for HttpSigner {
        async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, RawSignerError> {
            let request = Request::post(&self.url)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(data)
                .map_err(|e| RawSignerError::InternalError(e.to_string()))?;

            let response = self
                .context
                .resolver_async()
                .http_resolve_async(request)
                .await
                .map_err(|e| RawSignerError::InternalError(e.to_string()))?;

            if !response.status().is_success() {
                return Err(RawSignerError::InternalError(format!(
                    "remote signing failed: {}",
                    response.status()
                )));
            }

            let mut signature = Vec::new();
            response
                .into_body()
                .read_to_end(&mut signature)
                .map_err(|e| RawSignerError::InternalError(e.to_string()))?;

            Ok(signature)
        }

        fn alg(&self) -> SigningAlg {
            self.alg
        }

        fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
            Ok(self.certs.clone())
        }

        fn reserve_size(&self) -> usize {
            self.reserve
        }
    }

    pub async fn run() -> Result<()> {
        let args: Vec<_> = std::env::args().collect();
        let [_, url, alg, certs, payload, reserve, output, tsa @ ..] = args.as_slice() else {
            bail!("usage: async_cawg_signing URL ALG CHAIN_PEM PAYLOAD_JSON RESERVE_BYTES OUTPUT_COSE [TSA_URL]");
        };

        if tsa.len() > 1 {
            bail!("expected at most one TSA URL");
        }

        let certs = pem::parse_many(std::fs::read(certs)?)?
            .into_iter()
            .map(pem::Pem::into_contents)
            .collect::<Vec<_>>();

        if certs.is_empty() {
            bail!("the signing certificate chain is empty");
        }

        let payload: SignerPayload = serde_json::from_slice(&std::fs::read(payload)?)?;
        let context = Context::new().into_shared();
        let signer = HttpSigner {
            url: url.clone(),
            alg: alg.parse()?,
            certs,
            reserve: reserve.parse()?,
            timestamp_url: tsa.first().cloned(),
            context: context.clone(),
        };
        let holder = AsyncX509CredentialHolder::from_async_cose_signer(Box::new(signer), context);
        let signature = holder.sign(&payload).await?;
        std::fs::write(output, signature)?;

        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    example::run().await
}

#[cfg(target_arch = "wasm32")]
fn main() {
    eprintln!("This example requires a native target.");
}
