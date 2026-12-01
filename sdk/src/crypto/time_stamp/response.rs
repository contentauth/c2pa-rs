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

#[cfg(test)]
pub(crate) mod tests {
    use der::{asn1::Any, Decode, Encode};

    #[allow(clippy::unwrap_used)]
    pub(crate) fn response_der(status: u8, token: Option<&[u8]>) -> Vec<u8> {
        #[derive(der::Sequence)]
        struct Status {
            status: u8,
        }

        #[derive(der::Sequence)]
        struct Response {
            status: Status,
            token: Option<Any>,
        }

        Response {
            status: Status { status },

            token: token.map(|token| Any::from_der(token).unwrap()),
        }
        .to_der()
        .unwrap()
    }
}
