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

//! Workspace-only compatibility adapter for schema-test dependencies using getrandom 0.3.
//!
//! All randomness comes from getrandom 0.4's platform backends, including WASIp3.
//! This crate implements no entropy generation and is not published.

#![no_std]
#![forbid(unsafe_code)]

pub use getrandom_04::{fill, fill_uninit, u32, u64, Error};

#[cfg(test)]
mod tests {
    use core::mem::MaybeUninit;

    #[test]
    fn fills_buffers_and_generates_integers() {
        super::fill(&mut [0u8; 32]).unwrap();
        super::u32().unwrap();
        super::u64().unwrap();
    }

    #[test]
    fn initializes_uninitialized_buffers() {
        let mut bytes = [MaybeUninit::uninit(); 32];
        assert_eq!(super::fill_uninit(&mut bytes).unwrap().len(), 32);
    }

    #[test]
    fn accepts_empty_buffers() {
        super::fill(&mut []).unwrap();
        assert!(super::fill_uninit(&mut []).unwrap().is_empty());
    }

    #[test]
    fn preserves_custom_errors() {
        let error = super::Error::new_custom(42);
        assert_eq!(error.raw_os_error(), None);
        assert_eq!(error, super::Error::new_custom(42));
        assert_ne!(error, super::Error::UNSUPPORTED);
    }
}
