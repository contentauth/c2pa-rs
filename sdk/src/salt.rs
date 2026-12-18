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

use rand_chacha::rand_core::{Rng, SeedableRng};

/// The SaltGenerator trait always the caller to supply
/// a function to generate a salt value used when hashing
/// data.  Providing a unique salt ensures a unique hash for
/// a given data set.
pub trait SaltGenerator {
    /// generate a salt vector
    fn generate_salt(&self) -> Option<Vec<u8>>;
}

/// Default salt generator
/// This generator uses system randomness to seed a ChaCha20 RNG for a
/// salt of the specified length (default 16 bytes)
pub struct DefaultSalt {
    salt_len: usize,
}

impl DefaultSalt {
    /// Set the length of the generated salt vector
    #[allow(dead_code)]
    pub fn set_salt_length(&mut self, len: usize) {
        self.salt_len = len;
    }
}

impl Default for DefaultSalt {
    fn default() -> Self {
        DefaultSalt { salt_len: 16 }
    }
}

impl SaltGenerator for DefaultSalt {
    fn generate_salt(&self) -> Option<Vec<u8>> {
        let mut salt = vec![0u8; self.salt_len];
        // None means "omit salt", so entropy failure must fail closed, as from_os_rng did.
        #[allow(clippy::expect_used)]
        let mut rng = rand_chacha::ChaCha20Rng::try_from_rng(&mut rand::rngs::SysRng)
            .expect("failed to seed salt generator from system randomness");
        rng.fill_bytes(&mut salt);

        Some(salt)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{DefaultSalt, SaltGenerator};

    #[test]
    fn default_salts_are_unique_and_sixteen_bytes() {
        let generator = DefaultSalt::default();
        let first = generator.generate_salt().unwrap();
        let second = generator.generate_salt().unwrap();
        assert_eq!(first.len(), 16);
        assert_eq!(second.len(), 16);
        assert_ne!(first, second);
    }

    #[test]
    fn respects_custom_salt_lengths() {
        let mut generator = DefaultSalt::default();
        for len in [0, 1, 32, 64] {
            generator.set_salt_length(len);
            assert_eq!(generator.generate_salt().unwrap().len(), len);
        }
    }
}
