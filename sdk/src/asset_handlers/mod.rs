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

// Legacy dependencies remain necessary for default builds and differential tests.
#[cfg(all(feature = "unstable_asset_io", not(test)))]
use {byteordered as _, id3 as _, img_parts as _, jfifdump as _, png_pong as _, riff as _};

#[cfg(feature = "unstable_asset_io")]
pub(crate) mod asset_io_adapter;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod asset_io_adapter_test;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod asset_io_bmff_test;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod asset_io_equivalence_test;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod asset_io_perf_test;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod asset_io_riff_test;
// The legacy BMFF parser: BmffHash's parser without `unstable_asset_io`; with it, only
// timed-media sample tables and Merkle proof box framing still come from here.
pub mod bmff_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod c2pa_io;
// Self-contained (asset_io traits only); asset-io has no .facti support, so it is built in both modes.
pub mod facti_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod flac_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod gif_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub(crate) mod id3_helper;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod jpeg_io;
pub mod jpegxl_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod mp3_io;
#[cfg(feature = "unstable_plain_text")]
pub mod plain_text_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod png_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod riff_io;
#[cfg(feature = "unstable_structured_text")]
pub mod structured_text_io;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod svg_io;
#[cfg(feature = "unstable_structured_text")]
pub(crate) mod text_common;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
pub mod tiff_io;
pub mod zip_io;

#[cfg(feature = "pdf")]
pub(crate) mod pdf;
#[cfg(all(feature = "pdf", any(not(feature = "unstable_asset_io"), test)))]
pub mod pdf_io;
