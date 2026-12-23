// Copyright 2024 Adobe. All rights reserved.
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

use std::{
    os::raw::{c_char, c_int, c_uchar, c_void},
    sync::Arc,
};

// C has no namespace so we prefix things with C2PA to make them unique (as namespace)
use c2pa::{
    create_signer,
    identity::{
        builder::{CredentialHolder, IdentityBuilderError},
        SignerPayload,
    },
    Builder as C2paBuilder, CallbackSigner, Context, ProgressPhase, Reader as C2paReader,
    Settings as C2paSettings, SigningAlg,
};
#[allow(unused_imports)] // Usage varies by feature flags and test/non-test builds
use cimpl::{
    box_tracked, bytes_or_return_int, bytes_or_return_null, cimpl_free, cstr_array_or_return_null,
    cstr_option, cstr_or_return_int, cstr_or_return_null, deref_mut_option_or_return_int,
    deref_mut_or_return, deref_mut_or_return_int, deref_mut_or_return_null, deref_or_return_false,
    deref_or_return_int, deref_or_return_null, distinct_or_return_int, distinct_or_return_null,
    ensure_trackable, option_to_c_string, out_bytes_or_return_int, ptr_or_return_int,
    ptr_or_return_null, to_c_bytes, to_c_string, track_string_array, untrack_or_return_int,
    untrack_or_return_null, untrack_owned_pair, Error as CimplError,
};

#[cfg(test)]
use crate::safe_slice_from_raw_parts;
use crate::{
    c2pa_stream::C2paStream,
    error::C2paError as Error,
    is_safe_buffer_size,
    macros::{ok_or_return_int, ok_or_return_null},
    signer_info::SignerInfo,
};

// Work around limitations in cbindgen.
mod cbindgen_fix {
    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paBuilder;

    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paReader;

    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paContextBuilder;

    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paContext;

    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paSettings;

    #[repr(C)]
    #[allow(dead_code)]
    pub struct C2paHttpResolver;
}

type C2paContextBuilder = Context;
type C2paContext = Arc<Context>;

/// Progress phase constants passed to C progress callbacks.
/// These mirror [`c2pa::ProgressPhase`] variants.
/// Values from `NamedPhaseFirstSlot` to `NamedPhaseLastSlot` are named phases
/// (numbered by `c2pa_context_builder_register_progress_phase`).
/// The SDK passes a phase as a 32-bit value, so build C code with 4-byte enums
/// (without `-fshort-enums`).
#[repr(C)]
pub enum C2paProgressPhase {
    Reading = 0,
    VerifyingManifest = 1,
    VerifyingSignature = 2,
    VerifyingIngredient = 3,
    VerifyingAssetHash = 4,
    AddingIngredient = 5,
    Thumbnail = 6,
    Hashing = 7,
    Signing = 8,
    Embedding = 9,
    FetchingRemoteManifest = 10,
    Writing = 11,
    FetchingOCSP = 12,
    FetchingTimestamp = 13,
    BuildingPlaceholder = 14,
    SerializingPlaceholder = 15,
    /// A built-in phase that this version of the C API has no value for.
    Unspecified = 127,
    // FOllowing slots are reserved for custom dynamic phase registration.
    NamedPhaseFirstSlot = 128,
    NamedPhaseLastSlot = 159,
}

/// Maps a named phase, which has no variant, to `Unspecified` as default (non_exhaustive enum).
impl From<ProgressPhase> for C2paProgressPhase {
    fn from(phase: ProgressPhase) -> Self {
        match phase {
            ProgressPhase::Reading => Self::Reading,
            ProgressPhase::VerifyingManifest => Self::VerifyingManifest,
            ProgressPhase::VerifyingSignature => Self::VerifyingSignature,
            ProgressPhase::VerifyingIngredient => Self::VerifyingIngredient,
            ProgressPhase::VerifyingAssetHash => Self::VerifyingAssetHash,
            ProgressPhase::AddingIngredient => Self::AddingIngredient,
            ProgressPhase::Thumbnail => Self::Thumbnail,
            ProgressPhase::Hashing => Self::Hashing,
            ProgressPhase::Signing => Self::Signing,
            ProgressPhase::Embedding => Self::Embedding,
            ProgressPhase::FetchingRemoteManifest => Self::FetchingRemoteManifest,
            ProgressPhase::Writing => Self::Writing,
            ProgressPhase::FetchingOCSP => Self::FetchingOCSP,
            ProgressPhase::FetchingTimestamp => Self::FetchingTimestamp,
            ProgressPhase::BuildingPlaceholder => Self::BuildingPlaceholder,
            ProgressPhase::SerializingPlaceholder => Self::SerializingPlaceholder,
            _ => Self::Unspecified, // fallback for #[non_exhaustive]
        }
    }
}

/// A [`C2paProgressPhase`] value as a 32-bit integer, including named phase numbers
/// from `NamedPhaseFirstSlot` to `NamedPhaseLastSlot`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C2paProgressPhaseValue(pub u32);

impl C2paProgressPhaseValue {
    fn named(slot: u8) -> Self {
        Self(C2paProgressPhase::NamedPhaseFirstSlot as u32 + u32::from(slot))
    }

    fn slot(self) -> Option<u8> {
        let first = C2paProgressPhase::NamedPhaseFirstSlot as u32;
        u8::try_from(self.0.checked_sub(first)?).ok()
    }

    /// Returns the value C receives for `phase`,
    /// or `None` for a named phase that the reporting context did not register.
    fn from_progress_phase(phase: ProgressPhase) -> Option<Self> {
        Some(match phase {
            ProgressPhase::Named(phase) => Self::named(phase.slot()?),
            phase => Self(C2paProgressPhase::from(phase) as u32),
        })
    }
}

/// List of supported signing algorithms.
#[repr(C)]
pub enum C2paSigningAlg {
    Es256,
    Es384,
    Es512,
    Ps256,
    Ps384,
    Ps512,
    Ed25519,
}

impl From<C2paSigningAlg> for SigningAlg {
    fn from(alg: C2paSigningAlg) -> Self {
        match alg {
            C2paSigningAlg::Es256 => SigningAlg::Es256,
            C2paSigningAlg::Es384 => SigningAlg::Es384,
            C2paSigningAlg::Es512 => SigningAlg::Es512,
            C2paSigningAlg::Ps256 => SigningAlg::Ps256,
            C2paSigningAlg::Ps384 => SigningAlg::Ps384,
            C2paSigningAlg::Ps512 => SigningAlg::Ps512,
            C2paSigningAlg::Ed25519 => SigningAlg::Ed25519,
        }
    }
}

/// List of possible digital source types.
#[repr(C)]
pub enum C2paDigitalSourceType {
    Empty,
    TrainedAlgorithmicData,
    DigitalCapture,
    ComputationalCapture,
    NegativeFilm,
    PositiveFilm,
    Print,
    HumanEdits,
    CompositeWithTrainedAlgorithmicMedia,
    AlgorithmicallyEnhanced,
    DigitalCreation,
    DataDrivenMedia,
    TrainedAlgorithmicMedia,
    AlgorithmicMedia,
    ScreenCapture,
    VirtualRecording,
    Composite,
    CompositeCapture,
    CompositeSynthetic,
}

impl From<C2paDigitalSourceType> for c2pa::DigitalSourceType {
    fn from(source_type: C2paDigitalSourceType) -> Self {
        match source_type {
            C2paDigitalSourceType::Empty => c2pa::DigitalSourceType::Empty,
            C2paDigitalSourceType::TrainedAlgorithmicData => {
                c2pa::DigitalSourceType::TrainedAlgorithmicData
            }
            C2paDigitalSourceType::DigitalCapture => c2pa::DigitalSourceType::DigitalCapture,
            C2paDigitalSourceType::ComputationalCapture => {
                c2pa::DigitalSourceType::ComputationalCapture
            }
            C2paDigitalSourceType::NegativeFilm => c2pa::DigitalSourceType::NegativeFilm,
            C2paDigitalSourceType::PositiveFilm => c2pa::DigitalSourceType::PositiveFilm,
            C2paDigitalSourceType::Print => c2pa::DigitalSourceType::Print,
            C2paDigitalSourceType::HumanEdits => c2pa::DigitalSourceType::HumanEdits,
            C2paDigitalSourceType::CompositeWithTrainedAlgorithmicMedia => {
                c2pa::DigitalSourceType::CompositeWithTrainedAlgorithmicMedia
            }
            C2paDigitalSourceType::AlgorithmicallyEnhanced => {
                c2pa::DigitalSourceType::AlgorithmicallyEnhanced
            }
            C2paDigitalSourceType::DigitalCreation => c2pa::DigitalSourceType::DigitalCreation,
            C2paDigitalSourceType::DataDrivenMedia => c2pa::DigitalSourceType::DataDrivenMedia,
            C2paDigitalSourceType::TrainedAlgorithmicMedia => {
                c2pa::DigitalSourceType::TrainedAlgorithmicMedia
            }
            C2paDigitalSourceType::AlgorithmicMedia => c2pa::DigitalSourceType::AlgorithmicMedia,
            C2paDigitalSourceType::ScreenCapture => c2pa::DigitalSourceType::ScreenCapture,
            C2paDigitalSourceType::VirtualRecording => c2pa::DigitalSourceType::VirtualRecording,
            C2paDigitalSourceType::Composite => c2pa::DigitalSourceType::Composite,
            C2paDigitalSourceType::CompositeCapture => c2pa::DigitalSourceType::CompositeCapture,
            C2paDigitalSourceType::CompositeSynthetic => {
                c2pa::DigitalSourceType::CompositeSynthetic
            }
        }
    }
}

/// Builder intent enumeration.
/// This specifies what kind of manifest to create.
#[repr(C)]
pub enum C2paBuilderIntent {
    /// This is a new digital creation with the specified digital source type.
    /// The Manifest must not have a parent ingredient.
    /// A `c2pa.created` action will be added if not provided.
    Create,
    /// This is an edit of a pre-existing parent asset.
    /// The Manifest must have a parent ingredient.
    /// A parent ingredient will be generated from the source stream if not otherwise provided.
    /// A `c2pa.opened` action will be tied to the parent ingredient.
    Edit,
    /// A restricted version of Edit for non-editorial changes.
    /// There must be only one ingredient, as a parent.
    /// No changes can be made to the hashed content of the parent.
    Update,
}

/// Hash binding type for embeddable signing workflows.
#[repr(C)]
pub enum C2paHashType {
    /// Placeholder + exclusions + hash + sign (JPEG, PNG, etc.).
    DataHash = 0,

    /// Placeholder + hash + sign (MP4, AVIF, HEIF/HEIC).
    BmffHash = 1,

    /// Hash + sign, no placeholder needed.
    BoxHash = 2,
}

#[repr(C)]
pub struct C2paSigner {
    pub signer: Box<dyn crate::maybe_send_sync::C2paSignerObject>,
}

/// Defines a callback to sign data.
///
/// # Parameters
/// * `context`: an opaque context value supplied to [`c2pa_signer_create`].
/// * `data`: the bytes to sign.
/// * `len`: the length of `data` in bytes.
/// * `signed_bytes`: the buffer in which to write the signature.
/// * `signed_len`: the capacity of `signed_bytes` in bytes.
///
/// # Returns
/// The number of signature bytes written, which must not exceed `signed_len`, or a negative value
/// on failure.
pub type SignerCallback = unsafe extern "C" fn(
    context: *const (),
    data: *const c_uchar,
    len: usize,
    signed_bytes: *mut c_uchar,
    signed_len: usize,
) -> isize;

/// Produces the `signature` field of a CAWG identity assertion for a
/// credential holder that is not an X.509 certificate (for example an
/// identity claims aggregation credential obtained from an aggregator).
///
/// Called by the SDK during signing, once the referenced assertions are final.
/// `data` holds the CBOR serialization of the identity assertion's
/// `signer_payload` (`len` bytes): the same bytes an X.509 holder signs.
/// The callback writes the signature bytes into `signed_bytes` (capacity
/// `signed_len`, the `reserve_size` given at creation) and returns the number
/// of bytes written, or a negative value on failure.
///
/// The callback may block (for example on a network request) and must be
/// safe to call more than once for one signing operation.
pub type CredentialHolderCallback = unsafe extern "C" fn(
    context: *const (),
    data: *const c_uchar,
    len: usize,
    signed_bytes: *mut c_uchar,
    signed_len: usize,
) -> isize;

/// HTTP request passed to the resolver callback.
///
/// All string fields are NULL-terminated UTF-8. The struct and all
/// pointed-to data remain valid for the duration of the callback.
#[repr(C)]
pub struct C2paHttpRequest {
    /// URL (e.g. `https://example.com/manifest`)
    pub url: *const c_char,
    /// HTTP method (e.g. "GET", "POST")
    pub method: *const c_char,
    /// Newline-delimited "Name: Value\n" pairs, or NULL if none
    pub headers: *const c_char,
    /// Request body bytes, or NULL if none
    pub body: *const c_uchar,
    /// Length of `body` in bytes
    pub body_len: usize,
    /// Total time limit for this request in milliseconds, or 0 if none.
    /// The callback must enforce it, including receiving the response body.
    pub timeout_ms: u64,
}

/// HTTP response filled in by the resolver callback.
///
/// The callback must set `status`, `body`, and `body_len`.
/// `body` must be allocated with `malloc()`. Rust will call `free()` on it
/// when the response body is dropped, without an intermediate body copy.
/// The callback must not access the allocation after returning. A null body
/// is treated as empty; a non-null body is freed even when `body_len` is zero.
#[repr(C)]
pub struct C2paHttpResponse {
    /// HTTP status code (e.g. 200, 404)
    pub status: i32,
    /// Response body bytes, allocated by the callback with `malloc()`.
    /// Rust takes ownership and will call `free()`.
    pub body: *mut c_uchar,
    /// Length of `body` in bytes
    pub body_len: usize,
}

/// Owns the backing storage for a [`C2paHttpRequest`].
///
/// Use [`as_ffi`](OwnedC2paHttpRequest::as_ffi) to obtain the `#[repr(C)]` view
/// whose pointers borrow from this struct.
struct OwnedC2paHttpRequest {
    url: std::ffi::CString,
    method: std::ffi::CString,
    headers: std::ffi::CString,
    body: Vec<u8>,
    timeout_ms: u64,
}

impl TryFrom<c2pa::http::http::Request<Vec<u8>>> for OwnedC2paHttpRequest {
    type Error = c2pa::http::HttpResolverError;

    fn try_from(request: c2pa::http::http::Request<Vec<u8>>) -> Result<Self, Self::Error> {
        use std::ffi::CString;

        use c2pa::http::HttpResolverError;

        let url = CString::new(request.uri().to_string())
            .map_err(|e| HttpResolverError::Other(Box::new(e)))?;
        let method = CString::new(request.method().as_str())
            .map_err(|e| HttpResolverError::Other(Box::new(e)))?;
        let headers_str: String = request
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| format!("{k}: {v}\n")))
            .collect();
        let headers =
            CString::new(headers_str).map_err(|e| HttpResolverError::Other(Box::new(e)))?;
        // Round up so a sub-millisecond remainder is not reported as 0 (no limit).
        let timeout_ms = request
            .extensions()
            .get::<c2pa::http::RequestTimeout>()
            .map_or(0, |c2pa::http::RequestTimeout(timeout)| {
                u64::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
            });
        let body = request.into_body();

        Ok(Self {
            url,
            method,
            headers,
            body,
            timeout_ms,
        })
    }
}

impl OwnedC2paHttpRequest {
    /// Returns the `#[repr(C)]` view. The returned struct borrows from `self`
    /// and must not outlive it.
    fn as_ffi(&self) -> C2paHttpRequest {
        let (body, body_len) = if self.body.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (self.body.as_ptr(), self.body.len())
        };
        C2paHttpRequest {
            url: self.url.as_ptr(),
            method: self.method.as_ptr(),
            headers: self.headers.as_ptr(),
            body,
            body_len,
            timeout_ms: self.timeout_ms,
        }
    }
}

struct MallocBody {
    ptr: *mut u8,
    len: usize,
    pos: usize,
}

impl MallocBody {
    /// Adopts the response body's allocation.
    ///
    /// # Safety
    /// The body must satisfy the ownership and allocation requirements of
    /// [`C2paHttpResponse::into_http_response`].
    unsafe fn from_raw(response: C2paHttpResponse) -> Self {
        Self {
            ptr: response.body,
            len: if response.body.is_null() {
                0
            } else {
                response.body_len
            },
            pos: 0,
        }
    }
}

impl std::io::Read for MallocBody {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let count = buf.len().min(self.len - self.pos);
        if count > 0 {
            // SAFETY: the callback transferred a malloc allocation readable for
            // len bytes. The destination cannot alias this owned allocation.
            unsafe {
                std::ptr::copy_nonoverlapping(self.ptr.add(self.pos), buf.as_mut_ptr(), count);
            }
        }
        self.pos += count;
        Ok(count)
    }
}

impl Drop for MallocBody {
    fn drop(&mut self) {
        // SAFETY: ownership came from the callback; free also accepts null.
        unsafe { libc::free(self.ptr.cast()) };
    }
}

impl C2paHttpResponse {
    /// Converts this raw response into an `http::Response`.
    ///
    /// Retains the C allocation as a reader, calling `free()` when it is dropped,
    /// including when response construction fails. A null body is treated as
    /// empty regardless of `body_len`.
    ///
    /// # Safety
    /// A non-null `body` must be a live allocation compatible with `libc::free`,
    /// containing at least `body_len` initialized, readable bytes. Ownership of
    /// the allocation must be exclusive and is transferred by this call, even
    /// if it returns an error. The previous owner must not access or free the
    /// allocation after calling this method.
    ///
    /// # Examples
    /// Adopting a raw body requires an explicit unsafe call:
    ///
    /// ```compile_fail,E0133
    /// use c2pa_c::C2paHttpResponse;
    ///
    /// fn convert(response: C2paHttpResponse) {
    ///     let _ = response.into_http_response();
    /// }
    /// ```
    ///
    /// The previous safe `TryFrom` conversion is no longer available:
    ///
    /// ```compile_fail,E0277
    /// use c2pa_c::C2paHttpResponse;
    ///
    /// fn convert(response: C2paHttpResponse) {
    ///     let _: c2pa::http::http::Response<Box<dyn std::io::Read>> =
    ///         response.try_into().unwrap();
    /// }
    /// ```
    pub unsafe fn into_http_response(
        self,
    ) -> Result<c2pa::http::http::Response<Box<dyn std::io::Read>>, c2pa::http::HttpResolverError>
    {
        let status = self.status;
        // SAFETY: the caller upholds this method's body ownership requirements.
        let body = unsafe { MallocBody::from_raw(self) };
        c2pa::http::http::Response::builder()
            .status(status as u16)
            .body(Box::new(body) as Box<dyn std::io::Read>)
            .map_err(c2pa::http::HttpResolverError::Http)
    }
}

/// Callback type for custom HTTP request resolution.
///
/// Called synchronously by Rust when an HTTP request is needed
/// (remote manifest fetch, OCSP, timestamp, etc.). The SDK cannot interrupt
/// the callback, so it must enforce `request->timeout_ms` when non-zero.
///
/// Returns 0 on success, non-zero on error. On error, call
/// `c2pa_error_set_last()` before returning.
pub type C2paHttpResolverCallback = unsafe extern "C" fn(
    context: *mut c_void,
    request: *const C2paHttpRequest,
    response: *mut C2paHttpResponse,
) -> c_int;

/// Opaque handle for a C-callback-based HTTP resolver.
/// Created by `c2pa_http_resolver_create()`. Either consumed by
/// `c2pa_context_builder_set_http_resolver()` or freed via `c2pa_free()`.
pub struct C2paHttpResolver {
    context: *const c_void,
    callback: C2paHttpResolverCallback,
}

// Safety: the caller guarantees that `context` is safe to use from any thread.
// On wasm32, MaybeSend/MaybeSync are blanket-implemented so these are not needed,
// but they are harmless and keep the code uniform.
unsafe impl Send for C2paHttpResolver {}
unsafe impl Sync for C2paHttpResolver {}

impl c2pa::http::SyncHttpResolver for C2paHttpResolver {
    fn http_resolve(
        &self,
        request: c2pa::http::http::Request<Vec<u8>>,
    ) -> Result<c2pa::http::http::Response<Box<dyn std::io::Read>>, c2pa::http::HttpResolverError>
    {
        use c2pa::http::HttpResolverError;

        let owned = OwnedC2paHttpRequest::try_from(request)?;
        let c_request = owned.as_ffi();

        let mut c_response = C2paHttpResponse {
            status: 0,
            body: std::ptr::null_mut(),
            body_len: 0,
        };

        let rc =
            unsafe { (self.callback)(self.context as *mut c_void, &c_request, &mut c_response) };

        if rc != 0 {
            // Free any body the callback may have allocated before the error.
            if !c_response.body.is_null() {
                unsafe { libc::free(c_response.body as *mut c_void) };
            }
            let msg = CimplError::last_message()
                .unwrap_or_else(|| "HTTP callback returned error".to_string());
            return Err(HttpResolverError::Other(msg.into()));
        }

        // SAFETY: a successful callback transfers its malloc-owned body to Rust.
        unsafe { c_response.into_http_response() }
    }
}

// // Internal routine to return a rust String reference to C as *mut c_char.
// // The returned value MUST be released by calling release_string
// // and it is no longer valid after that call.
// unsafe fn to_c_string(s: String) -> *mut c_char {
//     match CString::new(s) {
//         Ok(c_str) => c_str.into_raw(),
//         Err(_) => std::ptr::null_mut(),
//     }
// }

/// Returns a version string for logging, or NULL if the string can't be tracked.
///
/// # Safety
/// The returned value must be released by calling c2pa_free,
/// and it is no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_version() -> *mut c_char {
    let version = format!(
        "{}/{} {}/{}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        c2pa::NAME,
        c2pa::VERSION
    );
    to_c_string(version)
}

/// Returns the last error message.
///
/// # Returns
/// A newly allocated C string, or NULL when no message could be allocated.
///
/// # Safety
/// The returned value must be released by calling c2pa_free,
/// and it is no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_error() -> *mut c_char {
    to_c_string(Error::last_message())
}

/// Sets the last error message.
/// This is used by callbacks so they can set a return error message.
/// THe error should be in the form of "ErrorType: ErrorMessage".
/// If ErrorType is missing or invalid, it will be set to "Other".
/// and the message will include the original error string.
/// Can return -1 if the error string is NULL.
///
/// # Safety
/// Reads from NULL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn c2pa_error_set_last(error_str: *const c_char) -> c_int {
    let error_str = cstr_or_return_int!(error_str);
    CimplError::from(Error::from(error_str)).set_last();
    0
}

/// Creates a new C2PA settings object with default values.
///
/// # Safety
///
/// The returned pointer must be freed with `c2pa_free()`.
///
/// # Returns
///
/// A pointer to a newly allocated C2paSettings object, or NULL on allocation failure.
#[no_mangle]
pub unsafe extern "C" fn c2pa_settings_new() -> *mut C2paSettings {
    box_tracked!(C2paSettings::new())
}

/// Updates settings from a JSON or TOML string.
///
/// # Safety
///
/// * `settings` must be a valid pointer to a C2paSettings object previously
///   created by `c2pa_settings_new()` and not yet freed.
/// * `settings_str` must be a valid pointer to a null-terminated UTF-8 string.
/// * `format` must be a valid pointer to a null-terminated string containing
///   either "json" or "toml".
/// * The pointers must remain valid for the duration of this call.
/// * This function is not thread-safe - do not call concurrently on the same `settings`.
///
/// # Returns
///
/// 0 on success, negative value on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_settings_update_from_string(
    settings: *mut C2paSettings,
    settings_str: *const c_char,
    format: *const c_char,
) -> c_int {
    let mut settings = deref_mut_or_return_int!(settings, C2paSettings);
    let settings_str = cstr_or_return_int!(settings_str);
    let format = cstr_or_return_int!(format);
    let result = settings.update_from_str(&settings_str, &format);
    ok_or_return_int!(result);
    0
}

/// Sets a specific configuration value in the settings using dot notation.
///
/// # Safety
///
/// * `settings` must be a valid pointer to a C2paSettings object previously
///   created by `c2pa_settings_new()` and not yet freed.
/// * `path` must be a valid pointer to a null-terminated UTF-8 string containing
///   a dot-separated path (e.g., "verify.verify_after_sign").
/// * `value` must be a valid pointer to a null-terminated UTF-8 string containing
///   a JSON value (e.g., "true", "\"ps256\"", "42").
/// * The pointers must remain valid for the duration of this call.
/// * This function is not thread-safe - do not call concurrently on the same `settings`.
///
/// # Returns
///
/// 0 on success, negative value on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_settings_set_value(
    settings: *mut C2paSettings,
    path: *const c_char,
    value: *const c_char,
) -> c_int {
    let mut settings = deref_mut_or_return_int!(settings, C2paSettings);
    let path = cstr_or_return_int!(path);
    let value_str = cstr_or_return_int!(value);

    // Parse JSON value to determine type
    let parsed_value: serde_json::Value = ok_or_return_int!(serde_json::from_str(&value_str)
        .map_err(|e| c2pa::Error::BadParam(format!("Invalid JSON value: {e}"))));

    // Convert to appropriate type and set value
    let result = match parsed_value {
        serde_json::Value::Bool(b) => settings.set_value(&path, b),
        serde_json::Value::Number(n) if n.is_i64() => n
            .as_i64()
            .ok_or_else(|| c2pa::Error::BadParam("Invalid number format".to_string()))
            .and_then(|value| settings.set_value(&path, value)),
        serde_json::Value::Number(n) if n.is_f64() => n
            .as_f64()
            .ok_or_else(|| c2pa::Error::BadParam("Invalid number format".to_string()))
            .and_then(|value| settings.set_value(&path, value)),
        serde_json::Value::Number(_) => {
            Err(c2pa::Error::BadParam("Invalid number format".to_string()))
        }
        serde_json::Value::String(s) => settings.set_value(&path, s),
        serde_json::Value::Array(arr) => {
            // Convert array to Vec<serde_json::Value> and try to extract strings
            let strings: Result<Vec<String>, _> = arr
                .into_iter()
                .map(|v| {
                    v.as_str().map(String::from).ok_or_else(|| {
                        c2pa::Error::BadParam("Array values must be strings".to_string())
                    })
                })
                .collect();
            strings.and_then(|vec| settings.set_value(&path, vec))
        }
        serde_json::Value::Null => Err(c2pa::Error::BadParam("Cannot set null values".to_string())),
        serde_json::Value::Object(_) => Err(c2pa::Error::BadParam(
            "Cannot set object values directly, use update_from_string instead".to_string(),
        )),
    };

    ok_or_return_int!(result);
    0
}

/// Creates a new context builder with default settings.
///
/// Use this to construct a context with custom configuration. After setting up
/// the builder, call `c2pa_context_builder_build()` to create an immutable context.
///
/// # Safety
///
/// The returned pointer must be freed by calling
/// `c2pa_free()` or converted to a context with `c2pa_context_builder_build()`.
///
/// # Returns
///
/// A pointer to a newly allocated C2paContextBuilder object, or NULL on allocation failure.
///
/// # Example
///
/// ```c
/// // Create and configure a builder
/// C2paContextBuilder* builder = c2pa_context_builder_new();
/// C2paSettings* settings = c2pa_settings_new();
/// c2pa_settings_set_value(settings, "verify.verify_after_sign", "true");
/// c2pa_context_builder_set_settings(builder, settings);
/// c2pa_free(settings);
///
/// // Build immutable context
/// C2paContext* ctx = c2pa_context_builder_build(builder);
/// // builder is now invalid, ctx can be shared
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_new() -> *mut C2paContextBuilder {
    box_tracked!(Context::new())
}

/// Updates the builder with settings.
///
/// This configures the builder with the provided settings. The settings are cloned
/// internally, so the caller retains ownership. If this call fails, the builder
/// remains in its previous valid state.
///
/// # Safety
///
/// * `builder` must be a valid pointer to a C2paContextBuilder object previously
///   created by `c2pa_context_builder_new()` and not yet built.
/// * `settings` must be a valid pointer to a C2paSettings object.
/// * The pointers must remain valid for the duration of this call.
/// * This function is not thread-safe - do not call concurrently on the same `builder`.
///
/// # Returns
///
/// 0 on success, negative value on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_set_settings(
    builder: *mut C2paContextBuilder,
    settings: *mut C2paSettings,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder, C2paContextBuilder);
    let settings = deref_or_return_int!(settings, C2paSettings);
    let result = builder.set_settings(&*settings);
    ok_or_return_int!(result);
    0
}

/// Set a Signer into the Builder's context.
/// (The context will own the Signer from that point on).
/// The signer will be available via `context.signer()` after
/// building the context. If a signer is also configured in settings,
/// the programmatic signer takes priority regardless of call order.
///
/// Works with any C2paSigner pointer, whether created by
/// `c2pa_signer_from_info` or `c2pa_signer_create`.
///
/// # Safety
///
/// * `builder` must be a valid C2paContextBuilder pointer (not yet built).
/// * `signer_ptr` must be a valid C2paSigner pointer. It is consumed by this
///   call and must not be used or freed afterward.
///
/// # Returns
///
/// 0 on success, negative value on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_set_signer(
    builder: *mut C2paContextBuilder,
    signer_ptr: *mut C2paSigner,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder, C2paContextBuilder);
    // Untrack the signer before taking ownership.
    // This prevents double-free if C code later calls c2pa_free().
    let c2pa_signer = untrack_or_return_int!(signer_ptr, C2paSigner);
    let result = builder.set_signer(c2pa_signer.signer);
    ok_or_return_int!(result);
    0
}

/// C-callable progress callback function type.
///
/// # Parameters
/// * `context` – the opaque `user_data` pointer passed to
///   `c2pa_context_builder_set_progress_callback`.
/// * `phase`   – a [`C2paProgressPhase`] value identifying the current operation.
///   Callers should derive any user-visible text from this value in the appropriate language.
///   For a named phase, `phase` is the number `c2pa_context_builder_register_progress_phase`
///   returned for its key. The SDK skips the callback for an unregistered key, so only
///   `c2pa_context_cancel` can cancel at that checkpoint.
/// * `step`    – non-decreasing counter within the current phase, starting at `1`.
///   Resets to `1` at the start of each new phase.  A named phase can resume after
///   other phases report, and a new run of it restarts at `1`.  Use as a liveness heartbeat:
///   a rising `step` means the SDK is making forward progress.  The unit is
///   phase-specific and should otherwise be treated as opaque.
/// * `total`   – `0` = indeterminate (show a spinner, use `step` as liveness signal);
///   `1` = single-shot phase (the callback itself is the notification);
///   `> 1` = determinate (`step / total` gives a completion fraction for a progress bar).
///
/// # Return value
/// Return non-zero to continue the operation, zero to cancel.
pub type ProgressCCallback = Option<
    unsafe extern "C" fn(
        context: *const c_void,
        phase: C2paProgressPhaseValue,
        step: u32,
        total: u32,
    ) -> c_int,
>;

/// Attaches a C progress callback to a context builder.
///
/// The `callback` is invoked at key checkpoints during signing and reading
/// operations.  Returning `0` from the callback requests cancellation; the SDK
/// will return an error at the next safe stopping point.
///
/// # Parameters
/// * `builder`  – a valid `C2paContextBuilder` pointer.
/// * `user_data` – opaque `void*` captured by the closure and passed as the first argument
///   of every `callback` invocation.  Pass `NULL` if the callback does not need user data.
/// * `callback` – C function pointer matching [`ProgressCCallback`].
///
/// # Returns
/// `0` on success, non-zero on error (check `c2pa_error()`).
///
/// # Safety
/// * `builder` must be valid and not yet built.
/// * `user_data` must remain valid for the entire lifetime of the built context.
/// * `callback` and `user_data` must be thread-safe.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_set_progress_callback(
    builder: *mut C2paContextBuilder,
    user_data: *const c_void,
    callback: ProgressCCallback,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder, C2paContextBuilder);
    let Some(callback) = callback else {
        CimplError::null_parameter("callback").set_last();
        return -1;
    };
    let ud = user_data as usize;
    let c_callback = move |phase: ProgressPhase, step: u32, total: u32| {
        C2paProgressPhaseValue::from_progress_phase(phase).is_none_or(|c_phase| {
            // SAFETY: `callback` is not NULL, and the caller keeps `user_data` valid (see Safety).
            let result = unsafe { (callback)(ud as *const c_void, c_phase, step, total) };
            result != 0
        })
    };
    builder.set_progress_callback(c_callback);
    0
}

/// Creates a new HTTP resolver backed by a C callback.
///
/// The `context` pointer is passed unmodified to every callback invocation and
/// must remain valid for the lifetime of the resolver and any context built from it.
///
/// # Safety
///
/// * `callback` must be a valid function pointer that remains valid for the
///   lifetime of the resolver.
/// * `context` must remain valid for the lifetime of the resolver and any
///   context that uses it.
/// * `context` must be safe to use from any thread (i.e. the caller upholds
///   `Send + Sync` semantics for the pointed-to data).
///
/// # Returns
///
/// A new `C2paHttpResolver*`, or NULL on error. Must be freed with `c2pa_free()`
/// OR consumed by `c2pa_context_builder_set_http_resolver()`.
#[no_mangle]
pub unsafe extern "C" fn c2pa_http_resolver_create(
    context: *const c_void,
    callback: C2paHttpResolverCallback,
) -> *mut C2paHttpResolver {
    box_tracked!(C2paHttpResolver { context, callback })
}

/// Sets a custom HTTP resolver on the context builder.
///
/// The builder takes ownership of the resolver; the caller must NOT free it afterward.
///
/// # Safety
///
/// * `builder` must be a valid C2paContextBuilder pointer (not yet built).
/// * `resolver_ptr` is consumed and must not be used or freed afterward.
///
/// # Returns
///
/// 0 on success, -1 on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_set_http_resolver(
    builder: *mut C2paContextBuilder,
    resolver_ptr: *mut C2paHttpResolver,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder, C2paContextBuilder);
    let c2pa_resolver = untrack_or_return_int!(resolver_ptr, C2paHttpResolver);
    let result = builder.set_resolver(c2pa_resolver);
    ok_or_return_int!(result);
    0
}

/// Builds an immutable, shareable context from the builder.
///
/// The builder is consumed by this operation and becomes invalid.
/// The returned context is immutable and can be shared between multiple
/// Reader and Builder instances.
///
/// # Safety
///
/// * `builder` must be a valid pointer to a C2paContextBuilder.
/// * After calling this function, the builder pointer is INVALID and must not be used again.
/// * The returned context must be freed with `c2pa_free()`.
///
/// # Returns
///
/// A pointer to an immutable C2paContext that can be shared, or NULL on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_build(
    builder: *mut C2paContextBuilder,
) -> *mut C2paContext {
    let context = untrack_or_return_null!(builder, C2paContextBuilder);
    box_tracked!(context.into_shared())
}

/// Creates a new immutable context with default settings.
///
/// This is a convenience function equivalent to:
/// ```c
/// builder = c2pa_context_builder_new();
/// ctx = c2pa_context_builder_build(builder);
/// ```
///
/// Use `c2pa_context_builder_new()` if you need to configure the context
/// before building it.
///
/// # Safety
///
/// The returned pointer must be freed with `c2pa_free()`.
///
/// # Returns
///
/// A pointer to a newly allocated immutable C2paContext object, or NULL on allocation failure.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_new() -> *mut C2paContext {
    box_tracked!(Context::new().into_shared())
}

/// Requests cancellation of any in-progress operation on this context.
///
/// Thread-safe — may be called from any thread that holds a valid `C2paContext`
/// pointer. The SDK will return an `OperationCancelled` error at the next safe
/// checkpoint inside the running operation.
///
/// # Parameters
/// * `ctx` – a valid, non-null `C2paContext` pointer obtained from
///   `c2pa_context_builder_build()` or `c2pa_context_new()`.
///
/// # Returns
/// `0` on success, non-zero if `ctx` is null or invalid.
///
/// # Safety
/// `ctx` must be a valid pointer and must not be freed concurrently with this call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_cancel(ctx: *mut C2paContext) -> c_int {
    let ctx = deref_or_return_int!(ctx, C2paContext);
    ctx.cancel();
    0
}

/// Registers `key` as a named phase on a context builder,
/// so the progress callback of the built context receives that phase.
///
/// Numbers follow registration order, from `NamedPhaseFirstSlot`.
/// Registering a key again returns its number.
///
/// # Parameters
/// * `builder` – a valid `C2paContextBuilder` pointer.
/// * `key` – the unique key of the phase. The builder stores a copy, with invalid UTF-8
///   replaced by U+FFFD before the checks.
///
/// # Returns
/// The phase number, or `-1` on error (see `c2pa_error`). Errors: `key` is NULL, empty or
/// longer than 255 bytes, or `key` is new and the builder has 32 registered keys.
/// A failed call leaves the builder unchanged.
///
/// # Safety
/// * `builder` must be valid and not yet built.
/// * `key` must be a valid NUL-terminated string.
/// * This function is not thread-safe. Do not call it concurrently on the same builder.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_builder_register_progress_phase(
    builder: *mut C2paContextBuilder,
    key: *const c_char,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder, C2paContextBuilder);
    let key = cstr_or_return_int!(key);
    let slot = ok_or_return_int!(builder.register_progress_phase(&key));
    C2paProgressPhaseValue::named(slot).0 as c_int
}

/// Reports a progress checkpoint to the context's progress callback,
/// then checks for cancellation.
///
/// # Parameters
/// * `ctx` – a valid `C2paContext` pointer.
/// * `phase` – a phase number `c2pa_context_builder_register_progress_phase` returned for the
///   builder of `ctx`.
/// * `step` – at least `1`, and at most `total` when `total` is not `0`.
/// * `total` – `0` when the step count is not known, otherwise the number of steps.
///
/// # Returns
/// `0` to continue, or `-1` on error (see `c2pa_error`). Errors include a cancelled operation,
/// a `phase` not registered on the builder of `ctx`, and a bad `step`. A bad `step` is `0`,
/// or greater than a non-zero `total`. For a bad `phase` or `step`, the progress callback
/// does not run.
///
/// The progress callback runs on the calling thread. SDK operations on other threads
/// can call it at the same time.
///
/// If the progress callback calls this function, the callback runs again inside itself.
/// A callback that does this on every call recurses until the stack overflows.
///
/// # Safety
/// `ctx` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn c2pa_context_check_progress(
    ctx: *mut C2paContext,
    phase: u32,
    step: u32,
    total: u32,
) -> c_int {
    let ctx = deref_or_return_int!(ctx, C2paContext);
    let phase = ok_or_return_int!(C2paProgressPhaseValue(phase)
        .slot()
        .and_then(|slot| ctx.progress_phase_by_slot(slot))
        .ok_or_else(|| c2pa::Error::BadParam(
            "progress phase is not registered on this context".into()
        )));
    ok_or_return_int!(ctx.report_progress(&phase, step, total));
    0
}
#[repr(C)]
/// Defines the configuration for a Signer.
///
/// The signer is created from the sign_cert and private_key fields.
/// an optional url to an RFC 3161 compliant time server will ensure the signature is timestamped.
pub struct C2paSignerInfo {
    /// The signing algorithm.
    pub alg: *const c_char,
    /// The public certificate chain in PEM format.
    pub sign_cert: *const c_char,
    /// The private key in PEM format.
    pub private_key: *const c_char,
    /// The timestamp authority URL or NULL.
    pub ta_url: *const c_char,
}

/// Frees any pointer allocated by this library.
///
/// This is the recommended free function for every pointer allocated by this library.
///
/// ## Why use c2pa_free?
///
/// - **Simpler API**: One function to remember instead of multiple type-specific functions
/// - **Less error-prone**: No need to match the correct free function to each type
/// - **Consistent**: Works uniformly across all pointer types
/// - **Returns error codes**: Returns 0 on success, -1 on error for better error handling
///
/// ## Supported Types
///
/// This function works for all C2PA objects including:
/// - C2paContext
/// - C2paSettings
/// - C2paBuilder
/// - C2paReader
/// - C2paSigner
/// - strings (c_char*)
/// - byte arrays (c_uchar*)
/// - manifest bytes
/// - signatures
/// - and any other objects created by this library
///
/// # Safety
///
/// * The pointer must have been allocated by this library (e.g., from `c2pa_context_new()`,
///   `c2pa_settings_new()`, `c2pa_builder_from_context()`, etc.).
/// * The pointer must not have been modified in C.
/// * The pointer can only be freed once and is invalid after this call.
///
/// # Returns
///
/// 0 on success, -1 on error (e.g., if the pointer was not allocated by this library).
///
/// # Example (C)
///
/// ```c
/// // Create a reader and retrieve its JSON representation.
/// C2paReader* reader = c2pa_reader_new();
/// char* json = c2pa_reader_json(reader);
///
/// // Free both pointers with the same function.
/// c2pa_free(json);
/// c2pa_free(reader);
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_free(ptr: *const c_void) -> c_int {
    cimpl_free!(ptr as *mut c_void)
}

/// Frees an array of char* pointers created by Rust, and all of their contents.
///
/// # Parameters
/// * ptr: pointer to the array of char* pointers.
/// * count: kept for ABI compatibility. The array is now registry-tracked.
///
/// # Safety
/// * The ptr passed into this function must point to memory that was allocated
///   by our library. Any other pointer, or a second free of the same array,
///   is rejected by the pointer registry.
/// * The array and its strings must not have been modified in C.
/// * The array and its contents are invalid after this call.
///
/// [`c2pa_free`] also accepts the array pointer and behaves identically.
#[no_mangle]
pub unsafe extern "C" fn c2pa_free_string_array(ptr: *const *const c_char, count: usize) {
    let _ = count;
    // Free strings, then the array.
    cimpl_free(ptr as *mut c_void);
}

/// Creates a new C2paReader from a default context.
///
/// # Safety
///
/// This function is safe to call with no preconditions.
///
/// # Returns
/// A pointer to a newly allocated C2paReader, or NULL on error.
/// The returned pointer must be freed with `c2pa_free()`.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_new() -> *mut C2paReader {
    box_tracked!(C2paReader::from_context(Context::default()))
}

/// Creates a new C2paReader from a shared context.
///
/// The context can be reused to create multiple readers and builders.
///
/// # Safety
///
/// * `context` must be a valid pointer to a C2paContext object.
/// * The context pointer remains valid after this call and can be reused.
///
/// # Returns
///
/// A pointer to a newly allocated C2paReader, or NULL on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_from_context(context: *mut C2paContext) -> *mut C2paReader {
    let context = deref_or_return_null!(context, C2paContext);
    box_tracked!(C2paReader::from_shared_context(&context))
}

/// Configures an existing reader with a stream.
///
/// This method consumes the original reader and returns a new configured reader.
/// The original reader pointer becomes invalid after this call.
///
/// # Safety
///
/// * `reader` must be a valid pointer to a C2paReader.
/// * `format` must be a valid null-terminated string with the MIME type.
/// * `stream` must be a valid pointer to a C2paStream.
/// * After calling this function, the `reader` pointer is INVALID.
///
/// # Returns
///
/// A pointer to a newly configured C2paReader, or NULL on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_with_stream(
    reader: *mut C2paReader,
    format: *const c_char,
    stream: *mut C2paStream,
) -> *mut C2paReader {
    // Take ownership of `reader` first: every early return below now drops it via
    // Rust's ordinary scope-exit `Drop`, so a validation failure here invalidates
    // `reader` exactly like a failure in `with_stream` itself would -- the caller
    // never needs to free the passed-in reader themselves, success or failure.
    let reader = untrack_or_return_null!(reader, C2paReader);

    let format = cstr_or_return_null!(format);
    let mut stream = deref_mut_or_return_null!(stream, C2paStream);

    let reader = ok_or_return_null!(reader.with_stream(&format, &mut *stream));
    box_tracked!(reader)
}

/// Configures an existing passed in Reader with manifest data and a stream.
/// This covers the case when a Reader needs to be able to re-read signed
/// manifest bytes. This method consumes the original Reader and returns a
/// new configured Reader. The original Reader pointer becomes invalid after
/// this call and should not be reused.
///
/// # Safety
///
/// * `reader` must be a valid pointer to a configured C2paReader
///   (usually with a Context).
/// * `format` must be a valid null-terminated string with the MIME type.
/// * `stream` must be a valid pointer to a C2paStream.
/// * `manifest_data` must be a valid pointer to manifest bytes.
/// * `manifest_size` must be the length of the manifest_data buffer.
/// * After calling this function, the `reader` pointer becomes invalid.
///
/// # Returns
///
/// A pointer to a newly configured C2paReader, or NULL on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_with_manifest_data_and_stream(
    reader: *mut C2paReader,
    format: *const c_char,
    stream: *mut C2paStream,
    manifest_data: *const c_uchar,
    manifest_size: usize,
) -> *mut C2paReader {
    // Take ownership of `reader` first so every early return below (ours or
    // `with_manifest_data_and_stream`'s) drops it uniformly via scope-exit `Drop`.
    let reader = untrack_or_return_null!(reader, C2paReader);

    let format = cstr_or_return_null!(format);
    let mut stream = deref_mut_or_return_null!(stream, C2paStream);
    let manifest_bytes = bytes_or_return_null!(manifest_data, manifest_size, "manifest_data");

    let reader = ok_or_return_null!(reader.with_manifest_data_and_stream(
        manifest_bytes,
        &format,
        &mut *stream
    ));
    box_tracked!(reader)
}

/// Configures an existing reader with a fragment stream.
///
/// This is used for fragmented BMFF media formats where manifests are stored
/// in separate fragments. This method consumes the original reader and returns
/// a new configured reader. The original reader pointer becomes invalid after this call.
///
/// # Safety
///
/// * `reader` must be a valid pointer to a C2paReader.
/// * `format` must be a valid null-terminated string with the MIME type.
/// * `stream` must be a valid pointer to a C2paStream (the main asset stream).
/// * `fragment` must be a valid pointer to a C2paStream (the fragment stream).
/// * `stream` and `fragment` must be distinct handles.
/// * After calling this function, the `reader` pointer is INVALID.
///
/// # Returns
///
/// A pointer to a newly configured C2paReader, or NULL on error.
///
/// # Example
///
/// ```c
/// C2paReader* reader = c2pa_reader_from_context(ctx);
/// C2paReader* new_reader = c2pa_reader_with_fragment(reader, "video/mp4", main_stream, fragment_stream);
/// // reader is now invalid, use new_reader
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_with_fragment(
    reader: *mut C2paReader,
    format: *const c_char,
    stream: *mut C2paStream,
    fragment: *mut C2paStream,
) -> *mut C2paReader {
    // Take ownership of `reader` first so every early return below (ours or
    // `with_fragment`'s) drops it uniformly via scope-exit `Drop`.
    let reader = untrack_or_return_null!(reader, C2paReader);

    distinct_or_return_null!(stream, fragment);
    let format = cstr_or_return_null!(format);
    let mut stream = deref_mut_or_return_null!(stream, C2paStream);
    let mut fragment = deref_mut_or_return_null!(fragment, C2paStream);

    let reader = ok_or_return_null!(reader.with_fragment(&format, &mut *stream, &mut *fragment));
    box_tracked!(reader)
}

/// Returns a JSON string generated from a C2paReader.
///
/// # Safety
/// The returned value MUST be released by calling c2pa_free
/// and it is no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_json(reader_ptr: *mut C2paReader) -> *mut c_char {
    let c2pa_reader = deref_or_return_null!(reader_ptr, C2paReader);
    to_c_string(c2pa_reader.json())
}

/// Returns a detailed JSON string generated from a C2paReader.
///
/// # Safety
/// The returned value MUST be released by calling c2pa_free
/// and it is no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_detailed_json(reader_ptr: *mut C2paReader) -> *mut c_char {
    let c2pa_reader = deref_or_return_null!(reader_ptr, C2paReader);
    to_c_string(c2pa_reader.detailed_json())
}

/// Returns a crJSON string generated from a C2paReader.
///
/// Returns NULL on failure, including crJSON export errors. Call c2pa_error
/// for the error message.
///
/// # Safety
/// The returned value MUST be released by calling c2pa_free
/// and it is no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_crjson(reader_ptr: *mut C2paReader) -> *mut c_char {
    let c2pa_reader = deref_or_return_null!(reader_ptr, C2paReader);
    let crjson = ok_or_return_null!(c2pa_reader.crjson_checked());
    to_c_string(crjson)
}

/// Returns the remote url of the manifest if it was obtained remotely.
///
/// # Parameters
/// * reader_ptr: pointer to a C2paReader.
///
/// # Safety
/// reader_ptr must be a valid pointer to a C2paReader.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_remote_url(reader_ptr: *mut C2paReader) -> *const c_char {
    let c2pa_reader = deref_or_return_null!(reader_ptr, C2paReader);

    option_to_c_string!(c2pa_reader.remote_url())
}

/// Returns if the reader was created from an embedded manifest.
///
/// # Parameters
/// * reader_ptr: pointer to a C2paReader.
///
/// # Safety
/// reader_ptr must be a valid pointer to a C2paReader.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_is_embedded(reader_ptr: *mut C2paReader) -> bool {
    let c2pa_reader = deref_or_return_false!(reader_ptr, C2paReader);

    c2pa_reader.is_embedded()
}

/// Writes a C2paReader resource to a stream given a URI.
///
/// The resource uri should match an identifier in the the manifest store.
///
/// # Parameters
/// * reader_ptr: pointer to a Reader.
/// * uri: pointer to a C string with the URI to identify the resource.
/// * stream: pointer to a writable C2paStream.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns size of stream written.
///
/// # Safety
/// Reads from NULL-terminated C strings.
///
/// # Example
/// ```c
/// auto result = c2pa_reader_resource_to_stream(store, "uri", stream);
/// if (result < 0) {
///     auto error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_resource_to_stream(
    reader_ptr: *mut C2paReader,
    uri: *const c_char,
    stream: *mut C2paStream,
) -> i64 {
    let uri = cstr_or_return_int!(uri);
    let reader = deref_or_return_int!(reader_ptr, C2paReader);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    let result = reader.resource_to_stream(&uri, &mut (*stream));
    let len = ok_or_return_int!(result);
    len as i64
}

/// Returns an array of char* pointers to c2pa::Reader's supported mime types.
/// The caller is responsible for freeing the array.
///
/// # Parameters
/// * count: pointer to a usize to return the number of mime types.
///
/// # Safety
/// The returned value MUST be released by calling [c2pa_free_string_array].
/// The array and its contents are no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_reader_supported_mime_types(
    count: *mut usize,
) -> *const *const c_char {
    c2pa_mime_types_to_c_array(C2paReader::supported_mime_types(), count)
}

/// Creates a C2paBuilder from a shared Context.
///
/// The context can be reused to create multiple builders and readers.
/// The builder will inherit the context's settings, signers, and resolvers.
///
/// # Safety
///
/// * `context` must be a valid pointer to a C2paContext object.
/// * The context pointer remains valid after this call and can be reused.
///
/// # Returns
///
/// A pointer to a newly allocated C2paBuilder, or NULL on error.
///
/// # Example
///
/// ```c
/// C2paContext* ctx = c2pa_context_new();
/// C2paBuilder* builder = c2pa_builder_from_context(ctx);
/// // context can still be used
/// C2paReader* reader = c2pa_reader_from_context(ctx);
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_from_context(context: *mut C2paContext) -> *mut C2paBuilder {
    let context = deref_or_return_null!(context, C2paContext);
    box_tracked!(C2paBuilder::from_shared_context(&context))
}

/// Returns an array of char* pointers to the supported mime types.
/// The caller is responsible for freeing the array.
///
/// # Parameters
/// * count: pointer to a usize to return the number of mime types.
///
/// # Safety
/// The returned value MUST be released by calling [c2pa_free_string_array].
/// The array and its contents are no longer valid after that call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_supported_mime_types(
    count: *mut usize,
) -> *const *const c_char {
    c2pa_mime_types_to_c_array(C2paBuilder::supported_mime_types(), count)
}

/// Updates the builder with a new manifest definition.
///
/// This consumes the original builder and returns a new configured builder.
/// The original builder pointer becomes invalid after this call.
///
/// # Safety
///
/// * `builder` must be a valid pointer to a C2paBuilder.
/// * `manifest_json` must be a valid null-terminated JSON string.
/// * After calling this function, the `builder` pointer is INVALID.
///
/// # Returns
///
/// A pointer to a newly configured C2paBuilder, or NULL on error.
///
/// # Example
///
/// ```c
/// C2paBuilder* builder = c2pa_builder_from_context(ctx);
/// const char* json = "{\"title\": \"Updated Title\"}";
/// C2paBuilder* new_builder = c2pa_builder_with_definition(builder, json);
/// // builder is now invalid, use new_builder
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_with_definition(
    builder: *mut C2paBuilder,
    manifest_json: *const c_char,
) -> *mut C2paBuilder {
    // Take ownership of `builder` first so every early return below (ours or
    // `with_definition`'s) drops it uniformly via scope-exit `Drop`.
    let builder = untrack_or_return_null!(builder, C2paBuilder);

    let manifest_json = cstr_or_return_null!(manifest_json);

    let builder = ok_or_return_null!(builder.with_definition(manifest_json));
    box_tracked!(builder)
}

/// Configures an existing builder with an archive stream.
///
/// This consumes the original builder and returns a new configured builder.
/// The original builder pointer becomes invalid after this call.
///
/// # Safety
///
/// * `builder` must be a valid pointer to a C2paBuilder.
/// * `stream` must be a valid pointer to a C2paStream.
/// * After calling this function, the `builder` pointer is INVALID.
///
/// # Returns
///
/// A pointer to a newly configured C2paBuilder, or NULL on error.
///
/// # Example
///
/// ```c
/// C2paBuilder* builder = c2pa_builder_from_context(ctx);
/// C2paBuilder* new_builder = c2pa_builder_with_archive(builder, archive_stream);
/// // builder is now invalid, use new_builder
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_with_archive(
    builder: *mut C2paBuilder,
    stream: *mut C2paStream,
) -> *mut C2paBuilder {
    // Take ownership of `builder` first so every early return below (ours or
    // `with_archive`'s) drops it uniformly via scope-exit `Drop`.
    let builder = untrack_or_return_null!(builder, C2paBuilder);

    let mut stream = deref_mut_or_return_null!(stream, C2paStream);

    let builder = ok_or_return_null!(builder.with_archive(&mut *stream));
    box_tracked!(builder)
}

/// Sets the builder intent on the Builder.
///
/// An intent lets the API know what kind of manifest to create.
/// Intents are `Create`, `Edit`, or `Update`.
///
/// Create requires a `DigitalSourceType`. It is used for assets without a parent ingredient.
/// Edit requires a parent ingredient and is used for most assets that are being edited.
/// Update is a special case with many restrictions but is more compact than Edit.
///
/// For the `Create` intent, a valid `digital_source_type` must be provided.
/// For `Edit` and `Update` intents, `digital_source_type` will be ignored (any value is allowed).
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * intent: the builder intent (Create, Edit, or Update).
/// * digital_source_type: the digital source type (required for Create intent).
///
/// # Errors
/// Returns -1 if there were errors (null pointer for builder_ptr), otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// builder_ptr must be a valid pointer to a Builder.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_intent(
    builder_ptr: *mut C2paBuilder,
    intent: C2paBuilderIntent,
    digital_source_type: C2paDigitalSourceType,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);

    let builder_intent = match intent {
        C2paBuilderIntent::Create => c2pa::BuilderIntent::Create(digital_source_type.into()),
        C2paBuilderIntent::Edit => c2pa::BuilderIntent::Edit,
        C2paBuilderIntent::Update => c2pa::BuilderIntent::Update,
    };

    builder.set_intent(builder_intent);
    0 as c_int
}

/// Sets the no-embed flag on the Builder.
/// When set, the builder will not embed a C2PA manifest store into the asset when signing.
/// This is useful when creating cloud or sidecar manifests.
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// # Safety
/// builder_ptr must be a valid pointer to a Builder.
#[no_mangle]
#[allow(clippy::unused_unit)] // clippy doesn't like the () return type on the macro
pub unsafe extern "C" fn c2pa_builder_set_no_embed(builder_ptr: *mut C2paBuilder) {
    let mut builder = deref_mut_or_return!(builder_ptr, C2paBuilder, ());
    builder.set_no_embed(true);
}

/// Sets the remote URL on the Builder.
/// When set, the builder will embed a remote URL into the asset when signing.
/// This is useful when creating cloud based Manifests.
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * remote_url: pointer to a C string with the remote URL.
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
/// # Safety
/// Reads from NULL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_remote_url(
    builder_ptr: *mut C2paBuilder,
    remote_url: *const c_char,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let remote_url = cstr_or_return_int!(remote_url);
    builder.set_remote_url(&remote_url);
    0 as c_int
}

/// Gets the builder's manifest label.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder. The builder is not consumed.
/// * label_ptr: receives the label, or NULL if none is set.
///
/// # Returns
/// 1 if a label is set, 0 if none, or -1 on error (see c2pa_error).
///
/// # Safety
/// A label returned through `label_ptr` MUST be released by calling c2pa_free.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_label(
    builder_ptr: *mut C2paBuilder,
    label_ptr: *mut *mut c_char,
) -> c_int {
    ptr_or_return_int!(label_ptr);
    *label_ptr = std::ptr::null_mut();
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let Some(label) = builder.definition.label.as_deref() else {
        return 0;
    };
    let label_c_string = to_c_string(label.to_owned());
    if label_c_string.is_null() {
        return -1;
    }
    *label_ptr = label_c_string;
    1
}

/// Sets the manifest label to use for the Builder.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder. The builder is not consumed.
/// * label: the label, copied. The caller may free it immediately after this call.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from a NULL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_label(
    builder_ptr: *mut C2paBuilder,
    label: *const c_char,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let label = cstr_or_return_int!(label);
    builder.definition.label = Some(label);
    0 as c_int
}

/// ⚠️ **Deprecated Soon**
/// This method is planned to be deprecated in a future release.
/// Usage should be limited and temporary.
///
/// Sets the resource directory on the Builder.
/// When set, resources that are not found in memory will be searched for in the given directory.
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * base_path: pointer to a C string with the resource directory.
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
/// # Safety
/// Reads from NULL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_base_path(
    builder_ptr: *mut C2paBuilder,
    base_path: *const c_char,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let base_path = cstr_or_return_int!(base_path);
    builder.set_base_path(&base_path);
    0 as c_int
}

/// Adds a resource to the C2paBuilder.
///
/// The resource uri should match an identifier in the manifest definition.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * uri: pointer to a C string with the URI to identify the resource.
/// * stream: pointer to a C2paStream.
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_add_resource(
    builder_ptr: *mut C2paBuilder,
    uri: *const c_char,
    stream: *mut C2paStream,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let uri = cstr_or_return_int!(uri);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    let result = builder.add_resource(&uri, &mut (*stream));
    ok_or_return_int!(result);
    0 // returns 0 on success
}

/// Adds an ingredient to the C2paBuilder.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * ingredient_json: pointer to a C string with the JSON ingredient definition.
/// * format: pointer to a C string with the mime type or extension.
/// * source: pointer to a C2paStream.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_add_ingredient_from_stream(
    builder_ptr: *mut C2paBuilder,
    ingredient_json: *const c_char,
    format: *const c_char,
    source: *mut C2paStream,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let ingredient_json = cstr_or_return_int!(ingredient_json);
    let format = cstr_or_return_int!(format);
    let mut source = deref_mut_or_return_int!(source, C2paStream);
    let result = builder.add_ingredient_from_stream(&ingredient_json, &format, &mut (*source));
    ok_or_return_int!(result);
    0 // returns 0 on success
}

/// Adds an action to the manifest the Builder is constructing.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * action_json: JSON string containing the action data.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling [c2pa_error].
///
/// # Safety
/// Reads from NULL-terminated C strings.
///
/// # Example
/// ```C
/// const char* manifest_def = "{}";
/// C2paContext* ctx = c2pa_context_new();
/// C2paBuilder* builder = c2pa_builder_from_context(ctx);
/// c2pa_free(ctx);
/// builder = c2pa_builder_with_definition(builder, manifest_def);
///
/// const char* action_json = "{\n"
///     "    \"action\": \"com.example.test-action\",\n"
///     "    \"parameters\": {\n"
///     "        \"key1\": \"value1\",\n"
///     "        \"key2\": \"value2\"\n"
///     "    }\n"
/// "}";
///
/// int result = c2pa_builder_add_action(builder, action_json);
/// ```
///
/// This creates a manifest with an actions assertion
/// containing the added action (excerpt of the full manifest):
/// ```json
/// "assertions": [
///   {
///     "label": "c2pa.actions.v2",
///     "data": {
///       "actions": [
///         {
///           "action": "c2pa.created",
///           "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
///         },
///         {
///           "action": "com.example.test-action",
///           "parameters": {
///             "key2": "value2",
///             "key1": "value1"
///           }
///         }
///       ],
///     }
///   }
/// ]
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_add_action(
    builder_ptr: *mut C2paBuilder,
    action_json: *const c_char,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let action_json = cstr_or_return_int!(action_json);

    // Parse the JSON into a serde Value to use with the Builder
    let action_value: serde_json::Value = ok_or_return_int!(serde_json::from_str(&action_json));

    ok_or_return_int!(builder.add_action(action_value));

    0
}

/// Writes an Archive of the Builder to the destination stream.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * stream: pointer to a writable C2paStream.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings.
///
/// # Example
/// ```c
/// auto result = c2pa_builder_to_archive(builder, stream);
/// if (result < 0) {
///     auto error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_to_archive(
    builder_ptr: *mut C2paBuilder,
    stream: *mut C2paStream,
) -> c_int {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    let result = builder.to_archive(&mut *stream);
    ok_or_return_int!(result);
    0 // returns 0 on success
}

/// Adds an ingredient to the C2paBuilder from a C2PA ingredient archive stream.
///
/// The stream must contain a C2PA ingredient archive produced by
/// `c2pa_builder_write_ingredient_archive`. Use
/// `c2pa_builder_add_ingredient_from_stream` for regular asset streams.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * stream: pointer to a readable, seekable C2paStream containing the ingredient archive.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Pointers must be valid and non-NULL.
///
/// # Example
/// ```c
/// // Write the ingredient archive first
/// C2paStream* archive = c2pa_create_stream(...);
/// int result = c2pa_builder_write_ingredient_archive(ingredient_builder, "ingredient-id", archive);
///
/// // Rewind and add it to the parent builder
/// c2pa_stream_seek(archive, 0, C2PA_SEEK_START);
/// result = c2pa_builder_add_ingredient_from_archive(parent_builder, archive);
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_add_ingredient_from_archive(
    builder_ptr: *mut C2paBuilder,
    stream: *mut C2paStream,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    let result = builder.add_ingredient_from_archive(&mut *stream);
    ok_or_return_int!(result);
    0 // returns 0 on success
}

/// Writes a single-ingredient C2PA archive to the destination stream.
///
/// The archive can later be loaded with `c2pa_builder_add_ingredient_from_archive`.
/// This requires the `generate_c2pa_archive` builder setting to be enabled via
/// `c2pa_builder_with_settings` / `c2pa_context_with_settings` before calling.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * ingredient_id: pointer to a C string identifying the ingredient within the builder.
/// * stream: pointer to a writable C2paStream.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings. Pointers must be valid and non-NULL.
///
/// # Example
/// ```c
/// C2paStream* archive = c2pa_create_stream(...);
/// int result = c2pa_builder_write_ingredient_archive(builder, "my-ingredient", archive);
/// if (result < 0) {
///     char* error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_write_ingredient_archive(
    builder_ptr: *mut C2paBuilder,
    ingredient_id: *const c_char,
    stream: *mut C2paStream,
) -> c_int {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let ingredient_id = cstr_or_return_int!(ingredient_id);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    let result = builder.write_ingredient_archive(&ingredient_id, &mut *stream);
    ok_or_return_int!(result);
    0 // returns 0 on success
}

/// Creates and writes signed manifest from the C2paBuilder to the destination stream.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the mime type or extension.
/// * source: pointer to a C2paStream.
/// * dest: pointer to a writable C2paStream.
/// * (source and dest must be distinct handles)
/// * signer: pointer to a C2paSigner.
/// * c2pa_bytes_ptr: pointer to a pointer to a c_uchar to return manifest_bytes (optional, can be NULL).
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns the size of the c2pa data.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings
/// If manifest_bytes_ptr is not NULL, the returned bytes are the library's
/// allocation. Treat them as read-only and release them exactly once with
/// c2pa_free, never C free or realloc. They are invalid after release.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_sign(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    source: *mut C2paStream,
    dest: *mut C2paStream,
    signer_ptr: *mut C2paSigner,
    manifest_bytes_ptr: *mut *const c_uchar,
) -> i64 {
    distinct_or_return_int!(source, dest);
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    let mut source = deref_mut_or_return_int!(source, C2paStream);
    let mut dest = deref_mut_or_return_int!(dest, C2paStream);
    let c2pa_signer = deref_or_return_int!(signer_ptr, C2paSigner);

    let result = builder.sign(
        c2pa_signer.signer.as_ref(),
        &format,
        &mut *source,
        &mut *dest,
    );
    let manifest_bytes = ok_or_return_int!(result);
    out_bytes_or_return_int!(manifest_bytes, manifest_bytes_ptr)
}

/// Sign using the Signer from the Context.
///
/// Equivalent to `c2pa_builder_sign` but the signer comes from the Builder's
/// context instead of being passed explicitly.
///
/// If the context has no signer (neither programmatic via
/// `c2pa_context_builder_set_signer` nor from settings), an error
/// will be returned.
///
/// # Parameters
///
/// * `builder_ptr` - pointer to a Builder whose context has a signer set.
/// * `format` - MIME type or file extension (null-terminated C string).
/// * `source` - pointer to a readable C2paStream.
/// * `dest` - pointer to a read+write+seek C2paStream.
/// * (`source` and `dest` must be distinct handles)
/// * `manifest_bytes_ptr` - out-pointer for the manifest bytes.
///
/// # Safety
///
/// Reads from NULL-terminated C strings.
/// If `manifest_bytes_ptr` is not NULL, the returned bytes are the library's
/// allocation. Treat them as read-only and release them exactly once with
/// `c2pa_free`, never C `free` or `realloc`. They are invalid after release.
///
/// # Returns
///
/// The length of the manifest bytes on success, or -1 on error.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_sign_context(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    source: *mut C2paStream,
    dest: *mut C2paStream,
    manifest_bytes_ptr: *mut *const c_uchar,
) -> i64 {
    distinct_or_return_int!(source, dest);
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    let mut source = deref_mut_or_return_int!(source, C2paStream);
    let mut dest = deref_mut_or_return_int!(dest, C2paStream);

    let result = builder.save_to_stream(&format, &mut *source, &mut *dest);
    let manifest_bytes = ok_or_return_int!(result);
    out_bytes_or_return_int!(manifest_bytes, manifest_bytes_ptr)
}

/// Returns whether a placeholder manifest is required for the given format.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the mime type or extension.
///
/// # Returns
/// Returns 1 if a placeholder is required, 0 if not, or -1 on error.
/// Use [`c2pa_error`] to retrieve the error message when -1 is returned.
///
/// # Safety
/// Reads from NULL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_needs_placeholder(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
) -> c_int {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    if builder.needs_placeholder(&format) {
        1
    } else {
        0
    }
}

/// Returns the hash binding type that the builder will use for the given format.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the MIME type or extension.
/// * out_hash_type: pointer to a C2paHashType that receives the result on success.
///
/// # Returns
/// 0 on success, -1 on error (null pointer or invalid string).
///
/// # Safety
/// Reads from NULL-terminated C strings. Writes to `out_hash_type` only on success.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_hash_type(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    out_hash_type: *mut C2paHashType,
) -> c_int {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    if out_hash_type.is_null() {
        return -1;
    }
    let hash_type = match builder.hash_type(&format) {
        c2pa::HashType::Data => C2paHashType::DataHash,
        c2pa::HashType::Bmff => C2paHashType::BmffHash,
        c2pa::HashType::Box => C2paHashType::BoxHash,
    };
    *out_hash_type = hash_type;
    0
}

/// Creates a composed placeholder manifest from a Builder.
///
/// The placeholder is a format-specific (e.g. C2PA UUID box for MP4, APP11 for JPEG)
/// byte sequence that can be embedded directly into an asset to reserve space for the
/// final signed manifest.  The placeholder JUMBF length is stored internally in the
/// Builder so that [`c2pa_builder_sign_embeddable`] returns bytes of the identical size.
///
/// The signer (including its reserve size) is obtained from the Builder's Context.
/// For BMFF assets, if `core.merkle_tree_chunk_size_in_kb` is set in the Context settings,
/// the placeholder will include pre-allocated Merkle map slots for up to 4 mdat boxes.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the mime type or extension.
/// * manifest_bytes_ptr: pointer to a pointer to a c_uchar to return the composed placeholder bytes.
/// * (pass NULL to query only the length; nothing is allocated or written)
///
/// # Errors
/// Returns -1 on error (call c2pa_error() for the message).
/// On success, returns the byte length of the composed placeholder.
///
/// # Safety
/// Reads from NULL-terminated C strings.
/// If manifest_bytes_ptr is not NULL, the returned bytes are the library's
/// allocation. Treat them as read-only and release them exactly once with
/// c2pa_free, never C free or realloc. They are invalid after release.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_placeholder(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    manifest_bytes_ptr: *mut *const c_uchar,
) -> i64 {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    let result = builder.placeholder(&format);
    let manifest_bytes = ok_or_return_int!(result);
    out_bytes_or_return_int!(manifest_bytes, manifest_bytes_ptr)
}

/// Signs the manifest and returns composed bytes ready for embedding.
///
/// Operates in two modes:
///
/// **Placeholder mode** (after calling [`c2pa_builder_placeholder`]): The Builder knows
/// the pre-committed size of the composed placeholder.  The returned bytes are
/// zero-padded to be exactly the same size, enabling in-place patching of the asset.
///
/// **Direct mode** (no placeholder): The Builder must already contain a valid hard
/// binding assertion (DataHash, BmffHash, or BoxHash with a real hash value), set
/// either by [`c2pa_builder_update_hash_from_stream`] or directly via the assertion
/// API.  The returned bytes reflect the actual manifest size.
///
/// The signer is obtained from the Builder's Context.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the mime type or extension.
/// * manifest_bytes_ptr: pointer to a pointer to a c_uchar to return the signed manifest bytes.
/// * (pass NULL to query only the length; nothing is allocated or written)
///
/// # Errors
/// Returns -1 on error (call c2pa_error() for the message).
/// In direct mode, also returns -1 if no valid hard binding assertion exists.
/// On success, returns the byte length of the signed manifest.
///
/// # Safety
/// Reads from NULL-terminated C strings.
/// If manifest_bytes_ptr is not NULL, the returned bytes are the library's
/// allocation. Treat them as read-only and release them exactly once with
/// c2pa_free, never C free or realloc. They are invalid after release.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_sign_embeddable(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    manifest_bytes_ptr: *mut *const c_uchar,
) -> i64 {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    let result = builder.sign_embeddable(&format);
    let manifest_bytes = ok_or_return_int!(result);
    out_bytes_or_return_int!(manifest_bytes, manifest_bytes_ptr)
}

/// Sets the byte exclusion ranges on the DataHash assertion in a Builder.
///
/// Call this after [`c2pa_builder_placeholder`] to register the exact byte region
/// where the composed placeholder was embedded in the asset.  This step is required
/// before [`c2pa_builder_update_hash_from_stream`] so the hash covers all asset bytes
/// except the manifest slot.
///
/// Exclusions are provided as a flat array of `(start, length)` pairs, each a `uint64_t`.
/// The layout is: `[start0, length0, start1, length1, …]`, so `exclusions_ptr` must
/// point to `exclusion_count * 2` consecutive `uint64_t` values.
///
/// The existing DataHash's name and algorithm are preserved; only its exclusion list
/// is replaced.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder (must have called [`c2pa_builder_placeholder`] first).
/// * exclusions_ptr: pointer to a flat array of `(start, length)` uint64_t pairs.
/// * exclusion_count: number of exclusion ranges (not the number of uint64_t values).
///
/// # Errors
/// Returns 0 on success, -1 on error (call c2pa_error() for the message).
/// Fails if no DataHash assertion exists on the Builder.
///
/// # Safety
/// `exclusions_ptr` must point to at least `exclusion_count * 2` valid `uint64_t` values.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_data_hash_exclusions(
    builder_ptr: *mut C2paBuilder,
    exclusions_ptr: *const u64,
    exclusion_count: usize,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);

    if exclusion_count == 0 || exclusions_ptr.is_null() {
        ok_or_return_int!(builder.set_data_hash_exclusions(vec![]));
        return 0;
    }

    // Make sure counts don't wrap.
    let byte_len = exclusion_count
        .checked_mul(2)
        .and_then(|n| n.checked_mul(std::mem::size_of::<u64>()));
    let Some(byte_len) = byte_len else {
        CimplError::invalid_buffer_size(exclusion_count, "exclusion_count").set_last();
        return -1;
    };
    if !is_safe_buffer_size(byte_len, exclusions_ptr as *const c_uchar) {
        CimplError::invalid_buffer_size(exclusion_count, "exclusion_count").set_last();
        return -1;
    }

    let flat = std::slice::from_raw_parts(exclusions_ptr, exclusion_count * 2);
    let exclusions: Vec<c2pa::HashRange> = flat
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| c2pa::HashRange::new(pair[0], pair[1]))
        .collect();

    ok_or_return_int!(builder.set_data_hash_exclusions(exclusions));
    0
}

/// If set the hasher will hash fixed size chunks of data, padding the final block as needed.
/// This will produce a Merkle tree for each mdat with fixed size leaves, which can be used
/// for efficient hashing of large assets.
///
/// #Parameters
/// * builder_ptr: pointer to a Builder (must have called [`c2pa_builder_placeholder`] first).
/// * fixed_size_kb: length of fixed size blocks. The units are KB.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// builder_ptr must not be NULL.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_set_fixed_size_merkle(
    builder_ptr: *mut C2paBuilder,
    fixed_size_kb: usize,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);

    builder.set_bmff_hash_fixed_leaf_size(fixed_size_kb);

    0
}

/// Generate the mdat leaf hashes for the asset, the C2paHasher will accumulate the hash values for
/// each mdat_id.  The data_ptr should be supplied in the order the chunks are written to the mdat.
/// The mdat_id should be begin with 0 and increment for each mdat in the asset.  For assets with a s
/// ingle mdat, the mdat_id should be 0.  If fixed size Merkle is enabled, the data will be accumulated
/// and hashed in fixed size chunks and the final chunk will be padded.  Otherwise the data will be hashed
/// as a single leaf for each mdat chunk supplied to this call.
///
/// #Parameters
/// * builder_ptr: pointer to the C2paBuilder.
/// * mdat_id:  specifies which mdat this hash leaf belongs.
/// * data_ptr: pointer to data to hash.
/// * data_len: length of data to hash.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns 0.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// builder_ptr must not be NULL..
///
/// # Example
/// ```c
///  auto data = std::vector<std::uint8_t> buffer(1024);
///
///  c2pa_builder_hash_mdat_bytes(builder, 1, (const uint8_t*)data.data(), 1024, true);
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_hash_mdat_bytes(
    builder_ptr: *mut C2paBuilder,
    mdat_id: usize,
    data_ptr: *const c_uchar,
    data_len: usize,
    large_size: bool,
) -> c_int {
    ptr_or_return_int!(data_ptr);
    ptr_or_return_int!(builder_ptr);

    let data = bytes_or_return_int!(data_ptr, data_len, "mdat_data");

    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);

    // save to hasher to build Merkle trees during final save
    ok_or_return_int!(builder.hash_bmff_mdat_bytes(mdat_id, data, large_size));
    0
}

/// Updates the hard binding assertion in a Builder by hashing an asset stream.
///
/// Automatically detects the type of hard binding on the Builder:
/// - **BmffHash**: uses the assertion's own path-based exclusions (UUID box, mdat when
///   Merkle hashing is enabled). The hash algorithm is read from the assertion itself.
/// - **BoxHash**: uses the format's box-hash handler to enumerate chunks, hashes each
///   one individually, and stores the result.  Triggered when a BoxHash assertion is
///   already present or when `builder.prefer_box_hash` is enabled and the format
///   supports it.
/// - **DataHash**: reads any exclusion ranges already on the existing DataHash assertion,
///   hashes the stream excluding those ranges, and stores the result.  If no DataHash
///   exists, creates one with no exclusions (hashes the entire stream — sidecar case).
///
/// The hash algorithm is resolved in this order:
/// 1. The `alg` field of the existing hard binding assertion
/// 2. The `alg` field on the ManifestDefinition (set via JSON or builder settings)
/// 3. `"sha256"` (the C2PA default)
///
/// For DataHash workflows, call [`c2pa_builder_set_data_hash_exclusions`] before this
/// function to register where the composed placeholder was embedded.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: MIME type or file extension of the asset (e.g. `"image/jpeg"`).
/// * stream: pointer to a C2paStream of the asset to hash.
///
/// # Errors
/// Returns 0 on success, -1 on error (call c2pa_error() for the message).
///
/// # Safety
/// The stream must remain valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_update_hash_from_stream(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    stream: *mut C2paStream,
) -> c_int {
    let mut builder = deref_mut_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    let mut stream = deref_mut_or_return_int!(stream, C2paStream);
    ok_or_return_int!(builder.update_hash_from_stream(&format, &mut *stream));
    0
}

/// Convert a binary C2PA manifest into an embeddable version for the given format.
/// A raw manifest (in application/c2pa format) can be uploaded to the cloud but
/// it cannot be embedded directly into an asset without extra processing.
/// This method converts the raw manifest into an embeddable version that can be
/// embedded into an asset.
///
/// # Parameters
/// * builder_ptr: pointer to a Builder.
/// * format: pointer to a C string with the mime type or extension.
/// * manifest_bytes_ptr: pointer to a c_uchar with the raw manifest bytes.
/// * manifest_bytes_size: the size of the manifest_bytes.
/// * result_bytes_ptr: pointer to a pointer to a c_uchar to return the embeddable manifest bytes.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns the size of the result_bytes.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings.
/// The returned bytes are the library's allocation. Treat them as read-only
/// and release them exactly once with c2pa_free, never C free or realloc.
/// They are invalid after release.
#[no_mangle]
pub unsafe extern "C" fn c2pa_builder_compose_manifest(
    builder_ptr: *mut C2paBuilder,
    format: *const c_char,
    manifest_bytes_ptr: *const c_uchar,
    manifest_bytes_size: usize,
    result_bytes_ptr: *mut *const c_uchar,
) -> i64 {
    let builder = deref_or_return_int!(builder_ptr, C2paBuilder);
    let format = cstr_or_return_int!(format);
    ptr_or_return_int!(manifest_bytes_ptr);
    ptr_or_return_int!(result_bytes_ptr);

    let bytes = bytes_or_return_int!(
        manifest_bytes_ptr,
        manifest_bytes_size,
        "manifest_bytes_ptr"
    );

    let result = builder.compose_manifest(bytes, &format);
    let result_bytes = ok_or_return_int!(result);
    out_bytes_or_return_int!(result_bytes, result_bytes_ptr)
}

/// Creates a C2paSigner from a callback and configuration.
///
/// # Parameters
/// * context: an opaque context value passed to the callback.
/// * callback: a callback function to sign data.
/// * alg: the signing algorithm.
/// * certs: a pointer to a NULL-terminated string containing the certificate chain in PEM format.
/// * tsa_url: a pointer to a NULL-terminated string containing the RFC 3161 compliant timestamp authority URL.
///
/// # Errors
/// Returns NULL if there were errors, otherwise returns a pointer to a C2paSigner.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// Reads from NULL-terminated C strings.
/// The returned value MUST be released by calling c2pa_free
/// and it is no longer valid after that call.
/// When binding through the C API to other languages, the callback must live long
/// enough, possibly being re-used and called multiple times. The callback is logically
/// owned by the host/caller.
/// `context` must be safe to use from any thread
/// (caller upholds `Send + Sync` for the pointed-to data).
///
/// # Callback contract
///
/// A callback must not block forever:
/// the handles it borrowed stay borrowed (during the run).
/// Not returning from the callback means handles can't be freed anymore.
///
/// Apply a timeout inside the callback, to avoid spinning forever.
/// Return a negative value to propagate an error on failure. A successful return value must not
/// exceed the `signed_len` supplied to the callback.
///
/// A signer is borrowed shared for the duration of a sign call, so any number
/// of concurrent calls may use the same signer and its callback may run in
/// parallel.
///
/// # Example
/// ```c
/// auto result = c2pa_signer_create(context, callback, alg, certs, tsa_url);
/// if (result == NULL) {
///     auto error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_signer_create(
    context: *const c_void,
    callback: SignerCallback,
    alg: C2paSigningAlg,
    certs: *const c_char,
    tsa_url: *const c_char,
) -> *mut C2paSigner {
    let certs = cstr_or_return_null!(certs);
    let tsa_url = cstr_option!(tsa_url);
    let context = context as *const ();

    // Create a callback that uses the provided C callback function
    // The callback ignores its context parameter and will use
    // the context set on the CallbackSigner closure
    let c_callback = move |context: *const (), data: &[u8]| {
        // we need to guess at a max signed size, the callback must verify this is big enough or fail.
        let signed_len_max = data.len().checked_mul(2).ok_or_else(|| {
            c2pa::Error::BadParam("signer callback buffer length overflow".to_string())
        })?;
        let mut signed_bytes: Vec<u8> = vec![0; signed_len_max];
        let signed_size = unsafe {
            (callback)(
                context,
                data.as_ptr(),
                data.len(),
                signed_bytes.as_mut_ptr(),
                signed_len_max,
            )
        };
        if signed_size < 0 {
            return Err(c2pa::Error::CoseSignature); // todo:: return errors from callback
        }
        let signed_size = signed_size as usize;
        if signed_size > signed_len_max {
            return Err(c2pa::Error::BadParam(format!(
                "signer callback returned {signed_size} bytes for a buffer with capacity {signed_len_max}"
            )));
        }
        signed_bytes.truncate(signed_size);
        Ok(signed_bytes)
    };

    let mut signer = CallbackSigner::new(c_callback, alg.into(), certs).set_context(context);
    if let Some(tsa_url) = tsa_url.as_ref() {
        signer = signer.set_tsa_url(tsa_url);
    }
    box_tracked!(C2paSigner {
        signer: Box::new(signer),
    })
}

/// Creates a C2paSigner that handles both C2PA claim signing and X.509 identity assertion signing
/// by combining two existing [`C2paSigner`] instances.
///
/// The resulting signer will embed one X.509 identity assertion (using `cawg.x509.cose`)
/// into every manifest it signs.
///
/// Both input signers are **consumed** by this call — ownership transfers to the returned
/// signer and the caller MUST NOT free them afterward.
///
/// # Parameters
/// * `c2pa_signer`: A `C2paSigner` used to sign the C2PA claim. Consumed by this call.
/// * `identity_signer`: A `C2paSigner` used to sign the X.509 identity assertion. Consumed by
///   this call.
/// * `referenced_assertions`: A NULL-terminated array of NULL-terminated UTF-8 strings naming
///   assertions to reference in the identity assertion, or NULL if none.
/// * `roles`: A NULL-terminated array of NULL-terminated UTF-8 strings specifying the named
///   actor's roles, or NULL if none.
///
/// # Errors
/// Returns NULL if either signer pointer is NULL; call `c2pa_error` to retrieve the error string.
///
/// # Safety
/// Both signer pointers must have been created by a `c2pa_signer_*` function and not yet freed.
/// The two signer handles must be different objects; one signer can't be both
/// signer and identity signer at the same time.
/// Both are consumed by a successful call and are invalid afterward. On
/// failure nothing is consumed: both handles are validated before either is
/// taken, so a rejected call leaves the caller owning both, still freeable.
/// The returned value MUST be released by calling `c2pa_free`.
/// `referenced_assertions` and `roles`, if non-NULL, must each point to a NULL-terminated array
/// of NULL-terminated UTF-8 strings that remain valid for the duration of this call.
///
/// # Example
/// ```c
/// C2paSigner* c2pa = c2pa_signer_create(c2pa_ctx, c2pa_sign_cb, C2PA_SIGNING_ALG_ES256, c2pa_certs, NULL);
/// C2paSigner* identity = c2pa_signer_create(id_ctx, id_sign_cb, C2PA_SIGNING_ALG_ES256, id_certs, NULL);
/// const char* refs[] = { "c2pa.actions", NULL };
/// C2paSigner* signer = c2pa_identity_signer_create(c2pa, identity, refs, NULL);
/// if (signer == NULL) {
///     char* error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_identity_signer_create(
    c2pa_signer_ptr: *mut C2paSigner,
    identity_signer_ptr: *mut C2paSigner,
    referenced_assertions: *const *const c_char,
    roles: *const *const c_char,
) -> *mut C2paSigner {
    let referenced_assertions = cstr_array_or_return_null!(referenced_assertions);
    let roles = cstr_array_or_return_null!(roles);

    ok_or_return_null!(ensure_trackable());

    // Consume both signers, or none.
    let (c2pa_signer, identity_signer) = ok_or_return_null!(untrack_owned_pair::<C2paSigner>(
        c2pa_signer_ptr,
        identity_signer_ptr
    ));

    let refs: Vec<&str> = referenced_assertions.iter().map(|s| s.as_str()).collect();
    let role_refs: Vec<&str> = roles.iter().map(|s| s.as_str()).collect();

    let signer = create_signer::from_x509_identity(
        Box::new(c2pa_signer.signer),
        Box::new(identity_signer.signer),
        &refs,
        &role_refs,
    );

    box_tracked!(C2paSigner {
        signer: Box::new(signer),
    })
}

/// A [`CredentialHolder`] backed by a C callback.
struct CallbackCredentialHolder {
    context: *const (),
    sig_type: &'static str,
    reserve_size: usize,
    callback: CredentialHolderCallback,
}

// Safety: the caller guarantees that `context` is safe to use from any thread
// for as long as the signer lives.
unsafe impl Send for CallbackCredentialHolder {}
unsafe impl Sync for CallbackCredentialHolder {}

impl CredentialHolder for CallbackCredentialHolder {
    fn sig_type(&self) -> &'static str {
        self.sig_type
    }

    fn reserve_size(&self) -> usize {
        self.reserve_size
    }

    fn sign(&self, signer_payload: &SignerPayload) -> Result<Vec<u8>, IdentityBuilderError> {
        let mut payload_cbor: Vec<u8> = vec![];
        c2pa_cbor::to_writer(&mut payload_cbor, signer_payload)
            .map_err(|e| IdentityBuilderError::CborGenerationError(e.to_string()))?;

        let mut signed_bytes: Vec<u8> = vec![0; self.reserve_size];
        let signed_size = unsafe {
            (self.callback)(
                self.context,
                payload_cbor.as_ptr(),
                payload_cbor.len(),
                signed_bytes.as_mut_ptr(),
                self.reserve_size,
            )
        };
        if signed_size < 0 {
            return Err(IdentityBuilderError::SignerError(format!(
                "credential holder callback failed ({signed_size})"
            )));
        }
        let signed_size = signed_size as usize;
        if signed_size > self.reserve_size {
            return Err(IdentityBuilderError::BoxSizeTooSmall);
        }
        signed_bytes.truncate(signed_size);
        Ok(signed_bytes)
    }
}

/// Creates a C2paSigner that signs the C2PA claim with an existing [`C2paSigner`] and
/// embeds one CAWG identity assertion whose `signature` is produced by a callback.
///
/// Use this for credential types other than X.509, such as an identity claims
/// aggregation credential (`sig_type` = `cawg.identity_claims_aggregation`) that an
/// aggregator issues at signing time. The callback receives the CBOR `signer_payload`
/// (referenced assertions with their final hashes, `sig_type`, roles) and returns the
/// bytes to place in the assertion's `signature` field (for an ICA credential: the
/// COSE_Sign1 over the verifiable credential).
///
/// Dynamic assertions already carried by `c2pa_signer` are kept, so a signer from
/// [`c2pa_identity_signer_create`] can be passed here to emit both the X.509 and the
/// callback-backed identity assertions.
///
/// The input signer is **consumed** by this call: ownership transfers to the returned
/// signer and the caller MUST NOT free it afterward.
///
/// # Parameters
/// * `c2pa_signer`: A `C2paSigner` used to sign the C2PA claim. Consumed by this call.
/// * `sig_type`: The identity assertion's `sig_type` (NULL-terminated UTF-8), for example
///   `cawg.identity_claims_aggregation`.
/// * `reserve_size`: The maximum size in bytes of the signature the callback will return.
///   Signing fails if the callback returns more.
/// * `context`: An opaque pointer passed back to the callback.
/// * `callback`: The [`CredentialHolderCallback`].
/// * `referenced_assertions`: A NULL-terminated array of NULL-terminated UTF-8 strings naming
///   assertions to reference in the identity assertion, or NULL if none. The hard binding
///   assertion is always referenced.
/// * `roles`: A NULL-terminated array of NULL-terminated UTF-8 strings specifying the named
///   actor's roles, or NULL if none.
///
/// # Errors
/// Returns NULL if the signer pointer is NULL, `sig_type` is NULL or empty, or
/// `reserve_size` is 0; call `c2pa_error` to retrieve the error string. On failure the
/// input signer is NOT consumed.
///
/// # Safety
/// `c2pa_signer_ptr` must have been created by a `c2pa_signer_*` function and not yet freed.
/// After a successful call it is invalid — do NOT pass it to `c2pa_free`.
/// The returned value MUST be released by calling `c2pa_free`.
/// `sig_type`, `referenced_assertions` and `roles` are read during this call only.
/// `context` and `callback` must stay valid for as long as the returned signer lives and
/// may be used from the thread that signs.
///
/// # Example
/// ```c
/// isize ica_credential(const void* ctx, const unsigned char* payload, size_t len,
///                      unsigned char* out, size_t out_len) {
///     // POST payload to the aggregator, copy the COSE_Sign1 it returns into out
///     ...
/// }
/// C2paSigner* c2pa = c2pa_signer_create(c2pa_ctx, c2pa_sign_cb, C2PA_SIGNING_ALG_ES256, c2pa_certs, NULL);
/// const char* refs[] = { "c2pa.actions", NULL };
/// C2paSigner* signer = c2pa_identity_signer_create_with_credential_holder(
///     c2pa, "cawg.identity_claims_aggregation", 8192, my_ctx, ica_credential, refs, NULL);
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_identity_signer_create_with_credential_holder(
    c2pa_signer_ptr: *mut C2paSigner,
    sig_type: *const c_char,
    reserve_size: usize,
    context: *const c_void,
    callback: CredentialHolderCallback,
    referenced_assertions: *const *const c_char,
    roles: *const *const c_char,
) -> *mut C2paSigner {
    let sig_type = cstr_or_return_null!(sig_type);
    if sig_type.is_empty() {
        CimplError::null_parameter("sig_type (empty)").set_last();
        return std::ptr::null_mut();
    }
    if reserve_size == 0 {
        CimplError::null_parameter("reserve_size (0)").set_last();
        return std::ptr::null_mut();
    }
    // Every parameter is validated before the signer is consumed, so a failed
    // call leaves `c2pa_signer_ptr` usable.
    let referenced_assertions = cstr_array_or_return_null!(referenced_assertions);
    let roles = cstr_array_or_return_null!(roles);
    ptr_or_return_null!(c2pa_signer_ptr);
    let c2pa_signer = untrack_or_return_null!(c2pa_signer_ptr, C2paSigner);

    let refs: Vec<&str> = referenced_assertions.iter().map(|s| s.as_str()).collect();
    let role_refs: Vec<&str> = roles.iter().map(|s| s.as_str()).collect();

    // `CredentialHolder::sig_type` returns `&'static str`; the value is owned by
    // the holder for the life of the signer, so leaking one small string per
    // signer creation is the cost of matching that trait.
    let sig_type: &'static str = Box::leak(sig_type.into_boxed_str());

    let holder = CallbackCredentialHolder {
        context: context as *const (),
        sig_type,
        reserve_size,
        callback,
    };

    let signer = create_signer::from_credential_holder(
        Box::new(c2pa_signer.signer),
        Box::new(holder),
        &refs,
        &role_refs,
    );

    box_tracked!(C2paSigner {
        signer: Box::new(signer),
    })
}

/// Creates a C2paSigner from a SignerInfo.
/// The signer is created from the sign_cert and private_key fields.
/// an optional url to an RFC 3161 compliant time server will ensure the signature is timestamped.
///
/// # Parameters
/// * signer_info: pointer to a C2paSignerInfo.
/// # Errors
/// Returns NULL if there were errors, otherwise returns a pointer to a C2paSigner.
/// The error string can be retrieved by calling c2pa_error.
/// # Safety
/// Reads from NULL-terminated C strings.
/// The returned value MUST be released by calling c2pa_free
/// and it is no longer valid after that call.
/// # Example
/// ```c
/// auto result = c2pa_signer_from_info(signer_info);
/// if (result == NULL) {
///     auto error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_signer_from_info(signer_info: &C2paSignerInfo) -> *mut C2paSigner {
    let signer_info = SignerInfo {
        alg: cstr_or_return_null!(signer_info.alg),
        sign_cert: cstr_or_return_null!(signer_info.sign_cert).into_bytes(),
        private_key: cstr_or_return_null!(signer_info.private_key).into_bytes(),
        ta_url: cstr_option!(signer_info.ta_url),
    };

    let signer = signer_info.signer();
    match signer {
        Ok(signer) => box_tracked!(C2paSigner {
            signer: Box::new(signer),
        }),
        Err(err) => {
            CimplError::from(err).set_last();
            std::ptr::null_mut()
        }
    }
}

/// Returns the size to reserve for the signature for this signer.
///
/// # Parameters
/// * signer_ptr: pointer to a C2paSigner.
///
/// # Errors
/// Returns -1 if there were errors, otherwise returns the size to reserve.
/// The error string can be retrieved by calling c2pa_error.
///
/// # Safety
/// The signer_ptr must be a valid pointer to a C2paSigner.
#[no_mangle]
pub unsafe extern "C" fn c2pa_signer_reserve_size(signer_ptr: *mut C2paSigner) -> i64 {
    let c2pa_signer = deref_or_return_int!(signer_ptr, C2paSigner);
    c2pa_signer.signer.reserve_size() as i64
}

/// Staples a DER-encoded OCSP response into every signature the signer produces
/// (the `rVals.ocspVals` COSE header).
///
/// Calls stack: call once per certificate along the chain, signing certificate
/// first, since validators check the first response against the signing certificate.
/// The caller fetches the responses and keeps them fresh; OCSP responses expire, so
/// create a new signer when they are refreshed.
///
/// This consumes the original signer and returns a new signer.
///
/// # Errors
/// Returns NULL if the signer pointer is NULL or `ocsp_response` is NULL or empty;
/// call `c2pa_error` to retrieve the error string. On failure the input signer is
/// NOT consumed.
///
/// # Safety
/// `signer_ptr` must have been created by a `c2pa_signer_*` function and not yet freed.
/// After a successful call it is invalid — do NOT pass it to `c2pa_free`.
/// `ocsp_response` is read during this call only.
/// The returned value MUST be released by calling `c2pa_free`.
///
/// # Example
/// ```c
/// C2paSigner* signer = c2pa_signer_create(ctx, sign_cb, C2PA_SIGNING_ALG_ES256, certs, NULL);
/// C2paSigner* stapled = c2pa_signer_with_ocsp_response(signer, leaf_ocsp, leaf_ocsp_len);
/// if (stapled == NULL) {
///     // signer is still owned and usable
///     auto error = c2pa_error();
///     printf("Error: %s\n", error);
///     c2pa_free(error);
/// } else {
///     signer = stapled; // repeat with each intermediate CA's response
/// }
/// ```
#[no_mangle]
pub unsafe extern "C" fn c2pa_signer_with_ocsp_response(
    signer_ptr: *mut C2paSigner,
    ocsp_response: *const c_uchar,
    ocsp_response_len: usize,
) -> *mut C2paSigner {
    let ocsp_response = bytes_or_return_null!(ocsp_response, ocsp_response_len, "ocsp_response");
    let c2pa_signer = untrack_or_return_null!(signer_ptr, C2paSigner);
    let signer = create_signer::with_ocsp_responses(
        Box::new(c2pa_signer.signer),
        vec![ocsp_response.to_vec()],
    );
    box_tracked!(C2paSigner {
        signer: Box::new(signer),
    })
}

#[no_mangle]
/// Signs a byte array using the Ed25519 algorithm.
/// # Safety
/// The returned bytes are the library's allocation. Treat them as read-only
/// and release them exactly once with c2pa_free, never C free or realloc.
/// They are invalid after release.
pub unsafe extern "C" fn c2pa_ed25519_sign(
    bytes: *const c_uchar,
    len: usize,
    private_key: *const c_char,
) -> *const c_uchar {
    let private_key = cstr_or_return_null!(private_key);

    let bytes = bytes_or_return_null!(bytes, len, "bytes");

    let signed_bytes =
        ok_or_return_null!(CallbackSigner::ed25519_sign(bytes, private_key.as_bytes()));

    to_c_bytes(signed_bytes)
}

#[no_mangle]
/// Returns a [*const *const c_char] with the contents of of the provided [Vec<String>].
///
/// # Parameters
/// - `strs`: The vector of Rust strings to convert into [CString]s
/// - `count`: Will be set to the number of strings in the array.
///
/// # Safety
/// - The caller is responsible for eventually freeing each C string and the array itself to
///   avoid memory leaks [c2pa_free_string_array].
/// - The function uses `std::mem::forget` to intentionally leak the vector, transferring
///   ownership of the memory to the caller.
///
/// # Returns
/// - A pointer to the first element of an array of pointers to C strings (`*const *const c_char`).
///
/// # Note
/// This should be used internally. We don't want to support this as a public API.
unsafe fn c2pa_mime_types_to_c_array(strs: Vec<String>, count: *mut usize) -> *const *const c_char {
    if count.is_null() {
        return std::ptr::null();
    }
    // Even if the array is exposed as a `*const *const c_char` for read-only access,
    // the underlying memory must be allocated as `*mut *mut c_char` because freeing
    // or deallocating memory requires a mutable pointer. This ensures the caller can
    // safely release ownership of both the array and its strings.
    let mime_ptrs: Vec<*mut c_char> = strs.into_iter().map(to_c_string).collect();

    // to_c_string returns NULL when it cannot track the buffer.
    if mime_ptrs.iter().any(|p| p.is_null()) {
        for ptr in mime_ptrs {
            if !ptr.is_null() {
                cimpl_free(ptr as *mut c_void);
            }
        }
        CimplError::other("could not allocate mime type strings").set_last();
        *count = 0;
        return std::ptr::null();
    }

    if mime_ptrs.is_empty() {
        *count = 0;
        return std::ptr::null();
    }

    let len = mime_ptrs.len();
    let ptr = track_string_array(mime_ptrs);
    if ptr.is_null() {
        CimplError::other("could not track mime type array").set_last();
        *count = 0;
        return ptr;
    }
    *count = len;
    ptr
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::{CStr, CString},
        io::{Read, Seek},
        panic::catch_unwind,
        sync::Mutex,
    };

    use c2pa::NamedPhase;

    use super::*;
    use crate::{
        c2pa_create_stream, checkout_exclusive, checkout_shared, C2paSeekMode, StreamContext,
        TestStream,
    };

    macro_rules! fixture_path {
        ($path:expr) => {
            concat!("../../sdk/tests/fixtures/", $path)
        };
    }

    unsafe fn assert_returned_bytes_and_free(ptr: *const c_uchar, len: i64) {
        assert!(len > 0, "byte API failed: {:?}", CimplError::last_message());
        assert!(!ptr.is_null());
        let bytes = std::slice::from_raw_parts(ptr, usize::try_from(len).unwrap());
        assert!(bytes.iter().any(|byte| *byte != 0));
        assert_eq!(c2pa_free(ptr.cast()), 0);
    }

    #[test]
    fn test_byte_return_adapter_allocation_identity() {
        unsafe fn return_bytes(bytes: Vec<u8>, out: *mut *const c_uchar) -> i64 {
            out_bytes_or_return_int!(bytes, out)
        }

        for capacity in [5, 64, 4096] {
            for use_out_param in [false, true] {
                let mut bytes = Vec::with_capacity(capacity);
                bytes.extend_from_slice(&[1, 2, 3, 4, 5]);
                let original = bytes.as_ptr();
                let mut returned = std::ptr::null();
                let len = if use_out_param {
                    unsafe { return_bytes(bytes, &mut returned) }
                } else {
                    returned = crate::to_c_bytes(bytes);
                    5
                };
                assert_eq!(len, 5);
                assert!(!returned.is_null());
                if (original as usize).is_multiple_of(2) {
                    assert_eq!(returned, original);
                } else {
                    assert_ne!(returned, original);
                }
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(returned, 5) },
                    [1, 2, 3, 4, 5]
                );
                unsafe { assert_returned_bytes_and_free(returned, len) };
            }
        }
        let mut returned = std::ptr::dangling();
        assert_eq!(unsafe { return_bytes(Vec::new(), &mut returned) }, 0);
        assert!(returned.is_null());
        assert_eq!(
            unsafe { return_bytes(vec![1, 2, 3], std::ptr::null_mut()) },
            3
        );
    }

    fn malloc_http_response(status: i32, bytes: &[u8]) -> C2paHttpResponse {
        let body = unsafe { libc::malloc(bytes.len().max(1)) }.cast::<u8>();
        assert!(!body.is_null());
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), body, bytes.len()) };
        C2paHttpResponse {
            status,
            body,
            body_len: bytes.len(),
        }
    }

    #[test]
    fn test_http_body_allocation_identity_and_partial_reads() {
        let response = malloc_http_response(200, b"hello");
        let original = response.body;
        let mut body = unsafe { MallocBody::from_raw(response) };
        assert_eq!(body.ptr, original);
        assert_eq!(body.read(&mut []).unwrap(), 0);
        let mut first = [0; 2];
        assert_eq!(body.read(&mut first).unwrap(), 2);
        assert_eq!(&first, b"he");
        let mut rest = Vec::new();
        body.read_to_end(&mut rest).unwrap();
        assert_eq!(&rest, b"llo");
        assert_eq!(body.read(&mut first).unwrap(), 0);
    }

    #[test]
    fn test_http_body_empty_and_null() {
        let responses = [
            malloc_http_response(200, b""),
            C2paHttpResponse {
                status: 200,
                body: std::ptr::null_mut(),
                body_len: 0,
            },
            C2paHttpResponse {
                status: 200,
                body: std::ptr::null_mut(),
                body_len: 10,
            },
        ];
        for response in responses {
            let mut response = unsafe { response.into_http_response() }.unwrap();
            let mut bytes = Vec::new();
            assert_eq!(response.body_mut().read_to_end(&mut bytes).unwrap(), 0);
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn test_http_body_resolver_success_and_error_cleanup() {
        unsafe extern "C" fn callback(
            context: *mut c_void,
            _request: *const C2paHttpRequest,
            response: *mut C2paHttpResponse,
        ) -> c_int {
            let (source, rc) = &mut *context.cast::<(C2paHttpResponse, c_int)>();
            response.write(C2paHttpResponse {
                status: source.status,
                body: std::mem::replace(&mut source.body, std::ptr::null_mut()),
                body_len: source.body_len,
            });
            if *rc != 0 {
                CimplError::other("test HTTP callback failure").set_last();
            }
            *rc
        }

        for (status, rc) in [(200, 0), (0, 0), (200, -1)] {
            let mut context = (malloc_http_response(status, b"hello"), rc);
            let resolver = C2paHttpResolver {
                context: (&mut context as *mut (C2paHttpResponse, c_int)).cast(),
                callback,
            };
            let request = c2pa::http::http::Request::builder()
                .uri("https://example.com/manifest")
                .body(Vec::new())
                .unwrap();
            let response = c2pa::http::SyncHttpResolver::http_resolve(&resolver, request);
            assert!(context.0.body.is_null());
            if status == 200 && rc == 0 {
                let mut response = response.unwrap();
                assert_eq!(response.status(), 200);
                let mut bytes = Vec::new();
                response.body_mut().read_to_end(&mut bytes).unwrap();
                assert_eq!(&bytes, b"hello");
            } else {
                assert!(response.is_err());
                if rc != 0 {
                    assert!(response
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("test HTTP callback failure"));
                    CimplError::take_last();
                }
            }
        }
    }

    unsafe extern "C" fn capture_timeout(
        context: *mut c_void,
        request: *const C2paHttpRequest,
        response: *mut C2paHttpResponse,
    ) -> c_int {
        unsafe {
            *(context as *mut u64) = (*request).timeout_ms;
            (*response).status = 200;
        }
        0
    }

    #[test]
    fn test_http_resolver_callback_receives_timeout_ms() {
        use std::time::Duration;

        use c2pa::http::{RequestTimeout, SyncHttpResolver};

        for (timeout, expected) in [
            (None, 0),
            (Some(Duration::from_millis(2_000)), 2_000),
            (Some(Duration::from_micros(1)), 1),
            (Some(Duration::from_micros(1_500)), 2),
            (Some(Duration::MAX), u64::MAX),
        ] {
            let mut seen = u64::MAX - 1;
            let resolver = C2paHttpResolver {
                context: &mut seen as *mut u64 as *const c_void,
                callback: capture_timeout,
            };
            let mut request = c2pa::http::http::Request::get("https://example.com/manifest");
            if let Some(timeout) = timeout {
                request = request.extension(RequestTimeout(timeout));
            }
            let response = resolver.http_resolve(request.body(Vec::new()).unwrap());
            assert_eq!(response.unwrap().status(), 200);
            assert_eq!(seen, expected);
        }
    }

    #[test]
    fn test_http_body_drop_before_eof() {
        let response = malloc_http_response(200, b"hello");
        let mut response = unsafe { response.into_http_response() }.unwrap();
        let mut byte = [0];
        assert_eq!(response.body_mut().read(&mut byte).unwrap(), 1);
        assert_eq!(&byte, b"h");
    }

    fn setup_builder_with_context_signer() -> *mut C2paBuilder {
        unsafe {
            let settings = c2pa_settings_new();
            assert!(!settings.is_null());
            let data = CString::new(include_str!(fixture_path!("test_settings.json"))).unwrap();
            let format = CString::new("json").unwrap();
            assert_eq!(
                c2pa_settings_update_from_string(settings, data.as_ptr(), format.as_ptr()),
                0
            );
            let context_builder = c2pa_context_builder_new();
            assert!(!context_builder.is_null());
            assert_eq!(
                c2pa_context_builder_set_settings(context_builder, settings),
                0
            );
            let context = c2pa_context_builder_build(context_builder);
            assert!(!context.is_null());
            let builder = c2pa_builder_from_context(context);
            assert!(!builder.is_null());
            assert_eq!(c2pa_free(settings.cast()), 0);
            assert_eq!(c2pa_free(context.cast()), 0);
            builder
        }
    }

    #[test]
    fn test_c2pa_builder_sign_context_returned_bytes() {
        let builder = setup_builder_with_context_signer();
        let format = CString::new("image/jpeg").unwrap();
        let mut source = TestStream::new(include_bytes!(fixture_path!("IMG_0003.jpg")).to_vec());
        let mut dest = TestStream::new(Vec::new());
        let mut bytes = std::ptr::null();
        unsafe {
            let len = c2pa_builder_sign_context(
                builder,
                format.as_ptr(),
                source.as_ptr(),
                dest.as_ptr(),
                &mut bytes,
            );
            assert_returned_bytes_and_free(bytes, len);
            assert_eq!(c2pa_free(builder.cast()), 0);
        }
    }

    #[test]
    fn test_c2pa_builder_placeholder_returned_bytes() {
        let builder = setup_builder_with_context_signer();
        let format = CString::new("image/jpeg").unwrap();
        let mut bytes = std::ptr::null();
        unsafe {
            let len = c2pa_builder_placeholder(builder, format.as_ptr(), &mut bytes);
            assert_returned_bytes_and_free(bytes, len);
            assert_eq!(c2pa_free(builder.cast()), 0);
        }
    }

    #[test]
    fn test_remote_manifest_timeout_reaches_c_callback() {
        for (setting, expected) in [(None, 10_000), (Some("2500"), 2_500)] {
            let mut seen = 0u64;
            let builder = unsafe { c2pa_context_builder_new() };
            if let Some(setting) = setting {
                let settings = unsafe { c2pa_settings_new() };
                let path = CString::new("core.http_request_timeout_in_ms").unwrap();
                let value = CString::new(setting).unwrap();
                assert_eq!(
                    unsafe { c2pa_settings_set_value(settings, path.as_ptr(), value.as_ptr()) },
                    0
                );
                assert_eq!(
                    unsafe { c2pa_context_builder_set_settings(builder, settings) },
                    0
                );
                assert_eq!(unsafe { c2pa_free(settings as *const c_void) }, 0);
            }
            let resolver = unsafe {
                c2pa_http_resolver_create(&mut seen as *mut u64 as *const c_void, capture_timeout)
            };
            assert_eq!(
                unsafe { c2pa_context_builder_set_http_resolver(builder, resolver) },
                0
            );
            let context = unsafe { c2pa_context_builder_build(builder) };
            assert!(!context.is_null());

            let mut stream = TestStream::new(include_bytes!(fixture_path!("cloud.jpg")).to_vec());
            let format = CString::new("image/jpeg").unwrap();
            let reader = unsafe {
                c2pa_reader_with_stream(
                    c2pa_reader_from_context(context),
                    format.as_ptr(),
                    stream.as_ptr(),
                )
            };
            if !reader.is_null() {
                assert_eq!(unsafe { c2pa_free(reader as *const c_void) }, 0);
            }
            assert_eq!(unsafe { c2pa_free(context as *const c_void) }, 0);
            assert!(
                (expected - 100..=expected).contains(&seen),
                "expected about {expected} ms, got {seen}"
            );
        }
    }

    /// Helper to create a signer and builder for testing
    /// Returns (signer, builder)
    fn setup_signer_and_builder_for_signing_tests() -> (*mut C2paSigner, *mut C2paBuilder) {
        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let alg = CString::new("Ed25519").unwrap();
        let sign_cert = CString::new(certs).unwrap();
        let private_key = CString::new(private_key).unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(!signer.is_null());

        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        (signer, builder)
    }

    #[test]
    fn test_ed25519_sign() {
        let bytes = b"test";
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let private_key = CString::new(private_key).unwrap();
        let signature =
            unsafe { c2pa_ed25519_sign(bytes.as_ptr(), bytes.len(), private_key.as_ptr()) };
        assert!(!signature.is_null());
        unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_signer_from_info() {
        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let alg = CString::new("Ed25519").unwrap();
        let sign_cert = CString::new(certs).unwrap();
        let private_key = CString::new(private_key).unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(!signer.is_null());
        unsafe { assert_eq!(c2pa_free(signer as *const c_void), 0) };
    }

    #[test]
    fn test_signer_from_info_bad_alg() {
        let alg = CString::new("BadAlg").unwrap();
        let sign_cert = CString::new("certs").unwrap();
        let private_key = CString::new("private_key").unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(signer.is_null());
        let error = unsafe { c2pa_error() };
        let error_owned = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        let error = error_owned;
        assert_eq!(error.to_str().unwrap(), "Other: Invalid signing algorithm");
    }

    #[test]
    fn test_set_signer_leaves_signer_alone_when_builder_is_invalid() {
        // A signer must be usable even after being called on a broken builder.
        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let alg = CString::new("Ed25519").unwrap();
        let sign_cert = CString::new(certs).unwrap();
        let private_key = CString::new(private_key).unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(!signer.is_null());

        // On purpose untracked to trigger an error.
        let bogus_builder = 0xdead_beef_usize as *mut C2paContextBuilder;
        let result = unsafe { c2pa_context_builder_set_signer(bogus_builder, signer) };
        assert_eq!(result, -1, "an invalid builder must be rejected");

        // Signer must still be usable.
        assert_eq!(
            unsafe { c2pa_free(signer as *const c_void) },
            0,
            "signer must still be freeable after the builder was rejected"
        );
    }

    #[test]
    fn test_failing_callback_leaves_handles_alone() {
        unsafe extern "C" fn failing_read(
            _ctx: *mut StreamContext,
            _data: *mut u8,
            _len: isize,
        ) -> isize {
            -1
        }
        unsafe extern "C" fn noop_seek(
            _ctx: *mut StreamContext,
            _offset: isize,
            _mode: C2paSeekMode,
        ) -> isize {
            0
        }
        unsafe extern "C" fn noop_write(
            _ctx: *mut StreamContext,
            _data: *const u8,
            len: isize,
        ) -> isize {
            len
        }
        unsafe extern "C" fn noop_flush(_ctx: *mut StreamContext) -> isize {
            0
        }

        let context = box_tracked!(()) as *mut StreamContext;
        let source =
            unsafe { c2pa_create_stream(context, failing_read, noop_seek, noop_write, noop_flush) };
        let mut dest_stream = TestStream::new(Vec::new());

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source,
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert_eq!(result, -1, "sign should have failed");

        assert!(checkout_exclusive::<C2paBuilder>(builder).is_ok());
        assert!(checkout_exclusive::<C2paSigner>(signer).is_ok());
        assert_eq!(unsafe { c2pa_free(source as *const c_void) }, 0);
        assert_eq!(unsafe { c2pa_free(builder as *const c_void) }, 0);
        assert_eq!(unsafe { c2pa_free(signer as *const c_void) }, 0);
    }

    #[test]
    fn test_sign_with_info() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::DigitalCreation,
            )
        };
        assert_eq!(result, 0);

        let action_json = CString::new(
            r#"{
            "action": "com.example.test-action",
            "parameters": {
                "key1": "value1",
                "key2": "value2"
            }
        }"#,
        )
        .unwrap();

        let result = unsafe { c2pa_builder_add_action(builder, action_json.as_ptr()) };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(
            result > 0,
            "signing failed: {:?}",
            CimplError::last_message()
        );
        assert!(!manifest_bytes_ptr.is_null());

        dest_stream.stream_mut().rewind().unwrap();
        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(
            !reader.is_null(),
            "reader creation failed: {:?}",
            CimplError::last_message()
        );
        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        assert_eq!(unsafe { c2pa_free(json as *const c_void) }, 0);
        let json_content = json_str.to_str().unwrap();
        assert!(json_content.contains("manifest"));
        assert!(json_content.contains("c2pa.created"));
        assert!(json_content.contains("com.example.test-action"));

        unsafe {
            assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
        unsafe { assert_eq!(c2pa_free(signer as *const c_void), 0) };
    }

    #[test]
    #[cfg(feature = "unstable_asset_io")]
    fn test_tiff_stream_signing_with_signed_ingredient() {
        let mut ingredient_source =
            TestStream::new(include_bytes!(fixture_path!("IMG_0003.jpg")).to_vec());
        let mut ingredient_stream = TestStream::new(Vec::new());
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();
        let mut ingredient_manifest = std::ptr::null();
        unsafe {
            assert_eq!(
                c2pa_builder_set_intent(
                    builder,
                    C2paBuilderIntent::Create,
                    C2paDigitalSourceType::DigitalCreation,
                ),
                0
            );
            let len = c2pa_builder_sign(
                builder,
                c"image/jpeg".as_ptr(),
                ingredient_source.as_ptr(),
                ingredient_stream.as_ptr(),
                signer,
                &mut ingredient_manifest,
            );
            assert!(len > 0, "{:?}", CimplError::last_message());
            assert_eq!(c2pa_free(ingredient_manifest.cast()), 0);
            assert_eq!(c2pa_free(builder.cast()), 0);
            assert_eq!(c2pa_free(signer.cast()), 0);
        }
        let ingredient_label = {
            let mut stream = ingredient_stream.stream_mut();
            stream.rewind().unwrap();
            c2pa::Reader::default()
                .with_stream("image/jpeg", &mut *stream)
                .expect("read signed JPEG ingredient")
                .active_label()
                .expect("signed ingredient label")
                .to_owned()
        };
        let fixtures: [(&str, &[u8]); 3] = [
            (
                "TUSCANY.TIF",
                include_bytes!("../../sdk/tests/fixtures/TUSCANY.TIF"),
            ),
            (
                "test.tiff",
                include_bytes!("../../sdk/tests/fixtures/test.tiff"),
            ),
            (
                "MultiPage.tif",
                include_bytes!("../../sdk/tests/fixtures/MultiPage.tif"),
            ),
        ];
        for (name, bytes) in fixtures {
            for format in ["tif", "tiff", "image/tiff"] {
                let (signer, builder) = setup_signer_and_builder_for_signing_tests();
                let mut source = TestStream::new(bytes.to_vec());
                let mut output = TestStream::new(Vec::new());
                let format_c = CString::new(format).unwrap();
                ingredient_stream.stream_mut().rewind().unwrap();
                let mut manifest = std::ptr::null();
                unsafe {
                    assert_eq!(
                        c2pa_builder_set_intent(
                            builder,
                            C2paBuilderIntent::Edit,
                            C2paDigitalSourceType::Empty,
                        ),
                        0
                    );
                    assert_eq!(
                        c2pa_builder_add_ingredient_from_stream(
                            builder,
                            c"{\"title\":\"Signed JPEG ingredient\"}".as_ptr(),
                            c"image/jpeg".as_ptr(),
                            ingredient_stream.as_ptr(),
                        ),
                        0,
                        "{name}/{format}: {:?}",
                        CimplError::last_message()
                    );
                    let len = c2pa_builder_sign(
                        builder,
                        format_c.as_ptr(),
                        source.as_ptr(),
                        output.as_ptr(),
                        signer,
                        &mut manifest,
                    );
                    assert!(len > 0, "{name}/{format}: {:?}", CimplError::last_message());
                    assert_eq!(c2pa_free(manifest.cast()), 0);
                    assert_eq!(c2pa_free(builder.cast()), 0);
                    assert_eq!(c2pa_free(signer.cast()), 0);
                }
                let mut stream = output.stream_mut();
                stream.rewind().unwrap();
                let reader = c2pa::Reader::default()
                    .with_stream(format, &mut *stream)
                    .expect("read embedded TIFF manifest");
                let active = reader.active_manifest().expect("embedded active manifest");
                assert!(
                    active.ingredients().iter().any(|ingredient| {
                        ingredient.active_manifest() == Some(ingredient_label.as_str())
                    }),
                    "{name}/{format}: missing signed ingredient reference"
                );
                assert!(
                    reader.manifests().contains_key(&ingredient_label),
                    "{name}/{format}: missing ingredient manifest"
                );
                assert_ne!(
                    reader.validation_state(),
                    c2pa::ValidationState::Invalid,
                    "{name}/{format}: {:?}",
                    reader.validation_results()
                );
                println!("{name}/{format}: embedded manifest and signed ingredient validated");
            }
        }
    }

    #[test]
    fn builder_create_intent_digital_creation_and_sign() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        // The create intent requires needs a digital source type
        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::DigitalCreation,
            )
        };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let _ = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };

        // Verify we can read the signed data back
        dest_stream.stream_mut().rewind().unwrap();
        let format = CString::new("image/jpeg").unwrap();

        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());

        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        let json_content = json_str.to_str().unwrap();

        assert!(json_content.contains("c2pa.created"));
        // Verify the digital source type was used
        assert!(json_content.contains("digitalSourceType"));
        assert!(json_content.contains("digitalCreation"));
        // Verify there is only one c2pa.created action
        assert_eq!(
            json_content.matches("\"action\": \"c2pa.created\"").count(),
            1
        );

        unsafe {
            assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0);
            assert_eq!(c2pa_free(builder as *const c_void), 0);
            assert_eq!(c2pa_free(signer as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
    }

    #[test]
    fn builder_create_intent_empty_and_sign() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        // The create intent requires needs a digital source type
        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::Empty,
            )
        };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let _ = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };

        // Verify we can read the signed data back
        dest_stream.stream_mut().rewind().unwrap();
        let format = CString::new("image/jpeg").unwrap();

        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        let json_content = json_str.to_str().unwrap();

        assert!(json_content.contains("c2pa.created"));
        // Verify the digital source type we picked was used
        assert!(json_content.contains("digitalsourcetype/empty"));

        unsafe {
            assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0);
            assert_eq!(c2pa_free(builder as *const c_void), 0);
            assert_eq!(c2pa_free(signer as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
    }

    #[test]
    fn builder_edit_intent_and_sign() {
        // Use an already-signed image as the source for editing
        let signed_source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut source_stream = TestStream::new(signed_source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        // Edit intent will extract the parent ingredient from source
        // (Digital source type is ignored in the case of the edit intent)
        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Edit,
                C2paDigitalSourceType::Empty,
            )
        };
        assert_eq!(result, 0);

        // Verify we can read the signed data back
        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let _ = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };

        dest_stream.stream_mut().rewind().unwrap();
        let format = CString::new("image/jpeg").unwrap();

        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        let json_content = json_str.to_str().unwrap();

        assert!(json_content.contains("c2pa.opened"));
        // Verify the digital source type parameter was ignored for Edit intent
        // and no "empty" source type appears in the JSON
        assert!(!json_content.contains("digitalsourcetype/empty"));

        unsafe {
            assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0);
            assert_eq!(c2pa_free(builder as *const c_void), 0);
            assert_eq!(c2pa_free(signer as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
    }

    #[test]
    fn test_c2pa_builder_no_embed_null() {
        let builder: *mut c2pa::Builder = std::ptr::null_mut();
        unsafe { c2pa_builder_set_no_embed(builder) };
    }

    #[test]
    fn test_c2pa_builder_set_remote_url_null() {
        let builder: *mut c2pa::Builder = std::ptr::null_mut();
        let remote_url = CString::new("https://example.com").unwrap();
        let result = unsafe { c2pa_builder_set_remote_url(builder, remote_url.as_ptr()) };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_owned = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        let error = error_owned;
        assert_eq!(error.to_str().unwrap(), "NullParameter: builder_ptr");
    }

    #[test]
    fn test_c2pa_builder_signs_with_configured_label() {
        let image_to_sign = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(image_to_sign.to_vec());
        let mut dest_stream = TestStream::new(Vec::new());
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Edit,
                C2paDigitalSourceType::Empty,
            )
        };
        let configured_label =
            CString::new("urn:c2pa:00000000-0000-4000-8000-000000000000").unwrap();
        assert_eq!(
            unsafe { c2pa_builder_set_label(builder, configured_label.as_ptr()) },
            0
        );

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let sign_result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(
            sign_result > 0,
            "signing failed: {:?}",
            CimplError::last_message()
        );

        dest_stream.stream_mut().rewind().unwrap();
        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(!reader.is_null());
        let reader_json_ptr = unsafe { c2pa_reader_json(reader) };
        assert!(!reader_json_ptr.is_null());
        let reader_json_str = unsafe { CStr::from_ptr(reader_json_ptr) }.to_owned();
        unsafe { c2pa_free(reader_json_ptr as *const c_void) };
        let reader_json: serde_json::Value =
            serde_json::from_str(reader_json_str.to_str().unwrap()).unwrap();
        assert_eq!(
            reader_json["active_manifest"],
            "urn:c2pa:00000000-0000-4000-8000-000000000000"
        );

        unsafe {
            assert_returned_bytes_and_free(manifest_bytes_ptr, sign_result);
            c2pa_free(reader as *mut c_void);
            c2pa_free(builder as *mut c_void);
            c2pa_free(signer as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_builder_archive_roundtrips_configured_label() {
        let context = unsafe { c2pa_context_new() };
        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());
        let configured_label =
            CString::new("urn:c2pa:00000000-0000-4000-8000-000000000000").unwrap();
        assert_eq!(
            unsafe { c2pa_builder_set_label(builder, configured_label.as_ptr()) },
            0
        );

        let mut builder_archive_stream = TestStream::new(Vec::new());
        let to_archive_result =
            unsafe { c2pa_builder_to_archive(builder, builder_archive_stream.as_ptr()) };
        assert_eq!(to_archive_result, 0, "{:?}", CimplError::last_message());
        unsafe { c2pa_free(builder as *mut c_void) };

        builder_archive_stream.stream_mut().rewind().unwrap();
        let builder_to_load = unsafe { c2pa_builder_from_context(context) };
        let loaded_builder =
            unsafe { c2pa_builder_with_archive(builder_to_load, builder_archive_stream.as_ptr()) };
        assert!(
            !loaded_builder.is_null(),
            "{:?}",
            CimplError::last_message()
        );

        let mut label_from_archive: *mut c_char = std::ptr::null_mut();
        let get_label_result =
            unsafe { c2pa_builder_label(loaded_builder, &mut label_from_archive) };
        assert_eq!(get_label_result, 1);
        assert!(!label_from_archive.is_null());
        let label_from_archive_owned = unsafe { CStr::from_ptr(label_from_archive) }.to_owned();
        unsafe { c2pa_free(label_from_archive as *const c_void) };
        assert_eq!(
            label_from_archive_owned.to_str().unwrap(),
            "urn:c2pa:00000000-0000-4000-8000-000000000000"
        );

        unsafe { c2pa_free(loaded_builder as *mut c_void) };
        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_builder_no_embed() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        unsafe { c2pa_builder_set_no_embed(builder) };
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_version() {
        let version = unsafe { c2pa_version() };
        assert!(!version.is_null());
        let version_str = unsafe { CStr::from_ptr(version) }.to_owned();
        unsafe { c2pa_free(version as *const c_void) };
        assert!(!version_str.to_str().unwrap().is_empty());
    }

    #[test]
    fn test_identity_signer_and_signer_consumed_together_or_left_together() {
        // untrack_owned is irreversible.
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();
        let empty: [*const c_char; 1] = [std::ptr::null()];

        let out =
            unsafe { c2pa_identity_signer_create(signer, signer, empty.as_ptr(), empty.as_ptr()) };
        assert!(out.is_null(), "one signer cannot fill both roles");

        // Nothing got invalidated.
        assert!(
            unsafe { c2pa_signer_reserve_size(signer) } > 0,
            "the signer was destroyed by a call that reported failure: {:?}",
            unsafe { CStr::from_ptr(c2pa_error()) }
        );
        assert_eq!(
            unsafe { c2pa_free(signer as *mut c_void) },
            0,
            "the caller's handle must still be freeable"
        );

        unsafe { c2pa_free(builder as *mut c_void) };
    }

    #[test]
    fn test_c2pa_error_no_error() {
        let error = unsafe { c2pa_error() };
        assert!(!error.is_null());
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "");
    }

    #[test]
    fn test_c2pa_error_preserves_handle_error_prefixes() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let reader_json = unsafe { c2pa_reader_json(settings as *mut C2paReader) };
        assert!(reader_json.is_null());
        let expected = format!("Other: WrongPointerType: 0x{:x}", settings as usize);
        for _ in 0..2 {
            let error = unsafe { c2pa_error() };
            assert!(!error.is_null());
            let message = unsafe { CStr::from_ptr(error) }.to_owned();
            assert_eq!(unsafe { c2pa_free(error as *const c_void) }, 0);
            assert_eq!(message.to_str().unwrap(), expected);
        }

        assert_eq!(unsafe { c2pa_free(settings as *const c_void) }, 0);
        assert_eq!(unsafe { c2pa_free(settings as *const c_void) }, -1);
        let expected = format!("Other: UntrackedPointer: 0x{:x}", settings as usize);
        for _ in 0..2 {
            let error = unsafe { c2pa_error() };
            assert!(!error.is_null());
            let message = unsafe { CStr::from_ptr(error) }.to_owned();
            assert_eq!(unsafe { c2pa_free(error as *const c_void) }, 0);
            assert_eq!(message.to_str().unwrap(), expected);
        }
    }

    #[test]
    #[cfg_attr(
        not(feature = "http"),
        ignore = "fetches a remote manifest over the network"
    )]
    fn test_c2pa_reader_remote_url() {
        let mut stream = TestStream::new(include_bytes!(fixture_path!("cloud.jpg")).to_vec());

        let format = CString::new("image/jpeg").unwrap();
        let result =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        if result.is_null() {
            if let Some(msg) = CimplError::last_message() {
                panic!("Reader creation failed: {}", msg);
            } else {
                panic!("Reader creation failed with no error message");
            }
        }
        assert!(!result.is_null());
        let remote_url = unsafe { c2pa_reader_remote_url(result) };
        assert!(!remote_url.is_null());
        let remote_url = unsafe { std::ffi::CStr::from_ptr(remote_url) };
        assert_eq!(remote_url, c"https://cai-manifests.adobe.com/manifests/adobe-urn-uuid-5f37e182-3687-462e-a7fb-573462780391");
        unsafe { assert_eq!(c2pa_free(result as *const c_void), 0) };
    }

    // cargo test test_reader_file_with_wrong_label -- --nocapture
    #[test]
    fn test_reader_file_with_wrong_label() {
        let mut stream = TestStream::new(
            include_bytes!(fixture_path!("adobe-20220124-E-clm-CAICAI.jpg")).to_vec(),
        );

        let format = CString::new("image/jpeg").unwrap();
        let result: *mut C2paReader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!result.is_null());
        unsafe { assert_eq!(c2pa_free(result as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_reader_with_stream_null_format() {
        let mut stream = TestStream::new(Vec::new());

        let result = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), std::ptr::null(), stream.as_ptr())
        };
        assert!(result.is_null());
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: format");
    }

    #[test]
    fn test_c2pa_reader_with_stream_cawg() {
        // This fixture's identity claims aggregation (ICA) credential is signed
        // by a `did:jwk` issuer. ICA issuers are untrusted by default, so we must
        // add that issuer to `trust.anchors[n].trusted_ica_issuers` for the credential
        // to be reported as valid. You can do this by adding to the trust list anchors.
        let builder = unsafe { c2pa_context_builder_new() };
        let settings = unsafe { c2pa_settings_new() };

        let format = CString::new("json").unwrap();
        let value = CString::new(
            r#"{
                "trust": {
                    "anchors": [
                        {
                            "trust_anchors": "",
                            "trust_uri": "custom_ica_trust_anchor",
                            "trust_kind": "cawg",
                            "trusted_ica_issuers": ["did:jwk:eyJhbGciOiJFZERTQSIsImt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiTXA1LTBlODNuTmdRaGRoQlc4UnNoa2p5OTBzYTFBOUpJemtJdGNEcUN1SSJ9"] 
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, value.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        let result = unsafe { c2pa_context_builder_set_settings(builder, settings) };
        assert_eq!(result, 0);

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        let reader = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader.is_null());

        let source_image = include_bytes!(
            "../../sdk/src/identity/tests/fixtures/claim_aggregation/ica_validation/success.jpg"
        );
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();
        let configured_reader =
            unsafe { c2pa_reader_with_stream(reader, format.as_ptr(), stream.as_ptr()) };
        assert!(!configured_reader.is_null());

        let json = unsafe { c2pa_reader_json(configured_reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        assert!(json_str.to_str().unwrap().contains("Silly Cats 929"));
        assert!(json_str
            .to_str()
            .unwrap()
            .contains("cawg.ica.credential_valid"));

        unsafe {
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
            assert_eq!(c2pa_free(configured_reader as *const c_void), 0);
        };
    }

    #[test]
    fn test_c2pa_reader_with_stream_from_context() {
        // Create a context with custom settings
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let json = CString::new(r#"{"verify": {"verify_after_sign": true}}"#).unwrap();
        let format = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, json.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        let result = unsafe { c2pa_context_builder_set_settings(builder, settings) };
        assert_eq!(result, 0);

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        // Create a reader from the context
        let reader = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader.is_null());

        // Create a stream with test image data
        let source_image = include_bytes!(fixture_path!("adobe-20220124-E-clm-CAICAI.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());

        // Use with_stream to configure the reader
        let format = CString::new("image/jpeg").unwrap();
        let configured_reader =
            unsafe { c2pa_reader_with_stream(reader, format.as_ptr(), stream.as_ptr()) };
        assert!(!configured_reader.is_null());

        // Note: we don't verify that `reader` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        // Verify we can read the manifest
        let json = unsafe { c2pa_reader_json(configured_reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        let json_content = json_str.to_str().unwrap();
        // Verify the manifest has expected content (the fixture contains Adobe claims)
        assert!(
            json_content.contains("claim") || json_content.contains("manifest"),
            "Expected manifest content in JSON"
        );

        unsafe {
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
            c2pa_free(configured_reader as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_reader_with_manifest_data_and_stream() {
        // Sign an image to get manifest bytes
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let mut dest_stream = TestStream::new(Vec::new());

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::Empty,
            )
        };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();

        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(result > 0, "Signing should succeed");
        assert!(
            !manifest_bytes_ptr.is_null(),
            "Manifest bytes should be returned"
        );
        let manifest_size = result as usize;

        // Create a context and reader from it
        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());

        let reader = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader.is_null());

        // Consume the reader with manifest data and stream
        let mut validation_stream = TestStream::new(source_image.to_vec());
        let configured_reader = unsafe {
            c2pa_reader_with_manifest_data_and_stream(
                reader,
                format.as_ptr(),
                validation_stream.as_ptr(),
                manifest_bytes_ptr,
                manifest_size,
            )
        };
        assert!(
            !configured_reader.is_null(),
            "Reader should be configured with manifest data and stream"
        );

        // Note: we don't verify that `reader` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        // Verify we can read the manifest
        let json = unsafe { c2pa_reader_json(configured_reader) };
        assert!(!json.is_null(), "Should be able to get JSON from reader");

        unsafe {
            c2pa_free(json as *const c_void);
            c2pa_free(configured_reader as *const c_void);
            c2pa_free(manifest_bytes_ptr as *const c_void);
            c2pa_free(builder as *const c_void);
            c2pa_free(signer as *const c_void);
            c2pa_free(context as *const c_void);
        }
    }

    #[test]
    fn test_c2pa_reader_json_null_reader() {
        let result = unsafe { c2pa_reader_json(std::ptr::null_mut()) };
        assert!(result.is_null());
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: reader_ptr");
    }

    #[test]
    fn test_c2pa_builder_add_resource_null_uri() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        let mut stream = TestStream::new(Vec::new());
        let result =
            unsafe { c2pa_builder_add_resource(builder, std::ptr::null(), stream.as_ptr()) };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: uri");
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_builder_to_archive_null_stream() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        let result = unsafe { c2pa_builder_to_archive(builder, std::ptr::null_mut()) };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: stream");
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_builder_add_ingredient_from_archive_null_stream() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        let result =
            unsafe { c2pa_builder_add_ingredient_from_archive(builder, std::ptr::null_mut()) };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: stream");
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_builder_add_ingredient_from_archive_null_builder() {
        let archive_bytes = include_bytes!(fixture_path!("cloud.jpg"));
        let mut stream = TestStream::new(archive_bytes.to_vec());
        let result = unsafe {
            c2pa_builder_add_ingredient_from_archive(std::ptr::null_mut(), stream.as_ptr())
        };
        assert_eq!(result, -1);
    }

    #[test]
    fn test_c2pa_builder_write_ingredient_archive_null_stream() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        let ingredient_id = CString::new("test-ingredient").unwrap();
        let result = unsafe {
            c2pa_builder_write_ingredient_archive(
                builder,
                ingredient_id.as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: stream");
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_builder_write_ingredient_archive_null_ingredient_id() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());
        let archive_bytes = vec![0u8; 0];
        let mut stream = TestStream::new(archive_bytes);
        let result = unsafe {
            c2pa_builder_write_ingredient_archive(builder, std::ptr::null(), stream.as_ptr())
        };
        assert_eq!(result, -1);
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: ingredient_id");
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
    }

    #[test]
    fn test_c2pa_builder_read_supported_mime_types() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_builder_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        assert_eq!(count, C2paBuilder::supported_mime_types().len());
        unsafe { c2pa_free_string_array(mime_types, count) };
    }

    #[test]
    fn test_c2pa_reader_read_supported_mime_types() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        assert_eq!(count, C2paReader::supported_mime_types().len());
        unsafe { c2pa_free_string_array(mime_types, count) };
    }

    #[test]
    fn test_string_array_survives_double_free() {
        // The array is registry-tracked, so a second free is a recorded error.
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        assert!(count > 0);

        unsafe { c2pa_free_string_array(mime_types, count) };
        unsafe { c2pa_free_string_array(mime_types, count) };
    }

    #[test]
    fn test_string_array_frees_each_string() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        let first_string = unsafe { *mime_types };
        assert!(!first_string.is_null());

        unsafe { c2pa_free_string_array(mime_types, count) };
        assert_eq!(
            unsafe { c2pa_free(first_string as *mut c_void) },
            -1,
            "the array free must have already freed its strings"
        );
    }

    #[test]
    fn test_string_freed_individually_then_array() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        assert!(count > 0);
        let first_string = unsafe { *mime_types };
        assert_eq!(unsafe { c2pa_free(first_string as *mut c_void) }, 0);

        unsafe { c2pa_free_string_array(mime_types, count) };
    }

    #[test]
    fn test_free_string_array_ignores_count() {
        // Check that the field left for ABI compatibility causes no side-effect.
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        unsafe { c2pa_free_string_array(mime_types, count + 5) };
        // Freed for real despite the bogus count: a second free is rejected.
        assert_eq!(unsafe { c2pa_free(mime_types as *mut c_void) }, -1);
    }

    #[test]
    fn test_c2pa_free_works_on_string_array() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        let first_string = unsafe { *mime_types };

        assert_eq!(unsafe { c2pa_free(mime_types as *mut c_void) }, 0);
        assert_eq!(unsafe { c2pa_free(first_string as *mut c_void) }, -1);
    }

    #[test]
    fn test_concurrent_string_array_frees_do_not_crash() {
        let mut count = 0;
        let mime_types = unsafe { c2pa_reader_supported_mime_types(&mut count) };
        assert!(!mime_types.is_null());
        let addr = mime_types as usize;

        let results: Vec<i32> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| scope.spawn(move || unsafe { c2pa_free(addr as *mut c_void) }))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            results.iter().filter(|&&r| r == 0).count(),
            1,
            "only one free should run"
        );
    }

    #[test]
    fn test_c2pa_free_string_array_with_nullptr() {
        assert!(catch_unwind(|| {
            unsafe {
                c2pa_free_string_array(std::ptr::null_mut(), 0);
            }
        })
        .is_ok());
    }

    #[test]
    fn test_c2pa_free_string_array_rejects_untracked_array() {
        // An unknown array is rejected by the registry.
        let mut ptrs = vec![to_c_string("image/jpeg".to_string())];
        let string = ptrs[0];
        assert!(!string.is_null());
        let count = ptrs.len();
        let ptr = ptrs.as_mut_ptr() as *const *const c_char;

        assert!(catch_unwind(|| {
            unsafe {
                c2pa_free_string_array(ptr, count);
            }
        })
        .is_ok());

        assert_eq!(unsafe { c2pa_free(string as *mut c_void) }, 0);
        drop(ptrs);
    }

    fn sign_with_callback(callback: SignerCallback, data: &[u8]) -> c2pa::Result<Vec<u8>> {
        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let certs_cstr = CString::new(certs).unwrap();
        let signer_ptr = unsafe {
            c2pa_signer_create(
                std::ptr::null(),
                callback,
                C2paSigningAlg::Ed25519,
                certs_cstr.as_ptr(),
                std::ptr::null(),
            )
        };
        assert!(!signer_ptr.is_null());

        let signer = checkout_shared::<C2paSigner>(signer_ptr).expect("valid signer handle");
        let result = signer.signer.sign(data);
        drop(signer);

        assert_eq!(unsafe { c2pa_free(signer_ptr as *const c_void) }, 0);
        result
    }

    #[test]
    fn test_callback_signer_rejects_negative_size() {
        extern "C" fn callback(
            _context: *const (),
            _data: *const c_uchar,
            _len: usize,
            _signed_bytes: *mut c_uchar,
            _signed_len: usize,
        ) -> isize {
            -1
        }

        assert!(matches!(
            sign_with_callback(callback, b"test"),
            Err(c2pa::Error::CoseSignature)
        ));
    }

    #[test]
    fn test_callback_signer_accepts_exact_capacity() {
        extern "C" fn callback(
            _context: *const (),
            _data: *const c_uchar,
            _len: usize,
            signed_bytes: *mut c_uchar,
            signed_len: usize,
        ) -> isize {
            unsafe { std::ptr::write_bytes(signed_bytes, 0xa5, signed_len) };
            signed_len.try_into().expect("test buffer fits in isize")
        }

        let signature = sign_with_callback(callback, b"test").expect("exact capacity is valid");
        assert_eq!(signature, vec![0xa5; 8]);
    }

    #[test]
    fn test_callback_signer_rejects_capacity_plus_one() {
        extern "C" fn callback(
            _context: *const (),
            _data: *const c_uchar,
            _len: usize,
            _signed_bytes: *mut c_uchar,
            signed_len: usize,
        ) -> isize {
            (signed_len + 1)
                .try_into()
                .expect("test buffer fits in isize")
        }

        let err = sign_with_callback(callback, b"test").unwrap_err();
        assert!(
            matches!(&err, c2pa::Error::BadParam(message) if message.contains("returned 9 bytes") && message.contains("capacity 8")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_callback_signer_rejects_isize_max_size() {
        extern "C" fn callback(
            _context: *const (),
            _data: *const c_uchar,
            _len: usize,
            _signed_bytes: *mut c_uchar,
            _signed_len: usize,
        ) -> isize {
            isize::MAX
        }

        let err = sign_with_callback(callback, b"test").unwrap_err();
        assert!(
            matches!(&err, c2pa::Error::BadParam(message) if message.contains("capacity 8")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_create_callback_signer() {
        extern "C" fn test_callback(
            _context: *const (),
            _data: *const c_uchar,
            _len: usize,
            _signed_bytes: *mut c_uchar,
            _signed_len: usize,
        ) -> isize {
            // Placeholder signer
            1
        }

        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let certs_cstr = CString::new(certs).unwrap();

        let signer = unsafe {
            c2pa_signer_create(
                std::ptr::null(),
                test_callback,
                C2paSigningAlg::Ed25519,
                certs_cstr.as_ptr(),
                std::ptr::null(),
            )
        };

        // verify signer is not null (aka could be created)
        assert!(!signer.is_null());

        unsafe { assert_eq!(c2pa_free(signer as *const c_void), 0) };
    }

    #[test]
    fn test_sign_with_callback_signer() {
        // Create an example callback that uses the Ed25519 signing function,
        // since we have it around. It is important a "real" callback returns -1 on error.
        extern "C" fn test_callback(
            _context: *const (),
            data: *const c_uchar,
            len: usize,
            signed_bytes: *mut c_uchar,
            signed_len: usize,
        ) -> isize {
            let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
            let private_key_cstr = match CString::new(private_key) {
                Ok(s) => s,
                Err(_) => return -1,
            };

            let signature = unsafe { c2pa_ed25519_sign(data, len, private_key_cstr.as_ptr()) };

            // This should not happen, but in a real callback implementation we should check
            if signature.is_null() {
                return -1;
            }

            let signature_len = 64;
            if signed_len < signature_len {
                // This should not happen either, but in a real callback implementation we should check
                unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
                return -1;
            }

            // Safe bounds validation for test callback
            let signature_slice =
                match unsafe { safe_slice_from_raw_parts(signature, signature_len, "signature") } {
                    Ok(slice) => slice,
                    Err(_) => {
                        unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
                        return -1;
                    }
                };

            // Validate signed_bytes bounds
            if !is_safe_buffer_size(signed_len, signed_bytes) {
                unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
                return -1;
            }

            let signed_slice = unsafe { std::slice::from_raw_parts_mut(signed_bytes, signed_len) };

            if signature_len <= signed_slice.len() {
                signed_slice[..signature_len].copy_from_slice(signature_slice);
            } else {
                unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
                return -1;
            }

            unsafe { assert_eq!(c2pa_free(signature as *const c_void), 0) };
            signature_len as isize
        }

        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let certs_cstr = CString::new(certs).unwrap();

        // Callback signer with a "real" callback that signs data
        let signer = unsafe {
            c2pa_signer_create(
                std::ptr::null(), // context
                test_callback,
                C2paSigningAlg::Ed25519,
                certs_cstr.as_ptr(),
                std::ptr::null(), // tsa_url
            )
        };

        assert!(!signer.is_null());

        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::Empty,
            )
        };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();

        // Data gets signed here using the callback
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(result > 0);

        // Verify we can read the signed data back
        dest_stream.stream_mut().rewind().unwrap();
        let format = CString::new("image/jpeg").unwrap();

        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        if reader.is_null() {
            if let Some(msg) = CimplError::last_message() {
                panic!("Reader creation failed: {}", msg);
            }
        }
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }.to_owned();
        unsafe { c2pa_free(json as *const c_void) };
        let json_content = json_str.to_str().unwrap();

        assert!(json_content.contains("manifest"));

        unsafe {
            assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
        unsafe { assert_eq!(c2pa_free(builder as *const c_void), 0) };
        unsafe { assert_eq!(c2pa_free(signer as *const c_void), 0) };
    }

    #[test]
    fn test_reader_from_stream_cawg_identity() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        let format = CString::new("toml").unwrap();
        let settings_data = CString::new(include_str!(
            "../tests/fixtures/trust/cawg_test_settings.toml"
        ))
        .unwrap();
        assert_eq!(
            unsafe {
                c2pa_settings_update_from_string(settings, settings_data.as_ptr(), format.as_ptr())
            },
            0
        );
        assert_eq!(
            unsafe { c2pa_context_builder_set_settings(builder, settings) },
            0
        );

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());
        let reader = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader.is_null());

        let image = include_bytes!("../../sdk/tests/fixtures/C_with_CAWG_data.jpg");
        let mut stream = TestStream::new(image.to_vec());
        let format = CString::new("image/jpeg").unwrap();
        let reader = unsafe { c2pa_reader_with_stream(reader, format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null());
        let json_str = unsafe { CStr::from_ptr(json) }
            .to_string_lossy()
            .into_owned();
        assert!(json_str.contains("cawg.identity"));
        assert!(json_str.contains("cawg.identity.well-formed"));

        unsafe {
            assert_eq!(c2pa_free(json as *const c_void), 0);
            assert_eq!(c2pa_free(settings as *const c_void), 0);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
    }

    #[test]
    fn test_c2pa_settings_new() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_update_from_json_string() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let json = CString::new(r#"{"verify": {"verify_after_sign": true}}"#).unwrap();
        let format = CString::new("json").unwrap();

        let result =
            unsafe { c2pa_settings_update_from_string(settings, json.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_update_from_toml_string() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let toml = CString::new(
            r#"
[verify]
verify_after_sign = true
"#,
        )
        .unwrap();
        let format = CString::new("toml").unwrap();

        let result =
            unsafe { c2pa_settings_update_from_string(settings, toml.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_update_from_string_invalid() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let invalid_json = CString::new(r#"{"verify": {"verify_after_sign": "#).unwrap();
        let format = CString::new("json").unwrap();

        let result = unsafe {
            c2pa_settings_update_from_string(settings, invalid_json.as_ptr(), format.as_ptr())
        };
        assert_ne!(result, 0); // Should fail with invalid JSON

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_set_value() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let path = CString::new("verify.verify_after_sign").unwrap();
        let value = CString::new("true").unwrap();

        let result = unsafe { c2pa_settings_set_value(settings, path.as_ptr(), value.as_ptr()) };
        assert_eq!(result, 0);

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_set_value_string() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        // Test setting array of strings which is a common string value type
        let path = CString::new("core.allowed_network_hosts").unwrap();
        let value = CString::new(r#"["example.com", "test.org"]"#).unwrap(); // JSON array of strings

        let result = unsafe { c2pa_settings_set_value(settings, path.as_ptr(), value.as_ptr()) };
        assert_eq!(result, 0);

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_set_value_number() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let path = CString::new("verify.max_memory_usage").unwrap();
        let value = CString::new("1000000").unwrap();

        let result = unsafe { c2pa_settings_set_value(settings, path.as_ptr(), value.as_ptr()) };
        assert_eq!(result, 0);

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_settings_set_value_invalid_json() {
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let path = CString::new("verify.verify_after_sign").unwrap();
        let invalid_value = CString::new("not valid json").unwrap(); // Not valid JSON

        let result =
            unsafe { c2pa_settings_set_value(settings, path.as_ptr(), invalid_value.as_ptr()) };
        assert_ne!(result, 0); // Should fail with invalid JSON

        unsafe { c2pa_free(settings as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_new() {
        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());
        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_new() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());
        unsafe { c2pa_free(builder as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_set_settings() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        // Update settings
        let json = CString::new(r#"{"verify": {"verify_after_sign": true}}"#).unwrap();
        let format = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, json.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        // Set settings on builder
        let result = unsafe { c2pa_context_builder_set_settings(builder, settings) };
        assert_eq!(result, 0);

        unsafe {
            c2pa_free(settings as *mut c_void);
            c2pa_free(builder as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_context_builder_build() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        let json = CString::new(r#"{"verify": {"verify_after_sign": true}}"#).unwrap();
        let format = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, json.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        let result = unsafe { c2pa_context_builder_set_settings(builder, settings) };
        assert_eq!(result, 0);

        // Build the context (consumes builder)
        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        // Note: we don't verify that `builder` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        unsafe {
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_context_builder_set_settings_multiple_times() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        // First settings
        let settings1 = unsafe { c2pa_settings_new() };
        assert!(!settings1.is_null());
        let json1 = CString::new(r#"{"verify": {"verify_after_sign": true}}"#).unwrap();
        let format = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings1, json1.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        let result = unsafe { c2pa_context_builder_set_settings(builder, settings1) };
        assert_eq!(result, 0);

        // Second settings (update builder again)
        let settings2 = unsafe { c2pa_settings_new() };
        assert!(!settings2.is_null());
        let json2 = CString::new(r#"{"verify": {"verify_after_sign": false}}"#).unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings2, json2.as_ptr(), format.as_ptr()) };
        assert_eq!(result, 0);

        let result = unsafe { c2pa_context_builder_set_settings(builder, settings2) };
        assert_eq!(result, 0);

        // Build context
        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        unsafe {
            c2pa_free(settings1 as *mut c_void);
            c2pa_free(settings2 as *mut c_void);
            c2pa_free(context as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_context_builder_with_full_config() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());

        // Load full settings from test file
        const SETTINGS: &str = include_str!("../../sdk/tests/fixtures/test_settings.json");
        let settings_str = CString::new(SETTINGS).unwrap();
        let format = CString::new("json").unwrap();
        let result = unsafe {
            c2pa_settings_update_from_string(settings, settings_str.as_ptr(), format.as_ptr())
        };
        assert_eq!(result, 0);

        // Apply to builder
        let result = unsafe { c2pa_context_builder_set_settings(builder, settings) };
        assert_eq!(result, 0);

        // Build context
        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        unsafe {
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_context_can_be_shared() {
        // Test that a context can be used to create multiple readers
        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());

        // Create multiple readers from the same context
        let reader1 = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader1.is_null());

        let reader2 = unsafe { c2pa_reader_from_context(context) };
        assert!(!reader2.is_null());

        // Context is still valid and can be reused
        unsafe {
            c2pa_free(reader1 as *mut c_void);
            c2pa_free(reader2 as *mut c_void);
            c2pa_free(context as *mut c_void);
        };
    }

    #[test]
    fn test_c2pa_free_works_for_all_types() {
        // Test that c2pa_free works for different object types
        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        let result = unsafe { c2pa_free(settings as *mut c_void) };
        assert_eq!(result, 0);

        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());
        let result = unsafe { c2pa_free(context as *mut c_void) };
        assert_eq!(result, 0);

        // Test with a string
        let test_str = CString::new("test").unwrap();
        let c_str = to_c_string(test_str.to_str().unwrap().to_string());
        assert!(!c_str.is_null());
        let result = unsafe { c2pa_free(c_str as *mut c_void) };
        assert_eq!(result, 0);
    }

    #[test]
    fn test_c2pa_reader_crjson_export_error() {
        use std::io::Cursor;

        use crate::error::IntoCimplError;

        // This CBOR ingredient decodes, but crJSON serialization rejects an
        // activeManifest without validationResults. Disable verification so the
        // malformed assertion reaches the real exporter.
        let context = Context::new()
            .with_settings(r#"{"verify":{"verify_after_sign":false,"verify_after_reading":false}}"#)
            .unwrap();
        let context = Arc::new(context);
        let mut builder = C2paBuilder::from_shared_context(&context);
        builder
            .add_assertion(
                "test.ingredient.xx",
                &serde_json::json!({
                    "relationship": "componentOf",
                    "activeManifest": {
                        "url": "self#jumbf=/c2pa/urn:uuid:00000000-0000-0000-0000-000000000000",
                        "alg": "sha256",
                        "hash": vec![0; 32]
                    }
                }),
            )
            .unwrap();
        let signer = create_signer::from_keys(
            include_bytes!(fixture_path!("certs/ed25519.pub")),
            include_bytes!(fixture_path!("certs/ed25519.pem")),
            SigningAlg::Ed25519,
            None,
        )
        .unwrap();
        let mut source = Cursor::new(include_bytes!(fixture_path!("IMG_0003.jpg")));
        let mut dest = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();
        // The generic assertion builder normalizes versioned labels. Replace
        // this equal-length label in the signed bytes to retain ingredient v3.
        let bytes = dest.get_mut();
        let offsets: Vec<_> = bytes
            .windows(b"test.ingredient.xx".len())
            .enumerate()
            .filter_map(|(i, value)| (value == b"test.ingredient.xx").then_some(i))
            .collect();
        assert!(!offsets.is_empty());
        for offset in offsets {
            bytes[offset..offset + b"c2pa.ingredient.v3".len()]
                .copy_from_slice(b"c2pa.ingredient.v3");
        }
        dest.rewind().unwrap();
        let reader = C2paReader::from_shared_context(&context)
            .with_stream("image/jpeg", dest)
            .unwrap();
        let export_error = reader.crjson_checked().unwrap_err();
        assert!(matches!(export_error, c2pa::Error::JsonError(_)));
        assert_eq!(
            export_error.to_string(),
            "Ingredient v3 activeManifest requires validationResults to be present"
        );
        let expected_error = export_error.into_cimpl_error().to_string();
        let reader = box_tracked!(reader);
        CimplError::take_last();

        let json = unsafe { c2pa_reader_crjson(reader) };
        let error = unsafe { c2pa_error() };
        let message = if error.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(error) }
                    .to_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        unsafe {
            c2pa_free(json as *const c_void);
            c2pa_free(error as *const c_void);
            c2pa_free(reader as *const c_void);
        }
        assert!(
            json.is_null(),
            "export failure must not return a JSON string"
        );
        assert_eq!(message.as_deref(), Some(expected_error.as_str()));
    }

    #[test]
    fn test_c2pa_reader_crjson_success() {
        let context = Context::new()
            .with_settings(r#"{"verify":{"verify_after_reading":false}}"#)
            .unwrap();
        let reader = C2paReader::from_context(context)
            .with_stream(
                "image/jpeg",
                std::io::Cursor::new(include_bytes!(fixture_path!("C.jpg"))),
            )
            .unwrap();

        // An ordinary empty reader is also a successful export, not an error.
        for (reader, has_manifests) in [(C2paReader::default(), false), (reader, true)] {
            let reader = box_tracked!(reader);
            CimplError::take_last();
            let json = unsafe { c2pa_reader_crjson(reader) };
            assert!(!json.is_null());
            assert!(CimplError::last_message().is_none());
            let value: serde_json::Value =
                serde_json::from_slice(unsafe { CStr::from_ptr(json) }.to_bytes()).unwrap();
            assert_eq!(value["jsonGenerator"]["name"], "c2pa-rs");
            assert_eq!(
                !value["manifests"].as_array().unwrap().is_empty(),
                has_manifests
            );
            unsafe {
                assert_eq!(c2pa_free(json as *const c_void), 0);
                assert_eq!(c2pa_free(reader as *const c_void), 0);
            }
        }
    }

    #[test]
    fn test_c2pa_reader_detailed_json() {
        use std::ffi::CStr;

        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        // Get detailed JSON
        let detailed_json = unsafe { c2pa_reader_detailed_json(reader) };
        assert!(!detailed_json.is_null());

        // Verify it's valid JSON and non-empty
        let json_str = unsafe { CStr::from_ptr(detailed_json).to_str().unwrap() };
        assert!(!json_str.is_empty(), "Detailed JSON should not be empty");

        let json_value: serde_json::Value = serde_json::from_str(json_str).unwrap();
        // Just verify it's a valid JSON object
        assert!(json_value.is_object(), "Detailed JSON should be an object");

        unsafe {
            c2pa_free(detailed_json as *mut c_void);
            c2pa_free(reader as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_reader_is_embedded() {
        // Test with embedded manifest
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        // Just test that the function executes without crashing
        // The actual return value depends on the manifest structure
        let _is_embedded = unsafe { c2pa_reader_is_embedded(reader) };

        // Function should not crash - that's the main test
        unsafe {
            c2pa_free(reader as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_builder_from_context() {
        // Create a custom context
        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());

        // Create builder from context
        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());

        // Verify builder can be used
        let manifest_json = CString::new(r#"{"claim_generator": "test"}"#).unwrap();
        let builder = unsafe { c2pa_builder_with_definition(builder, manifest_json.as_ptr()) };
        assert!(!builder.is_null());

        unsafe {
            c2pa_free(builder as *mut c_void);
            c2pa_free(context as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_builder_compose_manifest() {
        const SETTINGS: &str = include_str!(fixture_path!("test_settings.json"));

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        let settings_data = CString::new(SETTINGS).unwrap();
        let settings_format = CString::new("json").unwrap();
        assert_eq!(
            unsafe {
                c2pa_settings_update_from_string(
                    settings,
                    settings_data.as_ptr(),
                    settings_format.as_ptr(),
                )
            },
            0
        );

        let context_builder = unsafe { c2pa_context_builder_new() };
        assert!(!context_builder.is_null());
        assert_eq!(
            unsafe { c2pa_context_builder_set_settings(context_builder, settings) },
            0
        );
        let context = unsafe { c2pa_context_builder_build(context_builder) };
        assert!(!context.is_null());

        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());
        let format = CString::new("image/jpeg").unwrap();
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let mut dest_stream = TestStream::new(Vec::new());

        // compose_manifest takes a raw manifest, which signing returns alongside the
        // asset (sign_embeddable returns one that is already composed).
        let mut manifest_bytes = std::ptr::null();
        let manifest_size = unsafe {
            c2pa_builder_sign_context(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                &mut manifest_bytes,
            )
        };
        assert!(
            manifest_size > 0,
            "signing failed: {:?}",
            CimplError::last_message()
        );
        assert!(!manifest_bytes.is_null());

        let mut composed_bytes = std::ptr::null();
        let composed_size = unsafe {
            c2pa_builder_compose_manifest(
                builder,
                format.as_ptr(),
                manifest_bytes,
                manifest_size as usize,
                &mut composed_bytes,
            )
        };
        assert!(composed_size > 0, "compose_manifest should succeed");
        assert!(!composed_bytes.is_null());

        unsafe {
            assert_returned_bytes_and_free(manifest_bytes, manifest_size);
            assert_returned_bytes_and_free(composed_bytes, composed_size);
            assert_eq!(c2pa_free(settings as *const c_void), 0);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            assert_eq!(c2pa_free(builder as *const c_void), 0);
        }
    }

    #[test]
    fn test_c2pa_builder_add_ingredient_from_stream() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        // Create ingredient stream
        let ingredient_image = include_bytes!(fixture_path!("C.jpg"));
        let mut ingredient_stream = TestStream::new(ingredient_image.to_vec());

        let ingredient_json = CString::new(r#"{"title": "Test Ingredient"}"#).unwrap();
        let format = CString::new("image/jpeg").unwrap();

        // Add ingredient - note the correct parameter order
        let result = unsafe {
            c2pa_builder_add_ingredient_from_stream(
                builder,
                ingredient_json.as_ptr(),
                format.as_ptr(),
                ingredient_stream.as_ptr(),
            )
        };
        assert_eq!(result, 0, "Should successfully add ingredient");

        unsafe {
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_builder_with_definition() {
        // Create initial builder
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        // Add definition to builder (this consumes the builder and returns a new one)
        let new_manifest = CString::new(r#"{"claim_generator": "test_with_definition"}"#).unwrap();
        let new_builder = unsafe { c2pa_builder_with_definition(builder, new_manifest.as_ptr()) };
        assert!(!new_builder.is_null(), "Should return new builder");

        // Note: we don't verify that `builder` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        unsafe {
            c2pa_free(new_builder as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_builder_with_definition_null_json() {
        // Create initial builder
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        // Test with null JSON: returns null, and the builder IS consumed -- the
        // pointer becomes invalid on any failure, not just on success. (We don't
        // verify this by freeing `builder` here: in a parallel test binary another
        // thread can reallocate that exact address in the meantime, making such a
        // check inherently unreliable.)
        let new_builder = unsafe { c2pa_builder_with_definition(builder, std::ptr::null()) };
        assert!(
            new_builder.is_null(),
            "Should return null for invalid input"
        );
    }

    #[test]
    fn test_c2pa_builder_with_definition_null_builder() {
        let manifest_def = CString::new("{}").unwrap();
        let new_builder =
            unsafe { c2pa_builder_with_definition(std::ptr::null_mut(), manifest_def.as_ptr()) };
        assert!(new_builder.is_null());
        let error = unsafe { c2pa_error() };
        let error_owned = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_owned.to_str().unwrap(), "NullParameter: builder");
    }

    #[test]
    fn test_c2pa_builder_with_archive() {
        // Create initial builder
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        // Create archive stream (using a simple image as placeholder)
        let archive_bytes = include_bytes!(fixture_path!("C.jpg"));
        let mut archive_stream = TestStream::new(archive_bytes.to_vec());

        // Add archive to builder (this consumes the builder and returns a new one)
        let new_builder = unsafe { c2pa_builder_with_archive(builder, archive_stream.as_ptr()) };

        // Note: we don't verify that `builder` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        if !new_builder.is_null() {
            unsafe {
                c2pa_free(new_builder as *mut c_void);
            }
        }
    }

    #[test]
    fn test_c2pa_builder_with_archive_null_stream() {
        // Create initial builder
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        // Test with null stream: returns null, and the builder IS consumed -- the
        // pointer becomes invalid on any failure, not just on success. (We don't
        // verify this by freeing `builder` here: in a parallel test binary another
        // thread can reallocate that exact address in the meantime, making such a
        // check inherently unreliable.)
        let new_builder = unsafe { c2pa_builder_with_archive(builder, std::ptr::null_mut()) };
        assert!(
            new_builder.is_null(),
            "Should return null for invalid stream"
        );
    }

    #[test]
    fn test_c2pa_reader_with_fragment() {
        // Create initial reader
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        // Create fragment stream
        let fragment_bytes = include_bytes!(fixture_path!("C.jpg"));
        let mut fragment_stream = TestStream::new(fragment_bytes.to_vec());
        let mut main_stream = TestStream::new(source_image.to_vec());

        // Add fragment to reader (this consumes the reader and returns a new one)
        let new_reader = unsafe {
            c2pa_reader_with_fragment(
                reader,
                format.as_ptr(),
                main_stream.as_ptr(),
                fragment_stream.as_ptr(),
            )
        };

        // Note: we don't verify that `reader` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        if !new_reader.is_null() {
            unsafe {
                c2pa_free(new_reader as *mut c_void);
            }
        }
    }

    #[test]
    fn test_c2pa_reader_with_fragment_null_format() {
        // Create initial reader
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        let mut fragment_stream = TestStream::new(source_image.to_vec());
        let mut main_stream = TestStream::new(source_image.to_vec());

        // Test with null format: returns null, and the reader IS consumed -- the
        // pointer becomes invalid on any failure, not just on success. (We don't
        // verify this by freeing `reader` here: in a parallel test binary another
        // thread can reallocate that exact address in the meantime, making such a
        // check inherently unreliable.)
        let new_reader = unsafe {
            c2pa_reader_with_fragment(
                reader,
                std::ptr::null(),
                main_stream.as_ptr(),
                fragment_stream.as_ptr(),
            )
        };
        assert!(
            new_reader.is_null(),
            "Should return null for invalid format"
        );
    }

    // ========== High-Value Coverage Tests ==========

    #[test]
    fn test_c2pa_reader_new() {
        let reader = unsafe { c2pa_reader_new() };
        assert!(!reader.is_null(), "Should create a default reader");

        unsafe {
            c2pa_free(reader as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_reader_is_embedded_null() {
        // Test null pointer - should return false via deref_or_return_false!
        let result = unsafe { c2pa_reader_is_embedded(std::ptr::null_mut()) };
        assert!(!result, "Null reader should return false");
    }

    #[test]
    fn test_c2pa_reader_remote_url_null() {
        // Test null pointer - should return null
        let result = unsafe { c2pa_reader_remote_url(std::ptr::null_mut()) };
        assert!(result.is_null(), "Null reader should return null URL");
    }

    #[test]
    fn test_c2pa_builder_set_intent_null() {
        // Test null pointer - should return error
        let result = unsafe {
            c2pa_builder_set_intent(
                std::ptr::null_mut(),
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::DigitalCapture,
            )
        };
        assert_eq!(result, -1, "Null builder should return -1");
    }

    #[test]
    fn test_c2pa_builder_add_action_null_builder() {
        let action = CString::new(r#"{"action": "c2pa.edited"}"#).unwrap();
        let result = unsafe { c2pa_builder_add_action(std::ptr::null_mut(), action.as_ptr()) };
        assert_eq!(result, -1, "Null builder should return error");
    }

    #[test]
    fn test_c2pa_builder_add_action_null_action() {
        let manifest_def = CString::new("{}").unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        let result = unsafe { c2pa_builder_add_action(builder, std::ptr::null()) };
        assert_eq!(result, -1, "Null action should return error");

        unsafe {
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_context_builder_set_settings_null_settings() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        // Test with null settings pointer
        let result = unsafe { c2pa_context_builder_set_settings(builder, std::ptr::null_mut()) };
        assert_eq!(result, -1, "Null settings should return -1");

        unsafe {
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_signer_reserve_size() {
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let size = unsafe { c2pa_signer_reserve_size(signer) };
        assert!(size > 0, "Reserve size should be positive");

        unsafe {
            c2pa_free(signer as *mut c_void);
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_signer_reserve_size_can_handle_parallel_handles() {
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let signer_addr = signer as usize;
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(move || unsafe {
                    c2pa_signer_reserve_size(signer_addr as *mut C2paSigner)
                })
            })
            .collect();

        for handle in threads {
            let size = handle.join().expect("thread panicked");
            assert!(
                size > 0,
                "concurrent reserve_size returned {size}: {:?}",
                unsafe { CStr::from_ptr(c2pa_error()) }
            );
        }

        unsafe {
            c2pa_free(signer as *mut c_void);
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_c2pa_signer_reserve_size_null() {
        let size = unsafe { c2pa_signer_reserve_size(std::ptr::null_mut()) };
        assert_eq!(size, -1, "Null signer should return -1");
    }

    #[test]
    fn test_signer_with_ocsp_response() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let mut dest_stream = TestStream::new(Vec::new());
        let first = include_bytes!(fixture_path!("ocsp_good.data"));
        let second = include_bytes!(fixture_path!("crypto/ocsp/response_good.der"));

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();
        let action_json = CString::new(r#"{"action": "c2pa.created", "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"}"#).unwrap();
        assert_eq!(
            unsafe { c2pa_builder_add_action(builder, action_json.as_ptr()) },
            0
        );
        let reserve_size = unsafe { c2pa_signer_reserve_size(signer) };
        let signer = unsafe { c2pa_signer_with_ocsp_response(signer, first.as_ptr(), first.len()) };
        assert!(!signer.is_null());
        let signer =
            unsafe { c2pa_signer_with_ocsp_response(signer, second.as_ptr(), second.len()) };
        assert!(!signer.is_null());
        assert_eq!(
            unsafe { c2pa_signer_reserve_size(signer) },
            reserve_size + (first.len() + second.len()) as i64
        );

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(
            result > 0,
            "signing failed: {:?}",
            CimplError::last_message()
        );
        let manifest_bytes =
            unsafe { std::slice::from_raw_parts(manifest_bytes_ptr, result as usize) };
        let position = |der: &[u8]| {
            manifest_bytes
                .windows(der.len())
                .position(|w| w == der)
                .unwrap()
        };
        assert!(position(first) < position(second));

        unsafe {
            c2pa_free(manifest_bytes_ptr as *const c_void);
            c2pa_free(signer as *const c_void);
            c2pa_free(builder as *const c_void);
        }
    }

    #[test]
    fn test_signer_with_ocsp_response_empty_leaves_signer_alone() {
        let (signer, builder) = setup_signer_and_builder_for_signing_tests();
        let ocsp_response: [u8; 0] = [];
        let result = unsafe { c2pa_signer_with_ocsp_response(signer, ocsp_response.as_ptr(), 0) };
        assert!(result.is_null());
        assert!(checkout_exclusive::<C2paSigner>(signer).is_ok());

        unsafe {
            c2pa_free(signer as *const c_void);
            c2pa_free(builder as *const c_void);
        }
    }

    #[test]
    fn test_c2pa_ed25519_sign_actually_calls_function() {
        // Fix: The existing test_ed25519_sign doesn't call c2pa_ed25519_sign!
        let bytes = b"test data to sign";
        let private_key_pem = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let private_key = CString::new(private_key_pem.as_slice()).unwrap();

        let signature =
            unsafe { c2pa_ed25519_sign(bytes.as_ptr(), bytes.len(), private_key.as_ptr()) };

        assert!(!signature.is_null(), "Should return signature");

        unsafe {
            let expected = CallbackSigner::ed25519_sign(bytes, private_key_pem).unwrap();
            assert_eq!(expected.len(), 64);
            assert_eq!(std::slice::from_raw_parts(signature, 64), expected);
            assert_returned_bytes_and_free(signature, 64);
        }
    }

    #[test]
    fn test_c2pa_ed25519_sign_null_bytes() {
        let private_key_path = CString::new(fixture_path!("certs/ed25519.pem")).unwrap();

        let signature =
            unsafe { c2pa_ed25519_sign(std::ptr::null(), 10, private_key_path.as_ptr()) };

        assert!(signature.is_null(), "Null bytes should return null");
    }

    #[test]
    fn test_c2pa_ed25519_sign_null_key() {
        let bytes = b"test data";

        let signature = unsafe { c2pa_ed25519_sign(bytes.as_ptr(), bytes.len(), std::ptr::null()) };

        assert!(signature.is_null(), "Null key should return null");

        // Verify error was set
        let error = unsafe { c2pa_error() };
        assert!(!error.is_null());
        unsafe {
            assert_eq!(c2pa_free(error as *const c_void), 0);
        }
    }

    #[test]
    fn test_c2pa_reader_detailed_json_null() {
        let result = unsafe { c2pa_reader_detailed_json(std::ptr::null_mut()) };
        assert!(result.is_null(), "Null reader should return null");
    }

    #[test]
    fn test_c2pa_reader_json_better_coverage() {
        // The existing test only tests null, let's test with valid reader
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null(), "Should return JSON");

        // Verify it's valid JSON
        use std::ffi::CStr;
        let json_str = unsafe { CStr::from_ptr(json).to_str().unwrap() };
        assert!(!json_str.is_empty());
        let _: serde_json::Value = serde_json::from_str(json_str).unwrap();

        unsafe {
            c2pa_free(json as *const c_void);
            c2pa_free(reader as *const c_void);
        }
    }

    #[test]
    fn test_c2pa_error_set_last() {
        let error_msg = CString::new("Custom error message").unwrap();
        let result = unsafe { c2pa_error_set_last(error_msg.as_ptr()) };
        assert_eq!(result, 0, "c2pa_error_set_last should return 0 on success");

        // Verify the error was set
        let error = unsafe { c2pa_error() };
        assert!(
            !error.is_null(),
            "Error should be retrievable after set_last"
        );
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        // Error messages are prefixed with "Other: "
        assert_eq!(
            error_str.to_str().unwrap(),
            "Other: Custom error message",
            "Error message should match what was set"
        );
    }

    #[test]
    fn test_c2pa_error_set_last_null() {
        let result = unsafe { c2pa_error_set_last(std::ptr::null()) };
        assert_eq!(
            result, -1,
            "c2pa_error_set_last should return -1 for null parameter"
        );
    }

    #[test]
    fn test_c2pa_reader_with_manifest_data_and_stream_signed_asset() {
        // First, create a signed image to get manifest bytes
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        let (signer, builder) = setup_signer_and_builder_for_signing_tests();

        let result = unsafe {
            c2pa_builder_set_intent(
                builder,
                C2paBuilderIntent::Create,
                C2paDigitalSourceType::Empty,
            )
        };
        assert_eq!(result, 0);

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();

        // Sign to get manifest bytes
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                signer,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(result > 0, "Signing should succeed");
        assert!(
            !manifest_bytes_ptr.is_null(),
            "Manifest bytes should be returned"
        );

        let manifest_size = result as usize;

        // Now test c2pa_reader_with_manifest_data_and_stream
        // Reset the source stream for validation
        let mut validation_stream = TestStream::new(source_image.to_vec());

        let reader = unsafe {
            c2pa_reader_with_manifest_data_and_stream(
                c2pa_reader_new(),
                format.as_ptr(),
                validation_stream.as_ptr(),
                manifest_bytes_ptr,
                manifest_size,
            )
        };

        assert!(
            !reader.is_null(),
            "Reader should be created from manifest data and stream"
        );

        // Verify we can get JSON from the reader
        let json = unsafe { c2pa_reader_json(reader) };
        assert!(!json.is_null(), "Should be able to get JSON from reader");

        // Clean up
        unsafe {
            c2pa_free(json as *const c_void);
            c2pa_free(reader as *const c_void);
            c2pa_free(manifest_bytes_ptr as *const c_void);
            c2pa_free(builder as *const c_void);
            c2pa_free(signer as *const c_void);
        }
    }

    #[test]
    fn test_c2pa_reader_with_manifest_data_and_stream_null_format() {
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let manifest_data = [0u8; 100];

        let reader = unsafe {
            c2pa_reader_with_manifest_data_and_stream(
                c2pa_reader_new(),
                std::ptr::null(),
                stream.as_ptr(),
                manifest_data.as_ptr(),
                manifest_data.len(),
            )
        };

        assert!(reader.is_null(), "Reader should be null for null format");
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: format");
    }

    #[test]
    fn test_c2pa_reader_resource_to_stream() {
        // Use an existing fixture with C2PA data
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(
            !reader.is_null(),
            "Reader should be created from C2PA image"
        );

        // Try to get a resource (use a generic URI pattern)
        let resource_uri =
            CString::new("self#jumbf=c2pa.assertions/c2pa.thumbnail.claim.jpeg").unwrap();
        let mut output_stream = TestStream::new(Vec::new());

        let result = unsafe {
            c2pa_reader_resource_to_stream(reader, resource_uri.as_ptr(), output_stream.as_ptr())
        };

        // Result can be 0 if resource doesn't exist (which is fine)
        // or positive if resource was written. Either is valid.
        assert!(result >= 0, "resource_to_stream should return >= 0");

        // Clean up
        unsafe {
            c2pa_free(reader as *const c_void);
        }
    }

    #[test]
    fn test_c2pa_reader_resource_to_stream_null_reader() {
        let resource_uri = CString::new("some_uri").unwrap();
        let mut output_stream = TestStream::new(Vec::new());

        let result = unsafe {
            c2pa_reader_resource_to_stream(
                std::ptr::null_mut(),
                resource_uri.as_ptr(),
                output_stream.as_ptr(),
            )
        };

        assert_eq!(
            result, -1,
            "resource_to_stream should return -1 for null reader"
        );
        let error = unsafe { c2pa_error() };
        let error_str = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert_eq!(error_str.to_str().unwrap(), "NullParameter: reader_ptr");
    }

    #[test]
    fn test_c2pa_reader_resource_to_stream_null_uri() {
        // Use an existing fixture with C2PA data
        let source_image = include_bytes!(fixture_path!("C.jpg"));
        let mut stream = TestStream::new(source_image.to_vec());
        let format = CString::new("image/jpeg").unwrap();

        let reader =
            unsafe { c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        let mut output_stream = TestStream::new(Vec::new());

        let result = unsafe {
            c2pa_reader_resource_to_stream(reader, std::ptr::null(), output_stream.as_ptr())
        };

        assert_eq!(
            result, -1,
            "resource_to_stream should return -1 for null uri"
        );

        // Clean up
        unsafe {
            c2pa_free(reader as *const c_void);
        }
    }

    #[test]

    fn test_data_hash_embeddable_workflow() {
        // Build a context with signer configured via test_settings.json.
        // The settings include a PS256 local signer so sign_embeddable can use it.
        const SETTINGS: &str = include_str!(fixture_path!("test_settings.json"));

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        let json_str = CString::new(SETTINGS).unwrap();
        let fmt = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, json_str.as_ptr(), fmt.as_ptr()) };
        assert_eq!(result, 0);

        let ctx_builder = unsafe { c2pa_context_builder_new() };
        assert!(!ctx_builder.is_null());
        let result = unsafe { c2pa_context_builder_set_settings(ctx_builder, settings) };
        assert_eq!(result, 0);
        let context = unsafe { c2pa_context_builder_build(ctx_builder) };
        assert!(!context.is_null());

        // Create a manifest builder from the context.
        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());

        let format = CString::new("image/jpeg").unwrap();
        // needs_placeholder returns 0 or 1 (never -1) for valid builder+format.
        let needs = unsafe { c2pa_builder_needs_placeholder(builder, format.as_ptr()) };
        assert!(needs >= 0, "needs_placeholder should not error");
        assert!(needs <= 1, "needs_placeholder returns 0 or 1");

        // Hash the entire JPEG stream — auto-creates a DataHash (direct mode, no placeholder).
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let result = unsafe {
            c2pa_builder_update_hash_from_stream(builder, format.as_ptr(), source_stream.as_ptr())
        };
        assert_eq!(result, 0, "update_hash_from_stream failed");

        // Sign without a placeholder (direct mode) — signer comes from the builder's Context.
        let mut signed_bytes_ptr: *const c_uchar = std::ptr::null();
        let len = unsafe {
            c2pa_builder_sign_embeddable(builder, format.as_ptr(), &mut signed_bytes_ptr)
        };
        assert!(len > 0, "sign_embeddable should return positive length");
        assert!(!signed_bytes_ptr.is_null());

        unsafe {
            c2pa_free(signed_bytes_ptr as *mut c_void);
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
            c2pa_free(builder as *const c_void);
        }
    }

    #[test]
    fn test_bmff_embeddable_workflow_with_mdat_hashes() {
        // Build a context with signer + Merkle chunk size for the external-mdat-hash workflow.
        const SETTINGS: &str = include_str!(fixture_path!("test_settings.json"));

        let settings = unsafe { c2pa_settings_new() };
        assert!(!settings.is_null());
        let json_str = CString::new(SETTINGS).unwrap();
        let fmt = CString::new("json").unwrap();
        let result =
            unsafe { c2pa_settings_update_from_string(settings, json_str.as_ptr(), fmt.as_ptr()) };
        assert_eq!(result, 0);

        let ctx_builder = unsafe { c2pa_context_builder_new() };
        assert!(!ctx_builder.is_null());
        let result = unsafe { c2pa_context_builder_set_settings(ctx_builder, settings) };
        assert_eq!(result, 0);
        let context = unsafe { c2pa_context_builder_build(ctx_builder) };
        assert!(!context.is_null());

        // Create builder from context.
        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());

        let format = CString::new("video/mp4").unwrap();
        // BMFF formats always need a placeholder.
        let needs = unsafe { c2pa_builder_needs_placeholder(builder, format.as_ptr()) };
        assert_eq!(
            needs, 1,
            "needs_placeholder should be 1 for video/mp4 before placeholder"
        );

        // Passing null for manifest_bytes_ptr returns size without error (caller may only need the length).
        let size_only =
            unsafe { c2pa_builder_placeholder(builder, format.as_ptr(), std::ptr::null_mut()) };
        assert!(
            size_only > 0,
            "placeholder with null output should return positive size"
        );
        assert_ne!(
            size_only, -1,
            "placeholder with null output should not error"
        );

        // Create a BMFF placeholder (adds a BmffHash with pre-allocated Merkle slots).
        let mut placeholder_ptr: *const c_uchar = std::ptr::null();
        let placeholder_len =
            unsafe { c2pa_builder_placeholder(builder, format.as_ptr(), &mut placeholder_ptr) };
        assert!(
            placeholder_len > 0,
            "placeholder should return non-empty bytes"
        );
        assert!(!placeholder_ptr.is_null());

        // break the mdat in fixed sized chunks (1kb) in this example
        unsafe {
            c2pa_builder_set_fixed_size_merkle(builder, 1);
        }

        // Supply a single dummy SHA-256 leaf hash for one mdat box (1 chunk).
        // The Merkle leaves is derived from these; the video will not validate but
        // this exercises the full C API call path.
        let leaf_data: Vec<u8> = vec![0xab; 4096];
        let result = unsafe {
            c2pa_builder_hash_mdat_bytes(builder, 0, leaf_data.as_ptr(), leaf_data.len(), true)
        };
        assert_eq!(result, 0, "set_bmff_mdat_hashes failed");

        // Hash the video stream (BmffHash uses its own path-based exclusions internally).
        let video = include_bytes!(fixture_path!("video1.mp4"));
        let mut video_stream = TestStream::new(video.to_vec());
        let result = unsafe {
            c2pa_builder_update_hash_from_stream(builder, format.as_ptr(), video_stream.as_ptr())
        };
        assert_eq!(result, 0, "update_hash_from_stream failed");

        // Sign in placeholder mode — signer comes from the builder's Context.
        let mut signed_bytes_ptr: *const c_uchar = std::ptr::null();
        let len = unsafe {
            c2pa_builder_sign_embeddable(builder, format.as_ptr(), &mut signed_bytes_ptr)
        };
        assert!(len > 0, "sign_embeddable should return positive length");
        assert!(!signed_bytes_ptr.is_null());

        unsafe {
            c2pa_free(placeholder_ptr as *mut c_void);
            c2pa_free(signed_bytes_ptr as *mut c_void);
            c2pa_free(settings as *mut c_void);
            c2pa_free(context as *mut c_void);
            c2pa_free(builder as *mut c_void);
        }
    }

    #[test]
    fn test_context_builder_set_signer() {
        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let alg = CString::new("Ed25519").unwrap();
        let sign_cert = CString::new(certs).unwrap();
        let private_key = CString::new(private_key.as_slice()).unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(!signer.is_null());

        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let result = unsafe { c2pa_context_builder_set_signer(builder, signer) };
        assert_eq!(result, 0);

        // Note: we don't verify that `signer` is untracked by freeing it here. In a
        // parallel test binary, another thread can allocate a new tracked pointer at
        // that exact (now-freed) address between this call returning and any check
        // we'd run, making such a check inherently unreliable.

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        let builder = unsafe { c2pa_builder_from_context(context) };
        assert!(!builder.is_null());

        unsafe {
            c2pa_free(builder as *mut c_void);
            c2pa_free(context as *mut c_void);
        }
    }

    #[test]
    fn test_context_builder_set_signer_null() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let result = unsafe { c2pa_context_builder_set_signer(builder, std::ptr::null_mut()) };
        assert_eq!(result, -1, "Null signer should be rejected");

        unsafe { c2pa_free(builder as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_set_progress_callback() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let call_count = Arc::new(AtomicU32::new(0));
        let raw_ptr = Arc::as_ptr(&call_count) as *const c_void;

        unsafe extern "C" fn progress_cb(
            context: *const c_void,
            _phase: C2paProgressPhaseValue,
            _step: u32,
            _total: u32,
        ) -> c_int {
            let counter = &*(context as *const AtomicU32);
            counter.fetch_add(1, Ordering::SeqCst);
            1
        }

        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let result = unsafe {
            c2pa_context_builder_set_progress_callback(builder, raw_ptr, Some(progress_cb))
        };
        assert_eq!(result, 0, "set_progress_callback should succeed");

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        unsafe { c2pa_free(context as *mut c_void) };
        // Arc still alive here so the AtomicU32 is valid throughout.
    }

    #[test]
    fn test_c2pa_context_builder_set_progress_callback_null_user_data() {
        unsafe extern "C" fn progress_cb(
            _context: *const c_void,
            _phase: C2paProgressPhaseValue,
            _step: u32,
            _total: u32,
        ) -> c_int {
            1
        }

        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let result = unsafe {
            c2pa_context_builder_set_progress_callback(builder, std::ptr::null(), Some(progress_cb))
        };
        assert_eq!(result, 0, "NULL user_data should be accepted");

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_set_progress_callback_null_builder() {
        unsafe extern "C" fn progress_cb(
            _context: *const c_void,
            _phase: C2paProgressPhaseValue,
            _step: u32,
            _total: u32,
        ) -> c_int {
            1
        }

        let result = unsafe {
            c2pa_context_builder_set_progress_callback(
                std::ptr::null_mut(),
                std::ptr::null(),
                Some(progress_cb),
            )
        };
        assert_eq!(result, -1, "NULL builder should return error");
    }

    #[test]
    fn test_c2pa_context_builder_set_progress_callback_null_callback() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let result =
            unsafe { c2pa_context_builder_set_progress_callback(builder, std::ptr::null(), None) };
        assert_eq!(result, -1, "NULL callback should return error");
        let error = unsafe { c2pa_error() };
        assert_eq!(
            unsafe { CStr::from_ptr(error) }.to_str().unwrap(),
            "NullParameter: callback"
        );
        unsafe { c2pa_free(error as *const c_void) };

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());
        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_progress_phase_to_c2pa_progress_phase() {
        let cases: &[(ProgressPhase, i32)] = &[
            (ProgressPhase::Reading, 0),
            (ProgressPhase::VerifyingManifest, 1),
            (ProgressPhase::VerifyingSignature, 2),
            (ProgressPhase::VerifyingIngredient, 3),
            (ProgressPhase::VerifyingAssetHash, 4),
            (ProgressPhase::AddingIngredient, 5),
            (ProgressPhase::Thumbnail, 6),
            (ProgressPhase::Hashing, 7),
            (ProgressPhase::Signing, 8),
            (ProgressPhase::Embedding, 9),
            (ProgressPhase::FetchingRemoteManifest, 10),
            (ProgressPhase::Writing, 11),
            (ProgressPhase::FetchingOCSP, 12),
            (ProgressPhase::FetchingTimestamp, 13),
        ];
        for (sdk_phase, expected) in cases {
            let c_phase = C2paProgressPhase::from(sdk_phase.clone());
            assert_eq!(c_phase as i32, *expected, "mismatch for {sdk_phase:?}");
        }
    }

    #[test]
    fn test_map_slotted_progress_phases_to_c2pa_progress_phase() {
        for (sdk_phase, expected) in [
            (ProgressPhase::BuildingPlaceholder, 14),
            (ProgressPhase::SerializingPlaceholder, 15),
        ] {
            assert_eq!(
                C2paProgressPhaseValue::from_progress_phase(sdk_phase.clone()),
                Some(C2paProgressPhaseValue(expected as u32))
            );
            assert_eq!(C2paProgressPhase::from(sdk_phase) as i32, expected);
        }
        let named = NamedPhase::new("org.example.ffi.mapping").unwrap();
        assert_eq!(
            C2paProgressPhaseValue::from_progress_phase(ProgressPhase::Named(named.clone())),
            None
        );
        assert_eq!(
            C2paProgressPhase::from(ProgressPhase::Named(named)) as i32,
            127
        );
        assert_eq!(
            C2paProgressPhaseValue::named(3),
            C2paProgressPhaseValue(131)
        );
        assert_eq!(C2paProgressPhaseValue(131).slot(), Some(3));
        assert_eq!(C2paProgressPhase::NamedPhaseLastSlot as i32, 159);
    }

    #[test]
    fn test_c2pa_context_check_progress_reaches_the_callback_only_for_registered_phases() {
        type Checkpoints = Mutex<Vec<(C2paProgressPhaseValue, u32, u32)>>;

        unsafe extern "C" fn record(
            user_data: *const c_void,
            phase: C2paProgressPhaseValue,
            step: u32,
            total: u32,
        ) -> c_int {
            let checkpoints = unsafe { &*(user_data as *const Checkpoints) };
            checkpoints.lock().unwrap().push((phase, step, total));
            c_int::from(step < 2)
        }

        let checkpoints: Checkpoints = Mutex::new(Vec::new());
        let builder = unsafe { c2pa_context_builder_new() };
        let user_data = &checkpoints as *const Checkpoints as *const c_void;
        assert_eq!(
            unsafe { c2pa_context_builder_set_progress_callback(builder, user_data, Some(record)) },
            0
        );
        let key = CString::new("org.example.ffi.exporting").unwrap();
        for _ in 0..2 {
            assert_eq!(
                unsafe { c2pa_context_builder_register_progress_phase(builder, key.as_ptr()) },
                128
            );
        }
        let registered = C2paProgressPhaseValue(128);
        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        assert_eq!(
            unsafe { c2pa_context_check_progress(context, registered.0, 1, 0) },
            0
        );
        assert_eq!(
            unsafe { c2pa_context_check_progress(context, registered.0, 2, 0) },
            -1
        );
        let unregistered_phase = NamedPhase::new("org.example.ffi.unregistered").unwrap();
        let report_unregistered_phase = || -> c_int {
            let sdk_context = deref_or_return_int!(context, C2paContext);
            ok_or_return_int!(sdk_context.report_progress(&unregistered_phase, 1, 1));
            0
        };
        assert_eq!(report_unregistered_phase(), 0);
        assert_eq!(
            *checkpoints.lock().unwrap(),
            [(registered, 1u32, 0u32), (registered, 2u32, 0u32)]
        );
        for unregistered_number in [127, 129, 384] {
            assert_eq!(
                unsafe { c2pa_context_check_progress(context, unregistered_number, 1, 0) },
                -1
            );
        }
        assert_eq!(checkpoints.lock().unwrap().len(), 2);
        assert_eq!(unsafe { c2pa_context_cancel(context) }, 0);
        assert_eq!(report_unregistered_phase(), -1);
        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_register_progress_phase_rejects_bad_input() {
        let builder = unsafe { c2pa_context_builder_new() };
        let empty = CString::new("").unwrap();
        let longest = CString::new("k".repeat(255)).unwrap();
        assert_eq!(
            unsafe {
                c2pa_context_builder_register_progress_phase(std::ptr::null_mut(), longest.as_ptr())
            },
            -1
        );
        assert_eq!(
            unsafe { c2pa_context_builder_register_progress_phase(builder, std::ptr::null()) },
            -1
        );
        assert_eq!(
            unsafe { c2pa_context_builder_register_progress_phase(builder, empty.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { c2pa_context_builder_register_progress_phase(builder, longest.as_ptr()) },
            128
        );
        unsafe { c2pa_free(builder as *mut c_void) };
    }

    #[test]
    fn test_progress_phase_numbers_belong_to_the_context_that_registered_them() {
        type Received = Mutex<Vec<C2paProgressPhaseValue>>;

        unsafe extern "C" fn record(
            user_data: *const c_void,
            phase: C2paProgressPhaseValue,
            _step: u32,
            _total: u32,
        ) -> c_int {
            let received = unsafe { &*(user_data as *const Received) };
            received.lock().unwrap().push(phase);
            1
        }

        let build = |received: &Received, keys: &[&str]| {
            let builder = unsafe { c2pa_context_builder_new() };
            let user_data = received as *const Received as *const c_void;
            assert_eq!(
                unsafe {
                    c2pa_context_builder_set_progress_callback(builder, user_data, Some(record))
                },
                0
            );
            for (slot, key) in keys.iter().enumerate() {
                let key = CString::new(*key).unwrap();
                assert_eq!(
                    unsafe { c2pa_context_builder_register_progress_phase(builder, key.as_ptr()) },
                    128 + slot as c_int
                );
            }
            unsafe { c2pa_context_builder_build(builder) }
        };
        let report = |context: *mut C2paContext, key: &str| -> c_int {
            let sdk_context = deref_or_return_int!(context, C2paContext);
            let phase = NamedPhase::new(key).unwrap();
            ok_or_return_int!(sdk_context.report_progress(&phase, 1, 1));
            0
        };
        let first_received = Received::new(Vec::new());
        let second_received = Received::new(Vec::new());
        let first = build(&first_received, &["org.example.ffi.shared"]);
        let second = build(
            &second_received,
            &["org.example.ffi.only_second", "org.example.ffi.shared"],
        );

        for context in [first, second] {
            assert_eq!(report(context, "org.example.ffi.shared"), 0);
            assert_eq!(report(context, "org.example.ffi.only_second"), 0);
        }
        assert_eq!(unsafe { c2pa_context_check_progress(first, 129, 1, 1) }, -1);
        assert_eq!(
            *first_received.lock().unwrap(),
            [C2paProgressPhaseValue(128)]
        );
        assert_eq!(
            *second_received.lock().unwrap(),
            [C2paProgressPhaseValue(129), C2paProgressPhaseValue(128)]
        );
        unsafe { c2pa_free(first as *mut c_void) };
        unsafe { c2pa_free(second as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_builder_set_progress_callback_receives_built_in_phases() {
        type Received = Mutex<Vec<C2paProgressPhaseValue>>;

        unsafe extern "C" fn record(
            user_data: *const c_void,
            phase: C2paProgressPhaseValue,
            _step: u32,
            _total: u32,
        ) -> c_int {
            let received = unsafe { &*(user_data as *const Received) };
            received.lock().unwrap().push(phase);
            1
        }

        let received = Received::new(Vec::new());
        let builder = unsafe { c2pa_context_builder_new() };
        let user_data = &received as *const Received as *const c_void;
        assert_eq!(
            unsafe { c2pa_context_builder_set_progress_callback(builder, user_data, Some(record)) },
            0
        );
        let context = unsafe { c2pa_context_builder_build(builder) };
        let mut stream = TestStream::new(include_bytes!(fixture_path!("C.jpg")).to_vec());
        let format = CString::new("image/jpeg").unwrap();
        let reader = unsafe { c2pa_reader_from_context(context) };
        let reader = unsafe { c2pa_reader_with_stream(reader, format.as_ptr(), stream.as_ptr()) };
        assert!(!reader.is_null());

        let received = received.lock().unwrap();
        assert_eq!(
            received.first(),
            Some(&C2paProgressPhaseValue(C2paProgressPhase::Reading as u32))
        );
        assert!(received
            .iter()
            .all(|phase| phase.0 < C2paProgressPhase::NamedPhaseFirstSlot as u32));
        unsafe { c2pa_free(reader as *const c_void) };
        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_cancel() {
        let context = unsafe { c2pa_context_new() };
        assert!(!context.is_null());

        let result = unsafe { c2pa_context_cancel(context) };
        assert_eq!(result, 0, "cancel should succeed on a valid context");

        unsafe { c2pa_free(context as *mut c_void) };
    }

    #[test]
    fn test_c2pa_context_cancel_null() {
        let result = unsafe { c2pa_context_cancel(std::ptr::null_mut()) };
        assert_eq!(result, -1, "NULL context should return error");
    }

    #[test]
    fn test_c2pa_context_cancel_via_builder() {
        let builder = unsafe { c2pa_context_builder_new() };
        assert!(!builder.is_null());

        let context = unsafe { c2pa_context_builder_build(builder) };
        assert!(!context.is_null());

        let result = unsafe { c2pa_context_cancel(context) };
        assert_eq!(result, 0, "cancel should work on a built context");

        unsafe { c2pa_free(context as *mut c_void) };
    }

    /// Verify that `c2pa_identity_signer_create` produces a combined signer
    /// that embeds a valid X.509 identity assertion in the signed manifest.
    #[test]
    fn test_c2pa_identity_signer_create() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let dest_vec = Vec::new();
        let mut dest_stream = TestStream::new(dest_vec);

        // Build two independent signers from the test Ed25519 credentials:
        // one for the C2PA claim signature, one for the identity assertion.
        let make_signer = || {
            let certs = include_str!(fixture_path!("certs/ed25519.pub"));
            let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
            let alg = CString::new("Ed25519").unwrap();
            let sign_cert = CString::new(certs).unwrap();
            let private_key = CString::new(private_key).unwrap();
            let signer_info = C2paSignerInfo {
                alg: alg.as_ptr(),
                sign_cert: sign_cert.as_ptr(),
                private_key: private_key.as_ptr(),
                ta_url: std::ptr::null(),
            };
            let signer = unsafe { c2pa_signer_from_info(&signer_info) };
            assert!(!signer.is_null());
            signer
        };

        let c2pa_signer = make_signer();
        let identity_signer = make_signer();

        // NULL-terminated arrays of referenced assertions and roles.
        let ref_c2pa_actions = CString::new("c2pa.actions").unwrap();
        let refs: [*const c_char; 2] = [ref_c2pa_actions.as_ptr(), std::ptr::null()];
        let roles: [*const c_char; 1] = [std::ptr::null()];

        // Consume both signers and produce a combined identity signer.
        let combined = unsafe {
            c2pa_identity_signer_create(c2pa_signer, identity_signer, refs.as_ptr(), roles.as_ptr())
        };
        assert!(
            !combined.is_null(),
            "c2pa_identity_signer_create returned NULL: {:?}",
            CimplError::last_message()
        );

        let manifest_def = CString::new(
            serde_json::json!({
                "assertions": [{
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [{
                            "action": "c2pa.created",
                            "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                        }]
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                combined,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(
            result > 0,
            "signing failed (result={}): {:?}",
            result,
            CimplError::last_message()
        );
        unsafe { assert_eq!(c2pa_free(manifest_bytes_ptr as *const c_void), 0) };

        // Read the signed output back and verify a cawg.identity assertion is present.
        dest_stream.stream_mut().rewind().unwrap();
        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(
            !reader.is_null(),
            "reader creation failed: {:?}",
            CimplError::last_message()
        );

        let json_ptr = unsafe { c2pa_reader_json(reader) };
        assert!(!json_ptr.is_null());
        let json_str = unsafe { CStr::from_ptr(json_ptr) }.to_owned();
        unsafe { c2pa_free(json_ptr as *const c_void) };
        let json = json_str.to_str().unwrap();

        assert!(
            json.contains("cawg.identity"),
            "expected 'cawg.identity' assertion in manifest JSON"
        );

        unsafe {
            assert_eq!(c2pa_free(builder as *const c_void), 0);
            assert_eq!(c2pa_free(combined as *const c_void), 0);
            assert_eq!(c2pa_free(reader as *const c_void), 0);
        }
    }

    /// The credential holder callback used by the tests below: records the
    /// `signer_payload` CBOR it was handed and returns a recognizable signature.
    static HOLDER_CALLS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

    unsafe extern "C" fn test_credential_holder(
        context: *const (),
        data: *const c_uchar,
        len: usize,
        signed_bytes: *mut c_uchar,
        signed_len: usize,
    ) -> isize {
        let payload = safe_slice_from_raw_parts(data, len, "data")
            .unwrap()
            .to_vec();
        HOLDER_CALLS.lock().unwrap().push(payload);
        let marker: &[u8] = unsafe { &*(context as *const &[u8]) };
        if marker.len() > signed_len {
            return -1;
        }
        std::ptr::copy_nonoverlapping(marker.as_ptr(), signed_bytes, marker.len());
        marker.len() as isize
    }

    /// Sign with a signer that carries BOTH an X.509 identity assertion and a
    /// callback-backed one, and check that the callback saw a `signer_payload`
    /// with its `sig_type` and the hard binding, that its bytes landed in the
    /// second `cawg.identity` assertion, and that the manifest reads back.
    #[test]
    fn test_c2pa_identity_signer_create_with_credential_holder() {
        let source_image = include_bytes!(fixture_path!("IMG_0003.jpg"));
        let mut source_stream = TestStream::new(source_image.to_vec());
        let mut dest_stream = TestStream::new(Vec::new());

        let make_signer = || {
            let certs = include_str!(fixture_path!("certs/ed25519.pub"));
            let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
            let alg = CString::new("Ed25519").unwrap();
            let sign_cert = CString::new(certs).unwrap();
            let private_key = CString::new(private_key).unwrap();
            let signer_info = C2paSignerInfo {
                alg: alg.as_ptr(),
                sign_cert: sign_cert.as_ptr(),
                private_key: private_key.as_ptr(),
                ta_url: std::ptr::null(),
            };
            let signer = unsafe { c2pa_signer_from_info(&signer_info) };
            assert!(!signer.is_null());
            signer
        };

        let ref_c2pa_actions = CString::new("c2pa.actions").unwrap();
        let refs: [*const c_char; 2] = [ref_c2pa_actions.as_ptr(), std::ptr::null()];
        let role_creator = CString::new("cawg.creator").unwrap();
        let roles: [*const c_char; 2] = [role_creator.as_ptr(), std::ptr::null()];
        let no_roles: [*const c_char; 1] = [std::ptr::null()];

        // X.509 identity signer first, then the callback holder on top of it.
        let x509 = unsafe {
            c2pa_identity_signer_create(
                make_signer(),
                make_signer(),
                refs.as_ptr(),
                no_roles.as_ptr(),
            )
        };
        assert!(!x509.is_null());

        let marker: &[u8] = b"CALLBACK-CREDENTIAL-SIGNATURE";
        let sig_type = CString::new("INVALID.identity.c_callback").unwrap();
        HOLDER_CALLS.lock().unwrap().clear();
        let combined = unsafe {
            c2pa_identity_signer_create_with_credential_holder(
                x509,
                sig_type.as_ptr(),
                256,
                &marker as *const &[u8] as *const c_void,
                test_credential_holder,
                refs.as_ptr(),
                roles.as_ptr(),
            )
        };
        assert!(
            !combined.is_null(),
            "c2pa_identity_signer_create_with_credential_holder returned NULL: {:?}",
            CimplError::last_message()
        );

        let manifest_def = CString::new(
            serde_json::json!({
                "assertions": [{
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [{
                            "action": "c2pa.created",
                            "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                        }]
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();
        let builder = unsafe {
            let context = c2pa_context_new();
            let builder = c2pa_builder_from_context(context);
            assert_eq!(c2pa_free(context as *const c_void), 0);
            c2pa_builder_with_definition(builder, manifest_def.as_ptr())
        };
        assert!(!builder.is_null());

        let format = CString::new("image/jpeg").unwrap();
        let mut manifest_bytes_ptr = std::ptr::null();
        let result = unsafe {
            c2pa_builder_sign(
                builder,
                format.as_ptr(),
                source_stream.as_ptr(),
                dest_stream.as_ptr(),
                combined,
                &mut manifest_bytes_ptr,
            )
        };
        assert!(
            result > 0,
            "signing failed (result={}): {:?}",
            result,
            CimplError::last_message()
        );
        unsafe { c2pa_free(manifest_bytes_ptr as *const c_void) };

        // The callback saw a signer_payload carrying its sig_type, role and the hard binding.
        let calls = HOLDER_CALLS.lock().unwrap();
        assert!(
            !calls.is_empty(),
            "credential holder callback was never called"
        );
        let payload: c2pa::identity::SignerPayload =
            c2pa_cbor::from_slice(calls.last().unwrap()).unwrap();
        assert_eq!(payload.sig_type, "INVALID.identity.c_callback");
        assert_eq!(payload.roles, vec!["cawg.creator".to_string()]);
        assert!(payload
            .referenced_assertions
            .iter()
            .any(|a| a.url().contains("c2pa.assertions/c2pa.hash.")));
        drop(calls);

        // Read back: two identity assertions, the second carrying the callback's bytes.
        dest_stream.stream_mut().rewind().unwrap();
        let reader = unsafe {
            c2pa_reader_with_stream(c2pa_reader_new(), format.as_ptr(), dest_stream.as_ptr())
        };
        assert!(
            !reader.is_null(),
            "reader creation failed: {:?}",
            CimplError::last_message()
        );
        let json_ptr = unsafe { c2pa_reader_json(reader) };
        assert!(!json_ptr.is_null());
        let json = unsafe { CStr::from_ptr(json_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c2pa_free(json_ptr as *const c_void) };
        assert!(
            json.contains("\"cawg.identity\""),
            "missing first identity assertion"
        );
        assert!(
            json.contains("cawg.identity__1"),
            "missing second identity assertion: {json}"
        );
        assert!(
            json.contains("INVALID.identity.c_callback"),
            "callback sig_type not in manifest: {json}"
        );

        dest_stream.stream_mut().rewind().unwrap();
        let mut signed: Vec<u8> = Vec::new();
        dest_stream.stream_mut().read_to_end(&mut signed).unwrap();
        assert!(
            signed.windows(marker.len()).any(|w| w == marker),
            "callback signature bytes not embedded"
        );

        unsafe {
            c2pa_free(builder as *const c_void);
            c2pa_free(combined as *const c_void);
            c2pa_free(reader as *const c_void);
        }
    }

    /// NULL signer, empty sig_type and zero reserve size are refused with an error set.
    #[test]
    fn test_c2pa_identity_signer_create_with_credential_holder_bad_params() {
        let refs: [*const c_char; 1] = [std::ptr::null()];
        let sig_type = CString::new("cawg.identity_claims_aggregation").unwrap();
        let empty = CString::new("").unwrap();
        let marker: &[u8] = b"";

        let result = unsafe {
            c2pa_identity_signer_create_with_credential_holder(
                std::ptr::null_mut(),
                sig_type.as_ptr(),
                256,
                &marker as *const &[u8] as *const c_void,
                test_credential_holder,
                refs.as_ptr(),
                refs.as_ptr(),
            )
        };
        assert!(result.is_null(), "expected NULL for null c2pa_signer_ptr");
        let error = unsafe { c2pa_error() };
        assert!(!error.is_null());
        unsafe { c2pa_free(error as *const c_void) };

        let certs = include_str!(fixture_path!("certs/ed25519.pub"));
        let private_key = include_bytes!(fixture_path!("certs/ed25519.pem"));
        let alg = CString::new("Ed25519").unwrap();
        let sign_cert = CString::new(certs).unwrap();
        let private_key = CString::new(private_key).unwrap();
        let signer_info = C2paSignerInfo {
            alg: alg.as_ptr(),
            sign_cert: sign_cert.as_ptr(),
            private_key: private_key.as_ptr(),
            ta_url: std::ptr::null(),
        };
        let signer = unsafe { c2pa_signer_from_info(&signer_info) };
        assert!(!signer.is_null());
        let result = unsafe {
            c2pa_identity_signer_create_with_credential_holder(
                signer,
                empty.as_ptr(),
                256,
                &marker as *const &[u8] as *const c_void,
                test_credential_holder,
                refs.as_ptr(),
                refs.as_ptr(),
            )
        };
        assert!(result.is_null(), "expected NULL for empty sig_type");
        let error = unsafe { c2pa_error() };
        let message = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert!(message.to_str().unwrap().contains("sig_type"));
        // The signer was NOT consumed by the failed call.
        let result = unsafe {
            c2pa_identity_signer_create_with_credential_holder(
                signer,
                sig_type.as_ptr(),
                0,
                &marker as *const &[u8] as *const c_void,
                test_credential_holder,
                refs.as_ptr(),
                refs.as_ptr(),
            )
        };
        assert!(result.is_null(), "expected NULL for reserve_size 0");
        let error = unsafe { c2pa_error() };
        let message = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
        assert!(message.to_str().unwrap().contains("reserve_size"));
        unsafe { c2pa_free(signer as *const c_void) };
    }

    /// Verify that `c2pa_identity_signer_create` fails gracefully when either
    /// signer pointer is NULL and that the error string is set correctly.
    #[test]
    fn test_c2pa_identity_signer_create_null_signers() {
        let refs: [*const c_char; 1] = [std::ptr::null()];
        let roles: [*const c_char; 1] = [std::ptr::null()];

        let result = unsafe {
            c2pa_identity_signer_create(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                refs.as_ptr(),
                roles.as_ptr(),
            )
        };
        assert!(result.is_null(), "expected NULL for null c2pa_signer_ptr");

        let error = unsafe { c2pa_error() };
        assert!(!error.is_null());
        let _ = unsafe { CStr::from_ptr(error) }.to_owned();
        unsafe { c2pa_free(error as *const c_void) };
    }
}
