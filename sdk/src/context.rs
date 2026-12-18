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

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use c2pa_http::DefaultTimeoutResolver;

#[cfg(not(target_arch = "wasm32"))]
use crate::http::{RequestScheduler, ScheduledResolver};
use crate::{
    asset_io::HandlerRegistry,
    http::{
        restricted::{with_network_policy, with_network_policy_async},
        AsyncGenericResolver, AsyncHttpResolver, CancellationToken, SyncGenericResolver,
        SyncHttpResolver,
    },
    maybe_send_sync::{MaybeSend, MaybeSync},
    settings::Settings,
    signer::{BoxedAsyncSigner, BoxedSigner},
    AsyncSigner, Error, Result, Signer,
};

/// Phases reported by the progress callback.
///
/// Passed to the progress callback registered on [`Context`] so callers can
/// display progress indicators or make phase-specific cancellation decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgressPhase {
    /// Parsing and extracting JUMBF manifest data from an asset stream (I/O phase).
    Reading,
    /// Verifying the structure and integrity of a manifest store entry.
    VerifyingManifest,
    /// Verifying a COSE cryptographic signature and certificate chain for a claim.
    /// Fires twice per claim: once before COSE parse (`step=1`) and once after
    /// OCSP and full signature verification (`step=2`).
    VerifyingSignature,
    /// Verifying one ingredient's embedded manifest.  Fires once per ingredient
    /// (`step` = ingredient index, `total` = total ingredient count).
    VerifyingIngredient,
    /// Re-hashing the asset bytes to verify the `c2pa.hash.data` or `c2pa.hash.bmff`
    /// assertion (the most time-consuming part of reading for large assets).
    VerifyingAssetHash,
    /// Adding an ingredient to the manifest.
    AddingIngredient,
    /// Generating a thumbnail for the asset (during signing).
    Thumbnail,
    /// Hashing asset data to build the hash binding assertion (during signing).
    Hashing,
    /// Signing the claim with COSE, including any remote TSA timestamp fetch.
    Signing,
    /// Embedding the signed JUMBF manifest store into the output asset.
    Embedding,
    /// Fetching a remote manifest over the network.
    FetchingRemoteManifest,
    /// Writing the asset with the placeholder JUMBF to the output stream
    /// (the full-file streaming copy that precedes the hash-readback pass).
    /// Fires once between the write pass and the hash computation pass so
    /// callers can distinguish I/O time from CPU hashing time.
    Writing,
    /// Fetching an OCSP response over the network.
    FetchingOCSP,
    /// Fetching a timestamp from a remote TSA over the network.
    FetchingTimestamp,
    /// Building the manifest store that the placeholder holds.
    BuildingPlaceholder,
    /// Serializing the placeholder manifest store to JUMBF.
    SerializingPlaceholder,
    /// A phase named by a key, reported by code outside c2pa.
    Named(NamedPhase),
}

/// A progress phase named by a key.
///
/// Two named phases are equal when their keys are equal, so each phase needs a unique key.
#[derive(Debug, Clone)]
pub struct NamedPhase {
    key: Arc<str>,
    slot: Option<u8>,
}

impl NamedPhase {
    /// Creates the phase named by `key`.
    ///
    /// # Errors
    /// Returns [`Error::BadParam`] if `key` is empty, contains NUL, or is longer than
    /// 255 bytes.
    pub fn new(key: &str) -> Result<Self> {
        if key.is_empty() || key.len() > MAX_PHASE_KEY_LEN || key.contains('\0') {
            return Err(Error::BadParam(format!(
                "progress phase key must be 1 to {MAX_PHASE_KEY_LEN} bytes without NUL"
            )));
        }
        Ok(Self {
            key: key.into(),
            slot: None,
        })
    }

    /// Returns the key of this phase.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the slot the reporting context registered this key in, if any. For the C API.
    #[doc(hidden)]
    pub fn slot(&self) -> Option<u8> {
        self.slot
    }
}

impl PartialEq for NamedPhase {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for NamedPhase {}

thread_local! {
    static RUNNING_PROGRESS_CALLBACKS: std::cell::RefCell<Vec<usize>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn progress_callback_address(callback: &ProgressCallbackFunc) -> usize {
    std::ptr::from_ref(callback).cast::<()>().addr()
}

/// Marks `callback` as running.
struct ProgressCallbackScope(usize);

impl ProgressCallbackScope {
    fn enter(callback: &ProgressCallbackFunc) -> Self {
        let address = progress_callback_address(callback);
        let _ = RUNNING_PROGRESS_CALLBACKS.try_with(|running| running.borrow_mut().push(address));
        Self(address)
    }
}

impl Drop for ProgressCallbackScope {
    fn drop(&mut self) {
        let _ = RUNNING_PROGRESS_CALLBACKS.try_with(|running| {
            let mut running = running.borrow_mut();
            if let Some(index) = running.iter().rposition(|&address| address == self.0) {
                running.remove(index);
            }
        });
    }
}

const MAX_PHASE_KEY_LEN: usize = 255;

/// Progress callback function type.
///
/// Called at key checkpoints during signing and reading operations.
///
/// # Parameters
/// * `phase` – the current [`ProgressPhase`], which fully describes what the SDK
///   is doing.  No separate message string is provided; callers should derive any
///   user-visible text from `phase` in whatever language they need.
/// * `step`  – monotonically increasing counter within the current phase, starting
///   at `1`.  Resets to `1` at the start of each new phase.  Use it as a liveness
///   signal: as long as `step` keeps rising, the SDK is making forward progress.
///   The unit is phase-specific (e.g. chunk index for [`ProgressPhase::Hashing`],
///   ingredient index for [`ProgressPhase::VerifyingIngredient`]) and should
///   otherwise be treated as opaque.
/// * `total` – interpreted as follows:
///   - `0` – indeterminate; the count is not known in advance.  Show a spinner
///     and use the rising `step` value as a liveness heartbeat.
///   - `1` – single-shot phase; the callback itself is the notification.
///   - `> 1` – determinate; `step / total` gives a completion fraction suitable
///     for a progress bar.
///
/// # Return value
/// Return `true` to continue, `false` to request cancellation.
/// The SDK returns [`Error::OperationCancelled`] at the next safe checkpoint.
///
/// On non-WASM targets the closure must be `Send + Sync`; on WASM (single-threaded)
/// no thread-safety bounds are required.
#[cfg(not(target_arch = "wasm32"))]
pub type ProgressCallbackFunc = dyn Fn(ProgressPhase, u32, u32) -> bool + Send + Sync;

/// Progress callback function type (WASM variant – no `Send + Sync`).
#[cfg(target_arch = "wasm32")]
pub type ProgressCallbackFunc = dyn Fn(ProgressPhase, u32, u32) -> bool;

/// Internal state for sync HTTP resolver selection.
enum SyncResolverState {
    /// User-provided custom resolver.
    Custom(Arc<dyn SyncHttpResolver>),
    /// Default resolver with lazy initialization.
    Default(OnceLock<Arc<dyn SyncHttpResolver>>),
}

/// Shares a custom resolver. A default resolver is built again from the clone's settings.
impl Clone for SyncResolverState {
    fn clone(&self) -> Self {
        match self {
            Self::Custom(resolver) => Self::Custom(resolver.clone()),
            Self::Default(_) => Self::Default(OnceLock::new()),
        }
    }
}

/// Internal state for async HTTP resolver selection.
enum AsyncResolverState {
    /// User-provided custom resolver.
    Custom(Arc<dyn AsyncHttpResolver>),
    /// Default resolver with lazy initialization.
    Default(OnceLock<Arc<dyn AsyncHttpResolver>>),
}

/// Shares a custom resolver. A default resolver is built again from the clone's settings.
impl Clone for AsyncResolverState {
    fn clone(&self) -> Self {
        match self {
            Self::Custom(resolver) => Self::Custom(resolver.clone()),
            Self::Default(_) => Self::Default(OnceLock::new()),
        }
    }
}

/// A [`Signer`] that is `Send + Sync` except on WASM.
trait MaybeSendSyncSigner: Signer + MaybeSend + MaybeSync {}

impl<T: Signer + MaybeSend + MaybeSync + ?Sized> MaybeSendSyncSigner for T {}

/// Internal state for signer selection.
enum SignerState {
    /// User-provided custom signer.
    Custom(Arc<dyn MaybeSendSyncSigner>),
    /// Signer created from context's settings with lazy initialization.
    FromSettings(OnceLock<Result<BoxedSigner>>),
}

/// Shares a custom signer. A signer from settings is built again from the clone's settings.
impl Clone for SignerState {
    fn clone(&self) -> Self {
        match self {
            Self::Custom(signer) => Self::Custom(signer.clone()),
            Self::FromSettings(_) => Self::FromSettings(OnceLock::new()),
        }
    }
}

/// Internal state for async signer selection.
enum AsyncSignerState {
    /// User-provided custom async signer.
    Custom(Arc<dyn AsyncSigner>),
    /// Async signer created from context's settings with lazy initialization.
    FromSettings(OnceLock<Result<BoxedAsyncSigner>>),
}

/// Shares a custom signer. A signer from settings is built again from the clone's settings.
impl Clone for AsyncSignerState {
    fn clone(&self) -> Self {
        match self {
            Self::Custom(signer) => Self::Custom(signer.clone()),
            Self::FromSettings(_) => Self::FromSettings(OnceLock::new()),
        }
    }
}

/// A trait for types that can be converted into Settings.
///
/// This trait allows multiple types to be used as configuration sources,
/// including JSON/TOML strings, serde_json::Value, or Settings directly.
pub trait IntoSettings {
    /// Convert this type into Settings
    fn into_settings(self) -> Result<Settings>;
}

/// Implement for Settings (passthrough)
impl IntoSettings for Settings {
    fn into_settings(self) -> Result<Settings> {
        Ok(self)
    }
}

impl IntoSettings for &Settings {
    fn into_settings(self) -> Result<Settings> {
        Ok(self.clone())
    }
}

/// Implement for &str (JSON/TOML string - tries both formats)
impl IntoSettings for &str {
    fn into_settings(self) -> Result<Settings> {
        let mut settings = Settings::default();
        // Try JSON first, then TOML
        settings
            .update_from_str(self, "json")
            .or_else(|_| settings.update_from_str(self, "toml"))?;
        Ok(settings)
    }
}

/// Implement for String
impl IntoSettings for String {
    fn into_settings(self) -> Result<Settings> {
        self.as_str().into_settings()
    }
}

/// Implement for serde_json::Value
impl IntoSettings for serde_json::Value {
    fn into_settings(self) -> Result<Settings> {
        let json_str = serde_json::to_string(&self).map_err(Error::JsonError)?;
        let mut settings = Settings::default();
        settings.update_from_str(&json_str, "json")?;
        Ok(settings)
    }
}

/// Context holds the configuration and dependencies for C2PA operations.
///
/// Context replaces the global Settings pattern with a more flexible, thread-safe approach.
/// It encapsulates:
/// - **Settings**: Configuration options for C2PA operations.
/// - **HTTP Resolvers**: Customizable sync and async HTTP resolvers for fetching remote manifests.
/// - **Signer**: The cryptographic signer used to sign manifests.
///
/// # Creating a Signer
///
/// There are two ways to provide a signer to a Context:
///
/// 1. **From Settings** (recommended): Configure signer settings in your configuration,
///    and the Context will create the signer automatically when you call [`signer()`](Context::signer):
///
/// ```toml
/// [signer.local]
/// alg = "ps256"
/// sign_cert = "path/to/cert.pem"
/// private_key = "path/to/key.pem"
/// ```
///
/// ```ignore
/// # use c2pa::{Context, Builder, Result};
/// # fn main() -> Result<()> {
/// let context = Context::new()
///     .with_settings(include_str!("config.toml"))?;
///
/// let builder = Builder::from_context(context);
///
/// // Signer is created automatically from context's settings
/// let signer = builder.context().signer()?;
/// # Ok(())
/// # }
/// ```
///
/// 2. **Custom Signer**: Use [`with_signer()`](Context::with_signer) to provide a custom signer
///    directly. This is useful for HSMs, remote signing services, or custom signing logic.
///
/// # Examples
///
/// ## Usage with Builder and Reader
///
/// Both [`Builder`](crate::Builder) and [`Reader`](crate::Reader) can be created with a Context:
///
/// ```ignore
/// # use c2pa::{Context, Builder, Reader, Result};
/// # fn main() -> Result<()> {
/// // Create a Context with settings
/// let context = Context::new()
///     .with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?;
///
/// // Use with Builder
/// let builder = Builder::from_context(context);
///
/// // Get signer from context (created automatically from settings)
/// let signer = builder.context().signer()?;
/// # Ok(())
/// # }
/// ```
///
/// ## Basic usage with default settings
///
/// ```
/// # use c2pa::Context;
/// let context = Context::new();
/// ```
///
/// ## Configure with JSON settings
///
/// ```
/// # use c2pa::{Context, Result};
/// # fn main() -> Result<()> {
/// let context = Context::new().with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?;
/// # Ok(())
/// # }
/// ```
///
/// ## Cloning
///
/// A clone shares the progress callback, custom signers and resolvers, request scheduler and
/// cancellation. Cancelling either Context cancels both. The clone builds its signer and default
/// resolvers from its own settings.
///
/// To run an operation with other settings:
///
/// ```
/// # use c2pa::{settings::Settings, Context, Result};
/// # fn main() -> Result<()> {
/// let shared = Context::new()
///     .with_progress_callback(|_, _, _| true)
///     .into_shared();
///
/// let mut settings = Settings::default();
/// settings.verify.verify_after_sign = false;
/// let context = Context::clone(&shared).with_settings(settings)?;
///
/// assert!(!context.settings().verify.verify_after_sign);
/// assert!(context.progress_callback().is_some());
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Context {
    settings: Settings,
    sync_resolver_state: SyncResolverState,
    async_resolver_state: AsyncResolverState,
    signer: SignerState,
    async_signer: AsyncSignerState,
    progress_callback: Option<Arc<ProgressCallbackFunc>>,
    /// Embedded cancellation token.  Any thread holding an `Arc<Context>` can call
    /// [`cancel()`](Context::cancel) without needing a separate token object.
    cancel_token: CancellationToken,
    #[cfg(not(target_arch = "wasm32"))]
    scheduler: Option<RequestScheduler>,
    /// Custom IO handlers provided by the caller, plus the built-in registry as a fallback.
    /// Custom handlers are searched first; last-registered wins when two handlers claim the
    /// same format.
    io: HandlerRegistry,
    /// Keys of the named phases registered with `register_progress_phase`, by slot.
    progress_phases: Vec<Arc<str>>,
}

impl Default for Context {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            sync_resolver_state: SyncResolverState::Default(OnceLock::new()),
            async_resolver_state: AsyncResolverState::Default(OnceLock::new()),
            #[cfg(test)]
            signer: SignerState::Custom(Arc::new(crate::utils::test_signer::test_signer(
                crate::SigningAlg::Ps256,
            ))),
            #[cfg(not(test))]
            signer: SignerState::FromSettings(OnceLock::new()),
            async_signer: AsyncSignerState::FromSettings(OnceLock::new()),
            progress_callback: None,
            cancel_token: CancellationToken::new(),
            #[cfg(not(target_arch = "wasm32"))]
            scheduler: None,
            io: HandlerRegistry::with_fallback(crate::jumbf_io::default_handler_registry()),
            progress_phases: Vec::new(),
        }
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("settings", &self.settings)
            .finish()
    }
}

impl Context {
    /// The number of keys one context can register with [`Context::register_progress_phase`].
    #[doc(hidden)]
    pub const PROGRESS_PHASE_SLOTS: usize = 32;

    /// Creates a new Context with default settings.
    ///
    /// The default Context will load settings from environment variables or configuration
    /// files if available, and use default HTTP resolvers.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::Context;
    /// let context = Context::new();
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume this context and wrap it in an `Arc` for sharing between components.
    ///
    /// This is equivalent to `Arc::new(self)` or `Arc::from(self)`, but more discoverable
    /// and chainable with the builder pattern.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Context, Result};
    /// # use std::sync::Arc;
    /// # fn main() -> Result<()> {
    /// let context = Context::new()
    ///     .with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?
    ///     .into_shared();
    ///
    /// // Now context is Arc<Context> and can be shared
    /// let builder = c2pa::Builder::from_shared_context(&context);
    /// let reader = c2pa::Reader::from_shared_context(&context);
    /// # Ok(())
    /// # }
    /// ```
    pub fn into_shared(self) -> std::sync::Arc<Self> {
        self.into()
    }

    /// Configure this Context with the provided settings.
    ///
    /// Settings can be provided as a Settings struct, JSON string, TOML string, or serde_json::Value.
    ///
    /// # Arguments
    ///
    /// * `settings` - Any type that implements `IntoSettings`
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Context, Result};
    /// # fn main() -> Result<()> {
    /// // From JSON string
    /// let context = Context::new().with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_settings<S: IntoSettings>(mut self, settings: S) -> Result<Self> {
        self.settings = settings.into_settings()?;
        Ok(self)
    }

    /// Configure this Context with a single settings key-value pair.
    ///
    /// # Arguments
    ///
    /// * `key` - The settings key to set.
    /// * `value` - The value to set for the given key.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Context, Result};
    /// # fn main() -> Result<()> {
    /// let context =
    ///     Context::new().with_settings_value("core.max_decompressed_manifest_size_in_mb", 1usize)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_settings_value(
        mut self,
        key: &str,
        value: impl Into<serde_json::Value>,
    ) -> Result<Self> {
        self.settings.set_value(key, value)?;
        Ok(self)
    }

    /// Configure this Context with the provided settings, replacing any existing settings.
    ///
    /// # Arguments
    ///
    /// * `settings` - Any type that implements `IntoSettings`
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Context, Result};
    /// # fn main() -> Result<()> {
    /// let mut context = Context::new();
    /// context.set_settings(r#"{"verify": {"verify_after_sign": true}}"#)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_settings<S: IntoSettings>(&mut self, settings: S) -> Result<()> {
        self.settings = settings.into_settings()?;
        Ok(())
    }

    /// Returns a reference to the settings.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::Context;
    /// let context = Context::new();
    /// let settings = context.settings();
    /// ```
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Returns a mutable reference to the settings.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::Context;
    /// let mut context = Context::new();
    /// context.settings_mut().verify.verify_after_sign = true;
    /// ```
    pub fn settings_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }

    /// Configure this Context with a custom synchronous HTTP resolver.
    ///
    /// Custom resolvers can be used to add authentication, caching, logging, or mock network calls in tests.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Any type implementing `SyncHttpResolver`
    pub fn with_resolver<T: SyncHttpResolver + MaybeSend + MaybeSync + 'static>(
        mut self,
        resolver: T,
    ) -> Self {
        self.sync_resolver_state = SyncResolverState::Custom(Arc::new(resolver));
        self
    }

    pub fn set_resolver<T: SyncHttpResolver + MaybeSend + MaybeSync + 'static>(
        &mut self,
        resolver: T,
    ) -> Result<()> {
        self.sync_resolver_state = SyncResolverState::Custom(Arc::new(resolver));
        Ok(())
    }

    /// Configure this Context with a custom asynchronous HTTP resolver.
    ///
    /// Async resolvers are used for asynchronous operations like fetching remote manifests.
    ///
    /// # Arguments
    ///
    /// * `resolver` - Any type implementing `AsyncHttpResolver`
    pub fn with_resolver_async<T: AsyncHttpResolver + MaybeSend + MaybeSync + 'static>(
        mut self,
        resolver: T,
    ) -> Self {
        self.async_resolver_state = AsyncResolverState::Custom(Arc::new(resolver));
        self
    }

    pub fn set_resolver_async<T: AsyncHttpResolver + MaybeSend + MaybeSync + 'static>(
        &mut self,
        resolver: T,
    ) -> Result<()> {
        self.async_resolver_state = AsyncResolverState::Custom(Arc::new(resolver));
        Ok(())
    }

    /// Returns a reference to the sync resolver.
    ///
    /// When no custom resolver is set, the default resolver is assembled from the
    /// [`allow_redirects`] and [`allowed_network_hosts`] settings. Requests without a
    /// [`RequestTimeout`] receive [`http_request_timeout_in_ms`].
    ///
    /// [`allow_redirects`]: crate::settings::Core::allow_redirects
    /// [`allowed_network_hosts`]: crate::settings::Core::allowed_network_hosts
    /// [`http_request_timeout_in_ms`]: crate::settings::Core::http_request_timeout_in_ms
    /// [`RequestTimeout`]: crate::http::RequestTimeout
    pub fn resolver(&self) -> Arc<dyn SyncHttpResolver> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(scheduled) = self.scheduled_resolver() {
            return scheduled;
        }
        self.unscheduled_resolver()
    }

    /// Returns the sync resolver set with [`with_resolver`](Self::with_resolver), or `None` when
    /// this context uses the default resolver.
    pub fn custom_resolver(&self) -> Option<Arc<dyn SyncHttpResolver>> {
        match &self.sync_resolver_state {
            SyncResolverState::Custom(resolver) => Some(resolver.clone()),
            SyncResolverState::Default(_) => None,
        }
    }

    fn unscheduled_resolver(&self) -> Arc<dyn SyncHttpResolver> {
        let resolver = match &self.sync_resolver_state {
            SyncResolverState::Custom(resolver) => resolver.clone(),
            SyncResolverState::Default(once_lock) => once_lock
                .get_or_init(|| self.build_default_sync_resolver())
                .clone(),
        };
        Arc::new(DefaultTimeoutResolver::new(
            resolver,
            self.http_request_timeout(),
        ))
    }

    fn http_request_timeout(&self) -> Duration {
        Duration::from_millis(self.settings.core.http_request_timeout_in_ms)
    }

    /// Runs the sync resolver on the request scheduler, if one is set.
    #[cfg(not(target_arch = "wasm32"))]
    fn scheduled_resolver(&self) -> Option<Arc<ScheduledResolver>> {
        let scheduler = self.scheduler.clone()?;
        Some(Arc::new(
            ScheduledResolver::new(scheduler, self.unscheduled_resolver())
                .with_cancellation(self.cancel_token.clone()),
        ))
    }

    /// Builds the default sync resolver stack from the [`allow_redirects`] and
    /// [`allowed_network_hosts`] settings. See [`with_network_policy`] for the policy applied.
    ///
    /// [`allow_redirects`]: crate::settings::Core::allow_redirects
    /// [`allowed_network_hosts`]: crate::settings::Core::allowed_network_hosts
    fn build_default_sync_resolver(&self) -> Arc<dyn SyncHttpResolver> {
        let core = &self.settings.core;
        with_network_policy(
            SyncGenericResolver::new(),
            core.allowed_network_hosts.clone(),
            core.allow_redirects,
        )
    }

    /// Returns a reference to the async resolver.
    ///
    /// When no custom resolver is set, the default resolver is assembled from the
    /// [`allow_redirects`] and [`allowed_network_hosts`] settings, mirroring the sync resolver.
    /// Requests without a [`RequestTimeout`] receive [`http_request_timeout_in_ms`].
    ///
    /// [`allow_redirects`]: crate::settings::Core::allow_redirects
    /// [`allowed_network_hosts`]: crate::settings::Core::allowed_network_hosts
    /// [`http_request_timeout_in_ms`]: crate::settings::Core::http_request_timeout_in_ms
    /// [`RequestTimeout`]: crate::http::RequestTimeout
    pub fn resolver_async(&self) -> Arc<dyn AsyncHttpResolver> {
        let resolver = match &self.async_resolver_state {
            AsyncResolverState::Custom(resolver) => resolver.clone(),
            AsyncResolverState::Default(once_lock) => {
                #[cfg(not(target_arch = "wasm32"))]
                if let Some(scheduled) = self.scheduled_resolver() {
                    return scheduled;
                }
                once_lock
                    .get_or_init(|| self.build_default_async_resolver())
                    .clone()
            }
        };
        Arc::new(DefaultTimeoutResolver::new(
            resolver,
            self.http_request_timeout(),
        ))
    }

    /// Returns the async resolver set with [`with_resolver_async`](Self::with_resolver_async), or
    /// `None` when this context uses the default resolver.
    pub fn custom_resolver_async(&self) -> Option<Arc<dyn AsyncHttpResolver>> {
        match &self.async_resolver_state {
            AsyncResolverState::Custom(resolver) => Some(resolver.clone()),
            AsyncResolverState::Default(_) => None,
        }
    }

    /// Routes this context's HTTP requests through `scheduler`'s worker threads.
    ///
    /// [`resolver`](Self::resolver), and [`resolver_async`](Self::resolver_async) unless a
    /// custom async resolver is set, then run the context's sync resolver (the default policy
    /// stack, or one set with [`with_resolver`](Self::with_resolver)) on a scheduler worker.
    /// Async operations await responses without blocking their executor, and
    /// [`cancel`](Self::cancel) ends outstanding requests at once.
    ///
    /// The default stack needs a sync HTTP client (the `http_ureq` or `http_reqwest_blocking`
    /// feature). One scheduler can serve many contexts. Not available on WASM.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_request_scheduler(mut self, scheduler: RequestScheduler) -> Self {
        self.scheduler = Some(scheduler);
        self
    }

    /// Builds the default async resolver stack. Mirrors [`build_default_sync_resolver`].
    ///
    /// [`build_default_sync_resolver`]: Context::build_default_sync_resolver
    fn build_default_async_resolver(&self) -> Arc<dyn AsyncHttpResolver> {
        let core = &self.settings.core;
        with_network_policy_async(
            AsyncGenericResolver::new(),
            core.allowed_network_hosts.clone(),
            core.allow_redirects,
        )
    }

    /// Register a custom IO handler on this Context.
    ///
    /// Custom handlers are consulted before the built-in global registry, so a handler
    /// registered here can override a built-in handler for any format string it claims.
    /// When multiple custom handlers claim the same format, the last one registered wins.
    ///
    /// # Arguments
    ///
    /// * `handler` - An asset-io container handler.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use c2pa::Context;
    /// let context = Context::new().with_io_handler(MyCustomContainer);
    /// let reader = c2pa::Reader::from_context(context);
    /// ```
    #[cfg(feature = "unstable_asset_io")]
    pub fn with_io_handler(
        mut self,
        handler: impl ::asset_io::container_api::ContainerHandler + 'static,
    ) -> Self {
        self.io.add_handler(handler);
        self
    }

    /// Register a custom IO handler on this Context (mutable variant).
    #[cfg(feature = "unstable_asset_io")]
    pub fn add_io_handler(
        &mut self,
        handler: impl ::asset_io::container_api::ContainerHandler + 'static,
    ) {
        self.io.add_handler(handler);
    }

    /// Returns this Context's [`HandlerRegistry`], for looking up asset I/O handlers and
    /// their derived metadata (supported formats, MIME types, container families, ...).
    ///
    /// Custom handlers registered on this Context are searched
    /// before the built-in global registry; last-registered wins when two handlers claim the
    /// same format.
    #[cfg(feature = "unstable_asset_io")]
    pub fn io(&self) -> &HandlerRegistry {
        &self.io
    }

    #[cfg(not(feature = "unstable_asset_io"))]
    pub(crate) fn io(&self) -> &HandlerRegistry {
        &self.io
    }

    /// Returns this Context's registry for registering asset-io container handlers.
    #[cfg(feature = "unstable_asset_io")]
    pub fn io_mut(&mut self) -> &mut HandlerRegistry {
        &mut self.io
    }

    /// Configure this Context with a custom cryptographic signer.
    ///
    /// **Note:** In most cases, you don't need to call this method. Instead, configure signer
    /// settings in your configuration file, and the Context will create the signer automatically
    /// from those settings when you call [`signer()`](Context::signer).
    ///
    /// Use this method when you need custom control over signer creation, such as:
    /// - Using a hardware security module (HSM)
    /// - Implementing custom signing logic
    /// - Using a remote signing service with custom authentication
    ///
    /// # Arguments
    ///
    /// * `signer` - Any type implementing `Signer`
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use c2pa::{Context, create_signer, SigningAlg, Result};
    /// # fn main() -> Result<()> {
    /// // Explicitly create and set a signer
    /// let signer = create_signer::from_files(
    ///     "path/to/cert.pem",
    ///     "path/to/key.pem",
    ///     SigningAlg::Ps256,
    ///     None
    /// )?;
    ///
    /// let context = Context::new().with_signer(signer);
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_signer<T: Signer + MaybeSend + MaybeSync + 'static>(mut self, signer: T) -> Self {
        self.signer = SignerState::Custom(Arc::new(signer));
        self
    }

    pub fn set_signer<T: Signer + MaybeSend + MaybeSync + 'static>(
        &mut self,
        signer: T,
    ) -> Result<()> {
        self.signer = SignerState::Custom(Arc::new(signer));
        Ok(())
    }

    pub fn set_async_signer<T: AsyncSigner + MaybeSend + MaybeSync + 'static>(
        &mut self,
        signer: T,
    ) -> Result<()> {
        self.async_signer = AsyncSignerState::Custom(Arc::new(signer));
        Ok(())
    }

    /// Returns a reference to the signer.
    ///
    /// If a signer was explicitly set via [`with_signer()`](Context::with_signer), returns that signer.
    /// Otherwise, creates a signer from this Context's settings on first access (lazy initialization).
    ///
    /// The signer is created from the `signer` field in this Context's Settings, which should contain
    /// either local signer configuration (certificate and private key) or remote signer configuration
    /// (URL and certificate).
    ///
    /// # Returns
    ///
    /// A reference to the signer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingSignerSettings`] if no signer was explicitly set
    /// with `with_signer()` and no signer configuration is present in this
    /// Context's settings. Returns other errors if signer creation fails (e.g.
    /// invalid credentials, unsupported algorithm, or crypto library errors).
    ///
    /// # Examples
    ///
    /// ## Creating from settings (recommended)
    ///
    /// ```ignore
    /// # use c2pa::{Context, Result};
    /// # fn main() -> Result<()> {
    /// let toml = r#"
    ///     [signer.local]
    ///     alg = "ps256"
    ///     sign_cert = "path/to/cert.pem"
    ///     private_key = "path/to/key.pem"
    /// "#;
    ///
    /// let context = Context::new().with_settings(toml)?;
    ///
    /// // Signer is created automatically from context's settings
    /// let signer = context.signer()?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ## Using a custom signer
    ///
    /// ```ignore
    /// # use c2pa::{Context, create_signer, SigningAlg, Result};
    /// # fn main() -> Result<()> {
    /// let signer = create_signer::from_files(
    ///     "path/to/cert.pem",
    ///     "path/to/key.pem",
    ///     SigningAlg::Ps256,
    ///     None
    /// )?;
    ///
    /// let context = Context::new().with_signer(signer);
    /// let signer_ref = context.signer()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn signer(&self) -> Result<&dyn Signer> {
        match &self.signer {
            SignerState::Custom(signer) => Ok(signer.as_ref()),
            SignerState::FromSettings(once_lock) => {
                let result = once_lock.get_or_init(|| {
                    if let Some(signer_settings) = &self.settings.signer {
                        let timeout = self.http_request_timeout();
                        let c2pa_signer =
                            signer_settings.clone().c2pa_signer_with_timeout(timeout)?;

                        if let Some(cawg_settings) = &self.settings.cawg_x509_signer {
                            cawg_settings
                                .clone()
                                .cawg_signer_with_timeout(c2pa_signer, timeout)
                        } else {
                            Ok(c2pa_signer)
                        }
                    } else {
                        Err(Error::MissingSignerSettings)
                    }
                });
                match result {
                    Ok(boxed) => Ok(boxed.as_ref()),
                    Err(Error::MissingSignerSettings) => Err(Error::MissingSignerSettings),
                    Err(e) => Err(Error::BadParam(format!(
                        "failed to create signer from settings: {e}"
                    ))),
                }
            }
        }
    }

    /// Returns a reference to the async signer.
    ///
    /// If a custom async signer was set with [`Context::with_async_signer`], it will be returned.
    /// Otherwise, the async signer will be created from the context's settings on first access
    /// and cached for future use.
    ///
    /// # Errors
    ///
    /// Returns an error if no async signer is configured in settings and no custom signer was provided.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use c2pa::{Context, Result};
    /// # async fn example() -> Result<()> {
    /// let context = Context::new();
    /// let async_signer = context.async_signer()?;
    /// let signature = async_signer.sign(vec![1, 2, 3]).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn async_signer(&self) -> Result<&dyn AsyncSigner> {
        match &self.async_signer {
            AsyncSignerState::Custom(signer) => Ok(signer.as_ref()),
            AsyncSignerState::FromSettings(once_lock) => {
                let result = once_lock.get_or_init(|| {
                    // TODO: Implement creating async signer from settings when async signer support is added to Settings
                    Err(Error::BadParam(
                        "Async signer not configured in settings".to_string(),
                    ))
                });
                match result {
                    Ok(boxed) => Ok(boxed.as_ref()),
                    Err(e) => Err(Error::BadParam(format!(
                        "failed to create async signer from settings: {e}"
                    ))),
                }
            }
        }
    }

    /// Sets a custom async signer for this Context.
    ///
    /// This replaces any existing async signer (whether from settings or previously set).
    ///
    /// # Arguments
    ///
    /// * `signer` - An async signer that implements the [`AsyncSigner`] trait
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use c2pa::{Context, AsyncSigner, SigningAlg, Result};
    /// # struct MyAsyncSigner;
    /// # #[async_trait::async_trait]
    /// # impl AsyncSigner for MyAsyncSigner {
    /// #     async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>> { Ok(vec![]) }
    /// #     fn alg(&self) -> SigningAlg { SigningAlg::Ps256 }
    /// #     fn certs(&self) -> Result<Vec<Vec<u8>>> { Ok(vec![]) }
    /// #     fn reserve_size(&self) -> usize { 1024 }
    /// # }
    /// # fn main() -> Result<()> {
    /// let context = Context::new()
    ///     .with_async_signer(MyAsyncSigner);
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_async_signer(mut self, signer: impl AsyncSigner + Send + Sync + 'static) -> Self {
        self.async_signer = AsyncSignerState::Custom(Arc::new(signer));
        self
    }

    #[cfg(target_arch = "wasm32")]
    pub fn with_async_signer(mut self, signer: impl AsyncSigner + 'static) -> Self {
        self.async_signer = AsyncSignerState::Custom(Arc::new(signer));
        self
    }

    /// Register a progress callback that will be invoked at key phases of
    /// long-running operations (signing, hashing, embedding, etc.).
    ///
    /// The callback receives the current [`ProgressPhase`], a monotonically
    /// increasing step counter, and an optional total (see [`ProgressCallbackFunc`]
    /// for the full `step`/`total` semantics).  Returning `false` from the callback
    /// will cause the operation to return [`Error::OperationCancelled`] at the next
    /// safe checkpoint.
    ///
    /// Closures close over whatever external state they need.  C and WASM adapters
    /// capture their `user_data` / JS reference inside the Rust closure.
    ///
    /// ```
    /// # use c2pa::{Context, ProgressPhase};
    /// let ctx = Context::new().with_progress_callback(|phase, step, total| {
    ///     println!("{phase:?} {step}/{total}");
    ///     true // return false to cancel
    /// });
    /// ```
    pub fn with_progress_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn(ProgressPhase, u32, u32) -> bool + MaybeSend + MaybeSync + 'static,
    {
        self.progress_callback = Some(Arc::new(callback));
        self
    }

    /// Mutable setter for the progress callback (for FFI builders that cannot use the
    /// consuming builder pattern).
    pub fn set_progress_callback<F>(&mut self, callback: F)
    where
        F: Fn(ProgressPhase, u32, u32) -> bool + MaybeSend + MaybeSync + 'static,
    {
        self.progress_callback = Some(Arc::new(callback));
    }

    /// Returns the progress callback, if any.
    pub fn progress_callback(&self) -> Option<Arc<ProgressCallbackFunc>> {
        self.progress_callback.clone()
    }

    /// Registers the named phase `key` on this context and returns its slot, the same slot
    /// for a key registered before. For the C API.
    ///
    /// A clone copies the registered keys but shares the progress callback, so register
    /// every key before cloning.
    ///
    /// # Errors
    /// Returns [`Error::BadParam`] for a key [`NamedPhase::new`] rejects, or when
    /// [`Context::PROGRESS_PHASE_SLOTS`] keys are registered.
    #[doc(hidden)]
    pub fn register_progress_phase(&mut self, key: &str) -> Result<u8> {
        let key = NamedPhase::new(key)?.key;
        if let Some(slot) = self.progress_phase_slot(&key) {
            return Ok(slot);
        }
        if self.progress_phases.len() == Self::PROGRESS_PHASE_SLOTS {
            return Err(Error::BadParam(format!(
                "all {} named progress phase numbers are registered on this context",
                Self::PROGRESS_PHASE_SLOTS
            )));
        }
        let slot = self.progress_phases.len() as u8;
        self.progress_phases.push(key);
        Ok(slot)
    }

    /// Returns the slot `key` is registered in on this context, if any.
    fn progress_phase_slot(&self, key: &str) -> Option<u8> {
        let slot = self
            .progress_phases
            .iter()
            .position(|known| **known == *key)?;
        u8::try_from(slot).ok()
    }

    /// Returns the named phase registered in `slot` on this context, if any. For the C API.
    #[doc(hidden)]
    pub fn progress_phase_by_slot(&self, slot: u8) -> Option<NamedPhase> {
        self.progress_phases
            .get(usize::from(slot))
            .map(|key| NamedPhase {
                key: key.clone(),
                slot: Some(slot),
            })
    }

    /// Request cancellation of any in-progress operation on this context and its clones.
    ///
    /// This is thread-safe and may be called from any thread that holds an
    /// `Arc<Context>`.  The operation will return [`Error::OperationCancelled`]
    /// at the next safe checkpoint. With a [request scheduler], HTTP requests the
    /// operation is waiting on also end at once with that error.
    ///
    /// [request scheduler]: Context::with_request_scheduler
    ///
    /// # Example
    ///
    /// ```
    /// # use c2pa::Context;
    /// # use std::sync::Arc;
    /// let ctx = Arc::new(Context::new());
    ///
    /// // Hand a clone to a background thread; call cancel() to abort.
    /// let ctx2 = ctx.clone();
    /// // std::thread::spawn(move || ctx2.cancel());
    /// ```
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    /// Returns `true` if [`cancel()`](Context::cancel) has been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    /// Report progress and check for cancellation at a single checkpoint.
    ///
    /// Invokes the registered [`ProgressCallbackFunc`] (if any), then checks the
    /// embedded cancel flag.  Returns [`Error::OperationCancelled`] if either
    /// signals a stop.
    ///
    /// `step` is a monotonically increasing counter within `phase` (resets to `1`
    /// at each new phase).  `total` is `0` for indeterminate, `1` for single-shot,
    /// or `> 1` for a determinate phase where `step / total` gives a completion
    /// fraction.  See [`ProgressCallbackFunc`] for the full semantics.
    pub(crate) fn check_progress(
        &self,
        mut phase: ProgressPhase,
        step: u32,
        total: u32,
    ) -> Result<()> {
        if let ProgressPhase::Named(named) = &mut phase {
            named.slot = self.progress_phase_slot(&named.key);
        }
        log::info!("progress: phase={phase:?} step={step}/{total}");
        if let Some(cb) = self.progress_callback.as_deref() {
            let _scope = ProgressCallbackScope::enter(cb);
            if !cb(phase, step, total) {
                return Err(Error::OperationCancelled);
            }
        }
        if self.is_cancelled() {
            return Err(Error::OperationCancelled);
        }
        Ok(())
    }

    /// Reports a checkpoint of a named `phase`, then checks for cancellation.
    ///
    /// `step` and `total` follow the [`ProgressCallbackFunc`] contract.
    /// Use a [`ProgressReporter`] to count the steps.
    ///
    /// # Errors
    /// Returns [`Error::BadParam`] if `step` is `0` or greater than a non-zero `total`, o
    /// or if called while this context's progress callback runs on this thread.
    /// Returns [`Error::OperationCancelled`] if the progress callback returns `false`
    /// or the context was cancelled.
    pub fn report_progress(&self, phase: &NamedPhase, step: u32, total: u32) -> Result<()> {
        if step == 0 || (total > 0 && step > total) {
            return Err(Error::BadParam(format!(
                "progress step {step} of {total} must be at least 1 and at most a non-zero total"
            )));
        }
        if let Some(cb) = self.progress_callback.as_deref() {
            let address = progress_callback_address(cb);
            if RUNNING_PROGRESS_CALLBACKS
                .try_with(|running| running.borrow().contains(&address))
                .unwrap_or(false)
            {
                return Err(Error::BadParam(
                    "report_progress must not be called from this context's progress callback"
                        .into(),
                ));
            }
        }
        self.check_progress(ProgressPhase::Named(phase.clone()), step, total)
    }

    /// Returns a [`ProgressReporter`] for a run of `phase`. `total` is the step count,
    /// or `0` when it is not known.
    pub fn progress(&self, phase: NamedPhase, total: u32) -> ProgressReporter<'_> {
        ProgressReporter {
            context: self,
            phase,
            step: 0,
            total,
        }
    }
}

/// Reports the checkpoints of one run of one [`NamedPhase`], counting steps from 1.
///
/// Created by [`Context::progress`].
#[derive(Debug)]
#[must_use = "a ProgressReporter reports nothing until advance_progress() is called"]
pub struct ProgressReporter<'a> {
    context: &'a Context,
    phase: NamedPhase,
    step: u32,
    total: u32,
}

impl ProgressReporter<'_> {
    /// Reports the next step and checks for cancellation.
    ///
    /// A determinate run stays at its last step when advanced past `total`.
    ///
    /// # Errors
    /// Returns [`Error::OperationCancelled`] if the progress callback returns `false`
    /// or the context was cancelled. The step counts as reported.
    /// Returns [`Error::BadParam`] if called while this context's progress callback runs on
    /// this thread. The step does not count, and the next call reports it again.
    pub fn advance_progress(&mut self) -> Result<()> {
        let step = if self.total == 0 || self.step < self.total {
            self.step.saturating_add(1)
        } else {
            self.step
        };
        let result = self.context.report_progress(&self.phase, step, self.total);
        if !matches!(result, Err(Error::BadParam(_))) {
            self.step = step;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use http::Request;

    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::utils::test_signer::async_test_signer;
    use crate::{
        http::{HttpResolverError, SyncHttpResolver},
        utils::{test::test_context, test_signer::test_signer},
        SigningAlg,
    };

    #[test]
    fn test_into_settings_from_settings() {
        let mut settings = Settings::default();
        settings.verify.verify_after_sign = true;
        let context = Context::new().with_settings(settings).unwrap();
        assert!(context.settings().verify.verify_after_sign);
    }

    #[test]
    fn test_into_settings_from_json_str() {
        let json = r#"{"verify": {"verify_after_sign": true}}"#;
        let context = Context::new().with_settings(json).unwrap();
        assert!(context.settings().verify.verify_after_sign);
    }
    #[test]
    fn test_into_settings_from_toml_str() {
        let toml = r#"
            [verify]
            verify_after_sign = true
            "#;
        let context = Context::new().with_settings(toml).unwrap();
        assert!(context.settings().verify.verify_after_sign);
    }

    #[test]
    fn test_into_settings_from_json_value() {
        let value = serde_json::json!({"verify": {"verify_after_sign": true}});
        let context = Context::new().with_settings(value).unwrap();
        assert!(context.settings().verify.verify_after_sign);
    }

    #[test]
    fn test_into_settings_invalid_json() {
        let invalid_json = r#"{"verify": {"verify_after_sign": "#;
        let result = Context::new().with_settings(invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_signer_from_settings() {
        let context = test_context();

        // Verify that signer can be created from the settings
        let signer = context.signer();
        assert!(signer.is_ok(), "Signer should be created from settings");

        // Verify the signer has the expected algorithm
        let signer = signer.unwrap();
        assert!(
            signer.alg() == SigningAlg::Ps256,
            "Signer from settings should have Ps256 algorithm"
        );

        // Call signer() again to verify caching works (should return same signer)
        let signer2 = context.signer();
        assert!(signer2.is_ok(), "Cached signer should be returned");
    }

    #[test]
    fn test_signer_missing_settings() {
        // In test mode, Default provides a test signer, so we need to explicitly
        // create a context with FromSettings and empty settings
        let mut context = Context {
            settings: Settings::default(),
            sync_resolver_state: SyncResolverState::Default(OnceLock::new()),
            async_resolver_state: AsyncResolverState::Default(OnceLock::new()),
            signer: SignerState::FromSettings(OnceLock::new()),
            async_signer: AsyncSignerState::FromSettings(OnceLock::new()),
            progress_callback: None,
            cancel_token: CancellationToken::new(),
            #[cfg(not(target_arch = "wasm32"))]
            scheduler: None,
            io: HandlerRegistry::new(),
            progress_phases: Vec::new(),
        };

        // Update settings to ensure no signer configuration
        context.settings.signer = None;
        context.settings.cawg_x509_signer = None;

        // Verify that signer() returns an error when no signer settings are present
        let result = context.signer();
        assert!(
            result.is_err(),
            "Should error when no signer settings present"
        );
        // Verify it's the expected error type
        assert!(
            matches!(result, Err(Error::MissingSignerSettings)),
            "Expected MissingSignerSettings error, got: {}",
            match result {
                Ok(_) => "Ok(Signer)".to_string(),
                Err(ref e) => format!("Err({e:?})"),
            }
        );
    }

    #[test]
    fn test_custom_signer() {
        // Create a custom test signer
        let custom_signer = test_signer(SigningAlg::Es256);

        // Create a context with the custom signer
        let context = Context::new().with_signer(custom_signer);

        // Verify the custom signer is returned with the expected algorithm
        let signer = context.signer().unwrap();
        assert!(
            signer.alg() == SigningAlg::Es256,
            "Custom signer should have Es256 algorithm"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_custom_async_signer() {
        // Create a custom async signer using the test utility
        let custom_async_signer = async_test_signer(SigningAlg::Es256);

        // Create a context with the custom async signer
        let context = Context::new().with_async_signer(custom_async_signer);

        // Verify the custom async signer is returned with the expected algorithm
        let async_signer = context.async_signer().unwrap();
        assert_eq!(
            async_signer.alg(),
            SigningAlg::Es256,
            "Custom async signer should have Es256 algorithm"
        );

        // Verify we can get certs
        let certs = async_signer.certs().unwrap();
        assert!(!certs.is_empty(), "Async signer should have certificates");

        // Test that we can actually call sign
        let signature = async_signer.sign(vec![1, 2, 3, 4]).await;
        assert!(signature.is_ok(), "Sign should succeed");
    }

    #[test]
    fn test_async_signer_missing_settings() {
        // Create a context without custom async signer (will try to load from settings)
        let context = Context {
            settings: Settings::default(),
            sync_resolver_state: SyncResolverState::Default(OnceLock::new()),
            async_resolver_state: AsyncResolverState::Default(OnceLock::new()),
            signer: SignerState::FromSettings(OnceLock::new()),
            async_signer: AsyncSignerState::FromSettings(OnceLock::new()),
            progress_callback: None,
            cancel_token: CancellationToken::new(),
            #[cfg(not(target_arch = "wasm32"))]
            scheduler: None,
            io: HandlerRegistry::new(),
            progress_phases: Vec::new(),
        };

        // Verify that async_signer() returns an error when no async signer settings are present
        let result = context.async_signer();
        assert!(
            result.is_err(),
            "Should error when no async signer settings present"
        );

        // Verify it's the expected error type
        assert!(
            matches!(result, Err(Error::BadParam(_))),
            "Expected BadParam error"
        );
    }

    #[test]
    fn test_check_progress_no_callback_ok() {
        let context = Context::new();
        let result = context.check_progress(ProgressPhase::Hashing, 1, 1);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_progress_cancelled_returns_error() {
        let context = Context::new();
        context.cancel();
        let result = context.check_progress(ProgressPhase::Signing, 1, 1);
        assert!(matches!(result, Err(Error::OperationCancelled)));
    }

    #[test]
    fn test_check_progress_callback_false_cancels() {
        let context = Context::new().with_progress_callback(|_, _, _| false);
        let result = context.check_progress(ProgressPhase::Reading, 1, 1);
        assert!(matches!(result, Err(Error::OperationCancelled)));
    }

    #[test]
    fn test_check_progress_callback_receives_phase_and_steps() {
        use std::sync::Mutex;
        let received: std::sync::Arc<Mutex<Vec<(ProgressPhase, u32, u32)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let received_clone = received.clone();
        let context = Context::new().with_progress_callback(move |phase, step, total| {
            received_clone.lock().unwrap().push((phase, step, total));
            true
        });
        context
            .check_progress(ProgressPhase::Thumbnail, 1, 1)
            .unwrap();
        context
            .check_progress(ProgressPhase::Hashing, 3, 10)
            .unwrap();
        let r = received.lock().unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], (ProgressPhase::Thumbnail, 1, 1));
        assert_eq!(r[1], (ProgressPhase::Hashing, 3, 10));
    }

    #[test]
    fn test_check_progress_indeterminate_total_passes_through() {
        // total=0 means indeterminate; the callback must still receive it correctly
        // and returning true should not cancel.
        use std::sync::Mutex;
        let received: std::sync::Arc<Mutex<Vec<(ProgressPhase, u32, u32)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let received_clone = received.clone();
        let context = Context::new().with_progress_callback(move |phase, step, total| {
            received_clone.lock().unwrap().push((phase, step, total));
            true
        });
        context
            .check_progress(ProgressPhase::Hashing, 1, 0)
            .unwrap();
        context
            .check_progress(ProgressPhase::Hashing, 2, 0)
            .unwrap();
        let r = received.lock().unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], (ProgressPhase::Hashing, 1, 0));
        assert_eq!(r[1], (ProgressPhase::Hashing, 2, 0));
    }

    #[test]
    fn test_cancel_flag_checked_between_callbacks() {
        // cancel() called between two check_progress calls (no callback involved)
        // should cause the second call to return OperationCancelled.
        let context = Context::new();
        assert!(context.check_progress(ProgressPhase::Hashing, 1, 0).is_ok());
        context.cancel();
        assert!(matches!(
            context.check_progress(ProgressPhase::Hashing, 2, 0),
            Err(Error::OperationCancelled)
        ));
    }

    #[test]
    fn test_named_phase_carries_the_registered_slot() {
        use std::sync::Mutex;
        let received = Arc::new(Mutex::new(Vec::new()));
        let callback_received = received.clone();
        let mut context = Context::new().with_progress_callback(move |phase, _, _| {
            if let ProgressPhase::Named(phase) = phase {
                callback_received.lock().unwrap().push(phase);
            }
            true
        });
        let key = "org.example.test.registered";
        assert_eq!(context.register_progress_phase(key).unwrap(), 0);
        assert_eq!(context.register_progress_phase(key).unwrap(), 0);
        let registered = NamedPhase::new(key).unwrap();
        let unregistered = NamedPhase::new("org.example.test.unregistered").unwrap();
        context.report_progress(&registered, 1, 1).unwrap();
        context.report_progress(&unregistered, 1, 1).unwrap();
        Context::clone(&context)
            .report_progress(&registered, 1, 1)
            .unwrap();
        let received = received.lock().unwrap();
        let slots: Vec<_> = received.iter().map(NamedPhase::slot).collect();
        assert_eq!(slots, [Some(0), None, Some(0)]);
        assert_eq!(received[0], registered);
    }

    #[test]
    fn test_nested_progress_report_callbacks_are_rejected() {
        use std::sync::Mutex;
        let phase = NamedPhase::new("org.example.test.reentrant").unwrap();
        let same_callback: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
        let nested = Arc::new(Mutex::new(Vec::new()));
        let (callback_phase, callback_same, callback_nested) =
            (phase.clone(), same_callback.clone(), nested.clone());
        let context = Context::new().with_progress_callback(move |_, _, _| {
            let same = callback_same.lock().unwrap().clone();
            if let Some(same) = same {
                let mut reporter = same.progress(callback_phase.clone(), 0);
                let rejected = matches!(reporter.advance_progress(), Err(Error::BadParam(_)))
                    && reporter.step == 0;
                let unrelated = Context::new().report_progress(&callback_phase, 1, 1);
                callback_nested
                    .lock()
                    .unwrap()
                    .push((rejected, unrelated.is_ok()));
            }
            true
        });
        *same_callback.lock().unwrap() = Some(Context::clone(&context));
        context.report_progress(&phase, 1, 1).unwrap();
        same_callback.lock().unwrap().take();
        assert_eq!(*nested.lock().unwrap(), [(true, true)]);
        context.report_progress(&phase, 1, 1).unwrap();
    }

    #[test]
    fn test_progress_reporter_counts_a_cancelled_step() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        };
        let refused_once = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        let (callback_refused, callback_received) = (refused_once.clone(), received.clone());
        let context = Context::new().with_progress_callback(move |_, step, _| {
            callback_received.lock().unwrap().push(step);
            callback_refused.swap(true, Ordering::Relaxed)
        });
        let mut reporter = context.progress(NamedPhase::new("org.example.test.retry").unwrap(), 2);
        assert!(matches!(
            reporter.advance_progress(),
            Err(Error::OperationCancelled)
        ));
        reporter.advance_progress().unwrap();
        assert_eq!(*received.lock().unwrap(), [1, 2]);
    }

    #[test]
    fn test_invalid_custom_phase_registrations_are_rejected() {
        for key in ["", "a\0b", &"k".repeat(MAX_PHASE_KEY_LEN + 1)] {
            assert!(matches!(NamedPhase::new(key), Err(Error::BadParam(_))));
        }
        let multibyte = format!("{}k", "é".repeat((MAX_PHASE_KEY_LEN - 1) / 2));
        assert_eq!(multibyte.len(), MAX_PHASE_KEY_LEN);
        assert_eq!(NamedPhase::new(&multibyte).unwrap().key(), multibyte);
        let mut context = Context::new();
        for slot in 0..Context::PROGRESS_PHASE_SLOTS {
            context
                .register_progress_phase(&format!("org.example.test.slot{slot}"))
                .unwrap();
        }
        assert!(matches!(
            context.register_progress_phase("org.example.test.one_too_many"),
            Err(Error::BadParam(_))
        ));
        assert_eq!(
            context
                .register_progress_phase("org.example.test.slot0")
                .unwrap(),
            0
        );
        let last_phase = context.progress_phase_by_slot(31).unwrap();
        assert_eq!(
            (last_phase.key(), last_phase.slot()),
            ("org.example.test.slot31", Some(31))
        );
        assert_eq!(context.progress_phase_by_slot(32), None);
    }

    #[test]
    fn test_valid_progress_reporter_counts_steps_and_report_progress() {
        use std::sync::Mutex;
        let named = NamedPhase::new("org.example.test.reporter").unwrap();
        let phase = ProgressPhase::Named(named.clone());
        let received = Arc::new(Mutex::new(Vec::new()));
        let callback_received = received.clone();
        let context = Context::new().with_progress_callback(move |phase, step, total| {
            callback_received.lock().unwrap().push((phase, step, total));
            true
        });
        let mut determinate = context.progress(named.clone(), 2);
        determinate.advance_progress().unwrap();
        determinate.advance_progress().unwrap();
        determinate.advance_progress().unwrap();
        let mut indeterminate = context.progress(named.clone(), 0);
        indeterminate.advance_progress().unwrap();
        indeterminate.advance_progress().unwrap();
        let mut near_max = ProgressReporter {
            context: &context,
            phase: named.clone(),
            step: u32::MAX - 1,
            total: 0,
        };
        near_max.advance_progress().unwrap();
        near_max.advance_progress().unwrap();
        context.report_progress(&named, 7, 9).unwrap();
        for (step, total) in [(0, 0), (0, 3), (4, 3)] {
            assert!(matches!(
                context.report_progress(&named, step, total),
                Err(Error::BadParam(_))
            ));
        }
        assert_eq!(
            *received.lock().unwrap(),
            [
                (phase.clone(), 1, 2),
                (phase.clone(), 2, 2),
                (phase.clone(), 2, 2),
                (phase.clone(), 1, 0),
                (phase.clone(), 2, 0),
                (phase.clone(), u32::MAX, 0),
                (phase.clone(), u32::MAX, 0),
                (phase, 7, 9)
            ]
        );
    }

    #[test]
    fn test_registered_slots_are_from_one_context() {
        use std::sync::Mutex;
        let mut context = Context::new();
        context
            .register_progress_phase("org.example.test.first")
            .unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let callback_received = received.clone();
        let unrelated = Context::new().with_progress_callback(move |phase, _, _| {
            if let ProgressPhase::Named(phase) = phase {
                callback_received.lock().unwrap().push(phase.slot());
            }
            true
        });
        let first = context.progress_phase_by_slot(0).unwrap();
        assert_eq!(first.slot(), Some(0));
        unrelated.report_progress(&first, 1, 1).unwrap();
        assert_eq!(*received.lock().unwrap(), [None]);
    }

    #[test]
    fn test_is_cancelled_after_cancel() {
        let context = Context::new();
        assert!(!context.is_cancelled());
        context.cancel();
        assert!(context.is_cancelled());
    }

    #[test]
    fn test_default_sync_resolver() {
        let context = Context::new();
        let _resolver = context.resolver();
    }

    #[test]
    fn test_default_async_resolver() {
        let context = Context::new();
        let _resolver = context.resolver_async();
    }

    // The default policy must NOT block direct requests to loopback/private hosts – that would
    // break enterprise OCSP/timestamp endpoints and local development. Only *redirects* to internal
    // hosts, and *direct* requests to link-local/cloud-metadata hosts (CAI-13326), are blocked. This
    // is a deliberate, documented trade-off (an accepted risk – see the "Accepted risk" section in
    // the `crate::http` module docs), not an oversight. Here a loopback mock server is reached
    // successfully under the default policy.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_default_allows_direct_internal_host() {
        use http::Request;
        use httpmock::MockServer;

        use crate::http::SyncHttpResolver;

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/manifest");
            then.status(200).body([1, 2, 3]);
        });

        let resolver = Context::new().resolver();

        let request = Request::get(format!("{}/manifest", server.base_url()))
            .body(vec![])
            .unwrap();
        let response = resolver.http_resolve(request).unwrap();

        assert_eq!(response.status(), 200);
        mock.assert_calls(1);
    }

    // Under the default policy, a redirect whose target is an internal / cloud-metadata address is
    // rejected as `RedirectTargetDisallowed` rather than being followed (SSRF – CAI-12574). The
    // initial (loopback) request is allowed; only the redirect hop is blocked.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_default_blocks_redirect_to_internal_host() {
        use http::Request;
        use httpmock::MockServer;

        use crate::http::{HttpResolverError, SyncHttpResolver};

        let server = MockServer::start();
        let redirect = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/redirect");
            then.status(302)
                .header("Location", "http://169.254.169.254/latest/meta-data/");
        });

        let resolver = Context::new().resolver();
        let request = Request::get(format!("{}/redirect", server.base_url()))
            .body(vec![])
            .unwrap();
        let result = resolver.http_resolve(request);

        assert!(
            matches!(
                result,
                Err(HttpResolverError::RedirectTargetDisallowed { .. })
            ),
            "a redirect to an internal address must be rejected"
        );
        redirect.assert_calls(1);
    }

    // Under the default policy, a request whose URI *directly* names a link-local/cloud-metadata
    // address is rejected as `MetadataOrLinkLocalUriDisallowed` (SSRF – CAI-13326), even though no
    // redirect is involved. No network call is made — the guard rejects before dialing out.
    #[test]
    fn test_default_blocks_direct_metadata_host() {
        let resolver = Context::new().resolver();
        let request = Request::get("http://169.254.169.254/latest/meta-data/")
            .body(vec![])
            .unwrap();
        let result = resolver.http_resolve(request);

        assert!(
            matches!(
                result,
                Err(HttpResolverError::MetadataOrLinkLocalUriDisallowed { .. })
            ),
            "a direct request to a link-local/cloud-metadata address must be rejected"
        );
    }

    // `allow_redirects = false` refuses to follow any redirect, reporting `RedirectDisallowed`.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_allow_redirects_false_refuses_redirect() {
        use http::Request;
        use httpmock::MockServer;

        use crate::http::{HttpResolverError, SyncHttpResolver};

        let server = MockServer::start();
        let redirect = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/redirect");
            then.status(302).header("Location", server.url("/target"));
        });
        let target = server.mock(|when, then| {
            when.method(httpmock::Method::GET).path("/target");
            then.status(200).body([1, 2, 3]);
        });

        let context = Context::new()
            .with_settings("[core]\nallow_redirects = false\n")
            .unwrap();
        let resolver = context.resolver();

        let request = Request::get(format!("{}/redirect", server.base_url()))
            .body(vec![])
            .unwrap();
        let result = resolver.http_resolve(request);

        assert!(
            matches!(result, Err(HttpResolverError::RedirectDisallowed { .. })),
            "allow_redirects = false must refuse the redirect"
        );
        redirect.assert_calls(1);
        target.assert_calls(0);
    }

    #[test]
    fn test_custom_sync_resolver() {
        use std::io::Read;

        use http::{Request, Response};

        use crate::http::SyncHttpResolver;

        // Create a mock sync resolver
        struct MockSyncResolver;

        impl SyncHttpResolver for MockSyncResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                // Return a mock response
                Ok(
                    Response::builder()
                        .status(200)
                        .body(Box::new(std::io::Cursor::new(b"mock response".to_vec()))
                            as Box<dyn Read>)
                        .unwrap(),
                )
            }
        }

        let context = Context::new().with_resolver(MockSyncResolver);
        let resolver = context.resolver();

        // Make a test request to verify it's our mock
        let request = Request::builder()
            .uri("http://example.com")
            .body(vec![])
            .unwrap();

        let response = resolver.http_resolve(request);
        assert!(response.is_ok(), "Mock resolver should succeed");

        // Read the body to verify it's our mock response
        let mut body = response.unwrap().into_body();
        let mut buffer = Vec::new();
        body.read_to_end(&mut buffer).unwrap();
        assert_eq!(buffer, b"mock response");
    }

    #[test]
    fn test_custom_resolver_is_none_until_set() {
        let context = Context::new();
        assert!(context.custom_resolver().is_none());
        assert!(context.custom_resolver_async().is_none());

        let context = context
            .with_resolver(Context::new().resolver())
            .with_resolver_async(Context::new().resolver_async());
        assert!(context.custom_resolver().is_some());
        assert!(context.custom_resolver_async().is_some());
    }

    #[test]
    fn test_clone_shares_dependencies_and_cancellation() {
        let source = Context::new()
            .with_resolver(Context::new().resolver())
            .with_progress_callback(|_, _, _| true);
        let cloned = source.clone();

        assert!(std::ptr::addr_eq(
            cloned.signer().unwrap(),
            source.signer().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &cloned.custom_resolver().unwrap(),
            &source.custom_resolver().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &cloned.progress_callback().unwrap(),
            &source.progress_callback().unwrap()
        ));
        cloned.cancel();
        assert!(source.is_cancelled());
    }

    #[test]
    fn test_clone_rebuilds_the_signer_and_resolver_from_its_settings() {
        let source = Context {
            settings: Settings::default(),
            sync_resolver_state: SyncResolverState::Default(OnceLock::new()),
            async_resolver_state: AsyncResolverState::Default(OnceLock::new()),
            signer: SignerState::FromSettings(OnceLock::new()),
            async_signer: AsyncSignerState::FromSettings(OnceLock::new()),
            progress_callback: None,
            cancel_token: CancellationToken::new(),
            #[cfg(not(target_arch = "wasm32"))]
            scheduler: None,
            io: HandlerRegistry::new(),
            progress_phases: Vec::new(),
        };
        assert!(matches!(source.signer(), Err(Error::MissingSignerSettings)));
        let _ = source.resolver();

        let mut settings = crate::utils::test::test_settings();
        settings.core.allowed_network_hosts = Some(Vec::new());
        let cloned = source.clone().with_settings(settings).unwrap();

        assert!(cloned.signer().is_ok());
        let request = Request::get("https://example.com/").body(vec![]).unwrap();
        assert!(matches!(
            cloned.resolver().http_resolve(request),
            Err(HttpResolverError::UriDisallowed { .. })
        ));
    }

    #[test]
    fn test_resolver_applies_default_request_timeout() {
        use std::{
            io::Read,
            sync::{Arc, Mutex},
            time::Duration,
        };

        use http::{Request, Response};

        use crate::http::{RequestTimeout, SyncHttpResolver};

        struct CaptureTimeout(Arc<Mutex<Option<RequestTimeout>>>);

        impl SyncHttpResolver for CaptureTimeout {
            fn http_resolve(
                &self,
                request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                *self.0.lock().unwrap() = request.extensions().get::<RequestTimeout>().copied();
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(std::io::empty()) as Box<dyn Read>)
                    .unwrap())
            }
        }

        for (context, explicit, expected) in [
            (Context::new(), None, 10_000),
            (
                Context::new()
                    .with_settings_value("core.http_request_timeout_in_ms", 250u64)
                    .unwrap(),
                None,
                250,
            ),
            (Context::new(), Some(42), 42),
        ] {
            let seen = Arc::new(Mutex::new(None));
            let context = context.with_resolver(CaptureTimeout(seen.clone()));
            let mut request = Request::get("https://example.com");
            if let Some(ms) = explicit {
                request = request.extension(RequestTimeout(Duration::from_millis(ms)));
            }
            context
                .resolver()
                .http_resolve(request.body(Vec::new()).unwrap())
                .unwrap();
            assert_eq!(
                *seen.lock().unwrap(),
                Some(RequestTimeout(Duration::from_millis(expected)))
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_async_resolver_applies_default_request_timeout() {
        use std::{
            io::Read,
            sync::{Arc, Mutex},
            time::Duration,
        };

        use async_trait::async_trait;
        use http::{Request, Response};

        use crate::http::{AsyncHttpResolver, RequestTimeout};

        struct CaptureTimeout(Arc<Mutex<Option<RequestTimeout>>>);

        #[async_trait]
        impl AsyncHttpResolver for CaptureTimeout {
            async fn http_resolve_async(
                &self,
                request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                *self.0.lock().unwrap() = request.extensions().get::<RequestTimeout>().copied();
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(std::io::empty()) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let seen = Arc::new(Mutex::new(None));
        let context = Context::new()
            .with_settings_value("core.http_request_timeout_in_ms", 250u64)
            .unwrap()
            .with_resolver_async(CaptureTimeout(seen.clone()));
        let request = Request::get("https://example.com")
            .body(Vec::new())
            .unwrap();
        context
            .resolver_async()
            .http_resolve_async(request)
            .await
            .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            Some(RequestTimeout(Duration::from_millis(250)))
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_custom_async_resolver() {
        use std::io::Read;

        use async_trait::async_trait;
        use http::{Request, Response};

        use crate::http::AsyncHttpResolver;

        // Create a mock async resolver
        struct MockAsyncResolver;

        #[async_trait]
        impl AsyncHttpResolver for MockAsyncResolver {
            async fn http_resolve_async(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                // Return a mock response
                Ok(Response::builder()
                    .status(200)
                    .body(
                        Box::new(std::io::Cursor::new(b"mock async response".to_vec()))
                            as Box<dyn Read>,
                    )
                    .unwrap())
            }
        }

        // Create a context with the custom async resolver
        let context = Context::new().with_resolver_async(MockAsyncResolver);

        // Verify the custom async resolver is used
        let resolver = context.resolver_async();

        // Make a test request to verify it's our mock
        let request = Request::builder()
            .uri("http://example.com")
            .body(vec![])
            .unwrap();

        let response = resolver.http_resolve_async(request).await;
        assert!(response.is_ok(), "Mock async resolver should succeed");

        // Read the body to verify it's our mock response
        let mut body = response.unwrap().into_body();
        let mut buffer = Vec::new();
        body.read_to_end(&mut buffer).unwrap();
        assert_eq!(buffer, b"mock async response");
    }

    #[test]
    fn test_resolver_with_allowed_hosts() {
        // Create a context with restricted allowed hosts
        let settings_toml = r#"
            [core]
            allowed_network_hosts = ["example.com", "test.org"]
        "#;

        // Get the resolver
        let context = Context::new().with_settings(settings_toml).unwrap();
        let _resolver = context.resolver();

        // Note: We can't easily test the actual restriction behavior here
        // without making real HTTP requests, but we verify the resolver is created
        // with the allowed hosts configuration
        assert_eq!(
            context
                .settings()
                .core
                .allowed_network_hosts
                .as_ref()
                .unwrap()
                .len(),
            2,
            "Should have 2 allowed hosts configured"
        );
    }

    #[test]
    fn test_resolver_caching() {
        // Create a context
        let context = Context::new();
        let _resolver1 = context.resolver();
        let _resolver2 = context.resolver();
        let _resolver3 = context.resolver();

        // The test passes if we can call resolver() multiple times without errors
        // The OnceLock ensures the same resolver is returned (initialized once)
        // We can't easily compare trait object pointers, but the fact that
        // repeated calls succeed proves the caching works
    }

    #[test]
    fn test_async_resolver_caching() {
        // Create a context
        let context = Context::new();

        // Get the async resolver multiple times
        let _resolver1 = context.resolver_async();
        let _resolver2 = context.resolver_async();
        let _resolver3 = context.resolver_async();

        // The test passes if we can call resolver_async() multiple times without errors
        // The OnceLock ensures the same resolver is returned (initialized once)
    }

    #[test]
    fn test_set_resolver() {
        use std::io::Read;

        use http::{Request, Response};

        use crate::http::SyncHttpResolver;

        // Define a custom resolver
        struct CustomResolver;
        impl SyncHttpResolver for CustomResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                let body = Box::new(std::io::Cursor::new(b"custom sync response".to_vec()));
                Ok(Response::builder()
                    .status(200)
                    .body(body as Box<dyn Read>)
                    .unwrap())
            }
        }

        // Create a context and mutate it with set_resolver
        let mut context = Context::new();
        let result = context.set_resolver(CustomResolver);
        assert!(result.is_ok(), "set_resolver should succeed");

        // Verify the resolver was set by calling it
        let resolver = context.resolver();
        let request = Request::builder()
            .uri("http://example.com")
            .body(Vec::new())
            .unwrap();

        let response = resolver.http_resolve(request);
        assert!(response.is_ok(), "Custom resolver should be callable");

        let mut body = response.unwrap().into_body();
        let mut buffer = Vec::new();
        body.read_to_end(&mut buffer).unwrap();
        assert_eq!(buffer, b"custom sync response");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_set_resolver_async() {
        use std::io::Read;

        use async_trait::async_trait;
        use http::{Request, Response};

        use crate::http::AsyncHttpResolver;

        // Define a custom async resolver
        struct CustomAsyncResolver;

        #[async_trait]
        impl AsyncHttpResolver for CustomAsyncResolver {
            async fn http_resolve_async(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, crate::http::HttpResolverError> {
                Ok(Response::builder()
                    .status(200)
                    .body(
                        Box::new(std::io::Cursor::new(b"custom async response".to_vec()))
                            as Box<dyn Read>,
                    )
                    .unwrap())
            }
        }

        // Create a context and mutate it with set_resolver_async
        let mut context = Context::new();
        let result = context.set_resolver_async(CustomAsyncResolver);
        assert!(result.is_ok(), "set_resolver_async should succeed");

        // Verify the async resolver was set by calling it
        let resolver = context.resolver_async();
        let request = Request::builder()
            .uri("http://example.com")
            .body(Vec::new())
            .unwrap();

        let response = resolver.http_resolve_async(request).await;
        assert!(response.is_ok(), "Custom async resolver should be callable");

        let mut body = response.unwrap().into_body();
        let mut buffer = Vec::new();
        body.read_to_end(&mut buffer).unwrap();
        assert_eq!(buffer, b"custom async response");
    }

    #[test]
    fn test_set_signer() {
        // Create a custom test signer (Es256)
        let custom_signer = test_signer(SigningAlg::Es256);

        // Create a context and mutate it with set_signer
        let mut context = Context::new();
        let result = context.set_signer(custom_signer);
        assert!(result.is_ok(), "set_signer should succeed");

        // Verify the signer was set by using it
        let signer = context.signer();
        assert!(signer.is_ok(), "Should be able to retrieve custom signer");

        let signer = signer.unwrap();
        assert_eq!(signer.alg(), SigningAlg::Es256, "Signer should be Es256");

        // Verify we can sign data
        let signature = signer.sign(b"test data");
        assert!(
            signature.is_ok(),
            "Should be able to sign with custom signer"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_set_async_signer() {
        // Create a custom async test signer (Es256)
        let custom_signer = async_test_signer(SigningAlg::Es256);

        // Create a context and mutate it with set_async_signer
        let mut context = Context::new();
        let result = context.set_async_signer(custom_signer);
        assert!(result.is_ok(), "set_async_signer should succeed");

        // Verify the async signer was set by using it
        let signer = context.async_signer();
        assert!(
            signer.is_ok(),
            "Should be able to retrieve custom async signer"
        );

        let signer = signer.unwrap();
        assert_eq!(
            signer.alg(),
            SigningAlg::Es256,
            "Async signer should be Es256"
        );

        // Verify we can sign data
        let signature = signer.sign(b"test data".to_vec()).await;
        assert!(
            signature.is_ok(),
            "Should be able to sign with custom async signer"
        );
    }

    #[test]
    fn test_set_methods_replace_previous_values() {
        // Create a context with initial signer (Ps256)
        let initial_signer = test_signer(SigningAlg::Ps256);
        let mut context = Context::new().with_signer(initial_signer);

        // Verify initial signer
        let signer = context.signer().unwrap();
        assert_eq!(
            signer.alg(),
            SigningAlg::Ps256,
            "Initial signer should be Ps256"
        );

        // Replace with new signer (Es256) using set_signer
        let new_signer = test_signer(SigningAlg::Es256);
        context.set_signer(new_signer).unwrap();

        // Verify signer was replaced
        let signer = context.signer().unwrap();
        assert_eq!(
            signer.alg(),
            SigningAlg::Es256,
            "Signer should now be Es256"
        );
    }

    #[test]
    fn test_custom_io_handler_overrides_builtin() {
        use crate::asset_io::{AssetIO, C2paReader, ReadSeek};

        struct NoopReader;
        impl C2paReader for NoopReader {
            fn read_c2pa(&self, _: &mut dyn ReadSeek) -> crate::Result<Vec<u8>> {
                Ok(b"custom-cai".to_vec())
            }

            fn read_xmp(&self, _: &mut dyn ReadSeek) -> Option<String> {
                None
            }
        }

        struct CustomHandler;
        impl AssetIO for CustomHandler {
            fn new(_: &str) -> Self {
                CustomHandler
            }

            fn get_handler(&self, _: &str) -> Box<dyn AssetIO> {
                Box::new(CustomHandler)
            }

            fn get_reader(&self) -> &dyn C2paReader {
                &NoopReader
            }

            fn supported_types(&self) -> &[&str] {
                &["image/jpeg"]
            }
        }

        let mut ctx = Context::new();
        ctx.io.add_boxed_handler(Box::new(CustomHandler));

        // Custom handler claims "image/jpeg" — it should win over the built-in.
        let handler = ctx.io().handler("image/jpeg");
        assert!(handler.is_some(), "should find a handler for image/jpeg");

        // Verify our handler is invoked by reading via get_reader_handler.
        let reader_handler = ctx.io().reader("image/jpeg");
        assert!(reader_handler.is_some());
        let mut stream = std::io::Cursor::new(vec![]);
        let result = reader_handler.unwrap().read_c2pa(&mut stream);
        assert_eq!(result.unwrap(), b"custom-cai");

        // Built-in format not claimed by the custom handler should fall through.
        assert!(
            ctx.io().handler("image/png").is_some(),
            "png should still resolve via builtin"
        );
    }

    #[test]
    fn test_builtin_handlers_still_work_without_custom() {
        let ctx = Context::new();
        assert!(ctx.io().handler("image/jpeg").is_some());
        assert!(ctx.io().handler("image/png").is_some());
        assert!(ctx.io().handler("nonexistent/format").is_none());
    }

    #[test]
    fn test_last_registered_custom_handler_wins() {
        use crate::asset_io::{AssetIO, C2paReader, ReadSeek};

        struct HandlerA;
        struct ReaderA;
        impl C2paReader for ReaderA {
            fn read_c2pa(&self, _: &mut dyn ReadSeek) -> crate::Result<Vec<u8>> {
                Ok(b"A".to_vec())
            }

            fn read_xmp(&self, _: &mut dyn ReadSeek) -> Option<String> {
                None
            }
        }
        impl AssetIO for HandlerA {
            fn new(_: &str) -> Self {
                HandlerA
            }

            fn get_handler(&self, _: &str) -> Box<dyn AssetIO> {
                Box::new(HandlerA)
            }

            fn get_reader(&self) -> &dyn C2paReader {
                &ReaderA
            }

            fn supported_types(&self) -> &[&str] {
                &["x-custom/test"]
            }
        }

        struct HandlerB;
        struct ReaderB;
        impl C2paReader for ReaderB {
            fn read_c2pa(&self, _: &mut dyn ReadSeek) -> crate::Result<Vec<u8>> {
                Ok(b"B".to_vec())
            }

            fn read_xmp(&self, _: &mut dyn ReadSeek) -> Option<String> {
                None
            }
        }
        impl AssetIO for HandlerB {
            fn new(_: &str) -> Self {
                HandlerB
            }

            fn get_handler(&self, _: &str) -> Box<dyn AssetIO> {
                Box::new(HandlerB)
            }

            fn get_reader(&self) -> &dyn C2paReader {
                &ReaderB
            }

            fn supported_types(&self) -> &[&str] {
                &["x-custom/test"]
            }
        }

        let mut ctx = Context::new();
        ctx.io.add_boxed_handler(Box::new(HandlerA));
        ctx.io.add_boxed_handler(Box::new(HandlerB));
        let reader = ctx.io().reader("x-custom/test").unwrap();
        let mut stream = std::io::Cursor::new(vec![]);
        // HandlerB was registered last, so it should win.
        assert_eq!(reader.read_c2pa(&mut stream).unwrap(), b"B");
    }

    #[test]
    fn test_cancelled_requests_convert_to_operation_cancelled() {
        use crate::{crypto::time_stamp::TimeStampError, http::HttpResolverError};

        assert!(matches!(
            Error::from(HttpResolverError::Cancelled),
            Error::OperationCancelled
        ));
        assert!(matches!(
            Error::from(TimeStampError::HttpResolverError(
                HttpResolverError::Cancelled
            )),
            Error::OperationCancelled
        ));
        assert!(matches!(
            Error::from(HttpResolverError::ResponseTooLarge),
            Error::HttpResolverError(HttpResolverError::ResponseTooLarge)
        ));
        assert!(matches!(
            Error::from(TimeStampError::HttpResolverError(
                HttpResolverError::ResponseTooLarge
            )),
            Error::TimeStampError(TimeStampError::HttpResolverError(
                HttpResolverError::ResponseTooLarge
            ))
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod request_scheduler {
        use std::{
            io::{Cursor, Read},
            num::NonZeroUsize,
            sync::{mpsc, Mutex},
            time::Duration,
        };

        use async_trait::async_trait;
        use http::{Request, Response};

        use super::*;
        use crate::http::{HttpResolverError, RequestScheduler};

        const TIMEOUT: Duration = Duration::from_secs(10);

        fn scheduler() -> RequestScheduler {
            RequestScheduler::new(NonZeroUsize::new(1).unwrap()).unwrap()
        }

        fn get() -> Request<Vec<u8>> {
            Request::get("http://example.com/")
                .body(Vec::new())
                .unwrap()
        }

        fn text(response: Response<Box<dyn Read>>) -> String {
            let mut body = String::new();
            response.into_body().read_to_string(&mut body).unwrap();
            body
        }

        /// Answers with the name of the thread that resolved the request.
        struct ThreadName;

        impl SyncHttpResolver for ThreadName {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> std::result::Result<Response<Box<dyn Read>>, HttpResolverError> {
                let name = std::thread::current().name().unwrap_or_default().to_owned();
                Ok(Response::new(
                    Box::new(Cursor::new(name.into_bytes())) as Box<dyn Read>
                ))
            }
        }

        fn on_scheduler(name: &str) -> bool {
            name.starts_with("c2pa-http-")
        }

        #[test]
        fn without_a_scheduler_requests_run_on_the_calling_thread() {
            let context = Context::new().with_resolver(ThreadName);
            assert!(!on_scheduler(&text(
                context.resolver().http_resolve(get()).unwrap()
            )));
        }

        #[test]
        fn sync_resolver_runs_on_the_scheduler() {
            let context = Context::new()
                .with_resolver(ThreadName)
                .with_request_scheduler(scheduler());
            assert!(on_scheduler(&text(
                context.resolver().http_resolve(get()).unwrap()
            )));
        }

        #[tokio::test]
        async fn async_resolver_runs_the_sync_resolver_on_the_scheduler() {
            let context = Context::new()
                .with_resolver(ThreadName)
                .with_request_scheduler(scheduler());
            let response = context
                .resolver_async()
                .http_resolve_async(get())
                .await
                .unwrap();
            assert!(on_scheduler(&text(response)));
        }

        #[tokio::test]
        async fn scheduled_requests_receive_the_default_timeout() {
            use crate::http::RequestTimeout;

            #[derive(Clone, Default)]
            struct Recorder(Arc<Mutex<Vec<Option<RequestTimeout>>>>);

            impl SyncHttpResolver for Recorder {
                fn http_resolve(
                    &self,
                    request: Request<Vec<u8>>,
                ) -> std::result::Result<Response<Box<dyn Read>>, HttpResolverError>
                {
                    let timeout = request.extensions().get::<RequestTimeout>().copied();
                    self.0.lock().unwrap().push(timeout);
                    Ok(Response::new(Box::new(std::io::empty()) as Box<dyn Read>))
                }
            }

            let recorder = Recorder::default();
            let context = Context::new()
                .with_settings_value("core.http_request_timeout_in_ms", 250u64)
                .unwrap()
                .with_resolver(recorder.clone())
                .with_request_scheduler(scheduler());
            context.resolver().http_resolve(get()).unwrap();
            context
                .resolver_async()
                .http_resolve_async(get())
                .await
                .unwrap();

            let expected = Some(RequestTimeout(Duration::from_millis(250)));
            assert_eq!(*recorder.0.lock().unwrap(), [expected, expected]);
        }

        #[tokio::test]
        async fn custom_async_resolver_is_not_scheduled() {
            struct Inline;

            #[async_trait]
            impl AsyncHttpResolver for Inline {
                async fn http_resolve_async(
                    &self,
                    _request: Request<Vec<u8>>,
                ) -> std::result::Result<Response<Box<dyn Read>>, HttpResolverError>
                {
                    Ok(Response::new(
                        Box::new(Cursor::new(b"inline".to_vec())) as Box<dyn Read>
                    ))
                }
            }

            let context = Context::new()
                .with_resolver_async(Inline)
                .with_request_scheduler(scheduler());
            let response = context
                .resolver_async()
                .http_resolve_async(get())
                .await
                .unwrap();
            assert_eq!(text(response), "inline");
        }

        #[test]
        fn cancel_ends_an_in_flight_request() {
            struct Gate {
                entered: mpsc::Sender<()>,
                release: Mutex<mpsc::Receiver<()>>,
            }

            impl SyncHttpResolver for Gate {
                fn http_resolve(
                    &self,
                    _request: Request<Vec<u8>>,
                ) -> std::result::Result<Response<Box<dyn Read>>, HttpResolverError>
                {
                    self.entered.send(()).unwrap();
                    let _ = self.release.lock().unwrap().recv_timeout(TIMEOUT);
                    Ok(Response::new(Box::new(std::io::empty()) as Box<dyn Read>))
                }
            }

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let context = Arc::new(
                Context::new()
                    .with_resolver(Gate {
                        entered: entered_tx,
                        release: Mutex::new(release_rx),
                    })
                    .with_request_scheduler(scheduler()),
            );

            let waiter = {
                let context = Arc::clone(&context);
                std::thread::spawn(move || {
                    context
                        .resolver()
                        .http_resolve(get())
                        .map(|_| ())
                        .map_err(Error::from)
                })
            };
            entered_rx.recv_timeout(TIMEOUT).unwrap();
            context.cancel();
            assert!(matches!(
                waiter.join().unwrap(),
                Err(Error::OperationCancelled)
            ));
            release_tx.send(()).unwrap();
        }
    }
}
