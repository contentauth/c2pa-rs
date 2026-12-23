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

#[cfg(feature = "file_io")]
use std::path::{Path, PathBuf};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Seek, Write},
    str::FromStr,
    sync::Arc,
};

use async_generic::async_generic;
#[cfg(feature = "json_schema")]
use schemars::JsonSchema;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use serde_with::skip_serializing_none;
use uuid::Uuid;
use zip::ZipArchive;

#[allow(deprecated)]
use crate::assertions::{CreativeWork, Exif};
// Only the experimental filtering API resolves ingredient references by positional assertion
// label, so these helpers are needed only when that feature is enabled.
#[cfg(feature = "unstable_builder_filter")]
use crate::jumbf::labels::{
    assertion_label_from_uri, label_segment_from_uri, parse_positional_label,
};
use crate::{
    assertion::{AssertionBase, AssertionDecodeError},
    assertions::{
        c2pa_action,
        labels::{self, parse_label},
        Action, ActionTemplate, Actions, AssertionMetadata, BmffHash, BoxHash, DataHash,
        DigitalSourceType, EmbeddedData, ExclusionsMap, Metadata, SoftwareAgent, TimeStamp, User,
        UserCbor,
    },
    claim::{Claim, ClaimAssertionType},
    context::{Context, ProgressPhase},
    crypto::cose,
    error::{Error, Result},
    jumbf::labels::manifest_label_from_uri,
    maybe_send_sync::MaybeSend,
    resource_store::{ResourceRef, ResourceResolver, ResourceStore, UriOrResource},
    settings::{builder::TimeStampFetchScope, MAX_ASSERTIONS},
    store::Store,
    utils::{
        merkle::MerkleAccumulator, mime::format_to_mime, path_utils::sanitize_archive_path,
        xmp_inmemory_utils::XmpInfo,
    },
    AsyncSigner, ClaimGeneratorInfo, EphemeralSigner, HashRange, HashedUri, Ingredient,
    ManifestAssertionKind, Reader, Relationship, Signer,
};

/// Label for the `archive:type` field in working-store archive metadata.
const ARCHIVE_TYPE: &str = "archive:type";

/// Label for the `archive::ingredient_id` field in working-store archive metadata.
const ARCHIVE_INGREDIENT_ID: &str = "archive::ingredient_id";

/// The hash binding type that a [`Builder`] will use for embeddable signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashType {
    /// Requires placeholder, exclusions, hash, then sign.
    Data,

    /// Requires placeholder, hash, then sign.
    /// Exclusions are derived automatically from the BMFF structure.
    Bmff,

    /// Requires hash then sign only, no placeholder (when `prefer_box_hash` is enabled).
    Box,
}

/// How a JUMBF working-store archive is built and tagged (`org.contentauth.archive.metadata` / `archive:type`).
#[derive(Debug, Clone)]
pub(crate) enum ArchiveKind {
    /// Full manifest store for [`Builder::to_archive`].
    Builder,
    /// Single-ingredient slice for [`Builder::write_ingredient_archive`].
    Ingredient {
        /// Ingredient [`label`](Ingredient::label) if set, otherwise [`instance_id`](Ingredient::instance_id).
        ingredient_id: String,
    },
}

impl ArchiveKind {
    pub fn from_metadata(metadata: &Metadata) -> Option<Self> {
        let archive_type = metadata.value.get(ARCHIVE_TYPE)?.as_str()?;
        match archive_type {
            labels::ARCHIVE_TYPE_BUILDER => Some(ArchiveKind::Builder),
            labels::ARCHIVE_TYPE_INGREDIENT => {
                let ingredient_id = metadata
                    .value
                    .get(ARCHIVE_INGREDIENT_ID)?
                    .as_str()?
                    .to_string();
                Some(ArchiveKind::Ingredient { ingredient_id })
            }
            _ => None,
        }
    }
}

/// Use a ManifestDefinition to define a manifest and to build a `ManifestStore`.
/// A manifest is a collection of ingredients and assertions
/// used to define a claim that can be signed and embedded into a file.
#[skip_serializing_none]
#[derive(Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "json_schema", derive(JsonSchema))]
#[non_exhaustive]
pub struct ManifestDefinition {
    /// The version of the claim.  Defaults to 2, the only version that can be signed.
    ///
    /// C2PA v1 claim signing was removed in 0.93.0: signing with `Some(1)` fails.
    /// Reading and validating existing C2PA v1 claims is unaffected.
    /// See the [migration guide](https://github.com/contentauth/c2pa-rs/blob/main/docs/c2pa-v1-signing-migration.md).
    pub claim_version: Option<u8>,

    /// Optional prefix added to the generated Manifest Label
    /// This is typically a reverse domain name.
    pub vendor: Option<String>,

    /// Software that generated the claim, as a list of [`ClaimGeneratorInfo`].
    ///
    /// In JSON, when this key is **omitted** (or the array is empty), the value is
    /// resolved at claim-building time: settings.builder.claim_generator_info if set, otherwise
    /// on the active [`Context`] is used if set, otherwise [`ClaimGeneratorInfo::default`].
    /// A non-empty list in the definition is used as given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_generator_info: Vec<ClaimGeneratorInfo>,

    /// Optional manifest metadata. This will be deprecated in the future; not recommended to use.
    pub metadata: Option<Vec<AssertionMetadata>>,

    /// A human-readable title, generally source filename.
    pub title: Option<String>,

    /// The format of the source file as a MIME type.
    #[serde(default = "default_format")]
    pub format: String,

    /// Instance ID from `xmpMM:InstanceID` in XMP metadata.
    #[serde(default = "default_instance_id")]
    pub instance_id: String,

    /// An optional ResourceRef to a thumbnail image that represents the asset that was signed.
    /// Must be available when the manifest is signed.
    pub thumbnail: Option<ResourceRef>,

    /// A List of ingredients
    #[serde(default = "default_vec::<Ingredient>")]
    pub ingredients: Vec<Ingredient>,

    /// A list of assertions
    #[serde(default = "default_vec::<AssertionDefinition>")]
    pub assertions: Vec<AssertionDefinition>,

    /// JUMBF URIs of assertions to redact from ingredient manifests.
    ///
    /// Each URI has the form
    /// `self#jumbf=/c2pa/<manifest_label>/c2pa.assertions/<assertion_label>`.
    /// Use a [`Reader`](crate::Reader) to discover the manifest label.
    /// See the [redaction guide](https://github.com/contentauth/c2pa-rs/blob/main/docs/redaction.md)
    /// for details.
    pub redactions: Option<Vec<String>>,

    /// Allows you to pre-define the manifest label, which must be unique.
    /// Not intended for general use.  If not set, it will be assigned automatically.
    pub label: Option<String>,

    /// Hash algorithm used for asset hashing (DataHash, BmffHash) and assertion hashing
    /// in the claim.  Defaults to `"sha256"` when not set.
    ///
    /// Valid values: `"sha256"`, `"sha384"`, `"sha512"`.
    ///
    /// This sets the claim-level `alg` field and is the default used by
    /// [`Builder::update_hash_from_stream`].  It can be overridden on individual
    /// hard binding assertions (e.g. a pre-constructed `DataHash`) by setting
    /// the assertion's own `alg` field before adding it to the builder.
    ///
    /// Named `hash_alg` (rather than `alg`) to avoid collision with the signer's
    /// signature algorithm, which uses the same key in some combined JSON configurations.
    pub hash_alg: Option<String>,
}

fn default_instance_id() -> String {
    format!("xmp.iid:{}", Uuid::new_v4())
}

fn default_format() -> String {
    "application/octet-stream".to_owned()
}

/// Parses a manifest definition from a JSON string.
impl FromStr for ManifestDefinition {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        serde_json::from_str(value).map_err(Error::JsonError)
    }
}

/// Implement TryFrom for &str (JSON string).
impl TryFrom<&str> for ManifestDefinition {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        value.parse()
    }
}

/// Implement TryFrom for String.
impl TryFrom<String> for ManifestDefinition {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.as_str().try_into()
    }
}

/// Implement TryFrom for &String
impl TryFrom<&String> for ManifestDefinition {
    type Error = Error;

    fn try_from(value: &String) -> Result<Self> {
        value.as_str().try_into()
    }
}

/// Implement TryFrom for serde_json::Value
impl TryFrom<serde_json::Value> for ManifestDefinition {
    type Error = Error;

    fn try_from(value: serde_json::Value) -> Result<Self> {
        serde_json::from_value(value).map_err(Error::JsonError)
    }
}

/// Retains legacy numeric-array input for soft-binding byte fields (see #2689).
/// Explicit json_b64 byte markers are decoded generically before this step.
fn normalize_legacy_cbor_assertion(label: &str, value: &mut c2pa_cbor::Value) {
    if labels::base(label) == labels::SOFT_BINDING {
        crate::assertions::soft_binding_bytes_to_bstr(value);
    }
}

fn default_vec<T>() -> Vec<T> {
    Vec::new()
}

/// This allows the assertion to be expressed as CBOR or JSON.
/// The default is CBOR unless you specify that an assertion should be JSON.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[cfg_attr(feature = "json_schema", derive(JsonSchema))]
#[serde(untagged)]
pub enum AssertionData {
    #[cfg_attr(feature = "json_schema", schemars(skip))]
    Cbor(c2pa_cbor::Value),
    Json(serde_json::Value),
}

/// Defines an assertion that consists of a label that can be either
/// a C2PA-defined assertion label or a custom label in reverse domain format.
#[derive(Debug, Serialize, Clone)]
#[cfg_attr(feature = "json_schema", derive(JsonSchema))]
#[non_exhaustive]
pub struct AssertionDefinition {
    /// An assertion label in reverse domain format
    pub label: String,
    /// The assertion data. For CBOR assertions, JSON input accepts json_b64
    /// `b64'<base64>'` strings for byte fields at any depth.
    pub data: AssertionData,
    /// The kind of assertion data, either Cbor or Json (defaults to Cbor)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ManifestAssertionKind>,
    /// True if this assertion is attributed to the signer (defaults to false)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub created: bool,
}

impl<'de> Deserialize<'de> for AssertionDefinition {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Helper {
            label: String,
            data: serde_json::Value,
            #[serde(default)]
            kind: Option<ManifestAssertionKind>,
            #[serde(default)]
            created: bool,
        }

        let helper = Helper::deserialize(deserializer)?;

        let data = match helper.kind {
            Some(ManifestAssertionKind::Json) => AssertionData::Json(helper.data),
            Some(ManifestAssertionKind::Cbor) | None => {
                let mut cbor_val = crate::utils::json_b64::from_json_b64(helper.data)
                    .map_err(serde::de::Error::custom)?;
                normalize_legacy_cbor_assertion(&helper.label, &mut cbor_val);
                AssertionData::Cbor(cbor_val)
            }
            _ => {
                return Err(serde::de::Error::custom(format!(
                    "Unsupported assertion kind for label {}",
                    helper.label
                )));
            }
        };

        Ok(AssertionDefinition {
            label: helper.label,
            data,
            kind: helper.kind,
            created: helper.created,
        })
    }
}

impl AssertionDefinition {
    pub(crate) fn label(&self) -> &str {
        self.label.as_str()
    }

    pub(crate) fn created(&self) -> bool {
        self.created
    }

    pub(crate) fn to_assertion<T: DeserializeOwned>(&self) -> Result<T> {
        match &self.data {
            AssertionData::Json(value) => serde_json::from_value(value.clone()).map_err(|e| {
                Error::AssertionDecoding(AssertionDecodeError::from_err(
                    self.label.to_owned(),
                    None,
                    "application/json".to_owned(),
                    e,
                ))
            }),
            AssertionData::Cbor(value) => {
                c2pa_cbor::value::from_value(value.clone()).map_err(|e| {
                    Error::AssertionDecoding(AssertionDecodeError::from_err(
                        self.label.to_owned(),
                        None,
                        "application/cbor".to_owned(),
                        e,
                    ))
                })
            }
        }
    }
}

/// Represents the type of builder flow being used.
///
/// This determines how the builder will be used, such as creating a new asset, opening an existing asset,
/// or updating an existing asset.
#[derive(Debug, Deserialize, Serialize, PartialEq, Clone)]
#[cfg_attr(feature = "json_schema", derive(JsonSchema))]
pub enum BuilderIntent {
    /// This is a new digital creation, a DigitalSourceType is required.
    ///
    /// The Manifest must not have have a parent ingredient.
    /// A `c2pa.created` action will be added if not provided.
    #[serde(rename = "create")]
    Create(DigitalSourceType),

    /// This is an edit of a pre-existing parent asset.
    ///
    /// The Manifest must have a parent ingredient.
    /// A parent ingredient will be generated from the source stream if not otherwise provided.
    /// A `c2pa.opened action will be tied to the parent ingredient.
    #[serde(rename = "edit")]
    Edit,

    /// A restricted version of Edit for non-editorial changes.
    ///
    /// There must be only one ingredient, as a parent.
    /// No changes can be made to the hashed content of the parent.
    /// There are additional restrictions on the types of changes that can be made.
    #[serde(rename = "update")]
    Update,
}

/// Use a Builder to add a signed manifest to an asset.
///
/// ## Example: Adding a signed manifest to an asset
///
/// ```
/// # use c2pa::Result;
/// use std::io::Cursor;
///
/// use c2pa::{Builder, Context};
/// use serde::Serialize;
///
/// #[derive(Serialize)]
/// struct Test {
///     my_tag: usize,
/// }
///
/// # fn main() -> Result<()> {
/// let context =
///     Context::new().with_settings(include_str!("../tests/fixtures/test_settings.toml"))?;
/// let mut builder = Builder::from_context(context).with_definition(r#"{"title": "Test"}"#)?;
/// builder.add_assertion("org.contentauth.test", &Test { my_tag: 42 })?;
///
/// // Embed a signed manifest into the destination stream.
/// let mut source = std::fs::File::open("tests/fixtures/C.jpg")?;
/// let mut dest = Cursor::new(Vec::new());
/// let _c2pa_data = builder.save_to_stream("image/jpeg", &mut source, &mut dest)?;
/// # Ok(())
/// # }
/// ```
#[skip_serializing_none]
#[derive(Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "json_schema", derive(JsonSchema))]
pub struct Builder {
    #[serde(flatten)]
    /// A collection of ingredients and assertions used to define a claim that can be signed and embedded into a file.
    /// In most cases, you create this from a JSON manifest definition.
    pub definition: ManifestDefinition,

    /// Optional remote URL for the manifest.
    pub remote_url: Option<String>,

    /// If true, the manifest store will not be embedded in the asset on sign.
    pub no_embed: bool,

    /// Base path to search for resources.
    #[cfg(feature = "file_io")]
    #[serde(skip)]
    base_path: Option<PathBuf>,

    /// A builder should construct a created, opened or updated manifest.
    intent: Option<BuilderIntent>,

    /// Manifest labels to fetch timestamps for.
    ///
    /// Examples of a manifest label may include:
    /// - `contentauth:urn:uuid:c2677d4b-0a93-4444-876f-ed2f2d40b8cf`
    /// - `urn:c2pa:fa479510-2a7d-c165-7b26-488a267f4c6a`
    pub timestamp_manifest_labels: HashSet<String>,

    /// Container for binary assets (like thumbnails).
    #[serde(skip)]
    pub(crate) resources: ResourceStore,

    // Contains the builder context
    #[serde(skip)]
    context: Arc<Context>,

    // Raw JUMBF byte length stored by placeholder() for padding in sign_embeddable().
    #[serde(skip)]
    placeholder_jumbf_len: Option<usize>,

    // Accumulator to assist with hashing mdat bytes for BmffHash assertions.
    #[serde(skip)]
    bmff_hasher: MerkleAccumulator,
}

impl AsRef<Builder> for Builder {
    fn as_ref(&self) -> &Self {
        self
    }
}

/// Returns `true` if `child` resolves to a location inside `ancestor`.
///
/// Both are canonicalized so symlinks and `.`/`..` segments are resolved; if
/// canonicalization fails (e.g. a path does not exist) it falls back to a
/// lexical prefix comparison.
#[cfg(feature = "file_io")]
fn path_is_within(child: &Path, ancestor: &Path) -> bool {
    match (child.canonicalize(), ancestor.canonicalize()) {
        (Ok(child), Ok(ancestor)) => child.starts_with(ancestor),
        _ => child.starts_with(ancestor),
    }
}

impl Builder {
    /// Creates a new [`Builder`] struct from a [`Context`].
    ///
    /// This method takes ownership of the Context and wraps it in an Arc internally.
    /// Use this for single-use contexts where you don't need to share the context.
    ///
    /// Use [`Builder::default()`] when no special configuration is needed.
    /// Use [`Builder::from_shared_context`] to share a context across multiple builders.
    ///
    /// # Arguments
    /// * `context` - The [`Context`] to use for this [`Builder`].
    ///
    /// # Returns
    /// * A new [`Builder`].
    ///
    /// # Example
    /// ```
    /// # use c2pa::{Context, Builder, Result};
    /// # fn main() -> Result<()> {
    /// // With default settings (no explicit context needed):
    /// let builder = Builder::default();
    ///
    /// // With custom settings:
    /// let context = Context::new().with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?;
    /// let builder = Builder::from_context(context);
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_context(context: Context) -> Self {
        Self {
            context: Arc::new(context),
            ..Default::default()
        }
    }

    /// Creates a new [`Builder`] struct from a shared [`Context`].
    ///
    /// This method allows sharing a single Context across multiple builders or readers.
    /// The Arc is cloned internally, so you pass a reference.
    ///
    /// # Arguments
    /// * `context` - A reference to an `Arc<Context>` to share.
    ///
    /// # Returns
    /// * A new [`Builder`].
    ///
    /// # Example
    /// ```
    /// # use c2pa::{Context, Builder, Result};
    /// # use std::sync::Arc;
    /// # fn main() -> Result<()> {
    /// // Create a shared context once
    /// let ctx = Arc::new(Context::new().with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?);
    ///
    /// // Share it across multiple builders
    /// let builder1 = Builder::from_shared_context(&ctx);
    /// let builder2 = Builder::from_shared_context(&ctx);
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_shared_context(context: &Arc<Context>) -> Self {
        Self {
            context: Arc::clone(context),
            ..Default::default()
        }
    }

    /// Returns a reference to the [`Context`] used by this [`Builder`].
    ///
    /// This allows access to settings, signers, and other context configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Context, Builder, Result};
    /// # fn main() -> Result<()> {
    /// let context = Context::new();
    /// let builder = Builder::from_context(context);
    ///
    /// // Access settings
    /// let settings = builder.context().settings();
    /// # Ok(())
    /// # }
    /// ```
    pub fn context(&self) -> &Arc<Context> {
        &self.context
    }

    /// Sets the [`BuilderIntent`] for this [`Builder`].
    ///
    /// An intent lets the API know what kind of manifest to create.
    /// and check that you are doing the right thing.
    /// It can also do things for you, like add parent ingredients from the source asset
    /// and automatically add required c2pa.created or c2pa.opened actions.
    /// Intents are `Create`, `Edit`, or `Update`:
    /// - `Create` requires a `DigitalSourceType` and is used for assets without a parent ingredient.
    /// - `Edit` requires a parent ingredient and is used for most assets that are being edited.
    /// - `Update` is a special case with many restrictions but is more compact than `Edit`.
    /// # Arguments
    /// * `intent` - The [`BuilderIntent`] for this [`Builder`].
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    pub fn set_intent(&mut self, intent: BuilderIntent) -> &mut Self {
        // Note: We can't modify context.settings anymore since Context is in an Arc
        // The intent is stored in the Builder itself
        self.intent = Some(intent);
        self
    }

    /// Returns the current [`BuilderIntent`] for this [`Builder`], if set.
    /// If not set, it will use the Settings default intent.
    pub fn intent(&self) -> Option<BuilderIntent> {
        let mut intent = self.intent.clone();
        if intent.is_none() {
            let settings = self.context.settings();
            intent = settings.builder.intent.clone();
        }
        intent
    }

    /// Sets the [`ManifestDefinition`] for this [`Builder`].
    ///
    /// This method accepts anything that can be converted into a [`ManifestDefinition`],
    /// including JSON strings, [`ManifestDefinition`] objects, and [`serde_json::Value`]s.
    ///
    /// # Arguments
    /// * `definition` - Anything that can be converted into a [`ManifestDefinition`]:
    ///   - A JSON string: `r#"{"title": "My Image"}"#`
    ///   - A `ManifestDefinition` object
    ///   - A `serde_json::Value`
    ///
    /// # Returns
    /// * The modified [`Builder`].
    ///
    /// # Errors
    /// * Returns an [`Error`] if the definition cannot be converted.
    ///
    /// # Notes
    /// * This will overwrite any existing definition in the [`Builder`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Builder, ManifestDefinition, Result};
    /// # fn main() -> Result<()> {
    /// // From JSON string
    /// let builder = Builder::default().with_definition(r#"{"title": "My Image"}"#)?;
    ///
    /// // From ManifestDefinition
    /// let mut def = ManifestDefinition::default();
    /// def.title = Some("My Image".to_string());
    /// let builder = Builder::default().with_definition(def)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_definition<D>(mut self, definition: D) -> Result<Self>
    where
        D: TryInto<ManifestDefinition>,
        Error: From<D::Error>,
    {
        self.definition = definition.try_into()?;
        Ok(self)
    }

    /// Returns a [Vec] of MIME types that the API is able to sign.
    pub fn supported_mime_types() -> Vec<String> {
        Context::default().io().writer_mime_types()
    }

    /// Returns the claim version for this builder.
    ///
    /// If not set, defaults to 2. Only version 2 can be signed; see
    /// [`ManifestDefinition::claim_version`].
    pub fn claim_version(&self) -> u8 {
        self.definition.claim_version.unwrap_or(2)
    }

    /// Sets the [`ClaimGeneratorInfo`] for this [`Builder`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use c2pa::{Builder, ClaimGeneratorInfo, Result};
    /// # fn main() -> Result<()> {
    /// let mut builder = Builder::default();
    /// builder.set_claim_generator_info(ClaimGeneratorInfo::new("my_app"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_claim_generator_info<I>(&mut self, claim_generator_info: I) -> &mut Self
    where
        I: Into<ClaimGeneratorInfo>,
    {
        self.definition.claim_generator_info = [claim_generator_info.into()].to_vec();
        self
    }

    /// Sets the MIME format for this [`Builder`].
    ///
    /// # Arguments
    /// * `format` - The format (MIME type) of the asset associated with this [`Builder`].
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    pub fn set_format<S: Into<String>>(&mut self, format: S) -> &mut Self {
        self.definition.format = format.into();
        self
    }

    /// ⚠️ **Deprecated Soon**
    /// This method is planned to be deprecated in a future release.
    /// Usage should be limited and temporary.
    ///
    /// Sets the resource directory for this [`Builder`]
    ///
    /// # Arguments
    /// * `base_path` - The directory to search in to find the resources.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    #[cfg(feature = "file_io")]
    pub fn set_base_path<P: Into<PathBuf>>(&mut self, base_path: P) -> &mut Self {
        let base_path = base_path.into();
        // make sure the resource store is updated to the current base path
        #[cfg(feature = "file_io")]
        self.resources.set_base_path(&base_path);

        self.base_path = Some(base_path);
        self
    }

    /// Returns the base path used to search for resources, if set.
    #[cfg(feature = "file_io")]
    pub fn base_path(&self) -> Option<&Path> {
        self.base_path.as_deref()
    }

    /// Apply the resource base path and manifest containment root before disk-backed
    /// resources are read at claim time.
    ///
    /// `base_path` is where relative identifiers are resolved from; the containment
    /// root is the boundary they may not escape (defaults to `base_path`).
    ///
    /// Each ingredient is confined to its own base directory, widened to the
    /// top-level manifest root only when that base lives *inside* the manifest tree.
    /// This lets a nested ingredient (base is a subdirectory of the manifest dir)
    /// reference sibling resources via `..`, while an ingredient loaded from an
    /// unrelated directory (e.g. via `--parent`) stays confined to its own folder
    /// and is not spuriously allowed to escape — or forced to escape — the manifest
    /// root.
    #[cfg(feature = "file_io")]
    fn apply_resource_base_path(&mut self) {
        if let Some(base_path) = self.base_path.clone() {
            self.resources.set_base_path(&base_path);
            self.resources.set_resource_root(&base_path);
            for ingredient in self.definition.ingredients.iter_mut() {
                let ingredient_root = match ingredient.resources().base_path() {
                    Some(ingredient_base) if path_is_within(ingredient_base, &base_path) => {
                        base_path.clone()
                    }
                    Some(ingredient_base) => ingredient_base.to_path_buf(),
                    None => base_path.clone(),
                };
                ingredient
                    .resources_mut()
                    .set_resource_root(ingredient_root);
            }
        }
    }

    /// Sets the remote_url for this [`Builder`].
    ///
    /// The URL must return the manifest data and is injected into the destination asset when signing.
    /// For remote-only manifests, set the `no_embed` flag to `true`.
    ///
    /// # Arguments
    /// * `url` - The URL where the manifest will be available.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    pub fn set_remote_url<S: Into<String>>(&mut self, url: S) -> &mut Self {
        self.remote_url = Some(url.into());
        self
    }

    /// Sets the `no_embed` flag for this [`Builder`].
    ///
    /// If true, the manifest store will not be embedded in the destination asset on sign.
    /// This is useful for sidecar and remote manifests.
    ///
    /// # Arguments
    /// * `no_embed` - A Boolean flag to set the `no_embed` flag.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    pub fn set_no_embed(&mut self, no_embed: bool) -> &mut Self {
        self.no_embed = no_embed;
        self
    }

    /// Sets a thumbnail for the [`Builder`].
    ///
    /// The thumbnail should represent the associated asset for this [`Builder`].
    ///
    /// # Arguments
    /// * `format` - The format of the thumbnail.
    /// * `stream` - A stream from which to read the thumbnail.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if the thumbnail is not valid.
    pub fn set_thumbnail<S, R>(&mut self, format: S, stream: &mut R) -> Result<&mut Self>
    where
        S: Into<String>,
        R: Read + Seek + ?Sized,
    {
        // just read into a buffer until resource store handles reading streams
        let mut resource = Vec::new();
        stream.read_to_end(&mut resource)?;
        // add the resource and set the resource reference
        self.resources.add(&self.definition.instance_id, resource)?;
        self.definition.thumbnail = Some(ResourceRef::new(
            format,
            self.definition.instance_id.clone(),
        ));
        Ok(self)
    }

    /// Adds a CBOR assertion to the manifest.
    /// In most cases, use this function instead of `add_assertion_json`, unless the assertion must be stored in JSON format.
    fn check_assertion_limit(&self) -> Result<()> {
        if self.definition.assertions.len() >= MAX_ASSERTIONS {
            return Err(Error::TooManyAssertions {
                max: MAX_ASSERTIONS,
            });
        }
        Ok(())
    }

    /// Adds an assertion to the manifest,
    /// preserving its `kind` and `created`/`gathered` attribution.
    pub(crate) fn add_assertion_impl<S, T>(
        &mut self,
        label: S,
        data: &T,
        kind: Option<ManifestAssertionKind>,
        created: bool,
    ) -> Result<&mut Self>
    where
        S: Into<String>,
        T: Serialize,
    {
        self.check_assertion_limit()?;
        let label: String = label.into();
        let assertion_data = match kind {
            Some(ManifestAssertionKind::Json) => AssertionData::Json(serde_json::to_value(data)?),
            _ => {
                let mut value = crate::utils::json_b64::from_json_b64(data)?;
                normalize_legacy_cbor_assertion(&label, &mut value);
                AssertionData::Cbor(value)
            }
        };
        self.definition.assertions.push(AssertionDefinition {
            label,
            data: assertion_data,
            kind,
            created,
        });
        Ok(self)
    }

    /// Byte strings can be supplied as json_b64 `b64'<base64>'` strings at any depth.
    /// Numeric arrays remain arrays, except for legacy soft-binding byte fields.
    ///
    /// # Arguments
    /// * `label` - A label for the assertion.
    /// * `data` - The data for the assertion. The data can be any Serde-serializable type or an AssertionDefinition.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if the assertion is not valid.
    pub fn add_assertion<S, T>(&mut self, label: S, data: &T) -> Result<&mut Self>
    where
        S: Into<String>,
        T: Serialize,
    {
        self.add_assertion_impl(label, data, None, false)
    }

    /// Adds a JSON assertion to the manifest.
    /// Use only when the assertion must be stored in JSON format.
    ///
    /// # Arguments
    /// * `label` - A label for the assertion.
    /// * `data` - The data for the assertion; must be a Serde-serializable type.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if the assertion is not valid.
    pub fn add_assertion_json<S, T>(&mut self, label: S, data: &T) -> Result<&mut Self>
    where
        S: Into<String>,
        T: Serialize,
    {
        self.add_assertion_impl(label, data, Some(ManifestAssertionKind::Json), false)
    }

    /// Adds a single action to the manifest.
    /// This is a convenience method for adding an action to the `Actions` assertion.
    ///
    /// # Arguments
    /// * `action` - The action name as a string.
    /// * `data` - The data for the action as a Serde-serializable type.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if the action is not valid.
    /// # Example
    /// ```rust
    /// use c2pa::Builder;
    /// use serde_json::json;
    /// let created_action = json!({
    ///    "action": "c2pa.placed",
    ///    "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
    /// });
    ///
    /// let mut builder = Builder::default();
    /// builder.add_action(created_action);
    /// ```
    pub fn add_action<T>(&mut self, action: T) -> Result<&mut Self>
    where
        T: Serialize,
    {
        // Allow actions to be a Actions struct, or JSON string, or a serde_json::Value.
        let action_value = serde_json::to_value(action)?;
        let action: Action = serde_json::from_value(action_value).map_err(Error::JsonError)?;

        // if an actions assertion already exists, we will append to it
        // if not, we will create a new one
        match self
            .definition
            .assertions
            .iter()
            .position(|a| a.label().starts_with(Actions::LABEL))
        {
            Some(pos) => {
                // In-place replacement/update
                let actions: Actions = self.definition.assertions[pos].to_assertion()?;
                let actions = actions.add_action(action);
                self.definition.assertions[pos].data =
                    AssertionData::Cbor(c2pa_cbor::value::to_value(&actions)?);
            }
            None => {
                let actions = Actions::new().add_action(action);
                self.add_assertion(Actions::LABEL_VERSIONED, &actions)?;
            }
        }
        Ok(self)
    }

    /// Retains only the actions for which `keep` returns true, across every actions assertion.
    ///
    /// `keep` is applied to each action in each `c2pa.actions*` assertion. A manifest may carry
    /// more than one (a created-list actions assertion, which holds the inception action, plus a
    /// gathered-list actions assertion of user actions), and all are filtered. When anything is
    /// removed from an assertion, its `allActionsIncluded` is set to `false`. An actions assertion
    /// left with no actions is dropped entirely.
    ///
    /// The inception action (`c2pa.created`/`c2pa.opened`) is always kept regardless of `keep`, and
    /// is moved to index 0 of its assertion if needed, so a manifest that already carries an
    /// inception stays valid per the C2PA spec. This only ever affects the created-list actions
    /// assertion; a gathered-list assertion has no inception action to keep.
    ///
    /// This does not touch ingredients. Call [`Builder::filter_ingredients`]
    /// (`filter_ingredients(|_| false)` to drop all orphans) afterwards if you also want to drop
    /// ingredients now orphaned by the removed actions. If you want to rescue an ingredient (and
    /// keep the action referencing it, even when `keep` alone would drop it), use
    /// [`Builder::filter_actions_and_ingredients`] instead.
    ///
    /// # Arguments
    /// * `keep` - A predicate; the action is retained when it returns true.
    /// # Returns
    /// * A mutable reference to the [`Builder`]. A no-op if there is no actions assertion.
    /// # Errors
    /// * Returns an [`Error`] if an assertion cannot be decoded or rebuilt.
    ///
    /// <div class="warning">
    ///
    /// **Experimental.** This method is available only with the `unstable_builder_filter`
    /// feature enabled. It is exempt from this crate's usual semantic-versioning stability
    /// guarantees and may change in a backward-incompatible way, or be removed entirely, in any
    /// release.
    ///
    /// </div>
    #[cfg(feature = "unstable_builder_filter")]
    pub fn filter_actions<F>(&mut self, mut keep: F) -> Result<&mut Self>
    where
        F: FnMut(&Action) -> bool,
    {
        // Every actions assertion (created-list and gathered-list), in positional order.
        let positions: Vec<usize> = self
            .definition
            .assertions
            .iter()
            .enumerate()
            .filter(|(_, a)| a.label().starts_with(Actions::LABEL))
            .map(|(i, _)| i)
            .collect();

        let mut emptied: Vec<usize> = Vec::new();
        for pos in positions {
            // Decode a working copy; all fallible work happens before any mutation of `self`.
            let mut actions: Actions = self.definition.assertions[pos].to_assertion()?;
            let original_len = actions.actions.len();

            // Force-keep the inception action regardless of the predicate. Only the created-list
            // assertion contains one, so this never affects a gathered-list assertion.
            actions.actions.retain(|a| {
                keep(a) || a.action() == c2pa_action::CREATED || a.action() == c2pa_action::OPENED
            });

            if actions.actions.is_empty() {
                // A c2pa.actions assertion must have a non-empty actions array. Only a gathered
                // assertion can reach empty (the created one keeps its inception); drop it rather
                // than erroring, mirroring how an empty actions assertion is otherwise omitted.
                emptied.push(pos);
                continue;
            }

            // Keep the surviving inception at index 0 of its assertion. A no-op for valid input
            // where it is already first.
            if let Some(idx) = actions.actions.iter().position(|a| {
                a.action() == c2pa_action::CREATED || a.action() == c2pa_action::OPENED
            }) {
                if idx != 0 {
                    let inception = actions.actions.remove(idx);
                    actions.actions.insert(0, inception);
                }
            }

            if actions.actions.len() < original_len {
                // `allActionsIncluded` is a v2 actions-assertion field; the SDK always writes the
                // latest assertion version, so this is always safe when anything was removed.
                actions.all_actions_included = Some(false);
            }

            // Replace the data in place: preserves the entry's label, `created` flag, and kind,
            // and never leaves the Builder without its assertion on error.
            self.definition.assertions[pos].data =
                AssertionData::Cbor(c2pa_cbor::value::to_value(&actions)?);
        }

        // Remove emptied assertions from the back so earlier indices stay valid.
        for pos in emptied.into_iter().rev() {
            self.definition.assertions.remove(pos);
        }

        Ok(self)
    }

    /// Retains ingredients, then rewrites positional ingredient references so linked actions
    /// stay valid.
    ///
    /// An ingredient is kept if any of the following hold:
    /// - it is referenced by a current action (via `parameters.ingredients` URLs or the
    ///   `ingredientIds`/`instanceId` parameters) in any actions assertion,
    /// - it is a [`Relationship::ParentOf`] ingredient (lineage for `c2pa.opened`), or
    /// - `rescue` returns true for it.
    ///
    /// `rescue` therefore only ever rescues an otherwise-orphaned ingredient; it can never drop a
    /// referenced or lineage ingredient (that would break spec validation). Use `rescue` for
    /// provenance-aware policy, e.g. "this ingredient's embedded manifest chain contains a signal
    /// of interest, so retain the whole ingredient (and its nested chain)"; the closure may inspect
    /// the ingredient's [`manifest_data`](Ingredient::manifest_data) to decide. Prune all orphans
    /// with `filter_ingredients(|_| false)`. Call [`Builder::filter_actions`] first if you are also
    /// removing actions: the keep-set is computed from whatever actions currently remain. If a
    /// rescued ingredient's action was already removed by a prior `filter_actions` call, that
    /// action stays removed — use [`Builder::filter_actions_and_ingredients`] instead if you need
    /// the rescue decision to also keep the referencing action.
    ///
    /// # Arguments
    /// * `rescue` - A predicate that can rescue an otherwise-orphaned ingredient by returning true.
    ///   This is invoked exactly once per ingredient (no matter what), in positional order,
    ///   to make sure a positional/stateful predicate stays aligned with the ingredient list.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if an assertion cannot be decoded or rebuilt.
    ///
    /// <div class="warning">
    ///
    /// **Experimental.** This method is available only with the `unstable_builder_filter`
    /// feature enabled. It is exempt from this crate's usual semantic-versioning stability
    /// guarantees and may change in a backward-incompatible way, or be removed entirely, in any
    /// release.
    ///
    /// </div>
    #[cfg(feature = "unstable_builder_filter")]
    pub fn filter_ingredients<F>(&mut self, mut rescue: F) -> Result<&mut Self>
    where
        F: FnMut(&Ingredient) -> bool,
    {
        // Snapshot ingredient ids in positional order BEFORE pruning so the positional `__N`
        // references can be remapped afterwards. The id is label-or-instance_id, matching how
        // `to_claim` keys ingredients (builder.rs `ingredient_map`) and how `ingredientIds`
        // parameters resolve.
        let pre_filter_ids: Vec<String> = self
            .definition
            .ingredients
            .iter()
            .map(Ingredient::effective_id_internal)
            .collect();

        // Every actions assertion (created-list and gathered-list): references can live in any of
        // them, and each must have its positional URLs rewritten after the prune.
        let actions_positions: Vec<usize> = self
            .definition
            .assertions
            .iter()
            .enumerate()
            .filter(|(_, a)| a.label().starts_with(Actions::LABEL))
            .map(|(i, _)| i)
            .collect();

        // Decode each actions assertion (WITHOUT mutating self) and union the referenced-ingredient
        // keep-set across all of them.
        let mut keep_set: HashSet<String> = HashSet::new();
        let mut decoded: Vec<(usize, Actions)> = Vec::with_capacity(actions_positions.len());
        for pos in actions_positions {
            let actions: Actions = self.definition.assertions[pos].to_assertion()?;
            for action in &actions.actions {
                keep_set.extend(action_ingredient_ref_ids(action, &pre_filter_ids));
            }
            decoded.push((pos, actions));
        }

        // Prune: keep referenced, `parentOf`, or caller-rescued ingredients; drop the rest.
        // Evaluate `rescue` before the short-circuit so it runs exactly once per ingredient, in
        // order: a positional/stateful predicate (e.g. from `filter_actions_and_ingredients`) would
        // otherwise desync when an earlier ingredient is kept via the keep-set or `parentOf`.
        self.definition.ingredients.retain(|ing| {
            let rescued = rescue(ing);
            keep_set.contains(&ing.effective_id_internal())
                || matches!(ing.relationship(), &Relationship::ParentOf)
                || rescued
        });

        // Rewrite each actions assertion's positional `__N` references to the ingredients' new
        // positions, then replace its data in place. Encoding runs before the mutation, so an
        // error leaves the Builder intact.
        let new_ids: Vec<String> = self
            .definition
            .ingredients
            .iter()
            .map(Ingredient::effective_id_internal)
            .collect();
        let id_to_new_idx: HashMap<&str, usize> = new_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();
        for (pos, mut actions) in decoded {
            rewrite_action_ingredient_urls(&mut actions, &pre_filter_ids, &id_to_new_idx)?;
            self.definition.assertions[pos].data =
                AssertionData::Cbor(c2pa_cbor::value::to_value(&actions)?);
        }

        Ok(self)
    }

    /// Retains actions and ingredients together in one call.
    ///
    /// Calling [`Builder::filter_actions`] then [`Builder::filter_ingredients`] separately is
    /// order-dependent: the action filter can drop an action (e.g. `c2pa.edited`) before its
    /// ingredient gets a chance to be rescued, orphaning the link. This method removes that
    /// ordering concern by deciding rescues up front, so a rescued ingredient's action is force-
    /// kept too.
    ///
    /// An action is kept if `keep_action` returns true, it is the inception action
    /// (`c2pa.created`/`c2pa.opened`), or it references an ingredient `rescue_ingredient` would
    /// keep. An ingredient is kept if it is referenced by a surviving action, it is a
    /// [`Relationship::ParentOf`] ingredient, or `rescue_ingredient` returns true for it.
    /// `rescue_ingredient` is called exactly once per ingredient.
    ///
    /// # Arguments
    /// * `keep_action` - A predicate; the action is retained when it returns true.
    /// * `rescue_ingredient` - A predicate that can rescue an otherwise-orphaned ingredient (and
    ///   the action referencing it) by returning true.
    /// # Returns
    /// * A mutable reference to the [`Builder`].
    /// # Errors
    /// * Returns an [`Error`] if an assertion cannot be decoded or rebuilt, or if action retention
    ///   would leave an actions assertion with no actions.
    ///
    /// <div class="warning">
    ///
    /// **Experimental.** This method is available only with the `unstable_builder_filter`
    /// feature enabled. It is exempt from this crate's usual semantic-versioning stability
    /// guarantees and may change in a backward-incompatible way, or be removed entirely, in any
    /// release.
    ///
    /// </div>
    #[cfg(feature = "unstable_builder_filter")]
    pub fn filter_actions_and_ingredients<FA, FI>(
        &mut self,
        mut keep_action: FA,
        mut rescue_ingredient: FI,
    ) -> Result<&mut Self>
    where
        FA: FnMut(&Action) -> bool,
        FI: FnMut(&Ingredient) -> bool,
    {
        // Single pass over ingredients: snapshot positional order (`pre_filter_ids`) and evaluate
        // `rescue_ingredient` up front, exactly once per ingredient (`rescued_ids`), so an action
        // referencing a to-be-rescued ingredient can be protected before any action is dropped.
        let mut pre_filter_ids: Vec<String> = Vec::with_capacity(self.definition.ingredients.len());
        let mut rescued_by_index: Vec<bool> = Vec::with_capacity(self.definition.ingredients.len());
        let mut rescued_ids: HashSet<String> = HashSet::new();
        for ing in &self.definition.ingredients {
            let id = ing.effective_id_internal();
            let rescued = rescue_ingredient(ing);
            if rescued {
                rescued_ids.insert(id.clone());
            }
            rescued_by_index.push(rescued);
            pre_filter_ids.push(id);
        }

        self.filter_actions(|a| {
            keep_action(a)
                || action_ingredient_ref_ids(a, &pre_filter_ids)
                    .iter()
                    .any(|id| rescued_ids.contains(id))
        })?;

        // `filter_actions` never touches `self.definition.ingredients`, so this still iterates in
        // the same positional order as the snapshot above. `filter_ingredients` invokes this
        // closure exactly once per ingredient, in order, so `next_index` stays aligned.
        let mut next_index = 0usize;
        self.filter_ingredients(|_ing| {
            let rescued = rescued_by_index[next_index];
            next_index += 1;
            rescued
        })
    }

    /// Request a trusted timestamp for manifests with the given label.
    ///
    /// This only records the label on the builder. During signing, any matching manifest(s) will
    /// have a [`TimeStamp`] assertion generated using the configured timestamping authority
    /// ([`Signer::time_authority_url`], with any [`Signer::timestamp_request_headers`]) if a
    /// timestamp for that manifest does not already exist.
    ///
    /// If [`TimeStampSettings::enabled`] is specified, the manifest labels specified here and the
    /// manifest labels obtained from the setting's scope will be merged and fetched.
    ///
    /// Examples of a manifest label may include:
    /// - `contentauth:urn:uuid:c2677d4b-0a93-4444-876f-ed2f2d40b8cf`
    /// - `urn:c2pa:fa479510-2a7d-c165-7b26-488a267f4c6a`
    ///
    /// [`Signer::time_authority_url`]: crate::Signer::time_authority_url
    /// [`Signer::timestamp_request_headers`]: crate::Signer::timestamp_request_headers
    /// [`TimeStamp`]: crate::assertions::TimeStamp
    /// [`TimeStampSettings::enabled`]: crate::settings::builder::TimeStampSettings::enabled
    pub fn add_timestamp(&mut self, manifest_label: impl Into<String>) -> &mut Self {
        self.timestamp_manifest_labels.insert(manifest_label.into());
        self
    }

    /// Adds an [`Ingredient`] to the manifest with JSON and a stream.
    // TODO: Add example.
    ///
    /// # Arguments
    /// * `ingredient_json` - A JSON string representing the [`Ingredient`].  This ingredient is merged  with the ingredient specified in the `stream` argument, and these values take precedence.
    /// * `format` - The format of the [`Ingredient`].
    /// * `stream` - A stream from which to read the [`Ingredient`].  This ingredient is merged  with the ingredient specified in the `ingredient_json` argument, whose values take precedence.  You can specify values here that are not specified in `ingredient_json`.
    /// # Returns
    /// * A mutable reference to the [`Ingredient`].
    /// # Errors
    /// * Returns an [`Error`] if the [`Ingredient`] is not valid
    #[async_generic]
    pub fn add_ingredient_from_stream<'a, T, R>(
        &'a mut self,
        ingredient_json: T,
        format: &str,
        stream: &mut R,
    ) -> Result<&'a mut Ingredient>
    where
        T: Into<String>,
        R: Read + Seek + Send,
    {
        self.context
            .check_progress(ProgressPhase::AddingIngredient, 1, 1)?;

        #[allow(unused_mut)]
        let mut ingredient: Ingredient = Ingredient::from_json(&ingredient_json.into())?;
        ingredient.chain_resolver_to(&mut self.resources);

        if format == "c2pa" || format == "application/c2pa" {
            let parent_ingredient = self.add_ingredient_from_archive(stream)?;
            parent_ingredient.merge(&ingredient);
            return self
                .definition
                .ingredients
                .last_mut()
                .ok_or(Error::IngredientNotFound);
        }

        let ingredient = if _sync {
            ingredient.with_stream(format, stream, &self.context)?
        } else {
            ingredient
                .with_stream_async(format, stream, &self.context)
                .await?
        };

        self.definition.ingredients.push(ingredient);

        self.definition
            .ingredients
            .last_mut()
            .ok_or(Error::IngredientNotFound)
    }

    /// Adds an [`Ingredient`] to the manifest from an existing Ingredient.
    pub fn add_ingredient<I>(&mut self, ingredient: I) -> &mut Self
    where
        I: Into<Ingredient>,
    {
        let ingredient: Ingredient = ingredient.into();
        // If the ingredient was loaded from a manifest store, chain its resolver
        // onto builder.resources so that builder.resources.get(uri) can serve
        // bytes from that store without eagerly copying them.
        ingredient.chain_resolver_to(&mut self.resources);
        self.definition.ingredients.push(ingredient);
        self
    }

    /// Adds a resource to the manifest.
    ///
    /// The ID must match an identifier in the manifest.
    ///
    /// # Arguments
    /// * `id` - The identifier for the resource.
    /// * `stream` - A stream to read the resource from.
    /// # Returns
    /// * A mutable reference to the Builder.
    /// # Errors
    /// * Returns an [`Error`] if the resource is not valid.
    pub fn add_resource(
        &mut self,
        id: &str,
        mut stream: impl Read + Seek + Send,
    ) -> Result<&mut Self> {
        let sanitized_id = sanitize_archive_path(id)?;

        if self.resources.exists(&sanitized_id) {
            return Err(Error::BadParam(id.to_string())); // todo add specific error
        }
        let mut buf = Vec::new();
        let _size = stream.read_to_end(&mut buf)?;
        self.resources.add(sanitized_id, buf)?;
        Ok(self)
    }

    /// Unpacks an archive stream into a Builder.
    ///
    /// # Arguments
    /// * `stream` - A stream from which to read the archive.
    /// # Returns
    /// * A new Builder.
    /// # Errors
    /// * Returns an [`Error`] if the archive cannot be read.
    fn old_from_archive(stream: impl Read + Seek + Send) -> Result<Self> {
        let mut zip = ZipArchive::new(stream).map_err(|e| Error::OtherError(Box::new(e)))?;

        // entries aren't stored compressed, so avoid decompressing anything that can exhaust memory
        for index in 0..zip.len() {
            let file = zip
                .by_index_raw(index)
                .map_err(|err| Error::OtherError(Box::new(err)))?;
            if file.compression() != zip::CompressionMethod::Stored {
                return Err(Error::BadParam(
                    "builder archive entries must be stored, not compressed".to_string(),
                ));
            }
        }

        // First read the manifest.json file.
        let mut manifest_file = zip
            .by_name("manifest.json")
            .map_err(|e| Error::OtherError(Box::new(e)))?;
        let mut manifest_buf = Vec::new();
        manifest_file.read_to_end(&mut manifest_buf)?;
        let mut builder: Builder =
            serde_json::from_slice(&manifest_buf).map_err(|e| Error::OtherError(Box::new(e)))?;
        drop(manifest_file);
        // Load all the files in the resources folder.
        for i in 0..zip.len() {
            let mut file = zip
                .by_index(i)
                .map_err(|e| Error::OtherError(Box::new(e)))?;
            let file_name = file
                .name()
                .map_err(|e| Error::OtherError(Box::new(e)))?
                .into_owned();

            if file_name.starts_with("resources/") && file_name != "resources/" {
                // Validate the full path from the archive to prevent path traversal
                let _sanitized_path = sanitize_archive_path(&file_name)?;

                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                let id = file_name
                    .split('/')
                    .nth(1)
                    .ok_or(Error::BadParam("Invalid resource path".to_string()))?;

                // Sanitize id to prevent path traversal via stored key
                let sanitized_id = sanitize_archive_path(id)?;

                //println!("adding resource {}", id);
                builder.resources.add(sanitized_id, data)?;
            }

            // Load the c2pa_manifests.
            // Adds the manifest data to any ingredient that has a matching active_manfiest label.
            if file_name.starts_with("manifests/") && file_name != "manifests/" {
                // Validate the full path from the archive to prevent path traversal
                let _sanitized_path = sanitize_archive_path(&file_name)?;

                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                let manifest_label = file_name
                    .split('/')
                    .nth(1)
                    .ok_or(Error::BadParam("Invalid manifest path".to_string()))?;

                // Sanitize manifest_label to prevent path traversal
                let _sanitized_label = sanitize_archive_path(manifest_label)?;

                let manifest_label = manifest_label.replace(['_'], ":");
                for ingredient in builder.definition.ingredients.iter_mut() {
                    if let Some(active_manifest) = ingredient.active_manifest() {
                        if manifest_label.starts_with(active_manifest) {
                            ingredient.set_manifest_data(data.clone())?;
                        }
                    }
                }
            }

            // Keep this for temporary unstable api support (un-versioned).
            // Earlier method used numbered library folders instead of manifests.
            if file_name.starts_with("ingredients/") && file_name != "ingredients/" {
                // Validate the full path from the archive to prevent path traversal
                let _sanitized_path = sanitize_archive_path(&file_name)?;

                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                let index: usize = file_name
                    .split('/')
                    .nth(1)
                    .ok_or_else(|| Error::BadParam("Invalid ingredient path".to_string()))?
                    .parse::<usize>()
                    .map_err(|_| Error::BadParam("Invalid ingredient path".to_string()))?;
                let id = file_name.split('/').nth(2).unwrap_or_default();

                // Sanitize id to prevent path traversal via stored key
                let sanitized_id = if !id.is_empty() {
                    sanitize_archive_path(id)?
                } else {
                    String::new()
                };

                if index >= builder.definition.ingredients.len() {
                    Err(Error::OtherError(Box::new(std::io::Error::other(format!(
                        "Invalid ingredient index {index}"
                    )))))?; // todo add specific error
                }
                builder.definition.ingredients[index]
                    .resources_mut()
                    .add(sanitized_id, data)?;
            }
        }
        Ok(builder)
    }

    /// Creates a builder archive from the builder and writes it to a stream.
    ///
    /// # Arguments
    /// * `stream` - A stream to write the C2PA archive into.
    ///
    /// # Errors
    /// * Returns an [`Error`] if the archive cannot be written.
    pub fn to_archive(&self, mut stream: impl Write + Seek) -> Result<()> {
        if self.context.settings().builder.generate_c2pa_archive == Some(false) {
            return Err(Error::NotImplemented(
                "ZIP archive format is no longer supported; remove the generate_c2pa_archive=false setting".to_string(),
            ));
        }
        let c2pa_data = self.working_store_sign(ArchiveKind::Builder)?;
        stream.write_all(&c2pa_data)?;
        Ok(())
    }

    /// Writes a JUMBF working-store archive that contains a single ingredient from this builder.
    ///
    /// The archive is tagged with `org.contentauth.archive.metadata` and
    /// [`labels::ARCHIVE_TYPE_INGREDIENT`](crate::assertions::labels::ARCHIVE_TYPE_INGREDIENT) so it can be
    /// distinguished from a full builder archive when reading with [`Self::add_ingredient_from_archive`].
    ///
    /// The exported manifest is **not** a lossless slice of the parent: it uses one cloned ingredient
    /// and a fresh claim instance id; other ingredients are omitted.
    ///
    /// # Arguments
    /// * `ingredient_id` - Ingredient [`label`](Ingredient::label) if set, otherwise [`instance_id`](Ingredient::instance_id).
    /// * `stream` - Destination for the `application/c2pa` bytes.
    ///
    /// # Errors
    /// * Returns [`Error::BadParam`] if the ingredient is not found, or JUMBF archives are disabled in settings.
    pub fn write_ingredient_archive(
        &self,
        ingredient_id: &str,
        mut stream: impl Write + Seek,
    ) -> Result<()> {
        if self.context.settings().builder.generate_c2pa_archive != Some(true) {
            return Err(Error::BadParam(
                "write_ingredient_archive requires Settings.builder.generate_c2pa_archive == true (JUMBF working-store format)"
                    .to_string(),
            ));
        }
        let c2pa_data = self.working_store_sign(ArchiveKind::Ingredient {
            ingredient_id: ingredient_id.to_string(),
        })?;
        stream.write_all(&c2pa_data)?;
        Ok(())
    }

    /// Add manifest store from an archive stream to the [`Builder`].
    ///
    /// Archives contain unsigned working stores (signed with BoxHash placeholder),
    /// so validation is skipped regardless of the Context's `verify_after_reading` setting.
    ///
    /// # Arguments
    /// * `stream` - The stream to read the archive from.
    ///
    /// # Returns
    /// The updated [`Builder`] with the loaded archive content.
    ///
    /// # Errors
    /// Returns an [`Error`] if the archive cannot be read.
    ///
    /// # Example
    /// ```no_run
    /// # use c2pa::{Builder, Context, Result};
    /// # use std::io::Cursor;
    /// # fn main() -> Result<()> {
    /// // Load builder from archive with custom context
    /// let context = Context::new().with_settings(r#"{"verify": {"verify_after_reading": false}}"#)?;
    ///
    /// # let archive_data = vec![]; // placeholder
    /// # let stream = Cursor::new(archive_data);
    /// let builder = Builder::from_context(context).with_archive(stream)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_archive(self, stream: impl Read + Seek + Send) -> Result<Self> {
        let mut stream = stream;
        // A legacy ZIP archive that loads must still pass the claim version check.
        if let Ok(mut builder) = Self::old_from_archive(&mut stream) {
            builder.context = self.context;
            builder.check_claim_version()?;
            return Ok(builder);
        }
        // if the old method fails, try the new method
        // Archives contain unsigned working stores (signed with BoxHash placeholder)

        let mut validation_log = crate::status_tracker::StatusTracker::default();
        stream.rewind()?; // Ensure stream is at the start

        // Load the store without verification to avoid CBOR parsing errors on placeholder signatures
        let store = Store::from_stream(
            "application/c2pa",
            &mut stream,
            &mut validation_log,
            &self.context,
        )?;

        let mut reader = Reader::from_shared_context(&self.context);
        reader.with_store(store, &mut validation_log)?;
        reader.into_builder()
    }

    /// Only C2PA v2 claims can be signed.
    fn check_claim_version(&self) -> Result<()> {
        if self.claim_version() != 2 {
            return Err(Error::BadParam(format!(
                "unsupported claim_version {}: signing C2PA v1 claims was removed in 0.93.0, \
                 omit claim_version or set it to 2",
                self.claim_version()
            )));
        }
        Ok(())
    }

    // Convert a Manifest into a Claim
    fn to_claim(&self) -> Result<Claim> {
        self.check_claim_version()?;
        // A fixed time of validation is for reproducing a validation, never for
        // making a new manifest: it could accept an ingredient that fails now.
        if self.context.settings().verify.validation_time.is_some() {
            return Err(Error::BadParam(
                "verify.validation_time applies to validation only; unset it to sign".to_string(),
            ));
        }

        // utility function to add created or gathered assertions
        fn add_assertion(
            claim: &mut Claim,
            assertion: &impl AssertionBase,
            created: bool,
        ) -> Result<HashedUri> {
            if created {
                claim.add_created_assertion(assertion)
            } else {
                claim.add_assertion(assertion)
            }
        }

        let definition = &self.definition;
        let mut claim_generator_info = definition.claim_generator_info.clone();
        if claim_generator_info.is_empty() {
            //Manifest omitted `claim_generator_info` (or `[]`): one entry from settings, else
            // [`ClaimGeneratorInfo::default`].
            let info: ClaimGeneratorInfo = match self
                .context
                .settings()
                .builder
                .claim_generator_info
                .as_ref()
            {
                Some(settings) => settings.clone().try_into()?,
                None => ClaimGeneratorInfo::default(),
            };
            claim_generator_info.push(info);
        }

        for info in &mut claim_generator_info {
            info.normalize_spec_version()?;
        }
        claim_generator_info[0].insert("org.contentauth.c2pa_rs", env!("CARGO_PKG_VERSION"));

        // `claim_generator` is not used in version 2 claims.
        let claim_generator = "";

        let mut claim = match definition.label.as_ref() {
            Some(label) => Claim::new_with_user_guid(
                claim_generator,
                &label.to_string(),
                self.claim_version().into(),
            )?,
            None => Claim::new(
                claim_generator,
                definition.vendor.as_deref(),
                self.claim_version().into(),
            ),
        }
        .with_context(self.context.clone());

        // add claim generator info to claim and resolve icons
        for info in &claim_generator_info {
            let mut claim_info = info.to_owned();
            if let Some(icon) = claim_info.icon.as_ref() {
                claim_info.icon = Some(icon.to_hashed_uri(&self.resources, &mut claim)?);
            }
            claim.add_claim_generator_info(claim_info);
        }

        if let Some(remote_url) = &self.remote_url {
            if self.no_embed {
                claim.set_remote_manifest(remote_url)?;
            } else {
                claim.set_embed_remote_manifest(remote_url)?;
            }
        } else if self.no_embed {
            claim.set_external_manifest()
        }

        if let Some(title) = definition.title.as_ref() {
            claim.set_title(Some(title.to_owned()));
        }
        claim.format = Some(definition.format.clone());
        definition.instance_id.clone_into(&mut claim.instance_id);
        if let Some(alg) = definition.hash_alg.as_deref() {
            claim.alg = Some(alg.to_string());
        }

        // set compression override setting
        let compress = self.context().settings().core.prefer_compress_manifests;
        claim.set_compressed_manifest(compress);

        if let Some(thumb_ref) = definition.thumbnail.as_ref() {
            // Setting the format to "none" will ensure that no claim thumbnail is added
            if thumb_ref.format != "none" {
                //let data = self.resources.get(&thumb_ref.identifier)?;
                let mut stream = self.resources.open(thumb_ref)?;
                let mut data = Vec::new();
                stream.read_to_end(&mut data)?;
                let thumbnail = EmbeddedData::new(
                    labels::CLAIM_THUMBNAIL,
                    format_to_mime(&thumb_ref.format),
                    data,
                );
                // todo: add setting for created added thumbnails
                add_assertion(&mut claim, &thumbnail, false)?;
            }
        }
        // add all ingredients to the claim
        // We use a map to track the ingredient IDs and their hashed URIs
        let mut ingredient_map = HashMap::new();

        for ingredient in &definition.ingredients {
            // use the label if it exists and is not empty, otherwise use the instance_id
            let id = ingredient.effective_id_internal();

            // add it to the claim
            let uri = ingredient.add_to_claim(
                &mut claim,
                definition.redactions.clone(),
                Some(&self.resources),
                &self.context,
            )?;
            if !id.is_empty() {
                ingredient_map.insert(id, (ingredient.relationship(), uri));
            }
        }

        // A manifest may carry more than one actions assertion (a created-list assertion, which
        // holds the inception action, and one or more gathered-list assertions). Committing any
        // of them to the claim is deferred until every declared Actions assertion has been
        // pre-processed, so the one that belongs in `created_assertions` can be selected
        // holistically instead of by declaration order.
        let mut pending_actions: Vec<(usize, bool, Actions)> = Vec::new();
        // add any additional assertions
        for (def_index, manifest_assertion) in definition.assertions.iter().enumerate() {
            let (match_label, version, _instance) = parse_label(manifest_assertion.label());
            match match_label {
                l if l.starts_with(Actions::LABEL) => {
                    let actions = self.process_actions_assertion(
                        manifest_assertion,
                        &mut claim,
                        &ingredient_map,
                    )?;
                    pending_actions.push((def_index, manifest_assertion.created(), actions));
                }
                #[allow(deprecated)]
                CreativeWork::LABEL => {
                    let cw: CreativeWork = manifest_assertion.to_assertion()?;
                    claim.add_assertion(&cw)?;
                }
                #[allow(deprecated)]
                Exif::LABEL => {
                    let exif: Exif = manifest_assertion.to_assertion()?;
                    add_assertion(&mut claim, &exif, manifest_assertion.created())?;
                }
                BoxHash::LABEL => {
                    let box_hash: BoxHash = manifest_assertion.to_assertion()?;
                    claim.add_assertion(&box_hash)?;
                }
                DataHash::LABEL => {
                    let data_hash: DataHash = manifest_assertion.to_assertion()?;
                    claim.add_assertion(&data_hash)?;
                }
                BmffHash::LABEL => {
                    let mut bmff_hash: BmffHash = manifest_assertion.to_assertion()?;
                    bmff_hash.set_bmff_version(version);
                    claim.add_assertion(&bmff_hash)?;
                }
                Metadata::LABEL => {
                    // user metadata will go through the fallback path
                    let metadata: Metadata = manifest_assertion.to_assertion()?;
                    add_assertion(&mut claim, &metadata, manifest_assertion.created())?;
                }
                _ => match &manifest_assertion.data {
                    AssertionData::Json(value) => {
                        add_assertion(
                            &mut claim,
                            &User::new(manifest_assertion.label(), &serde_json::to_string(&value)?),
                            manifest_assertion.created(),
                        )?;
                    }
                    AssertionData::Cbor(value) => {
                        add_assertion(
                            &mut claim,
                            &UserCbor::new(manifest_assertion.label(), c2pa_cbor::to_vec(value)?),
                            manifest_assertion.created(),
                        )?;
                    }
                },
            };
        }

        self.finalize_actions(&mut claim, &ingredient_map, pending_actions)?;

        Ok(claim)
    }

    /// Resolves ingredient references and icons in a declared [Actions][crate::assertions::Actions]
    /// assertion into their final, claim-ready form.
    ///
    /// This turns `ingredientIds` action parameters into real [`HashedUri`]s (via
    /// `ingredient_map`), and resolves template/software-agent icons into hashed URIs, adding
    /// those icon assertions to `claim` as a side effect. It does **not** apply
    /// [ActionsSettings][crate::settings::ActionsSettings] or commit the result to `claim` —
    /// that's deferred to [`Builder::finalize_actions`] once every declared Actions assertion in
    /// the manifest has been seen, so the one that belongs in `created_assertions` can be chosen
    /// holistically instead of by declaration order.
    fn process_actions_assertion(
        &self,
        assertion_def: &AssertionDefinition,
        claim: &mut Claim,
        ingredient_map: &HashMap<String, (&Relationship, HashedUri)>,
    ) -> Result<Actions> {
        let mut actions: Actions = assertion_def.to_assertion()?;

        let mut updates = Vec::new();
        for (index, action) in actions.actions_mut().iter_mut().enumerate() {
            // find and remove the temporary ingredientIds parameter
            let ids = action.extract_ingredient_ids();

            if let Some(ids) = ids {
                let mut update = action.clone();
                let mut uris = Vec::new();
                for id in ids {
                    if let Some((_relationship, hash_url)) = ingredient_map.get(&id) {
                        // todo: check for relationship/action mismatches
                        uris.push(hash_url.clone());
                    } else {
                        log::error!("Action ingredientId not found: {id}");
                        return Err(Error::AssertionSpecificError(format!(
                            "Action ingredientId not found: {id}"
                        )));
                    }
                }

                update = update.set_parameter("ingredients", uris)?;

                updates.push((index, update));
            }
        }
        for update in updates {
            actions = actions.update_action(update.0, update.1);
        }

        self.resolve_action_icons(&mut actions, claim)?;

        Ok(actions)
    }

    /// Converts every resource-reference icon in `actions` into a hashed URI, adding the icon
    /// assertions to `claim`.
    ///
    /// Covers top-level `softwareAgents`, per-action `softwareAgent`, and template `icon` and
    /// `softwareAgent` icons. Icons that are already hashed URIs are left unchanged.
    fn resolve_action_icons(&self, actions: &mut Actions, claim: &mut Claim) -> Result<()> {
        let resolve_info = |info: &mut ClaimGeneratorInfo, claim: &mut Claim| -> Result<()> {
            if let Some(icon) = info.icon.as_ref() {
                let icon = icon.to_hashed_uri(&self.resources, claim)?;
                info.set_icon(icon);
            }
            Ok(())
        };

        if let Some(agents) = actions.software_agents.as_mut() {
            for info in agents {
                resolve_info(info, claim)?;
            }
        }

        if let Some(templates) = actions.templates.as_mut() {
            for template in templates {
                if let Some(icon) = template.icon.take() {
                    template.icon = Some(icon.to_hashed_uri(&self.resources, claim)?);
                }
                if let Some(info) = template.software_agent.as_mut() {
                    resolve_info(info, claim)?;
                }
            }
        }

        for action in actions.actions_mut().iter_mut() {
            if let Some(SoftwareAgent::ClaimGeneratorInfo(info)) = action.software_agent() {
                if matches!(info.icon, Some(UriOrResource::ResourceRef(_))) {
                    let mut info = info.to_owned();
                    resolve_info(&mut info, claim)?;
                    *action = std::mem::take(action).set_software_agent(info);
                }
            }
        }

        Ok(())
    }

    /// Returns the position in `pending` of the Actions assertion that must carry the
    /// manifest's inception (`c2pa.created`/`c2pa.opened`) action, per the C2PA 2.4 rule that
    /// the inception action must be the first action of the first `c2pa.actions`/
    /// `c2pa.actions.v2` assertion in `created_assertions` — not merely the first one declared.
    /// Returns `None` if no pending Actions assertion is eligible.
    ///
    /// An assertion is eligible either because it's marked `created: true`, or because it
    /// already declares an inception action itself — a manifest that writes `c2pa.created`
    /// directly into an actions assertion's data clearly intends that assertion to be the
    /// inception one, whether or not it separately set `created: true` on the assertion
    /// definition. `pending` is built in ascending declaration order, so the *first* eligible
    /// entry is also the one with the smallest declaration position, giving a deterministic
    /// result when more than one is eligible; [`Builder::finalize_actions`] separately
    /// guarantees this assertion is pushed to the claim before any other actions assertion,
    /// regardless of declaration position.
    fn select_inception_target(pending: &[(usize, bool, Actions)]) -> Option<usize> {
        pending.iter().position(|(_, created, actions)| {
            *created
                || actions
                    .actions()
                    .iter()
                    .any(|a| matches!(a.action(), c2pa_action::CREATED | c2pa_action::OPENED))
        })
    }

    /// Validates, across every declared Actions assertion, that at most one already contains a
    /// `c2pa.created`/`c2pa.opened` action, and that if one does, it's the `target` (the
    /// position selected by [`Builder::select_inception_target`] to carry the inception action).
    fn validate_declared_inception(
        pending: &[(usize, bool, Actions)],
        target: Option<usize>,
    ) -> Result<()> {
        let mut declared_inception =
            pending
                .iter()
                .enumerate()
                .filter_map(|(pos, (_, _, actions))| {
                    actions
                        .actions()
                        .iter()
                        .any(|a| matches!(a.action(), c2pa_action::CREATED | c2pa_action::OPENED))
                        .then_some(pos)
                });

        let Some(first) = declared_inception.next() else {
            return Ok(());
        };

        if declared_inception.next().is_some() {
            return Err(Error::BadParam(
                "A manifest's actions assertions may contain at most one c2pa.created or c2pa.opened action"
                    .to_string(),
            ));
        }

        if Some(first) != target {
            return Err(Error::BadParam(
                "Only the actions assertion marked created: true may contain a created or opened action"
                    .to_string(),
            ));
        }

        Ok(())
    }

    /// Merges the [ActionsSettings][crate::settings::ActionsSettings] `templates` and `actions`
    /// lists into `actions`.
    fn merge_actions_settings(&self, actions: &mut Actions) -> Result<()> {
        let action_templates = &self.context.settings().builder.actions.templates;

        if let Some(action_templates) = action_templates {
            let action_templates = action_templates
                .iter()
                .map(|template| template.clone().try_into())
                .collect::<Result<Vec<ActionTemplate>>>()?;
            match actions.templates {
                Some(ref mut templates) => {
                    templates.extend_from_slice(&action_templates);
                }
                None => actions.templates = Some(action_templates),
            }
        }

        let additional_actions = &self.context.settings().builder.actions.actions;

        if let Some(additional_actions) = additional_actions {
            let additional_actions = additional_actions
                .iter()
                .map(|action| action.clone().try_into())
                .collect::<Result<Vec<Action>>>()?;

            match actions.actions.is_empty() {
                false => {
                    actions.actions.extend(additional_actions);
                }
                true => actions.actions = additional_actions,
            }
        }

        Ok(())
    }

    /// Inserts the intent-driven `c2pa.created`/`c2pa.opened` inception action into `actions`, if
    /// it doesn't already contain one and an intent is set.
    ///
    /// This function takes into account the [Settings][crate::Settings] used to resolve
    /// [`Builder::intent`] when no explicit intent has been set.
    fn insert_auto_inception_action(
        &self,
        actions: &mut Actions,
        ingredient_map: &HashMap<String, (&Relationship, HashedUri)>,
    ) -> Result<()> {
        // https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_mandatory_presence_of_at_least_one_actions_assertion
        if actions.actions.iter().any(|action| {
            action.action() == c2pa_action::CREATED || action.action() == c2pa_action::OPENED
        }) {
            return Ok(());
        }

        let settings = self.context.settings();
        let opened_source_type = settings
            .builder
            .actions
            .auto_opened_action
            .source_type
            .clone();
        let created_source_type = settings
            .builder
            .actions
            .auto_created_action
            .source_type
            .clone();

        // look for a parentOf relationship ingredient in the ingredient map and return a copy of the hashed URI if found.
        let parent_ingredient_uri = ingredient_map
            .iter()
            .find(|(_, (relationship, _))| *relationship == &Relationship::ParentOf)
            .map(|(_, (_, uri))| uri.clone());

        let action = match self.intent() {
            Some(BuilderIntent::Create(source_type)) => {
                if parent_ingredient_uri.is_some() {
                    return Err(Error::BadParam(
                        "Cannot have ParentOf ingredient with a Create intent".to_string(),
                    ));
                }
                Action::new(c2pa_action::CREATED).set_source_type(source_type)
            }
            Some(BuilderIntent::Edit) | Some(BuilderIntent::Update) => {
                let Some(parent_ingredient_uri) = parent_ingredient_uri else {
                    // No ParentOf ingredient is known yet. `to_claim` runs before
                    // `maybe_add_parent` in the sign flow, so one may still be added later
                    // from the input stream — leave the inception action for that caller to
                    // insert once the parent is known, rather than failing here.
                    return Ok(());
                };
                let mut action = Action::new(c2pa_action::OPENED)
                    .set_parameter("ingredients", vec![parent_ingredient_uri])?;
                if let Some(source_type) = opened_source_type {
                    action = action.set_source_type(source_type);
                }
                action
            }
            None => {
                if let (true, Some(parent_uri)) = (
                    settings.builder.actions.auto_opened_action.enabled,
                    parent_ingredient_uri.clone(),
                ) {
                    let mut action = Action::new(c2pa_action::OPENED)
                        .set_parameter("ingredients", vec![parent_uri])?;
                    if let Some(source_type) = opened_source_type {
                        action = action.set_source_type(source_type);
                    }
                    action
                } else if settings.builder.actions.auto_created_action.enabled
                    && parent_ingredient_uri.is_none()
                {
                    let mut action = Action::new(c2pa_action::CREATED);
                    if let Some(source_type) = created_source_type {
                        action = action.set_source_type(source_type);
                    }
                    action
                } else {
                    return Ok(());
                }
            }
        };

        // Insert the auto-generated action at the front of the actions list.
        actions.actions.insert(0, action);
        Ok(())
    }

    /// Inserts a `c2pa.placed` action for every `ComponentOf` ingredient not already referenced
    /// by one, per `builder.actions.auto_placed_action`.
    fn insert_auto_placed_actions(
        &self,
        actions: &mut Actions,
        ingredient_map: &HashMap<String, (&Relationship, HashedUri)>,
    ) -> Result<()> {
        let settings = self.context.settings();

        // https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_relationship
        if settings.builder.actions.auto_placed_action.enabled {
            // Get a list of ingredient URIs referenced by "c2pa.placed" actions.
            let mut referenced_uris = HashSet::new();
            for action in &actions.actions {
                if action.action() == "c2pa.placed" {
                    if let Some(parameters) = &action.parameters {
                        if let Some(ingredient_uris) = &parameters.ingredients {
                            for uri in ingredient_uris {
                                referenced_uris.insert(uri.url());
                            }
                        }
                    }
                }
            }

            // If a "ComponentOf" ingredient doesn't have an associated "c2pa.placed" action, create it here.
            for (relationship, uri) in ingredient_map.values() {
                if *relationship == &Relationship::ComponentOf
                    && !referenced_uris.contains(&uri.url())
                {
                    let action = Action::new(c2pa_action::PLACED);

                    let action = action.set_parameter("ingredients", vec![uri])?;

                    let action = match settings.builder.actions.auto_placed_action.source_type {
                        Some(ref source_type) => action.set_source_type(source_type.clone()),
                        _ => action,
                    };
                    actions.actions.push(action);
                }
            }
        }
        Ok(())
    }

    /// Auto-detects the [All actions included](https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html#_all_actions_included)
    /// condition and sets `actions.all_actions_included` accordingly, per
    /// `builder.actions.auto_all_actions_included`.
    ///
    /// `is_sole_action_context` must only be true when `actions` is the assertion eligible to
    /// carry the manifest's inception action (the target, or the freshly synthesized assertion
    /// when there is no target) — a sole `c2pa.opened` action only means "nothing else was
    /// recorded for this manifest" in that context.
    ///
    /// Must be called after every other source of actions (templates, the
    /// `builder.actions.actions` setting, and the auto-inserted inception/placed actions) has
    /// been merged in, since an earlier check could wrongly fire before a later merge adds a
    /// second action.
    fn maybe_set_all_actions_included(&self, actions: &mut Actions, is_sole_action_context: bool) {
        if actions.all_actions_included.is_some() {
            return;
        }

        let auto_all_actions_included = self
            .context
            .settings()
            .builder
            .actions
            .auto_all_actions_included;

        // A sole `c2pa.opened` action means this manifest records nothing but that inception
        // action, which the spec requires to be reported as `allActionsIncluded: true`.
        // The SDK can only see changes that were recorded as actions (e.g. a redaction
        // performed without a matching `c2pa.redacted` action would go unnoticed here),
        // so this detection is opt-in via `auto_all_actions_included` rather than always-on.
        actions.all_actions_included = if auto_all_actions_included
            && is_sole_action_context
            && actions.actions().len() == 1
            && actions.actions()[0].action() == c2pa_action::OPENED
        {
            Some(true)
        } else {
            self.context.settings().builder.actions.all_actions_included
        };
    }

    /// Selects the Actions assertion that carries the manifest's inception action, validates
    /// cross-assertion invariants, applies [ActionsSettings][crate::settings::ActionsSettings]
    /// only to that assertion, and commits every pending Actions assertion to `claim`.
    ///
    /// The resolved (or freshly synthesized) inception-eligible assertion is always pushed to
    /// `claim` before any other pending Actions assertion, even when a *gathered* one was
    /// declared earlier than the `target`. This matters beyond the created/gathered bucket
    /// split: `Claim::verify_actions` additionally requires that whichever actions assertion is
    /// pushed to the assertion store *first* is the only one allowed to contain an inception
    /// action — a raw push-order rule, not a created-vs-gathered one.
    ///
    /// Note that a redaction performed via [`ManifestDefinition::redactions`] is applied earlier,
    /// while ingredients are being added to the claim, and by itself is invisible to this
    /// function: nothing here inspects `redactions`. Per spec, a `c2pa.redacted` [`Action`] must
    /// be added to `actions.actions` alongside the corresponding entry in `redactions` (which is
    /// the caller's responsibility, as in every redaction test in this module) for a redaction
    /// to be counted against the "no other action recorded" condition in
    /// [`Builder::maybe_set_all_actions_included`].
    fn finalize_actions(
        &self,
        claim: &mut Claim,
        ingredient_map: &HashMap<String, (&Relationship, HashedUri)>,
        mut pending: Vec<(usize, bool, Actions)>,
    ) -> Result<()> {
        let target = Self::select_inception_target(&pending);
        Self::validate_declared_inception(&pending, target)?;

        // Resolve the one assertion eligible to carry the inception action: either the
        // designated `target` entry (removed here so the loop below doesn't also commit it),
        // or a freshly synthesized one when nothing declared was eligible.
        let mut designated = match target {
            Some(pos) => pending.remove(pos).2,
            None => Actions::new(),
        };

        self.merge_actions_settings(&mut designated)?;
        self.insert_auto_inception_action(&mut designated, ingredient_map)?;
        self.insert_auto_placed_actions(&mut designated, ingredient_map)?;
        // Settings-supplied templates and actions carry resource-reference icons.
        self.resolve_action_icons(&mut designated, claim)?;

        let has_inception = designated
            .actions()
            .iter()
            .any(|a| matches!(a.action(), c2pa_action::CREATED | c2pa_action::OPENED));
        // A resolved `target` is always the manifest's created-list assertion, even if it ends
        // up without an inception action; a synthesized fallback is only forced into
        // `created_assertions` if it actually carries one.
        let commit_as_created = target.is_some() || has_inception;
        // "No other action recorded for this manifest" (see `maybe_set_all_actions_included`)
        // must hold across every other pending Actions assertion too, not just within
        // `designated` — a caller who declared other actions via `add_action()` (landing in a
        // separate gathered assertion, since it wasn't eligible to be `target`) has recorded
        // more than a bare `c2pa.opened`, even though `designated` itself is inception-only.
        let is_sole_action_context = commit_as_created
            && pending
                .iter()
                .all(|(_, _, actions)| actions.actions().is_empty());
        self.maybe_set_all_actions_included(&mut designated, is_sole_action_context);

        if target.is_some() || !designated.actions().is_empty() {
            if commit_as_created {
                claim.add_created_assertion(&designated)?;
            } else {
                claim.add_assertion(&designated)?;
            }
        }

        for (_, created, actions) in pending {
            if created {
                claim.add_created_assertion(&actions)?;
            } else {
                claim.add_assertion(&actions)?;
            }
        }

        Ok(())
    }

    /// Converts the `Builder` into a [`Store`].
    ///
    /// This functioin calls [`Builder::to_claim`] internally. Use [`Builder::to_store_with_claim`]
    /// if the [`Claim`] is constructed manually.
    fn to_store(&self) -> Result<Store> {
        let claim = self.to_claim()?;
        self.verify_redactions_applied(&claim)?;
        self.to_store_with_claim(claim)
    }

    /// Verify that every requested redaction (`definition.redactions`) was actually applied to
    /// some ingredient's claim.
    ///
    /// Must only run once every ingredient that could satisfy a redaction has had a chance to
    /// apply it. For [`Builder::sign`] that includes the auto-added parent ingredient from
    /// [`Builder::maybe_add_parent`], which runs *after* [`Builder::to_claim`] returns — so this
    /// cannot live inside `to_claim` itself without being premature for that case.
    fn verify_redactions_applied(&self, claim: &Claim) -> Result<()> {
        if let Some(redactions) = &self.definition.redactions {
            let applied = claim.redactions().map(|r| r.as_slice()).unwrap_or_default();
            for redaction in redactions {
                if !applied.contains(redaction) {
                    return Err(Error::AssertionRedactionNotFound);
                }
            }
        }
        Ok(())
    }

    /// Converts the `Builder` into a [`Store`] with the specified [`Claim`], usually obtained
    /// by calling [`Builder::to_claim`].
    fn to_store_with_claim(&self, claim: Claim) -> Result<Store> {
        let mut store = Store::from_context(&self.context);

        // if this can be an update manifest, then set the update_manifest flag
        if self.intent() == Some(BuilderIntent::Update) {
            store.commit_update_manifest(claim)
        } else {
            store.commit_claim(claim)
        }?;

        Ok(store)
    }

    #[cfg(feature = "add_thumbnails")]
    fn maybe_add_thumbnail<R>(
        &mut self,
        claim: &mut Claim,
        format: &str,
        stream: &mut R,
    ) -> Result<&mut Self>
    where
        R: Read + Seek + ?Sized,
    {
        if self.intent() == Some(BuilderIntent::Update) {
            // do not auto add a thumbnail to an update manifest
            return Ok(self);
        }

        // check settings to see if we should auto generate a thumbnail
        let auto_thumbnail = self.context.settings().builder.thumbnail.enabled;

        // A thumbnail ref with format "none" explicitly opts out of auto generation
        let opted_out = self
            .definition
            .thumbnail
            .as_ref()
            .is_some_and(|t| t.format == "none");

        if claim.thumbnail().is_none() && auto_thumbnail && !opted_out {
            self.context
                .check_progress(ProgressPhase::Thumbnail, 1, 1)?;
            stream.rewind()?;

            let mut stream = std::io::BufReader::new(stream);
            if let Some((output_format, image)) =
                crate::utils::thumbnail::make_thumbnail_bytes_from_stream(
                    format,
                    &mut stream,
                    self.context.settings(),
                )?
            {
                stream.rewind()?;
                let thumb_format = output_format.to_string();

                let thumbnail = EmbeddedData::new(
                    labels::CLAIM_THUMBNAIL,
                    format_to_mime(&thumb_format),
                    image.clone(),
                );
                claim.add_created_assertion(&thumbnail)?;
            }
        }
        Ok(self)
    }

    /// Maybe add a parent ingredient to the manifest.
    fn maybe_add_parent<R>(
        &mut self,
        claim: &mut Claim,
        format: &str,
        stream: &mut R,
        parsed: Option<&crate::asset_io::ParsedAsset>,
    ) -> Result<&mut Self>
    where
        R: Read + Seek + Send,
    {
        // check settings to see if we should add a parent ingredient
        let auto_parent = matches!(
            self.intent(),
            Some(BuilderIntent::Edit | BuilderIntent::Update)
        );
        // Don't auto-add a parentOf ingredient if the user's manifest already declares a
        // c2pa.created or c2pa.opened action — those are mutually exclusive with auto-parent.
        let has_created_or_opened = claim.created_action_assertions().into_iter().any(|a| {
            if !a.label().starts_with(crate::assertions::Actions::LABEL) {
                return false;
            }
            let Ok(actions) = crate::assertions::Actions::from_assertion(a.assertion()) else {
                return false;
            };
            actions.actions().iter().any(|act| {
                matches!(
                    act.action(),
                    crate::assertions::c2pa_action::CREATED
                        | crate::assertions::c2pa_action::OPENED
                )
            })
        });

        let has_parent = matches!(claim.parent_claim_uri(), Ok(Some(_)));
        if auto_parent && !has_created_or_opened && !has_parent {
            let parent_def = serde_json::json!({
                "relationship": "parentOf",
            });
            stream.rewind()?;

            let ingredient = Ingredient::from_json(&parent_def.to_string())?;
            ingredient.chain_resolver_to(&mut self.resources);

            let ingredient = if format == "c2pa" || format == "application/c2pa" {
                let mut archive_ingredient = self.ingredient_from_archive(stream)?;
                archive_ingredient.merge(&ingredient);
                archive_ingredient
            } else {
                ingredient.with_parsed_stream(format, stream, parsed, &self.context)?
            };

            let uri = ingredient.add_to_claim(
                claim,
                self.definition.redactions.clone(),
                Some(&self.resources),
                &self.context,
            )?;
            stream.rewind()?;

            // `to_claim` runs before this ingredient exists, so it couldn't insert the
            // inception action for it (see `insert_auto_inception_action`). Add it now that
            // the parent is known. Per spec, the inception action must be the first action of
            // the first actions assertion in `created_assertions`, so if `to_claim` already
            // designated a created actions assertion (e.g. a user-declared `created: true`
            // assertion holding other actions), patch the inception action into that one rather
            // than adding a second, later created assertion.
            let mut opened =
                Action::new(c2pa_action::OPENED).set_parameter("ingredients", vec![uri])?;

            // Set the source type for the auto opened action if specified in the builder settings.
            if let Some(source_type) = self
                .context
                .settings()
                .builder
                .actions
                .auto_opened_action
                .source_type
                .clone()
            {
                opened = opened.set_source_type(source_type);
            }

            if let Some(existing) = claim.created_action_assertions().first() {
                let mut actions = Actions::from_assertion(existing.assertion())?;
                actions.actions.insert(0, opened);
                let is_sole_action_context = claim.action_assertions().len() == 1;
                self.maybe_set_all_actions_included(&mut actions, is_sole_action_context);
                claim.update_assertion(
                    actions.to_assertion()?,
                    |ca| ca.assertion_type() == ClaimAssertionType::Created,
                    |_, a| Ok(a),
                )?;
            } else {
                let mut actions = Actions::new().add_action(opened);
                self.maybe_set_all_actions_included(
                    &mut actions,
                    claim.action_assertions().is_empty(),
                );
                claim.add_created_assertion(&actions)?;
            }
        }
        Ok(self)
    }

    /// Creates and adds a [`TimeStamp`] assertion to the provenance claim of the given store. The claims
    /// that are timestamped depends on the value of [`Builder::timestamp_manifest_labels`] and
    /// [`TimeStampSettings::enabled`]. If neither are specified, this function will do nothing.
    ///
    /// Note this function should be called before the provenance claim is committed to the store.
    ///
    /// [`TimeStamp`]: crate::assertions::TimeStamp
    /// [`TimeStampSettings::enabled`]: crate::settings::builder::TimeStampSettings::enabled
    #[async_generic(async_signature(
        &self,
        tsa_url: &str,
        tsa_headers: Option<Vec<(String, String)>>,
        provenance_claim: &mut Claim,
    ))]
    fn maybe_add_timestamp(
        &self,
        tsa_url: &str,
        tsa_headers: Option<Vec<(String, String)>>,
        provenance_claim: &mut Claim,
    ) -> Result<()> {
        let settings = self.context().settings();

        if !settings.builder.auto_timestamp_assertion.enabled
            && self.timestamp_manifest_labels.is_empty()
        {
            return Ok(());
        }

        let mut claim_uris = HashSet::new();
        match settings.builder.auto_timestamp_assertion.fetch_scope {
            TimeStampFetchScope::All => {
                for claim in provenance_claim.claim_ingredients() {
                    claim_uris.insert(claim.uri());
                }
            }
            TimeStampFetchScope::Parent => {
                if let Some(parent_claim_uri) = provenance_claim.parent_claim_uri()? {
                    claim_uris.insert(parent_claim_uri);
                }
            }
        }

        let timestamp_assertions = provenance_claim.timestamp_assertions();
        let mut timestamp_assertion = if !timestamp_assertions.is_empty() {
            // There can only be one timestamp assertion per the spec.
            let timestamp_assertion =
                TimeStamp::from_assertion(timestamp_assertions[0].assertion())?;
            timestamp_assertion
        } else {
            TimeStamp::new()
        };

        // If `skip_existing` is enabled, only timestamp claims in `claim_uris` that aren't already timestamped.
        if settings.builder.auto_timestamp_assertion.skip_existing {
            for claim in &provenance_claim.claim_ingredients() {
                // First we check the claim timestamp.
                let cose_sign1 = claim.cose_sign1()?;
                if cose::get_cose_tst_info(&cose_sign1).is_some() {
                    claim_uris.remove(&claim.uri());
                }

                // Then check timestamp assertions.
                let timestamp_assertions = claim.timestamp_assertions();
                for timestamp_assertion in timestamp_assertions {
                    let timestamp_assertion =
                        TimeStamp::from_assertion(timestamp_assertion.assertion())?;
                    for timestamped_manifest_label in timestamp_assertion.0.keys() {
                        if let Some(claim) =
                            provenance_claim.claim_ingredient(timestamped_manifest_label)
                        {
                            claim_uris.remove(&claim.uri());
                        }
                    }
                }
            }
        }

        // The `auto_timestamp_assertion.skip_existing` setting shouldn't affect explicit timestamps,
        // so we do it here.
        for manifest_label in &self.timestamp_manifest_labels {
            if let Some(claim) = provenance_claim.claim_ingredient(manifest_label) {
                claim_uris.insert(claim.uri());
            }
        }

        for claim_uri in &claim_uris {
            let manifest_label = manifest_label_from_uri(claim_uri).ok_or(Error::ClaimEncoding)?;

            // If a timestamp already exists for this manifest (maybe it was added by the user).
            if timestamp_assertion.get_timestamp(&manifest_label).is_some() {
                continue;
            }

            if let Some(claim) = provenance_claim.claim_ingredient(&manifest_label) {
                let signature = claim.cose_sign1()?.signature;
                let context = self.context();
                if _sync {
                    timestamp_assertion.refresh_timestamp(
                        tsa_url,
                        tsa_headers.clone(),
                        &manifest_label,
                        &signature,
                        context,
                    )?;
                } else {
                    timestamp_assertion
                        .refresh_timestamp_async(
                            tsa_url,
                            tsa_headers.clone(),
                            &manifest_label,
                            &signature,
                            context,
                        )
                        .await?;
                }
            }
        }

        if !claim_uris.is_empty() {
            if provenance_claim.timestamp_assertions().is_empty() {
                provenance_claim.add_assertion(&timestamp_assertion)?;
            } else {
                provenance_claim.replace_assertion(timestamp_assertion.to_assertion()?)?;
            }
        }

        Ok(())
    }

    // Find an assertion in the manifest.
    pub(crate) fn find_assertion<T: DeserializeOwned>(&self, label: &str) -> Result<T> {
        if let Some(manifest_assertion) = self
            .definition
            .assertions
            .iter()
            .find(|a| a.label().contains(label))
        {
            manifest_assertion.to_assertion()
        } else {
            Err(Error::NotFound)
        }
    }

    /// Returns whether a placeholder manifest is required for `format`.
    ///
    /// Most formats need a placeholder: the C2PA manifest is embedded inside the
    /// asset (e.g. as a UUID box in BMFF or an APP11 segment in JPEG), so the exact
    /// size of the final signed manifest must be reserved in advance.
    ///
    /// Formats whose handler implements `AssetBoxHash` can insert the manifest as a
    /// new independent chunk/box without disturbing existing byte offsets.  When the
    /// `prefer_box_hash` setting in `BuilderSettings` is enabled, those formats skip the
    /// placeholder step entirely and use the direct-sign workflow
    /// ([`Builder::sign_embeddable`] Mode 2) instead.
    ///
    /// The method also returns `false` when the builder already contains a [`BoxHash`]
    /// assertion (regardless of `prefer_box_hash`), since the caller has explicitly
    /// opted into the box-hash path.
    ///
    /// # Arguments
    /// * `format` — MIME type or file extension of the target asset.
    pub fn needs_placeholder(&self, format: &str) -> bool {
        self.hash_type(format) != HashType::Box
    }

    /// Returns the hash binding type that will be used for the given format.
    /// This is a helper function to help know which paths a Builder may
    /// need to follow, e.g. in embeddable workflows.
    ///
    /// # Arguments
    /// * `format` — MIME type or file extension of the target asset.
    pub fn hash_type(&self, format: &str) -> HashType {
        // A pre-existing BoxHash assertion means the caller has explicitly
        // opted into the box-hash path.
        if self.find_assertion::<BoxHash>(BoxHash::LABEL).is_ok() {
            return HashType::Box;
        }

        // BMFF formats always use BmffHash.
        if self.context.io().is_bmff_format(format) {
            return HashType::Bmff;
        }

        // When prefer_box_hash is enabled and the format handler supports it,
        // use BoxHash (no placeholder needed).
        if self.context.settings().builder.prefer_box_hash {
            if let Some(handler) = self.context.io().handler(format) {
                if handler.asset_box_hash_ref().is_some() {
                    return HashType::Box;
                }
            }
        }

        HashType::Data
    }

    /// Create a placeholder manifest with dynamic assertion support.
    ///
    /// Returns composed manifest bytes (ready to embed as a C2PA UUID/APP11 box)
    /// for the placeholder manifest.  The placeholder JUMBF byte length is stored
    /// internally so that [`Builder::sign_embeddable`] can zero-pad the signed JUMBF
    /// to the same size — callers do not need to retain the placeholder bytes themselves.
    ///
    /// The signer is obtained from the Builder's context.
    ///
    /// This method automatically adds an appropriate hash assertion if none exists,
    /// based on the asset format. For BMFF formats, it adds a BmffHash; otherwise,
    /// it adds a DataHash. If a hash assertion already exists, it is used as-is.
    ///
    /// # Workflow
    /// 1. (Optional) Add a pre-sized hash assertion to the Builder
    /// 2. Call this method to get composed placeholder bytes
    /// 3. Embed the composed placeholder into your asset
    /// 4. Calculate the hash of the asset (excluding the placeholder)
    /// 5. Update the hash assertion in the Builder
    /// 6. Call [`Builder::sign_embeddable`] to sign the manifest
    ///
    /// # Note on using Merkle trees representation for mdat hashing
    /// The placeholder manifest does not account for the size of the Merkles leaves.  This is completely
    /// defined by the encoding or the fixed size specified by the user and cannot be known at compile time. The means that the caller must
    /// estimate the addition size to reserve in addition to the placeholder manifest size.  The size of the
    /// manifest will be the size of the placeholder + at least (number of leaves * size of hash).
    /// For example, if the caller is using a fixed leaf size and sha256 hashes, then the caller
    /// must reserve at least 32 bytes for each fixed leaf chunk of the asset's mdat in addition to the placeholder manifest size.
    /// For sha384 hashes, the caller must reserve at least 48 bytes for each fixed leaf chunk, and for
    /// sha512 hashes, the caller must reserve at least 64 bytes for each fixed leaf chunk.  For variable leaf sizes,
    /// the caller must reserve at least (number of chunks * size of hash).  It is OK to over-reserve, but under-reserving
    /// will lead to signing failures.  Any extra reserved space should be converted to a "free" box since they
    /// will be automatically included in the hash calculation. Mekle tree use is optional and only applies to BMFF formats
    /// and the caller chooses to use `hash_bmff_mdat_bytes`.
    ///
    /// # Returns
    /// * The composed placeholder bytes ready for embedding (format-specific wrapping applied).
    ///
    /// # Errors
    /// * Returns an [`Error`] if the placeholder cannot be created or if multiple hash assertions exist.
    pub fn placeholder(&mut self, format: &str) -> Result<Vec<u8>> {
        // Check existing hash assertions
        let has_data_hash = self.find_assertion::<DataHash>(DataHash::LABEL).is_ok();
        let has_bmff_hash = self.find_assertion::<BmffHash>(BmffHash::LABEL).is_ok();
        let has_box_hash = self.find_assertion::<BoxHash>(BoxHash::LABEL).is_ok();

        let hash_count = [has_data_hash, has_bmff_hash, has_box_hash]
            .iter()
            .filter(|&&x| x)
            .count();

        // Error if more than one hash binding exists
        if hash_count > 1 {
            return Err(Error::BadParam(
                "Builder cannot have multiple hash binding assertions (DataHash, BmffHash, or BoxHash)".to_string()
            ));
        }

        // If no hash exists, add an appropriate placeholder based on format
        if hash_count == 0 {
            if self.context().io().is_bmff_format(format) {
                // For BMFF formats, add a placeholder BmffHash.
                let ph_alg = self.definition.hash_alg.as_deref().unwrap_or("sha256");

                // update the mdat hasher with the desired alg
                self.bmff_hasher.alg = ph_alg.to_string();

                let mut placeholder_bmff = BmffHash::new("jumbf manifest", ph_alg, None);
                // Baked into this assertion's exclusions now; later setting
                // changes won't affect this placeholder or its signed hash.
                placeholder_bmff.set_default_exclusions_with_options(self.context.settings());
                placeholder_bmff.add_place_holder_hash()?;
                let assertion_label = placeholder_bmff.to_assertion()?.label();
                self.add_assertion(&assertion_label, &placeholder_bmff)?;
            } else if self.needs_placeholder(format) {
                // For non-BMFF formats that still require a placeholder (no prefer_box_hash
                // or format does not support BoxHash), add a placeholder DataHash large
                // enough for 10 exclusions.
                let ph_alg = self.definition.hash_alg.as_deref().unwrap_or("sha256");
                let mut ph = DataHash::new("jumbf manifest", ph_alg);
                for _ in 0..10 {
                    ph.add_exclusion(HashRange::new(0u64, 2u64));
                }
                let data = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
                let mut stream = std::io::Cursor::new(data);
                ph.gen_hash_from_stream(&mut stream)?;

                self.add_assertion(DataHash::LABEL, &ph)?;
            }
            // else: prefer_box_hash is set and format supports BoxHash — no placeholder
            // hash assertion is needed; the caller will use update_hash_from_stream() which
            // will auto-create the BoxHash, then call sign_embeddable() directly.
            //
            // Return empty bytes so the caller knows no placeholder needs to be embedded,
            // and skip the get_placeholder() call below (which requires a hard binding).
            if !self.needs_placeholder(format) {
                return Ok(Vec::new());
            }
        }

        let mut store = self.to_store()?;
        let jumbf = store.get_placeholder(format, self.context())?;
        // Store the raw JUMBF length so sign_embeddable() can zero-pad the signed
        // JUMBF to the same size, keeping the composed byte count identical.
        self.placeholder_jumbf_len = Some(jumbf.len());
        // Return composed bytes ready for the caller to embed into the asset.
        Store::get_composed_manifest(&jumbf, format, self.context())
    }

    /// Sets the exclusion object for the [`BmffHash`] assertion in the Builder.
    ///
    /// Call this before [`Builder::placeholder`] to register the list of boxes to exclude from the BMFF hash calculation.
    /// This is necessary when a composed placeholder was embedded in the asset.  This information is needed
    /// upfront because BMFF exclusion, e.g.
    /// [
    ///     {
    ///         "data": [
    ///         {
    ///             "value": b64'2P7D1hsOSDySl1goh37EgQ==',
    ///             "offset": 8
    ///         }
    ///         ],
    ///         "xpath": "/uuid"
    ///     }
    /// ] as specified in:
    /// <https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_bmff_hash_assertion>
    /// and must be included in the placeholder manifest.
    ///
    /// This preserves the existing [`BmffHash`]'s name and algorithm; only the
    /// exclusions list is updated.  Call [`Builder::update_hash_from_stream`]
    /// afterwards to compute and store the actual asset hash just before signing.
    ///
    /// # Arguments
    /// * `exclusions` - JSON string representing the list of boxes to exclude from the BMFF hash calculation.
    ///
    /// # Returns
    /// * A mutable reference to the [`Builder`] for method chaining
    ///
    /// # Errors
    /// * Returns an [`Error`] if no [`BmffHash`] assertion exists on the Builder
    ///
    /// # Example
    /// ```no_run
    /// # use c2pa::{Builder, HashRange, Result};
    /// # use std::io::Cursor;
    /// # fn example() -> Result<()> {
    /// # let mut builder = Builder::default();
    /// # let composed_placeholder = builder.placeholder("image/avif")?;
    ///
    /// // set a BMFF hash excluion show how to exclude a UUID box where the value at offset 8 is '2P7D1hsOSDySl1goh37EgQ=='
    /// builder.add_bmff_hash_exclusions(r#"[
    ///     {
    ///         "data": [
    ///             {
    ///                 "value": "2P7D1hsOSDySl1goh37EgQ==",
    ///                 "offset": 8
    ///             }
    ///         ],
    ///         "xpath": "/uuid"
    ///     }
    /// ]"#)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn add_bmff_hash_exclusions(&mut self, exclusions: &str) -> Result<&mut Self> {
        let mut existing = self
            .find_assertion::<BmffHash>(BmffHash::LABEL)
            .map_err(|_| {
                Error::BadParam(
                    "No BmffHash assertion found. Call placeholder() before \
                     add_bmff_hash_exclusions()."
                        .to_string(),
                )
            })?;

        let mut bmff_exclusions: Vec<ExclusionsMap> =
            serde_json::from_str(exclusions).map_err(|_| {
                Error::BadParam(
                "Invalid exclusions format. Must be a JSON string representing an ExclusionsMap."
                    .to_string(),
            )
            })?;

        // add user defined exclusions
        existing.add_exclusions(&mut bmff_exclusions);

        let stored_label = self
            .definition
            .assertions
            .iter()
            .find(|a| a.label().contains(BmffHash::LABEL))
            .map(|a| a.label().to_owned())
            .ok_or(Error::NotFound)?;
        let (_, stored_version, _) = parse_label(&stored_label);

        // save the version
        existing.set_bmff_version(stored_version);

        self.definition
            .assertions
            .retain(|a| !a.label.starts_with(BmffHash::LABEL));
        self.add_assertion(stored_label, &existing)
    }

    /// Sets a fixed Merkle leaf size for the BMFF hash calculation in the Builder.
    /// This is an optional setting that affects how the BMFF hash is calculated when
    /// hashing mdat bytes as they are written (see `hash_bmff_mdat_bytes`).  By default,
    /// the Merkle tree is generated with variable length leaves based on the chunk sizes
    /// passed in by the client.  When a fixed leaf size is set, the SDK will generate Merkle
    /// leaves of the specified size (in KB) regardless of the chunk sizes passed in. This
    /// can be useful for clients that want to have more control over the Merkle tree structure
    /// or want to optimize for certain chunk sizes.  This setting should be configured before
    /// calling `hash_bmff_mdat_bytes` and will affect all subsequent BMFF hash calculations
    /// for mdat bytes.
    ///
    /// # Arguments
    /// * `leaf_size_in_kb` - The fixed leaf size in KB.  If not set, the leaf size will be variable based on chunk sizes.
    ///
    /// # Returns
    /// * A mutable reference to the [`Builder`] for method chaining
    pub fn set_bmff_hash_fixed_leaf_size(&mut self, leaf_size_in_kb: usize) -> &mut Self {
        self.bmff_hasher.set_fixed_size(leaf_size_in_kb);
        self
    }

    /// Support hashing mdat bytes as the client writes the mdat box. This is an alternative to
    /// letting the SDK read and hash the mdat content after the fact, which can be costly for large assets.
    /// With this method, the client can pass chunks of data for each mdat, and the SDK will compute the Merkle
    /// leaves and store it in the BmffHash assertion.  This requires that the placeholder manifest was created with
    /// a BmffHash assertion that has a reserved placeholder hash (call [`Builder::placeholder`] first to set this up).
    ///
    /// This is typically called as chunk data is presented from the rendering engine and writing the output. The
    /// Merkle leaf will be the size of the chunk by default generating a Merkle tree with varible length
    /// leaves, but the leaf size can be configured by `set_bmff_hash_fixed_leaf_size` if the client prefers a fixed
    /// leaf size.  The leaf chunking is handled by the SDK.
    ///
    /// The Merkle tree spans a single mdat box. There is one tree per mdat. The mdat_id specifies which mdat box the chunk belongs to,
    /// and the SDK will maintain a separate Merkle tree for each mdat. The mdat_id should start from 0 and increment
    /// for each mdat box in the asset.  The final Merkle tree for each mdat will be stored in the BmffHash assertion,
    /// and the client can call `hash_bmff_mdat_bytes` multiple times as each mdat box is written.
    ///
    /// Only the Merkle **leaves** are stored (one leaf per chunk (fixed or variable)), no UUID proof
    /// boxes are generated and nothing extra needs to be appended to the asset.
    ///
    /// # Arguments
    /// * `mdat_id` - The index of the mdat box (starting from 0) that the chunk belongs to.
    /// * `data` - Slice of the chunk of mdat bytes to hash.
    /// * `large_size` - Whether the mdat box is a large size box (greater than 4GB), which affects the generation rules.
    ///
    /// # Errors
    /// * Returns an [`Error`] if no BmffHash assertion exists (call [`Builder::placeholder`] first)
    pub fn hash_bmff_mdat_bytes(
        &mut self,
        mdat_id: usize,
        data: &[u8],
        large_size: bool,
    ) -> Result<&mut Self> {
        self.bmff_hasher
            .add_merkle_leaf(mdat_id, large_size, data)?;
        Ok(self)
    }

    /// Sets the exclusion ranges on the [`DataHash`] assertion in the Builder.
    ///
    /// Call this after [`Builder::placeholder`] to register the byte region where the
    /// composed placeholder was embedded in the asset.  This information is deferred
    /// because the exact offset is only known after the caller writes the placeholder
    /// into the file.
    ///
    /// This preserves the existing [`DataHash`]'s name and algorithm; only the
    /// exclusion list is replaced.  Call [`Builder::update_hash_from_stream`]
    /// afterwards to compute and store the actual asset hash.
    ///
    /// # Arguments
    /// * `exclusions` - Byte ranges to skip when hashing (typically the embedded manifest region)
    ///
    /// # Returns
    /// * A mutable reference to the [`Builder`] for method chaining
    ///
    /// # Errors
    /// * Returns an [`Error`] if no [`DataHash`] assertion exists on the Builder
    ///
    /// # Example
    /// ```no_run
    /// # use c2pa::{Builder, HashRange, Result};
    /// # use std::io::Cursor;
    /// # fn example() -> Result<()> {
    /// # let mut builder = Builder::default();
    /// # let composed_placeholder = builder.placeholder("image/jpeg")?;
    /// # let offset: usize = 0;
    /// // After embedding the composed placeholder at `offset` in the asset:
    /// builder.set_data_hash_exclusions(vec![HashRange::new(
    ///     offset as u64,
    ///     composed_placeholder.len() as u64,
    /// )])?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_data_hash_exclusions(&mut self, exclusions: Vec<HashRange>) -> Result<&mut Self> {
        let existing = self
            .find_assertion::<DataHash>(DataHash::LABEL)
            .map_err(|_| {
                Error::BadParam(
                    "No DataHash assertion found. Call placeholder() before \
                     set_data_hash_exclusions()."
                        .to_string(),
                )
            })?;

        // Preserve the existing assertion's name and algorithm.
        let alg = existing
            .alg
            .as_deref()
            .or(self.definition.hash_alg.as_deref())
            .unwrap_or("sha256");
        let name = existing.name.as_deref().unwrap_or("jumbf manifest");
        let mut dh = DataHash::new(name, alg);
        for exclusion in exclusions {
            dh.add_exclusion(exclusion);
        }

        self.definition
            .assertions
            .retain(|a| !a.label.starts_with(DataHash::LABEL));
        self.add_assertion(DataHash::LABEL, &dh)
    }

    /// Update the hard binding assertion in the Builder by hashing an asset stream.
    ///
    /// Automatically detects the type of hard binding on the Builder and updates it:
    ///
    /// - **BmffHash** (BMFF/MP4 assets): uses the assertion's own path-based exclusions
    ///   (the C2PA UUID box, and mdat boxes when Merkle hashing is enabled).  The
    ///   algorithm is read from the BmffHash assertion itself.
    ///
    /// - **BoxHash** (JPEG, PNG, GIF and other chunk-based formats): uses
    ///   `AssetBoxHash::get_box_map` to enumerate the asset's structural chunks,
    ///   hashes each chunk individually, and stores the result.  If `prefer_box_hash`
    ///   is enabled in `BuilderSettings` and the format's handler exposes
    ///   `AssetBoxHash`, a `BoxHash` assertion is auto-created when none is present.
    ///   If a `BoxHash` assertion already exists on the builder it is updated in-place.
    ///
    /// - **DataHash** (JPEG, PNG, and other segment-based formats): reads exclusion
    ///   ranges and the hash algorithm from the existing assertion (if any), hashes
    ///   the stream excluding those ranges, and stores the result.  If no DataHash
    ///   exists yet the method creates one with no exclusions (hashing the entire
    ///   stream), which is appropriate for sidecar/remote workflows.
    ///
    /// The hash algorithm is resolved in this order:
    /// 1. The `alg` field of the existing hard binding assertion (if a pre-built
    ///    [`DataHash`] or [`BmffHash`] was added with a specific algorithm)
    /// 2. [`ManifestDefinition::hash_alg`] — set this to use a non-default algorithm
    ///    for all signing operations
    /// 3. `"sha256"` (the C2PA default)
    ///
    /// If you need custom exclusion ranges (e.g. the exact byte region where you
    /// embedded a composed manifest), call [`Builder::set_data_hash_exclusions`]
    /// **before** calling this method:
    ///
    /// ```no_run
    /// # use c2pa::{Builder, HashRange, Result};
    /// # use std::io::Cursor;
    /// # fn example() -> Result<()> {
    /// # let mut builder = Builder::default();
    /// # let composed_placeholder = builder.placeholder("image/jpeg")?;
    /// # let offset: usize = 2;
    /// # let mut stream = Cursor::new(vec![0u8; 1000]);
    /// // Caller embedded the composed placeholder at `offset` in the asset.
    /// builder.set_data_hash_exclusions(vec![HashRange::new(
    ///     offset as u64,
    ///     composed_placeholder.len() as u64,
    /// )])?;
    /// builder.update_hash_from_stream("image/jpeg", &mut stream)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Arguments
    /// * `format` - MIME type or file extension of the asset (e.g. `"image/jpeg"`,
    ///   `"video/mp4"`).  Required when `prefer_box_hash` is enabled so the method can
    ///   look up the format's `AssetBoxHash` handler.
    /// * `stream` - The asset stream to hash
    ///
    /// # Returns
    /// * A mutable reference to the [`Builder`] for method chaining
    ///
    /// # Errors
    /// * Returns an [`Error`] if hashing fails
    pub fn update_hash_from_stream<R>(&mut self, format: &str, stream: &mut R) -> Result<&mut Self>
    where
        R: Read + Seek + MaybeSend,
    {
        // Algorithm resolution: assertion alg → definition.hash_alg → "sha256".
        let definition_alg = self.definition.hash_alg.as_deref().unwrap_or("sha256");

        let has_bmff_hash = self.find_assertion::<BmffHash>(BmffHash::LABEL).is_ok();
        let has_box_hash = self.find_assertion::<BoxHash>(BoxHash::LABEL).is_ok();

        // Determine whether to use BoxHash path:
        // - an existing BoxHash assertion, OR
        // - prefer_box_hash is enabled and the format supports it (auto-create).
        let use_box_hash = has_box_hash
            || (!has_bmff_hash && {
                self.context.settings().builder.prefer_box_hash
                    && self
                        .context
                        .io()
                        .handler(format)
                        .and_then(|h| h.asset_box_hash_ref().map(|_| ()))
                        .is_some()
            });

        if has_bmff_hash {
            // Find the stored assertion label (e.g. "c2pa.hash.bmff.v3") and extract
            // the version, since bmff_version is #[serde(skip)] and resets to 0 on
            // CBOR round-trip via find_assertion.
            let stored_label = self
                .definition
                .assertions
                .iter()
                .find(|a| a.label().contains(BmffHash::LABEL))
                .map(|a| a.label().to_owned())
                .ok_or(Error::NotFound)?;
            let (_, stored_version, _) = parse_label(&stored_label);

            let mut bmff_hash = self.find_assertion::<BmffHash>(BmffHash::LABEL)?;
            bmff_hash.set_bmff_version(stored_version);

            // Fill in real Merkle maps from any leaf hashes collected via
            // hash_bmff_mdat_bytes(); no-op if that was never called.
            bmff_hash.add_merkle_maps_from_accumulator(&mut self.bmff_hasher)?;

            // gen_hash_from_stream uses the BmffHash's own path-based exclusion list
            // and its own alg field (set when the assertion was created).
            let ctx = &self.context;
            let mut cb = |step, total| ctx.check_progress(ProgressPhase::Hashing, step, total);
            bmff_hash.gen_hash_from_stream_with_progress(stream, &mut cb)?;

            self.definition
                .assertions
                .retain(|a| !a.label().contains(BmffHash::LABEL));
            let assertion_label = bmff_hash.to_assertion()?.label();
            self.add_assertion(&assertion_label, &bmff_hash)?;
        } else if use_box_hash {
            // BoxHash path: get the format's AssetBoxHash handler and compute box hashes.
            let handler = self
                .context
                .io()
                .handler(format)
                .ok_or(Error::UnsupportedType)?;
            let bhp = handler.asset_box_hash_ref().ok_or_else(|| {
                Error::BadParam(format!("Format '{format}' does not support BoxHash"))
            })?;

            let mut bh = BoxHash { boxes: Vec::new() };
            // Use minimal_form=false so that each structural box is hashed
            // independently.  minimal_form=true accumulates ranges by summing
            // individual segment range_len values; for JPEGs that contain RST
            // (restart) markers, those 2-byte markers are enumerated as
            // separate BoxMap entries by jfifdump while also being counted
            // inside the preceding SOS entropy range, which causes the sum to
            // exceed the file length and triggers a range-validation error.
            let ctx = &self.context;
            let cb: Box<dyn FnMut(u32, u32) -> Result<()>> =
                Box::new(|step, total| ctx.check_progress(ProgressPhase::Hashing, step, total));
            bh.generate_box_hash_from_stream_with_progress(stream, definition_alg, bhp, false, cb)?;
            self.definition
                .assertions
                .retain(|a| !a.label.starts_with(BoxHash::LABEL));
            self.add_assertion(BoxHash::LABEL, &bh)?;
        } else {
            // DataHash path: read exclusions and alg from any existing assertion.
            // If none exists, create a fresh one (hashes the entire stream — sidecar case).
            let existing = self.find_assertion::<DataHash>(DataHash::LABEL).ok();

            // Assertion alg takes priority; fall back to definition.hash_alg or "sha256".
            let alg = existing
                .as_ref()
                .and_then(|dh| dh.alg.as_deref())
                .unwrap_or(definition_alg)
                .to_string();

            let exclusions: Vec<HashRange> = existing
                .as_ref()
                .and_then(|dh| dh.exclusions.clone())
                .unwrap_or_default();

            let exclusion_arg = if exclusions.is_empty() {
                None
            } else {
                Some(exclusions.clone())
            };
            let ctx = &self.context;
            let mut cb = |step, total| ctx.check_progress(ProgressPhase::Hashing, step, total);
            let hash = crate::utils::hash_utils::hash_stream_by_alg_with_progress(
                &alg,
                stream,
                exclusion_arg,
                true,
                &mut cb,
            )?;

            // Preserve the existing assertion's name or use the default.
            let name = existing
                .as_ref()
                .and_then(|dh| dh.name.clone())
                .unwrap_or_else(|| "jumbf manifest".to_string());
            let mut dh = DataHash::new(&name, &alg);
            for exclusion in exclusions {
                dh.add_exclusion(exclusion);
            }
            dh.set_hash(hash);

            self.definition
                .assertions
                .retain(|a| !a.label.starts_with(DataHash::LABEL));
            self.add_assertion(DataHash::LABEL, &dh)?;
        }

        Ok(self)
    }

    /// Sign the manifest and return composed bytes ready for embedding.
    ///
    /// This is the final step in the caller-owned I/O workflow. It operates in
    /// two modes depending on whether [`Builder::placeholder`] was called:
    ///
    /// ## Mode 1 — placeholder workflow (BMFF streaming, pre-allocated space)
    ///
    /// When [`Builder::placeholder`] has been called, the Builder knows the exact
    /// size of the composed placeholder that was embedded in the asset.  This method
    /// builds the manifest fresh from Builder state, signs it, and zero-pads the raw
    /// JUMBF so the returned composed bytes are **exactly the same size** as the
    /// composed placeholder.  The caller can patch them in-place without shifting any
    /// data.
    ///
    /// Typical steps before calling this method:
    /// 1. [`Builder::placeholder`] → embed composed bytes into asset at offset O
    /// 2. (BMFF + Merkle) [`Builder::hash_bmff_mdat_bytes`] with leaf hashes
    /// 3. [`Builder::update_hash_from_stream`] to compute the asset hash
    /// 4. This method → returns composed bytes of identical size; patch asset at offset O
    ///
    /// ## Mode 2 — direct workflow (BoxHash, sidecar, pre-computed bindings)
    ///
    /// When no placeholder was generated, the Builder must already contain a valid
    /// hard binding assertion (DataHash, BmffHash, or BoxHash with a real hash value)
    /// set either by [`Builder::update_hash_from_stream`] or directly via
    /// [`Builder::add_assertion`].  This method signs the manifest as-is and returns
    /// composed bytes whose size is determined by the actual manifest content.
    ///
    /// # Arguments
    /// * `format` - MIME type of the target asset (e.g. `"video/mp4"`, `"image/jpeg"`)
    ///
    /// # Returns
    /// * Composed signed manifest bytes.  In Mode 1 these are the same byte length as
    ///   the composed placeholder returned by [`Builder::placeholder`].
    ///
    /// # Errors
    /// * In Mode 2, returns an [`Error`] if no valid hard binding assertion exists.
    /// * Returns an [`Error`] if signing fails.
    pub fn sign_embeddable(&self, format: &str) -> Result<Vec<u8>> {
        let placeholder_jumbf_len = self.placeholder_jumbf_len;

        // Check that a valid hard binding exists in Mode 2 (no placeholder).
        if placeholder_jumbf_len.is_none() {
            let has_binding = self.find_assertion::<DataHash>(DataHash::LABEL).is_ok()
                || self.find_assertion::<BmffHash>(BmffHash::LABEL).is_ok()
                || self.find_assertion::<BoxHash>(BoxHash::LABEL).is_ok();
            if !has_binding {
                return Err(Error::BadParam(
                    "No hard binding assertion found. Call update_hash_from_stream() or \
                     add a DataHash/BmffHash/BoxHash assertion before sign_embeddable()."
                        .to_string(),
                ));
            }
        }

        // Build a fresh store from Builder state (contains the real hash assertions).
        let mut store = self.to_store()?;

        // sign_manifest() reserves and writes any dynamic assertions itself, and
        // (Mode 1 only) zero-pads the signed JUMBF to match the pre-committed
        // placeholder size so the composed result is byte-for-byte the same
        // length as the composed placeholder the caller already embedded.
        let jumbf = store.sign_manifest(self.context(), placeholder_jumbf_len)?;

        Store::get_composed_manifest(&jumbf, format, self.context())
    }

    /// Embed a signed manifest into a stream using a supplied signer.
    ///
    /// # Arguments
    /// * `format` - The format of the stream.
    /// * `source` - The source stream from which to read.
    /// * `dest` - The destination stream to write.
    /// * `signer` - The signer to use.
    /// # Returns
    /// * The bytes of c2pa_manifest that was embedded.
    /// # Errors
    /// * Returns an [`Error`] if the manifest cannot be signed.
    #[async_generic(async_signature(
        &mut self,
        signer: &dyn AsyncSigner,
        format: &str,
        source: &mut R,
        dest: &mut W,
    ))]
    pub fn sign<R, W>(
        &mut self,
        signer: &dyn Signer,
        format: &str,
        source: &mut R,
        dest: &mut W,
    ) -> Result<Vec<u8>>
    where
        R: Read + Seek + Send,
        W: Write + Read + Seek + Send,
    {
        let format = format_to_mime(format);

        source.rewind()?;

        #[cfg(feature = "file_io")]
        self.apply_resource_base_path();

        let mut claim = self.to_claim()?;
        claim.format = Some(format.clone());

        // Parse the source once, for its XMP, its parent ingredient and the save. One
        // that won't parse is left to each of them, to fail or fall back as they do.
        #[cfg(feature = "unstable_asset_io")]
        let parsed = self
            .context
            .io()
            .container_handler(&format)
            .and_then(|handler| crate::store::open_structure(handler, source).ok());
        #[cfg(not(feature = "unstable_asset_io"))]
        let parsed: Option<crate::asset_io::ParsedAsset> = None;

        let xmp = match &parsed {
            #[cfg(feature = "unstable_asset_io")]
            Some(structure) => XmpInfo::from_xmp(
                crate::asset_handlers::asset_io_adapter::read_xmp_from_structure(structure, source),
            ),
            _ => XmpInfo::from_source_with_context(source, &format, &self.context),
        };
        if let Some(instance_id) = xmp.instance_id {
            claim.instance_id = instance_id;
        }

        self.maybe_add_parent(&mut claim, &format, source, parsed.as_ref())?;

        // generate thumbnail if we don't already have one
        #[cfg(feature = "add_thumbnails")]
        self.maybe_add_thumbnail(&mut claim, &format, source)?;

        self.verify_redactions_applied(&claim)?;

        if let Some(tsa_url) = signer.time_authority_url() {
            // Ingredient time stamps go to the same TSA as the claim signature, so
            // they need the same (possibly authenticating) headers.
            let tsa_headers = signer.timestamp_request_headers();
            if _sync {
                self.maybe_add_timestamp(&tsa_url, tsa_headers, &mut claim)?;
            } else {
                self.maybe_add_timestamp_async(&tsa_url, tsa_headers, &mut claim)
                    .await?
            }
        }

        let mut store = self.to_store_with_claim(claim)?;

        // sign and write our store to to the output image file
        #[cfg(feature = "unstable_asset_io")]
        let saved = if _sync {
            store.sign_with_parsed_asset_io(&format, source, parsed, dest, signer, &self.context)
        } else {
            store
                .sign_with_parsed_asset_io_async(
                    &format,
                    source,
                    parsed,
                    dest,
                    signer,
                    &self.context,
                )
                .await
        };
        #[cfg(not(feature = "unstable_asset_io"))]
        let saved = if _sync {
            store.save_to_stream(&format, source, dest, signer, &self.context)
        } else {
            store
                .save_to_stream_async(&format, source, dest, signer, &self.context)
                .await
        };
        saved
    }

    /// Save a signed manifest to a stream using the signer from this builder's context.
    ///
    /// This is a convenience method that automatically gets the signer from the builder's
    /// context and signs the manifest. The signer is created from the context's settings
    /// if not explicitly set with [`Context::with_signer()`].
    ///
    /// This provides a simpler alternative to [`sign()`](Self::sign) when you want to use
    /// the context's configured signer rather than providing an explicit signer.
    ///
    /// **Note**: An async signer must be set explicitly with [`Context::with_async_signer()`],
    /// since async signers cannot currently be created automatically from settings.
    ///
    /// # Arguments
    /// * `format` - The format of the stream.
    /// * `source` - The source stream from which to read.
    /// * `dest` - The destination stream to write.
    ///
    /// # Returns
    /// * The bytes of c2pa_manifest that was embedded.
    ///
    /// # Errors
    /// * Returns [`Error::MissingSignerSettings`] if no signer is configured in the context.
    /// * Returns an [`Error`] if the manifest cannot be signed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use c2pa::{Context, Builder, Result};
    /// # use std::io::Cursor;
    /// # fn main() -> Result<()> {
    /// use serde_json::json;
    ///
    /// // Create context with signer configuration
    /// let context = Context::new().with_settings(json!({
    ///     "builder": {
    ///         "claim_generator_info": {"name": "My App"},
    ///         "intent": "edit"
    ///     }
    /// }))?;
    ///
    /// let mut builder = Builder::from_context(context)
    ///     .with_definition(json!({"title": "My Image"}))?;
    ///
    /// let mut source = std::fs::File::open("tests/fixtures/C.jpg")?;
    /// let mut dest = Cursor::new(Vec::new());
    ///
    /// // Save with automatic signer from context
    /// builder.save_to_stream("image/jpeg", &mut source, &mut dest)?;
    /// # Ok(())
    /// # }
    /// ```
    #[async_generic()]
    pub fn save_to_stream<R, W>(
        &mut self,
        format: &str,
        source: &mut R,
        dest: &mut W,
    ) -> Result<Vec<u8>>
    where
        R: Read + Seek + Send,
        W: Write + Read + Seek + Send,
    {
        // Clone the Arc (cheap) so the signer borrowed from it doesn't keep
        // `self` immutably borrowed while `sign`/`sign_async` need `&mut self`.
        let ctx = Arc::clone(&self.context);
        if _sync {
            let signer = ctx.signer()?;
            self.sign(signer, format, source, dest)
        } else {
            let signer = ctx.async_signer()?;
            self.sign_async(signer, format, source, dest).await
        }
    }

    #[cfg(feature = "file_io")]
    // Internal utility to set format and title based on destination filename.
    //
    // Also sets the instance_id to a new UUID and ensures the destination file does not exist.
    fn set_asset_from_dest<P: AsRef<Path>>(&mut self, dest: P) -> Result<()> {
        let path = dest.as_ref();
        if !path.exists() {
            // ensure the path to the file exists
            if let Some(output_dir) = path.parent() {
                std::fs::create_dir_all(output_dir)?;
            }
        } else {
            // if the file exists, we need to remove it to avoid appending to it
            return Err(crate::Error::BadParam(
                "Destination file already exists".to_string(),
            ));
        };

        self.definition.format = self
            .context()
            .io()
            .format_from_path(path)
            .ok_or(crate::Error::UnsupportedType)?;
        self.definition.instance_id = format!("xmp.iid:{}", Uuid::new_v4());
        if self.definition.title.is_none() {
            if let Some(title) = path.file_name() {
                self.definition.title = Some(title.to_string_lossy().to_string());
            }
        }
        Ok(())
    }

    /// Sign rendition(s) containing fragmented BMFF files.
    ///
    /// Note: Currently this does not support files with existing C2PA manifest.
    ///
    /// # Arguments
    /// * `signer` - The signer to use.
    /// * `asset_path` - The path to the primary asset file or glob pattern if there are mulitple init segments in a set.
    /// * `fragment_glob` - The glob pattern to the fragmented files. Do not use the full path, only the
    /// *   pattern to find the fragmented files in the same directory/subdirectory as the asset file. For example,
    /// *   if your fragmented files are named `video_1.m4s`, `video_2.m4s`, etc., then the glob pattern should be `video_*.m4s`.
    /// * `output_path` - The path to the output file.
    ///
    /// # Errors
    /// * Returns an [`Error`] if the manifest cannot be signed.
    #[cfg(feature = "file_io")]
    pub fn sign_fragmented_files<P: AsRef<Path>>(
        &mut self,
        signer: &dyn Signer,
        asset_path: P,
        fragment_glob: P,
        output_path: P,
    ) -> Result<()> {
        // convert the manifest to a store
        let mut store = self.to_store()?;

        let asset_path_str = asset_path.as_ref().to_str().ok_or(Error::BadParam(
            "init glob pattern is not valid".to_string(),
        ))?; // segment match pattern

        let mut asset_paths = Vec::new();
        for entry in glob::glob(asset_path_str)
            .map_err(|e| Error::BadParam(format!("Invalid glob pattern for asset path: {e}")))?
        {
            let path = entry.map_err(|e| {
                Error::BadParam(format!("Error occurred while reading asset path: {e}"))
            })?;
            asset_paths.push(path);
        }

        // sign and write our store to DASH content
        #[cfg(feature = "unstable_asset_io")]
        store.sign_fragmented_asset_io(
            &asset_paths,
            fragment_glob.as_ref(),
            output_path.as_ref(),
            signer,
            &self.context,
        )?;
        #[cfg(not(feature = "unstable_asset_io"))]
        store.save_to_bmff_fragmented(
            &asset_paths,
            fragment_glob.as_ref(),
            output_path.as_ref(),
            signer,
            &self.context,
        )?;
        Ok(())
    }

    #[cfg(feature = "file_io")]
    /// Sign a file using a supplied signer.
    ///
    /// # Arguments
    /// * `source` - The path to the source file to read from.
    /// * `dest` - The path to the destination file to write to (must not already exist).
    /// * `signer` - The signer to use.
    /// # Returns
    /// * The bytes of c2pa_manifest that was created.
    /// # Errors
    /// * Returns an [`Error`] if the manifest cannot be signed or the destination file already exists.
    #[async_generic(async_signature(
        &mut self,
        signer: &dyn AsyncSigner,
        source: S,
        dest: D,
    ))]
    pub fn sign_file<S, D>(&mut self, signer: &dyn Signer, source: S, dest: D) -> Result<Vec<u8>>
    where
        S: AsRef<std::path::Path>,
        D: AsRef<std::path::Path>,
    {
        let source = source.as_ref();
        let dest = dest.as_ref();

        self.set_asset_from_dest(dest)?;

        // formats must match but allow extensions to be slightly different (i.e. .jpeg vs .jpg)s
        let format = self
            .context()
            .io()
            .format_from_path(source)
            .ok_or(crate::Error::UnsupportedType)?;
        let format_dest = self
            .context()
            .io()
            .format_from_path(dest)
            .ok_or(crate::Error::UnsupportedType)?;
        if format != format_dest {
            return Err(crate::Error::BadParam(
                "Source and destination file formats must match".to_string(),
            ));
        }
        let mut source = std::fs::File::open(source)?;

        let mut dest = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(dest)?;
        if _sync {
            self.sign(signer, &format, &mut source, &mut dest)
        } else {
            self.sign_async(signer, &format, &mut source, &mut dest)
                .await
        }
    }

    /// Save a signed manifest to a file using the signer from this builder's context.
    ///
    /// This is a convenience method that automatically gets the signer from the builder's
    /// context and signs the manifest. The signer is created from the context's settings
    /// if not explicitly set with [`Context::with_signer()`].
    ///
    /// This provides a simpler alternative to [`sign_file()`](Self::sign_file) when you want
    /// to use the context's configured signer rather than providing an explicit signer.
    ///
    /// **Note**: This method is only available for synchronous signing. For async signing,
    /// use [`sign_file_async()`](Self::sign_file_async) with an explicit async signer.
    ///
    /// # Arguments
    /// * `source` - Path to the source file.
    /// * `dest` - Path to the destination file (must not exist).
    ///
    /// # Returns
    /// * The bytes of c2pa_manifest that was embedded.
    ///
    /// # Errors
    /// * Returns [`Error::MissingSignerSettings`] if no signer is configured in the context.
    /// * Returns an [`Error`] if the manifest cannot be signed or destination file already exists.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use c2pa::{Context, Builder, Result};
    /// # fn main() -> Result<()> {
    /// use serde_json::json;
    ///
    /// let context = Context::new()
    ///     .with_settings(json!({
    ///         "builder": {"claim_generator_info": {"name": "My App"}}
    ///     }))?;
    ///
    /// let mut builder = Builder::from_context(context)
    ///     .with_definition(json!({"title": "My Image"}))?;
    ///
    /// // Save with automatic signer from context
    /// builder.save_to_file("tests/fixtures/C.jpg", "output.jpg")?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "file_io")]
    pub fn save_to_file<S, D>(&mut self, source: S, dest: D) -> Result<Vec<u8>>
    where
        S: AsRef<std::path::Path>,
        D: AsRef<std::path::Path>,
    {
        let source = source.as_ref();
        let dest = dest.as_ref();

        self.set_asset_from_dest(dest)?;

        // formats must match but allow extensions to be slightly different (i.e. .jpeg vs .jpg)s
        let format = self
            .context()
            .io()
            .format_from_path(source)
            .ok_or(crate::Error::UnsupportedType)?;
        let format_dest = self
            .context()
            .io()
            .format_from_path(dest)
            .ok_or(crate::Error::UnsupportedType)?;
        if format != format_dest {
            return Err(crate::Error::BadParam(
                "Source and destination file formats must match".to_string(),
            ));
        }
        let mut source = std::fs::File::open(source)?;

        let mut dest = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(dest)?;
        self.save_to_stream(&format, &mut source, &mut dest)
    }

    /// Converts a manifest into a composed manifest with the specified format.
    ///
    /// This wraps the bytes in the container format of the specified format.
    /// So that it can be directly embedded into a stream of that format.
    ///
    /// # Arguments
    /// * `manifest_bytes` - The bytes of the manifest to convert.
    /// * `format` - The format to convert to.
    /// # Returns
    /// * The bytes of the composed manifest.
    /// # Errors
    /// * Returns an [`Error`] if the manifest cannot be converted.
    pub fn compose_manifest(&self, manifest_bytes: &[u8], format: &str) -> Result<Vec<u8>> {
        Store::get_composed_manifest(manifest_bytes, format, self.context())
    }

    /// Add an ingredient to the manifest from a Reader.
    ///
    /// Findings the Reader's validation made about the ingredient, but that the ingredient's
    /// stored validation results lack, are added to its validation results.
    /// # Arguments
    /// * `reader` - The Reader to get the ingredient from.
    /// # Returns
    /// * A reference to the added ingredient.
    pub fn add_ingredient_from_reader(
        &mut self,
        reader: &crate::Reader,
    ) -> Result<&mut Ingredient> {
        let ingredient = reader.to_ingredient()?;
        self.add_ingredient(ingredient);
        self.definition
            .ingredients
            .last_mut()
            .ok_or(Error::IngredientNotFound)
    }

    /// Adds an ingredient from a JUMBF working-store stream produced by [`Self::write_ingredient_archive`].
    ///
    /// The stream must carry `org.contentauth.archive.metadata` with `archive:type` set to
    /// [`labels::ARCHIVE_TYPE_INGREDIENT`](crate::assertions::labels::ARCHIVE_TYPE_INGREDIENT).
    ///
    /// Resource entries from the archive manifest (claim-level and per-ingredient) are merged into
    /// this builder when their ids are not already present, so thumbnails and similar assertions
    /// can resolve when signing.
    ///
    /// The archive is validated with this builder's context as it is read. Findings that the
    /// current validator reports for the ingredient, but that the archived validation results
    /// lack, are added to the ingredient's validation results.
    ///
    /// For other `application/c2pa` stores, use [`Self::add_ingredient_from_reader`] or
    /// [`Self::add_ingredient_from_stream`].
    #[async_generic]
    pub fn add_ingredient_from_archive<'a, R>(
        &'a mut self,
        stream: &mut R,
    ) -> Result<&'a mut Ingredient>
    where
        R: Read + Seek + Send,
    {
        self.context
            .check_progress(ProgressPhase::AddingIngredient, 1, 1)?;

        let ingredient = if _sync {
            self.ingredient_from_archive(stream)?
        } else {
            self.ingredient_from_archive_async(stream).await?
        };

        self.add_ingredient(ingredient);
        self.definition
            .ingredients
            .last_mut()
            .ok_or(Error::IngredientNotFound)
    }

    /// Builds an [`Ingredient`] from an archive stream without adding it to the builder.
    ///
    /// This holds the shared logic between [`Self::add_ingredient_from_archive`] and
    /// [`Self::maybe_add_parent`], which needs the constructed ingredient without pushing
    /// it onto `self.definition.ingredients`.
    #[async_generic]
    fn ingredient_from_archive<R>(&self, stream: &mut R) -> Result<Ingredient>
    where
        R: Read + Seek + Send,
    {
        let reader = if _sync {
            Reader::from_shared_context(&self.context).with_stream("application/c2pa", stream)?
        } else {
            Reader::from_shared_context(&self.context)
                .with_stream_async("application/c2pa", stream)
                .await?
        };

        let ingredient_id = match reader.active_archive_kind() {
            Some(ArchiveKind::Ingredient { ingredient_id }) => Some(ingredient_id),
            // we should return an error here, but be tolerant in the transition if this has a parent.
            Some(ArchiveKind::Builder) if reader.active_manifest().is_some() => None,
            _ => {
                // early examples of ingredient archives may have been created without the correct archive metadata
                // if it has an active manifest with a an ingredient store, allow it.
                if let Some(manifest) = reader.active_manifest() {
                    if !manifest.ingredients().is_empty() {
                        None
                    } else {
                        return Err(Error::BadParam(
                            "expected an ingredient archive (org.contentauth.archive.metadata with archive:type ingredient)".to_string()));
                    }
                } else {
                    return Err(Error::BadParam(
                        "expected an ingredient archive (org.contentauth.archive.metadata with archive:type ingredient)".to_string()));
                }
            }
        };

        let mut ingredient = reader.to_ingredient()?;
        if let Some(id) = ingredient_id {
            ingredient.set_label(id);
        }
        Ok(ingredient)
    }

    /// Creates a working store from the builder.
    ///
    /// The working store is signed with a `BoxHash` over an empty string and is
    /// returned as a `Vec<u8>` of the `c2pa_manifest` bytes. This works as
    /// an archive of the store that can be read back to restore the
    /// `Builder` state.
    ///
    /// An ephemeral self-signed certificate is generated and used to sign the
    /// manifest.
    ///
    /// IMPORTANT: This certificate is useful only in a private context and will
    /// not be considered trusted in the C2PA conformance sense.
    fn working_store_sign(&self, kind: ArchiveKind) -> Result<Vec<u8>> {
        // First we need to generate a `BoxHash` over an empty string.
        let mut empty_asset = std::io::Cursor::new("");

        let boxes = self
            .context
            .io()
            .handler("application/c2pa")
            .ok_or(Error::UnsupportedType)?
            .asset_box_hash_ref()
            .ok_or(Error::UnsupportedType)?
            .get_box_map(&mut empty_asset)?;

        let box_hash = BoxHash::from_box_map(boxes);

        let mut claim = match &kind {
            ArchiveKind::Builder => self.to_claim()?,
            ArchiveKind::Ingredient { ingredient_id } => self
                .scoped_for_ingredient_archive(ingredient_id.as_str())?
                .to_claim()?,
        };

        let json = match &kind {
            ArchiveKind::Ingredient { ingredient_id } if !ingredient_id.is_empty() => json!({
                "@context": { "archive": "https://contentauth.org/ns/archive#" },
                ARCHIVE_TYPE: labels::ARCHIVE_TYPE_INGREDIENT,
                ARCHIVE_INGREDIENT_ID: ingredient_id
            }),
            ArchiveKind::Builder => json!({
                "@context": { "archive": "https://contentauth.org/ns/archive#" },
                ARCHIVE_TYPE: labels::ARCHIVE_TYPE_BUILDER
            }),
            _ => {
                return Err(Error::BadParam(
                    "ingredient_id is required for ingredient archives".to_string(),
                ))
            }
        }
        .to_string();

        let archive_metadata = Metadata::new(labels::ARCHIVE_METADATA, &json)?;
        claim.add_created_assertion(&archive_metadata)?;
        claim.add_assertion(&box_hash)?;

        // Now commit and sign it. The signing will allow us to detect tampering.
        let mut store = Store::new();
        store.commit_claim(claim)?;

        let signer = EphemeralSigner::new("c2pa-archive.local")?;
        store.get_box_hashed_embeddable_manifest(&signer, &self.context)
    }

    /// One-ingredient [`Builder`] for [`ArchiveKind::Ingredient`] working-store signing.
    fn scoped_for_ingredient_archive(&self, ingredient_id: &str) -> Result<Builder> {
        let ingredient = self
            .definition
            .ingredients
            .iter()
            .find(|i| i.label() == Some(ingredient_id) || i.instance_id() == ingredient_id)
            .ok_or_else(|| Error::BadParam(format!("ingredient {ingredient_id} not found")))?;

        let mut scoped = Builder::from_shared_context(&self.context);
        scoped.definition.ingredients = vec![ingredient.clone()];
        scoped.resources = self.resources.clone();
        Ok(scoped)
    }
}

impl std::fmt::Display for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let json = crate::utils::json_b64::to_json_b64(self).map_err(|_| std::fmt::Error)?;
        let output = serde_json::to_string_pretty(&json).map_err(|_| std::fmt::Error)?;
        f.write_str(&output)
    }
}

/// Outcome of rewriting one positional ingredient reference after pruning.
#[cfg(feature = "unstable_builder_filter")]
enum UriRewrite {
    /// Already points at the correct index (or is not a tracked positional ref); leave as-is.
    Unchanged,
    /// The referenced ingredient was pruned, so the reference now dangles.
    Stale,
    /// Repointed to the ingredient's new index.
    Rewritten(HashedUri),
}

/// Ingredient ids that `action` references, both symbolically (`ingredientIds` /
/// `org.cai.ingredientIds` / `instanceId` / deprecated `instance_id`) and positionally
/// (the v1 singular `parameters.ingredient` and v2/v3 plural `parameters.ingredients`
/// `HashedUri`s, both resolved against `pre_filter_ids`).
#[cfg(feature = "unstable_builder_filter")]
fn action_ingredient_ref_ids(action: &Action, pre_filter_ids: &[String]) -> Vec<String> {
    let mut ids = action.ingredient_ids();
    if let Some(params) = action.parameters() {
        let singular = params.ingredient.as_ref().into_iter();
        let plural = params.ingredients.iter().flatten();
        for uri in singular.chain(plural) {
            if let Some(label) = assertion_label_from_uri(&uri.url()) {
                let (_, idx) = parse_positional_label(&label);
                if let Some(id) = pre_filter_ids.get(idx) {
                    ids.push(id.clone());
                }
            }
        }
    }
    ids
}

/// Rewrites a single `HashedUri` whose URL ends in a positional ingredient label so it points at
/// the ingredient's new position after pruning.
#[cfg(feature = "unstable_builder_filter")]
fn rewrite_one_ingredient_uri(
    hu: &HashedUri,
    pre_filter_ids: &[String],
    id_to_new_idx: &HashMap<&str, usize>,
) -> UriRewrite {
    let url = hu.url();
    let label = label_segment_from_uri(&url);
    let label_start = url.len() - label.len();
    let (base, old_idx) = parse_positional_label(label);
    // An out-of-range index is not a positional ingredient ref we track; leave it untouched
    // rather than guessing (`get` bounds-checks, so this never panics on malformed input).
    let Some(instance_id) = pre_filter_ids.get(old_idx) else {
        return UriRewrite::Unchanged;
    };
    let Some(&new_idx) = id_to_new_idx.get(instance_id.as_str()) else {
        return UriRewrite::Stale;
    };
    if new_idx == old_idx {
        return UriRewrite::Unchanged;
    }
    let new_url = format!(
        "{}{}",
        &url[..label_start],
        Claim::label_with_instance(base, new_idx)
    );
    UriRewrite::Rewritten(HashedUri::new(new_url, hu.alg(), &hu.hash()))
}

/// Rewrites `parameters.ingredient.url` and `parameters.ingredients[].url` on every action so
/// positional labels (`c2pa.ingredient.v3__N`) point at the new positions of the surviving
/// ingredients.
///
/// Required after any ingredient is pruned: `to_claim` re-emits the surviving ingredients
/// positionally at sign time, so any stale `__N` reference would otherwise dangle. Both the v1
/// singular `ingredient` and v2/v3 plural `ingredients` reference shapes are handled.
#[cfg(feature = "unstable_builder_filter")]
fn rewrite_action_ingredient_urls(
    actions: &mut Actions,
    pre_filter_ids: &[String],
    id_to_new_idx: &HashMap<&str, usize>,
) -> Result<()> {
    let mut rewritten = Vec::with_capacity(actions.actions.len());
    for mut action in actions.actions.drain(..) {
        let Some(params) = action.parameters() else {
            rewritten.push(action);
            continue;
        };
        let singular = params.ingredient.clone();
        let plural = params.ingredients.clone();

        if let Some(uri) = singular {
            match rewrite_one_ingredient_uri(&uri, pre_filter_ids, id_to_new_idx) {
                UriRewrite::Rewritten(new) => {
                    action = action.set_parameter("ingredient", new)?;
                }
                UriRewrite::Stale => {
                    log::warn!(
                        "action '{}' has stale ingredient ref '{}'",
                        action.action(),
                        label_segment_from_uri(&uri.url()),
                    );
                }
                UriRewrite::Unchanged => {}
            }
        }

        if let Some(ingredient_uris) = plural {
            let mut changed = false;
            let mut remapped_uris: Vec<HashedUri> = Vec::with_capacity(ingredient_uris.len());
            for uri in &ingredient_uris {
                match rewrite_one_ingredient_uri(uri, pre_filter_ids, id_to_new_idx) {
                    UriRewrite::Rewritten(new) => {
                        changed = true;
                        remapped_uris.push(new);
                    }
                    UriRewrite::Stale => {
                        log::warn!(
                            "action '{}' has stale ingredient ref '{}'",
                            action.action(),
                            label_segment_from_uri(&uri.url()),
                        );
                        remapped_uris.push(uri.clone());
                    }
                    UriRewrite::Unchanged => remapped_uris.push(uri.clone()),
                }
            }

            if changed {
                // Propagate rather than swallow: a failed remap would silently dangle references.
                action = action.set_parameter("ingredients", remapped_uris)?;
            }
        }

        rewritten.push(action);
    }
    actions.actions = rewritten;
    Ok(())
}

// Temporary raw-JUMBF accessors for the asset-io compatibility tests.
// Remove with the migration test harness.
#[cfg(all(test, feature = "unstable_asset_io"))]
impl Builder {
    /// Composed placeholder (as `placeholder()` returns) plus the raw JUMBF.
    pub(crate) fn exp_placeholder(&mut self, format: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let composed = self.placeholder(format)?;
        let raw = self.to_store()?.get_placeholder(format, self.context())?;
        if Some(raw.len()) != self.placeholder_jumbf_len {
            return Err(Error::OtherError("raw placeholder length mismatch".into()));
        }
        Ok((composed, raw))
    }

    /// Signed raw JUMBF, zero-padded to the placeholder length.
    pub(crate) fn exp_sign_raw(&self) -> Result<Vec<u8>> {
        self.to_store()?
            .sign_manifest(self.context(), self.placeholder_jumbf_len)
    }

    pub(crate) fn exp_compose(&self, raw: &[u8], format: &str) -> Result<Vec<u8>> {
        Store::get_composed_manifest(raw, format, self.context())
    }

    fn exp_bmff_version(&self) -> Result<usize> {
        let stored_label = self
            .definition
            .assertions
            .iter()
            .find(|a| a.label().contains(BmffHash::LABEL))
            .map(|a| a.label().to_owned())
            .ok_or(Error::NotFound)?;
        let (_, version, _) = parse_label(&stored_label);
        Ok(version)
    }

    /// The BmffHash's algorithm, version and exclusion list, and the hash
    /// c2pa-rs's own resolver computes over `stream`.
    pub(crate) fn exp_bmff_info<R: Read + Seek>(
        &self,
        stream: &mut R,
    ) -> Result<(
        String,
        usize,
        Vec<crate::assertions::ExclusionsMap>,
        Vec<u8>,
    )> {
        let version = self.exp_bmff_version()?;
        let mut bh = self.find_assertion::<BmffHash>(BmffHash::LABEL)?;
        bh.set_bmff_version(version);
        let excl = bh.exclusions().to_vec();
        let alg = bh.alg().cloned().unwrap_or_else(|| "sha256".to_string());
        bh.gen_hash_from_stream(stream)?;
        let hash = bh.hash().cloned().ok_or(Error::NotFound)?;
        Ok((alg, version, excl, hash))
    }

    /// Store a hash computed by the caller in the BmffHash assertion.
    pub(crate) fn exp_set_bmff_hash(&mut self, hash: Vec<u8>) -> Result<()> {
        let version = self.exp_bmff_version()?;
        let mut bh = self.find_assertion::<BmffHash>(BmffHash::LABEL)?;
        bh.set_bmff_version(version);
        bh.set_hash(hash);
        self.definition
            .assertions
            .retain(|a| !a.label().contains(BmffHash::LABEL));
        let label = bh.to_assertion()?.label();
        self.add_assertion(&label, &bh)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::unwrap_used)]
    #![allow(deprecated)]
    use std::{
        io::{self, Cursor},
        vec,
    };

    use c2pa_macros::c2pa_test_async;
    use rand::RngExt;
    use serde_json::json;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::*;

    use super::*;
    #[cfg(feature = "file_io")]
    use crate::utils::test::fixture_path;
    use crate::{
        assertions::{c2pa_action, BoxHash, C2paReason, DigitalSourceType},
        asset_handlers::bmff_io::{
            inject_manifest_into_free_box, inject_placeholder, read_bmff_c2pa_boxes,
        },
        jumbf_io,
        maybe_send_sync::MaybeSend,
        settings::Settings,
        utils::{
            hash_utils::HashRange,
            io_utils::patch_stream,
            test::{
                setup_logger, test_context, write_bmff_placeholder_stream,
                write_jpeg_placeholder_stream,
            },
            test_signer::{async_test_signer, test_signer},
        },
        validation_results::ValidationState,
        Reader, SigningAlg,
    };

    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    fn parent_json() -> String {
        json!({
            "title": "Parent Test",
            "relationship": "parentOf",
            "label": "CA.jpg",
        })
        .to_string()
    }

    fn manifest_json() -> String {
        json!({
            "vendor": "test",
            "claim_generator_info": [
                {
                    "name": "c2pa_test",
                    "version": "1.0.0"
                }
            ],
            "title": "Test_Manifest",
            "format": "image/jpeg",
            "instance_id": "1234",
            "thumbnail": {
                "format": "image/jpeg",
                "identifier": "thumbnail.jpg"
            },
            "ingredients": [
                {
                    "title": "Test",
                    "format": "image/jpeg",
                    "relationship": "componentOf",
                    "label": "INGREDIENT_2",
                }
            ],
            "assertions": [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.opened",
                                "parameters": {
                                    "ingredientIds": ["CA.jpg"]
                                },
                            },
                            {
                                "action": "c2pa.placed",
                                "parameters": {
                                    "ingredientIds": ["INGREDIENT_2"]
                                },
                            }

                        ]
                    }
                },
                {
                    "label": "org.test.assertion",
                    "data": "assertion"
                }
            ]
        })
        .to_string()
    }

    fn simple_manifest_json() -> String {
        json!({
            "claim_generator_info": [
                {
                    "name": "c2pa_test",
                    "version": "1.0.0"
                }
            ],
            "title": "Test_Manifest",
            "assertions": [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.created",
                                "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty",
                            }
                        ]
                    }
                }
            ]
        })
        .to_string()
    }

    const TEST_IMAGE_CLEAN: &[u8] = include_bytes!("../tests/fixtures/IMG_0003.jpg");
    const TEST_IMAGE_CLOUD: &[u8] = include_bytes!("../tests/fixtures/cloud.jpg");
    const TEST_VIDEO_MP4: &[u8] = include_bytes!("../tests/fixtures/video1_no_manifest.mp4");
    const TEST_IMAGE: &[u8] = include_bytes!("../tests/fixtures/CA.jpg");
    const TEST_IMAGE_TIFF: &[u8] = include_bytes!("../tests/fixtures/test.tiff");
    const TEST_THUMBNAIL: &[u8] = include_bytes!("../tests/fixtures/thumbnail.jpg");
    const TEST_MANIFEST_CLOUD: &[u8] = include_bytes!("../tests/fixtures/cloud_manifest.c2pa");

    fn json_report_reader(mut builder: Builder) -> Reader {
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        let signer = test_signer(SigningAlg::Ps256);
        let mut source = Cursor::new(include_bytes!("../tests/fixtures/C.jpg").as_slice());
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut output)
            .unwrap();
        output.rewind().unwrap();
        Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap()
    }

    fn json_report_assertions(
        reader: &Reader,
        label: &str,
    ) -> (serde_json::Value, serde_json::Value) {
        let normal: serde_json::Value =
            serde_json::from_str(&reader.json_checked().unwrap()).unwrap();
        let detailed: serde_json::Value = serde_json::from_str(&reader.detailed_json()).unwrap();
        let active = normal["active_manifest"].as_str().unwrap();
        let assertion = normal["manifests"][active]["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|assertion| assertion["label"] == label)
            .unwrap();
        (
            assertion["data"].clone(),
            detailed["manifests"][active]["assertion_store"][label].clone(),
        )
    }

    #[test]
    fn test_old_archive_rejects_compressed_entries() {
        let mut archive = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut archive);
        writer
            .start_file(
                "manifest.json",
                zip::write::SimpleFileOptions::DEFAULT
                    .compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        io::Write::write_all(&mut writer, b"{}").unwrap();
        writer.finish().unwrap();
        archive.rewind().unwrap();

        assert!(matches!(
            Builder::old_from_archive(archive),
            Err(Error::BadParam(_))
        ));
    }

    #[test]
    fn json_b64_byte_markers_work_for_custom_assertions() {
        let data = json!({
            "bytes": "b64'YIA='",
            "empty": "b64''",
            "values": [96, 384],
            "nested": [{"bytes": "b64'AP8='"}, "b64'YIA='"]
        });
        let mut builder = Builder::default()
            .with_definition(
                json!({"assertions": [
                    {"label": "org.example.nested", "data": data},
                    {"label": "org.example.root", "data": "b64'YIA='"},
                    {"label": "org.example.json", "kind": "Json", "data": data}
                ]})
                .to_string(),
            )
            .unwrap();
        builder
            .add_assertion("org.example.added", &data)
            .unwrap()
            .add_assertion("org.example.added_root", &"b64'YIA='")
            .unwrap()
            .add_assertion_json("org.example.added_json", &data)
            .unwrap();

        let expected = crate::utils::json_b64::from_json_b64(&data).unwrap();
        let check = |builder: &Builder| {
            for index in [0, 3] {
                assert!(matches!(
                    &builder.definition.assertions[index].data,
                    AssertionData::Cbor(value) if value == &expected
                ));
            }
            for index in [1, 4] {
                assert!(matches!(
                    &builder.definition.assertions[index].data,
                    AssertionData::Cbor(c2pa_cbor::Value::Bytes(bytes)) if bytes == &[96, 128]
                ));
            }
            for index in [2, 5] {
                assert!(matches!(
                    &builder.definition.assertions[index].data,
                    AssertionData::Json(value) if value == &data
                ));
            }
        };
        check(&builder);
        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive).unwrap();
        archive.rewind().unwrap();
        let builder = Builder::default().with_archive(&mut archive).unwrap();
        check(&builder);

        let definitions = builder.definition.assertions.clone();
        let reader = json_report_reader(builder);
        let claims = reader.store.claims();
        let claim = claims.last().unwrap();
        for definition in definitions {
            let stored = claim
                .claim_assertion_store()
                .iter()
                .find(|assertion| assertion.label() == definition.label)
                .unwrap();
            match &definition.data {
                AssertionData::Cbor(expected) => {
                    assert_eq!(stored.assertion().mime_type(), "application/cbor");
                    let value: c2pa_cbor::Value =
                        c2pa_cbor::from_slice(stored.assertion().data()).unwrap();
                    assert_eq!(&value, expected);
                }
                AssertionData::Json(expected) => {
                    assert_eq!(stored.assertion().mime_type(), "application/json");
                    assert_eq!(
                        &serde_json::from_slice::<serde_json::Value>(stored.assertion().data())
                            .unwrap(),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn json_reports_preserve_numeric_arrays() {
        let data = json!({
            "values": [96, 384],
            "hash": [0, 255],
            "empty": [],
            "negative": [-1, -256],
            "fractional": [1.5, 2.5],
            "large": [u32::MAX],
            "nested": [[96, 384], {"values": [0, 255]}]
        });
        let mut builder = Builder::default()
            .with_definition(
                json!({"assertions": [
                    {"label": "org.example.nested", "data": data},
                    {"label": "org.example.root", "data": [96, 384]},
                    {"label": "org.example.json", "kind": "Json", "data": data}
                ]})
                .to_string(),
            )
            .unwrap();
        builder
            .add_assertion(
                "c2pa.assertion.metadata",
                &AssertionMetadata::new().set_field("values", json!([96, 384])),
            )
            .unwrap()
            .add_assertion(
                "c2pa.actions",
                &json!({"actions": [{
                    "action": "c2pa.created",
                    "digitalSourceType": DigitalSourceType::Empty,
                    "parameters": {"values": [96, 384]}
                }]}),
            )
            .unwrap();
        let display: serde_json::Value = serde_json::from_str(&builder.to_string()).unwrap();
        assert_eq!(display["assertions"][0]["data"], data);
        assert_eq!(display["assertions"][1]["data"], json!([96, 384]));
        assert_eq!(display["assertions"][2]["data"], data);
        builder
            .add_assertion_json("org.example.unsigned", &json!([i64::MAX]))
            .unwrap();

        let reader = json_report_reader(builder);
        for (label, expected) in [
            ("org.example.nested", data.clone()),
            ("org.example.root", json!([96, 384])),
            ("org.example.json", data),
            ("org.example.unsigned", json!([i64::MAX])),
        ] {
            let (normal, detailed) = json_report_assertions(&reader, label);
            assert_eq!(normal, expected, "{label}: normal report");
            assert_eq!(detailed, expected, "{label}: detailed report");
            let typed: serde_json::Value = reader
                .active_manifest()
                .unwrap()
                .find_assertion(label)
                .unwrap();
            assert_eq!(typed, expected);
        }
        let (normal, detailed) = json_report_assertions(&reader, "c2pa.assertion.metadata");
        assert_eq!(normal["values"], json!([96, 384]));
        assert_eq!(detailed["values"], json!([96, 384]));
        let actions = reader
            .active_manifest()
            .unwrap()
            .assertions
            .iter()
            .find(|assertion| assertion.label().starts_with("c2pa.actions"))
            .unwrap();
        let (normal, detailed) = json_report_assertions(&reader, actions.label());
        assert_eq!(
            normal["actions"][0]["parameters"]["values"],
            json!([96, 384])
        );
        assert_eq!(
            detailed["actions"][0]["parameters"]["values"],
            json!([96, 384])
        );
    }

    #[test]
    fn json_reports_preserve_bytes_and_claim_hashes() {
        #[derive(Serialize)]
        struct Data {
            bytes: serde_bytes::ByteBuf,
            empty: serde_bytes::ByteBuf,
            nested: Vec<serde_bytes::ByteBuf>,
            values: Vec<u64>,
        }
        let mut builder = Builder::default();
        builder
            .add_assertion(
                "org.example.bytes",
                &Data {
                    bytes: serde_bytes::ByteBuf::from(vec![96, 128]),
                    empty: serde_bytes::ByteBuf::new(),
                    nested: vec![
                        serde_bytes::ByteBuf::from(vec![0, 255]),
                        serde_bytes::ByteBuf::new(),
                    ],
                    values: vec![0, 255],
                },
            )
            .unwrap()
            .add_assertion(
                "org.example.root",
                &serde_bytes::ByteBuf::from(vec![96, 128]),
            )
            .unwrap();
        let expected = json!({
            "bytes": "b64'YIA='",
            "empty": "b64''",
            "nested": ["b64'AP8='", "b64''"],
            "values": [0, 255]
        });
        let display: serde_json::Value = serde_json::from_str(&builder.to_string()).unwrap();
        assert_eq!(display["assertions"][0]["data"], expected);
        assert_eq!(display["assertions"][1]["data"], json!("b64'YIA='"));
        let serialized = serde_json::to_value(&builder).unwrap();
        assert_eq!(
            serialized["assertions"][0]["data"]["bytes"],
            json!([96, 128])
        );
        assert_eq!(
            serialized["assertions"][0]["data"]["values"],
            json!([0, 255])
        );
        let reader = json_report_reader(builder);
        let (normal, detailed) = json_report_assertions(&reader, "org.example.bytes");
        assert_eq!(normal, expected);
        assert_eq!(detailed, expected);
        let (normal, detailed) = json_report_assertions(&reader, "org.example.root");
        assert_eq!(normal, json!("b64'YIA='"));
        assert_eq!(detailed, json!("b64'YIA='"));

        let detailed: serde_json::Value = serde_json::from_str(&reader.detailed_json()).unwrap();
        let claims = reader.store.claims();
        let claim = claims.last().unwrap();
        let references = detailed["manifests"][claim.label()]["claim"]["created_assertions"]
            .as_array()
            .unwrap();
        assert!(!references.is_empty());
        for reference in references {
            let original = claim
                .assertions()
                .iter()
                .find(|assertion| reference["url"] == assertion.url())
                .unwrap();
            assert_eq!(
                reference["hash"],
                json!(crate::crypto::base64::encode_b64_wrapped(&original.hash()))
            );
        }
    }

    #[test]
    fn json_reports_preserve_metadata_references() {
        let metadata = json!({
            "reference": {
                "url": "https://example.test/assertion",
                "alg": "sha256",
                "hash": [96, 128]
            },
            "values": [96, 384]
        });
        let mut builder = Builder::default()
            .with_definition(
                json!({
                    "metadata": [metadata],
                    "ingredients": [{
                        "title": "source",
                        "format": "image/jpeg",
                        "metadata": metadata
                    }]
                })
                .to_string(),
            )
            .unwrap();
        builder
            .add_assertion(
                "c2pa.assertion.metadata",
                &serde_json::from_value::<AssertionMetadata>(metadata.clone()).unwrap(),
            )
            .unwrap();
        let display: serde_json::Value = serde_json::from_str(&builder.to_string()).unwrap();
        assert_eq!(
            display["metadata"][0]["reference"]["hash"],
            json!("b64'YIA='")
        );
        assert_eq!(
            display["ingredients"][0]["metadata"]["reference"]["hash"],
            json!("b64'YIA='")
        );
        assert_eq!(display["metadata"][0]["values"], json!([96, 384]));
        let reader = json_report_reader(builder);
        let (normal, detailed) = json_report_assertions(&reader, "c2pa.assertion.metadata");
        assert_eq!(normal["reference"]["hash"], json!("b64'YIA='"));
        assert_eq!(detailed["reference"]["hash"], json!("b64'YIA='"));

        let mut serialized = serde_json::to_value(&reader).unwrap();
        let active = serialized["active_manifest"].as_str().unwrap().to_owned();
        serialized["manifests"][&active]["metadata"] = json!([metadata]);
        serialized["manifests"][&active]["ingredients"][0]["metadata"] = metadata.clone();
        let reader: Reader = serde_json::from_value(serialized).unwrap();
        let normal: serde_json::Value =
            serde_json::from_str(&reader.json_checked().unwrap()).unwrap();
        let active = normal["active_manifest"].as_str().unwrap();
        let manifest = &normal["manifests"][active];
        assert_eq!(
            manifest["metadata"][0]["reference"]["hash"],
            json!("b64'YIA='")
        );
        assert_eq!(
            manifest["ingredients"][0]["metadata"]["reference"]["hash"],
            json!("b64'YIA='")
        );
        assert_eq!(manifest["metadata"][0]["values"], json!([96, 384]));
        builder = Builder::default()
            .with_definition(
                json!({"claim_generator_info": [{
                    "name": "test",
                    "icon": metadata["reference"]
                }]})
                .to_string(),
            )
            .unwrap();
        let display: serde_json::Value = serde_json::from_str(&builder.to_string()).unwrap();
        assert_eq!(
            display["claim_generator_info"][0]["icon"]["hash"],
            json!("b64'YIA='")
        );
    }

    #[test]
    /// example of creating a builder directly with a [`ManifestDefinition`]
    fn test_manifest_store_builder() {
        let mut image = Cursor::new(TEST_IMAGE);

        let thumbnail_ref = ResourceRef::new("ingredient/jpeg", "5678");

        let definition = ManifestDefinition {
            vendor: Some("test".to_string()),
            claim_generator_info: [ClaimGeneratorInfo::default()].to_vec(),
            format: "image/tiff".to_string(),
            title: Some("Test_Manifest".to_string()),
            instance_id: "1234".to_string(),
            thumbnail: Some(thumbnail_ref.clone()),
            label: Some("ABCDE".to_string()),
            ..Default::default()
        };

        let mut builder = Builder {
            definition,
            ..Default::default()
        };

        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut image)
            .unwrap();

        builder
            .add_assertion("org.test.assertion", &"assertion".to_string())
            .unwrap();

        builder
            .add_resource(&thumbnail_ref.identifier, Cursor::new(b"12345"))
            .unwrap();

        let definition = &builder.definition;
        assert_eq!(definition.vendor, Some("test".to_string()));
        assert_eq!(definition.title, Some("Test_Manifest".to_string()));
        assert_eq!(definition.format, "image/tiff".to_string());
        assert_eq!(definition.instance_id, "1234".to_string());
        assert_eq!(definition.thumbnail, Some(thumbnail_ref));
        assert_eq!(definition.ingredients[0].title(), Some("Parent Test"));
        assert_eq!(
            definition.assertions[0].label(),
            "org.test.assertion".to_string()
        );
        assert_eq!(definition.label, Some("ABCDE".to_string()));
        assert_eq!(
            builder
                .resources
                .get(&builder.definition.thumbnail.unwrap().identifier)
                .unwrap()
                .into_owned(),
            b"12345"
        );
    }

    #[test]
    fn test_from_json() {
        // strip whitespace so we can compare later
        let mut stripped_json = manifest_json();
        stripped_json.retain(|c| !c.is_whitespace());
        let mut builder = Builder::default().with_definition(&stripped_json).unwrap();
        builder.resources.add("5678", "12345").unwrap();
        let definition = &builder.definition;
        assert_eq!(definition.vendor, Some("test".to_string()));
        assert_eq!(definition.title, Some("Test_Manifest".to_string()));
        assert_eq!(definition.format, "image/jpeg".to_string());
        assert_eq!(definition.instance_id, "1234".to_string());
        assert_eq!(
            definition.thumbnail.clone().unwrap().identifier.as_str(),
            "thumbnail.jpg"
        );
        assert_eq!(definition.ingredients[0].title(), Some("Test"));
        assert_eq!(definition.assertions[0].label(), "c2pa.actions".to_string());
        assert_eq!(
            definition.assertions[1].label(),
            "org.test.assertion".to_string()
        );

        // convert back to json and compare to original
        let builder_json = serde_json::to_string(&builder.definition).unwrap();
        assert_eq!(builder_json, stripped_json);
    }

    #[test]
    fn test_claim_generator_info_spec_version_insert_roundtrip() {
        for typed in [Some("2.4.0"), None] {
            let mut info = ClaimGeneratorInfo::new("test app");
            info.spec_version = typed.map(str::to_owned);
            info.insert("specVersion", "2.4.0");
            let mut builder = Builder::default();
            builder.definition.claim_generator_info = vec![info];
            let claim = builder.to_claim().unwrap();
            let info = &claim.claim_generator_info().unwrap()[0];
            let info_bytes = c2pa_cbor::to_vec(info).unwrap();
            assert_eq!(
                c2pa_cbor::from_slice::<ClaimGeneratorInfo>(&info_bytes).unwrap(),
                *info
            );
            assert_eq!(claim.spec_version().map(String::as_str), Some("2.4.0"));
            let bytes = c2pa_cbor::to_vec(&claim).unwrap();
            let restored = Claim::from_data(claim.label(), &bytes).unwrap();
            assert_eq!(restored.spec_version().map(String::as_str), Some("2.4.0"));
        }
    }

    #[test]
    fn test_manifest_definition_from_str() {
        let json = manifest_json();
        let definitions = [
            json.parse::<ManifestDefinition>(),
            ManifestDefinition::try_from(json.as_str()),
            ManifestDefinition::try_from(json.clone()),
            ManifestDefinition::try_from(&json),
        ];

        for definition in definitions {
            let definition = definition.unwrap();
            assert_eq!(definition.title.as_deref(), Some("Test_Manifest"));
            assert_eq!(definition.format, "image/jpeg");
            assert_eq!(definition.instance_id, "1234");
        }
    }

    #[test]
    fn test_claim_generator_info_spec_version_rejects_invalid_insert() {
        for typed in [None, Some("2.4.0")] {
            for value in [
                json!(null),
                json!(24),
                json!(true),
                json!([]),
                json!({}),
                json!("2.3.0"),
            ] {
                if typed.is_none() && value.is_string() {
                    continue; // A string is only invalid here if it conflicts with the typed field.
                }
                let mut info = ClaimGeneratorInfo::new("test app");
                info.spec_version = typed.map(str::to_owned);
                info.insert("specVersion", value);
                let mut builder = Builder::default();
                builder.definition.claim_generator_info = vec![info];
                assert!(matches!(builder.to_claim(), Err(Error::BadParam(_))));
            }
        }
    }

    #[test]
    fn test_manifest_definition_from_str_invalid_json() {
        for json in ["not JSON", r#"{"title": 42}"#] {
            let owned = json.to_owned();
            let definitions = [
                json.parse::<ManifestDefinition>(),
                ManifestDefinition::try_from(json),
                ManifestDefinition::try_from(owned.clone()),
                ManifestDefinition::try_from(&owned),
            ];

            for definition in definitions {
                assert!(matches!(definition, Err(Error::JsonError(_))));
            }
        }
    }

    #[test]
    fn test_omitted_claim_generator_info_is_empty_vec() {
        let json = json!({
            "title": "Test_Manifest",
            "format": "image/jpeg",
        })
        .to_string();
        let def: ManifestDefinition = serde_json::from_str(&json).expect("parse");
        assert!(def.claim_generator_info.is_empty());
    }

    #[test]
    fn test_claim_generator_info_uses_settings_when_omitted_from_json() {
        use std::sync::Arc;

        let settings = Settings::new()
            .with_toml(
                r#"
                [builder.claim_generator_info]
                name = "from_settings"
                version = "9.9.9"
                "#,
            )
            .expect("with_toml");
        let context = Arc::new(
            Context::new()
                .with_settings(settings)
                .expect("with_settings"),
        );

        let json = json!({
            "title": "t",
            "format": "image/jpeg",
            "assertions": [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.created",
                                "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty",
                            }
                        ]
                    }
                }
            ]
        });
        let mut builder = Builder::from_shared_context(&context)
            .with_definition(json.to_string())
            .expect("with_definition");

        const TEST_IMAGE: &[u8] = include_bytes!("../tests/fixtures/no_manifest.jpg");
        let format = "image/jpeg";
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), format, &mut source, &mut dest)
            .expect("sign");

        dest.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream(format, &mut dest)
            .expect("reader");
        let m = reader.active_manifest().expect("active manifest");
        let cgi = m
            .claim_generator_info
            .as_ref()
            .expect("claim_generator_info in manifest");
        assert_eq!(cgi[0].name, "from_settings");
        assert_eq!(cgi[0].version.as_deref(), Some("9.9.9"));
    }

    /// A 32-byte soft binding value, supplied the only way JSON can: as an array of byte values.
    fn soft_binding_json() -> serde_json::Value {
        json!({
            "alg": "com.example.watermark.1",
            "blocks": [{ "scope": {}, "value": (0u8..32).collect::<Vec<u8>>() }]
        })
    }

    fn soft_binding_block_value(data: &AssertionData) -> &c2pa_cbor::Value {
        let text = |k: &str| c2pa_cbor::Value::Text(k.to_owned());
        let map = match data {
            AssertionData::Cbor(c2pa_cbor::Value::Map(map)) => Some(map),
            _ => None,
        }
        .expect("CBOR map assertion data");
        let block = match map.get(&text("blocks")) {
            Some(c2pa_cbor::Value::Array(blocks)) => blocks.first(),
            _ => None,
        }
        .expect("a blocks array with one block");
        match block {
            c2pa_cbor::Value::Map(block) => block.get(&text("value")),
            _ => None,
        }
        .expect("block value")
    }

    // #2689: a soft binding block value must be a CBOR bstr, even when supplied as JSON.
    #[test]
    fn test_soft_binding_value_is_bstr_from_definition_json() {
        let def: AssertionDefinition = serde_json::from_value(json!({
            "label": "c2pa.soft-binding",
            "data": soft_binding_json(),
        }))
        .unwrap();
        assert_eq!(
            soft_binding_block_value(&def.data),
            &c2pa_cbor::Value::Bytes((0u8..32).collect())
        );
    }

    #[test]
    fn test_soft_binding_value_is_bstr_from_crjson_b64_text() {
        let payload: Vec<u8> = (0u8..32).collect();
        let def: AssertionDefinition = serde_json::from_value(json!({
            "label": "c2pa.soft-binding",
            "data": {
                "alg": "com.example.watermark.1",
                "blocks": [{
                    "scope": {},
                    "value": crate::crypto::base64::encode_b64_wrapped(&payload)
                }]
            },
        }))
        .unwrap();
        assert_eq!(
            soft_binding_block_value(&def.data),
            &c2pa_cbor::Value::Bytes(payload)
        );
    }

    #[test]
    fn test_soft_binding_value_is_bstr_from_add_assertion_json_value() {
        let mut builder = Builder::default();
        builder
            .add_assertion("c2pa.soft-binding", &soft_binding_json())
            .unwrap();
        builder
            .add_assertion("c2pa.soft-binding__1", &soft_binding_json())
            .unwrap();
        for def in &builder.definition.assertions {
            assert_eq!(
                soft_binding_block_value(&def.data),
                &c2pa_cbor::Value::Bytes((0u8..32).collect()),
                "label {}",
                def.label
            );
        }
    }

    #[test]
    fn test_soft_binding_typed_struct_unchanged() {
        let typed: crate::assertions::SoftBinding =
            serde_json::from_value(soft_binding_json()).unwrap();
        let mut builder = Builder::default();
        builder.add_assertion("c2pa.soft-binding", &typed).unwrap();
        assert_eq!(
            soft_binding_block_value(&builder.definition.assertions[0].data),
            &c2pa_cbor::Value::Bytes((0u8..32).collect())
        );
    }

    #[test]
    fn test_byte_like_arrays_untouched_outside_soft_binding() {
        let mut builder = Builder::default();
        builder
            .add_assertion("org.example.custom", &soft_binding_json())
            .unwrap();
        assert!(matches!(
            soft_binding_block_value(&builder.definition.assertions[0].data),
            c2pa_cbor::Value::Array(_)
        ));
    }

    #[test]
    fn test_soft_binding_non_byte_arrays_untouched() {
        let mut builder = Builder::default();
        builder
            .add_assertion(
                "c2pa.soft-binding",
                &json!({"alg": "com.example.watermark.1", "blocks": [{"scope": {}, "value": [1, 256, -1]}]}),
            )
            .unwrap();
        assert!(matches!(
            soft_binding_block_value(&builder.definition.assertions[0].data),
            c2pa_cbor::Value::Array(_)
        ));
    }

    /// Signs a JPEG with a JSON-supplied soft binding, through a builder archive round trip
    /// (which carries byte strings as crJSON `b64'...'` text), and checks the raw manifest
    /// bytes: the 32-byte value is encoded as a bstr (0x58 0x20).
    #[test]
    fn test_soft_binding_value_is_bstr_in_signed_manifest() {
        let format = "image/jpeg";
        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(
                parent_json().to_string(),
                format,
                &mut Cursor::new(TEST_IMAGE),
            )
            .unwrap();
        builder
            .resources
            .add("thumbnail.jpg", TEST_THUMBNAIL.to_vec())
            .unwrap();
        builder
            .add_assertion("c2pa.soft-binding", &soft_binding_json())
            .unwrap();

        let mut zipped = Cursor::new(Vec::new());
        builder.to_archive(&mut zipped).unwrap();
        zipped.rewind().unwrap();
        let mut builder = Builder::default().with_archive(&mut zipped).unwrap();

        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), format, &mut source, &mut dest)
            .unwrap();

        let out = dest.into_inner();
        let payload: Vec<u8> = (0u8..32).collect();
        let mut bstr = vec![0x65, b'v', b'a', b'l', b'u', b'e', 0x58, 0x20];
        bstr.extend_from_slice(&payload);
        let contains = |needle: &[u8]| out.windows(needle.len()).any(|w| w == needle);
        assert!(contains(&bstr), "soft binding value is not a CBOR bstr");

        // And it still reads back as the typed assertion.
        let reader = Reader::default()
            .with_stream(format, Cursor::new(out))
            .unwrap();
        let sb: crate::assertions::SoftBinding = reader
            .active_manifest()
            .unwrap()
            .find_assertion("c2pa.soft-binding")
            .unwrap();
        assert_eq!(sb.blocks[0].value, payload);
    }

    /// A `cawg.metadata` assertion that `Metadata` can't parse (JSON-LD `@context` as an
    /// array, or no `@context`) is reported as stored, and doesn't stop the manifest
    /// from loading. Each is reported with the content type it was stored with.
    #[test]
    fn test_unparseable_metadata_assertion_still_reads() {
        let cases = [
            (
                serde_json::json!({
                    "@context": ["https://schema.org/", { "dc": "http://purl.org/dc/elements/1.1/" }],
                    "dc:title": "Hills",
                }),
                true,
            ),
            (serde_json::json!({ "dc:title": "Hills" }), true),
            (
                serde_json::json!({
                    "@context": { "dc": "http://purl.org/dc/elements/1.1/" },
                    "dc:title": "Hills",
                }),
                false,
            ),
        ];
        for (metadata, as_json) in cases {
            let mut builder = Builder::default();
            builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
            if as_json {
                builder
                    .add_assertion_json("cawg.metadata", &metadata)
                    .unwrap();
            } else {
                builder.add_assertion("cawg.metadata", &metadata).unwrap();
            }
            let mut source = Cursor::new(TEST_IMAGE_CLEAN);
            let mut dest = Cursor::new(Vec::new());
            let signer = test_signer(SigningAlg::Ps256);
            builder
                .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
                .unwrap();

            dest.set_position(0);
            let reader = Reader::default()
                .with_stream("image/jpeg", &mut dest)
                .unwrap();
            let assertion = reader
                .active_manifest()
                .unwrap()
                .assertions()
                .iter()
                .find(|a| a.label() == "cawg.metadata")
                .unwrap();
            assert_eq!(assertion.value().unwrap(), &metadata);
            let expected_kind = if as_json {
                ManifestAssertionKind::Json
            } else {
                ManifestAssertionKind::Cbor
            };
            assert_eq!(assertion.kind(), &expected_kind);
        }
    }

    /// A metadata assertion other than `c2pa.metadata` that isn't a JSON object is
    /// reported as `assertion.json.invalid`; the manifest still loads.
    #[test]
    fn test_metadata_assertion_not_an_object() {
        // Verifying after signing would reject the asset this test needs to write.
        let context = Context::new()
            .with_settings(r#"{"verify": {"verify_after_sign": false}}"#)
            .unwrap();
        let mut builder = Builder::from_context(context);
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        builder
            .add_assertion_json("cawg.metadata", &serde_json::json!(["not", "a", "map"]))
            .unwrap();
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        dest.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        let failures = reader
            .validation_results()
            .unwrap()
            .active_manifest()
            .unwrap()
            .failure();
        assert!(
            failures.iter().any(|s| s.code() == "assertion.json.invalid"
                && s.url()
                    .is_some_and(|u| u.ends_with("/c2pa.assertions/cawg.metadata"))),
            "{failures:?}"
        );
    }

    #[test]
    fn test_builder_sign() {
        #[derive(Serialize, Deserialize)]
        struct TestAssertion {
            answer: usize,
        }
        let format = "image/jpeg";
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json().to_string(), format, &mut source)
            .unwrap();

        builder
            .resources
            .add("thumbnail.jpg", TEST_THUMBNAIL.to_vec())
            .unwrap();

        builder
            .resources
            .add("prompt.txt", "a random prompt")
            .unwrap();

        builder
            .add_assertion("org.life.meaning", &TestAssertion { answer: 42 })
            .unwrap();

        builder
            .add_assertion_json("org.life.meaning.json", &TestAssertion { answer: 42 })
            .unwrap();

        // write the manifest builder to a zipped stream
        let mut zipped = Cursor::new(Vec::new());
        builder.to_archive(&mut zipped).unwrap();

        // write the zipped stream to a file for debugging
        // #[cfg(not(target_os = "wasi"))] // target directory is outside of sandbox
        // std::fs::write("../target/test.zip", zipped.get_ref()).unwrap();

        // unzip the manifest builder from the zipped stream
        zipped.rewind().unwrap();
        let mut builder = Builder::default().with_archive(&mut zipped).unwrap();

        // sign and write to the output stream
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), format, &mut source, &mut dest)
            .unwrap();

        // read and validate the signed manifest store
        dest.rewind().unwrap();
        let manifest_store = Reader::default()
            .with_stream(format, &mut dest)
            .expect("from_bytes");

        println!("{manifest_store}");
        assert_ne!(manifest_store.validation_state(), ValidationState::Invalid);
        assert!(manifest_store.active_manifest().is_some());
        let manifest = manifest_store.active_manifest().unwrap();
        assert_eq!(manifest.title().unwrap(), "Test_Manifest");
        let test_assertion: TestAssertion = manifest.find_assertion("org.life.meaning").unwrap();
        assert_eq!(test_assertion.answer, 42);
    }

    #[test]
    fn test_builder_incorrect_ingredient_format_errors() {
        let mut source = Cursor::new(TEST_IMAGE);

        let ingredient_json = json!({
            "title": "CA.jpg",
            "format": "image/jpeg",
        })
        .to_string();

        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        // pass incorrect format
        let result = builder.add_ingredient_from_stream(ingredient_json, "image/png", &mut source);
        assert!(result.is_err());
    }

    #[test]
    fn test_builder_incorrect_ingredient_format_ignore_ingredient_errors() {
        let mut source = Cursor::new(TEST_IMAGE);

        let ingredient_json = json!({
            "title": "CA.jpg",
            "format": "image/jpeg",
        })
        .to_string();

        let settings = Settings::default()
            .with_value("builder.ignore_ingredient_errors", true)
            .unwrap();
        let context = Context::default().with_settings(settings).unwrap();

        let mut builder = Builder::from_context(context)
            .with_definition(simple_manifest_json())
            .unwrap();

        // pass incorrect format, but ignore_ingredient_errors should prevent an error
        let result = builder.add_ingredient_from_stream(ingredient_json, "image/png", &mut source);
        assert!(result.is_ok());
    }

    // Ensure multiple `c2pa.placed` actions aren't created.
    // Source: https://github.com/contentauth/c2pa-rs/pull/1458
    // This makes a created Manifest and includes two ingredients.
    // the first is referenced in the JSON and should not get an auto_placed
    // The second is not referenced and should get one.
    #[test]
    fn test_builder_one_placed_action_via_ingredient_id_ref() {
        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder]
                    actions.auto_placed_action.enabled = true
                }
                .to_string(),
            )
            .unwrap();
        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut output = Cursor::new(Vec::new());
        let mut builder = Builder::from_context(context)
            .with_definition(
                json!({
                    "title": "Test Manifest",
                    "format": "image/jpeg",
                    "ingredients": [
                        {
                            "title": "First Ingredient",
                            "format": "image/jpeg",
                            "relationship": "componentOf",
                            "instance_id": "123"
                        },
                        {
                            "title": "Second Ingredient",
                            "format": "image/png",
                            "relationship": "componentOf",
                            "instance_id": "456"
                        }
                    ],
                    "assertions": [
                        {
                            "label": "c2pa.actions",
                            "data": {
                                "actions": [
                                    {
                                        "action": "c2pa.placed",
                                        "parameters": {
                                            "ingredientIds": ["123"]
                                        }
                                    }
                                ]
                            }
                        },
                    ]
                })
                .to_string(),
            )
            .unwrap();

        builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();
        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        assert_eq!(actions.actions.len(), 3);

        let num_placed_actions = actions
            .actions
            .iter()
            .filter(|action| action.action() == c2pa_action::PLACED)
            .count();
        assert_eq!(num_placed_actions, 2);
    }

    // Per the spec's _Validation of References_ section, an action's ingredient reference must
    // carry the hash of the ingredient assertion it names, not only its label.
    #[test]
    fn test_action_ingredient_references_check_hashes() {
        let context = test_context().into_shared();
        let signer = test_signer(SigningAlg::Ps256);
        let format = "image/jpeg";

        // Signs a manifest with one ingredient, labelled "i", and `actions`.
        let sign = |relationship: &str, actions: Vec<Action>| {
            let mut builder = Builder::from_shared_context(&context);
            builder
                .add_ingredient_from_stream(
                    json!({ "title": "ingredient", "relationship": relationship, "label": "i" })
                        .to_string(),
                    format,
                    &mut Cursor::new(TEST_IMAGE_CLEAN),
                )
                .unwrap();
            for action in actions {
                builder.add_action(action).unwrap();
            }
            let mut output = Cursor::new(Vec::new());
            builder.sign(
                signer.as_ref(),
                format,
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut output,
            )
        };
        let by_id = |action: &str| {
            Action::new(action)
                .set_parameter("ingredientIds", vec!["i"])
                .unwrap()
        };
        // Names the ingredient assertion, with a hash that is not its own.
        let wrong_hash = |action: &str| {
            let reference = HashedUri::new(
                "self#jumbf=c2pa.assertions/c2pa.ingredient.v3".to_owned(),
                None,
                &[0; 32],
            );
            Action::new(action)
                .set_parameter("ingredients", vec![reference])
                .unwrap()
        };
        let created =
            || Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::DigitalCapture);
        let hash_mismatch = |result: Result<Vec<u8>>| match result {
            Err(Error::InvalidManifest(results)) => results
                .active_manifest()
                .unwrap()
                .failure()
                .iter()
                .any(|s| {
                    s.code() == crate::validation_status::ASSERTION_ACTION_INGREDIENT_MISMATCH
                        && s.explanation().is_some_and(|e| e.contains("hash mismatch"))
                }),
            _ => false,
        };

        sign("parentOf", vec![by_id(c2pa_action::OPENED)]).expect("opened");
        assert!(
            hash_mismatch(sign("parentOf", vec![wrong_hash(c2pa_action::OPENED)])),
            "opened"
        );

        sign("componentOf", vec![created(), by_id(c2pa_action::PLACED)]).expect("placed");
        assert!(
            hash_mismatch(sign(
                "componentOf",
                vec![created(), wrong_hash(c2pa_action::PLACED)]
            )),
            "placed"
        );

        sign(
            "parentOf",
            vec![by_id(c2pa_action::OPENED), by_id(c2pa_action::TRANSCODED)],
        )
        .expect("transcoded");
        assert!(
            hash_mismatch(sign(
                "parentOf",
                vec![
                    by_id(c2pa_action::OPENED),
                    wrong_hash(c2pa_action::TRANSCODED)
                ]
            )),
            "transcoded"
        );
    }

    #[test]
    fn test_created_bucket_takes_inception_regardless_of_declaration_order() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let mut builder = Builder::from_context(test_context())
            .with_definition(
                json!({
                    "assertions": [
                        {
                            "label": "c2pa.actions.v2",
                            "data": { "actions": [ { "action": "c2pa.cropped" } ] }
                        },
                        {
                            "label": "c2pa.actions.v2",
                            "created": true,
                            "data": { "actions": [
                                {
                                    "action": "c2pa.created",
                                    "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                                },
                                { "action": "c2pa.color_adjustments" }
                            ]}
                        }
                    ]
                })
                .to_string(),
            )
            .unwrap();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        let claim = builder.to_claim().unwrap();

        // The created-list assertion is correctly identified as the inception target
        // regardless of declaration order.
        let created_assertions = claim.created_action_assertions();
        assert_eq!(created_assertions.len(), 1);
        let created_actions = Actions::from_assertion(created_assertions[0].assertion()).unwrap();
        assert_eq!(
            created_actions.actions().first().unwrap().action(),
            c2pa_action::CREATED
        );

        // The gathered assertion is untouched.
        let gathered_assertions = claim.gathered_action_assertions();
        assert_eq!(gathered_assertions.len(), 1);
        let gathered_actions = Actions::from_assertion(gathered_assertions[0].assertion()).unwrap();
        assert_eq!(
            gathered_actions.actions().first().unwrap().action(),
            c2pa_action::CROPPED
        );
    }

    #[test]
    fn test_declared_gathered_actions_get_separate_synthesized_created_assertion() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let mut builder = Builder::from_context(test_context());
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut Cursor::new(TEST_IMAGE))
            .unwrap();
        builder
            .add_action(Action::new(c2pa_action::CROPPED))
            .unwrap();
        builder.set_intent(BuilderIntent::Edit);

        let claim = builder.to_claim().unwrap();

        // No declared Actions assertion is marked `created: true`, so a fresh, separate
        // created assertion is synthesized to carry the inception action.
        let created_assertions = claim.created_action_assertions();
        assert_eq!(created_assertions.len(), 1);
        let created_actions = Actions::from_assertion(created_assertions[0].assertion()).unwrap();
        assert_eq!(created_actions.actions().len(), 1);
        assert_eq!(created_actions.actions()[0].action(), c2pa_action::OPENED);

        // The original gathered assertion (from `add_action`) is untouched.
        let gathered_assertions = claim.gathered_action_assertions();
        assert_eq!(gathered_assertions.len(), 1);
        let gathered_actions = Actions::from_assertion(gathered_assertions[0].assertion()).unwrap();
        assert_eq!(gathered_actions.actions().len(), 1);
        assert_eq!(gathered_actions.actions()[0].action(), c2pa_action::CROPPED);
    }

    #[test]
    fn test_unsupported_claim_version_is_rejected() {
        let signer = test_signer(SigningAlg::Ps256);

        for claim_version in [1, 3] {
            let mut builder = Builder::from_context(test_context())
                .with_definition(json!({ "claim_version": claim_version }).to_string())
                .unwrap();
            let mut source = Cursor::new(TEST_IMAGE);
            let mut dest = Cursor::new(Vec::new());

            let err = builder
                .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
                .unwrap_err();
            assert!(
                matches!(&err, Error::BadParam(msg) if msg.contains("claim_version")),
                "unexpected error: {err:?}"
            );
            assert!(dest.get_ref().is_empty());
            assert!(builder.to_archive(&mut Cursor::new(Vec::new())).is_err());
        }

        for claim_version in [None, Some(2)] {
            let mut builder = Builder::from_context(test_context());
            builder.definition.claim_version = claim_version;
            let mut source = Cursor::new(TEST_IMAGE);
            let mut dest = Cursor::new(Vec::new());
            builder
                .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
                .unwrap();
        }
    }

    #[test]
    fn test_auto_inception_not_duplicated_across_actions_assertions() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let mut builder = Builder::from_context(test_context())
            .with_definition(
                json!({
                    "assertions": [
                        {
                            "label": "c2pa.actions.v2",
                            "created": true,
                            "data": { "actions": [ { "action": "c2pa.color_adjustments" } ] }
                        },
                        {
                            "label": "c2pa.actions.v2",
                            "data": { "actions": [ { "action": "c2pa.cropped" } ] }
                        }
                    ]
                })
                .to_string(),
            )
            .unwrap();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        let claim = builder.to_claim().unwrap();

        let action_assertions = claim.action_assertions();
        assert_eq!(action_assertions.len(), 2);

        let all_actions: Vec<Actions> = action_assertions
            .iter()
            .map(|aa| Actions::from_assertion(aa.assertion()).unwrap())
            .collect();

        let inception_count = all_actions
            .iter()
            .flat_map(|actions| actions.actions().iter())
            .filter(|action| matches!(action.action(), c2pa_action::CREATED | c2pa_action::OPENED))
            .count();
        assert_eq!(
            inception_count, 1,
            "expected exactly one inception action across all actions assertions"
        );

        // The inception belongs at the front of the first actions assertion.
        assert_eq!(
            all_actions[0].actions().first().unwrap().action(),
            c2pa_action::CREATED
        );
    }

    #[test]
    fn test_auto_inception_only_added_to_created_actions_assertion() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let mut builder = Builder::from_context(test_context())
            .with_definition(
                json!({
                    "assertions": [
                        {
                            "label": "c2pa.actions.v2",
                            "created": true,
                            "data": { "actions": [ { "action": "c2pa.color_adjustments" } ] }
                        },
                        {
                            "label": "c2pa.actions.v2",
                            "data": { "actions": [ { "action": "c2pa.cropped" } ] }
                        }
                    ]
                })
                .to_string(),
            )
            .unwrap();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        let claim = builder.to_claim().unwrap();

        let action_assertions = claim.action_assertions();
        assert_eq!(action_assertions.len(), 2);

        let all_actions: Vec<Actions> = action_assertions
            .iter()
            .map(|aa| Actions::from_assertion(aa.assertion()).unwrap())
            .collect();

        // Exactly one inception across the entire manifest.
        let inception_count = all_actions
            .iter()
            .flat_map(|actions| actions.actions().iter())
            .filter(|action| {
                action.action() == c2pa_action::CREATED || action.action() == c2pa_action::OPENED
            })
            .count();
        assert_eq!(
            inception_count, 1,
            "expected exactly one inception action across all actions assertions"
        );

        // It lives at index 0 of the created-list assertion.
        let created_assertions = claim.created_action_assertions();
        assert_eq!(created_assertions.len(), 1);
        let created_actions = Actions::from_assertion(created_assertions[0].assertion()).unwrap();
        assert_eq!(
            created_actions.actions().first().unwrap().action(),
            c2pa_action::CREATED
        );

        // The gathered-list assertion is untouched.
        let gathered_assertions = claim.gathered_action_assertions();
        assert_eq!(gathered_assertions.len(), 1);
        let gathered_actions = Actions::from_assertion(gathered_assertions[0].assertion()).unwrap();
        assert_eq!(
            gathered_actions
                .actions()
                .iter()
                .map(|a| a.action())
                .collect::<Vec<_>>(),
            vec!["c2pa.cropped"]
        );
    }

    /// A manifest with two actions assertions and an intent must sign and validate.
    #[test]
    fn test_auto_inception_multiple_actions_assertions_signs_and_validates() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let context = test_context().with_signer(test_signer(SigningAlg::Ps256));

        let mut builder = Builder::from_context(context)
            .with_definition(
                json!({
                    "assertions": [
                        {
                            "label": "c2pa.actions.v2",
                            "created": true,
                            "data": { "actions": [ { "action": "c2pa.color_adjustments" } ] }
                        },
                        {
                            "label": "c2pa.actions.v2",
                            "data": { "actions": [ { "action": "c2pa.cropped" } ] }
                        }
                    ]
                })
                .to_string(),
            )
            .unwrap();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        // The test signer is in the trust anchors, so this validates as Trusted.
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion("c2pa.actions.v2")
            .unwrap();
        assert_eq!(
            actions.actions().first().unwrap().action(),
            c2pa_action::CREATED
        );
    }

    #[test]
    fn test_builder_settings_auto_created() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut output = Cursor::new(Vec::new());
        Builder::from_context(context)
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        let action = actions.actions().first().unwrap();
        assert_eq!(action.action(), c2pa_action::CREATED);
    }

    #[test]
    fn test_builder_settings_auto_opened() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_opened_action]
                    enabled = true
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut builder = Builder::from_context(context);
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut Cursor::new(TEST_IMAGE))
            .unwrap();

        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        let action = actions.actions().first().unwrap();
        assert_eq!(action.action(), c2pa_action::OPENED);

        // `auto_all_actions_included` was not enabled, so nothing forces this field.
        assert_eq!(actions.all_actions_included, None);

        let ingredient_uris = action
            .parameters
            .as_ref()
            .unwrap()
            .ingredients
            .as_ref()
            .unwrap();

        // TODO: need API to get uri from ingredient
        // let target_uri = reader
        //     .active_manifest()
        //     .unwrap()
        //     .ingredients()
        //     .first()
        //     .unwrap()
        //     .uri()
        //     .unwrap();
        // let stored_uri = ingredient_uris.first().unwrap().url();
        // assert_eq!(target_uri, &stored_uri);

        let reader_json = reader.json();
        assert!(reader_json.contains(&ingredient_uris.first().unwrap().url()));
    }

    #[test]
    fn test_builder_settings_auto_placed() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())

                    [builder.actions.auto_placed_action]
                    enabled = true
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut builder = Builder::from_context(context);
        builder
            .add_ingredient_from_stream(
                json!({
                    "title": "ComponentOf Test 1",
                    "relationship": "componentOf",
                    "label": "INGREDIENT_1",
                })
                .to_string(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
            )
            .unwrap();
        builder
            .add_ingredient_from_stream(
                json!({
                    "title": "ComponentOf Test 2",
                    "relationship": "componentOf",
                    "label": "INGREDIENT_2",
                })
                .to_string(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
            )
            .unwrap();

        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        let action1 = actions.actions().get(1).unwrap();
        assert_eq!(action1.action(), c2pa_action::PLACED);

        let action2 = actions.actions().get(2).unwrap();
        assert_eq!(action2.action(), c2pa_action::PLACED);

        let reader_json = reader.json();

        for action in [action1, action2] {
            let ingredient_uris = action
                .parameters
                .as_ref()
                .unwrap()
                .ingredients
                .as_ref()
                .unwrap();

            // TODO: need API to get uri from ingredient
            // let target_uri = reader
            //     .active_manifest()
            //     .unwrap()
            //     .ingredients()
            //     .get(i)
            //     .unwrap()
            //     .uri()
            //     .unwrap();
            // let stored_uri = ingredient_uris.first().unwrap().url();
            // assert_eq!(target_uri, &stored_uri);

            assert!(reader_json.contains(&ingredient_uris.first().unwrap().url()));
        }
    }

    #[test]
    fn test_builder_settings_all_actions_included() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions]
                    all_actions_included = true

                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut output = Cursor::new(Vec::new());
        Builder::from_context(context)
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        assert_eq!(actions.all_actions_included, Some(true));
    }

    // With `auto_all_actions_included` enabled, opening an ingredient and re-saving with no
    // other changes is the case the spec requires `allActionsIncluded` to be set to `true` for.
    #[test]
    fn test_builder_settings_auto_all_actions_included() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions]
                    auto_all_actions_included = true

                    [builder.actions.auto_opened_action]
                    enabled = true
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut builder = Builder::from_context(context);
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut Cursor::new(TEST_IMAGE))
            .unwrap();

        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        assert_eq!(actions.actions().len(), 1);
        assert_eq!(actions.actions()[0].action(), c2pa_action::OPENED);
        assert_eq!(actions.all_actions_included, Some(true));

        // The spec requires the inception actions assertion to live in the claim's
        // `created_assertions` array; confirm the forced value landed on that assertion.
        let claim = builder.to_claim().unwrap();
        let created_assertions = claim.created_action_assertions();
        assert_eq!(created_assertions.len(), 1);
        let created_actions = Actions::from_assertion(created_assertions[0].assertion()).unwrap();
        assert_eq!(created_actions.all_actions_included, Some(true));
    }

    // The C2PA spec requires `allActionsIncluded` to be forced to `true` only when the sole
    // recorded action is `c2pa.opened`; an ingredient opened for editing with additional actions
    // recorded is not "opened and immediately re-saved without making any other changes", so no
    // value should be forced even with `auto_all_actions_included` enabled.
    #[test]
    fn test_all_actions_included_not_forced_when_other_actions_present() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions]
                    auto_all_actions_included = true

                    [builder.actions.auto_opened_action]
                    enabled = true
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut builder = Builder::from_context(context);
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut Cursor::new(TEST_IMAGE))
            .unwrap();
        builder.add_action(Action::new("c2pa.cropped")).unwrap();

        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();
        let manifest = reader.active_manifest().unwrap();

        // The auto-inserted inception action lands in its own created assertion, separate from
        // the `c2pa.cropped` assertion declared via `add_action()` (which wasn't eligible to be
        // the inception target). Across the two, the manifest records more than a bare
        // `c2pa.opened`, so `allActionsIncluded` must not be forced on either one.
        let actions_assertions: Vec<Actions> = manifest
            .assertions()
            .iter()
            .filter(|a| a.label().starts_with(Actions::LABEL))
            .map(|a| a.to_assertion().unwrap())
            .collect();
        assert_eq!(actions_assertions.len(), 2);

        let total_actions: usize = actions_assertions.iter().map(|a| a.actions().len()).sum();
        assert_eq!(total_actions, 2);
        assert!(actions_assertions
            .iter()
            .all(|a| a.all_actions_included.is_none()));
    }

    // A value the caller explicitly authored into the actions assertion data is a statement
    // about that specific manifest, not a mere fallback default, so it must not be overridden
    // even when `auto_all_actions_included` is enabled and the sole recorded action is
    // `c2pa.opened`.
    #[test]
    fn test_all_actions_included_explicit_false_not_overridden() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions]
                    auto_all_actions_included = true
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let definition = json!({
            "claim_generator_info": [
                {
                    "name": "c2pa_test",
                    "version": "1.0.0"
                }
            ],
            "title": "Test_Manifest",
            "assertions": [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "allActionsIncluded": false,
                        "actions": [
                            {
                                "action": "c2pa.opened",
                                "parameters": {
                                    "ingredientIds": ["CA.jpg"]
                                },
                            }
                        ]
                    }
                }
            ]
        })
        .to_string();

        let mut builder = Builder::from_context(context)
            .with_definition(definition)
            .unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut Cursor::new(TEST_IMAGE))
            .unwrap();

        let mut output = Cursor::new(Vec::new());
        builder
            .sign(
                &test_signer(SigningAlg::Ps256),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
                &mut output,
            )
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        assert_eq!(actions.actions().len(), 1);
        assert_eq!(actions.all_actions_included, Some(false));
    }

    #[test]
    fn test_builder_settings_action_templates() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())

                    [[builder.actions.templates]]
                    action = (c2pa_action::EDITED)
                    source_type = (DigitalSourceType::Empty.to_string())

                    [[builder.actions.templates]]
                    action = ("c2pa.color_adjustments")
                    source_type = (DigitalSourceType::TrainedAlgorithmicData.to_string())
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut output = Cursor::new(Vec::new());
        Builder::from_context(context)
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion("c2pa.actions.v2")
            .unwrap();

        let templates = actions.templates.unwrap();
        assert!(templates.len() == 2);

        for template in templates {
            match template.action.as_str() {
                c2pa_action::EDITED => {
                    assert_eq!(template.source_type, Some(DigitalSourceType::Empty));
                }
                "c2pa.color_adjustments" => {
                    assert_eq!(
                        template.source_type,
                        Some(DigitalSourceType::TrainedAlgorithmicData)
                    );
                }
                _ => {}
            }
        }
    }

    #[test]
    fn test_builder_settings_actions() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())

                    [[builder.actions.actions]]
                    action = (c2pa_action::EDITED)
                    source_type = (DigitalSourceType::Empty.to_string())

                    [[builder.actions.actions]]
                    action = ("c2pa.color_adjustments")
                    source_type = (DigitalSourceType::TrainedAlgorithmicData.to_string())
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let mut output = Cursor::new(Vec::new());
        Builder::from_context(context)
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();

        let actions: Actions = reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap();

        assert!(actions.actions.len() > 2);

        for action in actions.actions {
            match action.action() {
                c2pa_action::EDITED => {
                    assert_eq!(action.source_type(), Some(&DigitalSourceType::Empty));
                }
                "c2pa.color_adjustments" => {
                    assert_eq!(
                        action.source_type(),
                        Some(&DigitalSourceType::TrainedAlgorithmicData)
                    );
                }
                _ => {}
            }
        }
    }

    fn sign_and_read_actions(builder: &mut Builder) -> Actions {
        let mut output = Cursor::new(Vec::new());
        builder
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut output)
            .unwrap();

        output.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap();
        assert_ne!(
            reader.validation_state(),
            ValidationState::Invalid,
            "{:?}",
            reader.validation_status()
        );

        reader
            .active_manifest()
            .unwrap()
            .find_assertion(Actions::LABEL)
            .unwrap()
    }

    fn assert_resolved_icon(icon: Option<&UriOrResource>) {
        // The reader may present a resolved icon as a resource ref to the embedded assertion.
        let url = match icon.expect("icon missing") {
            UriOrResource::HashedUri(uri) => uri.url(),
            UriOrResource::ResourceRef(resource) => resource.identifier.clone(),
        };
        assert!(
            url.contains(labels::ICON),
            "icon must reference an embedded icon assertion: {icon:?}"
        );
    }

    #[test]
    fn test_builder_resolves_top_level_software_agent_icons() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let definition = json!({
            "assertions": [{
                "label": "c2pa.actions",
                "data": {
                    "actions": [{
                        "action": "c2pa.created",
                        "digitalSourceType": DigitalSourceType::Empty.to_string(),
                        "softwareAgentIndex": 0
                    }],
                    "softwareAgents": [{
                        "name": "TestApp",
                        "icon": {"format": "image/png", "identifier": "icon.png"}
                    }]
                }
            }]
        })
        .to_string();

        let context = Context::new().with_signer(test_signer(SigningAlg::Ps256));
        let mut builder = Builder::from_context(context)
            .with_definition(definition.as_str())
            .unwrap();
        builder
            .add_resource("icon.png", Cursor::new(b"png data"))
            .unwrap();

        let actions = sign_and_read_actions(&mut builder);

        let agents = actions.software_agents().as_ref().unwrap();
        assert_eq!(agents.len(), 1);
        assert_resolved_icon(agents[0].icon.as_ref());
    }

    #[test]
    fn test_builder_resolves_settings_action_icons() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [builder.actions.auto_created_action]
                    enabled = true
                    source_type = (DigitalSourceType::Empty.to_string())

                    [[builder.actions.templates]]
                    action = (c2pa_action::EDITED)
                    icon = { format = "image/png", identifier = "icon.png" }
                    software_agent = { name = "TemplateApp", icon = { format = "image/png", identifier = "icon.png" } }

                    [[builder.actions.actions]]
                    action = (c2pa_action::EDITED)
                    software_agent = { name = "ActionApp", icon = { format = "image/png", identifier = "icon.png" } }
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));
        let mut builder = Builder::from_context(context);
        builder
            .add_resource("icon.png", Cursor::new(b"png data"))
            .unwrap();

        let actions = sign_and_read_actions(&mut builder);

        let templates = actions.templates().as_ref().unwrap();
        assert_eq!(templates.len(), 1);
        assert_resolved_icon(templates[0].icon.as_ref());
        assert_resolved_icon(templates[0].software_agent.as_ref().unwrap().icon.as_ref());

        let edited = actions
            .actions()
            .iter()
            .find(|action| action.action() == c2pa_action::EDITED)
            .unwrap();
        let info = match edited.software_agent() {
            Some(SoftwareAgent::ClaimGeneratorInfo(info)) => Some(info),
            _ => None,
        }
        .expect("expected claim generator info software agent");
        assert_resolved_icon(info.icon.as_ref());
    }

    // Per Gavin's review feedback on #2503: settings-defined actions with no inception step
    // (`c2pa.created`/`c2pa.opened`) must not be forced into `created_assertions` -- only an
    // actions assertion that actually carries the inception step has that spec requirement.
    #[test]
    fn test_builder_settings_actions_without_inception_stay_gathered() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let settings = Settings::new()
            .with_toml(
                &toml::toml! {
                    [[builder.actions.actions]]
                    action = (c2pa_action::EDITED)
                    source_type = (DigitalSourceType::Empty.to_string())
                }
                .to_string(),
            )
            .unwrap();

        let context = Context::new()
            .with_settings(settings)
            .unwrap()
            .with_signer(test_signer(SigningAlg::Ps256));

        let claim = Builder::from_context(context).to_claim().unwrap();

        assert_eq!(claim.created_action_assertions().len(), 0);

        let gathered_assertions = claim.gathered_action_assertions();
        assert_eq!(gathered_assertions.len(), 1);
        let actions = Actions::from_assertion(gathered_assertions[0].assertion()).unwrap();
        assert_eq!(actions.actions().len(), 1);
        assert_eq!(actions.actions()[0].action(), c2pa_action::EDITED);
    }

    #[test]
    #[cfg(feature = "file_io")]
    fn test_builder_sign_file() {
        use crate::utils::io_utils::tempdirectory;
        setup_logger();

        let source = "tests/fixtures/CA.jpg";
        let dir = tempdirectory().unwrap();
        let dest = dir.path().join("test_file.jpg");
        let mut parent = std::fs::File::open(source).unwrap();

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut parent)
            .unwrap();

        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();

        // sign and write to the output stream
        let signer = test_signer(SigningAlg::Ps256);
        builder.sign_file(signer.as_ref(), source, &dest).unwrap();

        // read and validate the signed manifest store
        let manifest_store = Reader::default().with_file(&dest).expect("from_bytes");

        println!("{manifest_store}");
        assert_eq!(manifest_store.validation_state(), ValidationState::Trusted);
        assert_eq!(manifest_store.validation_status(), None);
        assert_eq!(
            manifest_store.active_manifest().unwrap().title().unwrap(),
            "Test_Manifest"
        );
    }

    #[test]
    #[cfg(feature = "unstable_structured_text")]
    fn test_builder_sign_structured_text() {
        let cases: &[(&str, &[u8])] = &[
            ("text/markdown", b"# Title\n\nStructured-text body.\n"),
            ("application/yaml", b"title: Example\nvalue: 1\n"),
            ("application/toml", b"title = \"Example\"\n"),
        ];

        for (format, content) in cases {
            let mut source = Cursor::new(content.to_vec());
            let mut dest = Cursor::new(Vec::new());

            let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
            builder
                .add_ingredient_from_stream(parent_json(), format, &mut source)
                .unwrap();
            builder
                .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
                .unwrap();

            let signer = test_signer(SigningAlg::Ps256);
            builder
                .sign(signer.as_ref(), format, &mut source, &mut dest)
                .unwrap();

            dest.rewind().unwrap();
            let manifest_store = Reader::default().with_stream(format, &mut dest).unwrap();
            assert_eq!(
                manifest_store.validation_state(),
                ValidationState::Trusted,
                "signed {format} did not validate as Trusted"
            );
            assert_eq!(
                manifest_store.active_manifest().unwrap().title().unwrap(),
                "Test_Manifest"
            );
        }
    }

    #[test]
    #[cfg(feature = "unstable_structured_text")]
    fn test_tampered_structured_text_fails_validation() {
        let mut source = Cursor::new(b"# Doc\n\nOriginal TAMPER_ME body.\n".to_vec());
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "text/markdown", &mut source)
            .unwrap();
        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "text/markdown", &mut source, &mut dest)
            .unwrap();

        // Same-length replacement keeps byte offsets (and the manifest block)
        // stable, so only the visible content changes.
        let signed = String::from_utf8(dest.into_inner()).unwrap();
        let tampered = signed.replace("TAMPER_ME", "tampered!");
        assert_ne!(tampered, signed, "replacement must change the bytes");

        let mut tampered_stream = Cursor::new(tampered.into_bytes());
        let manifest_store = Reader::default()
            .with_stream("text/markdown", &mut tampered_stream)
            .unwrap();
        assert_ne!(
            manifest_store.validation_state(),
            ValidationState::Trusted,
            "tampered structured text must not validate as Trusted"
        );
    }

    #[test]
    #[cfg(feature = "unstable_plain_text")]
    fn test_builder_sign_plain_text() {
        let mut source = Cursor::new(b"Plain text provenance, end to end.\n".to_vec());
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "text/plain", &mut source)
            .unwrap();
        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "text/plain", &mut source, &mut dest)
            .unwrap();

        dest.rewind().unwrap();
        let manifest_store = Reader::default()
            .with_stream("text/plain", &mut dest)
            .unwrap();
        assert_eq!(
            manifest_store.validation_state(),
            ValidationState::Trusted,
            "signed text/plain did not validate as Trusted"
        );
        assert_eq!(
            manifest_store.active_manifest().unwrap().title().unwrap(),
            "Test_Manifest"
        );
    }

    #[test]
    #[cfg(feature = "unstable_plain_text")]
    fn test_tampered_plain_text_fails_validation() {
        let mut source = Cursor::new(b"Original TAMPER_ME body.\n".to_vec());
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "text/plain", &mut source)
            .unwrap();
        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "text/plain", &mut source, &mut dest)
            .unwrap();

        // Same-length replacement keeps the wrapper's byte offset stable, so only the
        // visible content changes.
        let signed = String::from_utf8(dest.into_inner()).unwrap();
        let tampered = signed.replace("TAMPER_ME", "tampered!");
        assert_ne!(tampered, signed, "replacement must change the bytes");

        let mut tampered_stream = Cursor::new(tampered.into_bytes());
        let manifest_store = Reader::default()
            .with_stream("text/plain", &mut tampered_stream)
            .unwrap();
        assert_ne!(
            manifest_store.validation_state(),
            ValidationState::Trusted,
            "tampered plain text must not validate as Trusted"
        );
    }

    /// The reason `PlainTextIO::write_cai` normalizes to NFC before embedding: content
    /// that arrives decomposed (NFD) must still sign and validate as `Trusted`, proving
    /// the generic raw-byte hash engine agrees with the A.8-mandated NFC hash end to end
    /// (asset_handlers::plain_text_io has the unit-level version of this argument).
    #[test]
    #[cfg(feature = "unstable_plain_text")]
    fn test_builder_sign_plain_text_nfd_input_validates_trusted() {
        // "café" written NFD: 'e' + U+0301 combining acute accent, instead of precomposed é.
        let nfd_source = "cafe\u{0301} notes, decomposed on disk.\n";
        let mut source = Cursor::new(nfd_source.as_bytes().to_vec());
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), "text/plain", &mut source)
            .unwrap();
        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "text/plain", &mut source, &mut dest)
            .unwrap();

        dest.rewind().unwrap();
        let manifest_store = Reader::default()
            .with_stream("text/plain", &mut dest)
            .unwrap();
        assert_eq!(
            manifest_store.validation_state(),
            ValidationState::Trusted,
            "NFD-decomposed input must still validate as Trusted"
        );
    }

    #[test]
    #[cfg(feature = "file_io")]
    fn test_builder_sign_assets() {
        const TESTFILES: &[&str] = &[
            "IMG_0003.jpg",
            "sample1.png",
            "sample1.webp",
            "TUSCANY.TIF",
            "sample1.svg",
            "sample1.wav",
            "test.avi",
            "sample1.mp3",
            "sample1.avif",
            "sample1.heic",
            "sample1.heif",
            "sample1.m4a",
            "video1_no_manifest.mp4",
            //"cloud_manifest.c2pa", // we need a new test for this since it will always fail
        ];
        for file_name in TESTFILES {
            let extension = file_name.split('.').next_back().unwrap();
            let format = extension;

            let path = format!("tests/fixtures/{file_name}");
            println!("path: {path}");
            let mut source = std::fs::File::open(path).unwrap();
            let mut dest = Cursor::new(Vec::new());

            let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
            builder
                .add_ingredient_from_stream(parent_json(), format, &mut source)
                .unwrap();

            builder
                .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
                .unwrap();

            // sign and write to the output stream
            let signer = test_signer(SigningAlg::Ps256);
            builder
                .sign(signer.as_ref(), format, &mut source, &mut dest)
                .unwrap();

            // read and validate the signed manifest store
            dest.rewind().unwrap();
            let manifest_store = Reader::default()
                .with_stream(format, &mut dest)
                .expect("from_bytes");

            //println!("{}", manifest_store);
            if format != "c2pa" {
                // c2pa files will not validate since they have no associated asset
                assert_eq!(manifest_store.validation_state(), ValidationState::Trusted);
            }
            assert_eq!(
                manifest_store.active_manifest().unwrap().title().unwrap(),
                "Test_Manifest"
            );

            // enable to write the signed manifests to a file for debugging
            // let dest_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            //     .join("../target")
            //     .join("signed")
            //     .join(file_name);

            // std::fs::create_dir_all(dest_path.parent().unwrap()).unwrap();
            // std::fs::write(&dest_path, dest.get_ref()).unwrap();
        }
    }

    #[test]
    #[cfg(feature = "file_io")]
    fn test_builder_remote_url() {
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();
        builder.remote_url = Some("http://my_remote_url".to_string());
        builder.no_embed = true;

        // sign the Builder and write it to the output stream
        let signer = test_signer(SigningAlg::Ps256);
        let manifest_data = builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // check to make sure we have a remote url and no manifest data
        dest.set_position(0);
        let _err = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .expect_err("from_bytes");

        // now validate the manifest against the written asset
        dest.set_position(0);
        let reader = Reader::default()
            .with_manifest_data_and_stream(&manifest_data, "image/jpeg", &mut dest)
            .expect("from_bytes");

        println!("{}", reader.json());
        assert_eq!(reader.validation_status(), None);
    }

    #[test]
    fn test_placeholder_auto_adds_data_hash() -> Result<()> {
        // Create a builder without any hash assertions
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        // Verify no DataHash exists initially
        assert!(builder.find_assertion::<DataHash>(DataHash::LABEL).is_err());

        // Call placeholder which should automatically add DataHash for non-BMFF format
        let placeholder = builder.placeholder("image/jpeg")?;

        // Verify DataHash was added
        let data_hash: DataHash = builder.find_assertion(DataHash::LABEL)?;
        assert_eq!(data_hash.name, Some("jumbf manifest".to_string()));
        assert_eq!(data_hash.alg, Some("sha256".to_string()));

        // Verify placeholder is valid JUMBF
        assert!(!placeholder.is_empty());

        Ok(())
    }

    #[test]
    fn test_placeholder_auto_adds_bmff_hash() -> Result<()> {
        // Create a builder without any hash assertions
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        // Verify no BmffHash exists initially
        assert!(builder.find_assertion::<BmffHash>(BmffHash::LABEL).is_err());

        // Call placeholder with BMFF format
        let placeholder = builder.placeholder("video/mp4").unwrap();

        // Verify BmffHash was added
        let bmff_hash: BmffHash = builder.find_assertion::<BmffHash>(BmffHash::LABEL).unwrap();
        assert_eq!(bmff_hash.alg(), Some(&"sha256".to_string()));

        // Verify placeholder is valid JUMBF
        assert!(!placeholder.is_empty());

        Ok(())
    }

    #[test]
    fn test_placeholder_respects_existing_hash() -> Result<()> {
        // Create a builder with a custom DataHash
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();
        let mut custom_dh = DataHash::new("my_custom_hash", "sha512");
        custom_dh.add_exclusion(HashRange::new(100, 200));
        builder.add_assertion(DataHash::LABEL, &custom_dh)?;

        // Call placeholder
        let _placeholder = builder.placeholder("image/jpeg")?;

        // Verify the custom DataHash is preserved (not replaced)
        let data_hash: DataHash = builder.find_assertion(DataHash::LABEL)?;
        assert_eq!(data_hash.name, Some("my_custom_hash".to_string()));
        assert_eq!(data_hash.alg, Some("sha512".to_string()));
        assert_eq!(data_hash.exclusions.as_ref().unwrap().len(), 1);

        Ok(())
    }

    #[test]
    fn test_placeholder_rejects_multiple_hashes() -> Result<()> {
        // Create a builder with both DataHash and BmffHash
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        let dh = DataHash::new("data_hash", "sha256");
        builder.add_assertion(DataHash::LABEL, &dh)?;

        let bh = BmffHash::new("bmff_hash", "sha256", None);
        builder.add_assertion(BmffHash::LABEL, &bh)?;

        // Calling placeholder should fail with BadParam error
        let result = builder.placeholder("image/jpeg");

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("multiple hash binding assertions"));
        Ok(())
    }

    #[test]
    fn test_placeholder_with_box_hash() -> Result<()> {
        // Create a builder with BoxHash
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        let mut reader = Cursor::new("");
        let c2pa_io = jumbf_io::get_assetio_handler("application/c2pa").unwrap();
        let box_mapper = c2pa_io.asset_box_hash_ref().unwrap();
        let boxes = box_mapper.get_box_map(&mut reader).unwrap();
        let bh = BoxHash::from_box_map(boxes);

        builder.add_assertion(labels::BOX_HASH, &bh)?;

        // Call placeholder - should not add another hash assertion
        let placeholder = builder.placeholder("application/c2pa")?;

        // Verify only BoxHash exists (no DataHash was added)
        assert!(builder.find_assertion::<DataHash>(DataHash::LABEL).is_err());
        assert!(builder.find_assertion::<BmffHash>(BmffHash::LABEL).is_err());
        assert!(builder.find_assertion::<BoxHash>(BoxHash::LABEL).is_ok());

        // Verify placeholder is valid
        assert!(!placeholder.is_empty());

        Ok(())
    }

    /// Tests the `prefer_box_hash` setting end-to-end including a full
    /// embed + verify round-trip on a clean JPEG:
    ///
    /// - `needs_placeholder` returns `false` for BoxHash-capable formats (JPEG)
    ///   and `true` for BMFF formats regardless of the setting.
    /// - `placeholder()` does **not** auto-create a `DataHash` when
    ///   `prefer_box_hash = true` and the format supports `BoxHash`.
    /// - `update_hash_from_stream` auto-creates a `BoxHash` assertion with real
    ///   hashes when no hard binding is present.
    /// - `sign_embeddable` Mode 2 (no prior placeholder) succeeds and returns
    ///   JPEG-composed manifest bytes.
    /// - Splicing those bytes into the clean JPEG and validating with `Reader`
    ///   yields a trusted result (BoxHash verification re-derives positions from
    ///   the current file, so segment content hashes remain valid after embedding).
    #[test]
    fn test_prefer_box_hash_workflow() -> Result<()> {
        // Helper to build a fresh context with prefer_box_hash enabled.
        let pbh_context = || {
            Context::new().with_settings(
                serde_json::json!({"builder": {"prefer_box_hash": true}}).to_string(),
            )
        };

        let mut builder = Builder::from_context(pbh_context()?)
            .with_definition(simple_manifest_json().as_str())?;

        // needs_placeholder returns false for JPEG (BoxHash-capable) …
        assert!(
            !builder.needs_placeholder("image/jpeg"),
            "JPEG with prefer_box_hash=true should not need a placeholder"
        );
        // … and true for BMFF regardless of the setting.
        assert!(
            builder.needs_placeholder("video/mp4"),
            "BMFF always requires a placeholder"
        );

        // update_hash_from_stream auto-creates BoxHash from the format handler.
        // (Mode 2: no prior placeholder() call, so placeholder_jumbf_len is None.)
        let mut stream = Cursor::new(TEST_IMAGE_CLEAN);
        builder.update_hash_from_stream("image/jpeg", &mut stream)?;

        let box_hash: BoxHash = builder.find_assertion(BoxHash::LABEL)?;
        assert!(
            !box_hash.boxes.is_empty(),
            "BoxHash must have at least one box"
        );
        for bm in &box_hash.boxes {
            let is_c2pa = bm.names.first().is_some_and(|n| n == "C2PA");
            if !bm.excluded.unwrap_or(false) && !is_c2pa {
                assert!(
                    !bm.hash.is_empty(),
                    "Non-excluded box '{}' must have a computed hash",
                    bm.names.first().unwrap_or(&String::new())
                );
            }
        }

        // sign_embeddable Mode 2 — returns JPEG-composed manifest (APP11 segments).
        let manifest_bytes = builder.sign_embeddable("image/jpeg")?;
        assert!(
            !manifest_bytes.is_empty(),
            "sign_embeddable must return non-empty bytes"
        );

        // Splice the manifest bytes into the clean JPEG and validate with Reader. The
        // manifest should be spliced in according to where it is specifed in the BoxHash
        // assertion. The splice point should be where the C2PA box starts. It will not always
        // the first segmment after the SOI.

        // The box locations are not saved in the BoxHash assertion, so we need to get the box map again from the format handler to find the C2PA box location for splicing.
        let boxes = {
            stream.rewind()?;
            let c2pa_io = jumbf_io::get_assetio_handler("image/jpeg").ok_or(Error::OtherError(
                "failed to get asset I/O handler for image/jpeg".into(),
            ))?;
            let box_mapper = c2pa_io.asset_box_hash_ref().ok_or(Error::OtherError(
                "failed to get box mapper for image/jpeg".into(),
            ))?;
            box_mapper.get_box_map(&mut stream)?
        };

        let c2pa_box_map = boxes
            .iter()
            .find(|boxes| boxes.names.first().is_some_and(|n| n == "C2PA"))
            .ok_or(Error::OtherError(
                "the BoxMap must contain a C2PA entry".into(),
            ))?;

        let mut embedded = Vec::with_capacity(TEST_IMAGE_CLEAN.len() + manifest_bytes.len());
        let mut source_stream = Cursor::new(TEST_IMAGE_CLEAN);
        patch_stream(
            &mut source_stream,
            &mut embedded,
            c2pa_box_map.range_start,
            c2pa_box_map.range_len,
            &manifest_bytes,
        )?;

        let mut embedded_stream = Cursor::new(embedded);
        let reader = Reader::default().with_stream("image/jpeg", &mut embedded_stream)?;
        assert_eq!(
            reader.validation_state(),
            ValidationState::Trusted,
            "BoxHash round-trip validation must pass for a clean JPEG"
        );

        // --- placeholder() returns empty bytes (no embedding needed) when prefer_box_hash=true ---
        // For BoxHash-capable formats with prefer_box_hash enabled, the caller should call
        // update_hash_from_stream() directly and then sign_embeddable() — no placeholder is embedded.
        let mut builder2 = Builder::from_context(pbh_context()?)
            .with_definition(simple_manifest_json().as_str())?;
        let placeholder_bytes = builder2.placeholder("image/jpeg")?;
        assert!(
            placeholder_bytes.is_empty(),
            "placeholder() must return empty bytes for BoxHash-capable formats when prefer_box_hash=true"
        );
        // No hash assertion should have been auto-created
        assert!(
            builder2
                .find_assertion::<DataHash>(DataHash::LABEL)
                .is_err(),
            "DataHash must NOT be auto-created when prefer_box_hash=true"
        );
        assert!(
            builder2
                .find_assertion::<BmffHash>(BmffHash::LABEL)
                .is_err(),
            "BmffHash must NOT be created for a non-BMFF format"
        );
        assert!(
            builder2.find_assertion::<BoxHash>(BoxHash::LABEL).is_err(),
            "BoxHash must NOT be auto-created by placeholder() — caller creates it via update_hash_from_stream()"
        );

        Ok(())
    }

    /// Regression (PR#2949): signing a JPEG that has bytes after its EOI marker
    /// must produce a hard binding that lists and hashes those bytes as the
    /// `c2pa.after` box (C2PA 2.5 §16.3.3.2), so the signed asset validates
    /// rather than being rejected by its own box hash. Box-hash generation and
    /// verification must agree on the trailer.
    #[test]
    fn test_box_hash_sign_verify_with_trailing_bytes() -> Result<()> {
        let context = Context::new()
            .with_settings(serde_json::json!({"builder": {"prefer_box_hash": true}}).to_string())?;

        // A clean JPEG with arbitrary data appended after the EOI marker.
        const TRAILER: &[u8] = b"trailing bytes not part of the JPEG image";
        let mut asset = TEST_IMAGE_CLEAN.to_vec();
        asset.extend_from_slice(TRAILER);

        let mut builder =
            Builder::from_context(context).with_definition(simple_manifest_json().as_str())?;

        let signer = test_signer(SigningAlg::Ed25519);
        let mut source = Cursor::new(asset);
        let mut dest = Cursor::new(Vec::new());
        builder.sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)?;

        // The signer must have preserved the trailer (otherwise the scenario is
        // not exercised), and it must be hashed by a `c2pa.after` box.
        let signed = dest.get_ref().clone();
        assert!(
            signed.ends_with(TRAILER),
            "signing must preserve bytes after EOI"
        );

        dest.rewind()?;
        let reader = Reader::default().with_stream("image/jpeg", &mut dest)?;
        assert_eq!(
            reader.validation_state(),
            ValidationState::Trusted,
            "a box-hash-signed JPEG with trailing bytes must validate: {:?}",
            reader.validation_status()
        );

        Ok(())
    }

    #[test]
    fn test_hash_type() -> Result<()> {
        let builder = Builder::default().with_definition(simple_manifest_json())?;

        // Non-BMFF formats default to DataHash.
        assert_eq!(builder.hash_type("image/jpeg"), HashType::Data);
        assert_eq!(builder.hash_type("image/png"), HashType::Data);

        // BMFF MIME types produce BmffHash.
        assert_eq!(builder.hash_type("video/mp4"), HashType::Bmff);
        assert_eq!(builder.hash_type("image/avif"), HashType::Bmff);
        assert_eq!(builder.hash_type("image/heif"), HashType::Bmff);
        assert_eq!(builder.hash_type("image/heic"), HashType::Bmff);
        assert_eq!(builder.hash_type("video/quicktime"), HashType::Bmff);

        // BMFF file extensions also produce BmffHash.
        assert_eq!(builder.hash_type("mp4"), HashType::Bmff);
        assert_eq!(builder.hash_type("avif"), HashType::Bmff);
        assert_eq!(builder.hash_type("mov"), HashType::Bmff);
        assert_eq!(builder.hash_type("m4a"), HashType::Bmff);

        // Unknown format falls back to DataHash.
        assert_eq!(
            builder.hash_type("application/octet-stream"),
            HashType::Data
        );

        Ok(())
    }

    #[test]
    fn test_hash_type_with_prefer_box_hash() -> Result<()> {
        let context = Context::new()
            .with_settings(serde_json::json!({"builder": {"prefer_box_hash": true}}).to_string())?;
        let builder =
            Builder::from_context(context).with_definition(simple_manifest_json().as_str())?;

        // BoxHash-capable formats produce BoxHash when prefer_box_hash is on.
        assert_eq!(builder.hash_type("image/jpeg"), HashType::Box);

        // BMFF formats still produce BmffHash regardless of prefer_box_hash.
        assert_eq!(builder.hash_type("video/mp4"), HashType::Bmff);
        assert_eq!(builder.hash_type("image/avif"), HashType::Bmff);

        Ok(())
    }

    #[test]
    fn test_hash_type_with_existing_box_hash_assertion() -> Result<()> {
        let mut builder = Builder::default().with_definition(simple_manifest_json())?;

        let bh = BoxHash::default();
        builder.add_assertion(BoxHash::LABEL, &bh)?;

        // A pre-existing BoxHash assertion forces BoxHash for any format.
        assert_eq!(builder.hash_type("image/jpeg"), HashType::Box);
        assert_eq!(builder.hash_type("video/mp4"), HashType::Box);

        Ok(())
    }

    #[test]
    fn test_hash_type_consistent_with_needs_placeholder() -> Result<()> {
        // When needs_placeholder returns false, hash_type must be BoxHash.
        // When needs_placeholder returns true, hash_type must be DataHash or BmffHash.
        let builder = Builder::default().with_definition(simple_manifest_json())?;
        for format in &["image/jpeg", "image/png", "video/mp4", "image/avif"] {
            let needs = builder.needs_placeholder(format);
            let ht = builder.hash_type(format);
            if needs {
                assert_ne!(
                    ht,
                    HashType::Box,
                    "{format}: needs_placeholder=true but hash_type=BoxHash"
                );
            } else {
                assert_eq!(
                    ht,
                    HashType::Box,
                    "{format}: needs_placeholder=false but hash_type!=BoxHash"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn test_data_hashed_placeholder_workflow_complete() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        // 1. Setup - Create builder with simple manifest
        let mut builder = Builder::default().with_definition(simple_manifest_json())?;

        // 2. Create placeholder (adds DataHash to builder).
        //    placeholder() now returns composed bytes directly (no separate composed_manifest call needed).
        let composed_placeholder = builder.placeholder("image/jpeg")?;
        assert!(builder.find_assertion::<DataHash>(DataHash::LABEL).is_ok());
        assert!(!composed_placeholder.is_empty());

        // 3. Embed composed placeholder into a real JPEG.
        let mut input_stream = Cursor::new(TEST_IMAGE_CLOUD);
        let mut output_stream = Cursor::new(Vec::new());
        let offset = write_jpeg_placeholder_stream(
            &composed_placeholder,
            "image/jpeg",
            &mut input_stream,
            &mut output_stream,
            None,
        )?;

        // 4. Register where the placeholder was embedded, then hash the asset.
        builder.set_data_hash_exclusions(vec![HashRange::new(
            offset as u64,
            composed_placeholder.len() as u64,
        )])?;
        output_stream.rewind()?;
        builder.update_hash_from_stream("image/jpeg", &mut output_stream)?;

        // Verify the DataHash was updated with the actual hash
        let data_hash: DataHash = builder.find_assertion(DataHash::LABEL)?;
        assert!(data_hash.exclusions.is_some());
        assert_eq!(data_hash.exclusions.as_ref().unwrap().len(), 1);
        assert!(!data_hash.hash.is_empty());

        // 5. Sign — returns composed bytes of the same size as the composed placeholder.
        let signed_manifest = builder.sign_embeddable("image/jpeg")?;

        assert!(
            signed_manifest.len() <= composed_placeholder.len(),
            "Signed manifest ({} bytes) must fit in placeholder ({} bytes)",
            signed_manifest.len(),
            composed_placeholder.len()
        );

        // 6. Replace the placeholder with the signed manifest in the asset
        output_stream.seek(SeekFrom::Start(offset as u64))?;
        output_stream.write_all(&signed_manifest)?;

        output_stream.rewind()?;
        let reader = Reader::default().with_stream("image/jpeg", output_stream)?;
        println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        // 7. The embedded manifest validates successfully after reading the completed asset.
        assert!(!signed_manifest.is_empty());

        Ok(())
    }

    #[test]
    fn test_bmff_hashed_placeholder_workflow_complete() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        // 1. Build a simple manifest for an MP4 asset.
        let mut builder = Builder::default().with_definition(simple_manifest_json())?;

        // 2. Call placeholder() for a BMFF format.
        //    Returns composed bytes (C2PA UUID box) ready to embed; raw JUMBF is
        //    stored internally for sign_embeddable().
        let composed_placeholder = builder.placeholder("video/mp4")?;
        assert!(builder.find_assertion::<BmffHash>(BmffHash::LABEL).is_ok());
        assert!(!composed_placeholder.is_empty());

        // 3. Inject the composed placeholder after the ftyp box.
        let mut input_stream = Cursor::new(TEST_VIDEO_MP4);
        let mut output_stream = Cursor::new(Vec::new());
        let offset = write_bmff_placeholder_stream(
            &composed_placeholder,
            &mut input_stream,
            &mut output_stream,
        )?;

        // 4. Hash the asset — BmffHash uses its own path-based exclusions internally
        //    (the C2PA UUID box is automatically excluded).
        output_stream.rewind()?;
        builder.update_hash_from_stream("video/mp4", &mut output_stream)?;

        // Verify hash was set.
        let bmff_hash: BmffHash = builder.find_assertion(BmffHash::LABEL)?;
        assert!(bmff_hash.hash().is_some());

        // 5. Sign — returns composed bytes of the same size as the composed placeholder.
        let signed_manifest = builder.sign_embeddable("video/mp4")?;

        // The signed manifest must fit within the space reserved for the placeholder.
        assert!(
            signed_manifest.len() <= composed_placeholder.len(),
            "signed ({} bytes) must fit in placeholder ({} bytes)",
            signed_manifest.len(),
            composed_placeholder.len()
        );

        // 6. Patch the output stream: overwrite the placeholder with the signed manifest.
        output_stream.seek(SeekFrom::Start(offset as u64))?;
        output_stream.write_all(&signed_manifest)?;

        // 8. Validate the final asset.
        output_stream.rewind()?;
        let reader = Reader::default().with_stream("video/mp4", &mut output_stream)?;
        println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        Ok(())
    }

    /// End-to-end sign + re-read for the `bmff_hash_exclude_free_and_skip_boxes`
    /// setting, in both positions. `TEST_VIDEO_MP4` has a real, pre-existing
    /// top-level `/free` box unrelated to the placeholder (which is inserted
    /// right after `ftyp`), so tampering with that box's payload after signing
    /// proves whether it was actually covered by the hash.
    #[test]
    fn test_bmff_hash_exclude_free_and_skip_boxes_setting() -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};

        // Finds the byte offset of a top-level box's payload by walking
        // 4-byte-size + 4-byte-type headers from the start of the stream.
        fn find_top_level_box_payload_offset(data: &[u8], want_type: &[u8; 4]) -> Option<usize> {
            let mut pos = 0;
            while pos + 8 <= data.len() {
                let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                if &data[pos + 4..pos + 8] == want_type {
                    return Some(pos + 8);
                }
                if size < 8 {
                    break;
                }
                pos += size;
            }
            None
        }

        // Builds, embeds, hashes, signs, and patches the fixture MP4 under the
        // given setting, returning the final asset bytes.
        fn sign_with_setting(exclude_free_and_skip: bool) -> Result<Vec<u8>> {
            let context = Context::new().with_settings(
                serde_json::json!({
                    "builder": { "bmff_hash_exclude_free_and_skip_boxes": exclude_free_and_skip }
                })
                .to_string(),
            )?;
            let mut builder =
                Builder::from_context(context).with_definition(simple_manifest_json().as_str())?;

            let composed_placeholder = builder.placeholder("video/mp4")?;

            let bmff_hash: BmffHash = builder.find_assertion(BmffHash::LABEL)?;
            assert_eq!(
                bmff_hash.exclusions().iter().any(|e| e.xpath == "/free"),
                exclude_free_and_skip
            );

            let mut input_stream = Cursor::new(TEST_VIDEO_MP4);
            let mut output_stream = Cursor::new(Vec::new());
            let offset = write_bmff_placeholder_stream(
                &composed_placeholder,
                &mut input_stream,
                &mut output_stream,
            )?;

            output_stream.rewind()?;
            builder.update_hash_from_stream("video/mp4", &mut output_stream)?;

            let signed_manifest = builder.sign_embeddable("video/mp4")?;

            output_stream.seek(SeekFrom::Start(offset as u64))?;
            output_stream.write_all(&signed_manifest)?;

            Ok(output_stream.into_inner())
        }

        fn is_trusted(data: &[u8]) -> bool {
            let mut stream = Cursor::new(data.to_vec());
            let reader = Reader::default()
                .with_stream("video/mp4", &mut stream)
                .unwrap();
            reader.validation_state() == ValidationState::Trusted
        }

        for exclude_free_and_skip in [true, false] {
            let mut signed = sign_with_setting(exclude_free_and_skip)?;
            assert!(
                is_trusted(&signed),
                "clean asset (exclude_free_and_skip={exclude_free_and_skip}) must verify as trusted"
            );

            let free_payload_offset = find_top_level_box_payload_offset(&signed, b"free")
                .expect("fixture must contain a top-level /free box");
            signed[free_payload_offset + 100] ^= 0xff;

            if exclude_free_and_skip {
                assert!(
                    is_trusted(&signed),
                    "/free is excluded from the hash, so tampering it must not be detected"
                );
            } else {
                assert!(
                    !is_trusted(&signed),
                    "/free is included in the hash, so tampering it must be detected"
                );
            }
        }

        Ok(())
    }

    /// Signing BMFF with Merkle tree settings embeds the Merkle maps and, when proofs
    /// are requested, the proof boxes after the last `mdat`. A signed result also
    /// re-signs, replacing its proofs.
    #[test]
    fn test_builder_signs_bmff_with_merkle_settings() -> Result<()> {
        use crate::utils::{test::test_context, test_signer::test_signer};

        const C2PA_UUID: [u8; 16] = [
            0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e,
            0xc4, 0x81,
        ];

        fn merkle_proof_boxes(data: &[u8]) -> usize {
            let mut pattern = C2PA_UUID.to_vec();
            pattern.extend_from_slice(&[0; 4]);
            pattern.extend_from_slice(b"merkle\0");
            data.windows(pattern.len())
                .filter(|w| *w == pattern.as_slice())
                .count()
        }

        fn sign(source: &[u8], max_proofs: i64) -> Result<Vec<u8>> {
            let context = test_context()
                .with_settings_value("core.merkle_tree_chunk_size_in_kb", 1)?
                .with_settings_value("core.merkle_tree_max_proofs", max_proofs)?;
            let mut builder =
                Builder::from_context(context).with_definition(simple_manifest_json().as_str())?;
            let signer = test_signer(SigningAlg::Ps256);
            let mut output = Cursor::new(Vec::new());
            builder.sign(
                signer.as_ref(),
                "video/mp4",
                &mut Cursor::new(source),
                &mut output,
            )?;
            Ok(output.into_inner())
        }

        fn assert_valid(data: &[u8]) -> Result<()> {
            let reader =
                Reader::from_context(test_context()).with_stream("video/mp4", Cursor::new(data))?;
            assert!(
                matches!(
                    reader.validation_state(),
                    ValidationState::Valid | ValidationState::Trusted
                ),
                "{:?}",
                reader.validation_status()
            );
            Ok(())
        }

        for max_proofs in [0, 5] {
            let signed = sign(TEST_VIDEO_MP4, max_proofs)?;
            assert_valid(&signed)?;
            assert!(signed.windows(6).any(|w| w == b"merkle"));
            assert_eq!(merkle_proof_boxes(&signed) > 0, max_proofs > 0);
        }

        // The proofs of an already signed asset are replaced, not duplicated. (The
        // legacy BMFF writer cannot re-sign a file that has Merkle boxes.)
        #[cfg(feature = "unstable_asset_io")]
        {
            let signed = sign(TEST_VIDEO_MP4, 5)?;
            let resigned = sign(&signed, 5)?;
            assert_valid(&resigned)?;
            assert_eq!(merkle_proof_boxes(&resigned), merkle_proof_boxes(&signed));
        }

        Ok(())
    }

    /// Simulates a client that hashes mdat chunks while writing, then hands those
    /// hashes to the SDK so it can construct the Merkle tree without re-reading the
    /// (potentially multi-gigabyte) mdat content.
    ///
    /// The placeholder pre-allocates Merkle BMFF Hash. The demo first inserts a free
    /// box to simulte an app holding space for the manifest place holder.  This then writes
    /// out the file as an app would.  To simulate the rendering the mdat will be writting in
    /// random chunks.  Then each of those chunks will be sent hashed using 'hash_bmff_mdat_bytes'.
    /// One the file is written, the file is hashed using 'update_hash_from_stream' which will use the
    /// pre-computed mdat hashes to calculate the Merkle root and hash the remaining content. We then sign
    /// the manifest and patch the file with the signed manifest by overridding the placeholder free box.
    #[test]
    fn test_bmff_mdat_hashed_placeholder_workflow_complete() -> Result<()> {
        use std::io::{Seek, SeekFrom};

        // 1. Create a Builder w
        let context = Context::new();
        let mut builder =
            Builder::from_context(context).with_definition(simple_manifest_json().as_str())?;

        // 2. Generate the placeholder.  Because merkle_tree_chunk_size_in_kb is set,
        //    placeholder() adds a BmffHash with pre-allocated Merkle map slots.
        //    Returns composed bytes directly; raw JUMBF stored internally.
        let composed_placeholder = builder.placeholder("video/mp4")?;
        assert!(builder.find_assertion::<BmffHash>(BmffHash::LABEL).is_ok());

        // 3. The placholder does not include the size of the Merkle leaf hashes.  So pad the size
        // of the placeholder with estimate. We will guess 20 chunks for this demo so we need to
        // account for possibly 20 leafs.  Since this is "sha256" the size of each leaf hash is 32 bytes.
        // In a real implementation you have to account for every mdat in the file.
        let placeholder_size = composed_placeholder.len() + (20 * 32) + 1024; // add some extra padding just in case

        // 4. Inject free box based on the placeholder size. This would typially be
        // written as the app writing the file, leaving space for the manifest to be written later.
        // The offset of the free box is recorded so we know where to patch in the signed manifest later.
        let mut input_stream = Cursor::new(TEST_VIDEO_MP4);
        let mut output_stream = Cursor::new(Vec::new());

        let offset = inject_placeholder(&mut input_stream, &mut output_stream, placeholder_size)?;

        // 5. Compute mdat leaf hashes "externally" — simulating a client that hashes
        //    each variable-size chunk as it writes mdat data (no second read needed).
        output_stream.rewind()?;
        let boxes = read_bmff_c2pa_boxes(&mut output_stream)?;
        let mut mdat_boxes = boxes.box_infos;
        mdat_boxes.retain(|b| b.path == "mdat");
        assert!(
            !mdat_boxes.is_empty(),
            "Test MP4 must contain at least one mdat box"
        );

        // This part simulates when the client is writing the mdat boxes. Playback the existing mdata to
        // simulate the writing new mdat content.  As clinets are writting
        // each chunk for each mdat they are sending those bytes to the SDK to be hashed using 'hash_bmff_mdat_bytes'.
        // The SDK is storing those hashes internally so when we call 'update_hash_from_stream'
        // it can use those pre-computed hashes to calculate the Merkle leaves without needing
        // to re-read and re-hash the mdat content.
        for (mdat_id, mdat_box) in mdat_boxes.iter().enumerate() {
            // break the mdat into 7 random chunks and hash each chunks
            let mut remaining = mdat_box.size - 8; // subtract 8 bytes to get to actual content size for non-largesize box.  For largesize we will account for the larger header below.
            let offset = mdat_box.offset;
            let mut rng = rand::rng();

            // for a non largesize box the actual mdat data starts after the 8 byte header, for a largesize box it starts
            // after 16 bytes.  So we need to account for that when seeking to the start of the mdat content.
            // For this test file we only have non-largesize boxes but in a real implementation you would be starting with
            // actual mdat content.
            output_stream.seek(SeekFrom::Start(offset + 8))?;

            while remaining > 0 {
                // Generate a random size between 10% and the remaining length
                let mut chunk_size = rng.random_range((remaining / 10)..=remaining);

                // eat up rest of mdat if 0 is generated for some reason so we don't have random 0 leaves
                if chunk_size == 0 {
                    chunk_size = remaining;
                }

                let mut chunk = vec![0u8; chunk_size as usize];
                output_stream.read_exact(&mut chunk)?;

                // hash the random leaf chunk — this updates the internal state of the builder's
                // BmffHash assertion so it can calculate the Merkle root later without re-reading
                //the mdat content.
                builder.hash_bmff_mdat_bytes(mdat_id, &chunk, false)?;

                remaining -= chunk_size;
            }
        }

        // 6. Hash the asset — mdat content is excluded automatically when hash_bmff_mdat_bytes is called.  (mdat hashes are covered by the Merkle tree).
        output_stream.rewind()?;
        builder.update_hash_from_stream("video/mp4", &mut output_stream)?;

        let bmff_hash: BmffHash = builder.find_assertion(BmffHash::LABEL)?;
        assert!(bmff_hash.hash().is_some(), "BmffHash must have a flat hash");
        assert!(bmff_hash.merkle.is_some(), "BmffHash must have Merkle maps");

        // 8. Sign — returns composed bytes of the same size as the composed placeholder.
        //    Any gap is zero-padded so BMFF box offsets stay intact.
        let signed_manifest = builder.sign_embeddable("video/mp4")?;

        // 9. Patch the output stream: overwrite the placeholder with the signed manifest.
        // Over write the free box we originally inserted to reserve space for the manifest.
        // This simulates how an app would patch in the manifest after writing the file.
        output_stream.rewind()?;
        inject_manifest_into_free_box(&mut output_stream, &signed_manifest, offset)?;

        // 10. Validate the final asset.
        output_stream.rewind()?;
        let reader = Reader::default().with_stream("video/mp4", &mut output_stream)?;
        println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        Ok(())
    }

    #[c2pa_test_async]
    async fn test_builder_box_hashed_embeddable() {
        use crate::{
            asset_handlers::jpeg_io::JpegIO,
            asset_io::{C2paWriter, ObjectType},
        };
        const BOX_HASH_IMAGE: &[u8] = include_bytes!("../tests/fixtures/boxhash.jpg");
        const BOX_HASH: &[u8] = include_bytes!("../tests/fixtures/boxhash.json");

        let mut input_stream = Cursor::new(BOX_HASH_IMAGE);

        // get saved box hash settings
        let box_hash: BoxHash = serde_json::from_slice(BOX_HASH).unwrap();

        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        builder.add_assertion(labels::BOX_HASH, &box_hash).unwrap();

        let signer = crate::utils::test_signer::async_test_signer(SigningAlg::Ed25519);

        let context = builder.context().clone();
        let mut store = builder.to_store().unwrap();
        let manifest_bytes = store
            .get_box_hashed_embeddable_manifest_async(&signer, &context)
            .await
            .unwrap();
        let manifest_bytes =
            Store::get_composed_manifest(&manifest_bytes, "image/jpeg", &context).unwrap();

        // insert manifest into output asset
        let jpeg_io = JpegIO {};
        let ol = jpeg_io.get_object_locations(&mut input_stream).unwrap();
        input_stream.rewind().unwrap();

        let cai_loc = ol.iter().find(|o| o.htype == ObjectType::C2pa).unwrap();

        // build new asset in memory inserting new manifest
        let outbuf = Vec::new();
        let mut out_stream = Cursor::new(outbuf);

        // write before
        let mut before = vec![0u8; usize::try_from(cai_loc.offset).unwrap()];
        input_stream.read_exact(before.as_mut_slice()).unwrap();
        out_stream.write_all(&before).unwrap();

        // write composed bytes
        out_stream.write_all(&manifest_bytes).unwrap();

        // skip the asset's old manifest, then write bytes after
        input_stream
            .seek(std::io::SeekFrom::Current(
                i64::try_from(cai_loc.length).unwrap(),
            ))
            .unwrap();
        let mut after_buf = Vec::new();
        input_stream.read_to_end(&mut after_buf).unwrap();
        out_stream.write_all(&after_buf).unwrap();

        out_stream.rewind().unwrap();

        let reader = Reader::default()
            .with_stream_async("image/jpeg", out_stream)
            .await
            .unwrap();
        assert_eq!(
            reader.active_manifest().unwrap().title(),
            Some("Test_Manifest")
        );
        assert_eq!(reader.validation_status(), None);
    }

    #[cfg(feature = "file_io")]
    #[test]
    fn test_builder_base_path() {
        #[cfg(target_os = "wasi")]
        Settings::reset().unwrap();

        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default().with_definition(manifest_json()).unwrap();
        builder.set_base_path("tests/fixtures");
        builder
            .add_ingredient_from_stream(parent_json().to_string(), "image/jpeg", &mut source)
            .unwrap();

        // Ensure that we can zip and unzip, saving the base path
        let mut zipped = Cursor::new(Vec::new());
        builder.to_archive(&mut zipped).unwrap();

        // unzip the manifest builder from the zipped stream
        zipped.rewind().unwrap();
        let mut builder = Builder::default().with_archive(&mut zipped).unwrap();

        // sign the Builder and write it to the output stream
        let signer = test_signer(SigningAlg::Ps256);
        let _manifest_data = builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // read and validate the signed manifest store
        dest.rewind().unwrap();
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .expect("from_bytes");

        //println!("{}", reader);
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        assert_eq!(reader.validation_status(), None);
        assert_eq!(
            reader
                .active_manifest()
                .unwrap()
                .thumbnail_ref()
                .unwrap()
                .format,
            "image/jpeg",
        );
    }

    const MANIFEST_JSON: &str = r#"{
        "claim_generator_info": [
            {
                "name": "test",
                "version": "1.0",
                "icon": {
                    "format": "image/svg+xml",
                    "identifier": "sample1.svg"
                }
            }
        ],
        "format" : "image/jpeg",
        "thumbnail": {
            "format": "image/jpeg",
            "identifier": "IMG_0003.jpg"
        },
        "assertions": [
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.opened",
                            "parameters": {
                                "description": "import",
                                "ingredientIds": [
                                    "xmp.iid:7b57930e-2f23-47fc-affe-0400d70b738d"
                                ]
                            },
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia",
                            "softwareAgent": {
                                "name": "TestApp",
                                "version": "1.0",
                                "icon": {
                                    "format": "image/svg+xml",
                                    "identifier": "sample1.svg"
                                },
                                "something": "else"
                            }
                        },
                        {
                            "action": "c2pa.dubbed",
                            "softwareAgent": {
                                "name": "Test Dubber"
                            },
                            "changes": [
                                {
                                    "region" : [
                                        {
                                            "type" : "temporal",
                                            "time" : {}
                                        },
                                        {
                                            "type": "identified",
                                            "item": {
                                                "identifier": "https://bioportal.bioontology.org/ontologies/FMA",
                                                "value": "lips"
                                            }
                                        }
                                    ],
                                    "description": "lip synced area"
                                }
                            ]
                        }
                    ],
                    "templates": [
                        {
                            "action": "c2pa.opened",
                            "softwareAgent": {
                                "name": "TestApp",
                                "version": "1.0",
                                "icon": {
                                    "format": "image/svg+xml",
                                    "identifier": "sample1.svg"
                                },
                                "something": "else"
                            },
                            "icon": {
                                "format": "image/svg+xml",
                                "identifier": "sample1.svg"
                            }
                        }
                    ]
                }
            }
        ],
        "ingredients": [{
            "title": "A.jpg",
            "format": "image/jpeg",
            "instance_id": "xmp.iid:7b57930e-2f23-47fc-affe-0400d70b738d",
            "document_id": "xmp.did:813ee422-9736-4cdc-9be6-4e35ed8e41cb",
            "relationship": "parentOf",
            "thumbnail": {
                "format": "image/png",
                "identifier": "exp-test1.png"
            }
        },
        {
            "title": "prompt",
            "format": "text/plain",
            "relationship": "inputTo",
            "data": {
                "format": "text/plain",
                "identifier": "prompt.txt"
            },
            "data_types": [
                {
                    "type": "c2pa.types.generator.prompt"
                }
            ]
        },
        {
            "title": "Custom AI Model",
            "format": "application/octet-stream",
            "relationship": "inputTo",
            "data_types": [
                {
                    "type": "c2pa.types.model"
                }
            ]
          }
        ]
    }"#;

    #[test]
    /// tests and illustrates how to add assets to a non-file based manifest by using a stream
    fn from_json_with_stream_full_resources() {
        setup_logger();
        use crate::assertions::Relationship;

        let mut builder = Builder::default().with_definition(MANIFEST_JSON).unwrap();
        // add binary resources to manifest and ingredients giving matching the identifiers given in JSON
        builder
            .add_resource("IMG_0003.jpg", Cursor::new(b"jpeg data"))
            .unwrap()
            .add_resource("sample1.svg", Cursor::new(b"svg data"))
            .expect("add resource")
            .add_resource("exp-test1.png", Cursor::new(b"png data"))
            .expect("add_resource")
            .add_resource("prompt.txt", Cursor::new(b"pirate with bird on shoulder"))
            .expect("add_resource");

        //println!("{builder}");

        let image = include_bytes!("../tests/fixtures/earth_apollo17.jpg");
        // convert buffer to cursor with Read/Write/Seek capability
        let mut input = Cursor::new(image.to_vec());

        let signer = test_signer(SigningAlg::Ps256);
        // Embed a manifest using the signer.
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "jpeg", &mut input, &mut output)
            .expect("builder sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("from_bytes");
        let m = reader.active_manifest().unwrap();

        //println!("after = {m}");

        assert!(m.thumbnail().is_some());
        assert!(m.thumbnail_ref().is_some());
        assert_eq!(m.thumbnail_ref().unwrap().format, "image/jpeg");
        let id = m.thumbnail_ref().unwrap().identifier.as_str();
        let mut thumbnail_data = Cursor::new(Vec::new());
        reader.resource_to_stream(id, &mut thumbnail_data).unwrap();
        assert_eq!(thumbnail_data.into_inner(), b"jpeg data");

        assert_eq!(m.ingredients().len(), 3);
        // Validate a prompt ingredient (with data field)
        let prompt = &m.ingredients()[1];
        assert_eq!(prompt.title(), Some("prompt"));
        assert_eq!(prompt.relationship(), &Relationship::InputTo);
        assert!(prompt.data_ref().is_some());
        assert_eq!(prompt.data_ref().unwrap().format, "text/plain");
        let id = prompt.data_ref().unwrap().identifier.as_str();
        let mut prompt_data = Cursor::new(Vec::new());
        reader.resource_to_stream(id, &mut prompt_data).unwrap();
        assert_eq!(prompt_data.into_inner(), b"pirate with bird on shoulder");

        // Validate a custom AI model ingredient.
        assert_eq!(m.ingredients()[2].title(), Some("Custom AI Model"));
        assert_eq!(m.ingredients()[2].relationship(), &Relationship::InputTo);
        assert_eq!(
            m.ingredients()[2].data_types().unwrap()[0].asset_type,
            "c2pa.types.model"
        );

        // validate the claim_generator_info
        let cgi = m.claim_generator_info.as_ref().unwrap();
        assert_eq!(cgi[0].name, "test");
        assert_eq!(cgi[0].version.as_ref().unwrap(), "1.0");
        match cgi[0].icon().unwrap() {
            crate::resource_store::UriOrResource::ResourceRef(resource) => {
                assert_eq!(resource.format, "image/svg+xml");
                let mut icon_data = Cursor::new(Vec::new());
                reader
                    .resource_to_stream(&resource.identifier, &mut icon_data)
                    .unwrap();
                assert_eq!(icon_data.into_inner(), b"svg data");
            }
            _ => unreachable!(),
        }

        // println!("{manifest_store}");
    }

    /// example of creating a builder directly with a [`ManifestDefinition`]
    #[c2pa_test_async]
    /// test if the sdk can add a cloud ingredient retrieved from a stream and a cloud manifest
    // This works with or without the fetch_remote_manifests feature
    async fn test_add_cloud_ingredient() {
        let mut input = Cursor::new(TEST_IMAGE_CLEAN);
        let mut cloud_image = Cursor::new(TEST_IMAGE_CLOUD);

        let definition = ManifestDefinition {
            claim_generator_info: [ClaimGeneratorInfo::default()].to_vec(),
            format: "image/jpeg".to_string(),
            title: Some("Test_Manifest".to_string()),
            ..Default::default()
        };

        let settings = Settings::default()
            .with_value("verify.verify_timestamp_trust", false)
            .unwrap()
            .with_value("verify.remote_manifest_fetch", false)
            .unwrap();
        let context = Context::default().with_settings(settings).unwrap();

        let mut builder = Builder::from_context(context)
            .with_definition(definition)
            .unwrap();
        // A v2 claim must start with a created or opened action.
        builder.set_intent(BuilderIntent::Edit);

        let parent_json = json!({
            "title": "Parent Test",
            "format": "image/jpeg",
            "instance_id": "12345",
            "relationship": "parentOf",
            "manifest_data": {
                "format": "application/c2pa",
                "identifier": "cloud_manifest"
            }
        })
        .to_string();

        // add the cloud manifest data to the builder
        builder
            .add_resource(
                "cloud_manifest",
                Cursor::new(Cursor::new(TEST_MANIFEST_CLOUD).get_ref()),
            )
            .unwrap();

        builder
            .add_ingredient_from_stream_async(parent_json, "image/jpeg", &mut cloud_image)
            .await
            .unwrap();

        builder
            .add_assertion("org.test.assertion", &"assertion".to_string())
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        // Embed a manifest using the signer.
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "jpeg", &mut input, &mut output)
            .expect("builder sign");

        output.set_position(0);

        let reader = Reader::default()
            .with_stream_async("jpeg", &mut output)
            .await
            .expect("from_bytes");
        let m = reader.active_manifest().unwrap();
        assert_eq!(m.ingredients().len(), 1);
        assert!(m.ingredients()[0].active_manifest().is_some());
    }

    #[c2pa_test_async]
    async fn test_add_cloud_ingredient_ignore_ingredient_errors() {
        let mut cloud_image = Cursor::new(TEST_IMAGE_CLOUD);

        let settings = Settings::default()
            .with_value("verify.remote_manifest_fetch", false)
            .unwrap();
        let context = Context::default().with_settings(settings).unwrap();

        let mut builder = Builder::from_context(context);

        let ingredient = builder
            .add_ingredient_from_stream_async(parent_json(), "image/jpeg", &mut cloud_image)
            .await
            .unwrap();

        let validation_results = ingredient.validation_results().unwrap();
        assert!(validation_results
            .active_manifest()
            .unwrap()
            .failure()
            .iter()
            .any(|status| status.code() == crate::validation_status::MANIFEST_INACCESSIBLE));
    }

    #[test]
    fn test_redaction() {
        let context = test_context();
        //crate::utils::test::setup_logger();

        // the label of the assertion we are going to redact
        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::from_context(context)
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();
        // Create a redacted uri for the assertion we are going to redact.
        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, ASSERTION_LABEL);

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone()]);

        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();

        builder.add_action(redacted_action).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        // Embed a manifest using the signer.
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut input, &mut output)
            .expect("builder sign");

        output.set_position(0);

        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .expect("from_bytes");
        println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        let m = reader.active_manifest().unwrap();
        assert_eq!(m.ingredients().len(), 1);
        let parent = reader.get_manifest(parent_manifest_label).unwrap();
        assert_eq!(parent.assertions().len(), 1);
    }

    #[c2pa_test_async]
    async fn test_redaction_async() {
        let context = test_context();

        // the label of the assertion we are going to redact
        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream_async("image/jpeg", &mut input)
            .await
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();
        // Create a redacted uri for the assertion we are going to redact.
        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, ASSERTION_LABEL);

        let mut builder = Builder::from_context(context);
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone()]);

        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();

        builder.add_action(redacted_action).unwrap();

        let signer = async_test_signer(SigningAlg::Ps256);
        // Embed a manifest using the signer.
        let mut output = Cursor::new(Vec::new());
        builder
            .sign_async(signer.as_ref(), "image/jpeg", &mut input, &mut output)
            .await
            .expect("builder sign");

        output.set_position(0);

        let reader = Reader::default()
            .with_stream_async("image/jpeg", &mut output)
            .await
            .expect("from_bytes");
        //println!("{reader}");
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Trusted | ValidationState::Valid
        ));
        let m = reader.active_manifest().unwrap();
        assert_eq!(m.ingredients().len(), 1);
        let parent = reader.get_manifest(parent_manifest_label).unwrap();
        assert_eq!(parent.assertions().len(), 1);
    }

    #[test]
    fn test_redaction_two_ingredients() {
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions = Actions::new().add_action(created_action);
        builder1.add_assertion(Actions::LABEL, &actions).unwrap();
        builder1
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .unwrap();

        let mut source2 = Cursor::new(TEST_IMAGE_CLOUD);
        let mut dest2 = Cursor::new(Vec::new());

        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action2 =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions2 = Actions::new().add_action(created_action2);
        builder2.add_assertion(Actions::LABEL, &actions2).unwrap();
        builder2
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Bob" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .unwrap();

        let mut combiner = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Redacting from two parents".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        combiner.set_intent(BuilderIntent::Edit);

        // Add both as ingredients and read their manifest labels
        dest1.set_position(0);
        let ing1 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Parent 1", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest1,
            )
            .unwrap();
        let ing1_label = ing1.active_manifest().unwrap().to_owned();

        dest2.set_position(0);
        let ing2 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Parent 2", "relationship": "componentOf" }).to_string(),
                "image/jpeg",
                &mut dest2,
            )
            .unwrap();
        let ing2_label = ing2.active_manifest().unwrap().to_owned();

        // Build redaction URIs from the ingredient manifest labels
        let redacted_uri1 = crate::jumbf::labels::to_assertion_uri(&ing1_label, ASSERTION_LABEL);
        let redacted_uri2 = crate::jumbf::labels::to_assertion_uri(&ing2_label, ASSERTION_LABEL);

        combiner.definition.redactions = Some(vec![redacted_uri1.clone(), redacted_uri2.clone()]);

        // Add redacted actions for both
        let redacted_action1 = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri1)
            .unwrap();
        let redacted_action2 = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri2)
            .unwrap();

        let actions = Actions::new()
            .add_action(redacted_action1)
            .add_action(redacted_action2);
        combiner.add_assertion(Actions::LABEL, &actions).unwrap();

        // Sign
        let signer = test_signer(SigningAlg::Ps256);
        dest1.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest1, &mut output)
            .expect("combiner sign");

        // Verify
        output.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 2);

        // CreativeWork assertion should be redacted in each,
        // and since we know what assertions are in there, we can count
        // and check only one is left.
        let parent1 = reader.get_manifest(&ing1_label).unwrap();
        assert_eq!(
            parent1.assertions().len(),
            1,
            "ingredient 1 should have CreativeWork redacted"
        );

        let parent2 = reader.get_manifest(&ing2_label).unwrap();
        assert_eq!(
            parent2.assertions().len(),
            1,
            "ingredient 2 should have CreativeWork redacted"
        );
    }

    // Per the spec's _Validate Assertions_ section, c2pa.opened and c2pa.placed references may
    // resolve to an ingredient assertion that a later manifest redacted.
    #[test]
    fn test_redacted_ingredients_satisfy_opened_and_placed() {
        let context = test_context().into_shared();
        let signer = test_signer(SigningAlg::Ps256);
        let format = "image/jpeg";

        let sign_created = |image: &[u8]| {
            let mut builder = Builder::from_shared_context(&context);
            builder
                .add_action(
                    Action::new(c2pa_action::CREATED)
                        .set_source_type(DigitalSourceType::DigitalCapture),
                )
                .unwrap();
            let mut output = Cursor::new(Vec::new());
            builder
                .sign(
                    signer.as_ref(),
                    format,
                    &mut Cursor::new(image),
                    &mut output,
                )
                .unwrap();
            output.into_inner()
        };
        let parent = sign_created(TEST_IMAGE_CLEAN);
        let component = sign_created(TEST_IMAGE_CLOUD);

        // The middle manifest opens `parent` and places `component`.
        let mut middle_builder = Builder::from_shared_context(&context);
        for (data, relationship, id) in
            [(&parent, "parentOf", "p"), (&component, "componentOf", "c")]
        {
            middle_builder
                .add_ingredient_from_stream(
                    json!({ "title": id, "relationship": relationship, "label": id }).to_string(),
                    format,
                    &mut Cursor::new(data),
                )
                .unwrap();
        }
        middle_builder
            .add_action(
                json!({ "action": "c2pa.opened", "parameters": { "ingredientIds": ["p"] } }),
            )
            .unwrap();
        middle_builder
            .add_action(
                json!({ "action": "c2pa.placed", "parameters": { "ingredientIds": ["c"] } }),
            )
            .unwrap();
        let mut middle = Cursor::new(Vec::new());
        middle_builder
            .sign(
                signer.as_ref(),
                format,
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut middle,
            )
            .unwrap();

        middle.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream(format, &mut middle)
            .unwrap();
        let middle_label = reader.active_label().unwrap().to_owned();
        let redacted: Vec<String> = reader
            .active_manifest()
            .unwrap()
            .ingredients()
            .iter()
            .map(|i| crate::jumbf::labels::to_assertion_uri(&middle_label, i.label().unwrap()))
            .collect();
        assert_eq!(redacted.len(), 2);

        // The final manifest opens the middle one and redacts both of its ingredients.
        let mut builder = Builder::from_shared_context(&context);
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(redacted.clone());
        for uri in &redacted {
            builder
                .add_action(
                    Action::new(c2pa_action::REDACTED)
                        .set_parameter("redacted", uri.clone())
                        .unwrap(),
                )
                .unwrap();
        }
        middle.set_position(0);
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), format, &mut middle, &mut output)
            .expect("references to redacted ingredients are valid");

        output.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream(format, &mut output)
            .unwrap();
        assert!(
            matches!(
                reader.validation_state(),
                ValidationState::Trusted | ValidationState::Valid
            ),
            "{reader}"
        );
    }

    // Per the spec's _Validate Assertions_ section, a c2pa.deleted `ingredients` reference must
    // be a valid hashed URI to a componentOf ingredient assertion in another manifest.
    #[test]
    fn test_deleted_action_ingredient_references() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let context = test_context().into_shared();
        let signer = test_signer(SigningAlg::Ps256);
        let format = "image/jpeg";

        let mut component_builder = Builder::from_shared_context(&context);
        component_builder
            .add_action(
                Action::new(c2pa_action::CREATED)
                    .set_source_type(DigitalSourceType::DigitalCapture),
            )
            .unwrap();
        let mut component = Cursor::new(Vec::new());
        component_builder
            .sign(
                signer.as_ref(),
                format,
                &mut Cursor::new(TEST_IMAGE_CLOUD),
                &mut component,
            )
            .unwrap();

        let mut middle_builder = Builder::from_shared_context(&context);
        component.set_position(0);
        middle_builder
            .add_ingredient_from_stream(
                json!({ "title": "component", "relationship": "componentOf", "label": "c" })
                    .to_string(),
                format,
                &mut component,
            )
            .unwrap();
        middle_builder
            .add_action(
                Action::new(c2pa_action::CREATED)
                    .set_source_type(DigitalSourceType::DigitalCapture),
            )
            .unwrap();
        middle_builder
            .add_action(
                json!({ "action": "c2pa.placed", "parameters": { "ingredientIds": ["c"] } }),
            )
            .unwrap();
        let mut middle = Cursor::new(Vec::new());
        middle_builder
            .sign(
                signer.as_ref(),
                format,
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut middle,
            )
            .unwrap();

        middle.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream(format, &mut middle)
            .unwrap();
        let middle_label = reader.active_label().unwrap().to_owned();
        let ingredient_label = reader.active_manifest().unwrap().ingredients()[0]
            .label()
            .unwrap()
            .to_owned();
        let detailed: serde_json::Value = serde_json::from_str(&reader.detailed_json()).unwrap();
        let url = format!("self#jumbf=c2pa.assertions/{ingredient_label}");
        let claim = &detailed["manifests"][&middle_label]["claim"];
        let hash = ["created_assertions", "gathered_assertions"]
            .iter()
            .flat_map(|k| claim[*k].as_array().into_iter().flatten())
            .find(|a| a["url"] == url.as_str())
            .and_then(|a| a["hash"].as_str())
            .map(|h| {
                STANDARD
                    .decode(h.trim_start_matches("b64'").trim_end_matches('\''))
                    .unwrap()
            })
            .unwrap();
        let absolute = crate::jumbf::labels::to_assertion_uri(&middle_label, &ingredient_label);

        let mut delete = |reference: HashedUri| {
            let mut builder = Builder::from_shared_context(&context);
            builder.set_intent(BuilderIntent::Edit);
            builder
                .add_action(
                    Action::new(c2pa_action::DELETED)
                        .set_parameter("ingredients", vec![reference])
                        .unwrap(),
                )
                .unwrap();
            middle.set_position(0);
            let mut output = Cursor::new(Vec::new());
            builder.sign(signer.as_ref(), format, &mut middle.clone(), &mut output)
        };
        let mismatch = |result: Result<Vec<u8>>| match result {
            Err(Error::InvalidManifest(results)) => results
                .active_manifest()
                .unwrap()
                .failure()
                .iter()
                .any(|s| {
                    s.code() == crate::validation_status::ASSERTION_ACTION_INGREDIENT_MISMATCH
                }),
            _ => false,
        };

        delete(HashedUri::new(absolute.clone(), None, &hash))
            .expect("a valid reference to another manifest's componentOf ingredient");
        assert!(mismatch(delete(HashedUri::new(
            absolute,
            None,
            b"not the hash"
        ))));
        assert!(
            mismatch(delete(HashedUri::new(url, None, &hash))),
            "relative: this manifest"
        );
    }

    #[test]
    fn test_redaction_assertion_via_archive() {
        let _settings = Settings::new()
            .with_toml(include_str!("../tests/fixtures/test_settings.toml"))
            .unwrap();
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Sign the clean image with CreativeWork assertion
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions = Actions::new().add_action(created_action);
        builder.add_assertion(Actions::LABEL, &actions).unwrap();
        builder
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // Create a builder, add the signed image as ingredient, archive it
        let mut archive_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest.set_position(0);
        archive_builder
            .add_ingredient_from_stream(
                json!({ "title": "Parent", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest,
            )
            .unwrap();

        let mut archive_stream = Cursor::new(Vec::new());
        archive_builder.to_archive(&mut archive_stream).unwrap();

        // Create a new builder, add the archive as ingredient, redact, sign
        let mut combiner = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Redacting via archive".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive_stream.set_position(0);
        let ing = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive_stream,
            )
            .unwrap();
        let ing_label = ing.active_manifest().unwrap().to_owned();

        let redacted_uri = crate::jumbf::labels::to_assertion_uri(&ing_label, ASSERTION_LABEL);
        combiner.definition.redactions = Some(vec![redacted_uri.clone()]);

        let redacted_action = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri)
            .unwrap();
        let actions = Actions::new().add_action(redacted_action);
        combiner.add_assertion(Actions::LABEL, &actions).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("combiner sign");

        // Verify
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 1);

        let parent = reader.get_manifest(&ing_label).unwrap();
        assert_eq!(
            parent.assertions().len(),
            1,
            "CreativeWork should be redacted, only Actions remains"
        );
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_thumbnails_via_archive() {
        let _settings = Settings::new()
            .with_toml(include_str!("../tests/fixtures/test_settings.toml"))
            .unwrap();
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Sign the clean image with CreativeWork assertion (auto-generates thumbnail)
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions = Actions::new().add_action(created_action);
        builder.add_assertion(Actions::LABEL, &actions).unwrap();
        builder
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // Create a builder, add the signed image as ingredient, archive it
        let mut archive_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest.set_position(0);
        archive_builder
            .add_ingredient_from_stream(
                json!({ "title": "Parent", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest,
            )
            .unwrap();

        let mut archive_stream = Cursor::new(Vec::new());
        archive_builder.to_archive(&mut archive_stream).unwrap();

        // Create a new builder with thumbnail auto-generation disabled,
        // add the archive as ingredient, redact all thumbnails, sign
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Redacting thumbnails via archive".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive_stream.set_position(0);
        let ing = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive_stream,
            )
            .unwrap();
        let ing_label = ing.active_manifest().unwrap().to_owned();

        // Discover all thumbnail assertion labels from the ingredient manifest in the archive
        archive_stream.set_position(0);
        let archive_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive_stream)
            .unwrap();

        // Find all thumbnail assertion labels across all manifests in the archive
        let mut thumbnail_labels: Vec<String> = Vec::new();
        for manifest in archive_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels.is_empty(),
            "archive should contain at least one thumbnail"
        );

        // Build redaction URIs using the combiner's ingredient label
        let redaction_uris: Vec<String> = thumbnail_labels
            .iter()
            .map(|label| crate::jumbf::labels::to_assertion_uri(&ing_label, label))
            .collect();

        combiner.definition.redactions = Some(redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &redaction_uris {
            let redacted_action = Action::new("c2pa.redacted")
                .set_reason(C2paReason::PiiPresent)
                .set_parameter("redacted".to_owned(), uri.clone())
                .unwrap();
            redaction_actions = redaction_actions.add_action(redacted_action);
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("combiner sign");

        // Verify
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 1);

        // Actions + CreativeWork should survive (only thumbnails redacted)
        let parent = reader.get_manifest(&ing_label).unwrap();
        assert_eq!(
            parent.assertions().len(),
            2,
            "Actions and CreativeWork should survive thumbnail redaction"
        );

        // Verify no thumbnail in the reader JSON for the ingredient manifest
        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();
        let parent_json = &manifests[&ing_label];
        assert!(
            parent_json.get("thumbnail").is_none() || parent_json["thumbnail"].is_null(),
            "ingredient manifest should have no thumbnail after redaction"
        );

        // Verify the ingredient entry in the active manifest also has no thumbnail
        let active_json = &manifests[reader_json["active_manifest"].as_str().unwrap()];
        let ingredients_arr = active_json["ingredients"].as_array().unwrap();
        for ing_json in ingredients_arr {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry should have no thumbnail after redaction, got: {}",
                ing_json["thumbnail"]
            );
        }
    }

    /// Test for the case of assets where an ingredient thumbnail has a local resource ID
    /// rather than a fully qualified JUMBF URI.
    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_thumbnails_local_resource_id() {
        let _settings = Settings::new()
            .with_toml(include_str!("../tests/fixtures/test_settings.toml"))
            .unwrap();
        setup_logger();

        // Sign the clean image so it carries a manifest with an auto-generated thumbnail.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut signed = Cursor::new(Vec::new());

        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        parent_builder
            .add_assertion(Actions::LABEL, &Actions::new().add_action(created_action))
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut signed)
            .unwrap();

        // Read the signed image to discover the manifest label and thumbnail URIs.
        signed.set_position(0);
        let parent_reader = Reader::default()
            .with_stream("image/jpeg", &mut signed)
            .expect("read parent manifest");

        let parent_label = parent_reader
            .active_manifest()
            .unwrap()
            .label()
            .unwrap()
            .to_owned();

        // Collect claim thumbnail assertion labels from the parent manifest.
        let thumbnail_labels: Vec<String> = parent_reader
            .active_manifest()
            .unwrap()
            .assertion_references()
            .filter_map(|href| crate::jumbf::labels::assertion_label_from_uri(&href.url()))
            .filter(|label| label.starts_with("c2pa.thumbnail"))
            .collect();

        assert!(
            !thumbnail_labels.is_empty(),
            "parent manifest should contain at least one thumbnail assertion"
        );

        // Build redaction URIs targeting the parent manifest's thumbnails.
        let redaction_uris: Vec<String> = thumbnail_labels
            .iter()
            .map(|label| crate::jumbf::labels::to_assertion_uri(&parent_label, label))
            .collect();

        // Create a new manifest, add the signed JPEG directly as a `image/jpeg`
        // ingredient (NOT via archive).  This is the path that calls `maybe_add_thumbnail`
        // and stores a local resource ID (e.g. `xmp-iid-{uuid}.jpg`) as the thumb identifier.
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Redacting thumbnails (local resource ID)".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        signed.set_position(0);
        combiner
            .add_ingredient_from_stream(
                json!({ "title": "Parent", "relationship": "componentOf" }).to_string(),
                "image/jpeg",
                &mut signed,
            )
            .unwrap();

        combiner.definition.redactions = Some(redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &redaction_uris {
            let action = Action::new("c2pa.redacted")
                .set_reason(C2paReason::PiiPresent)
                .set_parameter("redacted".to_owned(), uri.clone())
                .unwrap();
            redaction_actions = redaction_actions.add_action(action);
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        // Sign and verify.
        let signer = test_signer(SigningAlg::Ps256);
        source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut output)
            .expect("combiner sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        // The ingredient manifest's thumbnail should be gone.
        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();
        let parent_json = &manifests[&parent_label];
        assert!(
            parent_json.get("thumbnail").is_none() || parent_json["thumbnail"].is_null(),
            "ingredient manifest should have no thumbnail after redaction, got: {}",
            parent_json["thumbnail"]
        );

        // The ingredient entry in the active manifest should also have no thumbnail.
        let active_label = reader_json["active_manifest"].as_str().unwrap();
        let active_json = &manifests[active_label];
        let ingredients_arr = active_json["ingredients"].as_array().unwrap();
        for ing_json in ingredients_arr {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry should have no thumbnail after redaction, got: {}",
                ing_json["thumbnail"]
            );
        }
    }

    #[test]
    fn test_redaction_assertion_two_ingredients_via_archive() {
        let _settings = Settings::new()
            .with_toml(include_str!("../tests/fixtures/test_settings.toml"))
            .unwrap();
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Sign the clean image with CreativeWork assertion
        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions = Actions::new().add_action(created_action);
        builder1.add_assertion(Actions::LABEL, &actions).unwrap();
        builder1
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .unwrap();

        // Archive dest1 as ingredient
        let mut archive_builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest1.set_position(0);
        archive_builder1
            .add_ingredient_from_stream(
                json!({ "title": "Parent 1", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest1,
            )
            .unwrap();

        let mut archive1_stream = Cursor::new(Vec::new());
        archive_builder1.to_archive(&mut archive1_stream).unwrap();

        // Sign the clean image again with CreativeWork assertion
        let mut source2 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest2 = Cursor::new(Vec::new());

        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action2 =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions2 = Actions::new().add_action(created_action2);
        builder2.add_assertion(Actions::LABEL, &actions2).unwrap();
        builder2
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Bob" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .unwrap();

        // Archive dest2 as ingredient
        let mut archive_builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest2.set_position(0);
        archive_builder2
            .add_ingredient_from_stream(
                json!({ "title": "Parent 2", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest2,
            )
            .unwrap();

        let mut archive2_stream = Cursor::new(Vec::new());
        archive_builder2.to_archive(&mut archive2_stream).unwrap();

        // New builder, add both archives as ingredients, redact CreativeWork from both
        let mut combiner = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Redacting from two archives".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive1_stream.set_position(0);
        let ing1 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 1", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive1_stream,
            )
            .unwrap();
        let ing1_label = ing1.active_manifest().unwrap().to_owned();

        archive2_stream.set_position(0);
        let ing2 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 2", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive2_stream,
            )
            .unwrap();
        let ing2_label = ing2.active_manifest().unwrap().to_owned();

        let redacted_uri1 = crate::jumbf::labels::to_assertion_uri(&ing1_label, ASSERTION_LABEL);
        let redacted_uri2 = crate::jumbf::labels::to_assertion_uri(&ing2_label, ASSERTION_LABEL);

        combiner.definition.redactions = Some(vec![redacted_uri1.clone(), redacted_uri2.clone()]);

        let redacted_action1 = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri1)
            .unwrap();
        let redacted_action2 = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri2)
            .unwrap();

        let actions = Actions::new()
            .add_action(redacted_action1)
            .add_action(redacted_action2);
        combiner.add_assertion(Actions::LABEL, &actions).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest1.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest1, &mut output)
            .expect("combiner sign");

        // Verify
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 2);

        let parent1 = reader.get_manifest(&ing1_label).unwrap();
        assert_eq!(
            parent1.assertions().len(),
            1,
            "ingredient 1 should have CreativeWork redacted"
        );

        let parent2 = reader.get_manifest(&ing2_label).unwrap();
        assert_eq!(
            parent2.assertions().len(),
            1,
            "ingredient 2 should have CreativeWork redacted"
        );
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_thumbnails_two_ingredients_via_archive() {
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Sign the clean image with CreativeWork (auto-generates thumbnail)
        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions = Actions::new().add_action(created_action);
        builder1.add_assertion(Actions::LABEL, &actions).unwrap();
        builder1
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .unwrap();

        // Archive dest1 as ingredient
        let mut archive_builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest1.set_position(0);
        archive_builder1
            .add_ingredient_from_stream(
                json!({ "title": "Parent 1", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest1,
            )
            .unwrap();

        let mut archive1_stream = Cursor::new(Vec::new());
        archive_builder1.to_archive(&mut archive1_stream).unwrap();

        // Sign the clean image again with CreativeWork (auto-generates thumbnail)
        let mut source2 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest2 = Cursor::new(Vec::new());

        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action2 =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        let actions2 = Actions::new().add_action(created_action2);
        builder2.add_assertion(Actions::LABEL, &actions2).unwrap();
        builder2
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Bob" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .unwrap();

        // Archive dest2 as ingredient
        let mut archive_builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        dest2.set_position(0);
        archive_builder2
            .add_ingredient_from_stream(
                json!({ "title": "Parent 2", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest2,
            )
            .unwrap();

        let mut archive2_stream = Cursor::new(Vec::new());
        archive_builder2.to_archive(&mut archive2_stream).unwrap();

        // New builder with thumbnail auto-generation disabled,
        // add both archives as ingredients, redact all thumbnails from both
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Redacting thumbnails from two archives".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive1_stream.set_position(0);
        let ing1 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 1", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive1_stream,
            )
            .unwrap();
        let ing1_label = ing1.active_manifest().unwrap().to_owned();

        archive2_stream.set_position(0);
        let ing2 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 2", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive2_stream,
            )
            .unwrap();
        let ing2_label = ing2.active_manifest().unwrap().to_owned();

        // Discover all thumbnail assertion labels from both archives
        archive1_stream.set_position(0);
        let archive1_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive1_stream)
            .unwrap();

        let mut thumbnail_labels1: Vec<String> = Vec::new();
        for manifest in archive1_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels1.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels1.is_empty(),
            "archive 1 should contain at least one thumbnail"
        );

        archive2_stream.set_position(0);
        let archive2_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive2_stream)
            .unwrap();

        let mut thumbnail_labels2: Vec<String> = Vec::new();
        for manifest in archive2_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels2.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels2.is_empty(),
            "archive 2 should contain at least one thumbnail"
        );

        // Build redaction URIs for all thumbnails from both ingredients
        let mut all_redaction_uris: Vec<String> = Vec::new();
        for label in &thumbnail_labels1 {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing1_label, label));
        }
        for label in &thumbnail_labels2 {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing2_label, label));
        }

        combiner.definition.redactions = Some(all_redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &all_redaction_uris {
            let redacted_action = Action::new("c2pa.redacted")
                .set_reason(C2paReason::PiiPresent)
                .set_parameter("redacted".to_owned(), uri.clone())
                .unwrap();
            redaction_actions = redaction_actions.add_action(redacted_action);
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest1.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest1, &mut output)
            .expect("combiner sign");

        // Verify
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 2);

        // Actions + CreativeWork should survive (only thumbnails redacted)
        let parent1 = reader.get_manifest(&ing1_label).unwrap();
        assert_eq!(
            parent1.assertions().len(),
            2,
            "ingredient 1: Actions and CreativeWork should survive thumbnail redaction"
        );

        let parent2 = reader.get_manifest(&ing2_label).unwrap();
        assert_eq!(
            parent2.assertions().len(),
            2,
            "ingredient 2: Actions and CreativeWork should survive thumbnail redaction"
        );

        // Verify no thumbnails in the reader JSON for either ingredient manifest
        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();

        let parent1_json = &manifests[&ing1_label];
        assert!(
            parent1_json.get("thumbnail").is_none() || parent1_json["thumbnail"].is_null(),
            "ingredient 1 should have no thumbnail after redaction"
        );

        let parent2_json = &manifests[&ing2_label];
        assert!(
            parent2_json.get("thumbnail").is_none() || parent2_json["thumbnail"].is_null(),
            "ingredient 2 should have no thumbnail after redaction"
        );

        // Verify the ingredient entries in the active manifest also have no thumbnails
        let active_json = &manifests[reader_json["active_manifest"].as_str().unwrap()];
        let ingredients_arr = active_json["ingredients"].as_array().unwrap();
        for ing_json in ingredients_arr {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry should have no thumbnail after redaction, got: {}",
                ing_json["thumbnail"]
            );
        }
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_combined_assertions_and_thumbnails() {
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Build parent + auto-generate thumbnail
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action =
            Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty);
        parent_builder
            .add_assertion(Actions::LABEL, &Actions::new().add_action(created_action))
            .unwrap();
        parent_builder
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // Read parent to discover manifest label and thumbnail URIs
        dest.set_position(0);
        let parent_reader = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .unwrap();

        let thumbnail_labels: Vec<String> = parent_reader
            .active_manifest()
            .unwrap()
            .assertion_references()
            .filter_map(|href| crate::jumbf::labels::assertion_label_from_uri(&href.url()))
            .filter(|label| label.starts_with("c2pa.thumbnail"))
            .collect();
        assert!(!thumbnail_labels.is_empty(), "parent should have thumbnail");

        // Build second builder
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Combined redaction".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        dest.set_position(0);
        let ing = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Parent", "relationship": "componentOf" }).to_string(),
                "image/jpeg",
                &mut dest,
            )
            .unwrap();
        let ing_label = ing.active_manifest().unwrap().to_owned();

        let cw_uri = crate::jumbf::labels::to_assertion_uri(&ing_label, ASSERTION_LABEL);
        let mut all_redaction_uris = vec![cw_uri.clone()];
        for label in &thumbnail_labels {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing_label, label));
        }
        combiner.definition.redactions = Some(all_redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &all_redaction_uris {
            redaction_actions = redaction_actions.add_action(
                Action::new("c2pa.redacted")
                    .set_reason(C2paReason::PiiPresent)
                    .set_parameter("redacted".to_owned(), uri.clone())
                    .unwrap(),
            );
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("combiner sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let parent = reader.get_manifest(&ing_label).unwrap();
        // Only Actions should survive... thumbnails should be gone
        assert_eq!(
            parent.assertions().len(),
            1,
            "only Actions should survive combined redaction"
        );
        assert!(
            parent
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "c2pa.actions.v2 should still be present"
        );
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label() == ASSERTION_LABEL),
            "CreativeWork should be redacted"
        );

        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();

        let parent_json = &manifests[&ing_label];
        assert!(
            parent_json.get("thumbnail").is_none() || parent_json["thumbnail"].is_null(),
            "parent manifest thumbnail should be null"
        );

        let active_label = reader_json["active_manifest"].as_str().unwrap();
        let active_json = &manifests[active_label];
        for ing_json in active_json["ingredients"].as_array().unwrap() {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry thumbnail should be null"
            );
        }
    }

    #[test]
    fn test_redaction_combined_two_ingredients_distinct_labels() {
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL1: &str = "stds.schema-org.CreativeWork";
        const ASSERTION_LABEL2: &str = "stds.schema-org.CreativeWork";

        // Build ingredient1:
        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Ingredient 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder1
            .add_assertion(
                Actions::LABEL,
                &Actions::new().add_action(
                    Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty),
                ),
            )
            .unwrap();
        builder1
            .add_assertion(
                ASSERTION_LABEL1,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .unwrap();

        // Build ingredient2
        let mut source2 = Cursor::new(TEST_IMAGE_CLOUD);
        let mut dest2 = Cursor::new(Vec::new());

        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Ingredient 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder2
            .add_assertion(
                Actions::LABEL,
                &Actions::new().add_action(
                    Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty),
                ),
            )
            .unwrap();
        builder2
            .add_assertion(
                ASSERTION_LABEL2,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Bob" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .unwrap();

        // Child builder: add both ingredients, redact things
        let mut combiner = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Two ingredients distinct labels".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        combiner.set_intent(BuilderIntent::Edit);

        dest1.set_position(0);
        let ing1 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Ingredient 1", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest1,
            )
            .unwrap();
        let ing1_label = ing1.active_manifest().unwrap().to_owned();

        dest2.set_position(0);
        let ing2 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Ingredient 2", "relationship": "componentOf" }).to_string(),
                "image/jpeg",
                &mut dest2,
            )
            .unwrap();
        let ing2_label = ing2.active_manifest().unwrap().to_owned();

        let uri1 = crate::jumbf::labels::to_assertion_uri(&ing1_label, ASSERTION_LABEL1);
        let uri2 = crate::jumbf::labels::to_assertion_uri(&ing2_label, ASSERTION_LABEL2);
        combiner.definition.redactions = Some(vec![uri1.clone(), uri2.clone()]);

        let actions = Actions::new()
            .add_action(
                Action::new("c2pa.redacted")
                    .set_reason(C2paReason::PiiPresent)
                    .set_parameter("redacted".to_owned(), uri1)
                    .unwrap(),
            )
            .add_action(
                Action::new("c2pa.redacted")
                    .set_reason(C2paReason::PiiPresent)
                    .set_parameter("redacted".to_owned(), uri2)
                    .unwrap(),
            );
        combiner.add_assertion(Actions::LABEL, &actions).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest1.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest1, &mut output)
            .expect("combiner sign");

        output.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        assert!(
            reader.manifests().len() > 2,
            "both ingredient chains should be present"
        );

        let parent1 = reader.get_manifest(&ing1_label).unwrap();
        assert!(
            !parent1
                .assertions()
                .iter()
                .any(|a| a.label() == ASSERTION_LABEL1),
            "ingredient 1 CreativeWork should be redacted"
        );
        assert!(
            parent1
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "ingredient 1 Actions should survive"
        );

        let parent2 = reader.get_manifest(&ing2_label).unwrap();
        assert!(
            !parent2
                .assertions()
                .iter()
                .any(|a| a.label() == ASSERTION_LABEL2),
            "ingredient 2 CreativeWork should be redacted"
        );
        assert!(
            parent2
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "ingredient 2 Actions should survive"
        );
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_combined_assertions_and_thumbnails_via_archive() {
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Build signed image with auto-thumbnail
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder
            .add_assertion(
                Actions::LABEL,
                &Actions::new().add_action(
                    Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty),
                ),
            )
            .unwrap();
        parent_builder
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        // Archive the signed image
        let mut archive_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        dest.set_position(0);
        archive_builder
            .add_ingredient_from_stream(
                json!({ "title": "Parent", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest,
            )
            .unwrap();
        let mut archive_stream = Cursor::new(Vec::new());
        archive_builder.to_archive(&mut archive_stream).unwrap();

        // Discover thumbnail labels from archive
        archive_stream.set_position(0);
        let archive_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive_stream)
            .unwrap();
        let mut thumbnail_labels: Vec<String> = Vec::new();
        for manifest in archive_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels.is_empty(),
            "archive should have thumbnail"
        );

        // Child builder: disable thumbnail, add archive, redact thumbnails
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Combined redaction via archive".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive_stream.set_position(0);
        let ing = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive_stream,
            )
            .unwrap();
        let ing_label = ing.active_manifest().unwrap().to_owned();

        let cw_uri = crate::jumbf::labels::to_assertion_uri(&ing_label, ASSERTION_LABEL);
        let mut all_redaction_uris = vec![cw_uri];
        for label in &thumbnail_labels {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing_label, label));
        }
        combiner.definition.redactions = Some(all_redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &all_redaction_uris {
            redaction_actions = redaction_actions.add_action(
                Action::new("c2pa.redacted")
                    .set_reason(C2paReason::PiiPresent)
                    .set_parameter("redacted".to_owned(), uri.clone())
                    .unwrap(),
            );
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("combiner sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 1);

        let parent = reader.get_manifest(&ing_label).unwrap();
        // Only actions should survive, thumbnails should be gone
        assert_eq!(
            parent.assertions().len(),
            1,
            "only Actions should survive combined archive redaction"
        );
        assert!(
            parent
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "c2pa.actions.v2 should still be present"
        );
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label() == ASSERTION_LABEL),
            "CreativeWork should be redacted"
        );

        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();

        let parent_json = &manifests[&ing_label];
        assert!(
            parent_json.get("thumbnail").is_none() || parent_json["thumbnail"].is_null(),
            "parent manifest thumbnail should be null"
        );

        let active_label = reader_json["active_manifest"].as_str().unwrap();
        let active_json = &manifests[active_label];
        for ing_json in active_json["ingredients"].as_array().unwrap() {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry thumbnail should be null"
            );
        }
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redaction_combined_assertions_and_thumbnails_two_archives() {
        setup_logger();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Build first signed image
        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder1
            .add_assertion(
                Actions::LABEL,
                &Actions::new().add_action(
                    Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty),
                ),
            )
            .unwrap();
        builder1
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Alice" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .unwrap();

        // Archive first image
        let mut archive_builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        dest1.set_position(0);
        archive_builder1
            .add_ingredient_from_stream(
                json!({ "title": "Parent 1", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest1,
            )
            .unwrap();
        let mut archive1_stream = Cursor::new(Vec::new());
        archive_builder1.to_archive(&mut archive1_stream).unwrap();

        // Build second signed image
        let mut source2 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest2 = Cursor::new(Vec::new());

        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder2
            .add_assertion(
                Actions::LABEL,
                &Actions::new().add_action(
                    Action::new(c2pa_action::CREATED).set_source_type(DigitalSourceType::Empty),
                ),
            )
            .unwrap();
        builder2
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [{ "@type": "Person", "name": "Bob" }]
                }),
            )
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .unwrap();

        // Archive second image
        let mut archive_builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive container 2".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        dest2.set_position(0);
        archive_builder2
            .add_ingredient_from_stream(
                json!({ "title": "Parent 2", "relationship": "parentOf" }).to_string(),
                "image/jpeg",
                &mut dest2,
            )
            .unwrap();
        let mut archive2_stream = Cursor::new(Vec::new());
        archive_builder2.to_archive(&mut archive2_stream).unwrap();

        // Discover thumbnails from both archives
        archive1_stream.set_position(0);
        let archive1_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive1_stream)
            .unwrap();
        let mut thumbnail_labels1: Vec<String> = Vec::new();
        for manifest in archive1_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels1.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels1.is_empty(),
            "archive 1 should have thumbnail"
        );

        archive2_stream.set_position(0);
        let archive2_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive2_stream)
            .unwrap();
        let mut thumbnail_labels2: Vec<String> = Vec::new();
        for manifest in archive2_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail") {
                        thumbnail_labels2.push(label);
                    }
                }
            }
        }
        assert!(
            !thumbnail_labels2.is_empty(),
            "archive 2 should have thumbnail"
        );

        // Child builder: disable thumbnail, add both archives, redact CreativeWork + thumbnails
        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Combined redaction from two archives".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive1_stream.set_position(0);
        let ing1 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 1", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive1_stream,
            )
            .unwrap();
        let ing1_label = ing1.active_manifest().unwrap().to_owned();

        archive2_stream.set_position(0);
        let ing2 = combiner
            .add_ingredient_from_stream(
                json!({ "title": "Archived Parent 2", "relationship": "componentOf" }).to_string(),
                "application/c2pa",
                &mut archive2_stream,
            )
            .unwrap();
        let ing2_label = ing2.active_manifest().unwrap().to_owned();

        let mut all_redaction_uris: Vec<String> = Vec::new();
        all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(
            &ing1_label,
            ASSERTION_LABEL,
        ));
        for label in &thumbnail_labels1 {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing1_label, label));
        }
        all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(
            &ing2_label,
            ASSERTION_LABEL,
        ));
        for label in &thumbnail_labels2 {
            all_redaction_uris.push(crate::jumbf::labels::to_assertion_uri(&ing2_label, label));
        }
        combiner.definition.redactions = Some(all_redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &all_redaction_uris {
            redaction_actions = redaction_actions.add_action(
                Action::new("c2pa.redacted")
                    .set_reason(C2paReason::PiiPresent)
                    .set_parameter("redacted".to_owned(), uri.clone())
                    .unwrap(),
            );
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        dest1.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest1, &mut output)
            .expect("combiner sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 2);

        // Each parent: only Actions survives (CreativeWork + thumbnails redacted)
        let parent1 = reader.get_manifest(&ing1_label).unwrap();
        assert_eq!(
            parent1.assertions().len(),
            1,
            "parent 1: only Actions should survive"
        );
        assert!(
            parent1
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "parent 1 Actions should still be present"
        );

        let parent2 = reader.get_manifest(&ing2_label).unwrap();
        assert_eq!(
            parent2.assertions().len(),
            1,
            "parent 2: only Actions should survive"
        );
        assert!(
            parent2
                .assertions()
                .iter()
                .any(|a| a.label().starts_with("c2pa.actions")),
            "parent 2 Actions should still be present"
        );

        let reader_json: serde_json::Value = serde_json::from_str(&reader.json()).unwrap();
        let manifests = reader_json["manifests"].as_object().unwrap();

        let parent1_json = &manifests[&ing1_label];
        assert!(
            parent1_json.get("thumbnail").is_none() || parent1_json["thumbnail"].is_null(),
            "parent 1 manifest thumbnail should be null"
        );

        let parent2_json = &manifests[&ing2_label];
        assert!(
            parent2_json.get("thumbnail").is_none() || parent2_json["thumbnail"].is_null(),
            "parent 2 manifest thumbnail should be null"
        );

        let active_label = reader_json["active_manifest"].as_str().unwrap();
        let active_json = &manifests[active_label];
        for ing_json in active_json["ingredients"].as_array().unwrap() {
            assert!(
                ing_json.get("thumbnail").is_none() || ing_json["thumbnail"].is_null(),
                "ingredient entry thumbnail should be null"
            );
        }
    }

    #[test]
    /// this first creates a manifest with an assertion we will later redact
    /// then creates an update manifest that redacts the assertion
    fn test_redaction2() {
        setup_logger();
        let context = test_context().into_shared();
        // the label of the assertion we are going to redact
        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());

        let definition = ManifestDefinition {
            claim_version: Some(2),
            title: Some("Redacted claim".to_string()),
            ..Default::default()
        };
        let mut builder = Builder {
            definition,
            ..Default::default()
        };

        // Create a parent with a c2pa_action type assertion.
        let created_action = crate::assertions::Action::new(c2pa_action::CREATED)
            .set_source_type(DigitalSourceType::Empty);

        let actions = crate::assertions::Actions::new().add_action(created_action);
        builder.add_assertion(Actions::LABEL, &actions).unwrap();

        builder
            .add_assertion(
                ASSERTION_LABEL,
                &json!({
                    "@context": "https://schema.org",
                    "@type": "CreativeWork",
                    "author": [
                        {
                            "@type": "Person",
                            "name": "Joe Bloggs"
                        }
                    ]
                }),
            )
            .unwrap();

        // sign the Builder and write it to the output stream
        let signer = test_signer(SigningAlg::Ps256);
        let _manifest_data = builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest1)
            .unwrap();

        dest1.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream("jpeg", &mut dest1)
            .expect("from_bytes");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        let parent_manifest_label = reader.active_label().unwrap();

        // We now have the assertion we want to react from, now lets add an update manifest and redact
        let definition = ManifestDefinition {
            claim_version: Some(2),
            title: Some("Redacting claim".to_string()),
            ..Default::default()
        };

        let mut builder2 = Builder {
            definition,
            ..Default::default()
        };

        builder2.set_intent(BuilderIntent::Update);
        // rewind our new asset stream so we can add it as an ingredient
        dest1.set_position(0);

        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, ASSERTION_LABEL);

        let redacted_action = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();

        let actions = Actions::new().add_action(redacted_action);

        builder2.definition.redactions = Some(vec![redacted_uri]);

        builder2.add_assertion(Actions::LABEL, &actions).unwrap();

        let signer = test_signer(SigningAlg::Ps256);

        // rewind our first asset stream again
        dest1.set_position(0);

        // Embed a manifest using the signer.
        let mut output = Cursor::new(Vec::new());
        builder2
            .sign(signer.as_ref(), "jpeg", &mut dest1, &mut output)
            .expect("builder sign");

        output.set_position(0);
        //std::fs::write("redaction2.jpg", output.get_ref()).unwrap();

        let reader = Reader::from_shared_context(&context)
            .with_stream("jpeg", &mut output)
            .expect("from_bytes");
        //println!("{reader}");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        let m = reader.active_manifest().unwrap();
        assert_eq!(m.ingredients().len(), 1);
        let parent = reader.get_manifest(parent_manifest_label).unwrap();
        assert_eq!(parent.assertions().len(), 1);
    }

    /// Redacting a parent's claim thumbnail can't leave a dangling
    /// HashedUri in the ingredient assertion or produce assertion.missing errors.
    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redact_claim_thumbnail_via_update() {
        setup_logger();

        // Start from an image and sign to prepare a test asset
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent with thumbnail".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let created_action = crate::assertions::Action::new(c2pa_action::CREATED)
            .set_source_type(DigitalSourceType::Empty);
        let actions = crate::assertions::Actions::new().add_action(created_action);
        builder.add_assertion(Actions::LABEL, &actions).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .unwrap();

        dest.set_position(0);
        let parent_reader = Reader::default()
            .with_stream("jpeg", &mut dest)
            .expect("read parent");
        assert_eq!(parent_reader.validation_state(), ValidationState::Trusted);
        let parent_manifest_label = parent_reader.active_label().unwrap().to_string();
        let parent_manifest = parent_reader.active_manifest().unwrap();
        assert!(parent_manifest.thumbnail_ref().is_some(),);

        // Create an update manifest that redacts the parent's thumbnail.
        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Thumbnail redact".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder2.set_intent(BuilderIntent::Update);

        let thumbnail_label = parent_manifest
            .assertion_references()
            .find(|href| href.url().contains("c2pa.thumbnail"))
            .expect("parent should have a thumbnail assertion")
            .url();
        let thumbnail_assertion_label =
            crate::jumbf::labels::assertion_label_from_uri(&thumbnail_label)
                .expect("should extract assertion label");
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(
            &parent_manifest_label,
            &thumbnail_assertion_label,
        );

        builder2.definition.redactions = Some(vec![redacted_uri.clone()]);

        let redacted_action = Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri)
            .unwrap();
        let actions = Actions::new().add_action(redacted_action);
        builder2.add_assertion(Actions::LABEL, &actions).unwrap();

        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        builder2
            .sign(signer.as_ref(), "jpeg", &mut dest, &mut output)
            .expect("redaction sign");

        // Verify: no dangling references, no validation errors.
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read result");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let parent = reader.get_manifest(&parent_manifest_label).unwrap();
        assert!(
            parent.thumbnail_ref().is_none(),
            "parent's claim thumbnail should have been redacted"
        );

        let active = reader.active_manifest().unwrap();
        assert_eq!(active.ingredients().len(), 1);
        let ingredient = &active.ingredients()[0];
        assert!(ingredient.thumbnail_ref().is_none());

        let has_assertion_missing = ingredient.validation_status().is_some_and(|statuses| {
            statuses
                .iter()
                .any(|s| s.code() == crate::validation_status::ASSERTION_MISSING)
        });
        assert!(!has_assertion_missing);
    }

    #[test]
    fn test_redact_actions_returns_invalid_redaction() {
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();

        // Try to redact the actions assertion, which is not allowed per the spec.
        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, "c2pa.actions");

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionInvalidRedaction)));
    }

    #[test]
    fn test_redact_nonexistent_assertion_returns_not_found() {
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();

        // Try to redact an assertion that doesn't exist in the parent manifest.
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(
            parent_manifest_label,
            "stds.schema-org.DoesNotExist",
        );

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    #[test]
    fn test_redact_databox_thumbnail() {
        let context = test_context();

        // Step 1: Build a v1 manifest with an ingredient that has a thumbnail.
        // In a v1 claim, the ingredient thumbnail is stored in a databox, and
        // we need that to verify that redaction in this case. The Builder can
        // no longer sign v1 claims, so go through the claim and store directly.
        let mut parent_source = Cursor::new(TEST_IMAGE);
        let mut clean_source = Cursor::new(TEST_IMAGE_CLEAN);

        // Add an ingredient with an explicit thumbnail so it ends up in a databox
        let mut ingredient = Ingredient::from_json(&parent_json()).unwrap();
        ingredient = ingredient
            .with_stream("image/jpeg", &mut parent_source, &context)
            .unwrap();
        ingredient
            .set_thumbnail("image/jpeg", TEST_THUMBNAIL.to_vec())
            .unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        let shared_context = Arc::new(test_context());
        let mut v1_claim =
            Claim::new("v1 parent", Some("contentauth"), 1).with_context(shared_context.clone());
        ingredient
            .add_to_claim(&mut v1_claim, None, None, &shared_context)
            .unwrap();
        let mut v1_store = Store::from_context(&shared_context);
        v1_store.commit_claim(v1_claim).unwrap();

        let mut v1_output = Cursor::new(Vec::new());
        v1_store
            .save_to_stream(
                "image/jpeg",
                &mut clean_source,
                &mut v1_output,
                signer.as_ref(),
                &shared_context,
            )
            .expect("v1 store sign");

        // Verify the v1 asset has a databox thumbnail in the ingredient
        v1_output.set_position(0);
        let v1_reader = Reader::from_context(test_context())
            .with_stream("image/jpeg", &mut v1_output)
            .expect("read v1");
        let v1_manifest = v1_reader.active_manifest().unwrap();
        assert_eq!(v1_manifest.claim_version(), Some(1));
        let v1_ingredient = &v1_manifest.ingredients()[0];
        assert!(
            v1_ingredient
                .thumbnail_ref()
                .unwrap()
                .identifier
                .contains("c2pa.databoxes"),
            "v1 ingredient thumbnail should be in a databox"
        );

        // Step 2: Use the v1 asset as a parent and redact the databox thumbnail.
        let parent_manifest_label = v1_reader.active_label().unwrap();
        let redacted_uri = crate::jumbf::labels::to_databox_uri(parent_manifest_label, "c2pa.data");

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone()]);

        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        builder.add_action(redacted_action).unwrap();

        let mut output = Cursor::new(Vec::new());
        v1_output.set_position(0);
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut v1_output, &mut output)
            .expect("redaction builder sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .expect("from_bytes");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);

        let m = reader.active_manifest().unwrap();
        assert_eq!(m.ingredients().len(), 1);

        // Verify the ingredient no longer has a thumbnail pointing to a databox
        let ingredient = &m.ingredients()[0];
        assert!(
            ingredient.thumbnail_ref().is_none()
                || !ingredient
                    .thumbnail_ref()
                    .unwrap()
                    .identifier
                    .contains("c2pa.databoxes"),
            "ingredient thumbnail should not reference a databox after redaction"
        );
    }

    #[test]
    fn test_redact_data_hash_returns_invalid_redaction() {
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();

        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, "c2pa.hash.data");

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionInvalidRedaction)));
    }

    #[test]
    fn test_redact_box_hash_returns_invalid_redaction() {
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();

        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, "c2pa.hash.boxes");

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionInvalidRedaction)));
    }

    #[test]
    fn test_redact_bmff_hash_returns_invalid_redaction() {
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();

        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, "c2pa.hash.bmff");

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionInvalidRedaction)));
    }

    #[test]
    fn test_redact_empty_uri_returns_not_found() {
        let mut input = Cursor::new(TEST_IMAGE);

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![String::new()]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    #[test]
    fn test_redact_malformed_uri_returns_not_found() {
        let mut input = Cursor::new(TEST_IMAGE);

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec!["not-a-jumbf-uri".to_string()]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    #[test]
    fn test_redact_wrong_manifest_label_returns_not_found() {
        let mut input = Cursor::new(TEST_IMAGE);

        let _parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");

        // Build a URI whose assertion label is real but manifest label is fabricated.
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(
            "urn:uuid:00000000-0000-0000-0000-000000000000",
            "stds.schema-org.CreativeWork",
        );

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri]);

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    #[test]
    fn test_redact_assertion_existing_in_other_ingredient_no_criss_cross() {
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Build ingredient 1, has CreativeWork assertion.
        let mut source1 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest1 = Cursor::new(Vec::new());
        let mut builder1 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Has Assertion".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder1.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        builder1
            .add_assertion_json(
                ASSERTION_LABEL,
                &serde_json::json!({"@context": "https://schema.org", "@type": "CreativeWork"}),
            )
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        builder1
            .sign(signer.as_ref(), "image/jpeg", &mut source1, &mut dest1)
            .expect("sign1");

        // Build ingredient 2, no CreativeWork assertion.
        let mut source2 = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest2 = Cursor::new(Vec::new());
        let mut builder2 = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("No Assertion".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        builder2.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        builder2
            .sign(signer.as_ref(), "image/jpeg", &mut source2, &mut dest2)
            .expect("sign2");

        // Read ingredient 2 to get its manifest label.
        dest2.set_position(0);
        let reader2 = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut dest2)
            .expect("read2");
        let ing2_label = reader2.active_label().unwrap().to_string();

        // Now build a final manifest using ingredient 1 as parent, but request
        // redaction of CreativeWork pointing to ingredient 2.
        dest1.set_position(0);
        let bogus_uri = crate::jumbf::labels::to_assertion_uri(&ing2_label, ASSERTION_LABEL);

        let mut final_input = Cursor::new(TEST_IMAGE_CLEAN);
        let mut final_output = Cursor::new(Vec::new());
        let mut final_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Final".to_string()),
                redactions: Some(vec![bogus_uri]),
                ..Default::default()
            },
            ..Default::default()
        };
        final_builder.set_intent(BuilderIntent::Edit);
        let mut parent = Ingredient::from_json(&parent_json()).unwrap();
        parent = parent
            .with_stream("image/jpeg", &mut dest1, &context)
            .unwrap();
        final_builder.add_ingredient(parent);

        let result = final_builder.sign(
            signer.as_ref(),
            "image/jpeg",
            &mut final_input,
            &mut final_output,
        );
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    /// End-to-end redaction against a claim that went through sign -> load,
    /// so the assertion store is the loader-normalized one that
    /// `redact_assertion` sees when looking for assertions to redact.
    ///
    /// Runs against an ingredient holding `com.example.test` and `com.example.test__1`:
    ///   1. redacting the `__1` URI must leave the base assertion, and
    ///   2. redacting the un-suffixed URI must leave the `__1` assertion.
    #[test]
    fn test_redact_assertion_instance_label_end_to_end() {
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL: &str = "com.example.test";

        let signer = test_signer(SigningAlg::Ps256);

        // Sign an ingredient with two assertions sharing a label, so the second is stored
        // as `__1`.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut ingredient_stream = Cursor::new(Vec::new());
        let mut ingredient_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Two Assertions".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        ingredient_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        for n in 1..=2 {
            ingredient_builder
                .add_assertion_json(ASSERTION_LABEL, &serde_json::json!({ "n": n }))
                .unwrap();
        }
        ingredient_builder
            .sign(
                signer.as_ref(),
                "image/jpeg",
                &mut source,
                &mut ingredient_stream,
            )
            .expect("sign ingredient");

        ingredient_stream.set_position(0);
        let ingredient_reader = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut ingredient_stream)
            .expect("read ingredient");
        let ingredient_label = ingredient_reader.active_label().unwrap().to_string();

        // (redacted label, `n` of the instance expected to survive)
        for (redacted_label, surviving_n) in [
            (format!("{ASSERTION_LABEL}__1"), 1),
            (ASSERTION_LABEL.to_string(), 2),
        ] {
            let redacted_uri =
                crate::jumbf::labels::to_assertion_uri(&ingredient_label, &redacted_label);

            ingredient_stream.set_position(0);
            let mut final_input = Cursor::new(TEST_IMAGE_CLEAN);
            let mut final_output = Cursor::new(Vec::new());
            let mut final_builder = Builder {
                definition: ManifestDefinition {
                    claim_version: Some(2),
                    title: Some("Final".to_string()),
                    redactions: Some(vec![redacted_uri.clone()]),
                    ..Default::default()
                },
                ..Default::default()
            };
            final_builder.set_intent(BuilderIntent::Edit);
            let mut parent = Ingredient::from_json(&parent_json()).unwrap();
            parent = parent
                .with_stream("image/jpeg", &mut ingredient_stream, &context)
                .unwrap();
            final_builder.add_ingredient(parent);
            final_builder
                .sign(
                    signer.as_ref(),
                    "image/jpeg",
                    &mut final_input,
                    &mut final_output,
                )
                .expect("sign with redaction");

            final_output.set_position(0);
            let reader = Reader::from_shared_context(&context)
                .with_stream("image/jpeg", &mut final_output)
                .expect("read redacted output");

            // Exactly the other instance survives, which pins both that the redaction
            // applied and that it removed the right one.
            let remaining: Vec<_> = reader
                .get_manifest(&ingredient_label)
                .expect("ingredient manifest present")
                .assertions()
                .iter()
                .filter(|a| a.label() == ASSERTION_LABEL)
                .filter_map(|a| a.to_assertion::<serde_json::Value>().ok())
                .map(|v| v["n"].clone())
                .collect();
            assert_eq!(
                remaining,
                [serde_json::json!(surviving_n)],
                "redacting {redacted_label} must leave exactly instance n={surviving_n}"
            );
        }
    }

    /// End-to-end redaction flow redacting one thumbnail from one ingredient (not both).
    #[test]
    fn test_redact_one_ingredient_thumbnail_end_to_end() -> Result<()> {
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context = Context::new().with_settings(settings)?.into_shared();
        let signer = test_signer(SigningAlg::Ps256);

        let make_archive = |id: &str, title: &str| -> Result<Vec<u8>> {
            let mut builder = Builder::from_shared_context(&context)
                .with_definition(r#"{"title": "Producer manifest"}"#)?;
            builder.add_ingredient_from_stream(
                json!({"title": title, "format": "image/jpeg", "relationship": "componentOf", "label": id})
                    .to_string(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
            )?;
            let mut archive = Cursor::new(Vec::new());
            builder.write_ingredient_archive(id, &mut archive)?;
            Ok(archive.into_inner())
        };

        // Each ingredient is linked to its own `c2pa.placed` action.
        let mut signing_builder = Builder::from_shared_context(&context).with_definition(
            json!({
                "title": "Two placed ingredients",
                "assertions": [{
                    "label": "c2pa.actions.v2",
                    "data": { "actions": [
                        { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing-a"] } },
                        { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing-b"] } },
                    ]}
                }]
            })
            .to_string(),
        )?;
        signing_builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        for (id, title) in [("ing-a", "Ingredient A"), ("ing-b", "Ingredient B")] {
            let archive = make_archive(id, title)?;
            signing_builder.add_ingredient_from_archive(&mut Cursor::new(archive))?;
        }

        let mut ingredient_stream = Cursor::new(Vec::new());
        signing_builder.sign(
            signer.as_ref(),
            "image/jpeg",
            &mut Cursor::new(TEST_IMAGE),
            &mut ingredient_stream,
        )?;

        ingredient_stream.rewind()?;
        let ingredient_reader = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut ingredient_stream)?;
        let ingredient_label = ingredient_reader.active_label().unwrap().to_string();

        let thumbnail_ids = |manifest: &crate::Manifest| -> Vec<Option<String>> {
            manifest
                .ingredients()
                .iter()
                .map(|i| i.thumbnail_ref().map(|t| t.identifier.clone()))
                .collect()
        };

        // Two distinct placed actions, each referencing a different ingredient,
        // and each ingredient carrying its own thumbnail.
        let signed_manifest = ingredient_reader
            .active_manifest()
            .expect("active manifest");

        let signed_thumbnails = thumbnail_ids(signed_manifest);
        let thumbnail_suffixes: Vec<&str> = signed_thumbnails
            .iter()
            .map(|t| {
                t.as_deref()
                    .and_then(|t| t.split("/c2pa.assertions/").nth(1))
                    .expect("each ingredient should have a thumbnail")
            })
            .collect();
        assert_eq!(
            thumbnail_suffixes,
            ["c2pa.thumbnail.ingredient", "c2pa.thumbnail.ingredient__1"],
            "expected each ingredient to link its own thumbnail instance"
        );

        // (redacted thumbnail label, index of the ingredient that loses its thumbnail)
        for (redacted_label, redacted_index) in [
            ("c2pa.thumbnail.ingredient__1", 1),
            ("c2pa.thumbnail.ingredient", 0),
        ] {
            let redacted_uri =
                crate::jumbf::labels::to_assertion_uri(&ingredient_label, redacted_label);

            ingredient_stream.rewind()?;
            let mut final_output = Cursor::new(Vec::new());
            let mut final_builder = Builder::from_shared_context(&context).with_definition(
                json!({"title": "Final", "redactions": [redacted_uri]}).to_string(),
            )?;
            final_builder.set_intent(BuilderIntent::Edit);
            final_builder.add_ingredient(Ingredient::from_json(&parent_json())?.with_stream(
                "image/jpeg",
                &mut ingredient_stream,
                &context,
            )?);
            final_builder.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
                &mut final_output,
            )?;

            final_output.rewind()?;
            let reader = Reader::from_shared_context(&context)
                .with_stream("image/jpeg", &mut final_output)?;
            let redacted_manifest = reader
                .get_manifest(&ingredient_label)
                .expect("ingredient manifest should still be present");

            // Only the targeted ingredient loses its thumbnail: the other keeps its own.
            let mut expected = signed_thumbnails.clone();
            expected[redacted_index] = None;
            assert_eq!(
                thumbnail_ids(redacted_manifest),
                expected,
                "redacting {redacted_label} must only remove ingredient {redacted_index}'s thumbnail"
            );
        }

        Ok(())
    }

    /// Tests label normalization,
    /// which redaction relies on when looking for redaction URIs.
    #[test]
    fn test_signing_label_normalization() {
        setup_logger();

        let signer = test_signer(SigningAlg::Ps256);

        for label in ["com.example.a__b", "com.example.another__manifest__box"] {
            let mut source = Cursor::new(TEST_IMAGE_CLEAN);
            let mut dest = Cursor::new(Vec::new());
            let mut builder = Builder {
                definition: ManifestDefinition {
                    claim_version: Some(2),
                    title: Some("Lossy Label".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            };
            builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
            builder
                .add_assertion_json(label, &serde_json::json!({"x": 1}))
                .unwrap();

            let result = builder.sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest);
            assert!(
                matches!(&result, Err(Error::AssertionMissing { url }) if url == label),
                "expected AssertionMissing({label}), got {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn test_redact_duplicate_uri_in_redactions() {
        // Documents behavior when same URI appears twice in `redactions`.
        // First pass redacts the assertion, second pass cannot find it but the
        // post-sign check only verifies each requested redaction is present
        // in `claim.redactions()`, which dedupes naturally, so succeeds.
        let mut input = Cursor::new(TEST_IMAGE);

        let parent = Reader::default()
            .with_stream("image/jpeg", &mut input)
            .expect("from_stream");
        let parent_manifest_label = parent.active_label().unwrap();
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(
            parent_manifest_label,
            "stds.schema-org.CreativeWork",
        );

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone(), redacted_uri.clone()]);

        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri)
            .unwrap();
        builder.add_action(redacted_action).unwrap();

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        let result = builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output);
        // Either succeeds (dedupe-tolerant) or returns AssertionRedactionNotFound
        // for the second pass.
        match result {
            Ok(_) => {
                output.set_position(0);
                let reader = Reader::default()
                    .with_stream("image/jpeg", &mut output)
                    .expect("from_bytes");
                assert_eq!(reader.validation_state(), ValidationState::Trusted);
            }
            Err(Error::AssertionRedactionNotFound) => {
                // Acceptable, second iteration could not re-redact.
            }
            Err(e) => unreachable!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn test_redact_user_cbor_assertion() {
        let context = test_context();

        const CUSTOM_LABEL: &str = "org.example.cbor";

        // Step 1: sign a parent with a custom CBOR assertion.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("CBOR Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        parent_builder
            .add_assertion(CUSTOM_LABEL, &serde_json::json!({"key": "value", "n": 42}))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .expect("parent sign");

        // Step 2: read parent manifest label.
        dest.set_position(0);
        let parent_reader = Reader::from_context(context)
            .with_stream("image/jpeg", &mut dest)
            .expect("read parent");
        let parent_manifest_label = parent_reader.active_label().unwrap();
        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, CUSTOM_LABEL);

        // Step 3: redact via update manifest.
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        builder.add_action(redacted_action).unwrap();
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("redact sign");

        // Step 4: verify CBOR assertion gone.
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .expect("from_bytes");
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Trusted | ValidationState::Valid
        ));
        let parent = reader.get_manifest(parent_manifest_label).unwrap();
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label().contains(CUSTOM_LABEL)),
            "custom CBOR assertion should be redacted"
        );
    }

    #[test]
    fn test_redact_user_json_assertion() {
        let context = test_context();

        const CUSTOM_LABEL: &str = "org.example.json";

        // Step 1: sign a parent with a custom JSON assertion.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("JSON Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        parent_builder
            .add_assertion_json(CUSTOM_LABEL, &serde_json::json!({"hello": "world"}))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .expect("parent sign");

        // Step 2: read parent manifest label.
        dest.set_position(0);
        let parent_reader = Reader::from_context(context)
            .with_stream("image/jpeg", &mut dest)
            .expect("read parent");
        let parent_manifest_label = parent_reader.active_label().unwrap();
        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(parent_manifest_label, CUSTOM_LABEL);

        // Step 3: redact via update manifest.
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Edit);
        builder.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        builder.add_action(redacted_action).unwrap();
        builder
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("redact sign");

        // Step 4: verify JSON assertion gone.
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .expect("from_bytes");
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Trusted | ValidationState::Valid
        ));
        let parent = reader.get_manifest(parent_manifest_label).unwrap();
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label().contains(CUSTOM_LABEL)),
            "custom JSON assertion should be redacted"
        );
    }

    #[test]
    fn test_redact_in_three_deep_ingredient_chain() {
        // grandparent (with assertion) -> parent (uses grandparent as ingredient)
        // -> final builder (uses parent as ingredient, redacts grandparent's assertion).
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Step 1: grandparent.
        let mut gp_source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut gp_dest = Cursor::new(Vec::new());
        let mut gp_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Grandparent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        gp_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        gp_builder
            .add_assertion_json(
                ASSERTION_LABEL,
                &serde_json::json!({"@context": "https://schema.org", "@type": "CreativeWork"}),
            )
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        gp_builder
            .sign(signer.as_ref(), "image/jpeg", &mut gp_source, &mut gp_dest)
            .expect("gp sign");

        // Read grandparent manifest label.
        gp_dest.set_position(0);
        let gp_reader = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut gp_dest)
            .expect("gp read");
        let gp_label = gp_reader.active_label().unwrap().to_string();

        // Step 2: parent, uses grandparent as ingredient.
        gp_dest.set_position(0);
        let mut p_source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut p_dest = Cursor::new(Vec::new());
        let mut p_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        p_builder.set_intent(BuilderIntent::Edit);
        let mut gp_ingredient = Ingredient::from_json(&parent_json()).unwrap();
        gp_ingredient = gp_ingredient
            .with_stream("image/jpeg", &mut gp_dest, &context)
            .unwrap();
        p_builder.add_ingredient(gp_ingredient);
        p_builder
            .sign(signer.as_ref(), "image/jpeg", &mut p_source, &mut p_dest)
            .expect("p sign");

        // Step 3: final, uses parent as ingredient, redacts grandparent's assertion.
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(&gp_label, ASSERTION_LABEL);

        p_dest.set_position(0);
        let mut final_input = Cursor::new(TEST_IMAGE_CLEAN);
        let mut final_output = Cursor::new(Vec::new());
        let mut final_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Final".to_string()),
                redactions: Some(vec![redacted_uri.clone()]),
                ..Default::default()
            },
            ..Default::default()
        };
        final_builder.set_intent(BuilderIntent::Edit);
        let mut p_ingredient = Ingredient::from_json(&parent_json()).unwrap();
        p_ingredient = p_ingredient
            .with_stream("image/jpeg", &mut p_dest, &context)
            .unwrap();
        final_builder.add_ingredient(p_ingredient);

        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        final_builder.add_action(redacted_action).unwrap();

        final_builder
            .sign(
                signer.as_ref(),
                "image/jpeg",
                &mut final_input,
                &mut final_output,
            )
            .expect("final sign");

        // Verify: grandparent assertion gone, validation OK.
        final_output.set_position(0);
        let reader = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut final_output)
            .expect("read final");
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Trusted | ValidationState::Valid
        ));
        let gp = reader.get_manifest(&gp_label).unwrap();
        assert!(
            !gp.assertions()
                .iter()
                .any(|a| a.label().contains(ASSERTION_LABEL)),
            "grandparent CreativeWork assertion should be redacted in 3-deep chain"
        );
    }

    #[test]
    fn test_redact_already_redacted_assertion() {
        // Sign A with redaction X applied (X is now gone in A's chain).
        // Then sign B with A as ingredient and request redaction of X again.
        setup_logger();
        let context = test_context().into_shared();

        const ASSERTION_LABEL: &str = "stds.schema-org.CreativeWork";

        // Step 1: TEST_IMAGE has CreativeWork assertion. Redact it in manifest A.
        let mut input_a = Cursor::new(TEST_IMAGE);
        let parent_a = Reader::from_shared_context(&context)
            .with_stream("image/jpeg", &mut input_a)
            .expect("read a");
        let parent_a_label = parent_a.active_label().unwrap().to_string();
        let redacted_uri = crate::jumbf::labels::to_assertion_uri(&parent_a_label, ASSERTION_LABEL);

        let mut builder_a = Builder::default();
        builder_a.set_intent(BuilderIntent::Edit);
        builder_a.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        builder_a.add_action(redacted_action).unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        let mut output_a = Cursor::new(Vec::new());
        builder_a
            .sign(signer.as_ref(), "image/jpeg", &mut input_a, &mut output_a)
            .expect("sign a");

        // Step 2: try to redact the same URI again with B taking A as ingredient.
        output_a.set_position(0);
        let mut builder_b = Builder::default();
        builder_b.set_intent(BuilderIntent::Edit);
        builder_b.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action_b = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        builder_b.add_action(redacted_action_b).unwrap();
        let mut output_b = Cursor::new(Vec::new());
        let result = builder_b.sign(signer.as_ref(), "image/jpeg", &mut output_a, &mut output_b);
        assert!(matches!(result, Err(Error::AssertionRedactionNotFound)));
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redact_ingredient_thumbnail_only() {
        // Redact an ingredient thumbnail (c2pa.thumbnail.ingredient.*),
        // verify claim thumbnail untouched.
        setup_logger();

        // Sign clean image (auto-generates claim thumbnail).
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .expect("parent sign");

        // Use as archive ingredient so child gets ingredient thumbnail.
        let mut archive_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Archive".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        dest.set_position(0);
        archive_builder
            .add_ingredient_from_stream(
                serde_json::json!({"title": "Parent", "relationship": "parentOf"}).to_string(),
                "image/jpeg",
                &mut dest,
            )
            .unwrap();
        let mut archive_stream = Cursor::new(Vec::new());
        archive_builder.to_archive(&mut archive_stream).unwrap();

        let context = Context::new()
            .with_settings(r#"{"builder": {"thumbnail": {"enabled": false}}}"#)
            .unwrap();
        let mut combiner = Builder::from_context(context);
        combiner.definition.claim_version = Some(2);
        combiner.definition.title = Some("Combiner".to_string());
        combiner.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        archive_stream.set_position(0);
        let ing = combiner
            .add_ingredient_from_stream(
                serde_json::json!({"title": "Parent", "relationship": "componentOf"}).to_string(),
                "application/c2pa",
                &mut archive_stream,
            )
            .unwrap();
        let ing_label = ing.active_manifest().unwrap().to_owned();

        // Find ingredient thumbnail labels only (not claim thumbnails).
        archive_stream.set_position(0);
        let archive_reader = Reader::default()
            .with_stream("application/c2pa", &mut archive_stream)
            .unwrap();
        let mut ingredient_thumb_labels: Vec<String> = Vec::new();
        let mut claim_thumb_labels: Vec<String> = Vec::new();
        for manifest in archive_reader.iter_manifests() {
            for href in manifest.assertion_references() {
                if let Some(label) = crate::jumbf::labels::assertion_label_from_uri(&href.url()) {
                    if label.starts_with("c2pa.thumbnail.ingredient") {
                        ingredient_thumb_labels.push(label);
                    } else if label.starts_with("c2pa.thumbnail.claim") {
                        claim_thumb_labels.push(label);
                    }
                }
            }
        }
        // If no ingredient thumbnail exists in archive, skip.
        if ingredient_thumb_labels.is_empty() {
            return;
        }

        let redaction_uris: Vec<String> = ingredient_thumb_labels
            .iter()
            .map(|l| crate::jumbf::labels::to_assertion_uri(&ing_label, l))
            .collect();
        combiner.definition.redactions = Some(redaction_uris.clone());

        let mut redaction_actions = Actions::new();
        for uri in &redaction_uris {
            let action = Action::new("c2pa.redacted")
                .set_reason(C2paReason::PiiPresent)
                .set_parameter("redacted".to_owned(), uri.clone())
                .unwrap();
            redaction_actions = redaction_actions.add_action(action);
        }
        combiner
            .add_assertion(Actions::LABEL, &redaction_actions)
            .unwrap();

        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        combiner
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("combiner sign");

        // Verify: ingredient thumbnails redacted, claim thumbnails (if any) survive.
        output.set_position(0);
        let reader = Reader::default()
            .with_stream("jpeg", &mut output)
            .expect("read combined");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        let parent = reader.get_manifest(&ing_label).unwrap();
        for assertion in parent.assertions() {
            assert!(
                !assertion.label().contains("c2pa.thumbnail.ingredient"),
                "ingredient thumbnail should have been redacted"
            );
        }
        // Claim thumbnails preserved (if they were present pre-redaction).
        if !claim_thumb_labels.is_empty() {
            let any_claim_thumb = parent
                .assertions()
                .iter()
                .any(|a| a.label().contains("c2pa.thumbnail.claim"));
            assert!(
                any_claim_thumb,
                "claim thumbnail should be untouched when redacting only ingredient thumbnails"
            );
        }
    }

    #[cfg(feature = "add_thumbnails")]
    #[test]
    fn test_redact_claim_thumbnail_with_auto_thumbnail_enabled() {
        // Redact parent claim thumbnail; child has add_thumbnails feature ON.
        // Verify the redacted thumbnail is not re-imported into the child manifest.
        setup_logger();

        // Sign with auto-thumbnail.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .expect("parent sign");

        dest.set_position(0);
        let parent_reader = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .expect("read parent");
        let parent_label = parent_reader.active_label().unwrap().to_string();
        // Find a claim thumbnail label.
        let parent_manifest = parent_reader.get_manifest(&parent_label).unwrap();
        let claim_thumb_label = parent_manifest
            .assertions()
            .iter()
            .find(|a| a.label().contains("c2pa.thumbnail.claim"))
            .map(|a| a.label().to_string());
        let Some(claim_thumb_label) = claim_thumb_label else {
            // If auto-thumbnail produced no claim thumbnail in this fixture, skip.
            return;
        };

        let redacted_uri =
            crate::jumbf::labels::to_assertion_uri(&parent_label, &claim_thumb_label);

        // Child builder with auto-thumbnails ENABLED, redacts parent's claim thumbnail.
        dest.set_position(0);
        let mut child_output = Cursor::new(Vec::new());
        let mut child_builder = Builder::default();
        child_builder.set_intent(BuilderIntent::Edit);
        child_builder.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        child_builder.add_action(redacted_action).unwrap();
        child_builder
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut child_output)
            .expect("child sign");

        // Verify parent's claim thumbnail is gone from parent manifest.
        child_output.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut child_output)
            .expect("read child");
        assert_eq!(reader.validation_state(), ValidationState::Trusted);
        let parent = reader.get_manifest(&parent_label).unwrap();
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label() == claim_thumb_label),
            "redacted parent claim thumbnail should not be present after child sign with auto-thumbnails enabled"
        );
    }

    #[test]
    fn test_non_redacted_assertions_remain_valid() {
        // Manifest with multiple assertions; redact one; verify other assertions
        // remain intact and reader validation passes.
        let context = test_context();

        const KEEP_LABEL: &str = "org.example.keep";
        const REDACT_LABEL: &str = "org.example.redact";

        // Sign parent with two custom assertions.
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let mut parent_builder = Builder {
            definition: ManifestDefinition {
                claim_version: Some(2),
                title: Some("Parent".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        parent_builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));
        parent_builder
            .add_assertion_json(KEEP_LABEL, &serde_json::json!({"keep": true}))
            .unwrap();
        parent_builder
            .add_assertion_json(REDACT_LABEL, &serde_json::json!({"redact": true}))
            .unwrap();
        let signer = test_signer(SigningAlg::Ps256);
        parent_builder
            .sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)
            .expect("parent sign");

        dest.set_position(0);
        let parent_reader = Reader::from_context(context)
            .with_stream("image/jpeg", &mut dest)
            .expect("read parent");
        let parent_label = parent_reader.active_label().unwrap().to_string();
        let parent_assertion_count = parent_reader
            .get_manifest(&parent_label)
            .unwrap()
            .assertions()
            .len();

        let redacted_uri = crate::jumbf::labels::to_assertion_uri(&parent_label, REDACT_LABEL);

        // Child redacts only one of the two custom assertions.
        dest.set_position(0);
        let mut output = Cursor::new(Vec::new());
        let mut child_builder = Builder::default();
        child_builder.set_intent(BuilderIntent::Edit);
        child_builder.definition.redactions = Some(vec![redacted_uri.clone()]);
        let redacted_action = crate::assertions::Action::new("c2pa.redacted")
            .set_reason(C2paReason::PiiPresent)
            .set_parameter("redacted".to_owned(), redacted_uri.clone())
            .unwrap();
        child_builder.add_action(redacted_action).unwrap();
        child_builder
            .sign(signer.as_ref(), "image/jpeg", &mut dest, &mut output)
            .expect("child sign");

        output.set_position(0);
        let reader = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .expect("read child");
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Trusted | ValidationState::Valid
        ));
        let parent = reader.get_manifest(&parent_label).unwrap();
        assert_eq!(
            parent.assertions().len(),
            parent_assertion_count - 1,
            "exactly one assertion should be removed"
        );
        assert!(
            parent
                .assertions()
                .iter()
                .any(|a| a.label().contains(KEEP_LABEL)),
            "kept assertion should remain"
        );
        assert!(
            !parent
                .assertions()
                .iter()
                .any(|a| a.label().contains(REDACT_LABEL)),
            "redacted assertion should be gone"
        );
    }

    #[test]
    fn test_supported_mime_types() {
        let mime_types = Builder::supported_mime_types();
        assert!(mime_types.contains(&"image/jpeg".to_string()));
        assert!(mime_types.contains(&"image/png".to_string()));
        assert!(mime_types.contains(&"image/gif".to_string()));
        assert!(mime_types.contains(&"image/webp".to_string()));
        assert!(mime_types.contains(&"image/avif".to_string()));
        assert!(mime_types.contains(&"image/heic".to_string()));
        assert!(mime_types.contains(&"image/heif".to_string()));
    }

    /// `format: "none"` on the definition's thumbnail must suppress the claim thumbnail.
    #[test]
    fn test_thumbnail_format_none_suppresses_claim_thumbnail() {
        let build = |thumbnail: serde_json::Value| {
            let mut builder = Builder::from_context(test_context())
                .with_definition(
                    json!({
                        "format": "image/jpeg",
                        "thumbnail": thumbnail,
                        "assertions": [{
                            "label": "c2pa.actions.v2",
                            "data": { "actions": [{
                                "action": "c2pa.created",
                                "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                            }]}
                        }]
                    })
                    .to_string(),
                )
                .unwrap();
            builder
                .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
                .unwrap();
            builder.to_claim().unwrap()
        };

        // Control: a real thumbnail ref is added to the claim.
        let claim = build(json!({ "format": "image/jpeg", "identifier": "thumbnail.jpg" }));
        assert!(claim.thumbnail().is_some());

        // "none" skips it, even though the resource exists.
        let claim = build(json!({ "format": "none", "identifier": "thumbnail.jpg" }));
        assert!(claim.thumbnail().is_none());
    }

    #[cfg(all(feature = "add_thumbnails", feature = "file_io"))]
    #[test]
    fn test_to_archive_and_from_archive_with_ingredient_thumbnail() {
        let mut builder = Builder::default()
            .with_definition(simple_manifest_json())
            .unwrap();

        let mut thumbnail = Cursor::new(TEST_THUMBNAIL);
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);

        let signer = test_signer(SigningAlg::Ps256);

        let ingredient_json = r#"{"title": "Test Ingredient"}"#;
        builder
            .add_ingredient_from_stream(ingredient_json, "image/jpeg", &mut thumbnail)
            .unwrap();

        let mut archive = Cursor::new(Vec::new());
        assert!(builder.to_archive(&mut archive).is_ok());

        let mut builder = Builder::default().with_archive(archive).unwrap();

        let mut output = Cursor::new(Vec::new());

        assert!(builder
            .sign(&signer, "image/jpeg", &mut source, &mut output)
            .is_ok());

        let reader_json = Reader::default()
            .with_stream("image/jpeg", &mut output)
            .unwrap()
            .json();
        println!("{reader_json}");
        assert!(reader_json.contains("Test Ingredient"));
        assert!(reader_json.contains("thumbnail.ingredient"));
    }

    /// `set_thumbnail` stores the format verbatim, bypassing `format_to_mime`.
    #[test]
    fn test_set_thumbnail_uppercase_mime() {
        let definition = ManifestDefinition {
            claim_generator_info: [ClaimGeneratorInfo::default()].to_vec(),
            format: "image/jpeg".to_string(),
            title: Some("Test_Manifest".to_string()),
            ..Default::default()
        };

        let mut builder = Builder {
            definition,
            ..Default::default()
        };

        let mut thumbnail = Cursor::new(TEST_THUMBNAIL);
        builder
            .set_thumbnail("IMAGE/JPEG", &mut thumbnail)
            .expect("thumbnail should be set");

        let claim = builder.to_claim().expect("claim should build");
        let thumbnail_assertion = claim
            .claim_assertion_store()
            .iter()
            .find(|a| a.label_raw().contains(labels::CLAIM_THUMBNAIL))
            .expect("expected a claim thumbnail assertion");

        assert_eq!(thumbnail_assertion.assertion().content_type(), "image/jpeg");
    }

    #[test]
    fn test_with_archive() -> Result<()> {
        let builder = Builder::default().with_definition(r#"{"title": "Test Image"}"#)?;

        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive)?;

        // Load from archive with custom context
        archive.rewind()?;
        let context = Context::new();

        let loaded_builder = Builder::from_context(context).with_archive(archive)?;

        // Verify the manifest data was loaded with the correct title
        assert_eq!(
            loaded_builder.definition.title,
            Some("Test Image".to_string())
        );

        Ok(())
    }

    #[test]
    fn test_with_archive_rejects_v1_claim() {
        let context = test_context();
        let (jumbf, _) =
            Store::load_jumbf_from_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &context)
                .unwrap();

        let result = Builder::from_context(context).with_archive(Cursor::new(jumbf));
        assert!(matches!(result, Err(Error::BadParam(_))), "{result:?}");
    }

    #[test]
    fn test_with_archive_rejects_v1_zip_archive() {
        use std::io::Write as _;

        use zip::{write::SimpleFileOptions, ZipWriter};

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                "manifest.json",
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        writer
            .write_all(
                br#"{"claim_version":1,"title":"Legacy","format":"application/octet-stream","instance_id":"xmp:iid:1","ingredients":[],"assertions":[],"no_embed":false,"timestamp_manifest_labels":[]}"#,
            )
            .unwrap();
        let zip = writer.finish().unwrap();

        let result = Builder::default().with_archive(zip);
        assert!(matches!(result, Err(Error::BadParam(_))), "{result:?}");
    }

    #[test]
    fn test_archive_round_trip_preserves_created_flag_and_kind() -> Result<()> {
        let context = Context::new().into_shared();

        let builder = Builder::from_shared_context(&context).with_definition(
            json!({
                // "claim_version": 2,
                "format": "image/jpeg",
                "assertions": [
                    {
                        "label": "c2pa.actions.v2",
                        "created": true,
                        "data": { "actions": [{
                            "action": "c2pa.created",
                            "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                        }]}
                    },
                    {
                        "label": "c2pa.actions.v2",
                        "data": { "actions": [{ "action": "c2pa.color_adjustments" }] }
                    },
                    { "label": "org.test.created", "created": true, "data": { "value": "created" } },
                    { "label": "org.test.gathered", "data": { "value": "gathered" } },
                    { "label": "org.test.json", "kind": "Json", "data": { "value": "json" } }
                ]
            })
            .to_string(),
        )?;

        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive)?;
        archive.rewind()?;

        let restored = Builder::from_shared_context(&context).with_archive(archive)?;

        let created_of = |label: &str| -> Vec<bool> {
            restored
                .definition
                .assertions
                .iter()
                .filter(|a| a.label == label)
                .map(|a| a.created)
                .collect()
        };

        // The created-list actions assertion is read back first, so the flags must be [true, false].
        assert_eq!(
            created_of("c2pa.actions.v2"),
            vec![true, false],
            "actions assertions must keep their created/gathered attribution"
        );
        assert_eq!(created_of("org.test.created"), vec![true]);
        assert_eq!(created_of("org.test.gathered"), vec![false]);

        // `kind` survive too.
        let kind_of = |label: &str| {
            restored
                .definition
                .assertions
                .iter()
                .find(|a| a.label == label)
                .and_then(|a| a.kind.clone())
        };
        assert_eq!(kind_of("org.test.json"), Some(ManifestAssertionKind::Json));
        assert_eq!(kind_of("org.test.gathered"), None); // None is the Cbor default

        let claim = restored.to_claim()?;
        assert_eq!(
            claim.created_action_assertions().len(),
            1,
            "actions assertion must be in created_assertions after an archive round trip"
        );
        assert_eq!(
            claim.gathered_action_assertions().len(),
            1,
            "gathered actions assertion must stay in gathered_assertions"
        );
        let actions = Actions::from_assertion(claim.created_action_assertions()[0].assertion())?;
        assert_eq!(
            actions.actions().first().unwrap().action(),
            c2pa_action::CREATED
        );

        Ok(())
    }

    #[test]
    fn test_add_action_preserves_created_flag() -> Result<()> {
        let mut builder = Builder::from_context(test_context()).with_definition(
            json!({
                "assertions": [{
                    "label": "c2pa.actions.v2",
                    "created": true,
                    "data": { "actions": [{ "action": "c2pa.color_adjustments" }] }
                }]
            })
            .to_string(),
        )?;

        builder.add_action(json!({ "action": "c2pa.cropped" }))?;

        let actions_def = builder
            .definition
            .assertions
            .iter()
            .find(|a| a.label.starts_with(Actions::LABEL))
            .expect("actions assertion should still be present");

        assert!(
            actions_def.created,
            "add_action must not downgrade a created actions assertion to gathered"
        );

        let actions: Actions = actions_def.to_assertion()?;
        assert_eq!(
            actions
                .actions()
                .iter()
                .map(|a| a.action())
                .collect::<Vec<_>>(),
            vec!["c2pa.color_adjustments", "c2pa.cropped"],
            "the new action should be appended to the existing actions assertion"
        );

        Ok(())
    }

    #[test]
    fn test_to_archive_preserves_duplicate_label_assertions() -> Result<()> {
        let context = Context::new().into_shared();
        let mut builder = Builder::from_shared_context(&context);
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        builder.add_assertion("org.contentauth.test", &json!({"v": 1}))?;
        builder.add_assertion("org.contentauth.test", &json!({"v": 2}))?;

        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive)?;
        archive.rewind()?;
        let mut builder = Builder::from_shared_context(&context).with_archive(archive)?;

        let signer = test_signer(SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        builder.sign(
            &signer,
            "image/jpeg",
            &mut Cursor::new(TEST_IMAGE_CLEAN),
            &mut output,
        )?;

        output.rewind()?;
        let reader = Reader::default().with_stream("image/jpeg", &mut output)?;
        let manifest = reader.active_manifest().expect("active manifest");
        let values: Vec<u64> = manifest
            .assertions()
            .iter()
            .filter(|a| crate::assertions::labels::base(a.label()) == "org.contentauth.test")
            .map(|a| a.value().unwrap()["v"].as_u64().unwrap())
            .collect();

        assert_eq!(values.len(), 2, "expected two duplicate-label assertions");
        assert!(
            values.contains(&1) && values.contains(&2),
            "expected both v=1 and v=2 to survive archive round-trip, got {values:?}",
        );
        Ok(())
    }

    fn stale_ingredient_archive(nested: bool) -> Result<Vec<u8>> {
        fn clear_failures(ingredient: &Ingredient) -> Result<Ingredient> {
            let mut results = serde_json::to_value(ingredient.validation_results())?;
            results["activeManifest"]["failure"] = json!([]);
            results["ingredientDeltas"] = json!([]);
            let mut stale = Ingredient::from_json(
                &json!({
                    "title": "Stale ingredient",
                    "format": "image/jpeg",
                    "label": "stale",
                    "instance_id": ingredient.instance_id(),
                    "active_manifest": ingredient.active_manifest(),
                    "validation_results": results,
                })
                .to_string(),
            )?;
            stale.set_manifest_data(
                ingredient
                    .manifest_data()
                    .expect("manifest bytes")
                    .into_owned(),
            )?;
            Ok(stale)
        }

        let mut context = test_context();
        context.settings_mut().builder.generate_c2pa_archive = Some(true);
        context.settings_mut().verify.verify_after_sign = false;
        let context = context.into_shared();
        let signer = test_signer(SigningAlg::Ps256);
        let mut source_builder =
            Builder::from_shared_context(&context).with_definition(simple_manifest_json())?;
        source_builder.add_assertion(
            "c2pa.soft-binding",
            &json!({
                "alg": "com.example.watermark.1",
                "blocks": [{"scope": {}, "value": 42}],
            }),
        )?;
        assert!(matches!(
            soft_binding_block_value(
                &source_builder
                    .definition
                    .assertions
                    .iter()
                    .find(|assertion| assertion.label == "c2pa.soft-binding")
                    .expect("soft binding assertion")
                    .data
            ),
            c2pa_cbor::Value::Integer(_)
        ));
        let claim = source_builder.to_claim()?;
        assert!(
            crate::assertions::SoftBinding::from_assertion(
                claim.soft_binding_assertions()[0].assertion()
            )
            .is_err(),
            "fixture must fail soft-binding decoding"
        );
        let mut source = Cursor::new(Vec::new());
        source_builder.sign(
            signer.as_ref(),
            "image/jpeg",
            &mut Cursor::new(TEST_IMAGE_CLEAN),
            &mut source,
        )?;

        let mut archive_builder = Builder::from_shared_context(&context);
        let ingredient = archive_builder.add_ingredient_from_stream(
            r#"{"label":"stale"}"#,
            "image/jpeg",
            &mut source,
        )?;
        assert!(ingredient
            .validation_status()
            .expect("malformed soft binding")
            .iter()
            .any(|status| status.code() == crate::validation_status::CLAIM_MALFORMED));
        let stale = clear_failures(ingredient)?;
        archive_builder.definition.ingredients[0] = stale;

        if nested {
            let mut intermediate = Cursor::new(Vec::new());
            archive_builder.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut intermediate,
            )?;
            archive_builder = Builder::from_shared_context(&context);
            let ingredient = archive_builder.add_ingredient_from_stream(
                r#"{"label":"stale"}"#,
                "image/jpeg",
                &mut intermediate,
            )?;
            let stale = clear_failures(ingredient)?;
            archive_builder.definition.ingredients[0] = stale;
        }

        let mut archive = Cursor::new(Vec::new());
        archive_builder.write_ingredient_archive("stale", &mut archive)?;
        Ok(archive.into_inner())
    }

    #[test]
    fn test_archive_revalidates_stale_ingredient_results() -> Result<()> {
        use crate::validation_status::{ASSERTION_DATAHASH_MATCH, CLAIM_MALFORMED};

        let context = test_context().into_shared();
        assert!(context.settings().verify.verify_after_sign);
        let signer = test_signer(SigningAlg::Ps256);
        for nested in [false, true] {
            let archive = stale_ingredient_archive(nested)?;
            for format in [None, Some("c2pa"), Some("application/c2pa")] {
                let mut builder = Builder::from_shared_context(&context);
                let mut stream = Cursor::new(&archive);
                let ingredient = match format {
                    None => builder.add_ingredient_from_archive(&mut stream)?,
                    Some(format) => {
                        builder.add_ingredient_from_stream("{}", format, &mut stream)?
                    }
                };
                let results = ingredient.validation_results().expect("refreshed results");
                let active = results.active_manifest().expect("active results");
                assert!(active
                    .success()
                    .iter()
                    .any(|status| status.code() == ASSERTION_DATAHASH_MATCH));
                if nested {
                    assert!(results
                        .ingredient_deltas()
                        .expect("nested validation deltas")
                        .iter()
                        .any(|delta| delta
                            .validation_deltas()
                            .failure()
                            .iter()
                            .any(|status| status.code() == CLAIM_MALFORMED)));
                } else {
                    assert!(active
                        .failure()
                        .iter()
                        .any(|status| status.code() == CLAIM_MALFORMED));
                }
                assert!(ingredient
                    .validation_status()
                    .expect("legacy errors refreshed")
                    .iter()
                    .any(|status| status.code() == CLAIM_MALFORMED));

                let mut output = Cursor::new(Vec::new());
                builder.sign(
                    signer.as_ref(),
                    "image/jpeg",
                    &mut Cursor::new(TEST_IMAGE_CLEAN),
                    &mut output,
                )?;
                output.rewind()?;
                let reader =
                    Reader::from_shared_context(&context).with_stream("image/jpeg", &mut output)?;
                assert_eq!(
                    reader
                        .validation_results()
                        .expect("signed validation results")
                        .validation_errors(),
                    None,
                    "ingredient failures should be attested, nested={nested}, format={format:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_with_archive_refreshes_stale_ingredient_results() -> Result<()> {
        let context = test_context().into_shared();
        assert!(context.settings().verify.verify_after_sign);
        let signer = test_signer(SigningAlg::Ps256);
        for nested in [false, true] {
            let archive = stale_ingredient_archive(nested)?;
            let mut builder =
                Builder::from_shared_context(&context).with_archive(Cursor::new(archive))?;
            builder.set_intent(BuilderIntent::Edit);
            assert!(builder.definition.ingredients[0]
                .validation_status()
                .expect("refreshed errors")
                .iter()
                .any(|status| status.code() == crate::validation_status::CLAIM_MALFORMED));

            let mut output = Cursor::new(Vec::new());
            builder.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut output,
            )?;
        }
        Ok(())
    }

    #[c2pa_test_async]
    async fn test_archive_revalidates_stale_ingredient_results_async() -> Result<()> {
        let archive = stale_ingredient_archive(true)?;
        let context = test_context().into_shared();
        let mut builder = Builder::from_shared_context(&context);
        let ingredient = builder
            .add_ingredient_from_archive_async(&mut Cursor::new(archive))
            .await?;
        assert!(ingredient
            .validation_results()
            .expect("refreshed results")
            .ingredient_deltas()
            .expect("nested deltas")
            .iter()
            .any(|delta| delta
                .validation_deltas()
                .failure()
                .iter()
                .any(|status| status.code() == crate::validation_status::CLAIM_MALFORMED)));
        Ok(())
    }

    #[test]
    fn test_write_ingredient_archive_and_add_ingredient_from_archive() -> Result<()> {
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context = Context::new().with_settings(settings)?.into_shared();

        let mut builder = Builder::from_shared_context(&context)
            .with_definition(r#"{"title": "Parent manifest"}"#)?;

        // An ingredient may reference resource (a thumbnail) in the active manifest
        // so test that these are preserved
        let mut thumb_stream = Cursor::new(TEST_THUMBNAIL);
        builder.add_resource("thumbnail.jpg", &mut thumb_stream)?;

        let mut jpeg = Cursor::new(TEST_IMAGE);
        builder.add_ingredient_from_stream(
            json!({
            "title": "Exported ingredient",
            "format": "image/jpeg",
            "thumbnail": {
                "format": "image/jpeg",
                "identifier": "thumbnail.jpg"
            },
            "relationship": "componentOf",
            "label": "ingredient_1"
            })
            .to_string(),
            "image/jpeg",
            &mut jpeg,
        )?;

        let mut ingredient_archive = Cursor::new(Vec::new());
        let ingredient_id = builder.definition.ingredients[0].effective_id_internal();
        builder.write_ingredient_archive(&ingredient_id, &mut ingredient_archive)?;

        let archive_bytes = ingredient_archive.into_inner();

        let mut builder2 = Builder::from_shared_context(&context);
        builder2.add_ingredient_from_archive(&mut Cursor::new(archive_bytes))?;

        assert_eq!(builder2.definition.ingredients.len(), 1);
        assert_eq!(
            builder2.definition.ingredients[0].title(),
            Some("Exported ingredient")
        );
        let thumb_ref = builder2.definition.ingredients[0]
            .thumbnail_ref()
            .expect("ingredient should have a thumbnail ref");
        assert!(
            thumb_ref.identifier.contains("c2pa.thumbnail.ingredient"),
            "thumbnail should reference an ingredient thumbnail, not a claim thumbnail; got: {}",
            thumb_ref.identifier
        );
        assert!(
            builder2.resources.get(&thumb_ref.identifier).is_ok(),
            "thumbnail resource '{}' should be present in builder resources",
            thumb_ref.identifier
        );
        assert!(
            builder2
                .resources
                .get(&thumb_ref.identifier)
                .is_ok_and(|data| data.as_slice() == TEST_THUMBNAIL),
            "thumbnail resource bytes should match the original TEST_THUMBNAIL"
        );
        assert_eq!(
            builder2.definition.ingredients[0].label(),
            Some("ingredient_1"),
            "producer-supplied ingredient label should survive the archive round-trip via archive:ingredient_id"
        );

        Ok(())
    }

    #[test]
    fn test_two_ingredient_archives_link_distinctly_via_actions() -> Result<()> {
        // Create two ingredient archives with distinct ids ("ing-a", "ing-b"),
        // load both into a builder, then sign.
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context = Context::new().with_settings(settings)?.into_shared();

        // Build two ingredient archives.
        let make_archive = |id: &str, title: &str| -> Result<Vec<u8>> {
            let mut builder = Builder::from_shared_context(&context)
                .with_definition(r#"{"title": "Producer manifest"}"#)?;
            let mut src = Cursor::new(TEST_IMAGE);
            builder.add_ingredient_from_stream(
                json!({
                    "title": title,
                    "format": "image/jpeg",
                    "relationship": "componentOf",
                    "label": id,
                })
                .to_string(),
                "image/jpeg",
                &mut src,
            )?;
            let mut archive = Cursor::new(Vec::new());
            builder.write_ingredient_archive(id, &mut archive)?;
            Ok(archive.into_inner())
        };
        let archive_a = make_archive("ing-a", "Ingredient A")?;
        let archive_b = make_archive("ing-b", "Ingredient B")?;

        // Builder: add both ingredient archives,
        // then attach an action that links ing-b only.
        let manifest_def = json!({
            "claim_generator_info": [{ "name": "c2pa-test", "version": "1.0" }],
            "title": "Two-ingredient signing manifest",
            "assertions": [
                {
                    "label": "c2pa.actions.v2",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.placed",
                                "parameters": { "ingredientIds": ["ing-b"] }
                            }
                        ]
                    }
                }
            ]
        });
        let mut signing_builder =
            Builder::from_shared_context(&context).with_definition(manifest_def.to_string())?;
        signing_builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        signing_builder.add_ingredient_from_archive(&mut Cursor::new(archive_a))?;
        signing_builder.add_ingredient_from_archive(&mut Cursor::new(archive_b))?;

        assert_eq!(
            signing_builder.definition.ingredients[0].label(),
            Some("ing-a")
        );
        assert_eq!(
            signing_builder.definition.ingredients[1].label(),
            Some("ing-b")
        );

        // Sign...
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());
        let signer = test_signer(SigningAlg::Ps256);
        signing_builder.sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)?;

        // Resolve the placed action's URL → ingredient.title and confirm it's "Ingredient B"
        // (proves identity rather than relying on JUMBF slot ordering).
        //
        // A plain declared `c2pa.actions` assertion (not marked `created: true`) is not eligible
        // to carry the auto-inserted inception action (see
        // `Builder::test_declared_gathered_actions_get_separate_synthesized_created_assertion`),
        // so the manifest ends up with two separate `c2pa.actions`-labeled assertions: a
        // synthesized one holding just the inception action, and this test's own declared one
        // holding the `c2pa.placed` action. Search all of them rather than just the first.
        dest.rewind()?;
        let reader = Reader::from_shared_context(&context).with_stream("image/jpeg", &mut dest)?;
        let manifest = reader.active_manifest().expect("active manifest present");
        let placed_url: &str = manifest
            .assertions()
            .iter()
            .filter(|a| a.label().contains("c2pa.actions"))
            .filter_map(|a| a.value().ok())
            .find_map(|v: &serde_json::Value| {
                v["actions"]
                    .as_array()?
                    .iter()
                    .find(|act| act["action"] == "c2pa.placed")?
                    .get("parameters")?
                    .get("ingredients")?
                    .as_array()?
                    .first()?
                    .get("url")?
                    .as_str()
            })
            .expect("placed action references an ingredient URL");

        let target_label = placed_url.trim_start_matches("self#jumbf=c2pa.assertions/");
        let linked_title = manifest
            .ingredients()
            .iter()
            .find(|i| i.label() == Some(target_label))
            .and_then(Ingredient::title)
            .expect("ingredient with title present for resolved URL");
        assert_eq!(
            linked_title, "Ingredient B",
            "placed action must link Ingredient B; got url {placed_url}"
        );

        Ok(())
    }

    #[test]
    fn test_two_ingredient_archives_each_linked_componentof_placed() -> Result<()> {
        // 2 ingredient archives are linked componentOf via two distinct c2pa.placed
        // actions (one per ingredient).
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context = Context::new().with_settings(settings)?.into_shared();

        let make_archive = |id: &str, title: &str| -> Result<Vec<u8>> {
            let mut builder = Builder::from_shared_context(&context)
                .with_definition(r#"{"title": "Producer manifest"}"#)?;
            let mut src = Cursor::new(TEST_IMAGE);
            builder.add_ingredient_from_stream(
                json!({
                    "title": title,
                    "format": "image/jpeg",
                    "relationship": "componentOf",
                    "label": id,
                })
                .to_string(),
                "image/jpeg",
                &mut src,
            )?;
            let mut archive = Cursor::new(Vec::new());
            builder.write_ingredient_archive(id, &mut archive)?;
            Ok(archive.into_inner())
        };
        let archive_a = make_archive("ing-a", "Ingredient A")?;
        let archive_b = make_archive("ing-b", "Ingredient B")?;

        let manifest_def = json!({
            "claim_generator_info": [{ "name": "c2pa-test", "version": "1.0" }],
            "title": "Two-ingredient componentOf placed manifest",
            "assertions": [
                {
                    "label": "c2pa.actions.v2",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.placed",
                                "parameters": { "ingredientIds": ["ing-a"] }
                            },
                            {
                                "action": "c2pa.placed",
                                "parameters": { "ingredientIds": ["ing-b"] }
                            }
                        ]
                    }
                }
            ]
        });
        let mut signing_builder =
            Builder::from_shared_context(&context).with_definition(manifest_def.to_string())?;
        signing_builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));
        signing_builder.add_ingredient_from_archive(&mut Cursor::new(archive_a))?;
        signing_builder.add_ingredient_from_archive(&mut Cursor::new(archive_b))?;

        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());
        let signer = test_signer(SigningAlg::Ps256);
        signing_builder.sign(signer.as_ref(), "image/jpeg", &mut source, &mut dest)?;

        dest.rewind()?;
        let reader = Reader::from_shared_context(&context).with_stream("image/jpeg", &mut dest)?;
        print!("reader JSON: {}", reader.json());
        let manifest = reader.active_manifest().expect("active manifest present");

        // A plain declared `c2pa.actions` assertion (not marked `created: true`) is not eligible
        // to carry the auto-inserted inception action (see
        // `Builder::test_declared_gathered_actions_get_separate_synthesized_created_assertion`),
        // so the manifest ends up with two separate `c2pa.actions`-labeled assertions: a
        // synthesized one holding just the inception action, and this test's own declared one
        // holding both `c2pa.placed` actions. Search all of them rather than just the first.
        let placed_urls: Vec<&str> = manifest
            .assertions()
            .iter()
            .filter(|a| a.label().contains("c2pa.actions"))
            .filter_map(|a| a.value().ok())
            .flat_map(|actions_value: &serde_json::Value| {
                actions_value["actions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|act| act["action"] == "c2pa.placed")
                    .filter_map(|act| {
                        act.get("parameters")?
                            .get("ingredients")?
                            .as_array()?
                            .first()?
                            .get("url")?
                            .as_str()
                    })
            })
            .collect();
        assert_eq!(
            placed_urls.len(),
            2,
            "expected two placed actions each referencing one ingredient; got {placed_urls:?}"
        );
        let title_for_url = |url: &str| -> &str {
            let target_label = url.trim_start_matches("self#jumbf=c2pa.assertions/");
            manifest
                .ingredients()
                .iter()
                .find(|i| i.label() == Some(target_label))
                .and_then(Ingredient::title)
                .expect("ingredient with title present for resolved URL")
        };
        assert_eq!(
            title_for_url(placed_urls[0]),
            "Ingredient A",
            "first placed action must link Ingredient A; got url {}",
            placed_urls[0]
        );
        assert_eq!(
            title_for_url(placed_urls[1]),
            "Ingredient B",
            "second placed action must link Ingredient B; got url {}",
            placed_urls[1]
        );

        Ok(())
    }

    #[test]
    fn test_archive_format_variants() -> Result<()> {
        use std::io::Read;

        // Test 1: New C2PA format (generate_c2pa_archive = true)
        let settings_new = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context_new = Context::new().with_settings(settings_new)?;
        let builder_new = Builder::from_context(context_new)
            .with_definition(r#"{"title": "Test New Format"}"#)?;

        let mut archive_new = Cursor::new(Vec::new());
        builder_new.to_archive(&mut archive_new)?;

        // Verify it's C2PA format (starts with JUMBF box signature)
        archive_new.rewind()?;
        let mut header = [0u8; 12];
        archive_new.read_exact(&mut header)?;
        assert_eq!(
            &header[4..8],
            b"jumb",
            "Should be C2PA/JUMBF format with 'jumb' box"
        );

        // Test 2: Old ZIP format (generate_c2pa_archive = false)
        let settings_old = Settings::new().with_value("builder.generate_c2pa_archive", false)?;

        let context_old = Context::new().with_settings(settings_old)?;
        let builder_old = Builder::from_context(context_old)
            .with_definition(r#"{"title": "Test Old Format"}"#)?;

        let mut archive_old = Cursor::new(Vec::new());
        builder_old
            .to_archive(&mut archive_old)
            .expect_err("Expected error for old format");

        // now load an actual old format archive from fixtures to confirm it's ZIP
        let mut archive_old = std::fs::File::open("tests/fixtures/old_format_archive.zip")?;
        // Verify it's ZIP format (starts with PK signature)
        archive_old.rewind()?;
        let mut zip_header = [0u8; 4];
        archive_old.read_exact(&mut zip_header)?;
        assert_eq!(&zip_header[0..2], b"PK", "Should be ZIP format");

        // Test 3: Verify both can be read back
        archive_new.rewind()?;
        let loaded_new = Builder::default().with_archive(archive_new)?;
        assert_eq!(
            loaded_new.definition.title,
            Some("Test New Format".to_string())
        );

        archive_old.rewind()?;
        let loaded_old = Builder::default().with_archive(archive_old)?;
        assert_eq!(
            loaded_old.definition.title,
            Some("Test Old Format".to_string())
        );

        Ok(())
    }

    #[test]
    fn test_legacy_archive_keeps_the_context() -> Result<()> {
        let context = Context::new().into_shared();
        let archive = std::fs::File::open("tests/fixtures/old_format_archive.zip")?;
        let builder = Builder::from_shared_context(&context).with_archive(archive)?;
        assert!(Arc::ptr_eq(builder.context(), &context));
        Ok(())
    }

    #[test]
    fn test_with_archive_drops_archive_metadata_assertion() -> Result<()> {
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;
        let context = Context::new().with_settings(settings)?;
        let builder = Builder::from_context(context)
            .with_definition(r#"{"title": "Test Archive Metadata"}"#)?;

        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive)?;
        archive.rewind()?;

        let loaded = Builder::default().with_archive(archive)?;
        assert!(
            !loaded
                .definition
                .assertions
                .iter()
                .any(|a| a.label == crate::assertions::labels::ARCHIVE_METADATA),
            "archive bookkeeping assertion should not survive into the reconstructed builder"
        );

        Ok(())
    }

    #[test]
    fn test_archive_self_signed_ed25519_signature() -> Result<()> {
        let settings = Settings::new().with_value("builder.generate_c2pa_archive", true)?;

        let context = Context::new().with_settings(settings.clone())?;
        let builder =
            Builder::from_context(context).with_definition(r#"{"title": "Test Self Signed"}"#)?;

        let mut archive = Cursor::new(Vec::new());
        builder.to_archive(&mut archive)?;
        archive.rewind()?;

        let read_context = Context::new().with_settings(settings)?;
        let reader =
            Reader::from_context(read_context).with_stream("application/c2pa", &mut archive)?;

        let manifest = reader
            .active_manifest()
            .expect("archive should have active manifest");

        let sig_info = manifest
            .signature_info()
            .expect("manifest should have signature info");

        assert_eq!(sig_info.alg, Some(SigningAlg::Ed25519));

        Ok(())
    }

    /// Test Builder add_action with a serde_json::Value
    #[test]
    fn test_builder_add_action_with_value() {
        let mut builder = Builder::default();
        let action = json!({
            "action": "com.example.test-action",
            "parameters": {
                "key1": "value1",
                "key2": "value2"
            }
        });
        builder.add_action(action).unwrap();
        println!("{:#?}", builder.definition);
        assert!(!builder.definition.assertions.is_empty());
    }

    /// Test builder add_action with an Action struct
    #[test]
    fn test_builder_add_action_with_struct() {
        use crate::assertions::Action;
        let mut builder = Builder::default();
        let action = Action::new("com.example.test-action")
            .set_parameter("key1", "value1")
            .unwrap()
            .set_parameter("key2", "value2")
            .unwrap();
        builder.add_action(action).unwrap();
        println!("{:#?}", builder.definition);
        assert!(!builder.definition.assertions.is_empty());
    }
    /// Test builder set_base_path
    #[cfg(feature = "file_io")]
    #[test]
    fn test_builder_set_base_path() {
        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

        let ingredient_folder = fixture_path("ingredient");
        builder.set_base_path(&ingredient_folder);
        assert_eq!(builder.base_path(), Some(ingredient_folder.as_path()));

        let ingredient_json =
            std::fs::read_to_string(ingredient_folder.join("ingredient.json")).unwrap();

        let ingredient = Ingredient::from_json(&ingredient_json).unwrap();
        builder.add_ingredient(ingredient);

        let signer = test_signer(SigningAlg::Ps256);

        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        builder
            .sign(&signer, "image/jpeg", &mut source, &mut dest)
            .unwrap();

        let reader = Reader::default().with_stream("jpeg", &mut dest).unwrap();
        let active_manifest = reader.active_manifest().unwrap();
        let ingredient = active_manifest.ingredients().first().unwrap();
        assert_eq!(ingredient.title(), Some("C.jpg"));
    }

    #[test]
    fn test_builder_add_ingredient_from_reader() -> Result<()> {
        use std::io::Cursor;

        let context = test_context().into_shared();
        let format = "image/jpeg";
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());

        // first an example of capturing an ingredient as a builder.
        // We create a new builder, and set the Intent to Edit
        // this tells the builder to capture the source file as a parent ingredient
        // if one is not otherwise added.
        let mut builder = Builder::from_shared_context(&context);
        builder.set_intent(BuilderIntent::Edit);
        // We have different options here. We can embed the manifest into a destination file
        // or we can bypass the embedding and just get the manifest data back.
        // you can also output to null if you just want the manifest data.
        // Here we embed the manifest into a destination file.
        let _c2pa_data = builder.save_to_stream(format, &mut source, &mut dest)?;

        dest.rewind()?;
        // use read_from_manifest_data_and_stream to validate if not embedded.
        let reader = Reader::default().with_stream(format, &mut dest)?;
        println!("first: {reader}");

        // create a new builder and add our ingredient from the reader.
        let builder2 = &mut Builder::from_shared_context(&context);
        builder2.add_ingredient_from_reader(&reader)?;
        assert!(!builder2.definition.ingredients.is_empty());
        println!("\nbuilder2:{builder2}");
        source.rewind()?;
        let dest2 = &mut Cursor::new(Vec::new());
        builder2.save_to_stream(format, &mut source, dest2)?;
        dest2.rewind()?;
        let reader2 = Reader::default().with_stream(format, dest2)?;
        println!("\nreader2:{reader2}");
        assert_eq!(reader2.active_manifest().unwrap().ingredients().len(), 1);
        Ok(())
    }

    #[test]
    fn test_shared_context() -> Result<()> {
        use std::sync::Arc;

        // Create a context with custom settings once
        let ctx =
            Arc::new(Context::new().with_settings(r#"{"verify": {"verify_after_sign": false}}"#)?);

        // Share it across multiple builders
        let builder1 =
            Builder::from_shared_context(&ctx).with_definition(r#"{"title": "First Image"}"#)?;

        let builder2 =
            Builder::from_shared_context(&ctx).with_definition(r#"{"title": "Second Image"}"#)?;

        // Both builders share the same context settings
        assert_eq!(
            builder1.context().settings().verify.verify_after_sign,
            builder2.context().settings().verify.verify_after_sign
        );
        assert!(!builder1.context().settings().verify.verify_after_sign);

        // Context is immutable - this is the expected behavior
        // If you need different settings, create a different Context

        Ok(())
    }

    #[test]
    fn test_single_use_context() -> Result<()> {
        // Single-use context - no Arc needed!
        let builder = Builder::from_context(
            Context::new().with_settings(r#"{"verify": {"verify_after_sign": true}}"#)?,
        );

        assert!(builder.context().settings().verify.verify_after_sign);

        Ok(())
    }

    #[test]
    fn test_progress_callback_invoked_during_sign() -> Result<()> {
        use std::sync::Mutex;

        let received: std::sync::Arc<Mutex<Vec<(ProgressPhase, u32, u32)>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let received_clone = received.clone();
        let ctx = test_context()
            .with_progress_callback(move |phase, step, total| {
                received_clone.lock().unwrap().push((phase, step, total));
                true
            })
            .into_shared();

        let mut builder = Builder::from_shared_context(&ctx);
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());

        builder.save_to_stream("image/jpeg", &mut source, &mut dest)?;

        let r = received.lock().unwrap();
        assert!(!r.is_empty(), "progress callback should be invoked");
        let phases: Vec<ProgressPhase> = r.iter().map(|(p, _, _)| p.clone()).collect();
        assert!(
            phases.contains(&ProgressPhase::VerifyingIngredient),
            "expected VerifyingIngredient phase, got {:?}",
            phases
        );
        assert!(
            phases.contains(&ProgressPhase::Hashing),
            "expected Hashing phase, got {:?}",
            phases
        );
        assert!(
            phases.contains(&ProgressPhase::VerifyingManifest),
            "expected VerifyingManifest phase (verify_after_sign), got {:?}",
            phases
        );
        // All checkpoints must have a valid step/total relationship:
        // step >= 1, total >= 1 (or total == 0 for indeterminate), step <= total.
        for (phase, step, total) in r.iter() {
            assert!(*step >= 1, "phase {phase:?} step must be >= 1, got {step}");
            if *total > 0 {
                assert!(
                    *step <= *total,
                    "phase {phase:?} step {step} must be <= total {total}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_progress_callback_cancel_during_sign() -> Result<()> {
        let ctx = test_context()
            .with_progress_callback(|_, _, _| false)
            .into_shared();

        let mut builder =
            Builder::from_shared_context(&ctx).with_definition(simple_manifest_json())?;
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());

        let result = builder.save_to_stream("image/jpeg", &mut source, &mut dest);
        assert!(
            matches!(result, Err(crate::Error::OperationCancelled)),
            "expected OperationCancelled, got {:?}",
            result
        );
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))] // WASM doesn't support threads
    #[test]
    fn test_context_cancel_during_sign() -> Result<()> {
        use std::{
            sync::{Arc, Condvar, Mutex},
            thread,
        };

        // A Condvar-based one-shot rendezvous:
        // 1. Callback signals "checkpoint reached" and blocks.
        // 2. Main thread cancels, then signals "you may return".
        // 3. Callback unblocks and returns `true`; check_progress sees the
        //    cancel flag and returns OperationCancelled.
        //
        // Using a Condvar (instead of mpsc) avoids the !Sync bound on
        // mpsc::Receiver, allowing the closure to satisfy Send + Sync.
        let pair = Arc::new((Mutex::new((false, false)), Condvar::new()));
        //                               ^^^^  ^^^^
        //                              fired  proceed
        let pair_cb = pair.clone();

        let ctx = test_context()
            .with_progress_callback(move |_, _, _| {
                let (lock, cvar) = &*pair_cb;
                let mut state = lock.lock().unwrap();
                if !state.0 {
                    // First checkpoint: signal fired, wait for proceed.
                    state.0 = true;
                    cvar.notify_all();
                    state = cvar.wait_while(state, |s| !s.1).unwrap();
                }
                drop(state);
                true
            })
            .into_shared();

        let ctx_clone = ctx.clone();
        let handle = thread::spawn(move || {
            let mut src = Cursor::new(TEST_IMAGE);
            let mut dst = Cursor::new(Vec::new());
            let mut b = Builder::from_shared_context(&ctx_clone)
                .with_definition(r#"{"title": "Thread Cancel Test"}"#)
                .unwrap();
            b.set_intent(BuilderIntent::Edit);
            b.save_to_stream("image/jpeg", &mut src, &mut dst)
        });

        // Wait until the first checkpoint fires, then cancel and release.
        let (lock, cvar) = &*pair;
        let mut state = lock.lock().unwrap();
        state = cvar.wait_while(state, |s| !s.0).unwrap();
        ctx.cancel();
        state.1 = true;
        cvar.notify_all();
        drop(state);

        let result = handle.join().expect("thread should join");
        assert!(
            matches!(result, Err(crate::Error::OperationCancelled)),
            "expected OperationCancelled, got {:?}",
            result
        );
        Ok(())
    }

    #[test]
    fn test_builder_is_send_sync() {
        // Compile-time assertion that Builder is Send + Sync on non-WASM
        // On WASM, MaybeSend/MaybeSync don't require Send + Sync, so these traits
        // won't be implemented, but that's correct for single-threaded WASM
        #[cfg(not(target_arch = "wasm32"))]
        {
            fn assert_send<T: Send>() {}
            fn assert_sync<T: Sync>() {}

            assert_send::<Builder>();
            assert_sync::<Builder>();
        }
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))] // WASM doesn't support threads
    fn test_send_builder_between_threads() -> Result<()> {
        use std::{sync::Arc, thread};

        // Create a builder in the main thread
        let ctx = Arc::new(Context::new());
        let mut builder = Builder::from_shared_context(&ctx)
            .with_definition(r#"{"title": "Created in main thread"}"#)?;

        // Send the builder to another thread (tests Send trait)
        let handle = thread::spawn(move || {
            // Modify the builder in the spawned thread
            builder.definition.title = Some("Modified in spawned thread".to_string());
            builder
        });

        // Receive the builder back
        let builder = handle.join().unwrap();
        assert_eq!(
            builder.definition.title,
            Some("Modified in spawned thread".to_string())
        );

        Ok(())
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))] // WASM doesn't support threads
    fn test_multithreaded_context_sharing() -> Result<()> {
        use std::{sync::Arc, thread};

        // Create a shared context once
        let ctx =
            Arc::new(Context::new().with_settings(r#"{"verify": {"verify_after_sign": false}}"#)?);

        // Spawn multiple threads, each creating a builder with the shared context
        let mut handles = vec![];
        for i in 0..4 {
            let ctx = Arc::clone(&ctx);
            let handle = thread::spawn(move || {
                let builder = Builder::from_shared_context(&ctx)
                    .with_definition(format!(r#"{{"title": "Image {i}"}}"#))
                    .unwrap();

                // Verify the context settings are accessible
                assert!(!builder.context().settings().verify.verify_after_sign);
                assert_eq!(builder.definition.title, Some(format!("Image {i}")));

                i // Return the thread number for verification
            });
            handles.push(handle);
        }

        // Wait for all threads to complete and verify they ran
        let mut results = vec![];
        for handle in handles {
            results.push(handle.join().unwrap());
        }

        // Verify all threads completed successfully
        assert_eq!(results, vec![0, 1, 2, 3]);

        Ok(())
    }

    #[test]
    fn actions_created_assertion() {
        let mut dest = Cursor::new(Vec::new());
        Builder::from_context(test_context())
            .with_definition(
                json!({
                  "assertions": [
                    {
                      "label": "c2pa.actions",
                      "data": {
                        "actions": [
                          {
                            "action": "c2pa.created",
                            "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                          }
                        ]
                      },
                      "created": true
                    }
                  ]
                })
                .to_string(),
            )
            .unwrap()
            .save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE), &mut dest)
            .unwrap();

        dest.rewind().unwrap();

        let reader = Reader::default()
            .with_stream("image/jpeg", &mut dest)
            .unwrap();
        let active_manifest = reader.active_manifest().unwrap();

        let actions_assertion = active_manifest
            .assertions()
            .iter()
            .find(|assertion| assertion.label().starts_with(Actions::LABEL))
            .unwrap();
        assert!(actions_assertion.created());
    }

    #[test]
    fn test_builder_sign_tiff() {
        let format = "image/tiff";
        let mut source = Cursor::new(TEST_IMAGE_TIFF);
        let mut dest = Cursor::new(Vec::new());

        let mut builder = Builder::default();
        builder.set_intent(BuilderIntent::Create(DigitalSourceType::DigitalCapture));

        let signer = test_signer(SigningAlg::Ps256);
        builder
            .sign(signer.as_ref(), format, &mut source, &mut dest)
            .unwrap();

        // read and validate the signed manifest store
        dest.rewind().unwrap();
        let reader = Reader::default()
            .with_stream(format, &mut dest)
            .expect("from_stream");

        // Verify there is no data hash mismatch error in validation status
        if let Some(status) = reader.validation_status() {
            for s in status {
                assert_ne!(
                    s.code(),
                    "assertion.dataHash.mismatch",
                    "TIFF signing produced a data hash mismatch error"
                );
            }
        }

        assert!(reader.active_manifest().is_some());
    }

    #[test]
    fn test_add_assertion_limit() {
        // Verify all MAX_ASSERTIONS assertions succeed and the next one is rejected.
        let mut builder = Builder::default();
        let data = serde_json::json!({"value": 1});
        for i in 0..MAX_ASSERTIONS {
            builder
                .add_assertion_json(format!("org.test.assertion.{i}"), &data)
                .expect("should succeed within limit");
        }
        let err = builder
            .add_assertion_json("org.test.assertion.overflow", &data)
            .expect_err("assertion beyond limit should be rejected");
        assert!(matches!(
            err,
            Error::TooManyAssertions {
                max: MAX_ASSERTIONS
            }
        ));
    }

    // Verify that `base_path` in manifest.json is ignored during archive deserialization.
    // An attacker embedding "base_path": "/" must not be able to redirect resource
    // resolution to an arbitrary filesystem root (file exfiltration via archive).
    //
    // Validate that the legacy zip archive path (generate_c2pa_archive = false) isn't supported
    // And then load an old archive that contains "base_path": "/" in its manifest.json
    #[cfg(feature = "file_io")]
    #[test]
    fn test_base_path_not_deserialized_from_archive() {
        // Force the old zip format so we can manipulate manifest.json directly.
        let settings = Settings::new()
            .with_value("builder.generate_c2pa_archive", false)
            .unwrap();
        let builder = Builder::from_context(Context::new().with_settings(settings).unwrap());

        let mut archive = Cursor::new(Vec::new());
        // we now get an error when trying to write the archive because the old format is not supported for writing.
        builder
            .to_archive(&mut archive)
            .expect_err("Expected error for old format");

        // Load the "bad_path_archive.zip" fixture, which contains a manifest.json with "base_path": "/".
        let bad_archive = std::fs::File::open(fixture_path("bad_path_archive.zip")).unwrap();

        let loaded = Builder::default().with_archive(bad_archive).unwrap();

        assert!(
            loaded.base_path.is_none(),
            "base_path must not be populated from archive JSON"
        );
    }

    // Ensures that the future returned by `Builder::sign_async` implements `Send`, thus making it
    // possible to spawn on a Tokio runtime.
    #[test]
    fn test_sign_async_future_is_send() {
        fn assert_send<T: MaybeSend>(_: T) {}

        let signer = async_test_signer(SigningAlg::Ps256);
        let mut builder = Builder::default();
        let mut src = io::empty();
        let mut dst = io::empty();

        let future = builder.sign_async(&signer, "image/jpeg", &mut src, &mut dst);
        assert_send(future);
    }

    // Tests for the experimental `filter_actions` / `filter_ingredients` API. Kept in a
    // feature-gated submodule so the whole suite compiles only when the feature is enabled.
    #[cfg(feature = "unstable_builder_filter")]
    mod filter_tests {
        use super::*;

        /// Create a `Builder` (with test context) from a JSON manifest definition.
        fn removal_builder(def: serde_json::Value) -> Builder {
            Builder::from_context(test_context())
                .with_definition(def.to_string())
                .expect("with_definition")
        }

        /// Extract the first `Actions` assertion off a builder.
        fn builder_actions(b: &Builder) -> Actions {
            b.definition
                .assertions
                .iter()
                .find(|a| a.label().starts_with(Actions::LABEL))
                .expect("actions assertion present")
                .to_assertion()
                .expect("actions assertion decodes")
        }

        /// Extract every `Actions` assertion off a builder, in positional order.
        fn builder_all_actions(b: &Builder) -> Vec<Actions> {
            b.definition
                .assertions
                .iter()
                .filter(|a| a.label().starts_with(Actions::LABEL))
                .map(|a| a.to_assertion().expect("actions assertion decodes"))
                .collect()
        }

        /// The url of an action's first positional ingredient reference, if any.
        fn first_ing_url(a: &Action) -> Option<String> {
            a.parameters()
                .and_then(|p| p.ingredients.as_ref())
                .and_then(|v| v.first())
                .map(|u| u.url())
        }

        /// The url of an action's singular positional ingredient reference, if any.
        fn singular_ing_url(a: &Action) -> Option<String> {
            a.parameters()
                .and_then(|p| p.ingredient.as_ref())
                .map(|u| u.url())
        }

        /// A componentOf ingredient (label == instance_id) referenced by positional URL tests.
        fn positional_ingredient(label: &str) -> serde_json::Value {
            json!({
                "title": label,
                "format": "image/jpeg",
                "relationship": "componentOf",
                "label": label,
                "instance_id": label,
            })
        }

        /// A `c2pa.placed` action referencing a single positional ingredient label.
        fn positional_placed(idx: usize) -> serde_json::Value {
            let label = Claim::label_with_instance("c2pa.ingredient.v3", idx);
            json!({
                "action": "c2pa.placed",
                "parameters": {
                    "ingredients": [{
                        "url": format!("self#jumbf=c2pa.assertions/{label}"),
                        "alg": "sha256",
                        "hash": [1, 2, 3, 4],
                    }]
                }
            })
        }

        /// A `c2pa.placed` action referencing a single positional ingredient label via the v1
        /// singular `parameters.ingredient` HashedUri, rather than the v2/v3 plural
        /// `parameters.ingredients` array used by [`positional_placed`]. Neither shape is
        /// deprecated, so both must resolve identically for rescue and URL-rewrite purposes.
        fn positional_placed_singular(idx: usize) -> serde_json::Value {
            let label = Claim::label_with_instance("c2pa.ingredient.v3", idx);
            json!({
                "action": "c2pa.placed",
                "parameters": {
                    "ingredient": {
                        "url": format!("self#jumbf=c2pa.assertions/{label}"),
                        "alg": "sha256",
                        "hash": [1, 2, 3, 4],
                    }
                }
            })
        }

        fn created_action() -> serde_json::Value {
            json!({
                "action": "c2pa.created",
                "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty",
            })
        }

        fn sign_and_read(mut b: Builder) -> Vec<crate::validation_status::ValidationStatus> {
            let signer = test_signer(SigningAlg::Ps256);
            let mut dest = Cursor::new(Vec::new());
            b.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE),
                &mut dest,
            )
            .expect("sign");
            dest.rewind().unwrap();
            let reader = Reader::default()
                .with_stream("image/jpeg", &mut dest)
                .expect("read");
            assert!(reader.active_manifest().is_some());
            reader
                .validation_status()
                .map(|s| s.to_vec())
                .unwrap_or_default()
        }

        fn assert_no_action_failures(status: Vec<crate::validation_status::ValidationStatus>) {
            for s in &status {
                assert_ne!(
                    s.code(),
                    "assertion.action.malformed",
                    "action malformed: {s:?}"
                );
                assert_ne!(
                    s.code(),
                    "assertion.action.ingredientMismatch",
                    "action ingredient mismatch: {s:?}"
                );
            }
        }

        // the inception action is force-kept even when the predicate would drop it, and moved to index 0.
        #[test]
        fn filter_actions_force_keeps_inception() {
            let mut b = removal_builder(json!({
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    { "action": "c2pa.color_adjustments" },
                    created_action(),
                    { "action": "c2pa.cropped" },
                ]}}]
            }));
            // Predicate drops everything, but c2pa.created is force-kept and moved to index 0.
            b.filter_actions(|_| false).unwrap();
            let actions = builder_actions(&b);
            assert_eq!(actions.actions.len(), 1);
            assert_eq!(actions.actions[0].action(), c2pa_action::CREATED);
            assert_eq!(actions.all_actions_included, Some(false));
        }

        // targeted middle action is removed; surviving order/count preserved.
        #[test]
        fn filter_actions_removes_middle_keeps_order() {
            let mut b = removal_builder(json!({
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.color_adjustments" },
                    { "action": "c2pa.cropped" },
                ]}}]
            }));
            b.filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            let actions = builder_actions(&b);
            assert_eq!(actions.actions.len(), 2);
            assert_eq!(actions.actions[0].action(), c2pa_action::CREATED);
            assert_eq!(actions.actions[1].action(), "c2pa.cropped");
            assert_eq!(actions.all_actions_included, Some(false));
        }

        // filtering every action out drops the emptied assertion (no error); other assertions remain.
        #[test]
        fn filter_actions_empty_drops_assertion() {
            let mut b = removal_builder(json!({
                "assertions": [
                    { "label": "c2pa.actions.v2", "data": { "actions": [
                        { "action": "c2pa.color_adjustments" },
                        { "action": "c2pa.cropped" },
                    ]}},
                    { "label": "org.test.assertion", "data": "x" },
                ]
            }));
            b.filter_actions(|_| false).unwrap();
            assert!(b
                .definition
                .assertions
                .iter()
                .all(|a| !a.label().starts_with(Actions::LABEL)));
            // Non-actions assertions are untouched.
            assert!(b
                .definition
                .assertions
                .iter()
                .any(|a| a.label() == "org.test.assertion"));
        }

        // no-op when there is no actions assertion.
        #[test]
        fn filter_actions_noop_without_actions() {
            let mut b = removal_builder(json!({
                "assertions": [{ "label": "org.test.assertion", "data": "x" }]
            }));
            b.filter_actions(|_| false).unwrap();
            assert!(b
                .definition
                .assertions
                .iter()
                .all(|a| !a.label().starts_with(Actions::LABEL)));
        }

        // the v1 `c2pa.actions` label is preserved on rebuild.
        #[test]
        fn filter_actions_preserves_v1_label() {
            let mut b = removal_builder(json!({
                "assertions": [{ "label": "c2pa.actions", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.color_adjustments" },
                ]}}]
            }));
            b.filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            let label = b
                .definition
                .assertions
                .iter()
                .find(|a| a.label().starts_with(Actions::LABEL))
                .unwrap()
                .label()
                .to_string();
            assert_eq!(label, "c2pa.actions");
        }

        // the created/gathered flag on the actions assertion survives the in-place rebuild.
        #[test]
        fn filter_actions_preserves_created_flag() {
            let mut b = removal_builder(json!({
                "assertions": [{
                    "label": "c2pa.actions.v2",
                    "data": { "actions": [
                        created_action(),
                        { "action": "c2pa.color_adjustments" },
                    ]},
                    "created": true
                }]
            }));
            b.filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            let def = b
                .definition
                .assertions
                .iter()
                .find(|a| a.label().starts_with(Actions::LABEL))
                .unwrap();
            assert!(def.created(), "created flag must survive the rebuild");
        }

        // filter_actions applies to EVERY actions assertion (created-list and gathered-list).
        #[test]
        fn filter_actions_spans_all_assertions() {
            let mut b = removal_builder(json!({
                "assertions": [
                    { "label": "c2pa.actions.v2", "created": true, "data": { "actions": [
                        created_action(),
                        { "action": "c2pa.color_adjustments" },
                    ]}},
                    { "label": "c2pa.actions.v2", "data": { "actions": [
                        { "action": "c2pa.color_adjustments" },
                        { "action": "c2pa.cropped" },
                    ]}},
                ]
            }));
            // Drop color_adjustments from BOTH the created and the gathered actions assertion.
            b.filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            let all = builder_all_actions(&b);
            assert_eq!(all.len(), 2);
            // created-list keeps the inception action.
            assert_eq!(
                all[0]
                    .actions
                    .iter()
                    .map(|a| a.action())
                    .collect::<Vec<_>>(),
                vec![c2pa_action::CREATED]
            );
            // gathered-list keeps cropped.
            assert_eq!(
                all[1]
                    .actions
                    .iter()
                    .map(|a| a.action())
                    .collect::<Vec<_>>(),
                vec!["c2pa.cropped"]
            );
        }

        // filtering a gathered actions assertion to empty drops only it; the created one stays.
        #[test]
        fn filter_actions_drops_only_emptied_gathered_assertion() {
            let mut b = removal_builder(json!({
                "assertions": [
                    { "label": "c2pa.actions.v2", "created": true, "data": { "actions": [ created_action() ]}},
                    { "label": "c2pa.actions.v2", "data": { "actions": [
                        { "action": "c2pa.color_adjustments" },
                    ]}},
                ]
            }));
            b.filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            let all = builder_all_actions(&b);
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].actions[0].action(), c2pa_action::CREATED);
        }

        // an ingredient referenced only by a removed action is pruned.
        #[test]
        fn filter_ingredients_prunes_orphan_after_action_removal() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    { "title": "keep", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_keep", "instance_id": "id_keep" },
                    { "title": "drop", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_drop", "instance_id": "id_drop" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing_keep"] } },
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing_drop"] } },
                ]}}]
            }));
            b.filter_actions(|a| {
                !a.get_parameter::<Vec<String>>("ingredientIds")
                    .map(|ids| ids.iter().any(|i| i == "ing_drop"))
                    .unwrap_or(false)
            })
            .unwrap();
            b.filter_ingredients(|_| false).unwrap();
            let labels: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.label().unwrap().to_string())
                .collect();
            assert_eq!(labels, vec!["ing_keep"]);
        }

        // a parentOf ingredient is kept even when no surviving action references it.
        #[test]
        fn filter_ingredients_keeps_parent_of() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    { "title": "parent", "format": "image/jpeg", "relationship": "parentOf", "label": "ing_parent", "instance_id": "id_parent" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [ created_action() ]}}]
            }));
            b.filter_ingredients(|_| false).unwrap();
            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(b.definition.ingredients[0].label(), Some("ing_parent"));
        }

        // an ingredient reference keeps it whether the ingredient carries a label only, an
        // instance_id only, or both (label is the effective id when present).
        #[test]
        fn filter_ingredients_matches_label_or_instance_id() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    // label only
                    { "title": "a", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_label" },
                    // instance_id only (no label)
                    { "title": "b", "format": "image/jpeg", "relationship": "componentOf", "instance_id": "id_only" },
                    // both present: label prevails as the effective id
                    { "title": "c", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_both", "instance_id": "id_both" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing_label"] } },
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["id_only"] } },
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing_both"] } },
                ]}}]
            }));
            // Nothing is rescued by the predicate; all three survive purely via their references.
            b.filter_ingredients(|_| false).unwrap();
            assert_eq!(b.definition.ingredients.len(), 3);
        }

        // when an ingredient has both a label and an instance_id, the label is its effective id, so a
        // reference by instance_id alone does not keep it (mirrors how ingredientIds resolve).
        #[test]
        fn filter_ingredients_label_prevails_over_instance_id() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    { "title": "c", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_both", "instance_id": "id_both" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["id_both"] } },
                ]}}]
            }));
            b.filter_ingredients(|_| false).unwrap();
            // Referenced only by its instance_id, but the label is the effective id, so it is orphaned.
            assert!(b.definition.ingredients.is_empty());
        }

        // The instanceId parameter remains supported as an ingredient reference.
        #[test]
        fn filter_ingredients_instance_id_parameter_reference() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    { "title": "d", "format": "image/jpeg", "relationship": "componentOf", "instance_id": "dep_id" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "instanceId": "dep_id" } },
                ]}}]
            }));
            b.filter_ingredients(|_| false).unwrap();
            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(b.definition.ingredients[0].instance_id(), "dep_id");
        }

        // rewrite_action_ingredient_urls (and rewrite_one_ingredient_uri) directly: a positional ref
        // whose ingredient was pruned degrades to a logged Stale ref kept as-is, an out-of-range ref
        // is left Unchanged, and a valid shift is Rewritten. Driven directly because filter_ingredients
        // never prunes an ingredient that a surviving action still references.
        #[test]
        fn rewrite_action_ingredient_urls_stale_shift_and_out_of_range() {
            use std::collections::HashMap;
            let mut actions: Actions = serde_json::from_value(json!({ "actions": [
                { "action": "c2pa.placed", "parameters": { "ingredients": [
                    { "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3", "alg": "sha256", "hash": [1] },
                    { "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3__1", "alg": "sha256", "hash": [2] },
                    { "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3__9", "alg": "sha256", "hash": [3] },
                ]}},
            ]}))
            .unwrap();

            // Pre-prune order was [id0, id1]; id0 was pruned, id1 survives at new index 0.
            let pre_filter_ids = vec!["id0".to_string(), "id1".to_string()];
            let mut id_to_new_idx: HashMap<&str, usize> = HashMap::new();
            id_to_new_idx.insert("id1", 0);

            rewrite_action_ingredient_urls(&mut actions, &pre_filter_ids, &id_to_new_idx).unwrap();

            let urls: Vec<String> = actions.actions[0]
                .parameters()
                .unwrap()
                .ingredients
                .as_ref()
                .unwrap()
                .iter()
                .map(|u| u.url())
                .collect();
            // idx0 -> id0 pruned: Stale, left as-is.
            assert!(urls[0].ends_with("c2pa.ingredient.v3"));
            // __1 -> id1 moved to index 0: Rewritten to the base label.
            assert!(urls[1].ends_with("c2pa.ingredient.v3"));
            // __9 out of range: Unchanged.
            assert!(urls[2].ends_with("c2pa.ingredient.v3__9"));
        }

        // the keep-set spans EVERY actions assertion: an ingredient referenced only from the
        // gathered-list actions assertion must survive an orphan prune.
        #[test]
        fn filter_ingredients_keep_set_spans_all_assertions() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    { "title": "g", "format": "image/jpeg", "relationship": "componentOf", "label": "ing_gathered", "instance_id": "ing_gathered" },
                ],
                "assertions": [
                    { "label": "c2pa.actions.v2", "created": true, "data": { "actions": [ created_action() ]}},
                    { "label": "c2pa.actions.v2", "data": { "actions": [
                        { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ing_gathered"] } },
                    ]}},
                ]
            }));
            // The ingredient is referenced only by the gathered assertion; it must not be pruned.
            b.filter_ingredients(|_| false).unwrap();
            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(b.definition.ingredients[0].label(), Some("ing_gathered"));
        }

        // remove the middle ingredient (via its action); __2 collapses to __1, __1 -> base.
        #[test]
        fn filter_ingredients_reindex_middle_hole() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    positional_ingredient("ing0"),
                    positional_ingredient("ing1"),
                    positional_ingredient("ing2"),
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    positional_placed(0),
                    positional_placed(1),
                    positional_placed(2),
                ]}}]
            }));
            // Remove the action referencing ingredient[1] (__1), orphaning it.
            b.filter_actions(|a| !first_ing_url(a).is_some_and(|u| u.ends_with("__1")))
                .unwrap();
            b.filter_ingredients(|_| false).unwrap();

            // ingredient[1] gone; ingredient[2] shifted to index 1.
            let labels: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.label().unwrap().to_string())
                .collect();
            assert_eq!(labels, vec!["ing0", "ing2"]);

            let urls: Vec<String> = builder_actions(&b)
                .actions
                .iter()
                .filter_map(first_ing_url)
                .collect();
            assert!(urls.iter().any(|u| u.ends_with("c2pa.ingredient.v3"))); // idx0 base
            assert!(urls.iter().any(|u| u.ends_with("c2pa.ingredient.v3__1"))); // was __2 -> __1
            assert!(!urls.iter().any(|u| u.ends_with("__2")));
        }

        // multiple / non-contiguous removals leave no dangling or colliding __N.
        #[test]
        fn filter_ingredients_reindex_noncontiguous() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    positional_ingredient("ing0"),
                    positional_ingredient("ing1"),
                    positional_ingredient("ing2"),
                    positional_ingredient("ing3"),
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    positional_placed(0),
                    positional_placed(1),
                    positional_placed(2),
                    positional_placed(3),
                ]}}]
            }));
            // Remove the actions referencing ingredients at index 0 (base) and 2 (__2).
            b.filter_actions(|a| {
                !first_ing_url(a)
                    .is_some_and(|u| u.ends_with("c2pa.ingredient.v3") || u.ends_with("__2"))
            })
            .unwrap();
            b.filter_ingredients(|_| false).unwrap();

            let labels: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.label().unwrap().to_string())
                .collect();
            assert_eq!(labels, vec!["ing1", "ing3"]); // idx1 -> 0, idx3 -> 1

            let urls: Vec<String> = builder_actions(&b)
                .actions
                .iter()
                .filter_map(first_ing_url)
                .collect();
            assert!(urls.iter().any(|u| u.ends_with("c2pa.ingredient.v3"))); // ing1 -> idx0
            assert!(urls.iter().any(|u| u.ends_with("c2pa.ingredient.v3__1"))); // ing3 -> idx1
            assert!(!urls
                .iter()
                .any(|u| u.ends_with("__2") || u.ends_with("__3")));
        }

        // `c2pa.edited` + `inputTo` ingredient survives while its action survives; pruned when removed.
        #[test]
        fn filter_ingredients_edited_input_to() {
            let def = json!({
                "ingredients": [
                    { "title": "edit", "format": "image/jpeg", "relationship": "inputTo", "label": "ing_edit", "instance_id": "id_edit" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.edited", "parameters": { "ingredientIds": ["ing_edit"] } },
                ]}}]
            });

            // edited survives -> inputTo ingredient kept, relationship unchanged.
            let mut kept = removal_builder(def.clone());
            kept.filter_ingredients(|_| false).unwrap();
            assert_eq!(kept.definition.ingredients.len(), 1);
            assert_eq!(
                kept.definition.ingredients[0].relationship(),
                &Relationship::InputTo
            );

            // edited removed -> inputTo ingredient pruned.
            let mut dropped = removal_builder(def);
            dropped
                .filter_actions(|a| a.action() != "c2pa.edited")
                .unwrap();
            dropped.filter_ingredients(|_| false).unwrap();
            assert!(dropped.definition.ingredients.is_empty());
        }

        // a two-step filter_actions then filter_ingredients call can drop a
        // `c2pa.edited` action whose `inputTo` ingredient would otherwise have been rescued,
        // orphaning the link. `filter_actions_and_ingredients` closes that gap by rescuing
        // the action too.
        #[test]
        fn filter_actions_and_ingredients_rescues_edited_action_for_kept_ingredient() {
            let def = json!({
                "ingredients": [
                    { "title": "edit", "format": "image/jpeg", "relationship": "inputTo", "label": "ing_edit", "instance_id": "id_edit" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.edited", "parameters": { "ingredientIds": ["ing_edit"] } },
                ]}}]
            });

            // The action predicate alone would drop `c2pa.edited`, but the ingredient predicate
            // rescues its `inputTo` ingredient. The action must survive too, or the surviving
            // ingredient would be orphaned.
            let mut b = removal_builder(def);
            b.filter_actions_and_ingredients(
                |a| a.action() != "c2pa.edited",
                |ing| ing.label() == Some("ing_edit"),
            )
            .unwrap();

            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(
                b.definition.ingredients[0].relationship(),
                &Relationship::InputTo
            );
            assert!(builder_actions(&b)
                .actions
                .iter()
                .any(|a| a.action() == "c2pa.edited"));
        }

        // Contrast case: neither the action predicate nor the ingredient predicate keeps
        // anything, so both the action and its ingredient are pruned as before.
        #[test]
        fn filter_actions_and_ingredients_drops_unreferenced_and_unrescued() {
            let def = json!({
                "ingredients": [
                    { "title": "edit", "format": "image/jpeg", "relationship": "inputTo", "label": "ing_edit", "instance_id": "id_edit" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.edited", "parameters": { "ingredientIds": ["ing_edit"] } },
                ]}}]
            });

            let mut b = removal_builder(def);
            b.filter_actions_and_ingredients(|a| a.action() != "c2pa.edited", |_| false)
                .unwrap();

            assert!(b.definition.ingredients.is_empty());
            assert!(!builder_actions(&b)
                .actions
                .iter()
                .any(|a| a.action() == "c2pa.edited"));
        }

        // Regression test: a `c2pa.placed` action linking an ingredient via the v1 singular
        // `parameters.ingredient` HashedUri must be rescued the same way one linking via the
        // v2/v3 plural `parameters.ingredients` array is. Previously `action_ingredient_ref_ids`
        // only inspected the plural array, so a singular-only reference was invisible to the
        // rescue check and the action was silently dropped even though its ingredient survived.
        #[test]
        fn filter_actions_and_ingredients_rescues_via_singular_ingredient_reference() {
            let def = json!({
                "ingredients": [
                    positional_ingredient("my_ing"),
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    positional_placed_singular(0),
                ]}}]
            });

            // The action predicate alone would drop `c2pa.placed`; only the singular-reference
            // rescue of `my_ing` should save it.
            let mut b = removal_builder(def);
            b.filter_actions_and_ingredients(
                |a| a.action() != "c2pa.placed",
                |ing| ing.label() == Some("my_ing"),
            )
            .unwrap();

            assert_eq!(b.definition.ingredients.len(), 1);
            assert!(builder_actions(&b)
                .actions
                .iter()
                .any(|a| a.action() == "c2pa.placed"));
        }

        // Contrast case: an unrescued singular reference is dropped like any other, confirming
        // the rescue above is due to the ingredient predicate rather than some blanket keep.
        #[test]
        fn filter_actions_and_ingredients_drops_unrescued_singular_ingredient_reference() {
            let def = json!({
                "ingredients": [
                    positional_ingredient("not_my_ing"),
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    positional_placed_singular(0),
                ]}}]
            });

            let mut b = removal_builder(def);
            b.filter_actions_and_ingredients(|a| a.action() != "c2pa.placed", |_| false)
                .unwrap();

            assert!(b.definition.ingredients.is_empty());
            assert!(!builder_actions(&b)
                .actions
                .iter()
                .any(|a| a.action() == "c2pa.placed"));
        }

        // The singular `parameters.ingredient` URL must be repointed to a surviving ingredient's
        // new position after pruning shifts indices, the same way the plural array is
        // (`filter_ingredients_parent_of_nonzero_index` covers the plural case).
        #[test]
        fn filter_actions_and_ingredients_rewrites_singular_ingredient_reference_after_prune() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    positional_ingredient("orphan"), // idx0, pruned
                    positional_ingredient("kept"),    // idx1, referenced by the singular form
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    positional_placed_singular(1),
                ]}}]
            }));

            b.filter_actions_and_ingredients(|_| true, |ing| ing.label() == Some("kept"))
                .unwrap();

            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(b.definition.ingredients[0].label(), Some("kept"));
            // The reference moved from idx1 to idx0 as "orphan" was pruned.
            let url = builder_actions(&b)
                .actions
                .iter()
                .find(|a| a.action() == "c2pa.placed")
                .and_then(singular_ing_url)
                .unwrap();
            assert!(url.ends_with("c2pa.ingredient.v3"));
        }

        // Two ingredients with neither a `label` nor an `instance_id` both fall back to the same
        // `effective_id_internal() == "None"`. Rescue decisions must be tracked positionally, not
        // by that id, or rescuing one would incorrectly rescue the other too.
        #[test]
        fn filter_actions_and_ingredients_no_id_collision() {
            let def = json!({
                "ingredients": [
                    { "title": "no_id_1", "format": "image/jpeg", "relationship": "componentOf" },
                    { "title": "no_id_2", "format": "image/jpeg", "relationship": "componentOf" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                ]}}]
            });
            let mut b = removal_builder(def);
            b.filter_actions_and_ingredients(|_| true, |ing| ing.title() == Some("no_id_1"))
                .unwrap();

            let titles: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.title().unwrap().to_string())
                .collect();
            assert_eq!(titles, vec!["no_id_1"]);
        }

        // Index alignment across a set with holes to verify indices are kept in sync
        #[test]
        fn filter_actions_and_ingredients_rescue_index_alignment_across_hole() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    // idx0: referenced by the placed action => kept via the keep-set (the hole).
                    { "title": "ref",     "format": "image/jpeg", "relationship": "componentOf", "label": "ref",     "instance_id": "ref" },
                    // idx1..5: unreferenced; survival is decided solely by the positional rescue closure.
                    { "title": "prune-1", "format": "image/jpeg", "relationship": "componentOf", "label": "prune-1", "instance_id": "prune-1" },
                    { "title": "resc-2",  "format": "image/jpeg", "relationship": "componentOf", "label": "resc-2",  "instance_id": "resc-2" },
                    { "title": "prune-3", "format": "image/jpeg", "relationship": "componentOf", "label": "prune-3", "instance_id": "prune-3" },
                    { "title": "resc-4",  "format": "image/jpeg", "relationship": "componentOf", "label": "resc-4",  "instance_id": "resc-4" },
                    { "title": "prune-5", "format": "image/jpeg", "relationship": "componentOf", "label": "prune-5", "instance_id": "prune-5" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["ref"] } },
                ]}}]
            }));
            // Rescue exactly the "resc-*" ingredients.
            b.filter_actions_and_ingredients(
                |_| true,
                |ing| ing.title().is_some_and(|t| t.starts_with("resc")),
            )
            .unwrap();

            let titles: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.title().unwrap().to_string())
                .collect();
            assert_eq!(titles, vec!["ref", "resc-2", "resc-4"]);
        }

        // a parentOf ingredient at a non-zero index survives and its opened link re-indexes.
        #[test]
        fn filter_ingredients_parent_of_nonzero_index() {
            let mut b = removal_builder(json!({
                "ingredients": [
                    positional_ingredient("comp"),
                    { "title": "parent", "format": "image/jpeg", "relationship": "parentOf", "label": "parent", "instance_id": "parent" },
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    { "action": "c2pa.opened", "parameters": { "ingredients": [{
                        "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3__1",
                        "alg": "sha256", "hash": [9, 9]
                    }]}},
                    positional_placed(0),
                ]}}]
            }));
            // Remove the placed action (ref __0), orphaning the componentOf ingredient at index 0.
            b.filter_actions(|a| {
                !first_ing_url(a).is_some_and(|u| u.ends_with("c2pa.ingredient.v3"))
            })
            .unwrap();
            b.filter_ingredients(|_| false).unwrap();

            // Only the parentOf ingredient remains, now at index 0.
            assert_eq!(b.definition.ingredients.len(), 1);
            assert_eq!(
                b.definition.ingredients[0].relationship(),
                &Relationship::ParentOf
            );
            // opened's __1 reference re-indexed to the base label (idx 0).
            let opened_url = builder_actions(&b)
                .actions
                .iter()
                .find(|a| a.action() == c2pa_action::OPENED)
                .and_then(first_ing_url)
                .unwrap();
            assert!(opened_url.ends_with("c2pa.ingredient.v3"));
        }

        // a diamond ingredient shared by two actions re-indexes consistently and is kept
        // while at least one referencing action survives.
        #[test]
        fn filter_ingredients_diamond_shared() {
            let base_def = json!({
                "ingredients": [
                    positional_ingredient("orphan"), // idx0, referenced by nothing
                    positional_ingredient("shared"), // idx1, referenced by two actions
                ],
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.edited", "parameters": { "ingredients": [{
                        "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3__1", "alg": "sha256", "hash": [1] }]}},
                    { "action": "c2pa.placed", "parameters": { "ingredients": [{
                        "url": "self#jumbf=c2pa.assertions/c2pa.ingredient.v3__1", "alg": "sha256", "hash": [1] }]}},
                ]}}]
            });

            // Prune the orphan at idx0 -> shared moves to idx0; both actions must remap to base.
            let mut b = removal_builder(base_def.clone());
            b.filter_ingredients(|_| false).unwrap();
            let labels: Vec<_> = b
                .definition
                .ingredients
                .iter()
                .map(|i| i.label().unwrap().to_string())
                .collect();
            assert_eq!(labels, vec!["shared"]); // kept exactly once
            let ref_urls: Vec<String> = builder_actions(&b)
                .actions
                .iter()
                .filter_map(first_ing_url)
                .collect();
            assert_eq!(ref_urls.len(), 2);
            assert!(ref_urls.iter().all(|u| u.ends_with("c2pa.ingredient.v3")));

            // Remove only one of the two referring actions -> shared still referenced, not pruned.
            let mut b2 = removal_builder(base_def);
            b2.filter_actions(|a| a.action() != "c2pa.placed").unwrap();
            b2.filter_ingredients(|_| false).unwrap();
            let labels2: Vec<_> = b2
                .definition
                .ingredients
                .iter()
                .map(|i| i.label().unwrap().to_string())
                .collect();
            assert_eq!(labels2, vec!["shared"]);
        }

        /// Produce a signed JPEG (single `c2pa.created`) for use as a nested ingredient.
        fn signed_created_jpeg() -> Vec<u8> {
            let mut b = removal_builder(json!({
                "format": "image/jpeg",
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [ created_action() ]}}]
            }));
            let signer = test_signer(SigningAlg::Ps256);
            let mut dest = Cursor::new(Vec::new());
            b.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut dest,
            )
            .unwrap();
            dest.into_inner()
        }

        // a kept ingredient's embedded manifest chain is untouched by top-level pruning.
        #[test]
        fn filter_ingredients_preserves_nested_chain() {
            let nested = signed_created_jpeg();
            let mut b = removal_builder(json!({
                "format": "image/jpeg",
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.placed", "parameters": { "ingredientIds": ["nested"] } },
                ]}}]
            }));
            b.add_ingredient_from_stream(
                json!({ "title": "nested", "relationship": "componentOf", "label": "nested" })
                    .to_string(),
                "image/jpeg",
                &mut Cursor::new(nested),
            )
            .unwrap();

            // The nested ingredient is referenced, so it survives an orphan prune with its chain.
            b.filter_ingredients(|_| false).unwrap();
            assert_eq!(b.definition.ingredients.len(), 1);
            assert!(b.definition.ingredients[0].active_manifest().is_some());

            // Sign the top-level builder and confirm the nested chain reads back intact.
            let signer = test_signer(SigningAlg::Ps256);
            let mut dest = Cursor::new(Vec::new());
            b.sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(TEST_IMAGE_CLEAN),
                &mut dest,
            )
            .unwrap();
            dest.rewind().unwrap();
            let reader = Reader::default()
                .with_stream("image/jpeg", &mut dest)
                .unwrap();
            let active = reader.active_manifest().unwrap();
            let ing = &active.ingredients()[0];
            let nested_label = ing.active_manifest().expect("nested active_manifest");
            assert!(
                reader.get_manifest(nested_label).is_some(),
                "nested manifest chain must survive top-level pruning"
            );
        }

        // a deep-nested orphan is pruned by default but rescued by a manifest_data predicate.
        #[test]
        fn filter_ingredients_predicate_rescues_orphan() {
            let nested = signed_created_jpeg();
            let make = || {
                let mut b = removal_builder(json!({
                    "format": "image/jpeg",
                    "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [ created_action() ]}}]
                }));
                // Orphan ingredient: no action references it, but it carries an embedded manifest chain.
                b.add_ingredient_from_stream(
                    json!({ "title": "orphan", "relationship": "componentOf", "label": "orphan" })
                        .to_string(),
                    "image/jpeg",
                    &mut Cursor::new(nested.clone()),
                )
                .unwrap();
                b
            };

            // Default prune drops the orphan.
            let mut pruned = make();
            pruned.filter_ingredients(|_| false).unwrap();
            assert!(pruned.definition.ingredients.is_empty());

            // A predicate that inspects manifest_data rescues it (whole chain rides along).
            let mut rescued = make();
            rescued
                .filter_ingredients(|ing| ing.manifest_data().is_some())
                .unwrap();
            assert_eq!(rescued.definition.ingredients.len(), 1);
            assert!(rescued.definition.ingredients[0]
                .active_manifest()
                .is_some());
        }

        // end-to-end sign + re-read produces no action/ingredient validation failures.
        #[test]
        fn filter_removal_end_to_end() {
            // Case A: c2pa.created, remove a non-inception action and prune.
            let mut created = removal_builder(json!({
                "format": "image/jpeg",
                "assertions": [{ "label": "c2pa.actions.v2", "data": { "actions": [
                    created_action(),
                    { "action": "c2pa.color_adjustments" },
                ]}}]
            }));
            created
                .filter_actions(|a| a.action() != "c2pa.color_adjustments")
                .unwrap();
            created.filter_ingredients(|_| false).unwrap();
            assert_no_action_failures(sign_and_read(created));

            // Case B: c2pa.opened + parentOf; remove the placed action and prune its ingredient.
            let mut source = Cursor::new(TEST_IMAGE);
            let mut opened = Builder::default().with_definition(manifest_json()).unwrap();
            opened
                .add_ingredient_from_stream(parent_json(), "image/jpeg", &mut source)
                .unwrap();
            opened
                .resources
                .add("thumbnail.jpg", TEST_THUMBNAIL.to_vec())
                .unwrap();
            opened
                .filter_actions(|a| a.action() != "c2pa.placed")
                .unwrap();
            opened.filter_ingredients(|_| false).unwrap();
            // The parentOf (CA.jpg) ingredient survives; the componentOf INGREDIENT_2 is gone.
            assert!(opened.definition.ingredients.iter().any(|i| i.is_parent()));
            assert!(!opened
                .definition
                .ingredients
                .iter()
                .any(|i| i.label() == Some("INGREDIENT_2")));
            assert_no_action_failures(sign_and_read(opened));
        }
    }

    /// A signing credential that a stapled OCSP response reports as revoked is
    /// not trusted, even though its certificate chain reaches a trust anchor.
    #[test]
    fn revoked_signing_credential_is_not_trusted() {
        use c2pa_raw_crypto::{signer_from_private_key, RawSigner};

        use crate::{
            crypto::{cert_chain_pem_to_der, cose::cose_reserve_size},
            validation_status::{
                ValidationStatus, CLAIM_SIGNATURE_VALIDATED, SIGNING_CREDENTIAL_REVOKED,
                SIGNING_CREDENTIAL_TRUSTED,
            },
        };

        struct OcspSigner {
            raw_signer: Box<dyn RawSigner>,
            cert_chain: Vec<Vec<u8>>,
            ocsp_rsp: Vec<u8>,
        }

        impl Signer for OcspSigner {
            fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
                Ok(self.raw_signer.sign(data)?)
            }

            fn alg(&self) -> SigningAlg {
                SigningAlg::Es256
            }

            fn certs(&self) -> Result<Vec<Vec<u8>>> {
                Ok(self.cert_chain.clone())
            }

            fn reserve_size(&self) -> usize {
                cose_reserve_size(
                    self.raw_signer.max_signature_size(),
                    &self.cert_chain,
                    false,
                    Some(&self.ocsp_rsp),
                )
            }

            fn ocsp_val(&self) -> Option<Vec<u8>> {
                Some(self.ocsp_rsp.clone())
            }
        }

        // A response from a test responder saying the es256 test signer was
        // revoked on 2025-01-01.
        let signer = OcspSigner {
            raw_signer: signer_from_private_key(
                include_bytes!("../tests/fixtures/certs/es256.pem"),
                SigningAlg::Es256,
            )
            .unwrap(),
            cert_chain: cert_chain_pem_to_der(include_bytes!("../tests/fixtures/certs/es256.pub"))
                .unwrap(),
            ocsp_rsp: include_bytes!("../tests/fixtures/crypto/ocsp/es256_revoked_response.der")
                .to_vec(),
        };

        let format = "image/jpeg";
        let mut source = Cursor::new(TEST_IMAGE_CLEAN);
        let mut dest = Cursor::new(Vec::new());
        let sign_context = Context::new()
            .with_settings(json!({"verify": {"verify_after_sign": false}}))
            .unwrap();
        Builder::from_context(sign_context)
            .sign(&signer, format, &mut source, &mut dest)
            .unwrap();

        // Trust the test certificates, and the test OCSP responder directly.
        let read_context = Context::new()
            .with_settings(json!({
                "trust": {"anchors": [{
                    "trust_anchors": include_str!("../tests/fixtures/certs/trust/test_cert_root_bundle.pem"),
                    "trust_kind": "manifest",
                    "allowed_list": include_str!("../tests/fixtures/crypto/ocsp/es256_revoked_responder.pem"),
                }]},
                "verify": {"ocsp_fetch": false},
            }))
            .unwrap();
        dest.rewind().unwrap();
        let reader = Reader::from_context(read_context)
            .with_stream(format, &mut dest)
            .unwrap();

        let results = reader
            .validation_results()
            .unwrap()
            .active_manifest()
            .unwrap();
        let has = |codes: &[ValidationStatus], code: &str| codes.iter().any(|s| s.code() == code);
        assert!(has(results.failure(), SIGNING_CREDENTIAL_REVOKED));
        assert!(!has(results.success(), SIGNING_CREDENTIAL_TRUSTED));
        assert!(!has(results.success(), CLAIM_SIGNATURE_VALIDATED));
    }
}
