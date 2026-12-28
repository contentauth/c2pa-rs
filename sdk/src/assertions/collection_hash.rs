use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Component, Path, PathBuf},
};

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

use crate::{
    assertion::{Assertion, AssertionBase, AssertionCbor},
    assertions::{labels::COLLECTION_HASH, AssetType},
    asset_handlers::zip_io::{zip_central_directory_range, zip_uri_ranges},
    hash_stream_by_alg,
    hash_utils::{hash_size_by_alg, verify_stream_by_alg},
    utils::mime,
    validation_status::{
        ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT, ASSERTION_COLLECTIONHASH_INVALID_URI,
        ASSERTION_COLLECTIONHASH_MALFORMED,
    },
    Error, HashRange, Result,
};

const ASSERTION_CREATION_VERSION: usize = 1;

/// A collection hash is used to hash multiple files within a collection (e.g. a folder or a zip file).
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct CollectionHash {
    /// List of files and their metadata in the collection.
    #[serde(deserialize_with = "compat::deserialize_uris")]
    pub uris: Vec<UriHashedDataMap>,

    /// Algorithm used to hash the files.
    pub alg: String,

    /// Hash of the ZIP central directory.
    ///
    /// This field only needs to be specified if the collection hash is for a ZIP file.
    #[serde(with = "serde_bytes", default, skip_serializing_if = "Option::is_none")]
    pub zip_central_directory_hash: Option<Vec<u8>>,
}

/// Information about a file in a [`CollectionHash`][CollectionHash].
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct UriHashedDataMap {
    /// Relative URI of the file in the collection.
    ///
    /// Path segments are separated by `/` regardless of the operating system.
    pub uri: String,

    /// Hash of the entire file contents.
    ///
    /// For a ZIP, the hash must span starting from the file header to the end of the compressed file data.
    #[serde(with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    pub hash: Option<Vec<u8>>,

    /// Size of the file in the collection.
    ///
    /// For a ZIP, the size must span from the file header to the end of the compressed file data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,

    /// Mime type of the file.
    ///
    /// Note that this field is specified as `dc:format` during serialization/deserialization.
    #[serde(rename = "dc:format", skip_serializing_if = "Option::is_none")]
    pub dc_format: Option<String>,

    /// Additional information about the type of data in the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_types: Option<Vec<AssetType>>,
}

impl UriHashedDataMap {
    /// Create a new entry for the given URI with no hash or metadata.
    pub fn new(uri: String) -> Self {
        Self {
            uri,
            hash: None,
            size: None,
            dc_format: None,
            data_types: None,
        }
    }
}

impl CollectionHash {
    pub const LABEL: &'static str = COLLECTION_HASH;

    /// Create a new, empty collection hash that hashes with the given algorithm.
    ///
    /// The base path (the root that URIs are resolved against when hashing) is supplied to
    /// [`gen_hash`](Self::gen_hash) and [`verify_hash`](Self::verify_hash).
    pub fn new(alg: String) -> Self {
        Self {
            uris: Vec::new(),
            alg,
            zip_central_directory_hash: None,
        }
    }

    /// Returns the entry for the given URI, if any.
    pub fn get(&self, uri: &str) -> Option<&UriHashedDataMap> {
        self.uris.iter().find(|entry| entry.uri == uri)
    }

    /// Adds a new file to the collection hash.
    ///
    /// The specified path MUST be a file, not a directory. If an entry with the same URI
    /// already exists, it is replaced.
    pub fn add_file(&mut self, path: PathBuf) -> Result<()> {
        if !path.is_file() {
            return Err(Error::BadParam(format!(
                "collection hashes must only contain files, got `{}`",
                path.display()
            )));
        }

        for component in path.components() {
            match component {
                Component::CurDir | Component::ParentDir => {
                    return Err(Error::BadParam(format!(
                        "URI `{}` must not contain relative components: `.` nor `..`",
                        path.display()
                    )));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(Error::BadParam(format!(
                        "URI `{}` must be relative, not absolute",
                        path.display()
                    )));
                }
                _ => {}
            }
        }

        let format = mime::mime_from_path(&path);
        let metadata = fs::metadata(&path)?;
        let entry = UriHashedDataMap {
            uri: Self::path_to_uri(&path)?,
            hash: None,
            size: Some(metadata.len()),
            dc_format: format,
            data_types: None,
        };
        match self
            .uris
            .iter_mut()
            .find(|existing_entry| existing_entry.uri == entry.uri)
        {
            Some(existing) => *existing = entry,
            None => self.uris.push(entry),
        }

        Ok(())
    }

    /// Generate the hashes for the files in the collection.
    ///
    /// The base path is the directory that each URI is resolved against.
    pub fn gen_hash(&mut self, base_path: &Path) -> Result<()> {
        if base_path.is_file() {
            return Err(Error::BadParam(format!(
                "base path must be a directory, got `{}`",
                base_path.display()
            )));
        }

        for uri_map in &mut self.uris {
            let uri = Path::new(&uri_map.uri);
            Self::validate_uri(uri)?;

            let mut file = File::open(base_path.join(uri)).map_err(|err| match err.kind() {
                io::ErrorKind::NotFound => {
                    Error::C2PAValidation(ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT.to_string())
                }
                _ => Error::IoError(err),
            })?;
            let file_len = match uri_map.size {
                Some(file_len) => file_len,
                None => file.metadata()?.len(),
            };
            uri_map.hash = Some(hash_stream_by_alg(
                &self.alg,
                &mut file,
                Some(vec![HashRange::new(0, file_len)]),
                false,
            )?);
        }

        Ok(())
    }

    /// Validate the hashes for the files in the collection.
    ///
    /// The base path is the directory that each URI is resolved against.
    pub fn verify_hash(&self, base_path: &Path) -> Result<()> {
        if base_path.is_file() {
            return Err(Error::BadParam(format!(
                "base path must be a directory, got `{}`",
                base_path.display()
            )));
        }

        if self.uris.is_empty() {
            return Err(Error::C2PAValidation(
                ASSERTION_COLLECTIONHASH_MALFORMED.to_string(),
            ));
        }

        for uri_map in &self.uris {
            let hash = uri_map.hash.as_ref().ok_or_else(|| {
                Error::C2PAValidation(ASSERTION_COLLECTIONHASH_MALFORMED.to_string())
            })?;

            let uri = Path::new(&uri_map.uri);
            Self::validate_uri(uri)?;

            let mut file = File::open(base_path.join(uri)).map_err(|err| match err.kind() {
                io::ErrorKind::NotFound => {
                    Error::C2PAValidation(ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT.to_string())
                }
                _ => Error::IoError(err),
            })?;
            let file_len = file.metadata()?.len();

            if !verify_stream_by_alg(
                &self.alg,
                hash,
                &mut file,
                Some(vec![HashRange::new(0, file_len)]),
                false,
            ) {
                return Err(Error::HashMismatch(format!(
                    "hash for {} does not match",
                    uri_map.uri
                )));
            }
        }

        Ok(())
    }

    /// Generate the collection hash for a ZIP-based asset.
    pub fn gen_hash_from_zip_stream<R>(&mut self, stream: &mut R) -> Result<()>
    where
        R: Read + Seek + ?Sized,
    {
        self.gen_zip_central_directory_hash(stream)?;
        self.gen_zip_uri_hashes(stream)?;

        Ok(())
    }

    /// Generate the hash for each file entry in a ZIP stream.
    ///
    /// Use [`gen_zip_central_directory_hash`](Self::gen_zip_central_directory_hash) to compute
    /// the central directory hash.
    pub fn gen_zip_uri_hashes<R>(&mut self, stream: &mut R) -> Result<()>
    where
        R: Read + Seek + ?Sized,
    {
        self.uris = Vec::new();
        for (path, hash_range) in zip_uri_ranges(stream)? {
            let hash =
                hash_stream_by_alg(&self.alg, stream, Some(vec![hash_range.clone()]), false)?;
            self.uris.push(UriHashedDataMap {
                uri: Self::path_to_uri(&path)?,
                hash: Some(hash),
                size: Some(hash_range.length()),
                dc_format: mime::mime_from_path(&path),
                data_types: None,
            });
        }

        // sort by URI for deterministic output
        self.uris.sort_by(|a, b| a.uri.cmp(&b.uri));

        Ok(())
    }

    /// Generate the ZIP central directory hash.
    ///
    /// Use [`gen_zip_uri_hashes`](Self::gen_zip_uri_hashes) to generate the per-file hashes.
    pub fn gen_zip_central_directory_hash<R>(&mut self, stream: &mut R) -> Result<()>
    where
        R: Read + Seek + ?Sized,
    {
        let zip_central_directory_inclusions = zip_central_directory_range(stream)?;
        self.zip_central_directory_hash = Some(hash_stream_by_alg(
            &self.alg,
            stream,
            Some(zip_central_directory_inclusions),
            false,
        )?);

        Ok(())
    }

    /// Set a zero-filled placeholder for the ZIP central directory hash based on the
    /// collection hash's algorithm.
    ///
    /// Use [`gen_zip_central_directory_hash`](Self::gen_zip_central_directory_hash) to generate
    /// the finalized hash over the central directory.
    pub fn set_placeholder_zip_central_directory_hash(&mut self) -> Result<()> {
        self.zip_central_directory_hash = Some(vec![0u8; hash_size_by_alg(&self.alg)?]);
        Ok(())
    }

    /// Verify the collection hash for a ZIP-based asset.
    pub fn verify_zip_stream_hash<R>(&self, stream: &mut R, alg: Option<&str>) -> Result<()>
    where
        R: Read + Seek + ?Sized,
    {
        let alg = alg.unwrap_or(self.alg.as_str());

        if self.uris.is_empty() {
            return Err(Error::C2PAValidation(
                ASSERTION_COLLECTIONHASH_MALFORMED.to_string(),
            ));
        }

        let zip_central_directory_hash = self
            .zip_central_directory_hash
            .as_ref()
            .ok_or_else(|| Error::C2PAValidation(ASSERTION_COLLECTIONHASH_MALFORMED.to_string()))?;

        let zip_central_directory_hash_range = zip_central_directory_range(stream)?;
        if !verify_stream_by_alg(
            alg,
            zip_central_directory_hash,
            stream,
            Some(zip_central_directory_hash_range),
            false,
        ) {
            return Err(Error::HashMismatch(
                "hashes do not match for ZIP central directory".to_owned(),
            ));
        }

        let uri_ranges = zip_uri_ranges(stream)?;
        for uri_map in &self.uris {
            let (path, hash_range) = Self::resolve_zip_uri(&uri_ranges, &uri_map.uri)?;

            let hash = uri_map.hash.as_ref().ok_or_else(|| {
                Error::C2PAValidation(ASSERTION_COLLECTIONHASH_MALFORMED.to_string())
            })?;

            if !verify_stream_by_alg(alg, hash, stream, Some(vec![hash_range]), false) {
                return Err(Error::HashMismatch(format!(
                    "hash for {} does not match",
                    path.display()
                )));
            }
        }

        Ok(())
    }

    /// Finds the ZIP entry that a collection URI refers to.
    ///
    /// The URI is matched literally first. If no entry has that exact name, it is matched again
    /// after percent-decoding: `uri` is a relative URI reference, so a signer may percent-encode
    /// characters that are not allowed in a URI path. OOXML packages always contain
    /// `[Content_Types].xml`, which such a signer lists as `%5BContent_Types%5D.xml`.
    ///
    /// Both forms are checked with [`validate_uri`](Self::validate_uri), so an encoded `..` or
    /// leading `/` is still rejected.
    fn resolve_zip_uri(
        uri_ranges: &HashMap<PathBuf, HashRange>,
        uri: &str,
    ) -> Result<(PathBuf, HashRange)> {
        let literal = PathBuf::from(Self::path_to_uri(Path::new(uri))?);
        Self::validate_uri(&literal)?;
        if let Some(hash_range) = uri_ranges.get(&literal) {
            return Ok((literal, hash_range.clone()));
        }

        let decoded = percent_decode_str(uri)
            .decode_utf8()
            .map_err(|_| Error::C2PAValidation(ASSERTION_COLLECTIONHASH_INVALID_URI.to_string()))?;
        let decoded = PathBuf::from(Self::path_to_uri(Path::new(decoded.as_ref()))?);
        Self::validate_uri(&decoded)?;
        let hash_range = uri_ranges.get(&decoded).cloned().ok_or_else(|| {
            Error::C2PAValidation(ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT.to_string())
        })?;

        Ok((decoded, hash_range))
    }

    /// Converts a path to a URI.
    ///
    /// Path needs to be a valid URI, so normalize separators.
    /// https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html#_fields_2
    fn path_to_uri(path: &Path) -> Result<String> {
        let path = path.to_str().ok_or_else(|| {
            Error::BadParam(format!("path `{}` is not valid UTF-8", path.display()))
        })?;
        Ok(path.replace('\\', "/"))
    }

    /// Validates a collection URI per the C2PA spec.
    ///
    /// Ensures the only components in the new path are "normal," such that
    /// they do not reference absolute paths outside of the base path. The reason
    /// for this is due to the behavior of [`Path::join`] potentially overwriting
    /// the base path with absolute paths given certain conditions (see examples
    /// in docs).
    fn validate_uri(uri: &Path) -> Result<()> {
        if uri.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        }) {
            return Err(Error::C2PAValidation(
                ASSERTION_COLLECTIONHASH_INVALID_URI.to_string(),
            ));
        }

        Ok(())
    }
}

impl AssertionBase for CollectionHash {
    const LABEL: &'static str = Self::LABEL;
    const VERSION: Option<usize> = Some(ASSERTION_CREATION_VERSION);

    fn from_assertion(assertion: &Assertion) -> Result<Self> {
        Self::from_cbor_assertion(assertion)
    }

    fn to_assertion(&self) -> Result<Assertion> {
        Self::to_cbor_assertion(self)
    }
}

impl AssertionCbor for CollectionHash {}

/// Deserialization support for [`CollectionHash::uris`].
///
/// C2PA requires `uris` to be encoded as an array of objects, but older versions of the
/// SDK encoded it as a map of objects keyed by URI. Both forms are accepted here.
mod compat {
    use std::fmt;

    use serde::{
        de::{MapAccess, SeqAccess, Visitor},
        Deserialize, Deserializer,
    };

    use super::{AssetType, UriHashedDataMap};

    /// Legacy on-wire representation of a [`UriHashedDataMap`], where the URI is the map key.
    #[derive(Deserialize)]
    struct LegacyUriHashedDataMap {
        #[serde(with = "serde_bytes")]
        hash: Option<Vec<u8>>,

        size: Option<u64>,

        #[serde(rename = "dc:format")]
        dc_format: Option<String>,

        data_types: Option<Vec<AssetType>>,
    }

    struct UrisVisitor;

    impl<'de> Visitor<'de> for UrisVisitor {
        type Value = Vec<UriHashedDataMap>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an array of URI entries or a map keyed by URI")
        }

        // spec compliant impl
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut uris = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(entry) = seq.next_element::<UriHashedDataMap>()? {
                uris.push(entry);
            }
            Ok(uris)
        }

        // backwards compat impl
        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut uris = Vec::with_capacity(access.size_hint().unwrap_or(0));
            while let Some((uri, map)) = access.next_entry::<String, LegacyUriHashedDataMap>()? {
                uris.push(UriHashedDataMap {
                    uri,
                    hash: map.hash,
                    size: map.size,
                    dc_format: map.dc_format,
                    data_types: map.data_types,
                });
            }
            // sort by URI for deterministic ordering
            uris.sort_by(|a, b| a.uri.cmp(&b.uri));
            Ok(uris)
        }
    }

    pub(super) fn deserialize_uris<'de, D>(
        deserializer: D,
    ) -> Result<Vec<UriHashedDataMap>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UrisVisitor)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, io::Cursor};

    #[cfg(not(target_arch = "wasm32"))]
    use tempfile::TempDir;

    use super::*;

    const ZIP_SAMPLE1: &[u8] = include_bytes!("../../tests/fixtures/sample1.zip");

    fn gen_zip_collection_hash() -> Result<CollectionHash> {
        let mut stream = Cursor::new(ZIP_SAMPLE1);
        let mut collection = CollectionHash::new("sha256".to_owned());
        collection.gen_hash_from_zip_stream(&mut stream)?;

        Ok(collection)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn gen_dir_collection_hash() -> Result<(TempDir, CollectionHash)> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("a.txt"), b"hello")?;
        fs::create_dir(dir.path().join("sub"))?;
        fs::write(dir.path().join("sub").join("b.txt"), b"world")?;

        let mut collection = CollectionHash::new("sha256".to_owned());
        for uri in ["a.txt", "sub/b.txt"] {
            collection.uris.push(UriHashedDataMap::new(uri.to_owned()));
        }
        collection.gen_hash(dir.path())?;

        Ok((dir, collection))
    }

    #[test]
    fn test_verify_zip_stream_hash_roundtrip() -> Result<()> {
        let collection = gen_zip_collection_hash()?;
        let restored = CollectionHash::from_assertion(&collection.to_assertion()?)?;

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        restored.verify_zip_stream_hash(&mut stream, None)?;

        Ok(())
    }

    #[test]
    fn test_uris_serialize_as_array_of_objects() -> Result<()> {
        let collection = gen_zip_collection_hash()?;

        let wire: serde_json::Value = serde_json::to_value(&collection)?;
        let entries = wire["uris"]
            .as_array()
            .ok_or_else(|| Error::BadParam("`uris` must serialize as an array".to_owned()))?;
        assert_eq!(entries.len(), collection.uris.len());

        for entry in entries {
            assert!(entry["uri"].is_string(), "each entry must carry a `uri`");
            assert!(entry["hash"].is_array(), "each entry must carry a `hash`");
        }

        let restored: CollectionHash = serde_json::from_value(wire)?;
        assert_eq!(restored.uris, collection.uris);

        Ok(())
    }

    #[test]
    fn test_uris_read_legacy_map_and_array_forms() -> Result<()> {
        let collection = gen_zip_collection_hash()?;
        let array_form = c2pa_cbor::to_vec(&collection)?;

        #[derive(Serialize)]
        struct LegacyUriHashedDataMap {
            #[serde(with = "serde_bytes", skip_serializing_if = "Option::is_none")]
            hash: Option<Vec<u8>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            size: Option<u64>,
            #[serde(rename = "dc:format", skip_serializing_if = "Option::is_none")]
            dc_format: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            data_types: Option<Vec<AssetType>>,
        }

        #[derive(Serialize)]
        struct LegacyCollectionHash {
            uris: HashMap<String, LegacyUriHashedDataMap>,
            alg: String,
            #[serde(with = "serde_bytes", skip_serializing_if = "Option::is_none")]
            zip_central_directory_hash: Option<Vec<u8>>,
        }
        let legacy_src = gen_zip_collection_hash()?;
        let legacy = LegacyCollectionHash {
            uris: legacy_src
                .uris
                .into_iter()
                .map(|entry| {
                    (
                        entry.uri,
                        LegacyUriHashedDataMap {
                            hash: entry.hash,
                            size: entry.size,
                            dc_format: entry.dc_format,
                            data_types: entry.data_types,
                        },
                    )
                })
                .collect(),
            alg: legacy_src.alg,
            zip_central_directory_hash: legacy_src.zip_central_directory_hash,
        };
        let map_form = c2pa_cbor::to_vec(&legacy)?;

        let from_array: CollectionHash = c2pa_cbor::from_slice(&array_form)?;
        let from_map: CollectionHash = c2pa_cbor::from_slice(&map_form)?;
        assert_eq!(from_array, collection);
        assert_eq!(from_map, collection);

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        from_map.verify_zip_stream_hash(&mut stream, None)?;

        Ok(())
    }

    #[test]
    fn test_zip_uri_hash_separators_do_not_depend_on_operating_system() -> Result<()> {
        // PathBuf separator depends on the platform (operating system).
        // Here we run verification with paths having `/`, then `\`.
        let nested = "sample1/test1/test1.txt";
        for possible_separator in ['/', '\\'] {
            let mut hash_collection = gen_zip_collection_hash()?;
            for uri_map in &mut hash_collection.uris {
                uri_map.uri = uri_map.uri.replace('/', &possible_separator.to_string());
            }

            let mut zip_sample_one_stream = Cursor::new(ZIP_SAMPLE1);
            // An error here means there is a parsing issue due to separators.
            hash_collection.verify_zip_stream_hash(&mut zip_sample_one_stream, None)?;

            // Verify a hash mismatch is still detected.
            let mut hash_collection = gen_zip_collection_hash()?;
            let mut corrupted = false;
            for uri_map in &mut hash_collection.uris {
                if uri_map.uri == nested {
                    uri_map.hash = Some(vec![0; 32]);
                    corrupted = true;
                }
                uri_map.uri = uri_map.uri.replace('/', &possible_separator.to_string());
            }
            assert!(corrupted);

            let mut zip_sample_one_stream = Cursor::new(ZIP_SAMPLE1);
            assert!(matches!(
                hash_collection.verify_zip_stream_hash(&mut zip_sample_one_stream, None),
                Err(Error::HashMismatch(_))
            ));
        }

        Ok(())
    }

    #[test]
    fn test_verify_zip_stream_hash_mismatch() -> Result<()> {
        let mut collection = gen_zip_collection_hash()?;
        if let Some(entry) = collection.uris.first_mut() {
            entry.hash = Some(vec![0; 32]);
        }

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut stream, None),
            Err(Error::HashMismatch(_))
        ));

        Ok(())
    }

    #[test]
    fn test_verify_zip_empty_uris_is_malformed() -> Result<()> {
        let collection = CollectionHash::new("sha256".to_owned());

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut stream, None),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_MALFORMED
        ));

        Ok(())
    }

    #[test]
    fn test_verify_zip_missing_central_directory_hash_is_malformed() -> Result<()> {
        let mut collection = gen_zip_collection_hash()?;
        collection.zip_central_directory_hash = None;

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut stream, None),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_MALFORMED
        ));

        Ok(())
    }

    #[test]
    fn test_verify_zip_invalid_uri() -> Result<()> {
        let mut collection = gen_zip_collection_hash()?;
        collection.uris.push(UriHashedDataMap {
            uri: "../evil.txt".into(),
            hash: Some(vec![0; 32]),
            size: Some(0),
            dc_format: None,
            data_types: None,
        });

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut stream, None),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_INVALID_URI
        ));

        Ok(())
    }

    #[test]
    fn test_verify_zip_absolute_uri() -> Result<()> {
        for evil in ["/etc/passwd", "/tmp/evil.txt"] {
            let mut collection = gen_zip_collection_hash()?;
            collection.uris.push(UriHashedDataMap {
                uri: evil.into(),
                hash: Some(vec![0; 32]),
                size: Some(0),
                dc_format: None,
                data_types: None,
            });

            let mut stream = Cursor::new(ZIP_SAMPLE1);
            assert!(matches!(
                collection.verify_zip_stream_hash(&mut stream, None),
                Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_INVALID_URI
            ));
        }

        Ok(())
    }

    #[test]
    fn test_verify_zip_incorrect_file_count() -> Result<()> {
        let mut collection = gen_zip_collection_hash()?;
        collection.uris.push(UriHashedDataMap {
            uri: "sample1/not_in_zip.txt".into(),
            hash: Some(vec![0; 32]),
            size: Some(0),
            dc_format: None,
            data_types: None,
        });

        let mut stream = Cursor::new(ZIP_SAMPLE1);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut stream, None),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT
        ));

        Ok(())
    }

    /// A minimal OOXML-shaped package: every OOXML file has `[Content_Types].xml` at its root.
    fn ooxml_like_zip() -> Vec<u8> {
        use std::io::Write as _;

        use zip::{write::SimpleFileOptions, ZipWriter};

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in [
            ("[Content_Types].xml", b"<Types/>".as_slice()),
            ("word/document.xml", b"<w:document/>".as_slice()),
        ] {
            writer
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(body).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn test_verify_zip_percent_encoded_uri() -> Result<()> {
        let zip = ooxml_like_zip();
        let mut collection = CollectionHash::new("sha256".to_owned());
        collection.gen_hash_from_zip_stream(&mut Cursor::new(&zip))?;

        // A signer that writes `uri` as a URI reference percent-encodes the brackets.
        let entry = collection
            .uris
            .iter_mut()
            .find(|entry| entry.uri == "[Content_Types].xml")
            .ok_or_else(|| Error::BadParam("`[Content_Types].xml` must be hashed".to_owned()))?;
        entry.uri = "%5BContent_Types%5D.xml".to_owned();
        collection.verify_zip_stream_hash(&mut Cursor::new(&zip), None)?;

        // The decoded entry is really hashed: a wrong hash is still a mismatch.
        let entry = collection
            .uris
            .iter_mut()
            .find(|entry| entry.uri == "%5BContent_Types%5D.xml")
            .ok_or_else(|| Error::BadParam("encoded entry must be present".to_owned()))?;
        entry.hash = Some(vec![0; 32]);
        assert!(matches!(
            collection.verify_zip_stream_hash(&mut Cursor::new(&zip), None),
            Err(Error::HashMismatch(_))
        ));

        Ok(())
    }

    #[test]
    fn test_verify_zip_percent_encoded_uri_still_validated() -> Result<()> {
        for (uri, expected) in [
            ("%2E%2E/evil.txt", ASSERTION_COLLECTIONHASH_INVALID_URI),
            ("%2Fetc%2Fpasswd", ASSERTION_COLLECTIONHASH_INVALID_URI),
            ("%FF.txt", ASSERTION_COLLECTIONHASH_INVALID_URI),
            (
                "sample1/not%20in%20zip.txt",
                ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT,
            ),
        ] {
            let mut collection = gen_zip_collection_hash()?;
            collection.uris.push(UriHashedDataMap {
                uri: uri.into(),
                hash: Some(vec![0; 32]),
                size: Some(0),
                dc_format: None,
                data_types: None,
            });

            let mut stream = Cursor::new(ZIP_SAMPLE1);
            let result = collection.verify_zip_stream_hash(&mut stream, None);
            assert!(
                matches!(&result, Err(Error::C2PAValidation(code)) if code == expected),
                "{uri}: {result:?}"
            );
        }

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_directory_collection_roundtrip() -> Result<()> {
        let (dir, collection) = gen_dir_collection_hash()?;
        collection.verify_hash(dir.path())?;

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_directory_verify_mismatch() -> Result<()> {
        let (dir, collection) = gen_dir_collection_hash()?;
        fs::write(dir.path().join("a.txt"), b"tampered")?;

        assert!(matches!(
            collection.verify_hash(dir.path()),
            Err(Error::HashMismatch(_))
        ));

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_directory_verify_incorrect_file_count() -> Result<()> {
        let (dir, collection) = gen_dir_collection_hash()?;
        fs::remove_file(dir.path().join("a.txt"))?;

        assert!(matches!(
            collection.verify_hash(dir.path()),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT
        ));

        Ok(())
    }

    #[test]
    fn test_directory_verify_empty_uris_is_malformed() -> Result<()> {
        let collection = CollectionHash::new("sha256".to_owned());

        assert!(matches!(
            collection.verify_hash(Path::new(".")),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_MALFORMED
        ));

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_directory_verify_missing_hash_is_malformed() -> Result<()> {
        let (dir, mut collection) = gen_dir_collection_hash()?;
        if let Some(entry) = collection.uris.first_mut() {
            entry.hash = None;
        }

        assert!(matches!(
            collection.verify_hash(dir.path()),
            Err(Error::C2PAValidation(code)) if code == ASSERTION_COLLECTIONHASH_MALFORMED
        ));

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_base_path_must_be_a_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("a.txt");
        fs::write(&file, b"hello")?;

        let mut collection = CollectionHash::new("sha256".to_owned());
        assert!(matches!(
            collection.gen_hash(&file),
            Err(Error::BadParam(_))
        ));
        assert!(matches!(
            collection.verify_hash(&file),
            Err(Error::BadParam(_))
        ));

        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_add_file() -> Result<()> {
        let jpg = PathBuf::from("tests/fixtures/C.jpg");
        let zip = PathBuf::from("tests/fixtures/sample1.zip");

        let mut collection = CollectionHash::new("sha256".to_owned());
        collection.add_file(jpg.clone())?;
        collection.add_file(zip)?;

        assert_eq!(
            collection.get("tests/fixtures/C.jpg"),
            Some(&UriHashedDataMap {
                uri: "tests/fixtures/C.jpg".into(),
                hash: None,
                size: Some(fs::metadata(&jpg)?.len()),
                dc_format: Some("image/jpeg".into()),
                data_types: None,
            })
        );
        assert_eq!(
            collection
                .get("tests/fixtures/sample1.zip")
                .and_then(|entry| entry.size),
            Some(ZIP_SAMPLE1.len() as u64)
        );

        // re-adding the same file replaces the existing entry rather than duplicating it
        collection.add_file(jpg)?;
        assert_eq!(collection.uris.len(), 2);

        collection.gen_hash(Path::new("."))?;
        collection.verify_hash(Path::new("."))?;

        // directories, absolute paths, and relative components are rejected
        for bad in [
            PathBuf::from("tests/fixtures"),
            fs::canonicalize("tests/fixtures/C.jpg")?,
            PathBuf::from("./tests/fixtures/C.jpg"),
            PathBuf::from("tests/../tests/fixtures/C.jpg"),
        ] {
            assert!(
                matches!(collection.add_file(bad.clone()), Err(Error::BadParam(_))),
                "expected `{}` to be rejected",
                bad.display()
            );
        }
        assert_eq!(collection.uris.len(), 2);

        Ok(())
    }

    #[test]
    fn test_zip_hash() -> Result<()> {
        // With `unstable_plain_text` enabled, `.txt` resolves to a real MIME type (see
        // `mime::extension_to_mime`); otherwise it stays unrecognized.
        let txt_format = if cfg!(feature = "unstable_plain_text") {
            Some("text/plain".to_string())
        } else {
            None
        };

        let mut stream = Cursor::new(ZIP_SAMPLE1);

        let mut collection = CollectionHash {
            uris: Vec::new(),
            alg: "sha256".to_owned(),
            zip_central_directory_hash: None,
        };
        collection.gen_hash_from_zip_stream(&mut stream)?;

        assert_eq!(
            collection.zip_central_directory_hash,
            Some(vec![
                103, 27, 141, 219, 82, 200, 254, 44, 155, 221, 183, 146, 193, 94, 154, 77, 133, 93,
                148, 88, 160, 123, 224, 170, 61, 140, 13, 2, 153, 86, 225, 231
            ])
        );

        assert_eq!(
            collection.get("sample1/test1.txt"),
            Some(&UriHashedDataMap {
                uri: "sample1/test1.txt".into(),
                hash: Some(vec![
                    39, 147, 91, 240, 68, 172, 194, 43, 70, 207, 141, 151, 141, 239, 180, 17, 170,
                    106, 248, 168, 169, 245, 207, 172, 29, 204, 80, 155, 37, 30, 186, 60
                ]),
                size: Some(47),
                dc_format: txt_format.clone(),
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test1/test1.txt"),
            Some(&UriHashedDataMap {
                uri: "sample1/test1/test1.txt".into(),
                hash: Some(vec![
                    136, 103, 106, 251, 180, 19, 60, 244, 42, 171, 44, 215, 65, 252, 59, 127, 84,
                    63, 175, 25, 6, 118, 200, 12, 188, 128, 67, 78, 249, 182, 242, 156
                ]),
                size: Some(57),
                dc_format: txt_format.clone(),
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test1/test2.txt"),
            Some(&UriHashedDataMap {
                uri: "sample1/test1/test2.txt".into(),
                hash: Some(vec![
                    164, 100, 0, 41, 229, 201, 3, 228, 30, 254, 72, 205, 60, 70, 104, 78, 121, 21,
                    187, 230, 19, 242, 52, 212, 181, 104, 99, 179, 177, 81, 150, 33
                ]),
                size: Some(53),
                dc_format: txt_format.clone(),
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test1/test3.txt"),
            Some(&UriHashedDataMap {
                uri: "sample1/test1/test3.txt".into(),
                hash: Some(vec![
                    129, 96, 58, 105, 119, 67, 2, 71, 77, 151, 99, 201, 192, 32, 213, 77, 19, 22,
                    106, 204, 158, 142, 176, 247, 251, 174, 145, 243, 12, 22, 151, 116
                ]),
                size: Some(68),
                dc_format: txt_format.clone(),
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test2.txt"),
            Some(&UriHashedDataMap {
                uri: "sample1/test2.txt".into(),
                hash: Some(vec![
                    118, 254, 231, 173, 246, 184, 45, 104, 69, 72, 23, 21, 177, 202, 184, 241, 162,
                    36, 28, 55, 23, 62, 109, 143, 182, 233, 99, 144, 23, 139, 9, 118
                ]),
                size: Some(56),
                dc_format: txt_format.clone(),
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test1"),
            Some(&UriHashedDataMap {
                uri: "sample1/test1".into(),
                hash: Some(vec![
                    199, 134, 99, 174, 54, 178, 120, 199, 28, 217, 185, 86, 200, 187, 5, 90, 182,
                    134, 28, 246, 5, 219, 189, 243, 221, 164, 149, 198, 146, 113, 183, 219
                ]),
                size: Some(44),
                dc_format: None,
                data_types: None,
            })
        );
        assert_eq!(
            collection.get("sample1/test2"),
            Some(&UriHashedDataMap {
                uri: "sample1/test2".into(),
                hash: Some(vec![
                    9, 26, 48, 179, 113, 110, 125, 60, 147, 43, 208, 136, 111, 196, 48, 16, 226,
                    74, 37, 100, 184, 237, 36, 219, 220, 156, 240, 35, 129, 155, 171, 14
                ]),
                size: Some(44),
                dc_format: None,
                data_types: None,
            })
        );
        assert_eq!(collection.uris.len(), 7);

        Ok(())
    }
}
