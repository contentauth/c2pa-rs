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

use std::{
    collections::HashMap,
    io::{BufReader, Cursor, Write},
};

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use img_parts::{
    jpeg::{
        markers::{self, APP0, APP15, COM, DQT, DRI, P, RST0, RST7, SOF0, SOF15, SOS, Z},
        Jpeg, JpegSegment,
    },
    Bytes, DynImage,
};

use crate::{
    asset_io::{
        AllowedExclusion, AssetBoxHash, AssetIO, BoxMap, C2paReader, C2paWriter,
        ComposedManifestRef, ObjectLocations, ObjectType, ReadSeek, ReadWriteSeek,
        RemoteManifestUrl, WriteXmp, C2PA_BOXHASH,
    },
    error::{Error, Result},
};

static SUPPORTED_TYPES: [&str; 3] = ["jpg", "jpeg", "image/jpeg"];

const XMP_SIGNATURE: &str = "http://ns.adobe.com/xap/1.0/";
const XMP_SIGNATURE_BUFFER_SIZE: usize = XMP_SIGNATURE.len() + 1; // skip null or space char at end

const EXIF_SIGNATURE: &[u8] = b"Exif\0\0";
const PHOTOSHOP_SIGNATURE: &[u8] = b"Photoshop 3.0\0"; // APP13 Image Resource Block (carries IPTC)

const MAX_JPEG_MARKER_SIZE: usize = 64000; // technically it's 64K but a bit smaller is fine

// Max JPEG segment payload: the u16 length field counts itself plus the payload.
const MAX_JPEG_SEGMENT_PAYLOAD: usize = u16::MAX as usize - 2;

const C2PA_MARKER: [u8; 4] = [0x63, 0x32, 0x70, 0x61];

fn vec_compare(va: &[u8], vb: &[u8]) -> bool {
    (va.len() == vb.len()) &&  // zip stops at the shortest
     va.iter()
       .zip(vb)
       .all(|(a,b)| a == b)
}

// Single source of truth for "does this APP1 payload start with the XMP
// signature", so the box-hash exclusion classifier below and the unrelated
// XMP-extraction path can't drift from each other.
fn is_xmp_signature(bytes: &[u8]) -> bool {
    bytes.starts_with(XMP_SIGNATURE.as_bytes())
}

// Return contents of APP1 segment if it is an XMP segment.
fn extract_xmp(seg: &JpegSegment) -> Option<&str> {
    let (sig, rest) = seg.contents().split_at_checked(XMP_SIGNATURE_BUFFER_SIZE)?;
    if is_xmp_signature(sig) {
        std::str::from_utf8(rest).ok()
    } else {
        None
    }
}

// Extract XMP from bytes.
fn xmp_from_bytes(asset_bytes: &[u8]) -> Option<String> {
    let jpeg = Jpeg::from_bytes(Bytes::copy_from_slice(asset_bytes)).ok()?;
    let mut segs = jpeg.segments_by_marker(markers::APP1);
    segs.find_map(extract_xmp).map(String::from)
}

// all cai specific segments
fn get_cai_segments(jpeg: &img_parts::jpeg::Jpeg) -> Result<Vec<usize>> {
    let mut cai_segs: Vec<usize> = Vec::new();

    let segments = jpeg.segments();

    let mut cai_en: Vec<u8> = Vec::new();
    let mut cai_seg_cnt: u32 = 0;

    for (i, segment) in segments.iter().enumerate() {
        let raw_bytes = segment.contents();
        let seg_type = segment.marker();

        if raw_bytes.len() > 16 && seg_type == markers::APP11 {
            // we need at least 16 bytes in each segment for CAI
            let mut raw_vec = raw_bytes.to_vec();
            let _ci = raw_vec.as_mut_slice()[0..2].to_vec();
            let en = raw_vec.as_mut_slice()[2..4].to_vec();
            let mut z_vec = Cursor::new(raw_vec.as_mut_slice()[4..8].to_vec());
            let _z = z_vec.read_u32::<BigEndian>()?;

            let is_cai_continuation = vec_compare(&cai_en, &en);

            if cai_seg_cnt > 0 && is_cai_continuation {
                cai_seg_cnt += 1;
                cai_segs.push(i);
            } else {
                // check if this is a CAI JUMBF block
                let jumb_type = &raw_vec
                    .as_mut_slice()
                    .get(24..28)
                    .ok_or(Error::InvalidAsset(
                        "Invalid JPEG CAI JUMBF block".to_string(),
                    ))?;

                let is_cai = vec_compare(&C2PA_MARKER, jumb_type);
                if is_cai {
                    cai_segs.push(i);
                    cai_seg_cnt = 1;
                    cai_en.clone_from(&en); // store the identifier
                }
            }
        }
    }

    Ok(cai_segs)
}

// delete cai segments
fn delete_cai_segments(jpeg: &mut img_parts::jpeg::Jpeg) -> Result<Option<usize>> {
    let cai_segs = get_cai_segments(jpeg)?;
    let jpeg_segs = jpeg.segments_mut();

    let insertion_point = if !cai_segs.is_empty() {
        Some(cai_segs[0])
    } else {
        None
    };

    // remove cai segments
    for seg in cai_segs.iter().rev() {
        jpeg_segs.remove(*seg);
    }

    Ok(insertion_point)
}

pub struct JpegIO {}

impl C2paReader for JpegIO {
    fn read_c2pa(&self, input_stream: &mut dyn ReadSeek) -> Result<Vec<u8>> {
        let mut buffer: Vec<u8> = Vec::new();

        let mut manifest_store_cnt = 0;

        // load the bytes
        let mut buf: Vec<u8> = Vec::new();

        input_stream.rewind()?;
        input_stream.read_to_end(&mut buf).map_err(Error::IoError)?;

        let dimg_opt = DynImage::from_bytes(buf.into()).map_err(|err| match err {
            img_parts::Error::WrongSignature => Error::InvalidAsset(format!(
                "it may be because the stream does not start with \"{} {}\"",
                markers::P,
                markers::SOI
            )),
            _ => Error::InvalidAsset("Could not parse input JPEG".to_owned()),
        })?;

        if let Some(dimg) = dimg_opt {
            match dimg {
                DynImage::Jpeg(jpeg) => {
                    if jpeg.segments().is_empty() {
                        return Err(Error::InvalidAsset("JPEG has no segments".to_owned()));
                    }

                    let app11 = jpeg.segments_by_marker(markers::APP11);
                    let mut cai_en: Vec<u8> = Vec::new();
                    let mut cai_seg_cnt: u32 = 0;
                    for segment in app11 {
                        let raw_bytes = segment.contents();
                        if raw_bytes.len() > 16 {
                            // we need at least 16 bytes in each segment for CAI
                            let mut raw_vec = raw_bytes.to_vec();
                            let _ci = raw_vec.as_mut_slice()[0..2].to_vec();
                            let en = raw_vec.as_mut_slice()[2..4].to_vec();
                            let mut z_vec = Cursor::new(raw_vec.as_mut_slice()[4..8].to_vec());
                            let z = z_vec.read_u32::<BigEndian>()?;

                            let is_cai_continuation = vec_compare(&cai_en, &en);

                            if cai_seg_cnt > 0 && is_cai_continuation {
                                // make sure this is a cai segment for additional segments,
                                if z <= cai_seg_cnt {
                                    // this a non contiguous segment with same "en" so a bad set of data
                                    // reset and continue to search
                                    cai_en = Vec::new();
                                    continue;
                                }
                                // take out LBox & TBox
                                buffer.append(&mut raw_vec.as_mut_slice()[16..].to_vec());

                                cai_seg_cnt += 1;
                            } else if raw_vec.len() > 28 {
                                // must be at least 28 bytes for this to be a valid JUMBF box
                                // check if this is a CAI JUMBF block
                                let jumb_type = &raw_vec.as_mut_slice()[24..28];
                                let is_cai = vec_compare(&C2PA_MARKER, jumb_type);

                                if is_cai {
                                    if manifest_store_cnt == 1 {
                                        return Err(Error::TooManyManifestStores);
                                    }

                                    buffer.append(&mut raw_vec.as_mut_slice()[8..].to_vec());
                                    cai_seg_cnt = 1;
                                    cai_en.clone_from(&en); // store the identifier

                                    manifest_store_cnt += 1;
                                }
                            }
                        }
                    }
                }
                _ => return Err(Error::InvalidAsset("Unknown image format".to_owned())),
            };
        } else {
            return Err(Error::UnsupportedType);
        }

        if buffer.is_empty() {
            return Err(Error::JumbfNotFound);
        }

        let declared_size = Cursor::new(&buffer).read_u32::<BigEndian>()?;
        if u64::from(declared_size) > buffer.len() as u64 {
            return Err(Error::InvalidAsset(format!(
                "Incomplete JPEG C2PA manifest: JUMBF box declares {declared_size} bytes, \
                 but APP11 segments provide {}; missing or malformed APP11 continuation segments",
                buffer.len()
            )));
        }

        Ok(buffer)
    }

    // Get XMP block
    fn read_xmp(&self, input_stream: &mut dyn ReadSeek) -> Option<String> {
        // load the bytes
        let mut buf: Vec<u8> = Vec::new();
        match input_stream.read_to_end(&mut buf) {
            Ok(_) => xmp_from_bytes(&buf),
            Err(_) => None,
        }
    }
}

impl C2paWriter for JpegIO {
    fn write_c2pa(
        &self,
        input_stream: &mut dyn ReadSeek,
        output_stream: &mut dyn ReadWriteSeek,
        store_bytes: &[u8],
    ) -> Result<()> {
        let mut buf = Vec::new();
        // read the whole asset
        input_stream.rewind()?;
        input_stream.read_to_end(&mut buf).map_err(Error::IoError)?;
        // TODO: optimize this by implementing a streaming parser
        let mut jpeg = Jpeg::from_bytes(buf.into()).map_err(|_err| Error::EmbeddingError)?;

        // remove existing CAI segments
        let insertion_point = match delete_cai_segments(&mut jpeg)? {
            Some(i) if i > 0 => i, // note the Jpeg::from_bytes Vec does not contain the SOI marker
            _ => {
                // insert after last APP0 if it exists (JFIF compatible), otherwise at the beginning (after SOI)
                let app0_index = jpeg
                    .segments()
                    .iter()
                    .rposition(|segment| segment.marker() == APP0);
                app0_index.map_or(0, |i| i + 1)
            }
        };

        let mut seg_chucks = store_bytes.chunks(MAX_JPEG_MARKER_SIZE);
        let num_segments = seg_chucks.len();

        for seg in 0..num_segments {
            /*
                If the size of the box payload is less than 2^32-8 bytes,
                then all fields except the XLBox field, that is: Le, CI, En, Z, LBox and TBox,
                shall be present in all JPEG XT marker segment representing this box,
                regardless of whether the marker segments starts this box,
                or continues a box started by a former JPEG XT Marker segment.
            */
            // we need to prefix the JUMBF with the JPEG XT markers (ISO 19566-5)
            // CI: JPEG extensions marker - JP
            // En: Box Instance Number  - 0x0001
            //          (NOTE: can be any unique ID, so we pick one that shouldn't conflict)
            // Z: Packet sequence number - 0x00000001...
            let ci = vec![0x4a, 0x50];
            let en = vec![0x02, 0x11];
            let z: u32 = u32::try_from(seg + 1)
                .map_err(|_| Error::InvalidAsset("Too many JUMBF segments".to_string()))?; //seg.to_be_bytes();

            let mut seg_data = Vec::new();
            seg_data.extend(ci);
            seg_data.extend(en);
            seg_data.extend(z.to_be_bytes());
            if seg > 0 {
                // the LBox and TBox are already in the JUMBF
                // but we need to duplicate them in all other segments
                let lbox_tbox = store_bytes
                    .get(0..8)
                    .ok_or(Error::InvalidAsset("Store bytes too short".to_string()))?;
                seg_data.extend(lbox_tbox);
            }

            // make sure we have some...
            if let Some(next_seg) = seg_chucks.next() {
                seg_data.extend(next_seg);
            }

            let seg_bytes = Bytes::from(seg_data);
            let app11_segment = JpegSegment::new_with_contents(markers::APP11, seg_bytes);
            if seg + insertion_point <= jpeg.segments().len() {
                jpeg.segments_mut()
                    .insert(seg + insertion_point, app11_segment); // we put this in the beginning...
            } else {
                return Err(Error::InvalidAsset("JPEG JUMBF segment error".to_owned()));
            }
        }

        output_stream.rewind()?;
        jpeg.encoder()
            .write_to(output_stream)
            .map_err(|_err| Error::InvalidAsset("JPEG write error".to_owned()))?;

        Ok(())
    }

    fn get_object_locations(
        &self,
        input_stream: &mut dyn ReadSeek,
    ) -> Result<Vec<ObjectLocations>> {
        let mut cai_en: Vec<u8> = Vec::new();
        let mut cai_seg_cnt: u32 = 0;

        let mut positions: Vec<ObjectLocations> = Vec::new();
        let mut curr_offset: u64 = 2; // start after JPEG marker

        input_stream.rewind()?;
        let mut buf = Vec::new();

        // TODO: optimize this by implementing a streaming parser
        input_stream.read_to_end(&mut buf).map_err(Error::IoError)?;
        let jpeg = Jpeg::from_bytes(buf.into())
            .map_err(|_err| Error::InvalidAsset("Could not parse input JPEG".to_owned()))?;
        if jpeg.segments().is_empty() {
            return Err(Error::InvalidAsset("JPEG has no segments".to_owned()));
        }

        let placeholder = if get_cai_segments(&jpeg)?.is_empty() {
            let app0_index = jpeg.segments().iter().rposition(|s| s.marker() == APP0);

            let placeholder_index = app0_index.map_or(0, |i| i + 1);
            // len computed as done in write_cai
            // marker + length_field + CI + EN + Z + data
            let placeholder_len: u64 = 2 + 2 + 2 + 2 + 4 + 50;

            Some((placeholder_index, placeholder_len))
        } else {
            None
        };

        let mut cai_loc = ObjectLocations {
            offset: 0,
            length: 0,
            htype: ObjectType::C2pa,
        };

        for (index, seg) in jpeg.segments().iter().enumerate() {
            if let Some((placeholder_index, placeholder_len)) = placeholder {
                if index == placeholder_index {
                    cai_loc.offset = curr_offset;
                    cai_loc.length = placeholder_len;
                    curr_offset += placeholder_len;
                }
            }

            match seg.marker() {
                markers::APP11 => {
                    // JUMBF marker
                    let raw_bytes = seg.contents();

                    if raw_bytes.len() > 16 {
                        // we need at least 16 bytes in each segment for CAI
                        let mut raw_vec = raw_bytes.to_vec();
                        let _ci = raw_vec.as_mut_slice()[0..2].to_vec();
                        let en = raw_vec.as_mut_slice()[2..4].to_vec();
                        let mut z_vec = Cursor::new(raw_vec.as_mut_slice()[4..8].to_vec());
                        let z = z_vec.read_u32::<BigEndian>()?;

                        let is_cai_continuation = vec_compare(&cai_en, &en);

                        if cai_seg_cnt > 0 && is_cai_continuation {
                            // Per C2PA 15.12.1 the exclusion must cover only the manifest
                            // store; reject an out-of-sequence z index (mirrors read_c2pa) or
                            // a non-contiguous continuation that would otherwise enclose the
                            // intervening (foreign) bytes.
                            if z <= cai_seg_cnt || curr_offset != cai_loc.offset + cai_loc.length {
                                return Err(Error::InvalidAsset(
                                    "C2PA APP11 manifest segments are not contiguous".to_string(),
                                ));
                            }
                            cai_seg_cnt += 1;
                            cai_loc.length += seg.len_with_entropy() as u64;
                        } else {
                            // check if this is a CAI JUMBF block
                            let jumb_type = raw_vec
                                .get(24..28)
                                .ok_or(Error::InvalidAsset(
                                    "Invalid JPEG CAI JUMBF block".to_string(),
                                ))?
                                .to_vec();
                            let is_cai = vec_compare(&C2PA_MARKER, &jumb_type);
                            if is_cai {
                                cai_seg_cnt = 1;
                                cai_en.clone_from(&en); // store the identifier

                                cai_loc.offset = curr_offset;
                                cai_loc.length += seg.len_with_entropy() as u64;
                            } else {
                                // save other for completeness sake
                                let v = ObjectLocations {
                                    offset: curr_offset,
                                    length: seg.len_with_entropy() as u64,
                                    htype: ObjectType::Other,
                                };
                                positions.push(v);
                            }
                        }
                    }
                }
                markers::APP1 => {
                    // XMP marker or EXIF or Extra XMP
                    let v = ObjectLocations {
                        offset: curr_offset,
                        length: seg.len_with_entropy() as u64,
                        htype: ObjectType::Xmp,
                    };
                    // todo: pick the app1 that is the xmp (not crucial as it gets hashed either way)
                    positions.push(v);
                }
                _ => {
                    // save other for completeness sake
                    let v = ObjectLocations {
                        offset: curr_offset,
                        length: seg.len_with_entropy() as u64,
                        htype: ObjectType::Other,
                    };

                    positions.push(v);
                }
            }
            curr_offset += seg.len_with_entropy() as u64;
        }

        if let Some((placeholder_index, placeholder_len)) = placeholder {
            if placeholder_index >= jpeg.segments().len() {
                cai_loc.offset = curr_offset;
                cai_loc.length = placeholder_len;
            }
        }

        if cai_loc.length > 0 {
            positions.push(cai_loc);
        }

        Ok(positions)
    }

    fn remove_c2pa(
        &self,
        input_stream: &mut dyn ReadSeek,
        output_stream: &mut dyn ReadWriteSeek,
    ) -> Result<()> {
        let mut buf = Vec::new();
        // read the whole asset
        input_stream.rewind()?;
        input_stream.read_to_end(&mut buf).map_err(Error::IoError)?;
        let mut jpeg = Jpeg::from_bytes(buf.into()).map_err(|_err| Error::EmbeddingError)?;

        // remove existing CAI segments
        delete_cai_segments(&mut jpeg)?;

        output_stream.rewind()?;
        jpeg.encoder()
            .write_to(output_stream)
            .map_err(|_err| Error::InvalidAsset("JPEG write error".to_owned()))?;

        Ok(())
    }
}

impl AssetIO for JpegIO {
    fn new(_asset_type: &str) -> Self
    where
        Self: Sized,
    {
        JpegIO {}
    }

    fn get_handler(&self, asset_type: &str) -> Box<dyn AssetIO> {
        Box::new(JpegIO::new(asset_type))
    }

    fn get_reader(&self) -> &dyn C2paReader {
        self
    }

    fn get_writer(&self, asset_type: &str) -> Option<Box<dyn C2paWriter>> {
        Some(Box::new(JpegIO::new(asset_type)))
    }

    fn remote_manifest_url_ref(&self) -> Option<&dyn RemoteManifestUrl> {
        Some(self)
    }

    fn write_xmp_ref(&self) -> Option<&dyn WriteXmp> {
        Some(self)
    }

    fn asset_box_hash_ref(&self) -> Option<&dyn AssetBoxHash> {
        Some(self)
    }

    fn composed_data_ref(&self) -> Option<&dyn ComposedManifestRef> {
        Some(self)
    }

    fn supported_types(&self) -> &[&str] {
        &SUPPORTED_TYPES
    }
}

impl WriteXmp for JpegIO {
    fn write_xmp(
        &self,
        input_stream: &mut dyn ReadSeek,
        output_stream: &mut dyn ReadWriteSeek,
        xmp: &str,
    ) -> Result<()> {
        let mut buf = Vec::new();
        // read the whole asset
        input_stream.rewind()?;
        input_stream.read_to_end(&mut buf).map_err(Error::IoError)?;
        let mut jpeg = Jpeg::from_bytes(buf.into()).map_err(|_err| Error::EmbeddingError)?;

        // find any existing XMP segment to replace
        let segments = jpeg.segments_mut();
        let xmp_index = segments
            .iter()
            .position(|seg| seg.marker() == markers::APP1 && extract_xmp(seg).is_some());

        // add the JPEG XMP signature prefix
        let xmp = format!("{XMP_SIGNATURE}\0{xmp}");
        // A single APP1 segment can't hold more than the u16 length limit; reject
        // rather than letting the encoder panic on the oversized segment.
        if xmp.len() > MAX_JPEG_SEGMENT_PAYLOAD {
            return Err(Error::InvalidAsset(
                "XMP does not fit in a JPEG APP1 segment".to_owned(),
            ));
        }
        let segment = JpegSegment::new_with_contents(markers::APP1, Bytes::from(xmp));
        // insert or replace the segment
        match xmp_index {
            Some(i) => segments[i] = segment,
            None => segments.insert(1, segment),
        }

        jpeg.encoder()
            .write_to(output_stream)
            .map_err(|_err| Error::InvalidAsset("JPEG write error".to_owned()))?;
        Ok(())
    }
}

fn in_entropy(marker: u8) -> bool {
    matches!(marker, RST0..=RST7 | Z)
}

// img-parts does not correctly return the true size of the SOS segment.  This utility
// finds the correct break point for single image JPEGs.  We will need a new JPEG decoder
// to handle those.  Also this function can be removed if img-parts ever addresses this issue
// and support MPF JPEGs.
fn get_entropy_size(input_stream: &mut dyn ReadSeek) -> Result<usize> {
    // Search the entropy data looking for non entropy segment marker.  The first valid seg marker before we hit
    // end of the file.

    let mut buf_reader = BufReader::new(input_stream);

    let mut size = 0;

    loop {
        match buf_reader.read_u8() {
            Ok(curr_byte) => {
                if curr_byte == P {
                    let next_byte = buf_reader.read_u8()?;

                    if !in_entropy(next_byte) {
                        break;
                    } else {
                        size += 1;
                    }
                }
                size += 1;
            }
            Err(e) => return Err(Error::IoError(e)),
        }
    }

    Ok(size)
}

fn has_length(marker: u8) -> bool {
    matches!(marker, APP0..=APP15 | SOF0..=SOF15 | SOS | COM | DQT | DRI)
}

fn get_seg_size(input_stream: &mut dyn ReadSeek) -> Result<usize> {
    let p = input_stream.read_u8()?;
    let marker = if p == P {
        input_stream.read_u8()?
    } else {
        return Err(Error::InvalidAsset(
            "Cannot read segment marker".to_string(),
        ));
    };

    if has_length(marker) {
        let val: usize = input_stream.read_u16::<BigEndian>()? as usize;
        Ok(val + 2)
    } else {
        Ok(2)
    }
}

// Unlike PNG/JPEG-XL's format-registered chunk/box types, JPEG's APPn
// markers are a generic "any application can use this for anything"
// convention - APP1 is *conventionally* Exif or XMP and APP13 is
// *conventionally* Photoshop's IRB (which carries IPTC), but nothing in the
// JPEG spec enforces that. So the marker name alone isn't proof of content;
// an APP1/APP13 segment is only treated as metadata if its payload actually
// starts with a recognized signature. `prefix` is the first few bytes of
// the segment's payload (after the 4-byte marker+length header).
fn app_segment_is_recognized_metadata(name: &str, prefix: &[u8]) -> bool {
    match name {
        "APP1" => prefix.starts_with(EXIF_SIGNATURE) || is_xmp_signature(prefix),
        "APP13" => prefix.starts_with(PHOTOSHOP_SIGNATURE),
        _ => false,
    }
}

// A JPEG segment's `range_len` covers the 2-byte marker and (for markers
// that have one) the 2-byte length field, before the payload - `range_start`
// points at the marker, not the data. So an APP1/APP13/COM segment's own
// excludable payload is `[4, range_len)`, box-relative, skipping the
// 4-byte marker+length header.
fn jpeg_metadata_allowed_exclusions(range_len: u64) -> Vec<AllowedExclusion> {
    vec![AllowedExclusion::after_header(4, range_len)]
}

fn jpeg_c2pa_allowed_exclusions(range_len: u64) -> Vec<AllowedExclusion> {
    vec![AllowedExclusion::whole_box(range_len)]
}

/// Leading payload bytes of each APP1/APP13 segment, keyed by that box's
/// `range_start`.
type AppSegmentPrefixes = HashMap<u64, Vec<u8>>;

/// Returns the parsed box maps alongside the leading bytes of each APP1/
/// APP13 segment's payload (keyed by that box's `range_start`, since jfifdump
/// hands us this payload up front but `range_len` - needed to bound how much
/// of it matters - isn't known until [`get_box_map`]'s later pass). This lets
/// that later pass classify APP1/APP13 content without re-seeking and
/// re-reading bytes already in hand here.
fn make_box_maps(input_stream: &mut dyn ReadSeek) -> Result<(Vec<BoxMap>, AppSegmentPrefixes)> {
    let segment_names = HashMap::from([
        (0xe0u8, "APP0"),
        (0xe1u8, "APP1"),
        (0xe2u8, "APP2"),
        (0xe3u8, "APP3"),
        (0xe4u8, "APP4"),
        (0xe5u8, "APP5"),
        (0xe6u8, "APP6"),
        (0xe7u8, "APP7"),
        (0xe8u8, "APP8"),
        (0xe9u8, "APP9"),
        (0xeau8, "APP10"),
        (0xebu8, "APP11"),
        (0xecu8, "APP12"),
        (0xedu8, "APP13"),
        (0xeeu8, "APP14"),
        (0xefu8, "APP15"),
        (0xfeu8, "COM"),
        (0xc4u8, "DHT"),
        (0xdbu8, "DQT"),
        (0xddu8, "DRI"),
        (0xd9u8, "EOI"),
        (0xd0u8, "RST0"),
        (0xd1u8, "RST1"),
        (0xd2u8, "RST2"),
        (0xd3u8, "RST3"),
        (0xd4u8, "RST4"),
        (0xd5u8, "RST5"),
        (0xd6u8, "RST6"),
        (0xd7u8, "RST7"),
        (0xc0u8, "SOF0"),
        (0xc1u8, "SOF1"),
        (0xc2u8, "SOF2"),
        (0xd8u8, "SOI"),
        (0xdau8, "SOS"),
        (0xf0u8, "JPG0"),
        (0xf1u8, "JPG1"),
        (0xf2u8, "JPG2"),
        (0xf3u8, "JPG3"),
        (0xf4u8, "JPG4"),
        (0xf5u8, "JPG5"),
        (0xf6u8, "JPG6"),
        (0xf7u8, "JPG7"),
        (0xf8u8, "JPG8"),
        (0xf9u8, "JPG9"),
        (0xfau8, "JPG10"),
        (0xfbu8, "JPG11"),
        (0xfcu8, "JPG12"),
        (0xfdu8, "JPG13"),
    ]);

    let mut box_maps = Vec::new();
    let mut app_prefixes: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut cai_en: Vec<u8> = Vec::new();
    let mut cai_seg_cnt: u32 = 0;
    let mut cai_index = 0;

    input_stream.rewind()?;

    let buf_reader = BufReader::new(input_stream);
    let mut reader = jfifdump::Reader::new(buf_reader)
        .map_err(|_e| Error::InvalidAsset("could not read JPEG segments".to_string()))?;

    while let Ok(seg) = reader.next_segment() {
        match seg.kind {
            jfifdump::SegmentKind::Eoi => {
                let bm = BoxMap::new(vec!["EOI".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Soi => {
                let bm = BoxMap::new(vec!["SOI".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::App { nr, data } if nr == 0x0b => {
                let nr = nr | 0xe0;

                // JUMBF marker
                let raw_bytes = data;

                if raw_bytes.len() > 16 {
                    // we need at least 16 bytes in each segment for CAI
                    let mut raw_vec = raw_bytes.to_vec();
                    let _ci = raw_vec.as_mut_slice()[0..2].to_vec();
                    let en = raw_vec.as_mut_slice()[2..4].to_vec();

                    let is_cai_continuation = vec_compare(&cai_en, &en);

                    if cai_seg_cnt > 0 && is_cai_continuation {
                        cai_seg_cnt += 1;

                        if let Some(cai_bm) = box_maps.get_mut(cai_index) {
                            cai_bm.range_len += (raw_bytes.len() + 4) as u64;
                        } else {
                            return Err(Error::InvalidAsset(
                                "CAI segment index out of bounds".to_string(),
                            ));
                        }
                    } else {
                        // check if this is a CAI JUMBF block
                        let jumb_type = raw_vec
                            .as_mut_slice()
                            .get(24..28)
                            .ok_or(Error::InvalidAsset(
                                "Invalid JPEG CAI JUMBF block".to_string(),
                            ))?
                            .to_vec();
                        let is_cai = vec_compare(&C2PA_MARKER, &jumb_type);
                        if is_cai {
                            cai_seg_cnt = 1;
                            cai_en.clone_from(&en); // store the identifier

                            let c2pa_bm = BoxMap::new(
                                vec![C2PA_BOXHASH.to_string()],
                                seg.position as u64,
                                (raw_bytes.len() + 4) as u64,
                            );

                            box_maps.push(c2pa_bm);
                            cai_index = box_maps.len() - 1;
                        } else {
                            let name = segment_names
                                .get(&nr)
                                .ok_or(Error::InvalidAsset("Unknown segment marker".to_owned()))?;

                            let bm = BoxMap::new(vec![name.to_string()], seg.position as u64, 0);

                            box_maps.push(bm);
                        }
                    }
                }
            }
            jfifdump::SegmentKind::App { nr, data } => {
                let nr = nr | 0xe0;

                let name = segment_names
                    .get(&nr)
                    .ok_or(Error::InvalidAsset("Unknown segment marker".to_owned()))?;

                // Only APP1/APP13 are ever classified as metadata (see
                // `app_segment_is_recognized_metadata`), so only stash a
                // prefix for those - capped at the longest signature we ever
                // need to check, to avoid holding a large APPn payload (e.g.
                // an ICC profile) in memory for the rest of this pass. Keyed
                // off the same resolved `name` the classifier itself checks
                // against, rather than re-deriving it from `nr`, so the two
                // checks can't drift out of sync with `segment_names`.
                if *name == "APP1" || *name == "APP13" {
                    let prefix_len = data.len().min(XMP_SIGNATURE_BUFFER_SIZE);
                    app_prefixes.insert(seg.position as u64, data[..prefix_len].to_vec());
                }

                let bm = BoxMap::new(vec![name.to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::App0Jfif(_) => {
                let bm = BoxMap::new(vec!["APP0".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Dqt(_) => {
                let bm = BoxMap::new(vec!["DQT".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Dht(_) => {
                let bm = BoxMap::new(vec!["DHT".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Dac(_) => {
                let bm = BoxMap::new(vec!["DAC".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Frame(f) => {
                let name = segment_names
                    .get(&f.sof)
                    .ok_or(Error::InvalidAsset("Unknown segment marker".to_owned()))?;

                let bm = BoxMap::new(vec![name.to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Scan(_s) => {
                let bm = BoxMap::new(vec!["SOS".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Dri(_) => {
                let bm = BoxMap::new(vec!["DRI".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Rst(r) => {
                let bm = BoxMap::new(vec![format!("RST{}", r.nr)], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Comment(_) => {
                let bm = BoxMap::new(vec!["COM".to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
            jfifdump::SegmentKind::Unknown { marker, data: _ } => {
                let name = segment_names
                    .get(&marker)
                    .ok_or(Error::InvalidAsset("Unknown segment marker".to_owned()))?;

                let bm = BoxMap::new(vec![name.to_string()], seg.position as u64, 0);

                box_maps.push(bm);
            }
        }
    }

    Ok((box_maps, app_prefixes))
}

impl AssetBoxHash for JpegIO {
    fn get_box_map(&self, input_stream: &mut dyn ReadSeek) -> Result<Vec<BoxMap>> {
        let (mut box_maps, app_prefixes) = make_box_maps(input_stream)?;

        // If no C2PA APP11 segment exists in the source, synthesize a placeholder
        // entry at the standard insertion point (immediately after the 2-byte SOI
        // marker at offset 0).  This is needed on the signing path so that the box
        // list covers the full file layout after embedding: verification re-derives
        // byte positions from the current (embedded) file, and the C2PA entry must
        // be present so the name-matching loop in `verify_stream_hash` can skip it.
        // When a real C2PA segment is already present (e.g. during verification or
        // re-signing) this block is skipped and the real entry is used as-is.
        let has_c2pa = box_maps
            .iter()
            .any(|bm| bm.names.first().is_some_and(|n| n == C2PA_BOXHASH));

        if !has_c2pa {
            let mut c2pa_box = BoxMap::new(vec![C2PA_BOXHASH.to_string()], 0, 0).excluded();
            // SOI is always first; insert the C2PA box right after it or after APP0 if it exists.
            let app0_index = box_maps
                .iter()
                .position(|bm| bm.names.first().is_some_and(|n| n == "APP0"));
            match app0_index {
                Some(i) => {
                    let app0_box = &box_maps[i];
                    input_stream.seek(std::io::SeekFrom::Start(app0_box.range_start))?;
                    let size = get_seg_size(input_stream)?;

                    c2pa_box.range_start = app0_box.range_start + size as u64;
                    box_maps.insert(i + 1, c2pa_box)
                }
                None if box_maps.len() > 1 => {
                    let box0 = &box_maps[0];
                    input_stream.seek(std::io::SeekFrom::Start(box0.range_start))?;
                    let size = get_seg_size(input_stream)?;

                    c2pa_box.range_start = box0.range_start + size as u64;
                    box_maps.insert(1, c2pa_box)
                }
                None => return Err(Error::InvalidAsset("JPEG file has no segments".to_string())),
            };
        }

        for bm in box_maps.iter_mut() {
            if let Some(name) = bm.names.first() {
                if name == C2PA_BOXHASH {
                    bm.allowed_exclusions = jpeg_c2pa_allowed_exclusions(bm.range_len);
                    continue;
                }
            }

            input_stream.seek(std::io::SeekFrom::Start(bm.range_start))?;

            let size = if bm.names.first().is_some_and(|name| name == "SOS") {
                let mut size = get_seg_size(input_stream)?;

                input_stream.seek(std::io::SeekFrom::Start(bm.range_start + size as u64))?;

                size += get_entropy_size(input_stream)?;

                size
            } else {
                get_seg_size(input_stream)?
            };

            bm.range_len = size as u64;

            match bm.names.first().map(String::as_str) {
                Some("APP1") | Some("APP13") => {
                    let name = bm.names[0].clone();
                    if let Some(prefix) = app_prefixes.get(&bm.range_start) {
                        if app_segment_is_recognized_metadata(&name, prefix) {
                            bm.allowed_exclusions = jpeg_metadata_allowed_exclusions(bm.range_len);
                        }
                    }
                }
                // COM is free-form text with no defined signature to check.
                Some("COM") => {
                    bm.allowed_exclusions = jpeg_metadata_allowed_exclusions(bm.range_len);
                }
                _ => {}
            }
        }

        Ok(box_maps)
    }
}

impl ComposedManifestRef for JpegIO {
    fn compose_manifest(&self, manifest_data: &[u8], _format: &str) -> Result<Vec<u8>> {
        let mut seg_chucks = manifest_data.chunks(MAX_JPEG_MARKER_SIZE);
        let num_segments = seg_chucks.len(); // recalculate based on actual chunks

        let mut segments = Vec::new();

        for seg in 0..num_segments {
            /*
                If the size of the box payload is less than 2^32-8 bytes,
                then all fields except the XLBox field, that is: Le, CI, En, Z, LBox and TBox,
                shall be present in all JPEG XT marker segment representing this box,
                regardless of whether the marker segments starts this box,
                or continues a box started by a former JPEG XT Marker segment.
            */
            // we need to prefix the JUMBF with the JPEG XT markers (ISO 19566-5)
            // CI: JPEG extensions marker - JP
            // En: Box Instance Number  - 0x0001
            //          (NOTE: can be any unique ID, so we pick one that shouldn't conflict)
            // Z: Packet sequence number - 0x00000001...
            let ci = vec![0x4a, 0x50];
            let en = vec![0x02, 0x11];
            let z: u32 = u32::try_from(seg + 1)
                .map_err(|_| Error::InvalidAsset("Too many JUMBF segments".to_string()))?; //seg.to_be_bytes();

            let mut seg_data = Vec::new();
            seg_data.extend(ci);
            seg_data.extend(en);
            seg_data.extend(z.to_be_bytes());
            if seg > 0 {
                // the LBox and TBox are already in the JUMBF
                // but we need to duplicate them in all other segments
                let lbox_tbox = manifest_data
                    .get(0..8)
                    .ok_or(Error::InvalidAsset("Manifest data too short".to_string()))?;
                seg_data.extend(lbox_tbox);
            }

            // make sure we have some...
            if let Some(next_seg) = seg_chucks.next() {
                seg_data.extend(next_seg);
            }

            let seg_bytes = Bytes::from(seg_data);
            let app11_segment = JpegSegment::new_with_contents(markers::APP11, seg_bytes);
            segments.push(app11_segment);
        }

        let output = Vec::with_capacity(manifest_data.len() * 2);
        let mut out_stream = Cursor::new(output);

        // right out segments
        for s in segments {
            // maker
            out_stream.write_u8(markers::P)?;
            out_stream.write_u8(s.marker())?;

            //len
            out_stream.write_u16::<BigEndian>(s.contents().len() as u16 + 2)?;

            // data
            out_stream.write_all(s.contents())?;
        }

        Ok(out_stream.into_inner())
    }
}

#[cfg(test)]
pub mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Seek};

    use c2pa_macros::c2pa_test_async;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::*;

    use super::*;

    /// A new handler for `format`, of the implementation these tests run
    /// against: asset-io's adapter with the `unstable_asset_io` feature, the legacy
    /// handler without it. Tests of the legacy handler's own internals
    /// construct it directly.
    #[cfg(not(feature = "unstable_asset_io"))]
    fn test_handler(format: &str) -> JpegIO {
        JpegIO::new(format)
    }

    #[cfg(feature = "unstable_asset_io")]
    fn test_handler(format: &str) -> crate::asset_handlers::asset_io_adapter::AssetIoAdapter {
        crate::asset_handlers::asset_io_adapter::AssetIoAdapter::new(format)
    }
    use crate::{
        assertions::ExclusionKind,
        utils::io_utils::{safe_vec, tempdirectory},
    };
    // An XMP whose signature-prefixed content exceeds the JPEG APP1 u16 payload
    // limit must be rejected with an error, not crash the encoder (previously the
    // oversized segment panicked in img-parts via `(len-2).try_into().unwrap()`).
    #[test]
    #[cfg_attr(
        feature = "unstable_asset_io",
        ignore = "asset-io writes XMP over one segment as extended XMP"
    )]
    fn write_xmp_oversized_is_rejected_not_panic() {
        use crate::asset_io::WriteXmp;
        let jpeg_io = test_handler("jpg");
        let src = include_bytes!("../../tests/fixtures/C.jpg");

        // One byte too big: signature prefix + xmp == MAX_JPEG_SEGMENT_PAYLOAD + 1.
        let over = "x".repeat(MAX_JPEG_SEGMENT_PAYLOAD + 1 - XMP_SIGNATURE_BUFFER_SIZE);
        let mut input = Cursor::new(src.to_vec());
        let mut output = Cursor::new(Vec::new());
        assert!(matches!(
            jpeg_io.write_xmp(&mut input, &mut output, &over),
            Err(Error::InvalidAsset(_))
        ));

        // Largest XMP that still fits must succeed (don't over-block).
        let fits = "x".repeat(MAX_JPEG_SEGMENT_PAYLOAD - XMP_SIGNATURE_BUFFER_SIZE);
        let mut input = Cursor::new(src.to_vec());
        let mut output = Cursor::new(Vec::new());
        jpeg_io.write_xmp(&mut input, &mut output, &fits).unwrap();
    }

    #[test]
    fn test_extract_xmp() {
        let contents = Bytes::from_static(b"http://ns.adobe.com/xap/1.0/\0stuff");
        let seg = JpegSegment::new_with_contents(markers::APP1, contents);
        let result = extract_xmp(&seg);
        assert_eq!(result, Some("stuff"));

        let contents = Bytes::from_static(b"http://ns.adobe.com/xap/1.0/ stuff");
        let seg = JpegSegment::new_with_contents(markers::APP1, contents);
        let result = extract_xmp(&seg);
        assert_eq!(result, Some("stuff"));

        let contents = Bytes::from_static(b"tiny");
        let seg = JpegSegment::new_with_contents(markers::APP1, contents);
        let result = extract_xmp(&seg);
        assert_eq!(result, None);

        let contents = Bytes::from_static(b"http://ns.adobe.com/xap/1.0/");
        let seg = JpegSegment::new_with_contents(markers::APP1, contents);
        let result = extract_xmp(&seg);
        assert_eq!(result, None);
    }

    #[test]
    fn test_jpeg_allowed_exclusions() {
        // 20-byte segment: 2-byte marker + 2-byte length field + 16 bytes of data.
        assert_eq!(
            jpeg_metadata_allowed_exclusions(20),
            vec![AllowedExclusion {
                start: 4,
                length: 16,
                kind: ExclusionKind::AssetMetadata,
            }]
        );
        assert_eq!(
            jpeg_c2pa_allowed_exclusions(20),
            vec![AllowedExclusion {
                start: 0,
                length: 20,
                kind: ExclusionKind::ManifestOrPadding,
            }]
        );
    }

    #[test]
    fn test_app_segment_is_recognized_metadata() {
        assert!(app_segment_is_recognized_metadata("APP1", b"Exif\0\0stuff"));
        assert!(app_segment_is_recognized_metadata(
            "APP1",
            b"http://ns.adobe.com/xap/1.0/\0stuff"
        ));
        assert!(app_segment_is_recognized_metadata(
            "APP13",
            b"Photoshop 3.0\0stuff"
        ));
        // Same bytes under the wrong marker name aren't recognized - a
        // signature only counts for the segment type it actually belongs to.
        assert!(!app_segment_is_recognized_metadata(
            "APP13",
            b"Exif\0\0stuff"
        ));
        // JPEG's APPn markers are a generic "any application" convention -
        // an APP1/APP13 segment whose payload doesn't match any recognized
        // signature is not metadata, whatever it actually contains.
        assert!(!app_segment_is_recognized_metadata(
            "APP1",
            b"some vendor's private data"
        ));
        assert!(!app_segment_is_recognized_metadata("COM", b"Exif\0\0stuff"));
    }

    #[test]
    #[cfg(feature = "unstable_asset_io")]
    fn test_asset_io_exif_app1_precedes_c2pa() {
        use crate::{
            utils::{test::test_context, test_signer::test_signer},
            Builder, Reader, SigningAlg, ValidationState,
        };

        let handler = test_handler("jpg");
        let source = include_bytes!("../../tests/fixtures/no_manifest.jpg");
        let store = handler
            .read_c2pa(&mut Cursor::new(include_bytes!(
                "../../tests/fixtures/CA.jpg"
            )))
            .unwrap();

        let source_jpeg = Jpeg::from_bytes(source.as_slice().into()).unwrap();
        let exif = &source_jpeg.segments()[0];
        assert_eq!(exif.marker(), markers::APP1);
        assert!(exif.contents().starts_with(b"Exif\0\0"));
        let mut output = Cursor::new(Vec::new());
        handler
            .write_c2pa(&mut Cursor::new(source), &mut output, &store)
            .unwrap();
        let signed = output.into_inner();
        let jpeg = Jpeg::from_bytes(signed.clone().into()).unwrap();
        assert_eq!(jpeg.segments()[0].marker(), markers::APP1);
        assert_eq!(jpeg.segments()[0].contents(), exif.contents());
        let manifest_index = jpeg
            .segments()
            .iter()
            .position(|segment| segment.marker() == markers::APP11)
            .unwrap();
        let expected_offset = 2 + jpeg.segments()[..manifest_index]
            .iter()
            .map(|segment| segment.len_with_entropy() as u64)
            .sum::<u64>();

        let locations = handler
            .get_object_locations(&mut Cursor::new(&signed))
            .unwrap();
        let manifest = locations
            .iter()
            .find(|location| location.htype == ObjectType::C2pa)
            .unwrap();
        assert_eq!(manifest.offset, expected_offset);
        assert_eq!(handler.read_c2pa(&mut Cursor::new(&signed)).unwrap(), store);

        let placeholder = handler
            .get_object_locations(&mut Cursor::new(source))
            .unwrap()
            .into_iter()
            .find(|location| location.htype == ObjectType::C2pa)
            .unwrap();
        let box_map = handler.get_box_map(&mut Cursor::new(source)).unwrap();
        let c2pa_box = box_map
            .iter()
            .find(|entry| entry.names.first().is_some_and(|name| name == C2PA_BOXHASH))
            .unwrap();
        assert_eq!(placeholder.offset, expected_offset);
        assert_eq!(c2pa_box.range_start, expected_offset);

        let mut replaced = Cursor::new(Vec::new());
        handler
            .write_c2pa(&mut Cursor::new(&signed), &mut replaced, &store)
            .unwrap();
        let replaced_locations = handler
            .get_object_locations(&mut Cursor::new(replaced.get_ref()))
            .unwrap();
        assert_eq!(
            replaced_locations
                .iter()
                .find(|location| location.htype == ObjectType::C2pa)
                .unwrap()
                .offset,
            expected_offset
        );
        assert_eq!(
            handler
                .read_c2pa(&mut Cursor::new(replaced.get_ref()))
                .unwrap(),
            store
        );

        let signer = test_signer(SigningAlg::Ed25519);
        let mut builder = Builder::from_context(test_context())
            .with_definition(
                r#"{"title":"Exif regression","claim_generator_info":[{"name":"test"}]}"#,
            )
            .unwrap();
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(
                signer.as_ref(),
                "image/jpeg",
                &mut Cursor::new(source),
                &mut output,
            )
            .unwrap();
        let jpeg = Jpeg::from_bytes(output.get_ref().clone().into()).unwrap();
        assert_eq!(jpeg.segments()[0].marker(), markers::APP1);
        assert_eq!(jpeg.segments()[0].contents(), exif.contents());
        let reader = Reader::from_context(test_context())
            .with_stream("image/jpeg", &mut output)
            .unwrap();
        assert!(matches!(
            reader.validation_state(),
            ValidationState::Valid | ValidationState::Trusted
        ));
        assert!(reader.active_manifest().is_some());
    }

    #[test]
    #[cfg(feature = "unstable_asset_io")]
    fn test_asset_io_jpeg_metadata_and_existing_manifest_order() {
        let handler = test_handler("jpg");
        let source = include_bytes!("../../tests/fixtures/no_manifest.jpg");
        let store = handler
            .read_c2pa(&mut Cursor::new(include_bytes!(
                "../../tests/fixtures/CA.jpg"
            )))
            .unwrap();

        for (marker, contents) in [
            (APP0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0".as_slice()),
            (
                markers::APP1,
                b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>".as_slice(),
            ),
        ] {
            let mut jpeg = Jpeg::from_bytes(source.as_slice().into()).unwrap();
            jpeg.segments_mut().insert(
                0,
                JpegSegment::new_with_contents(marker, Bytes::copy_from_slice(contents)),
            );
            let mut input = Vec::new();
            jpeg.encoder().write_to(&mut input).unwrap();
            let mut output = Cursor::new(Vec::new());
            handler
                .write_c2pa(&mut Cursor::new(&input), &mut output, &store)
                .unwrap();
            let signed = Jpeg::from_bytes(output.get_ref().clone().into()).unwrap();
            assert_eq!(signed.segments()[0].marker(), marker);
            assert_eq!(signed.segments()[0].contents(), contents);
            assert_eq!(signed.segments()[1].marker(), markers::APP1);
            assert!(signed.segments()[1].contents().starts_with(EXIF_SIGNATURE));
            let placeholder = handler
                .get_object_locations(&mut Cursor::new(&input))
                .unwrap()
                .into_iter()
                .find(|location| location.htype == ObjectType::C2pa)
                .unwrap();
            let manifest = handler
                .get_object_locations(&mut Cursor::new(output.get_ref()))
                .unwrap()
                .into_iter()
                .find(|location| location.htype == ObjectType::C2pa)
                .unwrap();
            let boxes = handler.get_box_map(&mut Cursor::new(&input)).unwrap();
            let c2pa_box = boxes
                .iter()
                .find(|entry| entry.names.first().is_some_and(|name| name == C2PA_BOXHASH))
                .unwrap();
            assert_eq!(placeholder.offset, manifest.offset);
            assert_eq!(c2pa_box.range_start, manifest.offset);
            assert_eq!(handler.read_c2pa(&mut output).unwrap(), store);
        }

        let mut output = Cursor::new(Vec::new());
        handler
            .write_c2pa(&mut Cursor::new(source), &mut output, &store)
            .unwrap();
        let mut jpeg = Jpeg::from_bytes(output.into_inner().into()).unwrap();
        let segments = jpeg.segments_mut();
        let manifests: Vec<_> = segments
            .iter()
            .filter(|segment| segment.marker() == markers::APP11)
            .cloned()
            .collect();
        assert!(!manifests.is_empty());
        segments.retain(|segment| segment.marker() != markers::APP11);
        for (index, segment) in manifests.into_iter().enumerate() {
            segments.insert(index, segment);
        }
        let mut manifest_first = Vec::new();
        jpeg.encoder().write_to(&mut manifest_first).unwrap();
        let locations = handler
            .get_object_locations(&mut Cursor::new(&manifest_first))
            .unwrap();
        let manifest = locations
            .iter()
            .find(|location| location.htype == ObjectType::C2pa)
            .unwrap();
        assert_eq!(manifest.offset, 2);
        let mut replaced = Cursor::new(Vec::new());
        handler
            .write_c2pa(&mut Cursor::new(&manifest_first), &mut replaced, &store)
            .unwrap();
        let jpeg = Jpeg::from_bytes(replaced.get_ref().clone().into()).unwrap();
        assert_eq!(jpeg.segments()[0].marker(), markers::APP11);
        let locations = handler
            .get_object_locations(&mut Cursor::new(replaced.get_ref()))
            .unwrap();
        assert_eq!(
            locations
                .iter()
                .find(|location| location.htype == ObjectType::C2pa)
                .unwrap()
                .offset,
            2
        );
        assert_eq!(handler.read_c2pa(&mut replaced).unwrap(), store);
    }

    #[test]
    fn test_remove_c2pa() {
        let source = crate::utils::test::fixture_path("CA.jpg");

        let temp_dir = tempdirectory().unwrap();
        let output = crate::utils::test::temp_dir_path(&temp_dir, "CA_test.jpg");

        std::fs::copy(source, &output).unwrap();
        let jpeg_io = test_handler("jpg");

        jpeg_io.remove_c2pa_store(&output).unwrap();

        // read back in asset, JumbfNotFound is expected since it was removed
        let mut file_reader = std::fs::File::open(&output).unwrap();
        match jpeg_io.read_c2pa(&mut file_reader) {
            Err(Error::JumbfNotFound) => (),
            _ => unreachable!(),
        }
    }

    #[test]
    fn test_remove_c2pa_from_stream() {
        let source = crate::utils::test::fixture_path("CA.jpg");

        let source_bytes = std::fs::read(source).unwrap();
        let mut source_stream = Cursor::new(source_bytes);

        let jpeg_io = test_handler("jpg");
        let jpg_writer = jpeg_io.get_writer("jpg").unwrap();

        let output_bytes = Vec::new();
        let mut output_stream = Cursor::new(output_bytes);

        jpg_writer
            .remove_c2pa(&mut source_stream, &mut output_stream)
            .unwrap();

        // read back in asset, JumbfNotFound is expected since it was removed
        let jpg_reader = jpeg_io.get_reader();
        match jpg_reader.read_c2pa(&mut output_stream) {
            Err(Error::JumbfNotFound) => (),
            _ => unreachable!(),
        }
    }

    #[test]
    fn test_xmp_read_write() {
        let source = crate::utils::test::fixture_path("CA.jpg");

        let temp_dir = tempdirectory().unwrap();
        let output = crate::utils::test::temp_dir_path(&temp_dir, "CA_test.jpg");

        std::fs::copy(source, &output).unwrap();

        let test_msg = "this some test xmp data";
        let handler = test_handler("jpg");

        // write xmp
        let assetio_handler = handler.get_handler("jpg");

        let remote_ref_handler = assetio_handler.remote_manifest_url_ref().unwrap();

        let mut input_stream = std::fs::File::open(&output).unwrap();
        let mut output_stream = Cursor::new(Vec::new());
        remote_ref_handler
            .write_remote_manifest_url(&mut input_stream, &mut output_stream, test_msg)
            .unwrap();
        std::fs::write(&output, output_stream.into_inner()).unwrap();

        // read back in XMP
        let mut file_reader = std::fs::File::open(&output).unwrap();
        let read_xmp = assetio_handler
            .get_reader()
            .read_xmp(&mut file_reader)
            .unwrap();

        assert!(read_xmp.contains(test_msg));
    }

    #[c2pa_test_async]
    async fn test_xmp_read_write_stream() {
        let source_bytes = include_bytes!("../../tests/fixtures/CA.jpg");

        let test_msg = "this some test xmp data";
        let handler = test_handler("jpg");

        let assetio_handler = handler.get_handler("jpg");

        let remote_ref_handler = assetio_handler.remote_manifest_url_ref().unwrap();

        let mut source_stream = Cursor::new(source_bytes.to_vec());
        let mut output_stream = Cursor::new(Vec::new());
        remote_ref_handler
            .write_remote_manifest_url(&mut source_stream, &mut output_stream, test_msg)
            .unwrap();

        output_stream.set_position(0);

        // read back in XMP
        let read_xmp = assetio_handler
            .get_reader()
            .read_xmp(&mut output_stream)
            .unwrap();

        output_stream.set_position(0);

        //std::fs::write("../target/xmp_write.jpg", output_stream.into_inner()).unwrap();

        assert!(read_xmp.contains(test_msg));
    }

    #[test]
    fn test_embeddable_manifest() {
        let jpeg_io = test_handler("jpg");

        let source = crate::utils::test::fixture_path("CA.jpg");

        let mut source_reader = std::fs::File::open(&source).unwrap();
        let ol = jpeg_io.get_object_locations(&mut source_reader).unwrap();

        let cai_loc = ol.iter().find(|o| o.htype == ObjectType::C2pa).unwrap();
        let curr_manifest = jpeg_io.read_c2pa(&mut source_reader).unwrap();

        let temp_dir = tempdirectory().unwrap();
        let output = crate::utils::test::temp_dir_path(&temp_dir, "CA_test.jpg");

        std::fs::copy(source, &output).unwrap();

        // remove existing
        jpeg_io.remove_c2pa_store(&output).unwrap();

        // generate new manifest data
        let em = jpeg_io
            .composed_data_ref()
            .unwrap()
            .compose_manifest(&curr_manifest, "jpeg")
            .unwrap();

        // insert new manifest
        let outbuf = Vec::new();
        let mut out_stream = Cursor::new(outbuf);

        let mut before = vec![0u8; usize::try_from(cai_loc.offset).unwrap()];
        let mut in_file = std::fs::File::open(&output).unwrap();

        // write before
        in_file.read_exact(before.as_mut_slice()).unwrap();
        out_stream.write_all(&before).unwrap();

        // write composed bytes
        out_stream.write_all(&em).unwrap();

        // write bytes after
        let mut after_buf = Vec::new();
        in_file.read_to_end(&mut after_buf).unwrap();
        out_stream.write_all(&after_buf).unwrap();

        // read manifest back in from new in-memory JPEG
        out_stream.rewind().unwrap();
        let restored_manifest = jpeg_io.read_c2pa(&mut out_stream).unwrap();

        assert_eq!(&curr_manifest, &restored_manifest);
    }

    #[test]
    fn test_crash_write_cai() {
        let data = [
            0xff, 0xd8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xd9, 0x00, 0x00, 0x00, 0x06, 0xc9,
        ];

        let mut stream = Cursor::new(&data);

        let jpeg_io = test_handler("jpg");

        let result = jpeg_io.get_object_locations(&mut stream);
        // asset-io reads it as SOI, fill bytes and EOI followed by trailing data.
        #[cfg(not(feature = "unstable_asset_io"))]
        assert!(matches!(result, Err(Error::InvalidAsset(_))));
        #[cfg(feature = "unstable_asset_io")]
        assert!(result.is_ok());
    }

    #[test]
    fn test_crash_get_cai_segments() {
        let data = [
            0xff, 0xd8, 0xff, 0xfd, 0x60, 0xff, 0xff, 0xeb, 0x00, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b,
            0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b,
            0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b,
            0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b,
            0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b,
            0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x1b, 0x27, 0xc2, 0xb8, 0x00, 0x00,
            0xa3, 0x54, 0x8d, 0x8a, 0xff, 0x0b, 0x50, 0x50, 0x49, 0xff, 0xfb, 0xfb, 0xfb, 0xfb,
            0xfb, 0xfb, 0xfb, 0xfb, 0x00, 0x00, 0x00, 0x00, 0xf3, 0xff, 0x55, 0xff, 0xd8, 0xff,
            0x89, 0x50, 0x4e, 0x47, 0x52, 0x49, 0x46, 0x51, 0x42, 0x45, 0x57, 0x46, 0xff, 0xff,
            0x00, 0xff, 0xff, 0xd8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xdf, 0xff, 0xd8, 0xe5,
            0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5,
            0xe5, 0xe5, 0xe5, 0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x00, 0x04, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xec,
            0xe5, 0xe5, 0xe5, 0xe5, 0x50, 0x4e, 0x47, 0xda, 0x3a, 0x10, 0xff, 0x60, 0xff, 0xff,
            0x53, 0x00, 0x00, 0x00, 0x52, 0x49, 0x46, 0x46, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5,
            0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xec, 0xe5, 0xe5, 0xe5,
            0xe5, 0x50, 0x4e, 0x47, 0xda, 0x00, 0x10, 0xff, 0x60, 0xff, 0xff, 0xeb, 0x00, 0x27,
            0xc2, 0xb8, 0x00, 0x00, 0xff, 0xff, 0xff, 0x0b, 0x50, 0x52, 0x49, 0xff, 0xa3, 0x01,
            0x00, 0x00, 0x00, 0xc2, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x07,
            0x28, 0xa4, 0x0d, 0x0a, 0xff, 0x60, 0xff, 0xff, 0xff, 0xff, 0xff, 0x24, 0xff, 0xff,
            0xff, 0x44, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa3, 0x54, 0xe5, 0xe5,
            0xe5, 0xe5, 0x50, 0x4e, 0x47, 0xda, 0x3a, 0x10, 0xff, 0x60, 0xff, 0xff, 0xeb, 0x00,
            0x27, 0xc2, 0xb8, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x52, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xe5, 0xec, 0xe5, 0xe5, 0xe5, 0xe5, 0x50,
            0x4e, 0x47, 0xda, 0x00, 0x10, 0xff, 0x60, 0xff, 0xff, 0xeb, 0x00, 0x27, 0xc2, 0xb8,
            0x00, 0x00, 0xff, 0xff, 0xff, 0x0b, 0x89, 0x50, 0x4e, 0x47, 0x53, 0x00, 0x00, 0x00,
            0x52, 0x49, 0x46, 0x46, 0x0d, 0x0a, 0x1a, 0x0a, 0x50, 0x52, 0x49, 0xff, 0xa3, 0x01,
            0x00, 0x00, 0x00, 0xc2, 0xb8, 0xff, 0x07, 0xff, 0x60, 0x25, 0xff, 0xff, 0xff, 0xff,
            0xdf, 0x24, 0xff, 0xff, 0x00, 0x00, 0xf3, 0xff, 0xff, 0x24, 0xff, 0xff, 0xfb, 0xfb,
            0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0xfb, 0x00,
            0x27, 0xc2, 0xff, 0xd9, 0xff, 0x00, 0xff, 0xff,
        ];

        let mut stream = Cursor::new(&data);

        let jpeg_io = test_handler("jpg");

        let result = jpeg_io.get_object_locations(&mut stream);
        assert!(matches!(result, Err(Error::InvalidAsset(_))));
    }

    #[test]
    fn test_crash_jpeg_segments() {
        let data = [
            0xff, 0xd8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x47,
            0xd2, 0x00, 0x10, 0xff, 0x60, 0xff, 0xff, 0xeb, 0x00, 0x27, 0xc2, 0xb8, 0xff, 0xd8,
            0xff, 0xff, 0x60, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x60, 0xff, 0x4e, 0x4e, 0x4e, 0xff, 0x00, 0x00, 0x2b, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0x3d, 0xff, 0xff, 0x00, 0xff, 0x5c, 0xff, 0xff, 0xda,
            0x00, 0x02, 0x00, 0x01, 0x00, 0xff, 0x0b, 0x50, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0x10, 0x00, 0x00, 0x59, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xdf, 0xdf, 0x52, 0x49, 0x46, 0x46, 0xff, 0xff, 0xff, 0xff, 0x3d, 0xff,
            0xff, 0x00, 0xff, 0x5c, 0x4b, 0x4e, 0x60, 0xff, 0xff, 0x00, 0x00, 0x2b, 0xff, 0xff,
            0x3d, 0xff, 0xff, 0x00, 0xff, 0x5c, 0xff, 0xff, 0xda, 0x00, 0x10, 0x00, 0x00, 0x59,
            0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x07, 0x60, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x60, 0xff, 0x4e, 0x4e, 0x4e,
            0xff, 0x00, 0x00, 0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3d, 0xff,
            0xff, 0x00, 0xff, 0x5c, 0xff, 0xff, 0xda, 0x00, 0x10, 0x00, 0x00, 0x59, 0x00, 0x00,
            0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdf, 0xdf, 0x52, 0x49, 0x46,
            0x46, 0x25, 0x00, 0x00, 0xdf, 0xdf, 0x52, 0x49, 0x46, 0xad, 0x46, 0x6f, 0x00, 0x6f,
            0x00,
        ];

        let mut stream = Cursor::new(&data);

        let jpeg_io = test_handler("jpg");

        let _ = jpeg_io.get_object_locations(&mut stream);
    }

    #[test]
    fn test_crash_jpeg_segments_equal_chunk_multiple() {
        let some_data = safe_vec(MAX_JPEG_MARKER_SIZE as u64 * 3, Some(1u8)).unwrap();
        let source = crate::utils::test::fixture_path("CA.jpg");
        let mut source_stream = std::fs::File::open(source).unwrap();

        let jpeg_io = test_handler("jpg");
        let output = Vec::new();
        let mut output_stream = Cursor::new(output);

        let _ = jpeg_io.write_c2pa(&mut source_stream, &mut output_stream, &some_data);
    }

    #[test]
    fn read_c2pa_reports_missing_or_resegmented_continuations() {
        let jpeg_io = JpegIO {};
        let source = include_bytes!("../../tests/fixtures/CA.jpg");
        let store = jpeg_io
            .read_c2pa(&mut Cursor::new(source.as_slice()))
            .unwrap();
        let mut output = Cursor::new(Vec::new());
        jpeg_io
            .write_c2pa(&mut Cursor::new(source.as_slice()), &mut output, &store)
            .unwrap();
        assert_eq!(jpeg_io.read_c2pa(&mut output).unwrap(), store);

        let jpeg = Jpeg::from_bytes(output.into_inner().into()).unwrap();
        let cai_segments = get_cai_segments(&jpeg).unwrap();
        assert!(cai_segments.len() >= 2);
        let insertion_point = cai_segments[0];
        let payload: Vec<u8> = cai_segments
            .iter()
            .flat_map(|&index| jpeg.segments()[index].contents().iter().copied())
            .collect();

        for resegment in [false, true] {
            let mut damaged = jpeg.clone();
            delete_cai_segments(&mut damaged).unwrap();
            let extracted_size = if resegment {
                // Simulate a metadata rewriter that splits concatenated APP11 payloads
                // without moving each JPEG XT continuation header to its new segment.
                for (index, chunk) in payload.chunks(MAX_JPEG_SEGMENT_PAYLOAD).enumerate() {
                    damaged.segments_mut().insert(
                        insertion_point + index,
                        JpegSegment::new_with_contents(
                            markers::APP11,
                            Bytes::copy_from_slice(chunk),
                        ),
                    );
                }
                MAX_JPEG_SEGMENT_PAYLOAD - 8
            } else {
                damaged
                    .segments_mut()
                    .insert(insertion_point, jpeg.segments()[insertion_point].clone());
                MAX_JPEG_MARKER_SIZE
            };
            let mut stream = Cursor::new(Vec::new());
            damaged.encoder().write_to(&mut stream).unwrap();
            let expected = format!(
                "Incomplete JPEG C2PA manifest: JUMBF box declares {} bytes, \
                 but APP11 segments provide {extracted_size}; missing or malformed APP11 continuation segments",
                store.len()
            );
            assert!(
                matches!(jpeg_io.read_c2pa(&mut stream), Err(Error::InvalidAsset(message)) if message == expected)
            );
        }
    }

    // A foreign segment placed between two CAI APP11 segments breaks contiguity,
    // which would otherwise let the manifest-store exclusion enclose non-manifest
    // (unhashed) bytes. get_object_locations must reject it (C2PA 15.12.1).
    #[test]
    fn noncontiguous_cai_segments_rejected() {
        let jpeg_io = test_handler("jpg");
        let source = crate::utils::test::fixture_path("CA.jpg");
        let mut buf = Vec::new();
        std::fs::File::open(&source)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();

        let mut jpeg = Jpeg::from_bytes(buf.clone().into()).unwrap();
        let cai_segs = get_cai_segments(&jpeg).unwrap();
        // CA.jpg's manifest spans multiple contiguous CAI APP11 segments.
        assert!(cai_segs.len() >= 2);

        // Positive: the untampered, contiguous manifest resolves normally.
        let mut base_stream = Cursor::new(buf);
        let base = jpeg_io.get_object_locations(&mut base_stream).unwrap();
        assert!(base.iter().any(|o| o.htype == ObjectType::C2pa));

        // Insert a foreign APP11 segment (different EN, non-c2pa body) between the
        // first and second CAI segment, breaking contiguity.
        let mut foreign = vec![0u8; 40];
        foreign[2] = 0xab;
        foreign[3] = 0xcd;
        let foreign_seg = JpegSegment::new_with_contents(markers::APP11, Bytes::from(foreign));
        jpeg.segments_mut().insert(cai_segs[1], foreign_seg);

        let mut out = Cursor::new(Vec::new());
        jpeg.encoder().write_to(&mut out).unwrap();
        out.rewind().unwrap();

        assert!(matches!(
            jpeg_io.get_object_locations(&mut out),
            Err(Error::InvalidAsset(_))
        ));
    }

    // End-to-end: a signed update-manifest asset with a non-contiguous CAI
    // injection must not validate as Valid/Trusted through the Reader
    // (either Invalid, or refused as having two manifest stores).
    #[test]
    fn noncontiguous_cai_injection_rejected_by_reader() {
        use crate::{Context, Reader, ValidationState};

        let mut buf = Vec::new();
        std::fs::File::open(crate::utils::test::fixture_path("update_manifest.jpg"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();

        // Baseline: the untampered update-manifest asset is not Invalid.
        let base = Reader::from_context(Context::new())
            .with_stream("image/jpeg", Cursor::new(buf.clone()))
            .unwrap();
        assert_ne!(base.validation_state(), ValidationState::Invalid);

        // Inject [foreign APP11, CAI copy] after the single CAI segment so the
        // manifest still reads from the first segment but the CAI segments are
        // no longer contiguous.
        let mut jpeg = Jpeg::from_bytes(buf.into()).unwrap();
        let cai_idx = get_cai_segments(&jpeg).unwrap()[0];
        let cai_copy = jpeg.segments()[cai_idx].clone();
        let mut foreign = vec![0u8; 40];
        foreign[2] = 0xab;
        foreign[3] = 0xcd;
        let foreign_seg = JpegSegment::new_with_contents(markers::APP11, Bytes::from(foreign));
        jpeg.segments_mut().insert(cai_idx + 1, cai_copy);
        jpeg.segments_mut().insert(cai_idx + 1, foreign_seg);

        let mut out = Cursor::new(Vec::new());
        jpeg.encoder().write_to(&mut out).unwrap();

        // Rejected either way: the reader reports the asset as Invalid, or (when the
        // JPEG is read through asset-io) refuses it for having two manifest stores.
        match Reader::from_context(Context::new()).with_stream("image/jpeg", out) {
            Ok(tampered) => assert_eq!(tampered.validation_state(), ValidationState::Invalid),
            Err(e) => assert!(matches!(e, Error::TooManyManifestStores), "{e:?}"),
        }
    }

    // End-to-end: a real box-hash-signed JPEG with a PDF appended after the EOI
    // marker (a polyglot) must be rejected, not reported Valid/Trusted. Per C2PA
    // 2.5 §16.3.3.2 the trailing bytes are an unlisted `c2pa.after` box, so
    // validation fails with `assertion.boxesHash.unknownBox` (§14.12.3).
    #[test]
    fn polyglot_data_after_eoi_rejected_by_reader() {
        use crate::{
            validation_results::validation_codes::ASSERTION_BOXHASH_UNKNOWN_BOX, Context, Reader,
            ValidationState,
        };

        let mut buf = Vec::new();
        std::fs::File::open(crate::utils::test::fixture_path("polyglot_signed.jpg"))
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();

        let reader = Reader::from_context(Context::new())
            .with_stream("image/jpeg", Cursor::new(buf))
            .unwrap();

        assert_eq!(reader.validation_state(), ValidationState::Invalid);
        assert!(
            reader
                .validation_status()
                .unwrap_or_default()
                .iter()
                .any(|s| s.code() == ASSERTION_BOXHASH_UNKNOWN_BOX),
            "expected unknownBox failure, got: {:?}",
            reader.validation_status()
        );
    }
}
