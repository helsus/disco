//! The few DER constructions CMS needs on top of the `der` types.

use der::{Decode, Encode, Header, Reader, SliceReader};

use super::SignError;

pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;
pub(super) const OCTET_STRING: u8 = 0x04;
/// `[0]`, constructed: EXPLICIT wrappers and the IMPLICIT SETs of RFC 5652.
pub(super) const CONTEXT_0: u8 = 0xa0;
/// INTEGER 1: `CMSVersion` v1.
pub(super) const VERSION_1: [u8; 3] = [0x02, 0x01, 0x01];

pub(super) fn error(e: der::Error) -> SignError {
    SignError::Encode(e.to_string())
}

pub(super) fn encoded(value: &(impl Encode + ?Sized)) -> Result<Vec<u8>, SignError> {
    value.to_der().map_err(error)
}

/// A DER tag-length-value over the concatenated `parts`.
pub(super) fn tlv(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>, SignError> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    out.extend(encoded(&der::Length::try_from(len).map_err(error)?)?);
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// DER `SET OF`: elements sorted by their encoding (X.690 11.6), in place.
pub(super) fn set_of(tag: u8, elements: &mut [Vec<u8>]) -> Result<Vec<u8>, SignError> {
    elements.sort();
    let parts: Vec<&[u8]> = elements.iter().map(Vec::as_slice).collect();
    tlv(tag, &parts)
}

/// The TLVs inside the constructed TLV at the start of `der`; `None` if malformed.
pub(super) fn children(der: &[u8]) -> Option<Vec<&[u8]>> {
    let mut reader = SliceReader::new(der).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    reader
        .read_nested(header.length(), |r| {
            let mut out = Vec::new();
            while !r.is_finished() {
                out.push(r.tlv_bytes()?);
            }
            Ok::<_, der::Error>(out)
        })
        .ok()
}
