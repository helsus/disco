//! CMS `SignedData` (RFC 5652) as `openssl smime -sign -nodetach` writes it.

use std::time::Duration;

use der::DateTime;
use der::oid::ObjectIdentifier;
use der::oid::db::rfc5911;
use x509_cert::time::Time;

use super::SignError;
use super::asn1::{CONTEXT_0, OCTET_STRING, SEQUENCE, SET, VERSION_1, encoded, error, set_of, tlv};
use super::chain::Chain;
use super::key::Key;
use crate::hash::sha256;

/// DER of values that never change; `der_constants_match_the_encoder` checks them.
/// `AlgorithmIdentifier` sha256, no parameters.
const SHA_256: [u8; 13] = [
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];
const ID_DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
];
pub(super) const ID_SIGNED_DATA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];

/// `certificates [0]` of `SignedData`: built once per chain.
pub(super) fn certificate_set(chain: &Chain) -> Result<Vec<u8>, SignError> {
    let mut certificates: Vec<Vec<u8>> = chain.ders().map(<[u8]>::to_vec).collect();
    set_of(CONTEXT_0, &mut certificates)
}

/// `ContentInfo` holding `SignedData` over the encapsulated `content`.
pub(super) fn signed_data(
    key: &Key,
    certificates: &[u8],
    issuer_serial: &[u8],
    content: &[u8],
    now: Duration,
) -> Result<Vec<u8>, SignError> {
    let encapsulated = tlv(
        SEQUENCE,
        &[
            &ID_DATA,
            &tlv(CONTEXT_0, &[&tlv(OCTET_STRING, &[content])?])?,
        ],
    )?;
    let info = signer_info(key, issuer_serial, content, now)?;
    let signed = tlv(
        SEQUENCE,
        &[
            &VERSION_1,
            &tlv(SET, &[&SHA_256])?,
            &encapsulated,
            certificates,
            &tlv(SET, &[&info])?,
        ],
    )?;
    tlv(SEQUENCE, &[&ID_SIGNED_DATA, &tlv(CONTEXT_0, &[&signed])?])
}

/// The one `SignerInfo`: signed attributes and the signature over them.
fn signer_info(
    key: &Key,
    issuer_serial: &[u8],
    content: &[u8],
    now: Duration,
) -> Result<Vec<u8>, SignError> {
    let digest = sha256(&[content]);
    let mut attrs = [
        attribute(rfc5911::ID_CONTENT_TYPE, &ID_DATA)?,
        attribute(
            rfc5911::ID_MESSAGE_DIGEST,
            &tlv(OCTET_STRING, &[digest.as_ref()])?,
        )?,
        attribute(rfc5911::ID_SIGNING_TIME, &signing_time(now)?)?,
    ];
    // RFC 5652 5.4: the signature covers the attributes as a SET OF (tag 0x31); the
    // SignerInfo carries the same bytes under [0] IMPLICIT, which only changes the tag.
    let mut signed = set_of(SET, &mut attrs)?;
    let signature = key.sign(&signed)?;
    if let Some(tag) = signed.first_mut() {
        *tag = CONTEXT_0;
    }
    tlv(
        SEQUENCE,
        &[
            &VERSION_1,
            issuer_serial,
            &SHA_256,
            &signed,
            key.algorithm(),
            &tlv(OCTET_STRING, &[&signature])?,
        ],
    )
}

fn attribute(oid: ObjectIdentifier, value: &[u8]) -> Result<Vec<u8>, SignError> {
    tlv(SEQUENCE, &[&encoded(&oid)?, &tlv(SET, &[value])?])
}

/// `UTCTime` through 2049, `GeneralizedTime` after (RFC 5652 11.3).
pub(super) fn signing_time(now: Duration) -> Result<Vec<u8>, SignError> {
    encoded(&Time::from(
        DateTime::from_unix_duration(now).map_err(error)?,
    ))
}
