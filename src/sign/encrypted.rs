//! PKCS#8 encrypted keys (RFC 5958): PBES2, PBKDF2, AES-CBC. `pkcs5` only parses; AWS-LC
//! does the crypto.

use core::num::NonZeroU32;

use aws_lc_rs::cipher::{
    AES_128, AES_256, Algorithm, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey,
};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2;
use der::asn1::OctetStringRef;
use der::zeroize::Zeroizing;
use der::{Any, Decode as _, ErrorKind, Reader as _, SliceReader, Tag, Tagged as _};
use pkcs5::pbes2::{self, Pbkdf2Prf};
use x509_cert::spki::AlgorithmIdentifierRef;

use super::SignError;

/// The AWS-LC FIPS indicator's minimums (salt and iterations from SP 800-132).
const MIN_ITERATIONS: u32 = 1000;
const MIN_SALT: usize = 16;
pub(super) const MIN_PASSWORD: usize = 14;
/// OpenSSL writes 2048; far more would stall `check` and every reload.
const MAX_ITERATIONS: u32 = 10_000_000;

pub(super) fn decrypt(der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, SignError> {
    let (scheme, data) = parse(der).map_err(|e| invalid(&format!("DER: {e}")))?;
    // PBES1 and PKCS#12 PBE (OpenSSL 1.x `-topk8` defaults) stop here with the hint.
    if scheme.oid != pbes2::PBES2_OID {
        return Err(unsupported());
    }
    let params: pbes2::Parameters = scheme
        .parameters
        .ok_or_else(|| invalid("no PBES2 parameters"))?
        .decode_as()
        .map_err(|e: der::Error| match e.kind() {
            ErrorKind::OidUnknown { .. } => unsupported(),
            _ => invalid(&format!("DER: {e}")),
        })?;
    let kdf = params.kdf.pbkdf2().ok_or_else(unsupported)?;
    let prf = match kdf.prf {
        Pbkdf2Prf::HmacWithSha256 => pbkdf2::PBKDF2_HMAC_SHA256,
        Pbkdf2Prf::HmacWithSha384 => pbkdf2::PBKDF2_HMAC_SHA384,
        Pbkdf2Prf::HmacWithSha512 => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return Err(unsupported()),
    };
    let (cipher, iv): (&'static Algorithm, _) = match params.encryption {
        pbes2::EncryptionScheme::Aes128Cbc { iv } => (&AES_128, iv),
        pbes2::EncryptionScheme::Aes256Cbc { iv } => (&AES_256, iv),
        _ => return Err(unsupported()),
    };
    let key_len = params.encryption.key_size();
    if kdf.key_length.is_some_and(|n| usize::from(n) != key_len) {
        return Err(invalid("PBKDF2 key length does not fit the cipher"));
    }
    if kdf.salt.as_bytes().len() < MIN_SALT {
        return Err(invalid(&format!(
            "PBKDF2 salt is shorter than {MIN_SALT} bytes (SP 800-132)"
        )));
    }
    let iterations = NonZeroU32::new(kdf.iteration_count)
        .filter(|n| (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&n.get()))
        .ok_or_else(|| {
            invalid(&format!(
                "PBKDF2 iteration count {} is outside {MIN_ITERATIONS}..={MAX_ITERATIONS}",
                kdf.iteration_count
            ))
        })?;
    let mut key = Zeroizing::new([0; 32]);
    let key = &mut key[..key_len];
    pbkdf2::derive(prf, iterations, kdf.salt.as_bytes(), password, key);
    let wrong =
        |_: Unspecified| SignError::Key("wrong password, or the encrypted key is damaged".into());
    let cipher = UnboundCipherKey::new(cipher, key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .map_err(wrong)?;
    let mut buf = Zeroizing::new(data.to_vec());
    let len = cipher
        .decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(wrong)?
        .len();
    // Shrinks in place: no copy of the key is left behind.
    buf.truncate(len);
    // A wrong password passes the padding check once in about 256 tries; its output is
    // then not one DER SEQUENCE.
    match Any::from_der(&buf) {
        Ok(any) if any.tag() == Tag::Sequence => Ok(buf),
        _ => Err(wrong(Unspecified)),
    }
}

fn parse(der: &[u8]) -> der::Result<(AlgorithmIdentifierRef<'_>, &[u8])> {
    let mut r = SliceReader::new(der)?;
    let out = r.sequence(|r| {
        let scheme = AlgorithmIdentifierRef::decode(r)?;
        let data = <&OctetStringRef>::decode(r)?;
        Ok::<_, der::Error>((scheme, data.as_bytes()))
    })?;
    r.finish()?;
    Ok(out)
}

fn unsupported() -> SignError {
    SignError::Key(
        "encrypted key: only PBES2 with PBKDF2 (HMAC-SHA-256/384/512) and AES-128/256-CBC: convert with `openssl pkcs8 -topk8 -v2 aes-256-cbc`".into(),
    )
}

fn invalid(what: &str) -> SignError {
    SignError::Key(format!("encrypted key: {what}"))
}
