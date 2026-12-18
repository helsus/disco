//! The private key: PEM block, parsing in AWS-LC, and the match with the certificate.

use aws_lc_rs::digest::SHA256;
use aws_lc_rs::error::KeyRejected;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaCurve, EcdsaKeyPair, EcdsaSignatureFormat,
    EcdsaSigningAlgorithm, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
};
use der::asn1::UintRef;
use der::oid::ObjectIdentifier;
use der::oid::db::rfc5912;
use der::zeroize::Zeroizing;
use der::{Decode as _, Reader as _, SliceReader};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use super::device::Device;
use super::{SignError, encrypted, pem};

/// PKCS#8 `EncryptedPrivateKeyInfo`.
const ENCRYPTED: &str = "ENCRYPTED PRIVATE KEY";

/// FIPS 186-5 RSA moduli.
const RSA_BITS: [usize; 3] = [2048, 3072, 4096];

/// P-384 with SHA-256: approved, and the digest `openssl smime` uses by default.
const P384_SHA256: Option<&EcdsaSigningAlgorithm> =
    EcdsaSigningAlgorithm::get(EcdsaCurve::P384, &SHA256, EcdsaSignatureFormat::ASN1);

/// `AlgorithmIdentifier` DER, as in `cms`.
pub(super) const ECDSA_WITH_SHA_256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
pub(super) const RSA_ENCRYPTION: [u8; 15] = [
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

pub(super) enum Key {
    Ec(EcdsaKeyPair, Alg),
    Rsa(RsaKeyPair),
    /// In a PKCS#11 token or TPM.
    Device(Device),
}

/// The key type a certificate names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Alg {
    P256,
    P384,
    Rsa,
}

impl Key {
    /// Checks the key matches `spki`. Every copy of the key text is zeroed on drop.
    pub(super) fn load(
        pem: &[u8],
        password: Option<Zeroizing<Vec<u8>>>,
        spki: &SubjectPublicKeyInfoOwned,
    ) -> Result<Self, SignError> {
        let text = std::str::from_utf8(pem).map_err(|_| SignError::NoKey)?;
        let (label, block) = key_block(text)?;
        let block = pem::tidy(block);
        // One buffer, sized up front: a growing Vec would free unwiped copies of the key.
        let mut buf = Zeroizing::new(vec![0; block.len()]);
        // The PEM error names the encoding fault, never key bytes.
        let (_, der) = der::pem::decode(block.as_bytes(), &mut buf)
            .map_err(|e| SignError::Key(format!("PEM: {e}")))?;
        let plain;
        let (label, der) = match (label, password) {
            (ENCRYPTED, Some(password)) => {
                plain = encrypted::decrypt(der, passphrase(&password)?)?;
                ("PRIVATE KEY", plain.as_slice())
            }
            (ENCRYPTED, None) => return Err(SignError::Encrypted),
            (_, Some(_)) => return Err(SignError::NotEncrypted),
            (label, None) => (label, der),
        };
        let alg = Alg::of(spki)?;
        Ok(match (alg, label) {
            // PKCS#8 or SEC1 (RFC 5915).
            (Alg::P256 | Alg::P384, "PRIVATE KEY" | "EC PRIVATE KEY") => {
                let signing = if alg == Alg::P256 {
                    &ECDSA_P256_SHA256_ASN1_SIGNING
                } else {
                    P384_SHA256.ok_or(SignError::CertKey)?
                };
                let k = EcdsaKeyPair::from_private_key_der(signing, der).map_err(|e| {
                    // AWS-LC names no algorithm mismatch for an RSA key in PKCS#8.
                    if label == "PRIVATE KEY" && RsaKeyPair::from_pkcs8(der).is_ok() {
                        SignError::Mismatch
                    } else {
                        rejected(e)
                    }
                })?;
                same_key(k.public_key().as_ref(), spki)?;
                Self::Ec(k, alg)
            }
            (Alg::Rsa, "PRIVATE KEY" | "RSA PRIVATE KEY") => {
                let k = if label == "PRIVATE KEY" {
                    RsaKeyPair::from_pkcs8(der)
                } else {
                    RsaKeyPair::from_der(der)
                }
                .map_err(rejected)?;
                rsa_size(k.public_key().as_ref())?;
                if !k.is_valid_fips_key() {
                    return Err(SignError::Key(
                        "not a FIPS 186-5 RSA key (public exponent or primes)".into(),
                    ));
                }
                same_key(k.public_key().as_ref(), spki)?;
                Self::Rsa(k)
            }
            _ => return Err(SignError::Mismatch),
        })
    }

    fn alg(&self) -> Alg {
        match self {
            Self::Ec(_, alg) => *alg,
            Self::Rsa(_) => Alg::Rsa,
            Self::Device(d) => d.alg(),
        }
    }

    pub(super) fn kind(&self) -> &str {
        match self {
            Self::Ec(..) | Self::Rsa(_) => self.alg().name(),
            Self::Device(d) => d.label(),
        }
    }

    /// What `openssl smime` writes, as DER: ecdsa-with-SHA256, or rsaEncryption with NULL.
    pub(super) fn algorithm(&self) -> &'static [u8] {
        match self.alg() {
            Alg::P256 | Alg::P384 => &ECDSA_WITH_SHA_256,
            Alg::Rsa => &RSA_ENCRYPTION,
        }
    }

    /// Hashes and signs `message` in one call: FIPS does not allow AWS-LC to sign a prehash.
    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let failed = |_| SignError::Signature("AWS-LC refused to sign".into());
        let rng = SystemRandom::new();
        match self {
            Self::Ec(k, _) => Ok(k.sign(&rng, message).map_err(failed)?.as_ref().to_vec()),
            Self::Rsa(k) => {
                let mut out = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, message, &mut out)
                    .map_err(failed)?;
                Ok(out)
            }
            Self::Device(d) => d.sign(message),
        }
    }
}

/// `public` is an uncompressed point or a DER `RSAPublicKey`: what a certificate's
/// `subjectPublicKey` holds.
fn same_key(public: &[u8], spki: &SubjectPublicKeyInfoOwned) -> Result<(), SignError> {
    if public == spki.subject_public_key.raw_bytes() {
        Ok(())
    } else {
        Err(SignError::Mismatch)
    }
}

impl Alg {
    pub(super) fn of(spki: &SubjectPublicKeyInfoOwned) -> Result<Self, SignError> {
        let alg = &spki.algorithm;
        if alg.oid == rfc5912::RSA_ENCRYPTION {
            return Ok(Self::Rsa);
        }
        if alg.oid != rfc5912::ID_EC_PUBLIC_KEY {
            return Err(SignError::CertKey);
        }
        match named_curve(alg) {
            Some(c) if c == rfc5912::SECP_256_R_1 => Ok(Self::P256),
            Some(c) if c == rfc5912::SECP_384_R_1 => Ok(Self::P384),
            _ => Err(SignError::CertKey),
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::P256 => "ECDSA P-256",
            Self::P384 => "ECDSA P-384",
            Self::Rsa => "RSA",
        }
    }
}

pub(super) fn named_curve(alg: &AlgorithmIdentifierOwned) -> Option<ObjectIdentifier> {
    alg.parameters.as_ref()?.decode_as().ok()
}

/// A key of another curve is a mismatch, not a broken key. Matches aws-lc-rs's names for
/// rejections; `load_refuses_mismatched_missing_and_misordered_files` fails if they change.
fn rejected(e: KeyRejected) -> SignError {
    match e.description_() {
        "WrongAlgorithm" => SignError::Mismatch,
        "TooSmall" | "TooLarge" => {
            SignError::Key("RSA key is not 2048, 3072 or 4096 bits (FIPS 186-5)".into())
        }
        other => SignError::Key(format!("{other}: use a P-256, P-384 or RSA key")),
    }
}

fn passphrase(file: &[u8]) -> Result<&[u8], SignError> {
    let line = super::without_newline(file);
    if line.len() < encrypted::MIN_PASSWORD {
        return Err(SignError::Password(format!(
            "shorter than {} bytes (AWS-LC FIPS)",
            encrypted::MIN_PASSWORD
        )));
    }
    Ok(line)
}

/// The first PEM block whose label is a private key, with its label.
pub(super) fn key_block(text: &str) -> Result<(&str, &str), SignError> {
    let mut rest = text;
    while let Some(block) = pem::next_block(rest) {
        match block.label {
            // RFC 1421 headers: a legacy encrypted key.
            "EC PRIVATE KEY" | "RSA PRIVATE KEY" if block.text.contains("Proc-Type:") => {
                return Err(SignError::LegacyEncrypted);
            }
            ENCRYPTED | "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY" => {
                return Ok((block.label, block.text));
            }
            _ => rest = block.rest,
        }
    }
    Err(SignError::NoKey)
}

/// A FIPS 186-5 modulus size, from a DER `RSAPublicKey`.
pub(super) fn rsa_size(public: &[u8]) -> Result<(), SignError> {
    let bits = rsa_bits(public).unwrap_or(0);
    if RSA_BITS.contains(&bits) {
        Ok(())
    } else {
        Err(SignError::RsaSize(bits))
    }
}

/// Exact modulus bits of a DER `RSAPublicKey` (whole bytes would round 2047 up to 2048).
pub(super) fn rsa_bits(public: &[u8]) -> Option<usize> {
    let mut reader = SliceReader::new(public).ok()?;
    let n = reader
        .sequence(|r| {
            let n = UintRef::decode(r)?;
            UintRef::decode(r)?;
            Ok::<_, der::Error>(n)
        })
        .ok()?;
    let bytes = n.as_bytes();
    let first = bytes.first()?;
    Some(bytes.len() * 8 - usize::try_from(first.leading_zeros()).ok()?)
}
