//! A key that never leaves its device (PKCS#11 token or TPM): AWS-LC hashes, the device
//! signs the digest, and AWS-LC verifies the signature against the certificate before use.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
    VerificationAlgorithm,
};
use der::asn1::UintRef;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use super::asn1::{SEQUENCE, encoded, error, tlv};
use super::key::{Alg, rsa_size};
use super::source::DeviceUri;
use super::{SignError, pkcs11, tpm};
use crate::hash::sha256;

/// DER `DigestInfo` for SHA-256 without the digest (RFC 8017 9.2, note 1).
pub(super) const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

enum Backend {
    Pkcs11(pkcs11::Key),
    Tpm(tpm::Key),
}

pub(super) struct Device {
    backend: Backend,
    alg: Alg,
    public: Vec<u8>,
    label: String,
}

impl Device {
    /// Proves the key matches `spki` with a test signature, whatever attributes the device
    /// exposes. `before_sign` runs just before it, after all that can fail without one.
    pub(super) fn open(
        source: &DeviceUri,
        spki: &SubjectPublicKeyInfoOwned,
        before_sign: impl FnOnce() -> Result<(), SignError>,
    ) -> Result<Self, SignError> {
        let alg = Alg::of(spki)?;
        let public = spki.subject_public_key.raw_bytes().to_vec();
        if alg == Alg::Rsa {
            rsa_size(&public)?;
        }
        let backend = match source {
            DeviceUri::Pkcs11(uri) => Backend::Pkcs11(pkcs11::Key::open(uri, alg)?),
            DeviceUri::Tpm(uri) => Backend::Tpm(tpm::Key::open(uri, alg)?),
        };
        let device = Self {
            backend,
            alg,
            public,
            label: format!("{} in {source}", alg.name()),
        };
        before_sign()?;
        device.sign(b"disco: does this key match the certificate?")?;
        Ok(device)
    }

    pub(super) fn alg(&self) -> Alg {
        self.alg
    }

    pub(super) fn label(&self) -> &str {
        &self.label
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let hash = sha256(&[message]);
        let digest = hash.as_ref();
        let raw = match &self.backend {
            Backend::Pkcs11(key) => key.sign(self.alg, digest)?,
            Backend::Tpm(key) => key.sign(self.alg, digest)?,
        };
        let signature = match self.alg {
            Alg::P256 | Alg::P384 => ecdsa_der(&raw)?,
            Alg::Rsa => raw,
        };
        // A wrong, faulty or swapped key must not put out a bad signature.
        UnparsedPublicKey::new(self.verifier(), &self.public)
            .verify(message, &signature)
            .map_err(|_| SignError::Mismatch)?;
        Ok(signature)
    }

    fn verifier(&self) -> &'static dyn VerificationAlgorithm {
        match self.alg {
            Alg::P256 => &ECDSA_P256_SHA256_ASN1,
            Alg::P384 => &ECDSA_P384_SHA256_ASN1,
            Alg::Rsa => &RSA_PKCS1_2048_8192_SHA256,
        }
    }
}

/// `r || s`, each the curve's size, as a DER `ECDSA-Sig-Value`.
fn ecdsa_der(raw: &[u8]) -> Result<Vec<u8>, SignError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(SignError::Signature(format!(
            "ECDSA signature of {} bytes",
            raw.len()
        )));
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    // `UintRef::new` strips leading zeros.
    let int = |v: &[u8]| UintRef::new(v).map_err(error).and_then(|i| encoded(&i));
    tlv(SEQUENCE, &[&int(r)?, &int(s)?])
}
