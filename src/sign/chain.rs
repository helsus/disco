//! The certificate chain: leaf first, issuer order, and the window all of it is valid in.

use std::iter;
use std::time::Duration;

use aws_lc_rs::signature::{self as sig, UnparsedPublicKey, VerificationAlgorithm};
use der::Decode as _;
use der::oid::ObjectIdentifier;
use der::oid::db::rfc5912;
use x509_cert::Certificate;
use x509_cert::time::Time;

use super::key::named_curve;
use super::{SignError, asn1, days, pem};

pub(super) const LEAF_ONLY: &str = "the certificate file holds only the leaf: devices show \"Not Verified\" without the intermediate";

/// A non-empty chain in issuer order.
pub(super) struct Chain {
    leaf: Cert,
    intermediates: Vec<Cert>,
    window: Window,
}

/// A certificate and the exact bytes its issuer signed: re-encoding can change them
/// (a `GeneralizedTime` before 2050, an explicit DEFAULT), so the CMS carries these.
struct Cert {
    der: Vec<u8>,
    parsed: Certificate,
}

impl Cert {
    /// `TBSCertificate` as signed.
    fn tbs(&self) -> Option<&[u8]> {
        asn1::children(&self.der)?.first().copied()
    }
}

/// Latest `notBefore` and earliest `notAfter` over the whole chain.
struct Window {
    not_before: Bound,
    not_after: Bound,
}

/// One end of the window: the time, its text, and which certificate sets it, from 1.
struct Bound {
    at: Duration,
    text: String,
    n: usize,
}

impl Bound {
    fn new(n: usize, time: Time) -> Self {
        Self {
            at: time.to_unix_duration(),
            text: time.to_string(),
            n,
        }
    }
}

impl Chain {
    pub(super) fn parse(pem: &[u8]) -> Result<Self, SignError> {
        let mut certificates = certificates(pem)?.into_iter();
        let leaf = certificates.next().ok_or(SignError::NoCert)?;
        let intermediates: Vec<Cert> = certificates.collect();
        let pairs = iter::once(&leaf).chain(&intermediates).zip(&intermediates);
        for (i, (child, issuer)) in pairs.enumerate() {
            let (c, s) = (
                child.parsed.tbs_certificate(),
                issuer.parsed.tbs_certificate(),
            );
            if c.issuer() != s.subject() {
                return Err(SignError::Order(i + 2));
            }
            if !issued_by(child, issuer) {
                return Err(SignError::NotIssued(i + 2));
            }
        }
        let window = Window::of(&leaf.parsed, intermediates.iter().map(|c| &c.parsed));
        Ok(Self {
            leaf,
            intermediates,
            window,
        })
    }

    pub(super) fn leaf(&self) -> &Certificate {
        &self.leaf.parsed
    }

    /// Every certificate as issued, leaf first.
    pub(super) fn ders(&self) -> impl Iterator<Item = &[u8]> {
        iter::once(&self.leaf)
            .chain(&self.intermediates)
            .map(|c| c.der.as_slice())
    }

    pub(super) fn not_after(&self) -> Duration {
        self.window.not_after.at
    }

    /// Why the chain is not valid at `now`, if it is not.
    pub(super) fn check(&self, now: Duration) -> Result<(), SignError> {
        let Window {
            not_before,
            not_after,
        } = &self.window;
        if now < not_before.at {
            return Err(SignError::NotYetValid {
                n: not_before.n,
                at: not_before.text.clone(),
            });
        }
        if now > not_after.at {
            return Err(SignError::Expired {
                n: not_after.n,
                at: not_after.text.clone(),
            });
        }
        Ok(())
    }

    pub(super) fn warnings(&self, now: Duration) -> Vec<String> {
        let leaf = self.leaf.parsed.tbs_certificate();
        let self_signed = leaf.issuer() == leaf.subject();
        let leaf_only = (self.intermediates.is_empty() && !self_signed).then(|| LEAF_ONLY.into());
        lifetime_warning(
            leaf.validity().not_before.to_unix_duration(),
            self.window.not_after.at,
            now,
        )
        .into_iter()
        .chain(leaf_only)
        .collect()
    }

    /// DER `IssuerAndSerialNumber` of the leaf from its own bytes: how the `SignerInfo`
    /// names it, matching the embedded certificate exactly.
    pub(super) fn issuer_serial(&self) -> Result<Vec<u8>, SignError> {
        let broken =
            || SignError::Cert("certificate 1 in the file: unreadable TBSCertificate".into());
        let fields = self
            .leaf
            .tbs()
            .and_then(asn1::children)
            .ok_or_else(broken)?;
        // version [0] is optional; then serialNumber, signature, issuer.
        let skip = usize::from(
            fields
                .first()
                .is_some_and(|f| f.first() == Some(&asn1::CONTEXT_0)),
        );
        match fields.get(skip..skip + 3) {
            Some([serial, _, issuer]) => asn1::tlv(asn1::SEQUENCE, &[issuer, serial]),
            _ => Err(broken()),
        }
    }
}

/// Every certificate in `pem`, in file order. Text around the blocks is ignored.
fn certificates(pem: &[u8]) -> Result<Vec<Cert>, SignError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| SignError::Cert("the certificate file is not PEM text".into()))?;
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(block) = pem::next_block(rest) {
        let n = out.len() + 1;
        // Fixed text, not the label: a key flattened onto one line is all label.
        if block.label.contains("PRIVATE KEY") {
            return Err(SignError::Cert(format!(
                "certificate file block {n} is a private key: keep the key in its own file"
            )));
        }
        if block.label != "CERTIFICATE" {
            return Err(SignError::Cert(format!(
                "certificate file block {n} is not a CERTIFICATE"
            )));
        }
        let (_, der) = der::pem::decode_vec(pem::tidy(block.text).as_bytes())
            .map_err(|e| SignError::Cert(format!("certificate {n} in the file: PEM: {e}")))?;
        let parsed = Certificate::from_der(&der)
            .map_err(|e| SignError::Cert(format!("certificate {n} in the file: {e}")))?;
        out.push(Cert { der, parsed });
        rest = block.rest;
    }
    Ok(out)
}

/// Whether the issuer's key signed `child`, over the bytes as issued. Signature algorithms
/// aws-lc does not verify (SHA-1, RSA-PSS, other curves) leave the name check to decide.
fn issued_by(child: &Cert, issuer: &Cert) -> bool {
    let key = issuer.parsed.tbs_certificate().subject_public_key_info();
    let signature = &child.parsed.signature_algorithm().oid;
    let alg: &'static dyn VerificationAlgorithm = if let Some(rsa) = rsa(signature) {
        if key.algorithm.oid != rfc5912::RSA_ENCRYPTION {
            return false;
        }
        rsa
    } else if let Some(hash) = ecdsa_hash(signature) {
        if key.algorithm.oid != rfc5912::ID_EC_PUBLIC_KEY {
            return false;
        }
        match named_curve(&key.algorithm).and_then(|c| ecdsa(c, hash)) {
            Some(alg) => alg,
            None => return true,
        }
    } else {
        return true;
    };
    let (Some(tbs), Some(bits)) = (child.tbs(), child.parsed.signature().as_bytes()) else {
        return false;
    };
    UnparsedPublicKey::new(alg, key.subject_public_key.raw_bytes())
        .verify(tbs, bits)
        .is_ok()
}

fn rsa(signature: &ObjectIdentifier) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match *signature {
        rfc5912::SHA_256_WITH_RSA_ENCRYPTION => &sig::RSA_PKCS1_2048_8192_SHA256,
        rfc5912::SHA_384_WITH_RSA_ENCRYPTION => &sig::RSA_PKCS1_2048_8192_SHA384,
        rfc5912::SHA_512_WITH_RSA_ENCRYPTION => &sig::RSA_PKCS1_2048_8192_SHA512,
        _ => return None,
    })
}

/// SHA-2 size of an ECDSA signature algorithm.
fn ecdsa_hash(signature: &ObjectIdentifier) -> Option<u16> {
    match *signature {
        rfc5912::ECDSA_WITH_SHA_256 => Some(256),
        rfc5912::ECDSA_WITH_SHA_384 => Some(384),
        rfc5912::ECDSA_WITH_SHA_512 => Some(512),
        _ => None,
    }
}

fn ecdsa(curve: ObjectIdentifier, hash: u16) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match (curve, hash) {
        (rfc5912::SECP_256_R_1, 256) => &sig::ECDSA_P256_SHA256_ASN1,
        (rfc5912::SECP_256_R_1, 384) => &sig::ECDSA_P256_SHA384_ASN1,
        (rfc5912::SECP_256_R_1, 512) => &sig::ECDSA_P256_SHA512_ASN1,
        (rfc5912::SECP_384_R_1, 256) => &sig::ECDSA_P384_SHA256_ASN1,
        (rfc5912::SECP_384_R_1, 384) => &sig::ECDSA_P384_SHA384_ASN1,
        (rfc5912::SECP_384_R_1, 512) => &sig::ECDSA_P384_SHA512_ASN1,
        (rfc5912::SECP_521_R_1, 256) => &sig::ECDSA_P521_SHA256_ASN1,
        (rfc5912::SECP_521_R_1, 384) => &sig::ECDSA_P521_SHA384_ASN1,
        (rfc5912::SECP_521_R_1, 512) => &sig::ECDSA_P521_SHA512_ASN1,
        _ => return None,
    })
}

impl Window {
    /// Ties go to the leaf, the first.
    fn of<'a>(leaf: &Certificate, intermediates: impl Iterator<Item = &'a Certificate>) -> Self {
        let validity = leaf.tbs_certificate().validity();
        let mut window = Self {
            not_before: Bound::new(1, validity.not_before),
            not_after: Bound::new(1, validity.not_after),
        };
        for (i, c) in intermediates.enumerate() {
            let validity = c.tbs_certificate().validity();
            if validity.not_before.to_unix_duration() > window.not_before.at {
                window.not_before = Bound::new(i + 2, validity.not_before);
            }
            if validity.not_after.to_unix_duration() < window.not_after.at {
                window.not_after = Bound::new(i + 2, validity.not_after);
            }
        }
        window
    }
}

/// Past two thirds of the certificate's lifetime: time to renew.
pub(super) fn lifetime_warning(
    not_before: Duration,
    not_after: Duration,
    now: Duration,
) -> Option<String> {
    let life = not_after.saturating_sub(not_before);
    let used = now.saturating_sub(not_before);
    // Expired is an error of its own, not a renewal reminder.
    let late = used.as_secs().saturating_mul(3) > life.as_secs().saturating_mul(2);
    (late && now <= not_after).then(|| {
        format!(
            "signing certificate is past two thirds of its lifetime ({} days left): renew it",
            days(not_after.saturating_sub(now))
        )
    })
}
