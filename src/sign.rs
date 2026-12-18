//! Apple profile signing: CMS `SignedData` (RFC 5652) with the operator's TLS certificate,
//! and its background reload. AWS-LC does the crypto; the CMS is plain DER.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use der::zeroize::Zeroizing;

mod asn1;
mod budget;
mod chain;
mod cms;
mod device;
mod encrypted;
mod key;
mod pem;
mod pkcs11;
mod reload;
mod signer;
mod source;
mod tpm;

pub(crate) use budget::Limits;
pub(crate) use reload::{REQUEST_WAIT, Refused, Signing, Stamp};
pub(crate) use signer::Signer;
pub(crate) use source::{DeviceUri, KeySource, UriError};

/// A startup load left running past its deadline: reloads wait for it and apply its result.
pub(crate) type Late = std::sync::mpsc::Receiver<Result<Signer, SignError>>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SignError {
    /// No path: a secret pasted where a path belongs would be printed.
    #[error("reading {file}: {source}")]
    Read {
        file: SignFile,
        #[source]
        source: std::io::Error,
    },
    #[error("no PEM certificate")]
    NoCert,
    #[error("{0}")]
    Cert(String),
    #[error(
        "certificate {0} in the file does not issue the one before it: list the leaf first, then its intermediates"
    )]
    Order(usize),
    #[error(
        "certificate {0} in the file has the issuer's name but its key did not sign the one before it: wrong intermediate"
    )]
    NotIssued(usize),
    #[error("certificate {n} in the file is valid from {at}, which is in the future")]
    NotYetValid { n: usize, at: String },
    #[error("certificate {n} in the file expired on {at}")]
    Expired { n: usize, at: String },
    #[error("certificate key is not ECDSA P-256, P-384 or RSA")]
    CertKey,
    #[error("private key is encrypted: set `password_file` to its passphrase file")]
    Encrypted,
    #[error(
        "legacy encrypted PEM (Proc-Type): convert with `openssl pkcs8 -topk8 -v2 aes-256-cbc`"
    )]
    LegacyEncrypted,
    #[error("`password_file` is set but the private key is not encrypted")]
    NotEncrypted,
    #[error("password: {0}")]
    Password(String),
    #[error("no PEM private key (PKCS#8, SEC1 or PKCS#1)")]
    NoKey,
    #[error("private key does not match the certificate")]
    Mismatch,
    #[error("private key rejected: {0}")]
    Key(String),
    #[error("RSA key has {0} bits; 2048, 3072 or 4096 are allowed (FIPS 186-5)")]
    RsaSize(usize),
    #[error("encoding: {0}")]
    Encode(String),
    #[error("signing: {0}")]
    Signature(String),
    #[error("key URI: {0}")]
    Uri(#[from] UriError),
    #[error("{0}")]
    Device(String),
    /// A wrong PIN or authValue, or a PIN the token locked.
    #[error("{0}")]
    Unauthorized(String),
    /// The wait until the budget has room.
    #[error("signature limit reached: the device's test signature waits")]
    Budget(Duration),
    #[error(
        "`password_file` is for a key file: a PKCS#11 PIN goes in pin-source, a TPM authValue in auth-source"
    )]
    PasswordForDevice,
}

#[derive(Clone)]
pub(crate) struct Files {
    pub(crate) cert: PathBuf,
    pub(crate) key: KeySource,
    pub(crate) password_file: Option<PathBuf>,
}

/// Not derived: the paths and URI labels are `[sign]` values.
impl fmt::Debug for Files {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Files").finish_non_exhaustive()
    }
}

impl Files {
    /// Take it before reading the files: a change during the read then shows as a new stamp.
    pub(crate) fn stamp(&self) -> Stamp {
        let mut paths = vec![self.cert.as_path()];
        paths.extend(self.key.file());
        paths.extend(self.password_file.as_deref());
        Stamp::of(&paths)
    }

    /// The files that hold or reach a secret, so `[ui]` cannot publish one of them.
    pub(crate) fn secrets(&self) -> Vec<&Path> {
        let mut paths: Vec<&Path> = self.password_file.as_deref().into_iter().collect();
        paths.extend(self.key.file());
        if let KeySource::Device(DeviceUri::Tpm(uri)) = &self.key {
            paths.push(&uri.device);
        }
        paths
    }
}

/// Which `[sign]` path an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    Cert,
    Key,
    Password,
}

impl SignError {
    pub(crate) fn part(&self) -> Part {
        match self {
            Self::Read {
                file: SignFile::Password,
                ..
            }
            | Self::Password(_)
            | Self::PasswordForDevice => Part::Password,
            Self::Read {
                file:
                    SignFile::Key | SignFile::Pin | SignFile::Auth | SignFile::Module | SignFile::Device,
                ..
            }
            | Self::Encrypted
            | Self::LegacyEncrypted
            | Self::NotEncrypted
            | Self::NoKey
            | Self::Mismatch
            | Self::Key(_)
            | Self::RsaSize(_)
            | Self::Uri(_)
            | Self::Device(_)
            | Self::Unauthorized(_)
            | Self::Budget(_)
            | Self::Signature(_) => Part::Key,
            Self::NoCert
            | Self::Cert(_)
            | Self::Order(_)
            | Self::NotIssued(_)
            | Self::NotYetValid { .. }
            | Self::Expired { .. }
            | Self::CertKey
            | Self::Read {
                file: SignFile::Cert,
                ..
            }
            | Self::Encode(_) => Part::Cert,
        }
    }

    /// Trying again would count towards a lockout.
    pub(crate) fn locks_out(&self) -> bool {
        matches!(self, Self::Unauthorized(_))
    }
}

/// A file `[sign]` names. Messages name which one, never its path: a secret pasted where
/// the path belongs would be printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignFile {
    Cert,
    Key,
    Password,
    Pin,
    Auth,
    Module,
    Device,
}

impl fmt::Display for SignFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cert => "the certificate file (cert)",
            Self::Key => "the key file (key)",
            Self::Password => "the password file (password_file)",
            Self::Pin => "the PIN file (pin-source)",
            Self::Auth => "the TPM auth file (auth-source)",
            Self::Module => "the module (module-path)",
            Self::Device => "the device (device)",
        })
    }
}

/// Far above any chain, key or PIN file.
const MAX_FILE: usize = 1 << 16;

/// Into one allocation: a buffer that grew would leave unwiped copies of a secret.
fn read(file: SignFile, path: &Path) -> Result<Zeroizing<Vec<u8>>, SignError> {
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
    crate::fs::open_regular(path)
        .and_then(|f| crate::fs::read_capped(f, MAX_FILE, &mut body))
        .map_err(|source| SignError::Read { file, source })?;
    Ok(body)
}

/// A secret file up to a final newline, as `echo` and editors leave it.
fn without_newline(file: &[u8]) -> &[u8] {
    file.strip_suffix(b"\n")
        .map_or(file, |l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// Seconds since the Unix epoch; a clock before 1970 counts as 1970.
pub(crate) fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Effective uid 0, read from procfs (no `unsafe` for `geteuid`). Unknown counts as root:
/// the caller is about to read a private key.
pub(crate) fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status").map_or(true, |status| {
        status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            .is_none_or(|euid| euid == "0")
    })
}

fn days(d: Duration) -> u64 {
    d.as_secs() / budget::DAY.as_secs()
}

/// A poisoned lock still guards valid state here: every holder leaves it consistent.
fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod tests {
    //! Throwaway chains generated per test: root and intermediate P-256, leaf under test,
    //! shaped like an ACME leaf (digitalSignature, serverAuth only).

    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::str::FromStr as _;
    use std::sync::Arc;
    use std::time::Duration;

    use ::cms::content_info::ContentInfo;
    use ::cms::signed_data::SignedData;
    use der::asn1::{OctetString, UintRef};
    use der::oid::db::rfc5911;
    use der::pem::LineEnding;
    use der::{Any, Decode as _, Encode as _, EncodePem as _};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::{DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey};
    use rsa::pkcs1::EncodeRsaPrivateKey as _;
    use rsa::signature::hazmat::PrehashVerifier as _;
    use sha2::{Digest as _, Sha256};
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{Builder as _, CertificateBuilder};
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
    use x509_cert::ext::{Extension, ToExtension as _};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{
        AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo,
        SubjectPublicKeyInfoRef,
    };
    use x509_cert::time::{Time, Validity};
    use x509_cert::{Certificate, TbsCertificate};

    use super::asn1::{SEQUENCE, encoded, tlv};
    use super::budget::Spend;
    use super::chain::{LEAF_ONLY, lifetime_warning};
    use super::cms::signing_time;
    use super::key::{Alg, key_block, rsa_bits};
    use super::reload::{Attempt, PERMITS, RELOAD_TIMEOUT, Reload, State};
    use super::*;
    use crate::testing::{Scratch, missing};

    const DAY: u64 = super::budget::DAY.as_secs();
    const DAYS_90: Duration = Duration::from_secs(90 * DAY);

    struct Profile {
        issuer: Name,
        subject: Name,
        ca: bool,
    }

    impl BuilderProfile for Profile {
        fn get_issuer(&self, _: &Name) -> Name {
            self.issuer.clone()
        }

        fn get_subject(&self) -> Name {
            self.subject.clone()
        }

        fn build_extensions(
            &self,
            _: SubjectPublicKeyInfoRef<'_>,
            _: SubjectPublicKeyInfoRef<'_>,
            _: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let s = &self.subject;
            let mut out = vec![
                BasicConstraints {
                    ca: self.ca,
                    path_len_constraint: None,
                }
                .to_extension(s, &[])?,
            ];
            if self.ca {
                out.push(
                    KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign).to_extension(s, &[])?,
                );
            } else {
                out.push(KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(s, &[])?);
                out.push(
                    ExtendedKeyUsage(vec![der::oid::db::rfc5280::ID_KP_SERVER_AUTH])
                        .to_extension(s, &[])?,
                );
            }
            Ok(out)
        }
    }

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn days_from_now(days: i64) -> Time {
        let now = std::time::SystemTime::now();
        let shift = Duration::from_secs(days.unsigned_abs() * DAY);
        let t = if days < 0 { now - shift } else { now + shift };
        Time::try_from(t).unwrap()
    }

    fn valid(from: i64, to: i64) -> Validity {
        Validity::new(days_from_now(from), days_from_now(to))
    }

    fn issue(
        profile: Profile,
        issuer: &p256::ecdsa::SigningKey,
        public: SubjectPublicKeyInfo,
        serial: u32,
        validity: Validity,
    ) -> Certificate {
        CertificateBuilder::new(profile, SerialNumber::from(serial), validity, public)
            .unwrap()
            .build::<_, p256::ecdsa::DerSignature>(issuer)
            .unwrap()
    }

    pub(super) fn spki(key: &impl EncodePublicKey) -> SubjectPublicKeyInfo {
        SubjectPublicKeyInfo::from_der(key.to_public_key_der().unwrap().as_bytes()).unwrap()
    }

    /// An uncompressed point on the curve of `alg`, as an SPKI.
    pub(super) fn ec_spki(alg: Alg, point: &[u8]) -> SubjectPublicKeyInfo {
        match alg {
            Alg::P256 => spki(&p256::PublicKey::from_sec1_bytes(point).unwrap()),
            Alg::P384 => spki(&p384::PublicKey::from_sec1_bytes(point).unwrap()),
            Alg::Rsa => panic!("RSA is not a curve"),
        }
    }

    /// An RSA modulus and exponent, as an SPKI.
    pub(super) fn rsa_spki(n: &[u8], e: &[u8]) -> SubjectPublicKeyInfo {
        let int = |v: &[u8]| encoded(&UintRef::new(v).unwrap()).unwrap();
        let rsa = tlv(SEQUENCE, &[&int(n), &int(e)]).unwrap();
        SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifierOwned {
                oid: der::oid::db::rfc5912::RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(&rsa).unwrap(),
        }
    }

    pub(crate) struct Pair {
        dir: Scratch,
        pub(crate) cert: PathBuf,
        pub(crate) key: PathBuf,
        root: PathBuf,
    }

    impl Pair {
        pub(crate) fn files(&self) -> Files {
            files(&self.cert, &self.key)
        }
    }

    fn files(cert: &Path, key: &Path) -> Files {
        Files {
            cert: cert.to_owned(),
            key: KeySource::File(key.to_owned()),
            password_file: None,
        }
    }

    fn pair_of(name: &str, ca: &Ca, leaf_pem: &str, key_pem: &str) -> Pair {
        let dir = Scratch::new(name);
        Pair {
            cert: dir.file("fullchain.pem", format!("{leaf_pem}{}", pem(&ca.int))),
            key: dir.file("privkey.pem", key_pem),
            root: dir.file("root.pem", pem(&ca.root)),
            dir,
        }
    }

    fn issued(name: &str, public: SubjectPublicKeyInfo, key_pem: &str, validity: Validity) -> Pair {
        let ca = ca();
        pair_of(name, &ca, &pem(&leaf(&ca, public, validity)), key_pem)
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Kind {
        P256Pkcs8,
        P256Sec1,
        P384Pkcs8,
        RsaPkcs1,
        RsaPkcs8,
    }

    pub(crate) fn pair(name: &str, kind: Kind) -> Pair {
        let (public, key_pem) = match kind {
            Kind::P256Pkcs8 => {
                let k = p256::ecdsa::SigningKey::generate();
                (
                    spki(k.verifying_key()),
                    k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                )
            }
            Kind::P256Sec1 => {
                let k = p256::SecretKey::generate();
                (
                    spki(&k.public_key()),
                    k.to_sec1_pem(LineEnding::LF).unwrap().to_string(),
                )
            }
            Kind::P384Pkcs8 => {
                let k = p384::ecdsa::SigningKey::generate();
                (
                    spki(k.verifying_key()),
                    k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                )
            }
            Kind::RsaPkcs1 | Kind::RsaPkcs8 => {
                let k = rsa::PrivateKey::generate();
                let pem = if matches!(kind, Kind::RsaPkcs1) {
                    k.to_pkcs1_pem(LineEnding::LF).unwrap().to_string()
                } else {
                    k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string()
                };
                (spki(&k.to_public_key()), pem)
            }
        };
        issued(name, public, &key_pem, valid(0, 90))
    }

    pub(super) fn verify_rust(der: &[u8], content: &[u8]) {
        let ci = ContentInfo::from_der(der).unwrap();
        assert_eq!(
            ci.to_der().unwrap(),
            der,
            "ContentInfo is not canonical DER"
        );
        assert_eq!(ci.content_type, rfc5911::ID_SIGNED_DATA);
        let sd: SignedData = ci.content.decode_as().unwrap();
        // Decoding sorts every SET OF: an unsorted one would not re-encode to the input.
        assert_eq!(
            sd.to_der().unwrap(),
            ci.content.to_der().unwrap(),
            "SignedData is not canonical DER"
        );
        let econtent: OctetString = sd.encap_content_info.econtent.unwrap().decode_as().unwrap();
        assert_eq!(econtent.as_bytes(), content);
        let certs: Vec<_> = sd.certificates.unwrap().0.into_vec();
        assert_eq!(certs.len(), 2, "leaf and intermediate");
        let leaf = certs
            .iter()
            .find_map(|c| match c {
                ::cms::cert::CertificateChoices::Certificate(c)
                    if c.tbs_certificate().serial_number() == &SerialNumber::from(7u32) =>
                {
                    Some(c.clone())
                }
                _ => None,
            })
            .unwrap();
        let si = sd.signer_infos.0.into_vec().remove(0);
        let attrs = si.signed_attrs.unwrap();
        let digest = attrs
            .iter()
            .find(|a| a.oid == rfc5911::ID_MESSAGE_DIGEST)
            .unwrap()
            .values
            .get(0)
            .unwrap()
            .decode_as::<OctetString>()
            .unwrap();
        assert_eq!(digest.as_bytes(), Sha256::digest(content).as_slice());
        let hash = Sha256::digest(attrs.to_der().unwrap());
        let spki = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        let sig = si.signature.as_bytes();
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            let s = p256::ecdsa::DerSignature::try_from(sig).unwrap();
            k.verify_prehash(&hash, &s).unwrap();
        } else if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            let s = p384::ecdsa::DerSignature::try_from(sig).unwrap();
            k.verify_prehash(&hash, &s).unwrap();
        } else {
            let k = rsa::PublicKey::from_public_key_der(&spki).unwrap();
            let s = rsa::pkcs1v15::Signature::try_from(sig).unwrap();
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(k)
                .verify_prehash(&hash, &s)
                .unwrap();
        }
    }

    /// `openssl cms -verify` against the test root. Required when `CI=true`.
    pub(super) fn verify_openssl(p: &Pair, der: &[u8], content: &[u8]) {
        let signed = p.dir.file("signed.der", der);
        let out = p.dir.path().join("out");
        let run = Command::new("openssl")
            .args(["cms", "-verify", "-inform", "DER", "-purpose", "any", "-in"])
            .arg(&signed)
            .arg("-CAfile")
            .arg(&p.root)
            .arg("-out")
            .arg(&out)
            .output();
        match run {
            Ok(o) => {
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                assert_eq!(std::fs::read(&out).unwrap(), content);
            }
            Err(e) => missing("openssl", e),
        }
    }

    fn sign_and_verify(name: &str, kind: Kind, label: &str) {
        let p = pair(name, kind);
        let signer = Signer::load(&p.files()).unwrap();
        assert_eq!(
            signer.to_string(),
            format!("CN=autoconfig.example.com ({label})")
        );
        assert_eq!(signer.warnings(now()), Vec::<String>::new());
        let content = b"<?xml version=\"1.0\"?><plist/>";
        let der = signer.valid_at(now()).unwrap().sign(content).unwrap();
        verify_rust(&der, content);
        verify_openssl(&p, &der, content);
    }

    #[test]
    fn signs_with_p256_pkcs8() {
        sign_and_verify("p256-pkcs8", Kind::P256Pkcs8, "ECDSA P-256");
    }

    #[test]
    fn signs_with_p256_sec1() {
        sign_and_verify("p256-sec1", Kind::P256Sec1, "ECDSA P-256");
    }

    #[test]
    fn signs_with_p384_pkcs8() {
        sign_and_verify("p384-pkcs8", Kind::P384Pkcs8, "ECDSA P-384");
    }

    #[test]
    fn signs_with_rsa_pkcs1() {
        sign_and_verify("rsa-pkcs1", Kind::RsaPkcs1, "RSA");
    }

    #[test]
    fn signs_with_rsa_pkcs8() {
        sign_and_verify("rsa-pkcs8", Kind::RsaPkcs8, "RSA");
    }

    #[test]
    fn ecdsa_is_randomized_and_both_verify() {
        let p = pair("random", Kind::P256Pkcs8);
        let signer = Signer::load(&p.files()).unwrap();
        let at = now();
        let a = signer.valid_at(at).unwrap().sign(b"x").unwrap();
        let b = signer.valid_at(at).unwrap().sign(b"x").unwrap();
        assert_ne!(a, b, "AWS-LC FIPS ECDSA uses a random nonce");
        verify_rust(&a, b"x");
        verify_rust(&b, b"x");
    }

    #[test]
    fn debug_never_shows_the_key() {
        let p = pair("debug", Kind::P256Pkcs8);
        let signer = Signer::load(&p.files()).unwrap();
        let key = std::fs::read_to_string(&p.key).unwrap();
        let body: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
        let debug = format!("{signer:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains(&body[..16]), "{debug}");
    }

    #[test]
    fn load_refuses_mismatched_missing_and_misordered_files() {
        let a = pair("reject-a", Kind::P256Pkcs8);
        let b = pair("reject-b", Kind::P384Pkcs8);
        let err = |cert: &Path, key: &Path| Signer::load(&files(cert, key)).unwrap_err();

        let e = err(&a.cert, &b.key);
        assert!(matches!(e, SignError::Mismatch), "{e}");
        assert_eq!(e.part(), Part::Key);
        let rsa = pair("reject-rsa", Kind::RsaPkcs8);
        let e = err(&a.cert, &rsa.key);
        assert!(
            matches!(e, SignError::Mismatch),
            "EC certificate, RSA key: {e}"
        );
        let e = err(&rsa.cert, &a.key);
        assert!(
            matches!(e, SignError::Mismatch),
            "RSA certificate, EC key: {e}"
        );

        // Leaf and intermediate are issued a moment apart; either may expire first.
        let expired = |e: &SignError| {
            let e = e.to_string();
            e.starts_with("certificate ") && e.contains(" expired on ")
        };
        let signer = Signer::load(&a.files()).unwrap();
        assert!(signer.valid_at(now()).is_ok());
        let late = now() + DAYS_90 + Duration::from_secs(DAY);
        let e = signer.valid_at(late).err().unwrap();
        assert!(expired(&e), "{e}");
        assert_eq!(e.part(), Part::Cert);
        let e = signer.valid_at(Duration::from_secs(DAY)).err().unwrap();
        assert!(matches!(e, SignError::NotYetValid { n: 1, .. }), "{e}");

        let missing = a.dir.path().join("missing.pem");
        // With a time, dates are checked before the key is read: a device makes no test signature.
        let e = Signer::read(&files(&a.cert, &missing), Some(late), || Ok(()))
            .err()
            .unwrap();
        assert!(expired(&e), "{e}");
        let e = err(&a.cert, &missing);
        assert!(
            matches!(
                e,
                SignError::Read {
                    file: crate::sign::SignFile::Key,
                    ..
                }
            ),
            "{e}"
        );
        assert!(!e.to_string().contains("missing.pem"), "{e}");
        assert_eq!(e.part(), Part::Key);
        let big = a.dir.file("big.pem", vec![b'A'; (1 << 16) + 1]);
        let e = err(&a.cert, &big);
        assert!(e.to_string().contains("larger than 64 KiB"), "{e}");

        // Intermediate first.
        let pem = std::fs::read_to_string(&a.cert).unwrap();
        let mut blocks: Vec<&str> = pem.split_inclusive("-----END CERTIFICATE-----\n").collect();
        blocks.reverse();
        let swapped = a.dir.file("swapped.pem", blocks.concat());
        assert!(matches!(err(&swapped, &a.key), SignError::Order(2)));

        let empty = a.dir.file("empty.pem", "");
        assert!(matches!(err(&empty, &a.key), SignError::NoCert));
        assert!(matches!(err(&a.cert, &empty), SignError::NoKey));

        let encrypted = a.dir.file(
            "enc.pem",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        assert!(matches!(err(&a.cert, &encrypted), SignError::Encrypted));

        // RFC 1421 encryption headers in a PKCS#1 block.
        std::fs::write(
        &encrypted,
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
        assert!(matches!(
            err(&a.cert, &encrypted),
            SignError::LegacyEncrypted
        ));
    }

    #[test]
    fn encrypted_keys_load_with_their_password() {
        let a = pair("encrypted", Kind::P256Pkcs8);
        let pass = a.dir.file("pass", "correct horse battery staple\n");
        let load = |key: &Path, password: &Path| {
            Signer::load(&Files {
                password_file: Some(password.to_owned()),
                ..files(&a.cert, key)
            })
        };
        let topk8 = |args: &[&str]| -> Option<PathBuf> {
            let out = a.dir.path().join("enc.pem");
            let run = Command::new("openssl")
                .args(["pkcs8", "-topk8", "-passout"])
                .arg(format!("file:{}", pass.display()))
                .arg("-in")
                .arg(&a.key)
                .arg("-out")
                .arg(&out)
                .args(args)
                .output();
            match run {
                Ok(o) => {
                    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                    Some(out)
                }
                Err(e) => {
                    missing("openssl", e);
                    None
                }
            }
        };
        let Some(key) = topk8(&["-v2", "aes-256-cbc"]) else {
            return;
        };
        assert_eq!(
            load(&key, &pass).unwrap().to_string(),
            "CN=autoconfig.example.com (ECDSA P-256)"
        );
        let e = Signer::load(&files(&a.cert, &key)).unwrap_err();
        assert!(matches!(e, SignError::Encrypted), "{e}");
        let e = load(&a.key, &pass).unwrap_err();
        assert!(matches!(e, SignError::NotEncrypted), "{e}");

        for args in [
            &["-v2", "aes-128-cbc", "-v2prf", "hmacWithSHA512"][..],
            &[
                "-v2",
                "aes-256-cbc",
                "-v2prf",
                "hmacWithSHA384",
                "-iter",
                "1000",
            ],
        ] {
            let key = topk8(args).unwrap();
            assert!(load(&key, &pass).is_ok(), "{args:?}");
        }

        let other = a.dir.file("other", "not the passphrase at all");
        let e = load(&key, &other).unwrap_err();
        assert_eq!(
            e.to_string(),
            "private key rejected: wrong password, or the encrypted key is damaged"
        );
        std::fs::write(&other, "tiny-pw\n").unwrap();
        let e = load(&key, &other).unwrap_err();
        assert!(matches!(e, SignError::Password(_)), "{e}");
        assert_eq!(e.part(), Part::Password);
        assert!(!e.to_string().contains("tiny-pw"), "{e}");

        // Not FIPS-approved, or below SP 800-132; PKCS#12 PBE is the OpenSSL 1.x default.
        for (args, want) in [
            (&["-scrypt"][..], "only PBES2 with PBKDF2"),
            (&["-v1", "PBE-SHA1-3DES"], "only PBES2 with PBKDF2"),
            (
                &["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA1"],
                "only PBES2 with PBKDF2",
            ),
            (&["-v2", "des3"], "only PBES2 with PBKDF2"),
            (
                &["-v2", "aes-256-cbc", "-iter", "999"],
                "iteration count 999",
            ),
        ] {
            let key = topk8(args).unwrap();
            let e = load(&key, &pass).unwrap_err();
            assert!(e.to_string().contains(want), "{args:?}: {e}");
        }
    }

    /// DER `RSAPublicKey` with a 256-byte modulus starting `first` (plus a sign byte if needed).
    fn rsa_public(first: u8) -> Vec<u8> {
        let mut n = vec![first];
        n.extend([0xff; 255]);
        if first >= 0x80 {
            n.insert(0, 0);
        }
        let mut int = vec![0x02, 0x82];
        int.extend(u16::try_from(n.len()).unwrap().to_be_bytes());
        int.extend(n);
        int.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut der = vec![0x30, 0x82];
        der.extend(u16::try_from(int.len()).unwrap().to_be_bytes());
        der.extend(int);
        der
    }

    #[test]
    fn rsa_bits_are_exact() {
        assert_eq!(rsa_bits(&rsa_public(0x80)), Some(2048));
        assert_eq!(rsa_bits(&rsa_public(0x7f)), Some(2047));
        assert_eq!(rsa_bits(&rsa_public(0x01)), Some(2041));
        assert_eq!(rsa_bits(b"junk"), None);
    }

    #[test]
    fn signing_time_is_generalized_from_2050() {
        let last = signing_time(Duration::from_secs(2_524_607_999)).unwrap();
        assert_eq!(last, b"\x17\x0d491231235959Z");
        let first = signing_time(Duration::from_hours(701_280)).unwrap();
        assert_eq!(first, b"\x18\x0f20500101000000Z");
    }

    #[test]
    fn reload_retries_failures_with_backoff_but_not_lockouts() {
        let p = pair("fsm", Kind::P256Pkcs8);
        let load = || Signer::load(&p.files()).unwrap();
        let stamp = p.files().stamp();
        let other = files(Path::new("/nonexistent"), &p.key).stamp();
        let t = tokio::time::Instant::now();
        let min = |m: u64| t + Duration::from_secs(60 * m);
        let mut state = State::new(Ok(load()), stamp.clone(), Limits::default());

        assert!(!state.wants_load(&stamp, t));
        assert!(state.wants_load(&other, t));

        assert!(state.failed(stamp.clone(), Attempt::Failed("bad".into()), t));
        assert!(!state.wants_load(&stamp, t));
        assert!(state.wants_load(&stamp, min(1)));
        assert!(!state.failed(stamp.clone(), Attempt::Failed("bad".into()), min(1)));
        assert!(!state.wants_load(&stamp, min(2)));
        assert!(state.wants_load(&stamp, min(3)));
        for _ in 0..10 {
            state.failed(stamp.clone(), Attempt::Failed("bad".into()), min(3));
        }
        assert!(!state.wants_load(&stamp, min(62)));
        assert!(state.wants_load(&stamp, min(63)));
        assert!(state.wants_load(&other, min(3)));
        assert!(state.failed(other.clone(), Attempt::Failed("worse".into()), min(3)));
        assert!(state.wants_load(&other, min(4)));

        assert!(state.failed(stamp.clone(), Attempt::Rejected("pin".into()), t));
        assert!(!state.wants_load(&stamp, min(600)));
        assert!(state.wants_load(&other, t));

        assert!(state.unsigned());
        assert!(!state.unsigned());
        assert!(state.lock_out(0));
        assert!(!state.lock_out(0));
        drop(state.loaded(load(), stamp.clone()));
        assert!(!state.wants_load(&stamp, min(600)));
        assert!(state.unsigned());
        assert!(!state.lock_out(0));
        assert!(state.lock_out(1));

        assert!(!state.renewal);
        state.failed(other.clone(), Attempt::Failed("hsm".into()), min(600));
        assert!(state.renewal);
        state.failed(other.clone(), Attempt::Failed("hsm".into()), min(601));
        assert!(state.renewal);
        drop(state.loaded(load(), other));
        assert!(!state.renewal);
    }

    #[test]
    fn key_block_skips_parameters() {
        let text = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n\
                -----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
        let (label, block) = key_block(text).unwrap();
        assert_eq!(label, "EC PRIVATE KEY");
        assert!(block.starts_with("-----BEGIN EC PRIVATE KEY-----"));
        assert!(block.ends_with("-----END EC PRIVATE KEY-----"));
        assert!(key_block("-----BEGIN CERTIFICATE-----\n").is_err());
    }

    #[test]
    fn lifetime_warning_after_two_thirds() {
        let day = |d: u64| Duration::from_secs(d * DAY);
        assert_eq!(lifetime_warning(day(0), day(90), day(59)), None);
        let w = lifetime_warning(day(0), day(90), day(61)).unwrap();
        assert!(w.contains("29 days left"), "{w}");
    }

    #[test]
    fn leaf_only_chain_warns() {
        let p = pair("leaf-only", Kind::P256Pkcs8);
        let pem = std::fs::read_to_string(&p.cert).unwrap();
        let leaf = pem
            .split_inclusive("-----END CERTIFICATE-----\n")
            .next()
            .unwrap();
        std::fs::write(&p.cert, leaf).unwrap();
        let signer = Signer::load(&p.files()).unwrap();
        assert_eq!(signer.warnings(now()), [LEAF_ONLY]);
    }

    #[tokio::test]
    async fn reload_swaps_only_a_good_pair() {
        let a = pair("reload-a", Kind::P256Pkcs8);
        let b = pair("reload-b", Kind::P384Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-256"));

        // Half-written: new key, old certificate.
        let tmp = a.dir.path().join("tmp.pem");
        std::fs::copy(&b.key, &tmp).unwrap();
        std::fs::rename(&tmp, &a.key).unwrap();
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-256"));

        std::fs::copy(&b.cert, &tmp).unwrap();
        std::fs::rename(&tmp, &a.cert).unwrap();
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-384"));
    }

    #[tokio::test]
    async fn a_shared_profile_lasts_until_another_pair_loads() {
        let a = pair("shared-a", Kind::P256Pkcs8);
        let b = pair("shared-b", Kind::P384Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        let signed = signing.sign_shared("p", b"x".to_vec()).await.unwrap();
        assert_eq!(signing.shared("p"), Some(Arc::clone(&signed)));
        assert_eq!(signing.shared("q"), None);
        let tmp = a.dir.path().join("tmp.pem");
        for (from, to) in [(&b.key, &a.key), (&b.cert, &a.cert)] {
            std::fs::copy(from, &tmp).unwrap();
            std::fs::rename(&tmp, to).unwrap();
        }
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-384"));
        assert_eq!(signing.shared("p"), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_first_downloads_spend_one_signature() {
        let a = pair("shared-burst", Kind::P256Pkcs8);
        let one = Limits {
            per_hour: NonZeroU32::new(1),
            per_day: None,
        };
        let signing = Arc::new(Signing::new(
            a.files(),
            Signer::load(&a.files()),
            a.files().stamp(),
            one,
        ));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let s = Arc::clone(&signing);
                tokio::spawn(async move { s.sign_shared("p", b"x".to_vec()).await })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap(), signing.shared("p").unwrap());
        }
    }

    #[tokio::test]
    async fn a_dropped_download_keeps_its_signature() {
        let a = pair("shared-drop", Kind::P256Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        let download = signing.sign_shared("p", b"x".to_vec());
        assert!(
            tokio::time::timeout(Duration::ZERO, download)
                .await
                .is_err()
        );
        for _ in 0..500 {
            if signing.shared("p").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(signing.shared("p").is_some());
        assert_eq!(lock(&signing.fault).signed, 1);
    }

    #[tokio::test]
    async fn a_profile_signed_by_a_replaced_pair_leaves_the_cache_alone() {
        let a = pair("shared-stale", Kind::P256Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        signing.sign_shared("q", b"x".to_vec()).await.unwrap();
        signing.keep("p", u64::MAX, &Arc::from(&b"stale"[..]));
        assert!(signing.shared("q").is_some());
        assert_eq!(signing.shared("p"), None);
    }

    #[tokio::test]
    async fn failed_reload_is_retried_without_a_file_change() {
        use std::os::unix::fs::PermissionsExt as _;
        if running_as_root() {
            eprintln!("skipping: root reads any file");
            return;
        }
        let a = pair("retry-a", Kind::P256Pkcs8);
        let b = pair("retry-b", Kind::P384Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        let mode =
            |m| std::fs::set_permissions(&a.key, std::fs::Permissions::from_mode(m)).unwrap();
        std::fs::copy(&b.key, &a.key).unwrap();
        std::fs::copy(&b.cert, &a.cert).unwrap();
        mode(0o000);
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-256"));
        // Only ctime moves.
        mode(0o600);
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-384"));
    }

    #[tokio::test(start_paused = true)]
    async fn busy_when_permits_are_taken() {
        let a = pair("busy", Kind::P256Pkcs8);
        let signing = signing_of(&a, Signer::load(&a.files()));
        let held = Arc::clone(&signing.permits)
            .acquire_many_owned(u32::try_from(PERMITS).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            signing.sign(b"x".to_vec()).await,
            Err(Refused::Busy)
        ));
        drop(held);
        assert!(signing.sign(b"x".to_vec()).await.is_ok());
    }

    #[tokio::test]
    async fn a_change_during_the_first_load_is_reloaded() {
        let a = pair("first-load-a", Kind::P256Pkcs8);
        let b = pair("first-load-b", Kind::P384Pkcs8);
        let stamp = a.files().stamp();
        let signer = Signer::load(&a.files()).unwrap();
        // Rotated between config load and the server start.
        std::fs::copy(&b.cert, &a.cert).unwrap();
        std::fs::copy(&b.key, &a.key).unwrap();
        let signing = Arc::new(Signing::new(
            a.files(),
            Ok(signer),
            stamp,
            Limits::default(),
        ));
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().unwrap().to_string().contains("P-384"));
    }

    #[tokio::test]
    async fn a_hung_reload_is_not_started_twice() {
        let a = pair("hung-reload", Kind::P256Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        lock(&signing.fault).reload_delay = Duration::from_millis(500);
        let short = Duration::from_millis(100);
        let first = signing.reload_within(short).await;
        let second = signing.reload_within(short).await;
        assert_eq!((first, second), (Reload::TimedOut, Reload::Skipped));
        lock(&signing.fault).reload_delay = Duration::ZERO;
        let after = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match signing.reload_within(Duration::from_secs(10)).await {
                    Reload::Skipped => tokio::time::sleep(Duration::from_millis(10)).await,
                    done => break done,
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(after, Reload::Done);
    }

    struct Ca {
        root: Certificate,
        root_key: p256::ecdsa::SigningKey,
        int: Certificate,
        int_key: p256::ecdsa::SigningKey,
    }

    const ROOT: &str = "CN=disco test root";
    const INTERMEDIATE: &str = "CN=disco test intermediate";

    fn ca_profile(issuer: &str, subject: &str) -> Profile {
        Profile {
            issuer: name(issuer),
            subject: name(subject),
            ca: true,
        }
    }

    fn ca() -> Ca {
        let root_key = p256::ecdsa::SigningKey::generate();
        let root = issue(
            ca_profile(ROOT, ROOT),
            &root_key,
            spki(root_key.verifying_key()),
            1,
            valid(0, 90),
        );
        let int_key = p256::ecdsa::SigningKey::generate();
        let int = issue(
            ca_profile(ROOT, INTERMEDIATE),
            &root_key,
            spki(int_key.verifying_key()),
            2,
            valid(0, 90),
        );
        Ca {
            root,
            root_key,
            int,
            int_key,
        }
    }

    fn leaf(ca: &Ca, public: SubjectPublicKeyInfo, validity: Validity) -> Certificate {
        issue(
            Profile {
                issuer: name(INTERMEDIATE),
                subject: name("CN=autoconfig.example.com"),
                ca: false,
            },
            &ca.int_key,
            public,
            7,
            validity,
        )
    }

    fn pem(c: &Certificate) -> String {
        c.to_pem(LineEnding::LF).unwrap()
    }

    #[test]
    fn a_same_name_intermediate_with_another_key_did_not_issue() {
        let issuer = ca();
        let key = p256::ecdsa::SigningKey::generate();
        let p = pair_of(
            "same-name",
            &issuer,
            &pem(&leaf(&issuer, spki(key.verifying_key()), valid(0, 90))),
            &key.to_pkcs8_pem(LineEnding::LF).unwrap(),
        );
        assert!(Signer::load(&p.files()).is_ok());
        let leaf_pem = std::fs::read_to_string(&p.cert).unwrap();
        let leaf_pem = leaf_pem
            .split_inclusive("-----END CERTIFICATE-----\n")
            .next()
            .unwrap();

        // Same name, another EC key.
        let other = ca();
        std::fs::write(&p.cert, format!("{leaf_pem}{}", pem(&other.int))).unwrap();
        let e = Signer::load(&p.files()).unwrap_err();
        assert!(matches!(e, SignError::NotIssued(2)), "{e}");

        // Same name, an RSA key: an ECDSA signature cannot be its.
        let rsa = rsa::PrivateKey::generate();
        let rsa_int = issue(
            ca_profile(ROOT, INTERMEDIATE),
            &issuer.root_key,
            spki(&rsa.to_public_key()),
            3,
            valid(0, 90),
        );
        std::fs::write(&p.cert, format!("{leaf_pem}{}", pem(&rsa_int))).unwrap();
        let e = Signer::load(&p.files()).unwrap_err();
        assert!(matches!(e, SignError::NotIssued(2)), "{e}");
    }

    /// A leaf the CA signed with an explicit `critical FALSE`, a DEFAULT value DER omits:
    /// valid, but re-encoding it changes its bytes.
    fn quirky_leaf(issuer: &Ca, key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        use super::asn1::{SEQUENCE, children, tlv};
        use p256::ecdsa::signature::Signer as _;
        let good = leaf(issuer, spki(key.verifying_key()), valid(0, 90));
        let tbs_der = good.tbs_certificate().to_der().unwrap();
        let fields = children(&tbs_der).unwrap();
        // The extensions are the last TBS field.
        let (exts, rest) = fields.split_last().unwrap();
        assert_eq!(exts[0], 0xa3);
        let quirky: Vec<Vec<u8>> = good
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .map(|e| {
                let critical: &[u8] = if e.critical {
                    &[1, 1, 0xff]
                } else {
                    &[1, 1, 0]
                };
                tlv(
                    SEQUENCE,
                    &[
                        &e.extn_id.to_der().unwrap(),
                        critical,
                        &e.extn_value.to_der().unwrap(),
                    ],
                )
                .unwrap()
            })
            .collect();
        let refs: Vec<&[u8]> = quirky.iter().map(Vec::as_slice).collect();
        let exts = tlv(0xa3, &[&tlv(SEQUENCE, &refs).unwrap()]).unwrap();
        let mut parts: Vec<&[u8]> = rest.to_vec();
        parts.push(&exts);
        let tbs = tlv(SEQUENCE, &parts).unwrap();
        let sig: p256::ecdsa::DerSignature = issuer.int_key.sign(&tbs);
        let bits = [&[0u8][..], sig.as_bytes()].concat();
        tlv(
            SEQUENCE,
            &[
                &tbs,
                &good.signature_algorithm().to_der().unwrap(),
                &tlv(0x03, &[&bits]).unwrap(),
            ],
        )
        .unwrap()
    }

    #[test]
    fn certificates_are_embedded_as_issued() {
        let issuer = ca();
        let key = p256::ecdsa::SigningKey::generate();
        let cert = quirky_leaf(&issuer, &key);
        let parsed = Certificate::from_der(&cert).unwrap();
        assert_ne!(
            parsed.to_der().unwrap(),
            cert,
            "re-encoding must differ for this test"
        );
        let leaf_pem = der::pem::encode_string("CERTIFICATE", LineEnding::LF, &cert).unwrap();
        let key_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let p = pair_of("as-issued", &issuer, &leaf_pem, &key_pem);
        let signer = Signer::load(&p.files()).unwrap();
        let content = b"<plist/>";
        let der = signer.valid_at(now()).unwrap().sign(content).unwrap();
        assert!(
            der.windows(cert.len()).any(|w| w == cert.as_slice()),
            "the CMS carries the leaf as issued"
        );
        verify_openssl(&p, &der, content);
    }

    /// Real chains (leaf first, as servers send them) covering RSA SHA-256/384 and ECDSA
    /// P-256/P-384 with SHA-256/384 issuers; and a root with `GeneralizedTime` before 2050.
    #[test]
    fn public_chains_load() {
        for (name, pem, certs) in [
            (
                "letsencrypt.org",
                include_str!("sign/testdata/letsencrypt.org.pem"),
                4,
            ),
            (
                "www.digicert.com",
                include_str!("sign/testdata/www.digicert.com.pem"),
                5,
            ),
            (
                "www.google.com",
                include_str!("sign/testdata/www.google.com.pem"),
                3,
            ),
            (
                "github.com",
                include_str!("sign/testdata/github.com.pem"),
                3,
            ),
            (
                "Certum Trusted Network CA 2",
                include_str!("sign/testdata/certum-trusted-network-ca-2.pem"),
                1,
            ),
        ] {
            let chain =
                chain::Chain::parse(pem.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            let ders: Vec<&[u8]> = chain.ders().collect();
            assert_eq!(ders.len(), certs, "{name}");
            // As issued: the PEM's own bytes, not a re-encoding.
            let mut rest = pem;
            for der in ders {
                let block = super::pem::next_block(rest).unwrap();
                assert_eq!(
                    der::pem::decode_vec(block.text.as_bytes()).unwrap().1,
                    der,
                    "{name}"
                );
                rest = block.rest;
            }
            assert!(chain.issuer_serial().is_ok(), "{name}");
        }
    }

    #[test]
    fn certificate_files_tolerate_crlf_padding_and_prose_but_not_keys() {
        let issuer = ca();
        let key = p256::ecdsa::SigningKey::generate();
        let leaf_pem = pem(&leaf(&issuer, spki(key.verifying_key()), valid(0, 90)));
        let int_pem = pem(&issuer.int);
        let key_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let parse = |text: &str| chain::Chain::parse(text.as_bytes()).map(|c| c.ders().count());

        let crlf = format!("{leaf_pem}{int_pem}").replace('\n', "\r\n");
        assert_eq!(parse(&crlf).unwrap(), 2);
        let padded: String = leaf_pem.lines().flat_map(|l| [l, "  \n"]).collect();
        assert_eq!(parse(&format!("{padded}{int_pem}")).unwrap(), 2);
        let prose = format!(
            "# from the CA, see -----BEGIN CERTIFICATE----- below\nsubject=x\n{leaf_pem}\n\n{int_pem}"
        );
        assert_eq!(parse(&prose).unwrap(), 2);

        for text in [
            format!("{leaf_pem}{key_pem}"),
            format!("{key_pem}{leaf_pem}"),
        ] {
            let e = parse(&text).unwrap_err().to_string();
            assert!(
                e.contains("is a private key: keep the key in its own file"),
                "{e}"
            );
        }
        // A BEGIN line that lost its dashes: the error must not quote the key as a label.
        let broken = key_pem.replacen("KEY-----\n", "KEY\n", 1);
        let body = key_pem.lines().nth(1).unwrap();
        let e = parse(&format!("{broken}{leaf_pem}"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a CERTIFICATE") && !e.contains(body), "{e}");
        // One line, dashes lost: the label runs to the END line.
        for flat in [
            "-----BEGIN PRIVATE KEY MIIEvQSECRET-----END PRIVATE KEY-----\n",
            "-----BEGIN hunter2SECRET-----\n",
        ] {
            let e = parse(flat).unwrap_err().to_string();
            assert!(!e.contains("SECRET"), "{e}");
        }
        let cut = &int_pem[..int_pem.len() - 30];
        let e = parse(&format!("{leaf_pem}{cut}")).unwrap_err().to_string();
        assert!(e.starts_with("certificate 2 in the file: PEM:"), "{e}");
        assert!(matches!(parse(""), Err(SignError::NoCert)));
        assert!(matches!(parse("just text\n"), Err(SignError::NoCert)));
    }

    #[test]
    fn padded_and_crlf_key_files_load() {
        let p = pair("key-padded", Kind::P256Pkcs8);
        let text = std::fs::read_to_string(&p.key).unwrap();
        let padded: String = text.lines().flat_map(|l| [l, " \t\n"]).collect();
        std::fs::write(&p.key, padded).unwrap();
        assert!(Signer::load(&p.files()).is_ok());
        std::fs::write(&p.key, text.replace('\n', "\r\n")).unwrap();
        assert!(Signer::load(&p.files()).is_ok());
    }

    /// A chain for a device-held key; the key file is empty.
    pub(super) fn chain_for(name: &str, public: SubjectPublicKeyInfo) -> Pair {
        issued(name, public, "", valid(0, 90))
    }

    fn signing_of(p: &Pair, signer: Result<Signer, SignError>) -> Signing {
        Signing::new(p.files(), signer, p.files().stamp(), Limits::default())
    }

    #[test]
    fn a_device_that_does_not_open_costs_no_signature() {
        let p = pair("no-pin", Kind::P256Pkcs8);
        let uri =
            "pkcs11:object=k?module-path=/nonexistent/m.so&pin-source=file:///nonexistent/pin";
        let files = Files {
            cert: p.cert,
            key: KeySource::parse(uri).unwrap(),
            password_file: None,
        };
        // No module, no PIN file: both fail before the test signature is counted.
        assert!(Signer::read(&files, Some(now()), || panic!("counted a signature")).is_err());
    }

    fn p256_pair(name: &str, validity: Validity) -> Pair {
        let key = p256::ecdsa::SigningKey::generate();
        let key_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        issued(name, spki(key.verifying_key()), &key_pem, validity)
    }

    pub(crate) fn expired_pair(dir: &str) -> Pair {
        p256_pair(dir, valid(-30, -1))
    }

    #[tokio::test]
    async fn an_expired_pair_loads_on_retry_when_none_serves() {
        let p = expired_pair("expired-retry");
        // The retry loads the expired pair as startup would: unsigned, not 503.
        let down = Err(SignError::Device("down".into()));
        let signing = Arc::new(signing_of(&p, down));
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(matches!(
            signing.sign(b"x".to_vec()).await,
            Err(Refused::NotValid)
        ));
    }

    #[tokio::test]
    async fn a_late_startup_load_is_applied_when_it_ends() {
        let a = pair("late-load", Kind::P256Pkcs8);
        let down = || Err(SignError::Device("did not answer".into()));
        let adopted = |rx| {
            let signing = Arc::new(signing_of(&a, down()));
            signing.adopt(rx);
            signing
        };
        // Ends when a reload is no longer skipped for it.
        let settled = async |signing: &Arc<Signing>| {
            for _ in 0..500 {
                if signing.reload_within(RELOAD_TIMEOUT).await != Reload::Skipped {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the late load never ended");
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let signing = adopted(rx);
        assert_eq!(signing.reload_within(RELOAD_TIMEOUT).await, Reload::Skipped);
        assert!(signing.current().is_none());
        tx.send(Signer::load(&a.files())).unwrap();
        settled(&signing).await;
        assert!(signing.current().is_some());

        // A refused PIN, answered late, is not tried again until a file changes.
        let (tx, rx) = std::sync::mpsc::channel();
        let signing = adopted(rx);
        tx.send(Err(SignError::Unauthorized("CKR_PIN_INCORRECT".into())))
            .unwrap();
        settled(&signing).await;
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().is_none());
    }

    #[test]
    fn the_lifetime_reminder_counts_from_the_leaf_not_a_newer_intermediate() {
        // The intermediate is issued now; the leaf 20 of its 24 days ago.
        let p = p256_pair("lifetime-leaf", valid(-20, 4));
        let signer = Signer::load(&p.files()).unwrap();
        let warnings = signer.warnings(now());
        assert!(
            warnings.iter().any(|w| w.contains("two thirds")),
            "{warnings:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_device_is_tried_once_per_pause() {
        let a = pair("shared-down", Kind::P256Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        lock(&signing.fault).fail = true;
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let s = Arc::clone(&signing);
                tokio::spawn(async move { s.sign_shared(&format!("p{i}"), vec![1]).await })
            })
            .collect();
        let mut down = 0;
        for t in tasks {
            match t.await.unwrap() {
                Err(Refused::Down(wait)) => {
                    assert!(wait > 0 && wait <= 60, "{wait}");
                    down += 1;
                }
                other => assert!(matches!(other, Err(Refused::Failed(_))), "{other:?}"),
            }
        }
        assert_eq!(lock(&signing.fault).signed, 1);
        assert_eq!(down, 7);
        // Paused even with the device back, until the pause ends or another pair loads.
        lock(&signing.fault).fail = false;
        assert!(matches!(
            signing.sign_shared("q", vec![1]).await,
            Err(Refused::Down(_))
        ));
    }

    #[test]
    fn only_the_device_pauses_signing() {
        assert!(Refused::TimedOut.is_device_down());
        assert!(Refused::Failed(SignError::Device("x".into())).is_device_down());
        let bug = Refused::Failed(SignError::Encode("x".into()));
        assert!(!bug.is_device_down());
    }

    #[test]
    fn an_unsupported_key_type_names_the_supported_ones() {
        // RFC 8410's Ed25519 example key.
        let ed25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";
        let public = spki(p256::ecdsa::SigningKey::generate().verifying_key());
        let p = issued("ed25519", public, ed25519, valid(0, 90));
        let e = Signer::load(&p.files()).err().unwrap().to_string();
        assert!(e.contains("use a P-256, P-384 or RSA key"), "{e}");
    }

    #[tokio::test]
    async fn a_locked_out_key_still_sends_what_it_signed() {
        let a = pair("shared-locked", Kind::P256Pkcs8);
        let signing = Arc::new(signing_of(&a, Signer::load(&a.files())));
        signing.sign_shared("p", vec![1]).await.unwrap();
        let generation = signing.state().generation;
        assert!(signing.state().lock_out(generation));
        assert!(signing.shared("p").is_some());
        assert!(matches!(
            signing.sign_shared("q", vec![1]).await,
            Err(Refused::Locked)
        ));
        // A refused PIN locks out until a file changes: not a 60 s pause.
        let refused = Refused::Failed(SignError::Unauthorized("CKR_PIN_INCORRECT".into()));
        assert!(!refused.is_device_down());
    }

    #[test]
    fn an_expired_pair_is_logged_once_at_start() {
        let p = expired_pair("expired-announce");
        let signing = signing_of(&p, Signer::load(&p.files()));
        signing.announce();
        assert!(
            !signing.state().unsigned(),
            "logged again by the first request"
        );
    }

    fn logged(f: impl FnOnce()) -> String {
        let logs = crate::testing::Logs::capture();
        f();
        logs.text()
    }

    #[test]
    fn signing_off_at_start_is_info_after_the_config_report_warned() {
        let p = expired_pair("expired-info");
        let signing = signing_of(&p, Signer::load(&p.files()));
        let log = logged(|| signing.announce());
        assert!(
            log.contains(" INFO ") && log.contains("profile signing off"),
            "{log}"
        );
        assert!(!log.contains("WARN"), "{log}");
        let down = signing_of(&p, Err(SignError::Device("down".into())));
        let log = logged(|| down.announce());
        assert!(log.contains(" INFO ") && !log.contains("WARN"), "{log}");
    }

    #[test]
    fn an_expired_pair_is_logged_once_by_requests() {
        let p = expired_pair("expired-shared");
        let signing = signing_of(&p, Signer::load(&p.files()));
        assert_eq!(signing.shared("p"), None);
        assert!(!signing.state().unsigned(), "logged again");
    }

    #[test]
    fn a_signature_after_a_failure_pause_resumes_once() {
        let p = pair("resumed", Kind::P256Pkcs8);
        let mut state = State::new(
            Signer::load(&p.files()),
            p.files().stamp(),
            Limits::default(),
        );
        assert!(!state.resumed(0), "nothing paused");
        assert!(state.down(0));
        assert!(state.resumed(0));
        assert!(!state.resumed(0));
        // The old signer's success does not end the loaded one's pause.
        assert!(state.down(0));
        assert!(!state.resumed(1));
        assert!(state.resumed(0));
    }

    #[test]
    fn a_new_pair_does_not_refill_the_budget() {
        let p = pair("refill", Kind::P256Pkcs8);
        let limits = Limits {
            per_hour: NonZeroU32::new(1),
            per_day: None,
        };
        let mut state = State::new(Signer::load(&p.files()), p.files().stamp(), limits);
        let now = tokio::time::Instant::now();
        assert!(state.budget.take(now, Spend::Request).is_ok());
        drop(state.loaded(Signer::load(&p.files()).unwrap(), p.files().stamp()));
        assert!(
            state.budget.take(now, Spend::Request).is_err(),
            "a reload refilled the budget"
        );
    }

    #[test]
    fn a_stamp_does_not_show_a_length() {
        let s = crate::testing::Scratch::new("stamp");
        let pin = s.file("pin", "86429753");
        let shown = format!("{:?}", super::Stamp::of(&[pin.as_path()]));
        assert!(!shown.contains('8'), "{shown}");
    }

    #[test]
    fn an_expiry_after_a_not_yet_valid_start_is_logged() {
        let p = p256_pair("valid-later", valid(1, 30));
        let mut state = State::new(
            Signer::load(&p.files()),
            p.files().stamp(),
            Limits::default(),
        );
        let day = Duration::from_secs(DAY);
        let now = super::now();
        let logs = |r: Result<_, (Refused, Option<SignError>)>| r.err().map(|(_, e)| e.is_some());
        assert_eq!(logs(state.ready(now)), Some(true), "not yet valid");
        assert!(state.ready(now + 2 * day).is_ok());
        assert_eq!(logs(state.ready(now + 40 * day)), Some(true), "expired");
        assert_eq!(
            logs(state.ready(now + 41 * day)),
            Some(false),
            "logged once"
        );
    }

    #[test]
    fn a_pair_turning_valid_logs_signing_on_once() {
        let p = p256_pair("valid-soon", valid(1, 30));
        let mut state = State::new(
            Signer::load(&p.files()),
            p.files().stamp(),
            Limits::default(),
        );
        let later = super::now() + Duration::from_secs(2 * DAY);
        assert!(state.ready(super::now()).is_err());
        let on = logged(|| assert!(state.ready(later).is_ok()));
        assert!(on.contains("profile signing on"), "{on}");
        let again = logged(|| assert!(state.ready(later).is_ok()));
        assert!(again.is_empty(), "{again}");
    }
}
