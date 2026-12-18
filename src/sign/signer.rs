//! A loaded key and chain, and the time-checked handle that is the only way to sign.

use std::fmt;
use std::time::Duration;

use super::chain::Chain;
use super::device::Device;
use super::key::Key;
use super::source::KeySource;
use super::{Files, SignError, SignFile, cms, read};

/// A matching key and chain, not yet checked against the clock: an expired pair still
/// loads, so `serve` can run unsigned. `Debug` and `Display` never show the key.
pub(crate) struct Signer {
    key: Key,
    chain: Chain,
    /// DER `certificates [0]` of the CMS.
    certificates: Vec<u8>,
    issuer_serial: Vec<u8>,
    subject: String,
}

/// A signer valid at `now`; signatures carry `now` as their signing time.
pub(crate) struct Valid<'a> {
    signer: &'a Signer,
    now: Duration,
}

impl Signer {
    #[cfg(test)]
    pub(crate) fn load(files: &Files) -> Result<Self, SignError> {
        Self::read(files, None, || Ok(()))
    }

    /// With `now`, refuses a chain not valid then. All checks run before a device's test
    /// signature, which may be billed; `before_sign` runs just before it.
    pub(crate) fn read(
        files: &Files,
        now: Option<Duration>,
        before_sign: impl FnOnce() -> Result<(), SignError>,
    ) -> Result<Self, SignError> {
        // Zeroized too: a key pasted into the certificate file is refused, not kept.
        let chain = Chain::parse(&read(SignFile::Cert, &files.cert)?)?;
        if let Some(now) = now {
            chain.check(now)?;
        }
        let certificates = cms::certificate_set(&chain)?;
        let issuer_serial = chain.issuer_serial()?;
        let leaf = chain.leaf().tbs_certificate();
        let spki = leaf.subject_public_key_info();
        let key = match &files.key {
            KeySource::File(path) => {
                let password = files
                    .password_file
                    .as_deref()
                    .map(|p| read(SignFile::Password, p))
                    .transpose()?;
                Key::load(&read(SignFile::Key, path)?, password, spki)?
            }
            KeySource::Device(uri) => {
                if files.password_file.is_some() {
                    return Err(SignError::PasswordForDevice);
                }
                Key::Device(Device::open(uri, spki, before_sign)?)
            }
        };
        Ok(Self {
            key,
            certificates,
            issuer_serial,
            subject: leaf.subject().to_string(),
            chain,
        })
    }

    pub(crate) fn valid_at(&self, now: Duration) -> Result<Valid<'_>, SignError> {
        self.chain.check(now)?;
        Ok(Valid { signer: self, now })
    }

    /// Whole days until the certificate expires; 0 once it has.
    pub(crate) fn days_left(&self, now: Duration) -> u64 {
        super::days(self.chain.not_after().saturating_sub(now))
    }

    /// The key is in a PKCS#11 token or TPM, which makes the signature.
    pub(crate) fn on_device(&self) -> bool {
        matches!(self.key, Key::Device(_))
    }

    pub(crate) fn warnings(&self, now: Duration) -> Vec<String> {
        self.chain.warnings(now)
    }
}

impl Valid<'_> {
    /// `ContentInfo` with `content` encapsulated and signed.
    pub(crate) fn sign(&self, content: &[u8]) -> Result<Vec<u8>, SignError> {
        let Signer {
            key,
            certificates,
            issuer_serial,
            ..
        } = self.signer;
        cms::signed_data(key, certificates, issuer_serial, content, self.now)
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("subject", &self.subject)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.subject, self.key.kind())
    }
}
