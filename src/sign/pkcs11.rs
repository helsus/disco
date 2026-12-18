//! A key in a PKCS#11 token: HSM, cloud KMS or smart card, through its vendor's module.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::RawAuthPin;

use super::device::SHA256_DIGEST_INFO;
use super::key::Alg;
use super::reload::PERMITS;
use super::source::Pkcs11Uri;
use super::{SignError, lock};

/// Modules stay loaded and initialized for the process: `C_Initialize` runs once per module,
/// and a reload must not finalize a module the old signer still uses.
static MODULES: Mutex<Vec<(PathBuf, Pkcs11)>> = Mutex::new(Vec::new());
/// Login state is shared by every session of the process on a token.
static LOGIN: Mutex<()> = Mutex::new(());

/// A login already made by another session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Login {
    Reuse,
    /// Logged out and made again, so a wrong new PIN cannot load on the old signer's login.
    Check,
}

pub(super) struct Key {
    client: Pkcs11,
    slot: Slot,
    pin: Option<RawAuthPin>,
    template: Vec<Attribute>,
    /// Idle sessions with the key's handle in each. Keeping one open keeps the login.
    sessions: Mutex<Vec<(Session, ObjectHandle)>>,
    /// The token refused this PIN: no more tries with it, as each counts towards a lockout.
    refused: AtomicBool,
}

impl Key {
    pub(super) fn open(uri: &Pkcs11Uri, alg: Alg) -> Result<Self, SignError> {
        // The PIN first: a missing file is a config error, not a device down.
        let pin = uri.pin.as_deref().map(read_pin).transpose()?;
        let client = module(&uri.module)?;
        let slot = slot(&client, uri)?;
        let mut template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(match alg {
                Alg::P256 | Alg::P384 => KeyType::EC,
                Alg::Rsa => KeyType::RSA,
            }),
        ];
        if let Some(object) = &uri.object {
            template.push(Attribute::Label(object.as_bytes().to_vec()));
        }
        if let Some(id) = &uri.id {
            template.push(Attribute::Id(id.clone()));
        }
        let key = Self {
            client,
            slot,
            pin,
            template,
            sessions: Mutex::new(Vec::new()),
            refused: AtomicBool::new(false),
        };
        let session = key.session(Login::Check)?;
        lock(&key.sessions).push(session);
        Ok(key)
    }

    /// `r || s` for ECDSA, the signature for RSA. Retries once if the session went stale.
    pub(super) fn sign(&self, alg: Alg, digest: &[u8]) -> Result<Vec<u8>, SignError> {
        let (mechanism, data) = match alg {
            Alg::P256 | Alg::P384 => (Mechanism::Ecdsa, Cow::Borrowed(digest)),
            Alg::Rsa => (
                Mechanism::RsaPkcs,
                Cow::Owned([&SHA256_DIGEST_INFO[..], digest].concat()),
            ),
        };
        let pooled = lock(&self.sessions).pop();
        let mut session = match pooled {
            Some(session) => session,
            None => self.session(Login::Reuse)?,
        };
        let signature = match session.0.sign(&mechanism, session.1, &data) {
            Ok(signature) => signature,
            // Only a session the token dropped: after a timeout a remote KMS may have
            // signed, and billed, already.
            Err(e) if !stale(&e) => return Err(failed("C_Sign", &e)),
            Err(_) => {
                drop(session);
                session = self.session(Login::Reuse)?;
                (session.0)
                    .sign(&mechanism, session.1, &data)
                    .map_err(|e| failed("C_Sign", &e))?
            }
        };
        let mut sessions = lock(&self.sessions);
        if sessions.len() < PERMITS {
            sessions.push(session);
        }
        Ok(signature)
    }

    fn session(&self, login: Login) -> Result<(Session, ObjectHandle), SignError> {
        let session = self
            .client
            .open_ro_session(self.slot)
            .map_err(|e| failed("C_OpenSession", &e))?;
        // One login at a time in the process: a check's logout and login are not split by
        // another signer logging in or finding its key, and requests in flight try a wrong
        // PIN once.
        let _login;
        if let Some(pin) = &self.pin {
            _login = lock(&LOGIN);
            if self.refused.load(Ordering::Relaxed) {
                return Err(SignError::Unauthorized(
                    "PKCS#11: C_Login: PIN refused earlier (pin-source)".into(),
                ));
            }
            let logged_in = match session.login_with_raw(UserType::User, pin) {
                // The old signer's sessions log in again with its PIN when they next sign.
                Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) if login == Login::Check => {
                    session.logout().map_err(|e| failed("C_Logout", &e))?;
                    session.login_with_raw(UserType::User, pin)
                }
                Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(()),
                other => other,
            };
            if let Err(e) = logged_in {
                let e = failed("C_Login", &e);
                self.refused.store(e.locks_out(), Ordering::Relaxed);
                return Err(e);
            }
        }
        let found = session
            .find_objects(&self.template)
            .map_err(|e| failed("C_FindObjects", &e))?;
        match found.as_slice() {
            [key] => Ok((session, *key)),
            [] => Err(SignError::Device(
                "PKCS#11: no private key of the certificate's type matches the URI (or the PIN is missing)"
                    .into(),
            )),
            many => Err(SignError::Device(format!(
                "PKCS#11: {} private keys match the URI: add id or object",
                many.len()
            ))),
        }
    }
}

fn module(path: &Path) -> Result<Pkcs11, SignError> {
    let mut modules = lock(&MODULES);
    if let Some((_, client)) = modules.iter().find(|(p, _)| p == path) {
        return Ok(client.clone());
    }
    // A typo, not a device down: `serve` stops, as for a missing PIN file.
    std::fs::metadata(path).map_err(|source| SignError::Read {
        file: super::SignFile::Module,
        source,
    })?;
    // Fixed text: the loader's message names the path, also inside its reasons.
    let client = Pkcs11::new(path).map_err(|_| {
        SignError::Device(format!(
            "PKCS#11: cannot load {}: not a PKCS#11 library for this system, or a dependency is missing",
            super::SignFile::Module
        ))
    })?;
    match client.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => return Err(failed("C_Initialize", &e)),
    }
    modules.push((path.to_owned(), client.clone()));
    Ok(client)
}

fn slot(client: &Pkcs11, uri: &Pkcs11Uri) -> Result<Slot, SignError> {
    let mut found = Vec::new();
    for slot in client
        .get_slots_with_token()
        .map_err(|e| failed("C_GetSlotList", &e))?
    {
        if uri.slot.is_some_and(|id| id != slot.id()) {
            continue;
        }
        let info = client
            .get_token_info(slot)
            .map_err(|e| failed("C_GetTokenInfo", &e))?;
        // Token fields are blank-padded.
        let token = uri
            .token
            .as_deref()
            .is_none_or(|t| t == info.label().trim_end());
        let serial = uri
            .serial
            .as_deref()
            .is_none_or(|s| s == info.serial_number().trim_end());
        if token && serial {
            found.push(slot);
        }
    }
    match found.as_slice() {
        [slot] => Ok(*slot),
        [] => Err(SignError::Device(
            "PKCS#11: no token matches the URI".into(),
        )),
        many => Err(SignError::Device(format!(
            "PKCS#11: {} tokens match the URI: add token, serial or slot-id",
            many.len()
        ))),
    }
}

/// Truncated in place: a shorter copy would leave the original unwiped.
fn read_pin(path: &Path) -> Result<RawAuthPin, SignError> {
    let mut pin = super::read(super::SignFile::Pin, path)?;
    let len = super::without_newline(&pin).len();
    pin.truncate(len);
    if pin.is_empty() {
        return Err(SignError::Device(format!(
            "PKCS#11: {} is empty",
            super::SignFile::Pin
        )));
    }
    Ok(RawAuthPin::new(Box::new(std::mem::take(&mut *pin))))
}

/// The session or its login is gone, so the signature was not made.
fn stale(e: &Error) -> bool {
    matches!(
        e,
        Error::Pkcs11(
            RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::UserNotLoggedIn
                | RvError::KeyHandleInvalid
                | RvError::ObjectHandleInvalid
                | RvError::TokenNotPresent
                | RvError::DeviceRemoved,
            _
        )
    )
}

/// The function and the `CKR_` name; never the PIN or key material.
fn failed(function: &str, e: &Error) -> SignError {
    match e {
        Error::Pkcs11(
            rv @ (RvError::PinIncorrect
            | RvError::PinInvalid
            | RvError::PinLenRange
            | RvError::PinExpired
            | RvError::PinLocked),
            _,
        ) => SignError::Unauthorized(format!("PKCS#11: {function}: {rv:?} (pin-source)")),
        Error::Pkcs11(rv, _) => SignError::Device(format!("PKCS#11: {function}: {rv:?}")),
        other => SignError::Device(format!("PKCS#11: {function}: {other}")),
    }
}

#[cfg(test)]
mod tests {
    //! Against `SoftHSM2`: a token and key are made per test, a chain issued for the key, and
    //! profiles signed through the module. Required when `CI=true`.

    use std::path::{Path, PathBuf};

    use cryptoki::object::AttributeType;
    use cryptoki::types::AuthPin;
    use der::asn1::OctetString;
    use der::oid::db::rfc5912;
    use der::{Decode as _, Encode as _};
    use p256::elliptic_curve::Generate as _;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    use super::*;
    use crate::sign::source::DeviceUri;
    use crate::sign::tests::{
        Pair, chain_for, ec_spki, rsa_spki, spki, verify_openssl, verify_rust,
    };
    use crate::sign::{Files, KeySource, Signer, now};
    use crate::testing::missing;

    const MODULES: [&str; 3] = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    ];
    const SO_PIN: &str = "so-pin-0123456789";
    const PIN: &str = "user-pin-0123456789";

    /// The `SoftHSM2` module with its config written, or `None` to skip.
    fn softhsm() -> Option<PathBuf> {
        let found = MODULES
            .iter()
            .map(PathBuf::from)
            .find(|m| m.exists())
            .or_else(|| {
                std::env::var_os("DISCO_PKCS11_MODULE")
                    .map(PathBuf::from)
                    .filter(|m| m.exists())
            });
        let Some(module) = found else {
            missing("SoftHSM2", "no module found");
            return None;
        };
        let conf = PathBuf::from(std::env::var_os("SOFTHSM2_CONF").unwrap());
        let tokens = conf.with_file_name("softhsm-tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        // Renamed into place: other test processes may be reading it in C_Initialize.
        let tmp = conf.with_extension(format!(
            "{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(
            &tmp,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\n",
                tokens.display()
            ),
        )
        .unwrap();
        std::fs::rename(&tmp, &conf).unwrap();
        Some(module)
    }

    /// Tests in one process share the module, and with it the one free slot.
    static FREE_SLOT: Mutex<()> = Mutex::new(());

    /// A fresh token labelled `label` with the user PIN set; its slot.
    fn token(client: &Pkcs11, label: &str) -> Slot {
        let _one = crate::sign::lock(&FREE_SLOT);
        let free = client
            .get_all_slots()
            .unwrap()
            .into_iter()
            .find(|s| {
                client
                    .get_token_info(*s)
                    .is_ok_and(|t| !t.token_initialized())
            })
            .unwrap();
        client
            .init_token(free, &AuthPin::new(SO_PIN.into()), label)
            .unwrap();
        let slot = client
            .get_slots_with_token()
            .unwrap()
            .into_iter()
            .find(|s| client.get_token_info(*s).unwrap().label().trim_end() == label)
            .unwrap();
        let session = client.open_rw_session(slot).unwrap();
        session
            .login(UserType::So, Some(&AuthPin::new(SO_PIN.into())))
            .unwrap();
        session.init_pin(&AuthPin::new(PIN.into())).unwrap();
        slot
    }

    /// A non-extractable key pair labelled `object`; its public key.
    fn key(client: &Pkcs11, slot: Slot, object: &str, alg: Alg) -> SubjectPublicKeyInfoOwned {
        let session = client.open_rw_session(slot).unwrap();
        session
            .login(UserType::User, Some(&AuthPin::new(PIN.into())))
            .unwrap();
        let label = Attribute::Label(object.as_bytes().to_vec());
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            label.clone(),
        ];
        let (mechanism, mut public) = match alg {
            Alg::P256 => (
                Mechanism::EccKeyPairGen,
                vec![Attribute::EcParams(rfc5912::SECP_256_R_1.to_der().unwrap())],
            ),
            Alg::P384 => (
                Mechanism::EccKeyPairGen,
                vec![Attribute::EcParams(rfc5912::SECP_384_R_1.to_der().unwrap())],
            ),
            Alg::Rsa => (
                Mechanism::RsaPkcsKeyPairGen,
                vec![
                    Attribute::ModulusBits(2048.into()),
                    Attribute::PublicExponent(vec![1, 0, 1]),
                ],
            ),
        };
        public.extend([Attribute::Token(true), Attribute::Verify(true), label]);
        let (public, _) = session
            .generate_key_pair(&mechanism, &public, &private)
            .unwrap();
        let wanted = match alg {
            Alg::P256 | Alg::P384 => vec![AttributeType::EcPoint],
            Alg::Rsa => vec![AttributeType::Modulus, AttributeType::PublicExponent],
        };
        let attributes = session.get_attributes(public, &wanted).unwrap();
        match (alg, attributes.as_slice()) {
            (Alg::P256 | Alg::P384, [Attribute::EcPoint(point)]) => {
                ec_spki(alg, OctetString::from_der(point).unwrap().as_bytes())
            }
            (Alg::Rsa, [Attribute::Modulus(n), Attribute::PublicExponent(e)]) => rsa_spki(n, e),
            _ => panic!("public key attributes: {attributes:?}"),
        }
    }

    fn uri(module: &Path, token: &str, pin: Option<&Path>) -> Pkcs11Uri {
        Pkcs11Uri {
            module: module.to_owned(),
            token: Some(token.into()),
            object: Some("disco".into()),
            pin: pin.map(Path::to_owned),
            ..Pkcs11Uri::default()
        }
    }

    fn files(p: &Pair, uri: Pkcs11Uri) -> Files {
        Files {
            cert: p.cert.clone(),
            key: KeySource::Device(DeviceUri::Pkcs11(uri)),
            password_file: None,
        }
    }

    /// A token label unique to this run: tokens outlive the test, and container pids repeat.
    fn label(name: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("{name}-{:x}", nanos % (1 << 48))
    }

    fn sign_through_the_token(name: &str, alg: Alg) {
        let Some(module) = softhsm() else {
            return;
        };
        let client = super::module(&module).unwrap();
        let label = label(name);
        let slot = token(&client, &label);
        let p = chain_for(name, key(&client, slot, "disco", alg));
        let pin = p.cert.with_file_name("pin");
        std::fs::write(&pin, format!("{PIN}\n")).unwrap();
        let signer = Signer::load(&files(&p, uri(&module, &label, Some(&pin)))).unwrap();
        assert_eq!(
            signer.to_string(),
            format!("CN=autoconfig.example.com ({} in PKCS#11)", alg.name())
        );
        let content = b"<?xml version=\"1.0\"?><plist/>";
        // More than the pool holds: sessions are reused and reopened.
        for _ in 0..6 {
            let der = signer.valid_at(now()).unwrap().sign(content).unwrap();
            verify_rust(&der, content);
            verify_openssl(&p, &der, content);
        }
    }

    #[test]
    fn p256_in_the_token_signs() {
        sign_through_the_token("p11-p256", Alg::P256);
    }

    #[test]
    fn p384_in_the_token_signs() {
        sign_through_the_token("p11-p384", Alg::P384);
    }

    #[test]
    fn rsa_in_the_token_signs() {
        sign_through_the_token("p11-rsa", Alg::Rsa);
    }

    #[test]
    fn wrong_pin_ambiguous_key_and_other_key_are_refused() {
        let Some(module) = softhsm() else {
            return;
        };
        let client = super::module(&module).unwrap();
        let label = label("p11-refused");
        let slot = token(&client, &label);
        let p = chain_for("p11-refused", key(&client, slot, "disco", Alg::P256));
        let pin = p.cert.with_file_name("pin");

        std::fs::write(&pin, "not the pin").unwrap();
        let e = Signer::load(&files(&p, uri(&module, &label, Some(&pin)))).unwrap_err();
        assert!(e.locks_out(), "{e}");
        assert!(e.to_string().contains("PinIncorrect"), "{e}");

        std::fs::write(&pin, PIN).unwrap();
        let e = Signer::load(&files(&p, uri(&module, "no such token", Some(&pin)))).unwrap_err();
        assert!(e.to_string().contains("no token matches"), "{e}");

        let other = p256::ecdsa::SigningKey::generate();
        let q = chain_for("p11-refused-other", spki(other.verifying_key()));
        let e = Signer::load(&files(&q, uri(&module, &label, Some(&pin)))).unwrap_err();
        assert!(matches!(e, SignError::Mismatch), "{e}");

        key(&client, slot, "disco", Alg::P256);
        let e = Signer::load(&files(&p, uri(&module, &label, Some(&pin)))).unwrap_err();
        assert!(e.to_string().contains("2 private keys match"), "{e}");
    }

    #[test]
    fn a_wrong_new_pin_is_refused_while_the_old_key_is_logged_in() {
        let Some(module) = softhsm() else {
            return;
        };
        let client = super::module(&module).unwrap();
        let label = label("p11-relogin");
        let slot = token(&client, &label);
        let p = chain_for("p11-relogin", key(&client, slot, "disco", Alg::P256));
        let pin = p.cert.with_file_name("pin");
        std::fs::write(&pin, PIN).unwrap();
        let old = Signer::load(&files(&p, uri(&module, &label, Some(&pin)))).unwrap();

        let wrong = p.cert.with_file_name("wrong-pin");
        std::fs::write(&wrong, "not the pin").unwrap();
        let e = Signer::load(&files(&p, uri(&module, &label, Some(&wrong)))).unwrap_err();
        assert!(e.locks_out(), "{e}");
        // Logged out by the check, the old signer logs in again with its own PIN.
        old.valid_at(now()).unwrap().sign(b"x").unwrap();
    }

    #[test]
    fn a_pin_refused_on_a_request_is_not_tried_again() {
        let Some(module) = softhsm() else {
            return;
        };
        let client = super::module(&module).unwrap();
        let label = label("p11-stale");
        let slot = token(&client, &label);
        let p = chain_for("p11-stale", key(&client, slot, "disco", Alg::P256));
        let pin = p.cert.with_file_name("pin");
        std::fs::write(&pin, PIN).unwrap();
        let signer = Signer::load(&files(&p, uri(&module, &label, Some(&pin)))).unwrap();

        let admin = client.open_rw_session(slot).unwrap();
        admin
            .set_pin(
                &AuthPin::new(PIN.into()),
                &AuthPin::new("changed-pin-0123".into()),
            )
            .unwrap();
        admin.logout().unwrap();

        let sign = || signer.valid_at(now()).unwrap().sign(b"x").unwrap_err();
        let e = sign();
        assert!(
            e.locks_out() && e.to_string().contains("PinIncorrect"),
            "{e}"
        );
        let e = sign();
        assert!(e.to_string().contains("refused earlier"), "{e}");
    }

    #[tokio::test]
    async fn a_changed_file_reloads_with_the_budget_spent() {
        let Some(module) = softhsm() else {
            return;
        };
        let client = super::module(&module).unwrap();
        let label = label("p11-budget");
        let slot = token(&client, &label);
        let p = chain_for("p11-budget", key(&client, slot, "disco", Alg::P256));
        let pin = p.cert.with_file_name("pin");
        std::fs::write(&pin, PIN).unwrap();
        let files = files(&p, uri(&module, &label, Some(&pin)));
        let signing = std::sync::Arc::new(crate::sign::Signing::new(
            files.clone(),
            Signer::load(&files),
            files.stamp(),
            crate::sign::Limits {
                per_hour: std::num::NonZeroU32::new(1),
                per_day: None,
            },
        ));
        signing.sign(b"x".to_vec()).await.unwrap();
        let old = signing.current().unwrap();
        // A renewal: the same certificate under a new inode.
        let tmp = p.cert.with_file_name("renewed.pem");
        std::fs::copy(&p.cert, &tmp).unwrap();
        std::fs::rename(&tmp, &p.cert).unwrap();
        signing
            .reload_within(crate::sign::reload::RELOAD_TIMEOUT)
            .await;
        assert!(!std::sync::Arc::ptr_eq(&old, &signing.current().unwrap()));
    }
}
