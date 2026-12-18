//! TPM 2.0 key via `/dev/tpmrm0` or a swtpm socket; commands per TPM 2.0 Part 3. Each
//! signature uses a fresh HMAC session: the authValue never crosses the bus.

use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::hmac;
use der::zeroize::Zeroizing;

use super::key::Alg;
use super::source::TpmUri;
use super::{SignError, lock};
use crate::hash::sha256;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const ST_HASHCHECK: u16 = 0x8024;
const CC_SIGN: u32 = 0x15D;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_READ_PUBLIC: u32 = 0x173;
const CC_START_AUTH_SESSION: u32 = 0x176;
const RH_NULL: u32 = 0x4000_0007;
const ALG_RSA: u16 = 0x0001;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
const ALG_RSASSA: u16 = 0x0014;
const ALG_ECDSA: u16 = 0x0018;
const ALG_ECC: u16 = 0x0023;
const ECC_NIST_P256: u16 = 0x0003;
const ECC_NIST_P384: u16 = 0x0004;
const SE_HMAC: u8 = 0x00;
/// `TPMA_OBJECT` bits.
const FIXED_TPM: u32 = 1 << 1;
const USER_WITH_AUTH: u32 = 1 << 6;
const RESTRICTED: u32 = 1 << 16;
const SIGN: u32 = 1 << 18;
const HEADER: usize = 10;
/// Larger than any response to these commands (RSA 4096 public area: about 600 bytes).
const MAX_RESPONSE: usize = 4096;
/// For a socket, with room for RSA key creation in the tests; the kernel driver has its own.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);
/// `TPM_RC_YIELDED`, `TPM_RC_TESTING`, `TPM_RC_RETRY`: not run, send it again.
const RESEND: [u32; 3] = [0x908, 0x90A, 0x922];
const SENDS: usize = 4;
const RESEND_PAUSE: Duration = Duration::from_millis(50);

pub(super) struct Key {
    device: PathBuf,
    handle: u32,
    /// `TPM2B_NAME` of the key, bound into every command HMAC.
    name: Vec<u8>,
    /// The authValue without trailing zeros, as the TPM keys its HMAC (Part 1, 19.6.5).
    auth: Zeroizing<Vec<u8>>,
    /// Held across each signature, and set once the TPM refuses the authValue: one wrong
    /// try for the dictionary-attack counter, not one per request in flight.
    refused: Mutex<bool>,
}

impl Key {
    pub(super) fn open(uri: &TpmUri, alg: Alg) -> Result<Self, SignError> {
        let mut auth = match &uri.auth {
            Some(path) => super::read(super::SignFile::Auth, path)?,
            None => Zeroizing::new(Vec::new()),
        };
        while auth.last() == Some(&0) {
            auth.pop();
        }
        // Most likely a file caught mid-write: a key with no authValue has no auth-source.
        if uri.auth.is_some() && auth.is_empty() {
            return Err(SignError::Device(format!(
                "TPM: {} is empty",
                super::SignFile::Auth
            )));
        }
        let mut tpm = Tpm::open(&uri.device)?;
        let response = tpm.call(
            "ReadPublic",
            &command(CC_READ_PUBLIC, &uri.handle.to_be_bytes(), &[], &[]),
        )?;
        let mut r = Reader(body(&response)?);
        let public = r.sized()?;
        let name = r.sized()?.to_vec();
        check_public(public, alg)?;
        Ok(Self {
            device: uri.device.clone(),
            handle: uri.handle,
            name,
            auth,
            refused: Mutex::new(false),
        })
    }

    /// `r || s` for ECDSA, the signature for RSA.
    pub(super) fn sign(&self, alg: Alg, digest: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut refused = lock(&self.refused);
        if *refused {
            return Err(SignError::Unauthorized(
                "TPM: wrong authValue (auth-source), refused earlier".into(),
            ));
        }
        let signed = self.sign_once(alg, digest);
        *refused = signed.as_ref().is_err_and(SignError::locks_out);
        signed
    }

    fn sign_once(&self, alg: Alg, digest: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut tpm = Tpm::open(&self.device)?;
        let (session, nonce_tpm) = tpm.start_session()?;
        let signed = self.sign_in(&mut tpm, session, &nonce_tpm, alg, digest);
        if signed.is_err() {
            // A failed command leaves the session loaded; a resource manager would flush it
            // on close, a bare socket would not.
            let _ = tpm.call(
                "FlushContext",
                &command(CC_FLUSH_CONTEXT, &[], &[], &session.to_be_bytes()),
            );
        }
        signed
    }

    fn sign_in(
        &self,
        tpm: &mut Tpm,
        session: u32,
        nonce_tpm: &[u8],
        alg: Alg,
        digest: &[u8],
    ) -> Result<Vec<u8>, SignError> {
        let scheme = match alg {
            Alg::P256 | Alg::P384 => ALG_ECDSA,
            Alg::Rsa => ALG_RSASSA,
        };
        let mut params = sized(digest);
        params.extend(scheme.to_be_bytes());
        params.extend(ALG_SHA256.to_be_bytes());
        // A null ticket: the digest was not made by the TPM, so the key must be unrestricted.
        params.extend(ST_HASHCHECK.to_be_bytes());
        params.extend(RH_NULL.to_be_bytes());
        params.extend(sized(&[]));
        let nonce_caller = nonce()?;
        // continueSession clear: the TPM ends the session with this command.
        let our_attributes = 0u8;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.auth);
        let cp_hash = sha256(&[&CC_SIGN.to_be_bytes(), &self.name, &params]);
        let ours = [
            cp_hash.as_ref(),
            &nonce_caller,
            nonce_tpm,
            &[our_attributes],
        ]
        .concat();
        let hmac = hmac::sign(&key, &ours);
        let mut auth = session.to_be_bytes().to_vec();
        auth.extend(sized(&nonce_caller));
        auth.push(our_attributes);
        auth.extend(sized(hmac.as_ref()));
        let response = tpm.call(
            "Sign",
            &command(CC_SIGN, &self.handle.to_be_bytes(), &auth, &params),
        )?;
        let (out, auth) = body_with_sessions(&response)?;
        let mut a = Reader(auth);
        let nonce_new = a.sized()?;
        let their_attributes = a.u8()?;
        let their = a.sized()?;
        let rp_hash = sha256(&[&0u32.to_be_bytes(), &CC_SIGN.to_be_bytes(), out]);
        let data = [
            rp_hash.as_ref(),
            nonce_new,
            &nonce_caller,
            &[their_attributes],
        ]
        .concat();
        hmac::verify(&key, &data, their)
            .map_err(|_| tpm_error("Sign: the response HMAC does not verify"))?;
        signature(out, alg)
    }
}

/// A signing key of the certificate's type that the TPM keeps to itself.
fn check_public(public: &[u8], alg: Alg) -> Result<(), SignError> {
    let mut r = Reader(public);
    let kind = r.u16()?;
    let _name_alg = r.u16()?;
    let attributes = r.u32()?;
    r.sized()?;
    // TPMT_SYM_DEF_OBJECT: a signing key has none, but skip one if present.
    if r.u16()? != ALG_NULL {
        r.u32()?;
    }
    let scheme = r.u16()?;
    if scheme != ALG_NULL {
        let hash = r.u16()?;
        let want = if kind == ALG_ECC {
            ALG_ECDSA
        } else {
            ALG_RSASSA
        };
        if scheme != want || hash != ALG_SHA256 {
            return Err(tpm_error(format_args!(
                "the key is fixed to scheme 0x{scheme:04x} with hash 0x{hash:04x}; disco signs ECDSA or RSASSA with SHA-256"
            )));
        }
    }
    let matching = match (kind, alg) {
        (ALG_ECC, Alg::P256) => r.u16()? == ECC_NIST_P256,
        (ALG_ECC, Alg::P384) => r.u16()? == ECC_NIST_P384,
        (ALG_RSA, Alg::Rsa) => true,
        _ => false,
    };
    if !matching {
        return Err(SignError::Mismatch);
    }
    if attributes & SIGN == 0 {
        return Err(tpm_error("not a signing key (sign attribute clear)"));
    }
    if attributes & RESTRICTED != 0 {
        return Err(tpm_error(
            "a restricted key signs only TPM-made digests: create it without restricted",
        ));
    }
    if attributes & FIXED_TPM == 0 {
        return Err(tpm_error(
            "the key can be duplicated out of the TPM (fixedTPM clear): create it with fixedtpm",
        ));
    }
    if attributes & USER_WITH_AUTH == 0 {
        return Err(tpm_error(
            "the key needs a policy session (userWithAuth clear), which disco does not support",
        ));
    }
    Ok(())
}

/// `TPMT_SIGNATURE` as `r || s` padded to the curve, or the RSA signature.
fn signature(out: &[u8], alg: Alg) -> Result<Vec<u8>, SignError> {
    let mut r = Reader(out);
    let kind = r.u16()?;
    let _hash = r.u16()?;
    let size = match (kind, alg) {
        (ALG_RSASSA, Alg::Rsa) => return Ok(r.sized()?.to_vec()),
        (ALG_ECDSA, Alg::P256) => 32,
        (ALG_ECDSA, Alg::P384) => 48,
        _ => {
            return Err(tpm_error(format_args!(
                "Sign: unexpected signature 0x{kind:04x}"
            )));
        }
    };
    let mut raw = Vec::with_capacity(2 * size);
    for value in [r.sized()?, r.sized()?] {
        let pad = size
            .checked_sub(value.len())
            .ok_or_else(|| tpm_error("Sign: ECDSA value longer than the curve"))?;
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(value);
    }
    Ok(raw)
}

enum Tpm {
    Device(std::fs::File),
    Socket(UnixStream),
}

impl Tpm {
    fn open(path: &Path) -> Result<Self, SignError> {
        let failed =
            |e: std::io::Error| tpm_error(format_args!("{}: {e}", super::SignFile::Device));
        let socket = std::fs::metadata(path)
            .map_err(failed)?
            .file_type()
            .is_socket();
        Ok(if socket {
            let s = UnixStream::connect(path).map_err(failed)?;
            s.set_read_timeout(Some(SOCKET_TIMEOUT)).map_err(failed)?;
            s.set_write_timeout(Some(SOCKET_TIMEOUT)).map_err(failed)?;
            Self::Socket(s)
        } else {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(failed)?;
            // Checked on the open file, before any write: a command written into a
            // regular file (a PIN file named by mistake) would overwrite it.
            if !file
                .metadata()
                .map_err(failed)?
                .file_type()
                .is_char_device()
            {
                return Err(tpm_error(format_args!(
                    "{} is not a character device or socket",
                    super::SignFile::Device
                )));
            }
            Self::Device(file)
        })
    }

    /// Resends on the warnings that ask for it: after an unclean shutdown the first use of
    /// a dictionary-attack protected key gets `TPM_RC_RETRY`.
    fn call(&mut self, what: &str, command: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut sends = 1;
        loop {
            let response = self.exchange(what, command)?;
            let rc = response.get(6..).and_then(|r| Reader(r).u32().ok());
            if sends == SENDS || !rc.is_some_and(|rc| RESEND.contains(&rc)) {
                return check(what, response);
            }
            sends += 1;
            std::thread::sleep(RESEND_PAUSE);
        }
    }

    fn exchange(&mut self, what: &str, command: &[u8]) -> Result<Vec<u8>, SignError> {
        let io = |e: std::io::Error| match e.kind() {
            // A socket read past `SOCKET_TIMEOUT`, which the OS reports as EAGAIN.
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => tpm_error(
                format_args!("{what}: no answer within {} s", SOCKET_TIMEOUT.as_secs()),
            ),
            _ => tpm_error(format_args!("{what}: {e}")),
        };
        let response = match self {
            // One write per command and one read per response: the driver takes no
            // partial commands.
            Self::Device(f) => {
                f.write_all(command).map_err(io)?;
                let mut buf = vec![0; MAX_RESPONSE];
                let n = f.read(&mut buf).map_err(io)?;
                buf.truncate(n);
                buf
            }
            Self::Socket(s) => {
                s.write_all(command).map_err(io)?;
                let mut head = [0; HEADER];
                s.read_exact(&mut head).map_err(io)?;
                let size = Reader(&head[2..]).u32().map(usize::try_from)?.unwrap_or(0);
                if !(HEADER..=MAX_RESPONSE).contains(&size) {
                    return Err(tpm_error(format_args!("{what}: response of {size} bytes")));
                }
                let mut buf = vec![0; size];
                let (start, rest) = buf.split_at_mut(HEADER);
                start.copy_from_slice(&head);
                s.read_exact(rest).map_err(io)?;
                buf
            }
        };
        Ok(response)
    }

    /// An unbound, unsalted HMAC session with SHA-256; its handle and the TPM's nonce.
    fn start_session(&mut self) -> Result<(u32, Vec<u8>), SignError> {
        let mut handles = RH_NULL.to_be_bytes().to_vec();
        handles.extend(RH_NULL.to_be_bytes());
        let mut params = sized(&nonce()?);
        params.extend(sized(&[]));
        params.push(SE_HMAC);
        params.extend(ALG_NULL.to_be_bytes());
        params.extend(ALG_SHA256.to_be_bytes());
        let response = self.call(
            "StartAuthSession",
            &command(CC_START_AUTH_SESSION, &handles, &[], &params),
        )?;
        let mut r = Reader(body(&response)?);
        let handle = r.u32()?;
        Ok((handle, r.sized()?.to_vec()))
    }
}

fn check(what: &str, response: Vec<u8>) -> Result<Vec<u8>, SignError> {
    let mut r = Reader(&response);
    let _tag = r.u16()?;
    let size = r.u32()?;
    let rc = r.u32()?;
    if usize::try_from(size).ok() != Some(response.len()) {
        return Err(tpm_error(format_args!("{what}: response size mismatch")));
    }
    if rc != 0 {
        let text = match explain(rc) {
            Some(hint) => format!("TPM: {what}: {hint} (TPM_RC 0x{rc:03x})"),
            None => format!("TPM: {what}: TPM_RC 0x{rc:03x}"),
        };
        return Err(if refused(rc) {
            SignError::Unauthorized(text)
        } else {
            SignError::Device(text)
        });
    }
    Ok(response)
}

/// Format-one codes carry the handle, session or parameter number in bits 8 to 11.
fn base(rc: u32) -> u32 {
    if rc & 0x80 != 0 { rc & 0xBF } else { rc }
}

/// A wrong authValue. Not the lockout (0x921): it ends by itself, and tries during it
/// count for nothing.
fn refused(rc: u32) -> bool {
    matches!(base(rc), 0x8E | 0x9D | 0xA2)
}

/// The response codes an operator can act on.
fn explain(rc: u32) -> Option<&'static str> {
    match base(rc) {
        0x921 => Some("locked out after failed authorizations (dictionary-attack protection)"),
        _ if refused(rc) => Some("wrong authValue (auth-source)"),
        0x8B => Some("no key at this handle"),
        0x92 => Some("the key is not allowed to sign with this scheme"),
        _ => None,
    }
}

/// A command frame: header, handles, authorization area if `auth` is not empty, parameters.
fn command(cc: u32, handles: &[u8], auth: &[u8], params: &[u8]) -> Vec<u8> {
    let (tag, auth_area) = if auth.is_empty() {
        (ST_NO_SESSIONS, 0)
    } else {
        (ST_SESSIONS, 4 + auth.len())
    };
    let size = HEADER + handles.len() + auth_area + params.len();
    let mut out = Vec::with_capacity(size);
    out.extend(tag.to_be_bytes());
    out.extend(u32::try_from(size).unwrap_or(u32::MAX).to_be_bytes());
    out.extend(cc.to_be_bytes());
    out.extend(handles);
    if !auth.is_empty() {
        out.extend(u32::try_from(auth.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend(auth);
    }
    out.extend(params);
    out
}

/// What follows the header of a response without sessions: handles, then parameters.
fn body(response: &[u8]) -> Result<&[u8], SignError> {
    response.get(HEADER..).ok_or_else(short)
}

/// The parameters and the authorization area of a response with sessions and no handles.
fn body_with_sessions(response: &[u8]) -> Result<(&[u8], &[u8]), SignError> {
    let mut r = Reader(body(response)?);
    let size = usize::try_from(r.u32()?).map_err(|_| short())?;
    let params = r.take(size)?;
    Ok((params, r.0))
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    out.extend(bytes);
    out
}

fn nonce() -> Result<[u8; 32], SignError> {
    let mut n = [0; 32];
    aws_lc_rs::rand::fill(&mut n).map_err(|_| tpm_error("no random nonce"))?;
    Ok(n)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SignError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or_else(short)?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], SignError> {
        self.take(N)?.try_into().map_err(|_| short())
    }

    fn u8(&mut self) -> Result<u8, SignError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, SignError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, SignError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// A TPM2B: u16 size, then the bytes.
    fn sized(&mut self) -> Result<&'a [u8], SignError> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

fn short() -> SignError {
    tpm_error("short response")
}

fn tpm_error(message: impl std::fmt::Display) -> SignError {
    SignError::Device(format!("TPM: {message}"))
}

#[cfg(test)]
mod tests {
    //! Against swtpm on a Unix socket: a key is created in a fresh TPM, a chain issued for it,
    //! and profiles signed through the HMAC session. Required when `CI=true`.

    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use p256::elliptic_curve::Generate as _;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    use super::*;
    use crate::sign::reload::{RELOAD_TIMEOUT, Refused, Signing};
    use crate::sign::source::{DeviceUri, TpmUri};
    use crate::sign::tests::{
        Pair, chain_for, ec_spki, rsa_spki, spki, verify_openssl, verify_rust,
    };
    use crate::sign::{Files, KeySource, Limits, Signer, now};
    use crate::testing::{Scratch, missing};

    const CC_CREATE_PRIMARY: u32 = 0x131;
    const CC_EVICT_CONTROL: u32 = 0x120;
    const RH_OWNER: u32 = 0x4000_0001;
    const RS_PW: u32 = 0x4000_0009;
    const FIXED_PARENT: u32 = 1 << 4;
    const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    const HANDLE: u32 = 0x8100_0001;

    /// A swtpm process with its own state, killed on drop.
    struct Swtpm {
        child: Child,
        dir: Scratch,
        socket: PathBuf,
    }

    impl Swtpm {
        fn start(name: &str) -> Option<Self> {
            let dir = Scratch::new(&format!("tpm-{name}"));
            let socket = dir.path().join("sock");
            let child = Command::new("swtpm")
                .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
                .arg("--tpmstate")
                .arg(format!("dir={}", dir.path().display()))
                .arg("--server")
                .arg(format!("type=unixio,path={}", socket.display()))
                .arg("--ctrl")
                .arg(format!(
                    "type=unixio,path={}",
                    dir.path().join("ctrl").display()
                ))
                .spawn();
            let child = match child {
                Ok(child) => child,
                Err(e) => {
                    missing("swtpm", e);
                    return None;
                }
            };
            let start = Instant::now();
            while !socket.exists() {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "swtpm did not start"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Some(Self { child, dir, socket })
        }

        fn call(&self, command: &[u8]) -> Vec<u8> {
            Tpm::open(&self.socket)
                .unwrap()
                .call("test", command)
                .unwrap()
        }

        /// A persistent signing key at `HANDLE` with `auth`; returns its public key.
        fn create(&self, alg: Alg, auth: &[u8], attributes: u32) -> SubjectPublicKeyInfoOwned {
            let mut sensitive = sized(auth);
            sensitive.extend(sized(&[]));
            let public = public_area(alg, attributes);
            let mut params = sized(&sensitive);
            params.extend(sized(&public));
            params.extend(sized(&[]));
            params.extend(0u32.to_be_bytes());
            let response = self.call(&command(
                CC_CREATE_PRIMARY,
                &RH_OWNER.to_be_bytes(),
                &password_session(),
                &params,
            ));
            let mut r = Reader(body(&response).unwrap());
            let object = r.u32().unwrap();
            r.u32().unwrap();
            let out = r.sized().unwrap();
            let mut handles = RH_OWNER.to_be_bytes().to_vec();
            handles.extend(object.to_be_bytes());
            self.call(&command(
                CC_EVICT_CONTROL,
                &handles,
                &password_session(),
                &HANDLE.to_be_bytes(),
            ));
            spki_of(out, alg)
        }

        /// Frees `HANDLE`, as a key rotation does before persisting the next key there.
        fn evict(&self) {
            let mut handles = RH_OWNER.to_be_bytes().to_vec();
            handles.extend(HANDLE.to_be_bytes());
            self.call(&command(
                CC_EVICT_CONTROL,
                &handles,
                &password_session(),
                &HANDLE.to_be_bytes(),
            ));
        }
    }

    impl Drop for Swtpm {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The `TPMT_PUBLIC` template of an unrestricted signing key with no fixed scheme.
    fn public_area(alg: Alg, attributes: u32) -> Vec<u8> {
        let mut public = match alg {
            Alg::P256 | Alg::P384 => ALG_ECC,
            Alg::Rsa => ALG_RSA,
        }
        .to_be_bytes()
        .to_vec();
        public.extend(ALG_SHA256.to_be_bytes());
        public.extend(attributes.to_be_bytes());
        public.extend(sized(&[]));
        public.extend(ALG_NULL.to_be_bytes());
        public.extend(ALG_NULL.to_be_bytes());
        match alg {
            Alg::P256 | Alg::P384 => {
                let curve = if alg == Alg::P256 {
                    ECC_NIST_P256
                } else {
                    ECC_NIST_P384
                };
                public.extend(curve.to_be_bytes());
                public.extend(ALG_NULL.to_be_bytes());
                public.extend(sized(&[]));
                public.extend(sized(&[]));
            }
            Alg::Rsa => {
                public.extend(2048u16.to_be_bytes());
                public.extend(0u32.to_be_bytes());
                public.extend(sized(&[]));
            }
        }
        public
    }

    /// The empty owner password.
    fn password_session() -> Vec<u8> {
        let mut auth = RS_PW.to_be_bytes().to_vec();
        auth.extend(sized(&[]));
        auth.push(0);
        auth.extend(sized(&[]));
        auth
    }

    /// `TPMT_PUBLIC` of a key `create` made, as an SPKI.
    fn spki_of(public: &[u8], alg: Alg) -> SubjectPublicKeyInfoOwned {
        let mut r = Reader(public);
        r.take(8).unwrap();
        r.sized().unwrap();
        r.take(4).unwrap();
        match alg {
            Alg::P256 | Alg::P384 => {
                r.take(4).unwrap();
                ec_spki(
                    alg,
                    &[&[4][..], r.sized().unwrap(), r.sized().unwrap()].concat(),
                )
            }
            Alg::Rsa => {
                r.take(6).unwrap();
                rsa_spki(r.sized().unwrap(), &[1, 0, 1])
            }
        }
    }

    const ATTRIBUTES: u32 =
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | SIGN;
    const AUTH: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn files(p: &Pair, tpm: &Swtpm, auth: &Path) -> Files {
        Files {
            cert: p.cert.clone(),
            key: KeySource::Device(DeviceUri::Tpm(TpmUri {
                handle: HANDLE,
                device: tpm.socket.clone(),
                auth: Some(auth.to_owned()),
            })),
            password_file: None,
        }
    }

    fn sign_through_the_tpm(name: &str, alg: Alg) {
        let Some(tpm) = Swtpm::start(name) else {
            return;
        };
        let p = chain_for(name, tpm.create(alg, AUTH, ATTRIBUTES));
        let auth = tpm.dir.file("auth", AUTH);
        let signer = Signer::load(&files(&p, &tpm, &auth)).unwrap();
        assert_eq!(
            signer.to_string(),
            format!(
                "CN=autoconfig.example.com ({} in TPM 0x81000001)",
                alg.name()
            )
        );
        let content = b"<?xml version=\"1.0\"?><plist/>";
        let der = signer.valid_at(now()).unwrap().sign(content).unwrap();
        verify_rust(&der, content);
        verify_openssl(&p, &der, content);
    }

    #[test]
    fn p256_in_the_tpm_signs() {
        sign_through_the_tpm("p256", Alg::P256);
    }

    #[test]
    fn p384_in_the_tpm_signs() {
        sign_through_the_tpm("p384", Alg::P384);
    }

    #[test]
    fn rsa_in_the_tpm_signs() {
        sign_through_the_tpm("rsa", Alg::Rsa);
    }

    #[test]
    fn wrong_auth_and_wrong_key_are_refused() {
        let Some(tpm) = Swtpm::start("refused") else {
            return;
        };
        let p = chain_for("refused", tpm.create(Alg::P256, AUTH, ATTRIBUTES | NO_DA));
        let auth = tpm.dir.file("auth", b"not the auth");
        let e = Signer::load(&files(&p, &tpm, &auth)).unwrap_err();
        assert!(e.to_string().contains("wrong authValue"), "{e}");
        assert!(e.locks_out(), "{e}");

        let other = p256::ecdsa::SigningKey::generate();
        let q = chain_for("refused-other", spki(other.verifying_key()));
        std::fs::write(&auth, AUTH).unwrap();
        let e = Signer::load(&files(&q, &tpm, &auth)).unwrap_err();
        assert!(matches!(e, SignError::Mismatch), "{e}");
    }

    #[tokio::test]
    async fn a_key_refused_on_a_request_is_not_tried_again() {
        let Some(tpm) = Swtpm::start("swapped") else {
            return;
        };
        let p = chain_for("swapped", tpm.create(Alg::P256, AUTH, ATTRIBUTES | NO_DA));
        let auth = tpm.dir.file("auth", AUTH);
        let files = || files(&p, &tpm, &auth);
        let signing = Arc::new(Signing::new(
            files(),
            Signer::load(&files()),
            files().stamp(),
            Limits::default(),
        ));
        let direct = Signer::load(&files()).unwrap();
        // The same key at the handle with a new authValue: every HMAC now fails.
        tpm.evict();
        tpm.create(Alg::P256, b"rotated", ATTRIBUTES | NO_DA);
        // Requests in flight try the wrong authValue once per key, not once each.
        let sign = || direct.valid_at(now()).unwrap().sign(b"x").unwrap_err();
        assert!(sign().locks_out());
        assert!(sign().to_string().contains("refused earlier"));
        let first = signing.sign(b"x".to_vec()).await;
        assert!(
            matches!(&first, Err(Refused::Failed(e)) if e.locks_out()),
            "{first:?}"
        );
        let second = signing.sign(b"x".to_vec()).await;
        assert!(matches!(second, Err(Refused::Locked)), "{second:?}");

        std::fs::write(&auth, b"rotated").unwrap();
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.sign(b"x".to_vec()).await.is_ok());
    }

    /// Exempt from dictionary-attack lockout, so the wrong-auth test can run again.
    const NO_DA: u32 = 1 << 10;

    #[test]
    fn keys_that_could_leave_or_need_a_policy_are_refused() {
        for (attributes, says) in [
            (ATTRIBUTES & !FIXED_TPM, "fixedTPM"),
            (ATTRIBUTES & !USER_WITH_AUTH, "policy session"),
            (ATTRIBUTES & !SIGN, "not a signing key"),
            (ATTRIBUTES | RESTRICTED, "restricted"),
        ] {
            let e = check_public(&public_area(Alg::P256, attributes), Alg::P256).unwrap_err();
            assert!(e.to_string().contains(says), "{e}");
        }
        check_public(&public_area(Alg::P256, ATTRIBUTES), Alg::P256).unwrap();
        let e = check_public(&public_area(Alg::P256, ATTRIBUTES), Alg::P384).unwrap_err();
        assert!(matches!(e, SignError::Mismatch), "{e}");
    }

    #[test]
    fn lockout_is_explained_but_not_taken_for_a_wrong_auth() {
        assert!(!refused(0x921));
        assert!(explain(0x921).unwrap().contains("locked out"));
        assert!(refused(0x98E));
    }

    #[tokio::test]
    async fn a_key_refused_at_startup_waits_for_a_changed_file() {
        let Some(tpm) = Swtpm::start("startup") else {
            return;
        };
        let p = chain_for("startup", tpm.create(Alg::P256, AUTH, ATTRIBUTES | NO_DA));
        let auth = tpm.dir.file("auth", b"not the auth");
        let files = || files(&p, &tpm, &auth);
        let stamp = files().stamp();
        let e = Signer::load(&files()).unwrap_err();
        let signing = Arc::new(Signing::new(files(), Err(e), stamp, Limits::default()));
        let refused = signing.sign(b"x".to_vec()).await;
        assert!(matches!(refused, Err(Refused::Locked)), "{refused:?}");
        // No retry with the same files: each would count towards the lockout.
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.current().is_none());
        std::fs::write(&auth, AUTH).unwrap();
        signing.reload_within(RELOAD_TIMEOUT).await;
        assert!(signing.sign(b"x".to_vec()).await.is_ok());
    }

    #[test]
    fn an_empty_auth_file_is_refused_before_the_tpm() {
        let dir = Scratch::new("tpm-empty-auth");
        let uri = TpmUri {
            handle: HANDLE,
            device: dir.path().join("no-tpm"),
            auth: Some(dir.file("auth", b"\0")),
        };
        let Err(e) = Key::open(&uri, Alg::P256) else {
            panic!("opened");
        };
        assert!(e.to_string().contains("is empty"), "{e}");
    }

    #[test]
    fn a_regular_file_as_the_device_is_refused_unwritten() {
        let dir = Scratch::new("tpm-regular");
        let pin = dir.file("pin", "1234\n");
        let e = Tpm::open(&pin).err().unwrap().to_string();
        assert!(e.contains("not a character device or socket"), "{e}");
        assert_eq!(std::fs::read(&pin).unwrap(), b"1234\n");
    }

    #[test]
    fn a_silent_socket_is_named_a_timeout() {
        let dir = Scratch::new("tpm-silent");
        let path = dir.path().join("sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut tpm = Tpm::open(&path).unwrap();
        let _peer = listener.accept().unwrap();
        let e = tpm
            .call("ReadPublic", &[0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x73])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("ReadPublic: no answer within 10 s"), "{e}");
    }
}
