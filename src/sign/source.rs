//! Where the private key lives: a PEM file, a PKCS#11 token (RFC 7512 URI) or a TPM 2.0
//! persistent handle.

use std::fmt;
use std::path::{Path, PathBuf};

use super::SignError;

const TPM_DEVICE: &str = "/dev/tpmrm0";
/// TPM 2.0 persistent object handles (`TPM_HT_PERSISTENT`).
const PERSISTENT: std::ops::RangeInclusive<u32> = 0x8100_0000..=0x81FF_FFFF;

/// `Debug` is by hand: paths and labels are `[sign]` values.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum KeySource {
    File(PathBuf),
    Device(DeviceUri),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum DeviceUri {
    Pkcs11(Pkcs11Uri),
    Tpm(TpmUri),
}

/// The RFC 7512 attributes disco acts on; any other is an error, not ignored.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Pkcs11Uri {
    pub(crate) module: PathBuf,
    pub(crate) token: Option<String>,
    pub(crate) serial: Option<String>,
    pub(crate) slot: Option<u64>,
    pub(crate) object: Option<String>,
    pub(crate) id: Option<Vec<u8>>,
    pub(crate) pin: Option<PathBuf>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct TpmUri {
    pub(crate) handle: u32,
    pub(crate) device: PathBuf,
    /// File holding the key's authValue, raw bytes as `tpm2_create -p file:` reads them.
    pub(crate) auth: Option<PathBuf>,
}

/// The attributes disco knows. Errors name these, never input text: a value may be a PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attr {
    Token,
    Serial,
    Object,
    Id,
    SlotId,
    Type,
    ModulePath,
    PinSource,
    Device,
    AuthSource,
}

impl Attr {
    const ALL: [Self; 10] = [
        Self::Token,
        Self::Serial,
        Self::Object,
        Self::Id,
        Self::SlotId,
        Self::Type,
        Self::ModulePath,
        Self::PinSource,
        Self::Device,
        Self::AuthSource,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Serial => "serial",
            Self::Object => "object",
            Self::Id => "id",
            Self::SlotId => "slot-id",
            Self::Type => "type",
            Self::ModulePath => "module-path",
            Self::PinSource => "pin-source",
            Self::Device => "device",
            Self::AuthSource => "auth-source",
        }
    }
}

impl fmt::Display for Attr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Fixed text and `Attr` names only: the URI may hold a PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UriError {
    #[error("pin-value is not supported: use pin-source with a PIN file")]
    PinValue,
    #[error("an attribute is not name=value")]
    NotPair,
    #[error(
        "an attribute is not supported (pkcs11: token, serial, slot-id, object, id, type; \
         ?module-path, pin-source; tpm: ?device, auth-source)"
    )]
    Unknown,
    #[error("{0} is not supported here")]
    Misplaced(Attr),
    #[error("{0} is given twice")]
    Twice(Attr),
    #[error("bad percent-encoding in {0}")]
    Encoding(Attr),
    #[error("{0} is not UTF-8")]
    Utf8(Attr),
    #[error("{0} holds a URI separator (= ; & ?): is an attribute run into it?")]
    Separator(Attr),
    #[error("{0} must be an absolute path")]
    Relative(Attr),
    #[error("slot-id is not a number")]
    SlotId,
    #[error("type must be private")]
    Type,
    #[error("module-path is required: the PKCS#11 module")]
    NoModule,
    #[error("name the key with object or id")]
    NoObject,
    #[error("the handle is not a persistent one (0x81000000 to 0x81FFFFFF)")]
    Handle,
}

impl KeySource {
    pub(crate) fn parse(text: &str) -> Result<Self, SignError> {
        // Anywhere, in any case or encoding: a file path's read error would print it.
        if names_pin_value(text) {
            return Err(UriError::PinValue.into());
        }
        if let Some(rest) = scheme(text, "pkcs11:") {
            Ok(Self::Device(DeviceUri::Pkcs11(Pkcs11Uri::parse(rest)?)))
        } else if let Some(rest) = scheme(text, "tpm:") {
            Ok(Self::Device(DeviceUri::Tpm(TpmUri::parse(rest)?)))
        } else {
            Ok(Self::File(PathBuf::from(text)))
        }
    }

    /// The file whose change reloads the signer: the key, PIN or authValue.
    pub(crate) fn file(&self) -> Option<&Path> {
        match self {
            Self::File(path) => Some(path),
            Self::Device(DeviceUri::Pkcs11(uri)) => uri.pin.as_deref(),
            Self::Device(DeviceUri::Tpm(uri)) => uri.auth.as_deref(),
        }
    }
}

impl Pkcs11Uri {
    fn parse(rest: &str) -> Result<Self, UriError> {
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let mut uri = Self::default();
        let mut module = None;
        for attr in path.split(';').filter(|a| !a.is_empty()) {
            let (a, value) = pair(attr)?;
            match a {
                Attr::Token => set(&mut uri.token, a, text(a, value)?)?,
                Attr::Serial => set(&mut uri.serial, a, text(a, value)?)?,
                Attr::Object => set(&mut uri.object, a, text(a, value)?)?,
                Attr::Id => set(&mut uri.id, a, decode(a, value)?)?,
                Attr::SlotId => {
                    let slot = text(a, value)?.parse().map_err(|_| UriError::SlotId)?;
                    set(&mut uri.slot, a, slot)?;
                }
                Attr::Type => {
                    if text(a, value)? != "private" {
                        return Err(UriError::Type);
                    }
                }
                Attr::ModulePath | Attr::PinSource | Attr::Device | Attr::AuthSource => {
                    return Err(UriError::Misplaced(a));
                }
            }
        }
        for attr in query.split('&').filter(|a| !a.is_empty()) {
            let (a, value) = pair(attr)?;
            match a {
                Attr::ModulePath => set(&mut module, a, absolute(a, &text(a, value)?)?)?,
                Attr::PinSource => set(&mut uri.pin, a, pin_source(&text(a, value)?)?)?,
                Attr::Token
                | Attr::Serial
                | Attr::Object
                | Attr::Id
                | Attr::SlotId
                | Attr::Type
                | Attr::Device
                | Attr::AuthSource => return Err(UriError::Misplaced(a)),
            }
        }
        uri.module = module.ok_or(UriError::NoModule)?;
        if uri.object.is_none() && uri.id.is_none() {
            return Err(UriError::NoObject);
        }
        Ok(uri)
    }
}

impl TpmUri {
    fn parse(rest: &str) -> Result<Self, UriError> {
        let (handle, query) = rest.split_once('?').unwrap_or((rest, ""));
        let handle = handle
            .strip_prefix("0x")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .filter(|h| PERSISTENT.contains(h))
            .ok_or(UriError::Handle)?;
        let mut device = None;
        let mut auth = None;
        for attr in query.split('&').filter(|a| !a.is_empty()) {
            let (a, value) = pair(attr)?;
            match a {
                Attr::Device => set(&mut device, a, absolute(a, &text(a, value)?)?)?,
                Attr::AuthSource => set(&mut auth, a, absolute(a, &text(a, value)?)?)?,
                Attr::Token
                | Attr::Serial
                | Attr::Object
                | Attr::Id
                | Attr::SlotId
                | Attr::Type
                | Attr::ModulePath
                | Attr::PinSource => return Err(UriError::Misplaced(a)),
            }
        }
        Ok(Self {
            handle,
            device: device.unwrap_or_else(|| PathBuf::from(TPM_DEVICE)),
            auth,
        })
    }
}

impl fmt::Display for DeviceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // No token or object label: those are [sign] values.
            Self::Pkcs11(_) => f.write_str("PKCS#11"),
            Self::Tpm(uri) => write!(f, "TPM 0x{:08x}", uri.handle),
        }
    }
}

impl fmt::Debug for DeviceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(_) => f.write_str("File"),
            Self::Device(uri) => write!(f, "Device({uri})"),
        }
    }
}

fn names_pin_value(text: &str) -> bool {
    String::from_utf8_lossy(&unescape(text).0)
        .to_ascii_lowercase()
        .contains("pin-value")
}

/// The rest of `text` after `name`, a URI scheme: any case, as RFC 3986 allows.
fn scheme<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (head, rest) = text.trim_start().split_at_checked(name.len())?;
    head.eq_ignore_ascii_case(name).then_some(rest)
}

fn pair(attr: &str) -> Result<(Attr, &str), UriError> {
    let (name, value) = attr.split_once('=').ok_or(UriError::NotPair)?;
    let a = Attr::ALL
        .into_iter()
        .find(|a| a.name() == name)
        .ok_or(UriError::Unknown)?;
    Ok((a, value))
}

fn set<T>(slot: &mut Option<T>, a: Attr, value: T) -> Result<(), UriError> {
    if slot.replace(value).is_some() {
        return Err(UriError::Twice(a));
    }
    Ok(())
}

/// RFC 3986 percent-decoding.
fn decode(a: Attr, value: &str) -> Result<Vec<u8>, UriError> {
    match unescape(value) {
        (bytes, true) => Ok(bytes),
        (_, false) => Err(UriError::Encoding(a)),
    }
}

/// `value` with valid escapes decoded and bad ones kept, and whether all were valid.
fn unescape(value: &str) -> (Vec<u8>, bool) {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut valid = true;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let escaped = (b == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            // from_str_radix alone would take "+f".
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        if let Some(byte) = escaped {
            out.push(byte);
            i += 3;
        } else {
            valid &= b != b'%';
            out.push(b);
            i += 1;
        }
    }
    (out, valid)
}

fn text(a: Attr, value: &str) -> Result<String, UriError> {
    String::from_utf8(decode(a, value)?).map_err(|_| UriError::Utf8(a))
}

fn absolute(a: Attr, value: &str) -> Result<PathBuf, UriError> {
    // A path with URI separators is an attribute run into it, maybe a secret, and a
    // read error would print the path.
    if value.contains(['=', ';', '&', '?']) {
        return Err(UriError::Separator(a));
    }
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(UriError::Relative(a))
    }
}

/// RFC 7512 names a URI; a `file:` URI or an absolute path is accepted.
fn pin_source(value: &str) -> Result<PathBuf, UriError> {
    let path = value
        .strip_prefix("file://")
        .or_else(|| value.strip_prefix("file:"))
        .unwrap_or(value);
    absolute(Attr::PinSource, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_path_is_a_file() {
        assert_eq!(
            KeySource::parse("/run/secrets/k").unwrap(),
            KeySource::File("/run/secrets/k".into())
        );
    }

    #[test]
    fn pkcs11_uri_attributes_are_decoded() {
        let KeySource::Device(DeviceUri::Pkcs11(uri)) = KeySource::parse(
            "pkcs11:token=my%20hsm;object=disco;id=%01%ff;type=private?module-path=/usr/lib/m.so&pin-source=file:///run/secrets/pin",
        )
        .unwrap() else {
            panic!("not PKCS#11");
        };
        assert_eq!(uri.token.as_deref(), Some("my hsm"));
        assert_eq!(uri.object.as_deref(), Some("disco"));
        assert_eq!(uri.id.as_deref(), Some(&[1, 0xff][..]));
        assert_eq!(uri.module, PathBuf::from("/usr/lib/m.so"));
        assert_eq!(uri.pin, Some(PathBuf::from("/run/secrets/pin")));
    }

    #[test]
    fn bad_pkcs11_uris_are_refused_with_the_reason() {
        for (uri, says) in [
            ("pkcs11:object=k", "module-path is required"),
            ("pkcs11:token=t?module-path=/m.so", "object or id"),
            ("pkcs11:object=k?module-path=m.so", "absolute"),
            (
                "pkcs11:object=k?module-path=/m.so&pin-value=1234",
                "pin-source",
            ),
            (
                "pkcs11:object=k;model=x?module-path=/m.so",
                "an attribute is not supported",
            ),
            ("pkcs11:object=k;object=j?module-path=/m.so", "twice"),
            ("pkcs11:object=k;type=public?module-path=/m.so", "private"),
            ("pkcs11:object=%zz?module-path=/m.so", "percent"),
            ("pkcs11:id=%+f?module-path=/m.so", "percent"),
            (
                "pkcs11:object=k?module-path=/m.so&pin-value:8642",
                "pin-value is not",
            ),
            (
                "pkcs11:object=k?module-path=/m.so&pin-value8642=1",
                "pin-value is not",
            ),
            ("pkcs11:id=%f?module-path=/m.so", "percent"),
            (
                "pkcs11:object=k;slot-id=0&pin%2Dvalue=8642%?module-path=/m.so",
                "pin-value is not",
            ),
            ("/x/pin%2Dvalue=8642%", "pin-value is not"),
            (
                "pkcs11:object=k;slot-id=0&8642?module-path=/m.so",
                "slot-id",
            ),
            ("pkcs11:object=k;slot-id=8642%?module-path=/m.so", "slot-id"),
            (
                "pkcs11:object=%ff8642?module-path=/m.so",
                "object is not UTF-8",
            ),
            ("tpm:0x8642;authvalue=1", "persistent"),
        ] {
            let e = KeySource::parse(uri).unwrap_err().to_string();
            assert!(e.contains(says), "{uri}: {e}");
            assert!(!e.contains("8642"), "{uri}: {e}");
        }
    }

    #[test]
    fn no_part_of_a_key_uri_reaches_its_error() {
        let pin = "Hunter-Two";
        for uri in [
            "pkcs11:object=k?module-path=/m.so&{}",
            "pkcs11:object=k;{}?module-path=/m.so",
            "pkcs11:object=k;{}=1?module-path=/m.so",
            "pkcs11:object=k;slot-id={}?module-path=/m.so",
            "pkcs11:object=k;type={}?module-path=/m.so",
            "pkcs11:object=k;object={}?module-path=/m.so",
            "pkcs11:object=k?module-path=/m.so&pin-source=/p;{}",
            "pkcs11:object=k?module-path={}",
            "pkcs11:object=k?module-path=/m.so&{}=x",
            "pkcs11:object=%zz{}?module-path=/m.so",
            "tpm:0x81000001?{}",
            "tpm:0x81000001?{}=1",
            "tpm:0x81000001?auth-source=/a&authvalue={}",
            "tpm:{}",
        ] {
            let uri = uri.replace("{}", pin);
            let e = KeySource::parse(&uri)
                .unwrap_err()
                .to_string()
                .to_ascii_lowercase();
            assert!(!e.contains("hunter") && !e.contains("two"), "{uri}: {e}");
        }
        assert_eq!(
            KeySource::parse("pkcs11:object=k;device=/d?module-path=/m.so")
                .unwrap_err()
                .to_string(),
            "key URI: device is not supported here"
        );
        assert!(KeySource::parse("pkcs11:type=privat%65;object=k?module-path=/m.so").is_ok());
    }

    #[test]
    fn debug_prints_no_path_or_label() {
        for (text, want) in [
            ("/run/secrets/k.pem", "File"),
            (
                "pkcs11:token=tok;object=obj?module-path=/m.so&pin-source=/run/secrets/pin",
                "Device(PKCS#11)",
            ),
            (
                "tpm:0x81000001?device=/dev/tpm0&auth-source=/run/secrets/a",
                "Device(TPM 0x81000001)",
            ),
        ] {
            let debug = format!("{:?}", KeySource::parse(text).unwrap());
            assert_eq!(debug, want);
        }
    }

    #[test]
    fn tpm_uri_parses_and_bad_handles_are_refused() {
        assert_eq!(
            KeySource::parse("tpm:0x81000001?auth-source=/run/secrets/a").unwrap(),
            KeySource::Device(DeviceUri::Tpm(TpmUri {
                handle: 0x8100_0001,
                device: TPM_DEVICE.into(),
                auth: Some("/run/secrets/a".into()),
            }))
        );
        for uri in ["tpm:0x80000001", "tpm:81000001", "tpm:0x81000001?pin=/x"] {
            assert!(KeySource::parse(uri).is_err(), "{uri}");
        }
    }
}
