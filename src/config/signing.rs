//! `[sign]`: the certificate, and the key as a file (and its passphrase) or a device URI.

use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

use toml::Spanned;

use super::raw::RawSign;
use super::report::Report;
use super::{SignConfig, SignKey, resolve};
use crate::sign::{self, DeviceUri, Files, KeySource, Late, Limits, Part, SignError, Signer};

/// A cloud KMS or HSM may bill per signature; a TPM or file key costs nothing.
const PKCS11_MAX_PER_HOUR: u32 = 600;
/// One timestamp is kept per signature of the last hour; past this, 0 for no limit.
const MAX_PER_HOUR: u32 = 100_000;
/// A day at 600 an hour is 14400: the default caps a runaway at a few hours of that.
const PKCS11_MAX_PER_DAY: u32 = 2000;
/// The day keeps 25 hourly counts, so no memory bound: a day of the hour's maximum.
const MAX_PER_DAY: u32 = MAX_PER_HOUR * 24;
/// A hung module would hang startup with nothing logged.
const LOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// The `[sign]` paths, from `base`; `None` once the report has the error.
pub(super) fn files(raw: &RawSign, base: Option<&Path>, report: &mut Report) -> Option<Files> {
    let key = match KeySource::parse(raw.key.get_ref()) {
        Ok(KeySource::File(path)) => KeySource::File(resolve(base, &path)),
        Ok(device @ KeySource::Device(_)) => device,
        Err(e) => {
            report.error(raw.key.span(), e.to_string());
            return None;
        }
    };
    Some(Files {
        cert: resolve(base, raw.cert.get_ref()),
        key,
        password_file: raw
            .password_file
            .as_ref()
            .map(|p| resolve(base, p.get_ref())),
    })
}

/// Loads the pair now, so `disco check` catches what `serve` would refuse. Not on a config
/// that fails anyway: a device key costs a login and a signature.
pub(super) fn signing(
    raw: &Spanned<RawSign>,
    files: Files,
    use_key: SignKey,
    report: &mut Report,
) -> Option<SignConfig> {
    let s = raw.get_ref();
    let limits = limits(s, &files.key, report)?;
    if use_key == SignKey::Skip || report.has_errors() {
        return None;
    }
    if sign::running_as_root() {
        const ROOT: &str = "refusing to read the signing key as root: run as an unprivileged user (the image uses uid 65532)";
        report.error(s.key.span(), ROOT);
        return None;
    }
    // Before the load: they hold even when it fails.
    if let Some(path) = files.key.file()
        && let Some(w) = loose_key_mode(path)
    {
        report.warn(s.key.span(), w);
    }
    if let (Some(path), Some(raw)) = (&files.password_file, &s.password_file)
        && let Some(w) = loose_key_mode(path)
    {
        report.warn(raw.span(), w);
    }
    let now = sign::now();
    let stamp = files.stamp();
    // `check` refuses a pair out of date before a device login; `serve` keeps it to send
    // unsigned. A file key is read in full, so `check` reports what `serve` would refuse.
    let device = matches!(files.key, KeySource::Device(_));
    let at = (use_key == SignKey::Check && device).then_some(now);
    let (loaded, late) = load_within(&files, at);
    let signer = match loaded {
        Ok(signer) => {
            if let Err(e) = signer.valid_at(now) {
                report.warn(
                    s.cert.span(),
                    format!(
                        "{e}: `serve` sends Apple profiles unsigned while the pair is not valid"
                    ),
                );
            }
            for w in signer.warnings(now) {
                report.warn(s.cert.span(), w);
            }
            Ok(signer)
        }
        Err(e) => {
            let span = match e.part() {
                Part::Cert => s.cert.span(),
                Part::Key => s.key.span(),
                Part::Password => s.password_file.as_ref().map_or(s.key.span(), Spanned::span),
            };
            let Some(until) = stays_off(&e, use_key, &files.key, late.as_ref()) else {
                report.error(span, e.to_string());
                return None;
            };
            report.warn(span, format!("{e}: profiles get 503 until {until}"));
            Err(e)
        }
    };
    Some(SignConfig {
        files,
        signer,
        stamp,
        limits,
        per_address: s.per_address.unwrap_or(false),
        late,
    })
}

/// Until when `serve` runs on with signing off, or `None` to stop. A restart would try a
/// wrong PIN again, or make another, maybe billed, test signature against a mismatched
/// certificate; a device down for a moment should not stop autoconfig.
fn stays_off(
    e: &SignError,
    use_key: SignKey,
    key: &KeySource,
    late: Option<&Late>,
) -> Option<&'static str> {
    let device = matches!(key, KeySource::Device(_));
    if use_key != SignKey::Serve {
        None
    } else if late.is_some() {
        Some("it answers")
    } else if e.locks_out() || (device && matches!(e, SignError::Mismatch)) {
        Some("a [sign] file changes")
    } else if device && matches!(e, SignError::Device(_) | SignError::Signature(_)) {
        Some("a retry loads it")
    } else {
        None
    }
}

/// Both limits; `None` once the report has an error.
fn limits(s: &RawSign, key: &KeySource, report: &mut Report) -> Option<Limits> {
    let per_hour = limit(
        s.max_per_hour.as_ref(),
        key,
        (PKCS11_MAX_PER_HOUR, MAX_PER_HOUR),
        report,
    );
    let per_day = limit(
        s.max_per_day.as_ref(),
        key,
        (PKCS11_MAX_PER_DAY, MAX_PER_DAY),
        report,
    );
    let limits = Limits {
        per_hour: per_hour.ok()?,
        per_day: per_day.ok()?,
    };
    // Only a set hour: the PKCS#11 default is not the operator's to fix.
    if let (Some(set), Some(h), Some(d)) = (&s.max_per_hour, limits.per_hour, limits.per_day)
        && h > d
    {
        report.warn(
            set.span(),
            format!("max_per_hour {h} is above max_per_day {d}, which caps the hour too"),
        );
    }
    Some(limits)
}

/// A signature limit, `None` for none: `(PKCS#11 default, most allowed)`. `Err` once the
/// report has the error.
fn limit(
    set: Option<&Spanned<u32>>,
    key: &KeySource,
    (pkcs11, max): (u32, u32),
    report: &mut Report,
) -> Result<Option<NonZeroU32>, ()> {
    Ok(match set {
        Some(n) if *n.get_ref() > max => {
            report.error(n.span(), format!("at most {max}; 0 for no limit"));
            return Err(());
        }
        // 0 means no limit.
        Some(n) => NonZeroU32::new(*n.get_ref()),
        None => match key {
            KeySource::Device(DeviceUri::Pkcs11(_)) => NonZeroU32::new(pkcs11),
            KeySource::Device(DeviceUri::Tpm(_)) | KeySource::File(_) => None,
        },
    })
}

/// A device key off the calling thread, so a hung device fails after `LOAD_TIMEOUT`. The
/// thread is left, and its result handed on: `serve` applies it when the device answers.
fn load_within(files: &Files, now: Option<Duration>) -> (Result<Signer, SignError>, Option<Late>) {
    let load = move |files: &Files| Signer::read(files, now, || Ok(()));
    if matches!(files.key, KeySource::File(_)) {
        return (load(files), None);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = files.clone();
    if let Err(e) = std::thread::Builder::new()
        .name("sign-load".into())
        .spawn(move || drop(tx.send(load(&owned))))
    {
        return (
            Err(SignError::Device(format!("starting the key load: {e}"))),
            None,
        );
    }
    match rx.recv_timeout(LOAD_TIMEOUT) {
        Ok(loaded) => (loaded, None),
        Err(_) => (
            Err(SignError::Device(format!(
                "the key's device did not answer within {} s",
                LOAD_TIMEOUT.as_secs()
            ))),
            Some(rx),
        ),
    }
}

/// A warning, not an error: Kubernetes secrets default to 0644. Group read is allowed:
/// with `fsGroup` the kubelet mounts keys 0440.
fn loose_key_mode(key: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(key).ok()?.permissions().mode() & 0o777;
    (mode & 0o027 != 0).then(|| {
        format!("this file is open to others or writable by the group (mode {mode:04o}): use 0400 or 0440")
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::loose_key_mode;
    use super::{SignKey, stays_off};
    use crate::sign::{KeySource, SignError};

    #[test]
    fn a_device_that_disagrees_with_the_certificate_leaves_serve_running() {
        let device = KeySource::parse("pkcs11:object=k?module-path=/m.so").unwrap();
        let file = KeySource::parse("/k.pem").unwrap();
        let off = |e, use_key, key| stays_off(&e, use_key, key, None);
        assert_eq!(
            off(SignError::Mismatch, SignKey::Serve, &device),
            Some("a [sign] file changes")
        );
        assert_eq!(off(SignError::Mismatch, SignKey::Check, &device), None);
        assert_eq!(off(SignError::Mismatch, SignKey::Serve, &file), None);
        assert_eq!(off(SignError::NoKey, SignKey::Serve, &device), None);
        let pin = || SignError::Unauthorized("pin".into());
        assert_eq!(
            off(pin(), SignKey::Serve, &device),
            Some("a [sign] file changes")
        );
        assert_eq!(off(pin(), SignKey::Check, &device), None);
    }

    #[test]
    fn a_device_answering_late_is_waited_for_not_retried() {
        let device = KeySource::parse("pkcs11:object=k?module-path=/m.so").unwrap();
        let (_tx, late) = std::sync::mpsc::channel();
        let e = SignError::Device("late".into());
        assert_eq!(
            stays_off(&e, SignKey::Serve, &device, Some(&late)),
            Some("it answers")
        );
        assert_eq!(stays_off(&e, SignKey::Check, &device, Some(&late)), None);
    }

    #[test]
    fn world_readable_or_group_writable_key_warns() {
        let s = crate::testing::Scratch::new("key-mode");
        let path = s.file("key", "x");
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o600);
        assert_eq!(loose_key_mode(&path), None);
        mode(0o400);
        assert_eq!(loose_key_mode(&path), None);
        mode(0o440);
        assert_eq!(loose_key_mode(&path), None);
        mode(0o660);
        assert!(loose_key_mode(&path).unwrap().contains("mode 0660"));
        mode(0o644);
        let w = loose_key_mode(&path).unwrap();
        assert!(
            w.contains("mode 0644") && !w.contains(&*path.to_string_lossy()),
            "{w}"
        );
    }
}
