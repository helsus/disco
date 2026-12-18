//! disco: mail client autoconfiguration server.

mod address;
mod config;
mod dns;
mod format;
mod fs;
mod hash;
mod health;
mod provider;
mod server;
mod sign;
#[cfg(test)]
mod testing;
mod ui;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::address::{Address, AddressError, Domain, DomainError};
use crate::config::{Config, LoadError, Report, SignKey};
use crate::format::{Format, UnknownFormat};
use crate::provider::{DomainPattern, Provider};
use crate::sign::Signer;

const HELP: &str = "\
disco: mail client autoconfiguration server

Usage: disco [-c FILE] [COMMAND]

Commands:
  serve                    Serve HTTP (the default)
  check                    Validate the config, print warnings and a summary
  show ADDRESS [--format F]
                           Print what a client gets for ADDRESS (F: autoconfig,
                           autodiscover, mobileconfig, pacc)
  dns DOMAIN --target HOST [--shared-host]
                           Print DNS records for DOMAIN; HOST serves disco.
                           --shared-host: SRV, not CNAME
  health                   Probe the local server; for container health checks

Options:
  -c, --config FILE  Config file (default: $DISCO_CONFIG, else built-in defaults)
  -h, --help         Print this help
  -V, --version      Print the version
";

#[derive(Debug)]
struct Args {
    config: Option<PathBuf>,
    command: Command,
}

#[derive(Debug)]
enum Command {
    Serve,
    Check,
    Show {
        address: String,
        format: Format,
    },
    Dns {
        domain: String,
        target: String,
        autodiscover: dns::Autodiscover,
    },
    /// Reads only `listen`, and falls back past a broken config: it cannot fail the probe.
    Health,
    Help,
    Version,
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0}\nTry 'disco --help'.")]
    Usage(#[from] lexopt::Error),
    #[error("{0}\nTry 'disco --help'.")]
    Misuse(&'static str),
    #[error(transparent)]
    Format(#[from] UnknownFormat),
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Serve(#[from] server::ServeError),
    #[error(transparent)]
    Health(#[from] health::HealthError),
    #[error("{0}")]
    Address(#[from] AddressError),
    #[error("{what}: {source}")]
    Domain {
        what: &'static str,
        #[source]
        source: DomainError,
    },
    #[error("no provider serves {0}")]
    NoProvider(String),
    /// As `serve` answers 404: Apple and Outlook take no account without IMAP or POP3.
    #[error("the provider for {0} has no IMAP or POP3 server")]
    NoIncoming(String),
    /// `check` only: `serve` would run, and answer every request 404.
    #[error("no providers")]
    NoProviders,
    #[error("no PACC document for this provider: {0}")]
    Pacc(#[from] format::pacc::PaccError),
    #[error("signing: {0}")]
    Sign(#[from] sign::SignError),
    /// The cert is not valid now: `serve` would run, but send profiles unsigned.
    #[error("signing: {0}")]
    SigningOff(String),
    #[error("crypto: {0}: refusing to run without the FIPS module")]
    Fips(&'static str),
    #[error("rendering: {0}")]
    Render(#[source] std::io::Error),
    #[error("writing output: {0}")]
    Output(#[source] std::io::Error),
}

impl Error {
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Usage(_)
            | Self::Misuse(_)
            | Self::Format(_)
            | Self::Load(LoadError::Invalid(_))
            | Self::NoProviders
            | Self::SigningOff(_) => ExitCode::from(2),
            Self::Load(LoadError::Read { .. })
            | Self::Serve(_)
            | Self::Health(_)
            | Self::Address(_)
            | Self::Domain { .. }
            | Self::NoProvider(_)
            | Self::NoIncoming(_)
            | Self::Pacc(_)
            | Self::Sign(_)
            | Self::Render(_)
            | Self::Output(_)
            | Self::Fips(_) => ExitCode::FAILURE,
        }
    }
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os()).and_then(execute) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let mut err = std::io::stderr().lock();
            let _ = if let Error::Load(LoadError::Invalid(report)) = &e {
                write!(err, "{report}")
            } else {
                writeln!(err, "disco: {e}")
            };
            e.exit_code()
        }
    }
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Args, Error> {
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_iter(args);
    let mut config = std::env::var_os("DISCO_CONFIG").map(PathBuf::from);
    let mut command = None;
    let mut operand = None;
    let mut format = None;
    let mut target = None;
    let mut autodiscover = dns::Autodiscover::Cname;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Args {
                    config,
                    command: Command::Help,
                });
            }
            Short('V') | Long("version") => {
                return Ok(Args {
                    config,
                    command: Command::Version,
                });
            }
            Short('c') | Long("config") => config = Some(parser.value()?.into()),
            Long("format") if command.as_deref() == Some("show") => {
                format = Some(parser.value()?.string()?.parse()?);
            }
            Long("target") if command.as_deref() == Some("dns") => {
                target = Some(parser.value()?.string()?);
            }
            Long("shared-host") if command.as_deref() == Some("dns") => {
                autodiscover = dns::Autodiscover::Srv;
            }
            Value(v) if command.is_none() => command = Some(v.string()?),
            Value(v) if matches!(command.as_deref(), Some("show" | "dns")) && operand.is_none() => {
                operand = Some(v.string()?);
            }
            Long("format") => return Err(Error::Misuse("--format goes after show")),
            Long("target" | "shared-host") => {
                return Err(Error::Misuse("--target and --shared-host go after dns"));
            }
            _ => return Err(arg.unexpected().into()),
        }
    }
    let command = match command.as_deref() {
        None | Some("serve") => Command::Serve,
        Some("check") => Command::Check,
        Some("health") => Command::Health,
        Some("show") => Command::Show {
            address: operand.ok_or(Error::Misuse("show needs ADDRESS"))?,
            format: format.unwrap_or(Format::Autoconfig),
        },
        Some("dns") => Command::Dns {
            domain: operand.ok_or(Error::Misuse("dns needs DOMAIN"))?,
            target: target.ok_or(Error::Misuse("dns needs --target HOST"))?,
            autodiscover,
        },
        Some(other) => {
            return Err(lexopt::Error::UnexpectedArgument(other.into()).into());
        }
    };
    Ok(Args { config, command })
}

fn execute(Args { config, command }: Args) -> Result<(), Error> {
    let load = |sign| -> Result<_, Error> {
        let crypto = hash::fips().map_err(Error::Fips)?;
        let (config, report) = config::load(config.as_deref(), sign)?;
        Ok((config, report, crypto))
    };
    match command {
        Command::Help => out(HELP.as_bytes()),
        Command::Version => out(format!("disco {}\n", env!("CARGO_PKG_VERSION")).as_bytes()),
        Command::Health => Ok(health::probe(config::listen(config.as_deref()))?),
        Command::Serve => {
            let (config, report, crypto) = load(SignKey::Serve)?;
            Ok(server::run(config, &report, &crypto)?)
        }
        Command::Check => {
            let (config, report, crypto) = load(SignKey::Check)?;
            check(&config, &report, &crypto)
        }
        Command::Show { address, format } => {
            // The address first: a device login and signature are not spent on a typo.
            let (config, ..) = load(SignKey::Skip)?;
            target(&config, &address, format)?;
            let config = if format == Format::Mobileconfig {
                load(SignKey::Check)?.0
            } else {
                config
            };
            // A device that hangs after its test signature must not hang `show`.
            let body = within(SHOW_WAIT, move || show(&config, &address, format))??;
            out(&body)
        }
        Command::Dns {
            domain,
            target,
            autodiscover,
        } => {
            let (config, ..) = load(SignKey::Skip)?;
            dns(&config, &domain, &target, autodiscover)
        }
    }
}

/// The `[sign]` pair, if any: only `serve` keeps a refused one, to run on.
fn signer(config: &Config) -> Option<&Signer> {
    config.sign.as_ref()?.signer.as_ref().ok()
}

fn check(config: &Config, report: &Report, crypto: &str) -> Result<(), Error> {
    let _ = write!(std::io::stderr().lock(), "{report}");
    let providers = config.catalog.providers();
    if providers.is_empty() {
        return Err(Error::NoProviders);
    }
    let signer = signer(config);
    if let Some(e) = signer.and_then(|s| s.valid_at(sign::now()).err()) {
        return Err(Error::SigningOff(e.to_string()));
    }
    let (mut exact, mut wildcard, mut any) = (0, 0, false);
    for d in providers.iter().flat_map(|p| &p.domains) {
        match d {
            DomainPattern::Exact(_) => exact += 1,
            DomainPattern::Below(_) => wildcard += 1,
            DomainPattern::Any => any = true,
        }
    }
    let catch_all = if any { " + catch-all" } else { "" };
    let signing = config
        .sign
        .as_ref()
        .zip(signer)
        .map_or_else(String::new, |(s, signer)| {
            let limit = limit_text(s.limits);
            let days = signer.days_left(sign::now());
            format!(", profile signing on ({signer}, cert valid {days} days, {limit})")
        });
    let mut text = format!(
        "ok: {}, {}, {}{catch_all}{signing}\n",
        count(providers.len(), "provider"),
        count(exact, "domain"),
        count(wildcard, "wildcard"),
    );
    let scope = if signer.is_some_and(Signer::on_device) {
        " (hashes and verifies; the key's device signs)"
    } else {
        ""
    };
    let _ = writeln!(text, "ok: crypto: {crypto}, FIPS mode{scope}");
    for p in providers {
        if let Ok(body) = format::pacc::render(p) {
            let digest = format::pacc::digest(&body);
            let _ = writeln!(
                text,
                "ok: {}: pacc ({}) sha256 d={digest}",
                p.id,
                format::pacc::DRAFT
            );
        }
    }
    out(text.as_bytes())
}

fn limit_text(limits: sign::Limits) -> String {
    let per = |n: std::num::NonZeroU32, unit: &str| {
        let s = if n.get() == 1 { "" } else { "s" };
        format!("{n} signature{s}/{unit}")
    };
    match (limits.per_hour, limits.per_day) {
        (None, None) => "no signature limit".to_owned(),
        (Some(h), None) => format!("max {}", per(h, "h")),
        (None, Some(d)) => format!("max {}", per(d, "day")),
        (Some(h), Some(d)) => format!("max {}, {d}/day", per(h, "h")),
    }
}

fn count(n: usize, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

/// The output, not written here: a slow reader of stdout is no hung device.
fn show(config: &Config, address: &str, format: Format) -> Result<Vec<u8>, Error> {
    let (address, provider) = target(config, address, format)?;
    let body = match format {
        Format::Autoconfig => format::autoconfig::render(
            provider,
            address.domain(),
            format::autoconfig::Version::V1_1,
        )
        .map_err(Error::Render)?,
        Format::Autodiscover => {
            format::autodiscover::render(provider, Some(&address)).map_err(Error::Render)?
        }
        Format::Mobileconfig => {
            // As `serve` does: signed, the profile for anyone; unsigned, prefilled.
            let render = |to| format::mobileconfig::render(provider, to).map_err(Error::Render);
            match signer(config).map(|s| s.valid_at(sign::now())) {
                Some(Ok(valid)) => valid.sign(&render(None)?)?,
                Some(Err(e)) => {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "disco: warning: {e}: printing the profile unsigned"
                    );
                    render(Some(&address))?
                }
                None => render(Some(&address))?,
            }
        }
        // The exact bytes, no newline: they are what the digest covers.
        Format::Pacc => format::pacc::render(provider)?,
    };
    Ok(body)
}

const SHOW_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// `f` on a thread, given up after `wait`; the thread is left behind as the process exits.
fn within<T: Send + 'static>(
    wait: std::time::Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Error> {
    let (tx, rx) = std::sync::mpsc::channel();
    let hung = || {
        Error::Sign(sign::SignError::Device(format!(
            "the key's device did not answer within {} s",
            wait.as_secs()
        )))
    };
    std::thread::Builder::new()
        .spawn(move || drop(tx.send(f())))
        .map_err(|_| hung())?;
    rx.recv_timeout(wait).map_err(|_| hung())
}

fn dns(
    config: &Config,
    domain: &str,
    target: &str,
    autodiscover: dns::Autodiscover,
) -> Result<(), Error> {
    let domain = parse_domain(domain, "domain")?;
    let target = parse_domain(target, "--target")?;
    let provider = provider(config, &domain)?;
    out(dns::zone(provider, &domain, &target, autodiscover).as_bytes())
}

fn parse_domain(value: &str, what: &'static str) -> Result<Domain, Error> {
    Domain::parse_host_name(value).map_err(|source| Error::Domain { what, source })
}

/// The address and the provider that serves it in `format`.
fn target<'c>(
    config: &'c Config,
    address: &str,
    format: Format,
) -> Result<(Address, &'c Provider), Error> {
    let address = Address::parse(address)?;
    let provider = provider(config, address.domain())?;
    if matches!(format, Format::Autodiscover | Format::Mobileconfig) && !provider.has_incoming() {
        return Err(Error::NoIncoming(address.domain().to_string()));
    }
    Ok((address, provider))
}

fn provider<'c>(config: &'c Config, domain: &Domain) -> Result<&'c Provider, Error> {
    config
        .catalog
        .find(domain)
        .ok_or_else(|| Error::NoProvider(domain.to_string()))
}

fn out(bytes: &[u8]) -> Result<(), Error> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(Error::Output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_read_as_english() {
        let n = std::num::NonZeroU32::new;
        let l = |per_hour, per_day| sign::Limits { per_hour, per_day };
        assert_eq!(limit_text(l(n(1), None)), "max 1 signature/h");
        assert_eq!(
            limit_text(l(n(600), n(2000))),
            "max 600 signatures/h, 2000/day"
        );
        assert_eq!(limit_text(l(None, n(1))), "max 1 signature/day");
    }

    #[test]
    fn show_checks_the_address_before_the_key() {
        let s = crate::testing::Scratch::new("show-order");
        let config = s.file(
            "d.toml",
            "[sign]\ncert = '/nonexistent/c.pem'\nkey = '/nonexistent/k.pem'\n\
             [providers.x]\nname = 'X'\ndomains = ['example.com']\n\
             servers = [{ type = 'imap', host = 'imap.example.com' }, \
             { type = 'smtp', host = 'smtp.example.com' }]\n",
        );
        let show = |address: &str| {
            execute(Args {
                config: Some(config.clone()),
                command: Command::Show {
                    address: address.into(),
                    format: Format::Mobileconfig,
                },
            })
        };
        let e = show("not-an-address");
        assert!(matches!(e, Err(Error::Address(_))), "{e:?}");
        assert!(matches!(show("a@example.org"), Err(Error::NoProvider(_))));
        // Only then the key, here missing.
        assert!(matches!(show("a@example.com"), Err(Error::Load(_))));
    }

    #[test]
    fn a_hung_show_gives_up() {
        let wait = std::time::Duration::from_millis(50);
        assert_eq!(within(wait, || 7).ok(), Some(7));
        let hung = within(wait, || {
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        assert!(hung.is_err());
    }

    fn args(a: &[&str]) -> Result<Args, Error> {
        parse_args(
            std::iter::once("disco")
                .chain(a.iter().copied())
                .map(OsString::from),
        )
    }

    #[test]
    fn parses_commands() {
        assert!(matches!(
            args(&[]),
            Ok(Args {
                command: Command::Serve,
                ..
            })
        ));
        assert!(matches!(
            args(&["-c", "x.toml", "check"]),
            Ok(Args {
                command: Command::Check,
                config: Some(_)
            })
        ));
        assert!(matches!(
            args(&["show", "a@example.com", "--format", "autoconfig"]),
            Ok(Args {
                command: Command::Show { .. },
                ..
            })
        ));
        assert!(matches!(
            args(&["dns", "example.com", "--target", "x.net", "--shared-host"]),
            Ok(Args {
                command: Command::Dns {
                    autodiscover: dns::Autodiscover::Srv,
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            args(&["--help"]),
            Ok(Args {
                command: Command::Help,
                ..
            })
        ));
    }

    #[test]
    fn check_fails_on_an_expired_pair() {
        if crate::sign::running_as_root() {
            return;
        }
        let p = crate::sign::tests::expired_pair("main-expired");
        let text = format!(
            "[sign]\ncert = '{}'\nkey = '{}'\n[providers.x]\nname = 'X'\ndomains = ['x.com']\nservers = [{{ type = 'imap', host = 'i.x.com' }}, {{ type = 'smtp', host = 's.x.com' }}]\n",
            p.cert.display(),
            p.key.display()
        );
        let (config, report) = config::parse("t.toml", text).unwrap();
        let e = check(&config, &report, "test").unwrap_err();
        assert!(matches!(e, Error::SigningOff(_)), "{e}");
        assert_eq!(e.exit_code(), ExitCode::from(2));
    }

    #[test]
    fn check_fails_without_providers() {
        let (config, report) = config::parse("empty.toml", String::new()).unwrap();
        let e = check(&config, &report, "test").unwrap_err();
        assert!(matches!(e, Error::NoProviders), "{e}");
        assert_eq!(e.exit_code(), ExitCode::from(2));
    }

    #[test]
    fn show_refuses_what_serve_answers_404() {
        let text = "[providers.j]\nname = \"J\"\ndomains = [\"example.com\"]\nservers = [\n  { type = \"jmap\", url = \"https://jmap.example.com/session\" },\n  { type = \"smtp\", host = \"smtp.example.com\" },\n]\n";
        let (config, _) = config::parse("j.toml", text.into()).unwrap();
        for format in [Format::Mobileconfig, Format::Autodiscover] {
            let e = show(&config, "a@example.com", format).unwrap_err();
            assert!(matches!(e, Error::NoIncoming(_)), "{e}");
        }
    }

    #[test]
    fn counts_of_one_are_singular() {
        assert_eq!(
            [
                count(1, "provider"),
                count(2, "domain"),
                count(0, "wildcard")
            ],
            ["1 provider", "2 domains", "0 wildcards"]
        );
    }

    #[test]
    fn rejects_bad_usage() {
        for a in [
            &["nope"][..],
            &["check", "extra"],
            &["--format", "x"],
            &["show", "a@b.c", "--format", "pox"],
            &["--shared-host"],
            &["dns", "a.com", "b.com", "--target", "x.net"],
        ] {
            let e = args(a).unwrap_err();
            assert_eq!(e.exit_code(), ExitCode::from(2), "{a:?}");
        }
    }

    #[test]
    fn names_the_missing_operand() {
        for (a, msg) in [
            (&["show"][..], "show needs ADDRESS"),
            (&["dns", "example.com"], "dns needs --target HOST"),
            (&["dns", "--target", "x.net"], "dns needs DOMAIN"),
        ] {
            let e = args(a).unwrap_err();
            assert_eq!(e.exit_code(), ExitCode::from(2), "{a:?}");
            let e = e.to_string();
            assert!(e.starts_with(msg), "{a:?}: {e}");
        }
    }

    #[test]
    fn dns_operands_are_host_names() {
        assert!(parse_domain("example.com.", "domain").is_ok());
        let e = parse_domain("192.0.2.1", "--target").unwrap_err();
        assert!(e.to_string().starts_with("--target: "), "{e}");
    }
}
