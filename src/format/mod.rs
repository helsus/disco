//! Client formats: pure functions from a provider and the request to bytes.

pub(crate) mod autoconfig;
pub(crate) mod autodiscover;
pub(crate) mod mobileconfig;
pub(crate) mod pacc;
pub(crate) mod pox_request;

use std::io;
use std::str::FromStr;

use quick_xml::Writer;
use quick_xml::events::BytesText;

pub(crate) type W = Writer<Vec<u8>>;

/// An element with escaped text content.
pub(crate) fn text(w: &mut W, element: &str, value: &str) -> io::Result<()> {
    leaf(w, element, &[], value)
}

/// An element with attributes and escaped text content.
pub(crate) fn leaf(w: &mut W, name: &str, attrs: &[(&str, &str)], value: &str) -> io::Result<()> {
    w.create_element(name)
        .with_attributes(attrs.iter().copied())
        .write_text_content(BytesText::new(value))?;
    Ok(())
}

/// An element with attributes around what `inner` writes.
pub(crate) fn el(
    w: &mut W,
    name: &str,
    attrs: &[(&str, &str)],
    inner: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    w.create_element(name)
        .with_attributes(attrs.iter().copied())
        .write_inner_content(inner)?;
    Ok(())
}

/// An empty element: `<x/>` in XML, a void element in HTML.
pub(crate) fn void(w: &mut W, name: &str, attrs: &[(&str, &str)]) -> io::Result<()> {
    w.create_element(name)
        .with_attributes(attrs.iter().copied())
        .write_empty()?;
    Ok(())
}

/// What `disco show --format` can print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Autoconfig,
    Autodiscover,
    Mobileconfig,
    Pacc,
}

#[derive(Debug, thiserror::Error)]
#[error("unknown format {0:?}: expected autoconfig, autodiscover, mobileconfig or pacc")]
pub(crate) struct UnknownFormat(String);

impl FromStr for Format {
    type Err = UnknownFormat;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "autoconfig" => Ok(Self::Autoconfig),
            "autodiscover" => Ok(Self::Autodiscover),
            "mobileconfig" => Ok(Self::Mobileconfig),
            "pacc" => Ok(Self::Pacc),
            other => Err(UnknownFormat(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod golden;
