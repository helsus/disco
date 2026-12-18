//! SHA-256 from the FIPS module.

use aws_lc_rs::digest::{Context, Digest, SHA256};

/// Confirms the FIPS module is active (its power-on self-tests passed) and names it.
pub(crate) fn fips() -> Result<String, &'static str> {
    aws_lc_rs::try_fips_mode()?;
    let module = aws_lc_rs::fips_version().map_or_else(String::new, |v| format!(" (FIPS {v})"));
    Ok(format!("AWS-LC {}{module}", aws_lc_rs::awslc_version()))
}

/// SHA-256 over the concatenation of `parts`.
pub(crate) fn sha256(parts: &[&[u8]]) -> Digest {
    let mut ctx = Context::new(&SHA256);
    for p in parts {
        ctx.update(p);
    }
    ctx.finish()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::{hex, sha256};

    #[test]
    fn sha256_matches_known_answers() {
        let empty = sha256(&[]);
        assert_eq!(
            hex(empty.as_ref()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256(&[b"ab", b"c"]).as_ref(), sha256(&[b"abc"]).as_ref());
    }
}
