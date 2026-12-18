//! `Accept-Language` (RFC 9110 12.5.4), hostile input: no allocation, no panics.

/// Each language range, trimmed, with its `q` in thousandths.
pub(crate) fn ranges(header: &str) -> impl Iterator<Item = (&str, u16)> {
    header.split(',').map(|item| {
        let (range, params) = item.split_once(';').unwrap_or((item, ""));
        let q = params
            .split(';')
            .find_map(|p| {
                let p = p.trim();
                // Parameter names are case-insensitive.
                p.get(..2)
                    .filter(|k| k.eq_ignore_ascii_case("q="))
                    .and_then(|_| p.get(2..))
            })
            .map_or(1000, quality);
        (range.trim(), q)
    })
}

/// `q` in thousandths (RFC 9110 12.4.2); malformed values count as 0.
fn quality(q: &str) -> u16 {
    let (int, frac) = q.split_once('.').unwrap_or((q, ""));
    // `parse` alone would take a sign: `0.+9`.
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let frac = frac
        .bytes()
        .chain(*b"000")
        .take(3)
        .fold(0, |n, b| n * 10 + u16::from(b - b'0'));
    match (int, frac) {
        ("1", 0) => 1000,
        ("0", f) => f,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{quality, ranges};

    #[test]
    fn quality_takes_only_plain_digits() {
        for (q, want) in [
            ("1", 1000),
            ("1.", 1000),
            ("1.000", 1000),
            ("0", 0),
            ("0.9", 900),
            ("0.05", 50),
            ("0.123", 123),
            ("0.+9", 0),
            ("0.-9", 0),
            ("0. 9", 0),
            ("0.1234", 0),
            ("+0.9", 0),
            ("1.5", 0),
            ("01", 0),
            ("", 0),
        ] {
            assert_eq!(quality(q), want, "{q:?}");
        }
    }

    #[test]
    fn ranges_with_weights() {
        let got: Vec<_> = ranges(" de-DE ;Q=0.5;x=1, en , fr;q=bogus").collect();
        assert_eq!(got, [("de-DE", 500), ("en", 1000), ("fr", 0)]);
    }
}
