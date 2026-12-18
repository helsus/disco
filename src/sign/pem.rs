//! PEM blocks as files hold them: BEGIN at a line start, any text around them.

use der::zeroize::Zeroizing;

pub(super) struct Block<'a> {
    pub(super) label: &'a str,
    /// From the BEGIN line through the END line, or to the end of the text without one.
    pub(super) text: &'a str,
    pub(super) rest: &'a str,
}

/// The next block in `text`; a BEGIN inside a line of prose is not one.
pub(super) fn next_block(text: &str) -> Option<Block<'_>> {
    const BEGIN: &str = "-----BEGIN ";
    let mut from = 0;
    let start = loop {
        let i = from + text.get(from..)?.find(BEGIN)?;
        if i == 0 || text[..i].ends_with(['\n', '\r']) {
            break i;
        }
        from = i + BEGIN.len();
    };
    let block = &text[start..];
    // On the BEGIN line only: past a cut one, the "label" would be the block's body,
    // and callers quote labels in errors.
    let label = block[BEGIN.len()..]
        .lines()
        .next()
        .and_then(|line| line.split_once("-----"))
        .map_or("", |(label, _)| label);
    let end_line = format!("-----END {label}-----");
    let end = block
        .find(&end_line)
        .map_or(block.len(), |i| i + end_line.len());
    Some(Block {
        label,
        text: &block[..end],
        rest: &block[end..],
    })
}

/// Trailing whitespace dropped from each line: copy and paste adds it, RFC 7468 refuses it.
/// Sized up front and zeroized: for a key, a growing buffer would free unwiped copies.
pub(super) fn tidy(block: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(block.len() + 1));
    for line in block.lines() {
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}
