//! Diagnostics and their `file:line` rendering.

use std::fmt;
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Severity {
    Error,
    Warning,
}

#[derive(Debug)]
struct Diagnostic {
    severity: Severity,
    span: Option<Range<usize>>,
    message: String,
}

/// Diagnostics with the text they point into, rendered `file:line: error: ...`.
pub(crate) struct Report {
    origin: String,
    text: String,
    diagnostics: Vec<Diagnostic>,
}

/// Without the text: a `{:?}` would print every value in the config, secrets too.
impl fmt::Debug for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Report")
            .field("origin", &self.origin)
            .field("diagnostics", &self.diagnostics.len())
            .finish_non_exhaustive()
    }
}

impl Report {
    pub(super) fn new(origin: String, text: String) -> Self {
        Self {
            origin,
            text,
            diagnostics: Vec::new(),
        }
    }

    pub(super) fn push_toml(&mut self, e: &toml::de::Error) {
        self.push(Severity::Error, e.span(), unquoted(e.message().trim_end()));
    }

    pub(super) fn push(&mut self, severity: Severity, span: Option<Range<usize>>, message: String) {
        self.diagnostics.push(Diagnostic {
            severity,
            span,
            message,
        });
    }

    pub(super) fn error(&mut self, span: Range<usize>, message: impl Into<String>) {
        self.push(Severity::Error, Some(span), message.into());
    }

    pub(super) fn warn(&mut self, span: Range<usize>, message: impl Into<String>) {
        self.push(Severity::Warning, Some(span), message.into());
    }

    pub(super) fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    /// One line per diagnostic in file order, for logs.
    pub(crate) fn lines(&self) -> impl Iterator<Item = String> + '_ {
        let mut sorted: Vec<_> = self.diagnostics.iter().collect();
        sorted.sort_by_key(|d| d.span.as_ref().map(|s| s.start));
        sorted.into_iter().map(|d| self.header(d))
    }

    fn header(&self, d: &Diagnostic) -> String {
        let level = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        match &d.span {
            Some(span) => {
                let line = line(&self.text, span.start);
                format!("{}:{line}: {level}: {}", self.origin, d.message)
            }
            None => format!("{}: {level}: {}", self.origin, d.message),
        }
    }
}

/// Headers only: any source line may hold a secret. No column either: it would tell the
/// length of a value before it on the line.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lines().try_for_each(|line| writeln!(f, "{line}"))
    }
}

/// 1-based line of `offset`.
fn line(text: &str, offset: usize) -> usize {
    let before = text.get(..offset).unwrap_or(text);
    before.matches('\n').count() + 1
}

/// `message` without the input serde quotes, which may be a misplaced secret. Only serde's
/// kind word stays, then the schema from the last ", expected", which the input cannot move.
fn unquoted(message: &str) -> String {
    const QUOTING: [&str; 5] = [
        "invalid type: ",
        "invalid value: ",
        "unknown field ",
        "unknown variant ",
        "invalid length ",
    ];
    let Some((at, phrase)) = QUOTING
        .iter()
        .filter_map(|p| message.find(p).map(|i| (i, *p)))
        .min()
    else {
        return message.to_owned();
    };
    let (head, tail) = message.split_at(at + phrase.len());
    let end = tail.rfind(", expected").unwrap_or(tail.len());
    let kind = tail[..end]
        .split(['`', '"'])
        .next()
        .unwrap_or_default()
        .trim_end();
    let mut out = format!("{head}{kind}");
    out.truncate(out.trim_end().len());
    out.push_str(&tail[end..]);
    out
}

#[cfg(test)]
mod tests {
    use super::{Report, unquoted};

    #[test]
    fn serde_messages_lose_the_input_but_keep_the_schema() {
        for (message, want) in [
            (
                "invalid type: string \"a\\\"b`c\", expected u32",
                "invalid type: string, expected u32",
            ),
            (
                "unknown field `x`y`, expected one of `cert`, `key`",
                "unknown field, expected one of `cert`, `key`",
            ),
            (
                "invalid value: integer `99`, expected u16",
                "invalid value: integer, expected u16",
            ),
            ("missing field `cert`", "missing field `cert`"),
            ("unknown variant `z`", "unknown variant"),
            // The input holds the cut marker itself.
            (
                "invalid type: string \"Hunter2, expected zzz\", expected u32",
                "invalid type: string, expected u32",
            ),
            (
                "invalid type: string \"a\\\", expected u32 xyz\", expected u32",
                "invalid type: string, expected u32",
            ),
            (
                "unknown field `Tr0ub4dor, expected`, expected one of `cert`",
                "unknown field, expected one of `cert`",
            ),
        ] {
            assert_eq!(unquoted(message), want);
        }
    }

    #[test]
    fn no_column_tells_a_length() {
        let text = "sign = { key = \"/secret-path\", x = 1 }\n";
        let at = text.find('x').unwrap();
        let mut report = Report::new("t.toml".into(), text.into());
        report.error(at..at + 1, "bad");
        assert_eq!(report.to_string(), "t.toml:1: error: bad\n");
    }

    #[test]
    fn lines_are_in_file_order() {
        let mut report = Report::new("t.toml".into(), "a\nb\n".into());
        report.error(2..3, "second");
        report.warn(0..1, "first");
        assert_eq!(
            report.to_string(),
            "t.toml:1: warning: first\nt.toml:2: error: second\n"
        );
    }

    #[test]
    fn no_source_line_is_shown() {
        // A PIN file passed as the config.
        let mut report = Report::new("pin".into(), "86429753\n".into());
        report.error(8..8, "key with no value");
        assert!(!report.to_string().contains("8642"), "{report}");
    }
}
