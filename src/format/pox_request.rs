//! The POX Autodiscover request: `EMailAddress` and `AcceptableResponseSchema` only. No DTD,
//! no custom entities. Self-contained so the fuzz crate can include it by path.

use quick_xml::Reader;
use quick_xml::events::Event;

/// Longer than any address or schema URI a client sends.
const MAX_FIELD: usize = 512;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PoxRequest {
    pub(crate) email: Option<String>,
    pub(crate) schema: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PoxError {
    #[error("request is not well-formed XML")]
    Xml,
    #[error("request has a DTD or an unknown entity")]
    Entity,
    #[error("request field longer than {MAX_FIELD} bytes")]
    TooLong,
    #[error("request field contains an element")]
    Nested,
}

#[derive(Clone, Copy)]
enum Field {
    Email,
    Schema,
}

/// The first non-empty occurrence of each field wins, trimmed; a blank field is absent.
/// One root element, only whitespace and markup around it.
pub(crate) fn read(xml: &str) -> Result<PoxRequest, PoxError> {
    let mut reader = Reader::from_str(xml);
    let mut out = PoxRequest::default();
    let mut current: Option<(Field, String)> = None;
    let mut depth = 0usize;
    let mut root_done = false;
    loop {
        match reader.read_event().map_err(|_| PoxError::Xml)? {
            // A field holds text only; a child would end it early or smuggle its own value.
            Event::Start(_) | Event::Empty(_) if current.is_some() => return Err(PoxError::Nested),
            Event::Start(_) | Event::Empty(_) if depth == 0 && root_done => {
                return Err(PoxError::Xml);
            }
            Event::Start(e) => {
                depth += 1;
                let field = match e.local_name().as_ref() {
                    "EMailAddress" if out.email.is_none() => Some(Field::Email),
                    "AcceptableResponseSchema" if out.schema.is_none() => Some(Field::Schema),
                    _ => None,
                };
                current = field.map(|f| (f, String::new()));
            }
            Event::Empty(_) => root_done |= depth == 0,
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(PoxError::Xml)?;
                root_done |= depth == 0;
                if let Some((field, value)) = current.take() {
                    let value = Some(value.trim().to_owned()).filter(|v| !v.is_empty());
                    match field {
                        Field::Email => out.email = value,
                        Field::Schema => out.schema = value,
                    }
                }
            }
            Event::Text(t) if depth == 0 => {
                if !t.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                    return Err(PoxError::Xml);
                }
            }
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => return Err(PoxError::Xml),
            Event::Text(t) => push(&mut current, &t.xml10_content())?,
            Event::CData(c) => push(&mut current, &c.xml10_content())?,
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(|_| PoxError::Entity)? {
                    Some(c) => c,
                    None => predefined(&r.xml10_content()).ok_or(PoxError::Entity)?,
                };
                push(&mut current, c.encode_utf8(&mut [0; 4]))?;
            }
            Event::DocType(_) => return Err(PoxError::Entity),
            Event::Eof if depth == 0 => return Ok(out),
            Event::Eof => return Err(PoxError::Xml),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
}

fn push(current: &mut Option<(Field, String)>, s: &str) -> Result<(), PoxError> {
    if let Some((_, value)) = current {
        if value.len() + s.len() > MAX_FIELD {
            return Err(PoxError::TooLong);
        }
        value.push_str(s);
    }
    Ok(())
}

fn predefined(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTLOOK: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress> a&amp;b@example.com </EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>"#;

    #[test]
    fn reads_outlook_request() {
        let r = read(OUTLOOK).unwrap();
        assert_eq!(r.email.as_deref(), Some("a&b@example.com"));
        assert!(r.schema.unwrap().ends_with("/responseschema/2006a"));
    }

    #[test]
    fn email_reads_through_prefixes_char_refs_and_cdata() {
        let r =
            read("<a:X xmlns:a='u'><a:EMailAddress>&#x75;<![CDATA[@b.c]]></a:EMailAddress></a:X>")
                .unwrap();
        assert_eq!(r.email.as_deref(), Some("u@b.c"));
        assert_eq!(r.schema, None);
    }

    #[test]
    fn fields_hold_text_only() {
        for xml in [
            "<A><EMailAddress><x>evil@example.com</x>real@example.com</EMailAddress></A>",
            "<A><EMailAddress>real@example.com<x/></EMailAddress></A>",
            "<A><AcceptableResponseSchema><EMailAddress>e@x.y</EMailAddress></AcceptableResponseSchema></A>",
        ] {
            assert_eq!(read(xml), Err(PoxError::Nested), "{xml}");
        }
        // A field already read is not captured again, so its children do not matter.
        let r = read(
            "<R><EMailAddress>a@b.c</EMailAddress><EMailAddress><x>e@v.l</x></EMailAddress></R>",
        )
        .unwrap();
        assert_eq!(r.email.as_deref(), Some("a@b.c"));
    }

    proptest::proptest! {
        #[test]
        fn accepted_addresses_survive_writer_then_reader(
            s in "[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9-]{1,20}\\.[a-z]{2,6}"
        ) {
            if let Ok(a) = crate::address::Address::parse(&s) {
                let mut w = quick_xml::Writer::new(Vec::new());
                w.create_element("Autodiscover").write_inner_content(|w| {
                    w.create_element("Request").write_inner_content(|w| {
                        w.create_element("EMailAddress")
                            .write_text_content(quick_xml::events::BytesText::new(&a.to_string()))?;
                        Ok(())
                    })?;
                    Ok(())
                }).unwrap();
                let xml = String::from_utf8(w.into_inner()).unwrap();
                let r = read(&xml).unwrap();
                proptest::prop_assert_eq!(r.email, Some(a.to_string()));
            }
        }
    }

    #[test]
    fn rejects() {
        assert_eq!(
            read("<!DOCTYPE x [<!ENTITY e 'v'>]><R/>"),
            Err(PoxError::Entity)
        );
        assert_eq!(
            read("<R><EMailAddress>&e;</EMailAddress></R>"),
            Err(PoxError::Entity)
        );
        assert_eq!(read("<R><EMailAddress>a</R>"), Err(PoxError::Xml));
        assert_eq!(read("<R>"), Err(PoxError::Xml));
        let long = format!(
            "<R><EMailAddress>{}</EMailAddress></R>",
            "a".repeat(MAX_FIELD + 1)
        );
        assert_eq!(read(&long), Err(PoxError::TooLong));
        assert_eq!(read(""), Ok(PoxRequest::default()));
    }

    #[test]
    fn one_root_only() {
        for xml in [
            "<R/><S/>",
            "<R></R><S><EMailAddress>e@v.l</EMailAddress></S>",
            "<R/>x",
            "x<R/>",
            "<R/>&amp;",
            "<R/><![CDATA[x]]>",
        ] {
            assert_eq!(read(xml), Err(PoxError::Xml), "{xml}");
        }
        for xml in [
            "<?xml version=\"1.0\"?>\r\n<R/>\n",
            "\u{feff}<R/>",
            "<!-- c --><R/><!-- c -->\t",
        ] {
            assert_eq!(read(xml), Ok(PoxRequest::default()), "{xml:?}");
        }
    }

    #[test]
    fn blank_field_is_absent() {
        for xml in [
            "<R><EMailAddress></EMailAddress><EMailAddress>a@b.c</EMailAddress></R>",
            "<R><EMailAddress> </EMailAddress><EMailAddress>a@b.c</EMailAddress></R>",
            "<R><EMailAddress/><EMailAddress>a@b.c</EMailAddress></R>",
        ] {
            assert_eq!(read(xml).unwrap().email.as_deref(), Some("a@b.c"), "{xml}");
        }
        let r = read("<R><EMailAddress></EMailAddress><AcceptableResponseSchema/></R>").unwrap();
        assert_eq!(r, PoxRequest::default());
    }
}
