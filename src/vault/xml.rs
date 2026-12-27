use super::MAX_XML;
use crate::services::i18n::tr;
use ::xml::reader::{EventReader, XmlEvent};
use anyhow::{anyhow, ensure, Context, Result};
use std::{
    io::Write,
    time::{SystemTime, UNIX_EPOCH},
};
use xmltree::{Element, EmitterConfig, ParserConfig, XMLNode};
use zeroize::Zeroize;

/// Reject DTDs and bound nesting before xmltree's recursive tree construction.
fn check_xml_limits(xml: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(xml).context(tr("Database XML must be UTF-8"))?;
    ensure!(xml.len() <= MAX_XML, "{}", tr("XML exceeds 64 MiB limit"));
    let mut rest = text;
    let mut depth = 0usize;
    let mut elements = 0usize;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        let special = if rest.starts_with("<!--") {
            Some(("-->", 4))
        } else if rest.starts_with("<![CDATA[") {
            Some(("]]>", 9))
        } else if rest.starts_with("<?") {
            Some(("?>", 2))
        } else {
            None
        };
        if let Some((end, offset)) = special {
            let stop = rest[offset..]
                .find(end)
                .ok_or_else(|| anyhow!("{}", tr("Invalid XML")))?
                + offset
                + end.len();
            rest = &rest[stop..];
            continue;
        }
        ensure!(
            !rest.starts_with("<!"),
            "{}",
            tr("DTD and entity declarations are forbidden")
        );
        let mut quote = None;
        let mut stop = None;
        for (i, ch) in rest.bytes().enumerate().skip(1) {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
            } else if ch == b'\'' || ch == b'"' {
                quote = Some(ch);
            } else if ch == b'>' {
                stop = Some(i);
                break;
            }
        }
        let stop = stop.ok_or_else(|| anyhow!("{}", tr("Invalid XML")))?;
        if rest.starts_with("</") {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| anyhow!("{}", tr("Invalid XML nesting")))?;
        } else {
            elements += 1;
            ensure!(elements <= 250_000, "{}", tr("Too many XML elements"));
            if !rest[..stop].trim_end().ends_with('/') {
                depth += 1;
            }
            ensure!(depth <= 128, "{}", tr("XML nesting exceeds limit"));
        }
        rest = &rest[stop + 1..];
    }
    ensure!(depth == 0, "{}", tr("Invalid XML nesting"));
    Ok(())
}

pub(super) fn parse_document(xml: &[u8]) -> Result<(Vec<XMLNode>, usize)> {
    check_xml_limits(xml)?;
    let config = ParserConfig::new()
        .ignore_comments(false)
        .trim_whitespace(false)
        .whitespace_to_characters(true)
        .cdata_to_characters(false);
    // xmltree's built-in parser strips attribute prefixes. Build its tree from
    // events ourselves so future namespaced attributes remain intact.
    let mut document = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    for event in EventReader::new_with_config(xml, config) {
        let node = match event.context(tr("Invalid database XML"))? {
            XmlEvent::StartElement {
                name,
                attributes,
                namespace,
            } => {
                let mut element = Element::new(&name.local_name);
                element.prefix = name.prefix;
                element.namespace = name.namespace;
                element.namespaces = Some(namespace);
                for attribute in attributes {
                    let name = attribute
                        .name
                        .prefix
                        .map(|p| format!("{p}:{}", attribute.name.local_name))
                        .unwrap_or(attribute.name.local_name);
                    element.attributes.insert(name, attribute.value);
                }
                stack.push(element);
                continue;
            }
            XmlEvent::EndElement { .. } => XMLNode::Element(
                stack
                    .pop()
                    .ok_or_else(|| anyhow!("{}", tr("Invalid XML nesting")))?,
            ),
            XmlEvent::Characters(s) | XmlEvent::Whitespace(s) => XMLNode::Text(s),
            XmlEvent::CData(s) => XMLNode::CData(s),
            XmlEvent::Comment(s) => XMLNode::Comment(s),
            XmlEvent::ProcessingInstruction { name, data } => {
                XMLNode::ProcessingInstruction(name, data)
            }
            XmlEvent::StartDocument { .. } | XmlEvent::EndDocument => continue,
        };
        if let Some(parent) = stack.last_mut() {
            parent.children.push(node);
        } else {
            document.push(node);
        }
    }
    let roots: Vec<usize> = document
        .iter()
        .enumerate()
        .filter_map(|(i, n)| n.as_element().map(|_| i))
        .collect();
    ensure!(
        roots.len() == 1,
        "{}",
        tr("Expected one XML document element")
    );
    let index = roots[0];
    let root = document[index].as_element().unwrap();
    ensure!(
        root.name == "database" && root.namespace.is_none(),
        "{}",
        tr("Unexpected XML document")
    );
    Ok((document, index))
}

pub(super) fn attr(element: &Element, key: &str) -> String {
    element.attributes.get(key).cloned().unwrap_or_default()
}
pub(super) fn flag(element: &Element, key: &str) -> bool {
    element
        .attributes
        .get(key)
        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
}
pub(super) fn text(element: &Element) -> String {
    element
        .children
        .iter()
        .take_while(|node| !matches!(node, XMLNode::Element(_)))
        .filter_map(|node| match node {
            XMLNode::Text(s) | XMLNode::CData(s) => Some(s.as_str()),
            _ => None,
        })
        .collect()
}
pub(super) fn known(element: &Element, name: &str) -> bool {
    element.name == name && element.namespace.is_none() && element.prefix.is_none()
}
pub(super) fn children<'a>(
    element: &'a Element,
    name: &'a str,
) -> impl Iterator<Item = &'a Element> {
    element
        .children
        .iter()
        .filter_map(XMLNode::as_element)
        .filter(move |e| known(e, name))
}

pub(super) fn set_text(element: &mut Element, value: &str) {
    // Replace the element's leading text, retaining nested unknown nodes and tails.
    let end = element
        .children
        .iter()
        .position(|node| matches!(node, XMLNode::Element(_)))
        .unwrap_or(element.children.len());
    let mut insertion = None;
    let mut index = 0;
    while index < end.min(element.children.len()) {
        if matches!(
            element.children[index],
            XMLNode::Text(_) | XMLNode::CData(_)
        ) {
            if insertion.is_none() {
                insertion = Some(index);
            }
            let mut removed = element.children.remove(index);
            wipe_node(&mut removed);
        } else {
            index += 1;
        }
        // Stop when removal reaches the first nested element.
        if element
            .children
            .get(index)
            .is_some_and(|n| matches!(n, XMLNode::Element(_)))
        {
            break;
        }
    }
    element
        .children
        .insert(insertion.unwrap_or(0), XMLNode::Text(value.to_owned()));
}

pub(super) fn stamp(element: &mut Element) {
    let old = element
        .attributes
        .get("time_stamp")
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let next = now.max(old.saturating_add(2));
    if element
        .attributes
        .get("first_stamp")
        .is_none_or(String::is_empty)
    {
        let first = element
            .attributes
            .get("prev_stamp")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| {
                if old == 0 {
                    next.to_string()
                } else {
                    old.to_string()
                }
            });
        element.attributes.insert("first_stamp".into(), first);
    }
    element
        .attributes
        .insert("time_stamp".into(), next.to_string());
}

pub(super) fn write_document(
    document: &[XMLNode],
    output: &mut impl Write,
    formatted: bool,
) -> Result<()> {
    let mut first = true;
    for node in document {
        if formatted {
            if matches!(node, XMLNode::Text(text) if text.trim().is_empty()) {
                continue;
            }
            if !first {
                writeln!(output)?;
            }
            first = false;
        }
        match node {
            XMLNode::Element(e) => e.write_with_config(
                &mut *output,
                EmitterConfig::new()
                    .write_document_declaration(false)
                    .autopad_comments(false),
            )?,
            XMLNode::Comment(s) => write!(output, "<!--{}-->", s)?,
            XMLNode::ProcessingInstruction(name, data) => {
                write!(output, "<?{}", name)?;
                if let Some(s) = data {
                    write!(output, " {}", s)?;
                }
                write!(output, "?>")?;
            }
            XMLNode::Text(s) => output.write_all(s.as_bytes())?,
            XMLNode::CData(s) => write!(output, "<![CDATA[{}]]>", s)?,
        }
    }
    if formatted {
        writeln!(output)?;
    }
    Ok(())
}

pub(super) fn wipe_element(element: &mut Element) {
    for value in element.attributes.values_mut() {
        value.zeroize();
    }
    for child in &mut element.children {
        wipe_node(child);
    }
}
pub(super) fn wipe_node(node: &mut XMLNode) {
    match node {
        XMLNode::Element(e) => wipe_element(e),
        XMLNode::Text(s) | XMLNode::CData(s) | XMLNode::Comment(s) => s.zeroize(),
        XMLNode::ProcessingInstruction(s, data) => {
            s.zeroize();
            if let Some(data) = data {
                data.zeroize();
            }
        }
    }
}
pub(super) fn wipe_document(document: &mut [XMLNode]) {
    for node in document {
        wipe_node(node);
    }
}
