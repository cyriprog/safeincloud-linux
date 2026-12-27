use super::{
    xml::{known, wipe_node, write_document},
    Vault,
};
use crate::services::i18n::tr;
use anyhow::{ensure, Context, Result};
use std::path::Path;
use xmltree::{Element, XMLNode};
use zeroize::Zeroize;

#[cfg(debug_assertions)]
#[derive(Clone, Copy)]
enum ExportContext {
    Document,
    Database,
    Card,
    Label,
    Field,
    LabelId,
    History,
    Unknown,
}

#[cfg(debug_assertions)]
fn redact_node(node: &mut XMLNode, context: ExportContext) {
    const REDACTED: &str = "[REDACTED]";
    match node {
        XMLNode::Element(element) => {
            let context = if element.name == "history" {
                ExportContext::History
            } else {
                context
            };
            for (name, value) in &mut element.attributes {
                let keep = !matches!(context, ExportContext::History)
                    && (matches!(name.rsplit(':').next(), Some("id" | "autofill" | "color"))
                        || match context {
                            ExportContext::Card => matches!(name.as_str(), "id" | "title"),
                            ExportContext::Label => matches!(name.as_str(), "id" | "name"),
                            ExportContext::Field => matches!(name.as_str(), "name" | "type"),
                            _ => false,
                        }
                        || (matches!(context, ExportContext::Card | ExportContext::Label)
                            && matches!(
                                name.as_str(),
                                "archived" | "deleted" | "template" | "star"
                            )
                            && (value.eq_ignore_ascii_case("true")
                                || value.eq_ignore_ascii_case("false"))));
                if !keep {
                    value.zeroize();
                    value.push_str(REDACTED);
                }
            }
            let mut leading = true;
            for child in &mut element.children {
                if child.as_element().is_some() {
                    leading = false;
                }
                let child_context = match child.as_element() {
                    _ if matches!(context, ExportContext::History) => ExportContext::History,
                    Some(e) if matches!(context, ExportContext::Database) && known(e, "card") => {
                        ExportContext::Card
                    }
                    Some(e) if matches!(context, ExportContext::Database) && known(e, "label") => {
                        ExportContext::Label
                    }
                    Some(e) if matches!(context, ExportContext::Card) && known(e, "field") => {
                        ExportContext::Field
                    }
                    Some(e) if matches!(context, ExportContext::Card) && known(e, "label_id") => {
                        ExportContext::LabelId
                    }
                    None if matches!(context, ExportContext::Database | ExportContext::Card) => {
                        context
                    }
                    _ => ExportContext::Unknown,
                };
                if matches!(context, ExportContext::LabelId)
                    && leading
                    && matches!(child, XMLNode::Text(_) | XMLNode::CData(_))
                {
                    continue;
                }
                redact_node(child, child_context);
            }
        }
        XMLNode::Text(value) => {
            if !matches!(
                context,
                ExportContext::Document | ExportContext::Database | ExportContext::Card
            ) || !value.trim().is_empty()
            {
                value.zeroize();
                value.push_str(REDACTED);
            }
        }
        XMLNode::CData(value) => {
            value.zeroize();
            value.push_str(REDACTED);
        }
        XMLNode::Comment(value) => {
            value.zeroize();
            value.push_str(REDACTED);
        }
        XMLNode::ProcessingInstruction(_, data) => {
            if let Some(value) = data {
                value.zeroize();
                value.push_str(REDACTED);
            }
        }
    }
}

#[cfg(debug_assertions)]
fn indent_export(element: &mut Element, depth: usize) {
    if element.name == "history" {
        return;
    }
    for child in &mut element.children {
        if let Some(child) = child.as_mut_element() {
            indent_export(child, depth + 1);
        }
    }
    if matches!(element.name.as_str(), "field" | "notes" | "label_id")
        || !element.children.iter().any(|child| {
            matches!(
                child,
                XMLNode::Element(_) | XMLNode::Comment(_) | XMLNode::ProcessingInstruction(_, _)
            )
        })
        || !element.children.iter().all(|child| match child {
            XMLNode::Text(value) => value.trim().is_empty(),
            XMLNode::CData(_) => false,
            _ => true,
        })
    {
        return;
    }
    let mut formatted = Vec::new();
    for mut child in std::mem::take(&mut element.children) {
        if matches!(&child, XMLNode::Text(value) if value.trim().is_empty()) {
            wipe_node(&mut child);
            continue;
        }
        formatted.push(XMLNode::Text(format!("\n{}", "  ".repeat(depth + 1))));
        formatted.push(child);
    }
    formatted.push(XMLNode::Text(format!("\n{}", "  ".repeat(depth))));
    element.children = formatted;
}

impl Vault {
    #[cfg(debug_assertions)]
    pub fn export_redacted(&self, destination: &Path) -> Result<()> {
        let mut saved = Self::open(&self.path, &self.password)
            .context(tr("Cannot open the saved database for export"))?;
        let destination_exists = match std::fs::symlink_metadata(destination) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "{}",
                    tr("The export destination must be a regular file, not a symbolic link.")
                );
                let source = std::fs::metadata(&self.path)
                    .context(tr("Cannot inspect the saved database"))?;
                #[cfg(unix)]
                let is_source = {
                    use std::os::unix::fs::MetadataExt;
                    metadata.dev() == source.dev() && metadata.ino() == source.ino()
                };
                #[cfg(not(unix))]
                let is_source = {
                    let _ = source;
                    destination.canonicalize()? == self.path.canonicalize()?
                };
                ensure!(
                    !is_source,
                    "{}",
                    tr("Cannot replace the database with an XML export.")
                );
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context(tr("Cannot inspect the export destination")),
        };
        for (index, node) in saved.document.iter_mut().enumerate() {
            let context = if index == saved.root_index {
                ExportContext::Database
            } else {
                ExportContext::Document
            };
            redact_node(node, context);
        }
        indent_export(saved.root_mut(), 0);
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temporary = tempfile::Builder::new()
            .prefix(".safeincloud-export-")
            .tempfile_in(parent)
            .context(tr("Cannot create the export file"))?;
        write_document(&saved.document, &mut temporary, true)
            .context(tr("Cannot write the export"))?;
        temporary
            .as_file()
            .sync_all()
            .context(tr("Cannot write the export"))?;
        let result = if destination_exists {
            temporary.persist(destination)
        } else {
            temporary.persist_noclobber(destination)
        };
        result
            .map_err(|error| error.error)
            .context(tr("Cannot write the export"))?;
        Ok(())
    }
}
