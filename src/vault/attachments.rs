use super::{attr, children, flag, known, text, wipe_node, Field, Vault, MAX_XML};
use crate::services::i18n::tr;
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use std::{collections::HashSet, io::Write, path::Path};
use xmltree::{Element, XMLNode};
use zeroize::Zeroizing;

pub const MAX_ATTACHMENT: usize = MAX_XML;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub index: usize,
    pub name: String,
    pub supported: bool,
}

#[derive(Clone)]
pub enum AttachmentEdit {
    Add {
        name: String,
        data: Zeroizing<Vec<u8>>,
    },
    Replace {
        index: usize,
        name: String,
        data: Zeroizing<Vec<u8>>,
    },
    Remove {
        index: usize,
    },
}

fn inline(element: &Element) -> bool {
    element.attributes.len() == 1
        && element.attributes.contains_key("name")
        && element
            .children
            .iter()
            .all(|node| matches!(node, XMLNode::Text(_) | XMLNode::CData(_)))
}

pub(super) fn list(card: &Element) -> Vec<Attachment> {
    children(card, "file")
        .enumerate()
        .map(|(index, file)| Attachment {
            index,
            name: attr(file, "name"),
            supported: inline(file),
        })
        .collect()
}

fn decode(file: &Element) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(inline(file), "{}", tr("This attachment is not supported."));
    let value = Zeroizing::new(text(file));
    let encoded = Zeroizing::new(
        value
            .chars()
            .filter(|character| !character.is_ascii_whitespace())
            .collect::<String>(),
    );
    let compressed = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .context(tr("Invalid attachment encoding."))?,
    );
    let mut decoder = Decompress::new(true);
    let mut output = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 65536]);
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder
            .decompress(
                &compressed[before_in as usize..],
                &mut *chunk,
                FlushDecompress::None,
            )
            .context(tr("Invalid compressed attachment."))?;
        let produced = (decoder.total_out() - before_out) as usize;
        ensure!(
            output.len() + produced <= MAX_ATTACHMENT,
            "{}",
            tr("Attachment exceeds the size limit.")
        );
        output.extend_from_slice(&chunk[..produced]);
        if status == Status::StreamEnd {
            ensure!(
                decoder.total_in() as usize == compressed.len(),
                "{}",
                tr("Invalid compressed attachment.")
            );
            return Ok(output);
        }
        ensure!(
            decoder.total_in() > before_in || produced > 0,
            "{}",
            tr("Truncated compressed attachment.")
        );
    }
}

fn validate_input(name: &str, data: &[u8]) -> Result<()> {
    ensure!(!name.is_empty(), "{}", tr("Attachment name is empty."));
    ensure!(
        data.len() <= MAX_ATTACHMENT,
        "{}",
        tr("Attachment exceeds the size limit.")
    );
    Ok(())
}

fn encode(name: &str, data: &[u8]) -> Result<Element> {
    validate_input(name, data)?;
    let mut compressed = Zeroizing::new(Vec::new());
    let mut encoder = ZlibEncoder::new(&mut *compressed, Compression::default());
    encoder.write_all(data)?;
    encoder.finish()?;
    let mut file = Element::new("file");
    file.attributes.insert("name".into(), name.into());
    file.children
        .push(XMLNode::Text(STANDARD.encode(&*compressed)));
    Ok(file)
}

impl Vault {
    fn unique_card(&self, card_id: &str) -> Result<&Element> {
        let mut matches = children(self.root(), "card")
            .filter(|card| card.attributes.get("id").is_some_and(|id| id == card_id));
        let card = matches
            .next()
            .ok_or_else(|| anyhow!("{}", tr("Card no longer exists")))?;
        ensure!(
            matches.next().is_none(),
            "{}",
            tr("Multiple cards have the same ID.")
        );
        Ok(card)
    }

    pub fn card_revision(&self, card_id: &str) -> Result<[u8; 32]> {
        let mut serialized = Zeroizing::new(Vec::new());
        self.unique_card(card_id)?.write(&mut *serialized)?;
        Ok(super::digest(&serialized))
    }

    pub fn card_is_passkey(&self, card_id: &str) -> Result<bool> {
        Ok(super::is_passkey(self.unique_card(card_id)?))
    }

    pub fn attachment_data(&self, card_id: &str, index: usize) -> Result<Zeroizing<Vec<u8>>> {
        let card = self.unique_card(card_id)?;
        let file = children(card, "file")
            .nth(index)
            .ok_or_else(|| anyhow!("{}", tr("Attachment no longer exists.")))?;
        decode(file)
    }

    pub fn export_attachment(&self, card_id: &str, index: usize, destination: &Path) -> Result<()> {
        let contents = self.attachment_data(card_id, index)?;
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temporary = tempfile::Builder::new()
            .prefix(".safeincloud-attachment-")
            .tempfile_in(parent)
            .context(tr("Cannot create the attachment export."))?;
        temporary
            .write_all(&contents)
            .context(tr("Cannot write the attachment export."))?;
        temporary
            .as_file()
            .sync_all()
            .context(tr("Cannot write the attachment export."))?;
        temporary
            .persist_noclobber(destination)
            .map_err(|error| error.error)
            .context(tr(
                "Cannot export the attachment; the destination may already exist.",
            ))?;
        Ok(())
    }

    pub fn upsert_with_attachments(
        &mut self,
        id: Option<&str>,
        title: &str,
        fields: &[Field],
        notes: &str,
        edits: &[AttachmentEdit],
    ) -> Result<String> {
        let total = edits.iter().try_fold(0usize, |total, edit| {
            let size = match edit {
                AttachmentEdit::Add { data, .. } | AttachmentEdit::Replace { data, .. } => {
                    data.len()
                }
                AttachmentEdit::Remove { .. } => 0,
            };
            total
                .checked_add(size)
                .ok_or_else(|| anyhow!("{}", tr("Attachment exceeds the size limit.")))
        })?;
        ensure!(
            total <= MAX_ATTACHMENT,
            "{}",
            tr("Attachment exceeds the size limit.")
        );
        let mut candidate = Self {
            path: self.path.clone(),
            dirty: self.dirty,
            last_backup: self.last_backup.clone(),
            password: self.password.clone(),
            version: self.version,
            document: self.document.clone(),
            root_index: self.root_index,
            snapshot: self.snapshot,
        };
        if let Some(id) = id {
            candidate.unique_card(id)?;
            ensure!(
                !flag(candidate.card_mut(id)?, "deleted"),
                "{}",
                tr("Trash entries are read-only.")
            );
        }
        let ident = candidate.upsert(id, title, fields, notes)?;
        let card = candidate.card_mut(&ident)?;
        let positions: Vec<_> = card
            .children
            .iter()
            .enumerate()
            .filter_map(|(position, node)| {
                node.as_element()
                    .filter(|element| known(element, "file"))
                    .map(|_| position)
            })
            .collect();
        let mut seen = HashSet::new();
        let mut replacements = Vec::new();
        for edit in edits {
            match edit {
                AttachmentEdit::Add { name, data } => validate_input(name, data)?,
                AttachmentEdit::Replace { index, name, data } => {
                    validate_input(name, data)?;
                    ensure!(
                        seen.insert(*index),
                        "{}",
                        tr("Attachment was changed more than once.")
                    );
                    let position = *positions
                        .get(*index)
                        .ok_or_else(|| anyhow!("{}", tr("Attachment no longer exists.")))?;
                    decode(card.children[position].as_element().unwrap())?;
                    replacements.push((position, edit));
                }
                AttachmentEdit::Remove { index } => {
                    ensure!(
                        seen.insert(*index),
                        "{}",
                        tr("Attachment was changed more than once.")
                    );
                    let position = *positions
                        .get(*index)
                        .ok_or_else(|| anyhow!("{}", tr("Attachment no longer exists.")))?;
                    decode(card.children[position].as_element().unwrap())?;
                    replacements.push((position, edit));
                }
            }
        }
        replacements.sort_unstable_by_key(|(position, _)| std::cmp::Reverse(*position));
        for (position, edit) in replacements {
            let replacement = match edit {
                AttachmentEdit::Replace { name, data, .. } => Some(encode(name, data)?),
                AttachmentEdit::Remove { .. } => None,
                AttachmentEdit::Add { .. } => unreachable!(),
            };
            let mut removed = card.children.remove(position);
            wipe_node(&mut removed);
            if let Some(file) = replacement {
                card.children.insert(position, XMLNode::Element(file));
            }
        }
        for edit in edits {
            if let AttachmentEdit::Add { name, data } = edit {
                card.children.push(XMLNode::Element(encode(name, data)?));
            }
        }
        candidate.encrypted()?;
        std::mem::swap(&mut self.document, &mut candidate.document);
        self.root_index = candidate.root_index;
        self.dirty = true;
        Ok(ident)
    }
}
