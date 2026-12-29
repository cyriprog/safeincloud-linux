//! SafeInCloud's legacy two-layer encrypted database and lossless XML editing.
//!
//! Format interoperability is based on Max Schmitt's MIT-licensed
//! golang-safe-in-cloud. See THIRD_PARTY_LICENSE. CBC provides no authenticity.
use crate::services::i18n::tr;
use anyhow::{anyhow, Result};
use rand::{rngs::OsRng, Rng};
use std::path::{Path, PathBuf};
use xmltree::{Element, XMLNode};
use zeroize::Zeroizing;

mod attachments;
mod expiration;
#[cfg(debug_assertions)]
mod export;
mod format;
mod merge;
mod model;
mod storage;
mod xml;

pub use attachments::{Attachment, AttachmentEdit, MAX_ATTACHMENT};
use expiration::{expiration_for_card, unix_time_millis};
pub use format::{decrypt, encrypt};
pub(crate) use merge::MergeOutcome;
pub use merge::{MergeChoice, MergeConflict, MergeItem};
pub use model::{Card, Expiration, ExpirationStatus, Field, Label};
use storage::{digest, read_bounded};
use xml::{
    attr, children, flag, known, parse_document, set_text, stamp, text, wipe_document,
    wipe_element, wipe_node,
};

pub const MAX_FILE: usize = 32 * 1024 * 1024;
pub const MAX_XML: usize = 64 * 1024 * 1024;

pub struct Vault {
    pub path: PathBuf,
    pub dirty: bool,
    pub last_backup: Option<PathBuf>,
    password: Zeroizing<String>,
    version: u8,
    document: Vec<XMLNode>,
    root_index: usize,
    snapshot: [u8; 32],
}

fn is_passkey(card: &Element) -> bool {
    card.attributes
        .get("type")
        .is_some_and(|kind| kind == "passkey")
}

impl Vault {
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        Self::from_encrypted(path.as_ref(), &read_bounded(path.as_ref())?, password)
    }
    pub fn from_encrypted(path: impl AsRef<Path>, data: &[u8], password: &str) -> Result<Self> {
        let xml = Zeroizing::new(decrypt(data, password)?);
        let (document, root_index) = parse_document(&xml)?;
        Ok(Self {
            path: path.as_ref().to_path_buf(),
            dirty: false,
            last_backup: None,
            password: Zeroizing::new(password.to_owned()),
            version: data[2],
            document,
            root_index,
            snapshot: digest(data),
        })
    }
    fn root(&self) -> &Element {
        self.document[self.root_index].as_element().unwrap()
    }
    fn root_mut(&mut self) -> &mut Element {
        self.document[self.root_index].as_mut_element().unwrap()
    }
    fn card_mut(&mut self, id: &str) -> Result<&mut Element> {
        self.root_mut()
            .children
            .iter_mut()
            .filter_map(XMLNode::as_mut_element)
            .find(|e| known(e, "card") && e.attributes.get("id").is_some_and(|value| value == id))
            .ok_or_else(|| anyhow!("{}", tr("Card no longer exists")))
    }
    fn cards_matching(&self, predicate: impl Fn(&Element) -> bool) -> Vec<Card> {
        self.cards_matching_at(predicate, unix_time_millis())
    }
    fn cards_matching_at(
        &self,
        predicate: impl Fn(&Element) -> bool,
        now_millis: i64,
    ) -> Vec<Card> {
        children(self.root(), "card")
            .filter(|e| predicate(e))
            .map(|e| Card {
                id: attr(e, "id"),
                title: attr(e, "title"),
                is_passkey: is_passkey(e),
                favorite: flag(e, "star"),
                archived: flag(e, "archived"),
                deleted: flag(e, "deleted"),
                fields: children(e, "field")
                    .map(|f| Field {
                        name: attr(f, "name"),
                        kind: attr(f, "type"),
                        password: flag(f, "password"),
                        value: text(f),
                    })
                    .collect(),
                expiration: expiration_for_card(e, now_millis),
                notes: children(e, "notes").next().map(text).unwrap_or_default(),
                label_ids: children(e, "label_id").map(text).collect(),
                attachments: attachments::list(e),
            })
            .collect()
    }
    pub fn cards(&self) -> Vec<Card> {
        self.cards_matching(|e| !flag(e, "template") && !flag(e, "deleted") && !flag(e, "archived"))
    }
    pub fn archived_cards(&self) -> Vec<Card> {
        self.cards_matching(|e| !flag(e, "template") && !flag(e, "deleted") && flag(e, "archived"))
    }
    pub fn trashed_cards(&self) -> Vec<Card> {
        self.cards_matching(|e| flag(e, "deleted"))
    }
    pub fn expiring_cards(&self) -> Vec<Card> {
        self.expiring_cards_at(unix_time_millis())
    }
    fn expiring_cards_at(&self, now_millis: i64) -> Vec<Card> {
        self.cards_matching_at(
            |e| !flag(e, "template") && !flag(e, "deleted") && !flag(e, "archived"),
            now_millis,
        )
        .into_iter()
        .filter(|card| card.expiration.is_some())
        .collect()
    }
    pub fn labels(&self) -> Vec<Label> {
        children(self.root(), "label")
            .filter(|e| !flag(e, "deleted"))
            .map(|e| Label {
                id: attr(e, "id"),
                name: attr(e, "name"),
            })
            .collect()
    }
    pub fn upsert(
        &mut self,
        id: Option<&str>,
        title: &str,
        fields: &[Field],
        notes: &str,
    ) -> Result<String> {
        let ident = if let Some(id) = id {
            id.to_owned()
        } else {
            let ident = loop {
                let candidate = OsRng.gen_range(1..2_147_483_647u32).to_string();
                if !self
                    .root()
                    .children
                    .iter()
                    .filter_map(XMLNode::as_element)
                    .any(|e| e.attributes.get("id") == Some(&candidate))
                {
                    break candidate;
                }
            };
            let mut card = Element::new("card");
            card.attributes.insert("id".into(), ident.clone());
            card.attributes.insert("symbol".into(), "key".into());
            card.attributes.insert("color".into(), "gray".into());
            self.root_mut().children.push(XMLNode::Element(card));
            ident
        };
        let card = self.card_mut(&ident)?;
        card.attributes.insert("title".into(), title.into());
        let insertion = card
            .children
            .iter()
            .position(|n| n.as_element().is_some_and(|e| known(e, "field")))
            .unwrap_or(0);
        let mut existing: Vec<Element> = Vec::new();
        let mut retained = Vec::new();
        for node in std::mem::take(&mut card.children) {
            match node {
                XMLNode::Element(e) if known(&e, "field") => existing.push(e),
                other => retained.push(other),
            }
        }
        let mut replacements = Vec::new();
        for field in fields {
            let mut node = if let Some(i) = existing
                .iter()
                .position(|e| e.attributes.get("name") == Some(&field.name))
            {
                existing.remove(i)
            } else if !existing.is_empty() {
                existing.remove(0)
            } else {
                Element::new("field")
            };
            node.attributes.insert("name".into(), field.name.clone());
            node.attributes.insert("type".into(), field.kind.clone());
            if field.password && !flag(&node, "password") {
                node.attributes.insert("password".into(), "true".into());
            } else if !field.password && flag(&node, "password") {
                node.attributes.remove("password");
            }
            set_text(&mut node, &field.value);
            replacements.push(XMLNode::Element(node));
        }
        for mut discarded in existing {
            wipe_element(&mut discarded);
        }
        retained.splice(insertion..insertion, replacements);
        card.children = retained;
        if children(card, "notes").next().is_none() {
            card.children.push(XMLNode::Element(Element::new("notes")));
        }
        let note = card
            .children
            .iter_mut()
            .filter_map(XMLNode::as_mut_element)
            .find(|e| known(e, "notes"))
            .unwrap();
        set_text(note, notes);
        stamp(card);
        self.dirty = true;
        Ok(ident)
    }
    pub fn set_favorite(&mut self, id: &str, favorite: bool) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.insert("star".into(), favorite.to_string());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn delete(&mut self, id: &str) -> Result<()> {
        if flag(self.card_mut(id)?, "deleted") {
            return self.delete_card_and_add_ghost(id);
        }
        let card = self.card_mut(id)?;
        card.attributes.insert("deleted".into(), "true".into());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn archive(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("deleted");
        card.attributes.insert("archived".into(), "true".into());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn unarchive(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("archived");
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn restore(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("deleted");
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn empty_trash(&mut self) -> Result<usize> {
        let mut ids: Vec<_> = children(self.root(), "card")
            .filter(|card| flag(card, "deleted"))
            .map(|card| attr(card, "id"))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in &ids {
            self.delete_card_and_add_ghost(id)?;
        }
        Ok(ids.len())
    }
    fn delete_card_and_add_ghost(&mut self, id: &str) -> Result<()> {
        let matches_id = |node: &XMLNode| {
            node.as_element().is_some_and(|element| {
                (known(element, "card") || known(element, "ghost"))
                    && element
                        .attributes
                        .get("id")
                        .is_some_and(|value| value == id)
            })
        };
        let first = self
            .root()
            .children
            .iter()
            .position(matches_id)
            .ok_or_else(|| anyhow!("{}", tr("Card no longer exists")))?;
        let root = self.root_mut();
        let mut index = 0;
        let mut insertion = first;
        while index < root.children.len() {
            if matches_id(&root.children[index]) {
                let mut removed = root.children.remove(index);
                wipe_node(&mut removed);
                if index < insertion {
                    insertion -= 1;
                }
            } else {
                index += 1;
            }
        }
        let mut ghost = Element::new("ghost");
        ghost.attributes.insert("id".into(), id.into());
        stamp(&mut ghost);
        root.children
            .insert(insertion.min(root.children.len()), XMLNode::Element(ghost));
        self.dirty = true;
        Ok(())
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        wipe_document(&mut self.document);
    }
}

#[cfg(test)]
mod tests;
