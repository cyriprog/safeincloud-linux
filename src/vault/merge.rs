use super::{attachments, attr, children, flag, known, text, wipe_node, Attachment, Field, Vault};
use crate::services::i18n::tr;
use anyhow::{bail, ensure, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use xmltree::{Element, XMLNode};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeChoice {
    Local,
    Remote,
}

#[derive(Clone)]
pub struct MergeItem {
    pub kind: String,
    pub title: String,
    pub archived: bool,
    pub deleted: bool,
    pub fields: Vec<Field>,
    pub notes: String,
    pub attachments: Vec<Attachment>,
}

impl Drop for MergeItem {
    fn drop(&mut self) {
        self.title.zeroize();
        self.notes.zeroize();
        for field in &mut self.fields {
            field.value.zeroize();
        }
        for attachment in &mut self.attachments {
            attachment.name.zeroize();
        }
    }
}

#[derive(Clone)]
pub struct MergeConflict {
    pub id: String,
    pub local: Option<MergeItem>,
    pub remote: Option<MergeItem>,
}

pub(crate) enum MergeOutcome {
    Merged(Vault),
    Conflicts(Vec<MergeConflict>),
}

fn items(root: &Element) -> Result<BTreeMap<String, &Element>> {
    let mut result = BTreeMap::new();
    for element in root.children.iter().filter_map(XMLNode::as_element) {
        if !["card", "label", "ghost"]
            .iter()
            .any(|name| known(element, name))
        {
            continue;
        }
        let id = attr(element, "id");
        let valid = id
            .parse::<i32>()
            .is_ok_and(|value| value > 0 && value.to_string() == id);
        ensure!(valid, "{}", tr("Cannot merge an item with an invalid ID."));
        ensure!(
            result.insert(id, element).is_none(),
            "{}",
            tr("Cannot merge duplicate item IDs.")
        );
    }
    for element in root.children.iter().filter_map(XMLNode::as_element) {
        if !["card", "label", "ghost"]
            .iter()
            .any(|name| known(element, name))
        {
            ensure!(
                !result.contains_key(&attr(element, "id")),
                "{}",
                tr("Cannot merge duplicate item IDs.")
            );
        }
    }
    Ok(result)
}

fn is_item(node: &XMLNode) -> bool {
    node.as_element().is_some_and(|element| {
        ["card", "label", "ghost"]
            .iter()
            .any(|name| known(element, name))
    })
}

fn descriptor(element: Option<&&Element>) -> Option<MergeItem> {
    element.map(|element| MergeItem {
        kind: element.name.clone(),
        title: if known(element, "card") {
            attr(element, "title")
        } else if known(element, "label") {
            attr(element, "name")
        } else {
            String::new()
        },
        archived: flag(element, "archived"),
        deleted: flag(element, "deleted"),
        fields: children(element, "field")
            .map(|field| Field {
                name: attr(field, "name"),
                kind: attr(field, "type"),
                password: flag(field, "password"),
                value: text(field),
            })
            .collect(),
        notes: children(element, "notes")
            .next()
            .map(text)
            .unwrap_or_default(),
        attachments: attachments::list(element),
    })
}

fn same_container(base: &Vault, local: &Vault, remote: &Vault) -> bool {
    fn same_root(left: &Element, right: &Element) -> bool {
        left.name == right.name
            && left.prefix == right.prefix
            && left.namespace == right.namespace
            && left.namespaces == right.namespaces
            && left.attributes == right.attributes
    }
    fn extra(vault: &Vault) -> Vec<&XMLNode> {
        vault
            .root()
            .children
            .iter()
            .filter(|node| !is_item(node))
            .collect()
    }
    fn outer(vault: &Vault) -> Vec<&XMLNode> {
        vault
            .document
            .iter()
            .enumerate()
            .filter_map(|(index, node)| (index != vault.root_index).then_some(node))
            .collect()
    }
    same_root(base.root(), local.root())
        && same_root(base.root(), remote.root())
        && extra(base) == extra(local)
        && extra(base) == extra(remote)
        && outer(base) == outer(local)
        && outer(base) == outer(remote)
}

impl Vault {
    pub(crate) fn merge_versions(
        &self,
        base_bytes: &[u8],
        remote_bytes: &[u8],
        choices: &HashMap<String, MergeChoice>,
    ) -> Result<MergeOutcome> {
        ensure!(!self.dirty, "{}", tr("Save changes before merging."));
        let base = Vault::from_encrypted(&self.path, base_bytes, &self.password)?;
        let remote = Vault::from_encrypted(&self.path, remote_bytes, &self.password)?;
        ensure!(
            self.version == base.version && self.version == remote.version,
            "{}",
            tr("Cannot merge databases with different encryption strategies.")
        );
        ensure!(
            same_container(&base, self, &remote),
            "{}",
            tr("Cannot automatically merge database-level changes.")
        );
        let base_items = items(base.root())?;
        let local_items = items(self.root())?;
        let remote_items = items(remote.root())?;
        let ids: BTreeSet<_> = base_items
            .keys()
            .chain(local_items.keys())
            .chain(remote_items.keys())
            .cloned()
            .collect();
        let mut selected = BTreeMap::new();
        let mut conflicts = Vec::new();
        for id in ids {
            let base_item = base_items.get(&id);
            let local_item = local_items.get(&id);
            let remote_item = remote_items.get(&id);
            let existing_cards = [base_item, local_item, remote_item]
                .into_iter()
                .all(|item| item.is_some_and(|element| known(element, "card")));
            let chosen = if local_item == remote_item {
                Some(local_item)
            } else if existing_cards && local_item == base_item {
                Some(remote_item)
            } else if existing_cards && remote_item == base_item {
                Some(local_item)
            } else {
                None
            };
            let chosen = match chosen {
                Some(value) => value,
                None => match choices.get(&id) {
                    Some(MergeChoice::Local) => local_item,
                    Some(MergeChoice::Remote) => remote_item,
                    None => {
                        conflicts.push(MergeConflict {
                            id: id.clone(),
                            local: descriptor(local_item),
                            remote: descriptor(remote_item),
                        });
                        continue;
                    }
                },
            };
            selected.insert(id, chosen.copied());
        }
        if !conflicts.is_empty() {
            return Ok(MergeOutcome::Conflicts(conflicts));
        }
        if choices.keys().any(|id| !selected.contains_key(id)) {
            bail!("{}", tr("The conflict selection is no longer valid."));
        }
        let mut merged = Vault::from_encrypted(&self.path, &self.encrypted()?, &self.password)?;
        merged.snapshot = self.snapshot;
        let root = merged.root_mut();
        let mut retained = BTreeSet::new();
        let mut index = 0;
        while index < root.children.len() {
            if !is_item(&root.children[index]) {
                index += 1;
                continue;
            }
            let id = attr(root.children[index].as_element().unwrap(), "id");
            let choice = selected.get(&id).unwrap();
            if let Some(element) = choice {
                let mut old = std::mem::replace(
                    &mut root.children[index],
                    XMLNode::Element((*element).clone()),
                );
                wipe_node(&mut old);
                retained.insert(id);
                index += 1;
            } else {
                let mut old = root.children.remove(index);
                wipe_node(&mut old);
            }
        }
        for element in children(remote.root(), "card")
            .chain(children(remote.root(), "label"))
            .chain(children(remote.root(), "ghost"))
        {
            let id = attr(element, "id");
            if !retained.contains(&id) {
                if let Some(Some(chosen)) = selected.get(&id) {
                    root.children.push(XMLNode::Element((*chosen).clone()));
                }
            }
        }
        merged.dirty = true;
        Ok(MergeOutcome::Merged(merged))
    }
}
