use super::{native, proto::Message, valid_id};
use crate::{
    Agent, Result, SessionKey,
    sources::{ConversationLinks, Fingerprint},
};
use rusqlite::Connection;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub(super) const MAX_LINEAGE: usize = 64;
/// Raise this when the same database would yield other links, also through a change to
/// `native::trajectory`, `Message` or `valid_id`.
const LINKS_VERSION: u32 = 1;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Lineage {
    pub(crate) parent: Option<String>,
    pub(crate) root: Option<String>,
}

pub(super) fn linked_id<'a>(id: &str, value: &'a str) -> Option<&'a str> {
    (value != id && valid_id(value)).then_some(value)
}

const fn key(id: String) -> SessionKey {
    SessionKey {
        agent: Agent::Antigravity,
        id,
    }
}

impl Lineage {
    pub(super) fn decode(id: &str, metadata: &Message<'_>) -> Result<Self> {
        let link = |field| {
            metadata
                .text(field)
                .map(|value| value.and_then(|s| linked_id(id, s)).map(str::to_owned))
        };
        Ok(Self {
            parent: link(6)?,
            root: link(5)?,
        })
    }

    pub(crate) fn read(connection: &Connection, id: &str) -> Result<Self> {
        Ok(
            native::trajectory(connection, &[5, 6], |metadata| Self::decode(id, metadata))?
                .unwrap_or_default(),
        )
    }

    pub(super) fn from_saved(
        id: &str,
        database: &Path,
        current: &Fingerprint,
        saved: ConversationLinks,
    ) -> Option<Self> {
        let linked = |link: &Option<SessionKey>| {
            link.as_ref().is_none_or(|key| {
                key.agent == Agent::Antigravity && linked_id(id, &key.id).is_some()
            })
        };
        (saved.version == LINKS_VERSION
            && saved.key == key(id.into())
            && saved.database == database
            && saved.fingerprint == *current
            && linked(&saved.parent)
            && linked(&saved.root))
        .then(|| Self {
            parent: saved.parent.map(|key| key.id),
            root: saved.root.map(|key| key.id),
        })
    }

    pub(super) fn into_saved(
        self,
        id: String,
        database: PathBuf,
        fingerprint: Fingerprint,
    ) -> ConversationLinks {
        ConversationLinks {
            version: LINKS_VERSION,
            key: key(id),
            database,
            fingerprint,
            parent: self.parent.map(key),
            root: self.root.map(key),
        }
    }

    pub(crate) fn with_index(mut self, parent: Option<String>) -> Self {
        self.parent = parent.or(self.parent);
        self
    }
}

pub(crate) fn visible_lineage<E>(
    id: &str,
    mut read: impl FnMut(&str) -> std::result::Result<Lineage, E>,
    listed: impl Fn(&str) -> bool,
    invalid: impl FnOnce() -> E,
) -> std::result::Result<Option<Lineage>, E> {
    let lineage = read(id)?;
    let mut next = lineage.clone();
    let mut seen = BTreeSet::from([id.to_owned()]);
    loop {
        let root_listed = next.root.as_deref().is_some_and(&listed);
        let parent_listed = next.parent.as_deref().is_some_and(&listed);
        if root_listed || parent_listed {
            return Ok(None);
        }
        let Some(parent) = next.parent else {
            return Ok(Some(lineage));
        };
        if seen.len() > MAX_LINEAGE || !seen.insert(parent.clone()) {
            return Err(invalid());
        }
        next = read(&parent)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_links_need_both_fields() {
        let fingerprint = Fingerprint {
            signature: "current".into(),
            title_mark: None,
        };
        let links = Lineage::default().into_saved("leaf".into(), "leaf.db".into(), fingerprint);
        let whole = serde_json::to_value(&links).unwrap();
        let read = |value| serde_json::from_value::<ConversationLinks>(value);
        assert_eq!(read(whole.clone()).unwrap(), links);
        for field in ["parent", "root"] {
            let mut damaged = whole.clone();
            damaged.as_object_mut().unwrap().remove(field).unwrap();
            assert!(read(damaged).is_err(), "{field}");
        }
    }

    #[test]
    fn saved_links_must_fit_the_conversation_and_its_database() {
        type Damage = fn(&mut ConversationLinks);
        let database = Path::new("/store/leaf.db");
        let current = Fingerprint {
            signature: "current".into(),
            title_mark: None,
        };
        let links = Lineage {
            parent: Some("middle".into()),
            root: Some("top".into()),
        };
        let saved = links
            .clone()
            .into_saved("leaf".into(), database.into(), current.clone());
        let read = |saved| Lineage::from_saved("leaf", database, &current, saved);
        assert!(read(saved.clone()) == Some(links));
        let cases: [(&str, Damage); 9] = [
            ("version", |links| links.version += 1),
            ("agent", |links| links.key.agent = Agent::Codex),
            ("id", |links| links.key.id = "other".into()),
            ("database", |links| links.database.push("other")),
            ("fingerprint", |links| links.fingerprint.signature.clear()),
            ("empty parent", |links| {
                links.parent = Some(key(String::new()));
            }),
            ("invalid parent", |links| {
                links.parent = Some(key("a/b".into()));
            }),
            ("parent of another agent", |links| {
                links.parent.as_mut().unwrap().agent = Agent::Codex;
            }),
            ("own root", |links| links.root = Some(key("leaf".into()))),
        ];
        for (name, damage) in cases {
            let mut damaged = saved.clone();
            damage(&mut damaged);
            assert!(read(damaged).is_none(), "{name}");
        }
    }
}
