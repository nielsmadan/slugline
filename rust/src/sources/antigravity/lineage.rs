use super::{native, proto::Message, valid_id};
use crate::Result;
use rusqlite::Connection;
use std::collections::BTreeSet;

pub(super) const MAX_LINEAGE: usize = 64;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Lineage {
    pub(crate) parent: Option<String>,
    pub(crate) root: Option<String>,
}

pub(super) fn linked_id<'a>(id: &str, value: &'a str) -> Option<&'a str> {
    (value != id && valid_id(value)).then_some(value)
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
