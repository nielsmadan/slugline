//! Readers for each agent's native session store.

pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod cursor;
pub mod devin;
pub mod droid;
pub mod jsonl;
pub mod opencode;
pub mod pi;
pub mod sqlite;
mod state;
pub(crate) mod value;

pub use state::*;

use crate::{Agent, DiscoveryContext, Entry, EntryOrigin, Kind, Result, Session, TitleOrigin};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub(crate) fn derive_title(session: &mut Session, entry: &Entry) {
    let eligible = entry.role == "user"
        && entry.kind == Kind::Message
        && !matches!(
            entry.origin,
            EntryOrigin::System | EntryOrigin::Peer | EntryOrigin::ToolResult
        )
        && !(entry.origin == EntryOrigin::Command
            && entry.subtype.as_deref() == Some("command_output"));
    if session.title.is_none() && eligible {
        session.title = Some(
            entry
                .text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(120)
                .collect(),
        );
        session.title_origin = Some(TitleOrigin::Derived);
    }
}

/// One agent's session store.
pub trait Source: Send + Sync {
    fn agent(&self) -> Agent;
    fn discover(&self, ctx: &DiscoveryContext) -> Result<Discovery> {
        self.discover_with(ctx, None)
    }
    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery>;
    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession>;
    fn content_hashes(&self, _sessions: &[&RawSession]) -> Result<BTreeMap<String, String>> {
        Ok(BTreeMap::new())
    }
    fn transcript<'a>(&self, _raw: &'a RawSession) -> Option<&'a Path> {
        None
    }
    fn drifted(&self, _raw: &RawSession) -> bool {
        false
    }
}

/// Fingerprints files by device, inode, length and timestamps; a missing file is `missing`.
pub fn fingerprint_paths(paths: &[PathBuf]) -> Result<Fingerprint> {
    value::fingerprint(paths)
}

pub fn registry(ctx: &DiscoveryContext) -> Vec<Box<dyn Source>> {
    registry_at(ctx, None)
}

pub fn registry_in(ctx: &DiscoveryContext, staging: &Path) -> Vec<Box<dyn Source>> {
    registry_at(ctx, Some(staging))
}

pub fn source_for(ctx: &DiscoveryContext, agent: Agent) -> Option<Box<dyn Source>> {
    registry(ctx)
        .into_iter()
        .find(|source| source.agent() == agent)
}

pub fn source_for_in(
    ctx: &DiscoveryContext,
    agent: Agent,
    staging: &Path,
) -> Option<Box<dyn Source>> {
    registry_in(ctx, staging)
        .into_iter()
        .find(|source| source.agent() == agent)
}

fn registry_at(ctx: &DiscoveryContext, staging: Option<&Path>) -> Vec<Box<dyn Source>> {
    let antigravity = staging.map_or_else(
        || antigravity::Antigravity::new(ctx),
        |path| antigravity::Antigravity::with_staging(ctx, path),
    );
    let cursor = staging.map_or_else(
        || cursor::Cursor::new(ctx),
        |path| cursor::Cursor::with_staging(ctx, path),
    );
    let devin = staging.map_or_else(|| devin::Devin::new(ctx), devin::Devin::with_staging);
    let opencode = staging.map_or_else(
        || opencode::Opencode::new(ctx),
        opencode::Opencode::with_staging,
    );
    vec![
        Box::new(antigravity),
        Box::new(claude::Claude::new(ctx)),
        Box::new(codex::Codex::new(ctx)),
        Box::new(cursor),
        Box::new(devin),
        Box::new(droid::Droid::new(ctx)),
        Box::new(opencode),
        Box::new(pi::Pi::new(ctx)),
    ]
}
