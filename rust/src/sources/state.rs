use crate::{Agent, Diagnostic, Result, Session, SessionKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Change-detection signature of a session's dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_mark: Option<String>,
}

/// A private copy of an agent database and its sidecars.
#[derive(Debug)]
pub struct PrivateSnapshot {
    pub directory: tempfile::TempDir,
    pub database: PathBuf,
}

/// A discovered session, ready to parse.
#[derive(Debug, Clone)]
pub struct RawSession {
    pub key: SessionKey,
    pub source: String,
    pub dependencies: Vec<PathBuf>,
    pub fingerprint: Fingerprint,
    pub snapshot: Option<Arc<PrivateSnapshot>>,
}

/// Sessions found by one or more sources, with everything that limited coverage.
#[derive(Debug, Default)]
pub struct Discovery {
    pub sessions: Vec<RawSession>,
    pub diagnostics: Vec<Diagnostic>,
    pub advisories: Vec<Diagnostic>,
    pub complete_agents: BTreeSet<Agent>,
}

/// Discovery with a separate report of the entries that matched in this operation.
#[derive(Debug, Default)]
pub struct Inventory {
    pub discovery: Discovery,
    pub matches: crate::ExclusionMatches,
}

impl Inventory {
    pub fn into_discovery(mut self, agent: Agent) -> Discovery {
        if self.matches.left_out {
            let advisory = Diagnostic {
                agent: Some(agent),
                source: None,
                code: "sessions_excluded".into(),
                message: format!(
                    "Sessions or files on the exclusion list were left out: {}",
                    self.matches.entries.entries().join(", ")
                ),
            };
            if !self.discovery.advisories.contains(&advisory) {
                self.discovery.advisories.push(advisory);
            }
        }
        self.discovery
    }
}

/// A session a caller already knows, keyed by its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownSource {
    pub key: SessionKey,
    pub dependencies: Vec<PathBuf>,
    pub fingerprint: Fingerprint,
}

/// The parent and root that an Antigravity conversation's own database names.
///
/// [`DiscoveryLookup::save_links`] hands these out for storage in serialized form. They are facts
/// about one state of the database and hold no exclusion verdict. Keep them in trusted storage:
/// the fingerprint shows that the database is unchanged and cannot authenticate the links, and a
/// record that lost its parent would show a conversation that the parent's exclusion hides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConversationLinks {
    /// Discovery ignores links whose version is not its own.
    pub version: u32,
    pub key: SessionKey,
    pub database: PathBuf,
    /// Covers the database and its `-wal`, `-shm` and `-journal` files.
    pub fingerprint: Fingerprint,
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent: Option<SessionKey>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub root: Option<SessionKey>,
}

/// Caller-provided knowledge that lets discovery skip work for unchanged sources, and the
/// receiver of what discovery learned for the next one.
pub trait DiscoveryLookup {
    fn known(&self, source: &str) -> Option<KnownSource>;
    /// Return `true` to let discovery omit a snapshot when cached session data can be reused.
    fn reuse_snapshot(&self, _source: &str, _candidate: &KnownSource) -> bool {
        false
    }
    /// When `wants_content_verify` is true, return `true` if `content_hash` matches the cached session.
    fn verify_content(&self, _source: &str, _content_hash: &str) -> bool {
        true
    }
    fn wants_content_verify(&self) -> bool {
        false
    }
    /// Return the links stored for this Antigravity conversation database, unchanged. Only
    /// Antigravity discovery with exclusions asks. It reads the database if the links do not fit.
    fn known_links(&self, _database: &Path) -> Option<ConversationLinks> {
        None
    }
    /// Return `true` to have discovery call `save_links`.
    fn wants_links(&self) -> bool {
        false
    }
    /// Receives the links of one Antigravity conversation database, to replace any stored for its
    /// path. Called before a successful discovery with exclusions returns, once for each database
    /// whose links `known_links` did not supply. Withheld are links that involve a hidden
    /// conversation or one whose ancestry could not be checked, and links read within two seconds
    /// of a write to the database.
    fn save_links(&self, _links: ConversationLinks) {}
}

/// Device and inode of a transcript file.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

/// What a resume must still match before any entry is emitted; a mismatch is
/// [`crate::Error::ResumeRejected`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeGuard {
    pub key: SessionKey,
    pub identity: FileIdentity,
    pub companions: String,
}

/// How to parse a session.
///
/// The default is a full read from the start that also emits a valid unterminated final line.
/// A nonzero `start_offset` resumes at a newline boundary; `start_line`, `start_index`,
/// `start_malformed` and `seed_session` carry the earlier read's counters and session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOptions {
    pub start_offset: u64,
    pub start_line: u64,
    pub start_index: u64,
    pub start_malformed: u64,
    pub seed_session: Option<Session>,
    pub guard: Option<ResumeGuard>,
    pub emit_torn: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            start_offset: 0,
            start_line: 0,
            start_index: 0,
            start_malformed: 0,
            seed_session: None,
            guard: None,
            emit_torn: true,
        }
    }
}

/// Hooks into a single parse pass over an uncompressed transcript.
pub trait ParseObserver {
    /// Check that the supplied source and options match the observer before prefix verification.
    fn verify_options(&self, _raw: &RawSession, _options: &ParseOptions) -> Result<()> {
        Ok(())
    }

    /// Called once on the open transcript before reading from `consumed`. An error aborts the
    /// parse: [`crate::Error::Callback`] is returned unchanged, and any other error is reported as
    /// [`crate::Error::ResumeRejected`] when resuming (a nonzero offset or a guard).
    fn verify_prefix(&mut self, _file: &mut File, _consumed: u64) -> Result<()> {
        Ok(())
    }
    /// Called with the raw bytes of every newline-terminated line read.
    fn on_consumed(&mut self, _bytes: &[u8]) {}
}

/// The outcome of parsing one session.
///
/// `consumed` and `lines` count bytes and lines through the last newline. Both are `None` for
/// sources without byte-offset support. For resumable JSONL, `malformed` counts malformed
/// terminated lines and `torn` flags a nonblank unterminated final line. SQLite readers count
/// malformed records. `boundary_session` and `boundary_entries` capture the session and entry
/// count at `consumed`, before Codex `session_index` titles are applied.
/// An unterminated header after a nonzero boundary leaves `boundary_session` unset because
/// its metadata can change the origin of earlier entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSession {
    pub session: Session,
    pub diagnostics: Vec<Diagnostic>,
    pub complete: bool,
    pub recheck: bool,
    pub consumed: Option<u64>,
    pub lines: Option<u64>,
    pub entries: u64,
    pub malformed: u64,
    pub torn: bool,
    pub boundary_session: Option<Session>,
    pub boundary_entries: Option<u64>,
    pub file_identity: Option<FileIdentity>,
    pub companions: Option<String>,
    pub content_hash: Option<String>,
}
