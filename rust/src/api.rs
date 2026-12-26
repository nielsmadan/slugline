//! Stateless entry points that discover, list and read sessions in one call.

use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, Error, Result, SCHEMA_VERSION, Session, SessionKey,
    Timestamp,
    hex::hex,
    sources::{
        self, Discovery, FileIdentity, ParseObserver, ParseOptions, RawSession, Source, jsonl,
        value::io,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

/// Session metadata sorted by key, with diagnostics and per-agent coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionList {
    pub schema_version: u32,
    pub sessions: Vec<Session>,
    pub diagnostics: Vec<Diagnostic>,
    pub advisories: Vec<Diagnostic>,
    pub complete_agents: BTreeSet<Agent>,
}

/// The outcome of looking up one session.
///
/// When `raw` is `None` and `complete` is true, the session is absent within the selected scope.
/// `advisories` reports intentional omissions.
#[derive(Debug, Clone)]
pub struct SessionLookup {
    pub raw: Option<RawSession>,
    pub diagnostics: Vec<Diagnostic>,
    pub advisories: Vec<Diagnostic>,
    pub complete: bool,
}

/// Entries and coverage for a whole-session read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTranscript {
    pub schema_version: u32,
    pub session: Session,
    pub entries: Vec<Entry>,
    pub diagnostics: Vec<Diagnostic>,
    pub complete: bool,
    pub recheck: bool,
    pub next_offset: Option<u64>,
}

/// The outcome of looking up and reading one session.
///
/// `diagnostics` combines lookup and transcript diagnostics. `complete` requires a complete
/// lookup and, if present, a complete transcript with `recheck` clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRead {
    pub transcript: Option<SessionTranscript>,
    pub diagnostics: Vec<Diagnostic>,
    pub advisories: Vec<Diagnostic>,
    pub complete: bool,
}

/// Where a byte-offset tail read resumes, with the counters of the reads before it.
///
/// At a nonzero offset, `file_identity` checks the device and inode.
/// `prefix_digest` is the lowercase hexadecimal SHA-256 of the last
/// [`TAIL_CHECK_BYTES`] bytes before `offset`, or the whole prefix if shorter.
/// Each check runs only when its field is present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailCursor {
    pub offset: u64,
    pub line: u64,
    pub index: u64,
    pub malformed: u64,
    #[serde(default)]
    pub file_identity: Option<FileIdentity>,
    #[serde(default)]
    pub prefix_digest: Option<String>,
}

impl TailCursor {
    pub const fn from_offset(offset: u64) -> Self {
        Self {
            offset,
            line: 0,
            index: 0,
            malformed: 0,
            file_identity: None,
            prefix_digest: None,
        }
    }
}

/// How many bytes before a cursor's offset its `prefix_digest` covers.
pub const TAIL_CHECK_BYTES: usize = 4096;

/// The entries appended since a cursor and the cursor to resume from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailRead {
    pub schema_version: u32,
    pub session: Session,
    pub entries: Vec<Entry>,
    pub next_cursor: TailCursor,
    pub file_identity: FileIdentity,
    pub diagnostics: Vec<Diagnostic>,
    pub complete: bool,
    pub recheck: bool,
}

fn unavailable(agent: Agent, source: Option<String>, message: &str) -> Diagnostic {
    Diagnostic {
        agent: Some(agent),
        source,
        code: "source_unavailable".into(),
        message: message.into(),
    }
}

fn discover_with(source: &dyn Source, ctx: &DiscoveryContext, into: &mut Discovery) {
    match source.discover(ctx) {
        Ok(found) => {
            into.sessions.extend(found.sessions);
            into.diagnostics.extend(found.diagnostics);
            into.advisories.extend(found.advisories);
            into.complete_agents.extend(found.complete_agents);
        }
        Err(_) => into.diagnostics.push(unavailable(
            source.agent(),
            None,
            "Selected source could not be enumerated",
        )),
    }
}

/// Discovers the sessions of every agent; a failing source is reported, never fatal.
pub fn discover(ctx: &DiscoveryContext) -> Result<Discovery> {
    let mut discovery = Discovery::default();
    for source in sources::registry(ctx) {
        discover_with(source.as_ref(), ctx, &mut discovery);
    }
    Ok(discovery)
}

/// Discovers the sessions of one agent.
pub fn discover_agent(ctx: &DiscoveryContext, agent: Agent) -> Result<Discovery> {
    let source = source(ctx, agent)?;
    let mut discovery = Discovery::default();
    discover_with(source.as_ref(), ctx, &mut discovery);
    Ok(discovery)
}

fn source(ctx: &DiscoveryContext, agent: Agent) -> Result<Box<dyn Source>> {
    sources::source_for(ctx, agent)
        .ok_or_else(|| Error::InvalidArgument(format!("no reader for agent {agent}")))
}

/// Discovers and parses every session's metadata, sorted by key.
///
/// A session that cannot be parsed, parses incompletely or changed while it was read removes its
/// agent from `complete_agents`; an unparseable session is left out.
pub fn list_sessions(ctx: &DiscoveryContext) -> Result<SessionList> {
    let registry = sources::registry(ctx);
    let mut discovery = Discovery::default();
    for source in &registry {
        discover_with(source.as_ref(), ctx, &mut discovery);
    }
    let mut sessions = Vec::with_capacity(discovery.sessions.len());
    let mut diagnostics = discovery.diagnostics;
    let mut complete_agents = discovery.complete_agents;
    for raw in &discovery.sessions {
        let agent = raw.key.agent;
        let Some(source) = registry.iter().find(|source| source.agent() == agent) else {
            continue;
        };
        let (session, complete) = listed(source.as_ref(), raw, &mut diagnostics);
        if !complete {
            complete_agents.remove(&agent);
        }
        sessions.extend(session);
    }
    sessions.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(SessionList {
        schema_version: SCHEMA_VERSION,
        sessions,
        diagnostics,
        advisories: discovery.advisories,
        complete_agents,
    })
}

fn listed(
    source: &dyn Source,
    raw: &RawSession,
    diagnostics: &mut Vec<Diagnostic>,
) -> (Option<Session>, bool) {
    let agent = raw.key.agent;
    let Ok(parsed) = source.parse(raw, &ParseOptions::default(), None, &mut |_| Ok(())) else {
        diagnostics.push(unavailable(
            agent,
            Some(raw.source.clone()),
            "Session could not be parsed",
        ));
        return (None, false);
    };
    if !parsed.complete && parsed.diagnostics.is_empty() {
        diagnostics.push(unavailable(
            agent,
            Some(raw.source.clone()),
            "Session was read incompletely",
        ));
    }
    diagnostics.extend(parsed.diagnostics);
    if parsed.recheck {
        diagnostics.push(changing(raw));
    }
    (Some(parsed.session), parsed.complete && !parsed.recheck)
}

fn changing(raw: &RawSession) -> Diagnostic {
    Diagnostic {
        agent: Some(raw.key.agent),
        source: Some(raw.source.clone()),
        code: "session_changing".into(),
        message: "Session changed while it was read; read it again later".into(),
    }
}

/// Finds one session by discovering only its agent.
///
/// `complete` is false when that agent's discovery was incomplete, so a missing session may exist.
pub fn find_session(ctx: &DiscoveryContext, key: &SessionKey) -> Result<SessionLookup> {
    if ctx.exclusions().lists(key) {
        return locate_session(ctx, key);
    }
    Ok(lookup(discover_agent(ctx, key.agent)?, key))
}

/// Searches likely sources first, falling back to discovery for renamed transcripts.
///
/// A match among files named after the session ends the search, so a renamed copy that
/// [`find_session`] would prefer can go unnoticed.
pub fn locate_session(ctx: &DiscoveryContext, key: &SessionKey) -> Result<SessionLookup> {
    Ok(lookup(source(ctx, key.agent)?.locate(ctx, key)?, key))
}

fn lookup(discovery: Discovery, key: &SessionKey) -> SessionLookup {
    SessionLookup {
        complete: discovery.complete_agents.contains(&key.agent),
        raw: discovery.sessions.into_iter().find(|raw| raw.key == *key),
        diagnostics: discovery.diagnostics,
        advisories: discovery.advisories,
    }
}

/// Finds and fully parses one session.
///
/// A transcript that reports `recheck` adds a `session_changing` diagnostic and makes the result
/// incomplete, as in [`list_sessions`].
pub fn read_session(ctx: &DiscoveryContext, key: &SessionKey) -> Result<SessionRead> {
    let lookup = find_session(ctx, key)?;
    let mut diagnostics = lookup.diagnostics;
    let Some(raw) = lookup.raw else {
        return Ok(SessionRead {
            transcript: None,
            diagnostics,
            advisories: lookup.advisories,
            complete: lookup.complete,
        });
    };
    let transcript = read_raw(ctx, &raw)?;
    diagnostics.extend(transcript.diagnostics.iter().cloned());
    if transcript.recheck {
        diagnostics.push(changing(&raw));
    }
    Ok(SessionRead {
        complete: lookup.complete && transcript.complete && !transcript.recheck,
        transcript: Some(transcript),
        diagnostics,
        advisories: lookup.advisories,
    })
}

/// Fully parses a discovered session, including a valid unterminated final line.
pub fn read_raw(ctx: &DiscoveryContext, raw: &RawSession) -> Result<SessionTranscript> {
    let source = source(ctx, raw.key.agent)?;
    let mut entries = Vec::new();
    let parsed = source.parse(
        raw,
        &ParseOptions {
            emit_torn: true,
            ..ParseOptions::default()
        },
        None,
        &mut |entry| {
            entries.push(entry);
            Ok(())
        },
    )?;
    Ok(SessionTranscript {
        schema_version: SCHEMA_VERSION,
        session: parsed.session,
        entries,
        diagnostics: parsed.diagnostics,
        complete: parsed.complete,
        recheck: parsed.recheck,
        next_offset: parsed.consumed,
    })
}

/// Reads the complete lines appended to an uncompressed Antigravity, Claude, Codex, Droid or Pi
/// transcript since `cursor`, without discovery.
///
/// A nonzero `cursor.offset` must follow a newline and fit within the file. Every `next_cursor`
/// carries both checks described by [`TailCursor`]. A failed check returns [`Error::ResumeRejected`].
/// Restart with [`TailCursor::default`]. A nonblank unterminated final line stays pending and sets
/// `recheck` regardless of file age. Pass the previous tail read's `session` as `seed` to keep its
/// title and timestamps. A nonzero offset without a seed skips title derivation. Offset zero ignores
/// the seed and reads the whole session. Use [`read_session`] or [`read_raw`] with a discovered
/// session to resolve Codex `session_index` titles and archive status.
pub fn read_from_offset(
    agent: Agent,
    path: &Path,
    cursor: &TailCursor,
    seed: Option<&Session>,
    now_ms: Timestamp,
) -> Result<TailRead> {
    tail(None, agent, path, cursor, seed, now_ms)
}

/// Like [`read_from_offset`], applying the supplied context's exclusions and clock.
///
/// With exclusions, a Codex tail clears a native seed title. An Antigravity tail rebuilds
/// metadata from the export and retains the seed's timestamps and any derived title.
pub fn read_from_offset_in(
    ctx: &DiscoveryContext,
    agent: Agent,
    path: &Path,
    cursor: &TailCursor,
    seed: Option<&Session>,
) -> Result<TailRead> {
    tail(Some(ctx), agent, path, cursor, seed, ctx.now_ms)
}

fn tail(
    ctx: Option<&DiscoveryContext>,
    agent: Agent,
    path: &Path,
    cursor: &TailCursor,
    seed: Option<&Session>,
    now_ms: Timestamp,
) -> Result<TailRead> {
    let options = ParseOptions {
        start_offset: cursor.offset,
        start_line: cursor.line,
        start_index: cursor.index,
        start_malformed: cursor.malformed,
        seed_session: seed.filter(|_| cursor.offset > 0).cloned(),
        guard: None,
        emit_torn: false,
    };
    let mut check = TailCheck {
        path,
        cursor,
        window: Vec::new(),
    };
    let mut entries = Vec::new();
    let mut emit = |entry| {
        entries.push(entry);
        Ok(())
    };
    let parsed = if agent == Agent::Antigravity {
        sources::antigravity::parse_file_from_offset(
            ctx,
            path,
            &options,
            now_ms,
            Some(&mut check),
            &mut emit,
        )?
    } else if let Some(ctx) = ctx {
        jsonl::FileReader::for_tail(agent, ctx).parse_offset(
            path,
            &options,
            Some(&mut check),
            &mut emit,
        )?
    } else {
        jsonl::parse_file_from_offset(agent, path, &options, now_ms, Some(&mut check), &mut emit)?
    };
    let (Some(offset), Some(line), Some(file_identity)) =
        (parsed.consumed, parsed.lines, parsed.file_identity)
    else {
        return Err(Error::InvalidArgument(
            "transcript cannot be read from a byte offset".into(),
        ));
    };
    Ok(TailRead {
        schema_version: SCHEMA_VERSION,
        session: parsed.session,
        entries,
        next_cursor: TailCursor {
            offset,
            line,
            index: parsed.entries,
            malformed: parsed.malformed,
            file_identity: Some(file_identity),
            prefix_digest: Some(check.digest()),
        },
        file_identity,
        diagnostics: parsed.diagnostics,
        complete: parsed.complete,
        recheck: parsed.recheck || parsed.torn,
    })
}

// Reopening the path could check a different transcript from the one being parsed.
struct TailCheck<'a> {
    path: &'a Path,
    cursor: &'a TailCursor,
    window: Vec<u8>,
}

impl TailCheck<'_> {
    fn digest(&self) -> String {
        let keep = self.window.len().min(TAIL_CHECK_BYTES);
        hex(Sha256::digest(&self.window[self.window.len() - keep..]))
    }
}

impl ParseObserver for TailCheck<'_> {
    fn verify_prefix(&mut self, file: &mut File, consumed: u64) -> Result<()> {
        if consumed == 0 {
            return Ok(());
        }
        let metadata = file.metadata().map_err(|e| io(self.path, e))?;
        let identity = FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        if self
            .cursor
            .file_identity
            .is_some_and(|expected| expected != identity)
        {
            return Err(Error::ResumeRejected);
        }
        let start = consumed.saturating_sub(TAIL_CHECK_BYTES as u64);
        let mut window = vec![0; usize::try_from(consumed - start).unwrap_or_default()];
        file.read_exact_at(&mut window, start)
            .map_err(|e| io(self.path, e))?;
        self.window = window;
        if self
            .cursor
            .prefix_digest
            .as_ref()
            .is_some_and(|expected| *expected != self.digest())
        {
            return Err(Error::ResumeRejected);
        }
        Ok(())
    }

    fn on_consumed(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        let limit = 2 * TAIL_CHECK_BYTES;
        if self.window.len() > limit {
            self.window.drain(..self.window.len() - limit / 2);
        }
    }
}
