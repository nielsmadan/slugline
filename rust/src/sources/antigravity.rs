//! Antigravity CLI transcripts with `conversation_summaries.db` and `annotations/*.pbtxt` companions.

use super::{
    Discovery, DiscoveryLookup, FileIdentity, Fingerprint, ParseObserver, ParseOptions,
    ParsedSession, PrivateSnapshot, RawSession, Source,
    jsonl::{
        self, ArchiveKind, CONTINUATION, archive_kind, assign_source_ids, compressed,
        newline_before, rejected,
        scan::{Scan, modified_ms, open_regular, recent, scan},
        validate,
    },
    sqlite,
    value::{diagnostic, fingerprint, io, string, timestamp, tool_text},
};
use crate::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Kind, Result, Searchable,
    Session, SessionKey, Timestamp, TitleOrigin, origin,
};
use rusqlite::OptionalExtension;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufReader, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_ANNOTATION_BYTES: u64 = 1024 * 1024;

/// Reads Antigravity CLI transcripts and their companion metadata; supports byte-offset tail reads.
pub struct Antigravity {
    staging: Option<PathBuf>,
    archive: Option<PathBuf>,
    now_ms: Timestamp,
}

impl Antigravity {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self {
            staging: None,
            archive: ctx.roots.archive.clone(),
            now_ms: ctx.now_ms,
        }
    }

    /// Takes database snapshots inside `staging`, a private `0700` directory.
    pub(crate) fn with_staging(ctx: &DiscoveryContext, staging: &Path) -> Self {
        Self {
            staging: Some(staging.into()),
            archive: ctx.roots.archive.clone(),
            now_ms: ctx.now_ms,
        }
    }

    const fn standalone(now_ms: Timestamp) -> Self {
        Self {
            staging: None,
            archive: None,
            now_ms,
        }
    }

    fn archived(&self, path: &Path) -> bool {
        self.archive.as_ref().is_some_and(|a| path.starts_with(a))
    }
}

struct Candidate {
    live: bool,
    modified: i128,
    raw: RawSession,
}

impl Candidate {
    fn beats(&self, other: &Self) -> bool {
        match (self.live, self.modified).cmp(&(other.live, other.modified)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => self.raw.source < other.raw.source,
            std::cmp::Ordering::Less => false,
        }
    }
}

fn unavailable(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, "source_unavailable", message)
}

fn check_regular_dir(path: &Path) -> std::result::Result<bool, Diagnostic> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(unavailable(
            path,
            "Antigravity directory is not a regular directory",
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(unavailable(
            path,
            "Antigravity directory metadata could not be read",
        )),
    }
}

fn pick_transcript(session_dir: &Path) -> std::result::Result<Option<PathBuf>, Diagnostic> {
    let sysgen = session_dir.join(".system_generated");
    if !check_regular_dir(&sysgen)? {
        return Ok(None);
    }
    let logs = sysgen.join("logs");
    if !check_regular_dir(&logs)? {
        return Ok(None);
    }
    for name in ["transcript_full.jsonl", "transcript.jsonl"] {
        let candidate = logs.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_file() => return Ok(Some(candidate)),
            Ok(_) => {
                return Err(unavailable(
                    &candidate,
                    "Antigravity transcript is not a regular file",
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(unavailable(
                    &candidate,
                    "Antigravity transcript metadata could not be read",
                ));
            }
        }
    }
    Ok(None)
}

fn walk_archive(root: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let meta = fs::symlink_metadata(root).map_err(|e| io(root, e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::InvalidArgument(
            "archive root is not a regular directory".into(),
        ));
    }
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| io(&dir, e))? {
            let entry = entry.map_err(|e| io(&dir, e))?;
            let ty = entry.file_type().map_err(|e| io(&entry.path(), e))?;
            if ty.is_dir() {
                dirs.push(entry.path());
            } else if ty.is_file() && entry.path().extension().is_some_and(|ext| ext == "jsonl") {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    Ok(())
}

fn session_id_from_path(path: &Path) -> String {
    if let Some(logs) = path.parent()
        && logs.file_name().is_some_and(|n| n == "logs")
        && let Some(sysgen) = logs.parent()
        && sysgen.file_name().is_some_and(|n| n == ".system_generated")
        && let Some(dir) = sysgen.parent()
        && let Some(id) = dir.file_name().and_then(|n| n.to_str())
        && !id.is_empty()
    {
        return id.to_owned();
    }
    path.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn modified_ns(path: &Path) -> Result<i128> {
    let meta = fs::symlink_metadata(path).map_err(|e| io(path, e))?;
    if !meta.is_file() {
        return Err(Error::InvalidArgument(
            "transcript must be a regular file".into(),
        ));
    }
    Ok(i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()))
}

struct Dependencies<'a> {
    transcript: &'a Path,
    annotation: Option<&'a Path>,
    database: Option<&'a Path>,
}

impl<'a> Dependencies<'a> {
    fn from_raw(raw: &'a RawSession) -> Result<Self> {
        match raw.dependencies.as_slice() {
            [transcript] => Ok(Self {
                transcript,
                annotation: None,
                database: None,
            }),
            [transcript, annotation, database, ..] => Ok(Self {
                transcript,
                annotation: Some(annotation),
                database: Some(database),
            }),
            _ => Err(Error::InvalidArgument(
                "Antigravity source has invalid dependencies".into(),
            )),
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Annotation {
    title: Option<String>,
    archived: bool,
}

fn parse_pbtxt_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = Vec::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let text = String::from_utf8(out).ok()?;
                return Some((text, i + 1));
            }
            b'\\' => {
                i += 1;
                let escaped = *bytes.get(i)?;
                match escaped {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'\'' => out.push(b'\''),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'0'..=b'7' => {
                        let mut val = u16::from(escaped - b'0');
                        for _ in 0..2 {
                            if let Some(&d) = bytes.get(i + 1)
                                && (b'0'..=b'7').contains(&d)
                            {
                                val = val * 8 + u16::from(d - b'0');
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push(u8::try_from(val).ok()?);
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    None
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) == Some(&b'#') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            return i;
        }
    }
}

fn skip_pbtxt_block(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1_usize;
    let mut i = start + 1;
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let (_, next) = parse_pbtxt_string(bytes, i)?;
                i = next;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (depth == 0).then_some(i)
}

fn parse_annotation(text: &str) -> std::result::Result<Annotation, ()> {
    let bytes = text.as_bytes();
    let mut out = Annotation::default();
    let mut i = 0;
    while i < bytes.len() {
        i = skip_ws_and_comments(bytes, i);
        if i >= bytes.len() {
            break;
        }
        if matches!(bytes[i], b',' | b';') {
            i += 1;
            continue;
        }
        let key_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let after_key = i;
        let key = &bytes[key_start..after_key];
        i = skip_ws_and_comments(bytes, after_key);
        if bytes.get(i) == Some(&b'{') {
            i = skip_pbtxt_block(bytes, i).ok_or(())?;
            continue;
        }
        if bytes.get(i) != Some(&b':') {
            i = if after_key == key_start {
                (after_key + 1).min(bytes.len())
            } else {
                after_key
            };
            continue;
        }
        i = skip_ws_and_comments(bytes, i + 1);
        match bytes.get(i) {
            Some(&b'"') => {
                let (value, next) = parse_pbtxt_string(bytes, i).ok_or(())?;
                if key == b"title" {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        out.title = Some(trimmed.to_owned());
                    }
                }
                i = next;
            }
            Some(&b'{') => {
                i = skip_pbtxt_block(bytes, i).ok_or(())?;
            }
            Some(_) => {
                let val_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b',' | b';' | b'}' | b'#')
                {
                    i += 1;
                }
                if key == b"archived" {
                    out.archived = &bytes[val_start..i] == b"true";
                }
            }
            None => break,
        }
    }
    Ok(out)
}

fn read_annotation(path: &Path) -> (Annotation, Option<Diagnostic>) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_ANNOTATION_BYTES {
                return (
                    Annotation::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        path,
                        "malformed_metadata",
                        "Antigravity annotation exceeds maximum size",
                    )),
                );
            }
            let Ok(file) = open_regular(path) else {
                return (
                    Annotation::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        path,
                        "metadata_unavailable",
                        "Antigravity annotation could not be read",
                    )),
                );
            };
            let mut bytes = Vec::new();
            if file
                .take(MAX_ANNOTATION_BYTES + 1)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return (
                    Annotation::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        path,
                        "metadata_unavailable",
                        "Antigravity annotation could not be read",
                    )),
                );
            }
            if bytes.len() as u64 > MAX_ANNOTATION_BYTES {
                return (
                    Annotation::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        path,
                        "malformed_metadata",
                        "Antigravity annotation exceeds maximum size",
                    )),
                );
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return (
                    Annotation::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        path,
                        "malformed_metadata",
                        "Antigravity annotation is not valid UTF-8",
                    )),
                );
            };
            parse_annotation(&text).map_or_else(
                |()| {
                    (
                        Annotation::default(),
                        Some(diagnostic(
                            Agent::Antigravity,
                            path,
                            "malformed_metadata",
                            "Antigravity annotation could not be parsed",
                        )),
                    )
                },
                |ann| (ann, None),
            )
        }
        Ok(_) => (
            Annotation::default(),
            Some(diagnostic(
                Agent::Antigravity,
                path,
                "metadata_unavailable",
                "Antigravity annotation is not a regular file",
            )),
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (Annotation::default(), None),
        Err(_) => (
            Annotation::default(),
            Some(diagnostic(
                Agent::Antigravity,
                path,
                "metadata_unavailable",
                "Antigravity annotation metadata could not be read",
            )),
        ),
    }
}

#[derive(Default)]
struct Summary {
    title: Option<String>,
    cwd: Option<PathBuf>,
    parent: Option<String>,
    subagent: bool,
    archived: bool,
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return None;
            }
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).ok()?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            if byte == 0 {
                return None;
            }
            out.push(byte);
            i += 3;
        } else if bytes[i] == 0 {
            return None;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn workspace_cwd(raw_uris: &str) -> Option<PathBuf> {
    let uris: Vec<String> = serde_json::from_str(raw_uris).ok()?;
    for uri in uris {
        let stripped = uri
            .strip_prefix("file://localhost/")
            .or_else(|| uri.strip_prefix("file:///"));
        let Some(rest) = stripped else {
            continue;
        };
        let path_part = rest.split(['?', '#']).next().unwrap_or(rest);
        let Some(decoded) = percent_decode(path_part) else {
            continue;
        };
        let candidate = PathBuf::from(format!("/{decoded}"));
        if candidate.is_absolute() {
            return Some(candidate);
        }
    }
    None
}

fn query_summary_row(
    conn: &rusqlite::Connection,
    database: &Path,
    id: &str,
    summary: &mut Summary,
) -> Option<Diagnostic> {
    let Ok(exists) = sqlite::table_exists(conn, "conversation_summaries") else {
        return Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity summaries schema could not be inspected",
        ));
    };
    if !exists {
        return None;
    }
    let Ok(cols) = sqlite::columns(conn, "conversation_summaries") else {
        return Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity summaries schema could not be inspected",
        ));
    };
    if !cols.contains("conversation_id") {
        return None;
    }
    let query = format!(
        "SELECT {}, {}, {}, {}, {} FROM conversation_summaries WHERE conversation_id = ?1 LIMIT 1",
        sqlite::optional(&cols, "title"),
        sqlite::optional(&cols, "preview"),
        sqlite::optional(&cols, "workspace_uris"),
        sqlite::optional(&cols, "parent_conversation_id"),
        sqlite::optional(&cols, "agent_name"),
    );
    let row = conn
        .query_row(&query, [id], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .optional();
    match row {
        Ok(Some((title, preview, uris, parent, agent_name))) => {
            let clean =
                |s: Option<String>| s.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
            summary.title = clean(title).or_else(|| clean(preview));
            summary.cwd = clean(uris).and_then(|u| workspace_cwd(&u));
            summary.parent = clean(parent);
            summary.subagent = summary.parent.is_some() || clean(agent_name).is_some();
            None
        }
        Ok(None) => None,
        Err(_) => Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity summary row could not be read",
        )),
    }
}

fn query_fts_archived(
    conn: &rusqlite::Connection,
    database: &Path,
    id: &str,
    summary: &mut Summary,
) -> Option<Diagnostic> {
    let Ok(exists) = sqlite::table_exists(conn, "conversations_fts") else {
        return Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity archive index schema could not be inspected",
        ));
    };
    if !exists {
        return None;
    }
    let Ok(cols) = sqlite::columns(conn, "conversations_fts") else {
        return Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity archive index schema could not be inspected",
        ));
    };
    if !cols.contains("conversation_id") || !cols.contains("archived") {
        return None;
    }
    match conn
        .query_row(
            "SELECT MAX(archived) FROM conversations_fts WHERE conversation_id = ?1",
            [id],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()
    {
        Ok(Some(archived)) => {
            summary.archived = archived.unwrap_or(0) != 0;
            None
        }
        Ok(None) => None,
        Err(_) => Some(diagnostic(
            Agent::Antigravity,
            database,
            "malformed_metadata",
            "Antigravity archive index row could not be read",
        )),
    }
}

fn read_summary(
    database: &Path,
    snapshot: Option<&Arc<PrivateSnapshot>>,
    staging: Option<&Path>,
    id: &str,
) -> (Summary, Option<Diagnostic>) {
    let owned_snapshot;
    let snap = if let Some(existing) = snapshot {
        existing.as_ref()
    } else {
        match fs::symlink_metadata(database) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return (
                    Summary::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        database,
                        "metadata_unavailable",
                        "Antigravity summaries database is not a regular file",
                    )),
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return (Summary::default(), None);
            }
            Err(_) => {
                return (
                    Summary::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        database,
                        "metadata_unavailable",
                        "Antigravity summaries database metadata could not be read",
                    )),
                );
            }
        }
        match sqlite::snapshot_at(database, staging) {
            Ok((snap, _)) => {
                owned_snapshot = snap;
                owned_snapshot.as_ref()
            }
            Err(_) => {
                return (
                    Summary::default(),
                    Some(diagnostic(
                        Agent::Antigravity,
                        database,
                        "metadata_unavailable",
                        "Antigravity summaries database could not be snapshotted",
                    )),
                );
            }
        }
    };
    let Ok(conn) = sqlite::open(snap) else {
        return (
            Summary::default(),
            Some(diagnostic(
                Agent::Antigravity,
                database,
                "metadata_unavailable",
                "Antigravity summaries database could not be opened",
            )),
        );
    };
    let Ok(tx) = conn.unchecked_transaction() else {
        return (
            Summary::default(),
            Some(diagnostic(
                Agent::Antigravity,
                database,
                "metadata_unavailable",
                "Antigravity summaries transaction could not be started",
            )),
        );
    };
    let mut summary = Summary::default();
    let diag = query_summary_row(&tx, database, id, &mut summary)
        .or_else(|| query_fts_archived(&tx, database, id, &mut summary));
    (summary, diag)
}

fn entry(role: &str, kind: Kind, origin: EntryOrigin, text: String, record: &Value) -> Entry {
    Entry {
        session: SessionKey {
            agent: Agent::Antigravity,
            id: String::new(),
        },
        index: 0,
        source_id: String::new(),
        timestamp: timestamp(&record["created_at"]),
        timestamp_raw: string(record, "created_at"),
        role: role.into(),
        kind,
        origin,
        subtype: None,
        tool_name: None,
        automated: false,
        text,
        searchable: Searchable::Text,
    }
}

fn push_user_segments(entries: &mut Vec<Entry>, text: &str, record: &Value) {
    let mut started = false;
    for segment in origin::split_user_text(text) {
        let mut item = entry("user", segment.kind, segment.origin, segment.text, record);
        item.subtype = segment.subtype;
        item.automated = segment.automated;
        if started {
            item.source_id = CONTINUATION.into();
        }
        started = true;
        entries.push(item);
    }
}

const USER_TAGS: [(&str, &str, Option<&str>); 3] = [
    ("<USER_REQUEST>", "</USER_REQUEST>", None),
    (
        "<ADDITIONAL_METADATA>",
        "</ADDITIONAL_METADATA>",
        Some("additional_metadata"),
    ),
    (
        "<USER_SETTINGS_CHANGE>",
        "</USER_SETTINGS_CHANGE>",
        Some("user_settings_change"),
    ),
];

fn find_next_tag(text: &str) -> Option<(usize, usize, usize, usize, Option<&'static str>)> {
    USER_TAGS
        .iter()
        .filter_map(|(open, close, subtype)| {
            let start = text.find(open)?;
            let inner_start = start + open.len();
            let rel_end = text[inner_start..].find(close)?;
            Some((
                start,
                inner_start,
                inner_start + rel_end,
                inner_start + rel_end + close.len(),
                *subtype,
            ))
        })
        .min_by_key(|(start, _, _, _, _)| *start)
}

fn user_input_entries(record: &Value) -> Vec<Entry> {
    let Some(content) = string(record, "content") else {
        return Vec::new();
    };
    let source = record["source"].as_str().unwrap_or("");
    if matches!(source, "SYSTEM" | "SYSTEM_SDK") {
        if content.trim().is_empty() {
            return Vec::new();
        }
        let mut item = entry("system", Kind::Meta, EntryOrigin::System, content, record);
        item.subtype = Some("user_input".into());
        item.automated = true;
        return vec![item];
    }
    let mut entries = Vec::new();
    let mut rest = content.as_str();
    let mut matched_any = false;
    while let Some((start, inner_start, inner_end, after, subtype)) = find_next_tag(rest) {
        matched_any = true;
        let leading = rest[..start].trim();
        if !leading.is_empty() {
            push_user_segments(&mut entries, leading, record);
        }
        let inner = &rest[inner_start..inner_end];
        if let Some(meta_subtype) = subtype {
            let body = inner.trim();
            if !body.is_empty() {
                let mut item = entry("user", Kind::Meta, EntryOrigin::System, body.into(), record);
                item.subtype = Some(meta_subtype.into());
                item.automated = true;
                entries.push(item);
            }
        } else {
            let trimmed = inner.trim_matches('\n');
            if !trimmed.trim().is_empty() {
                push_user_segments(&mut entries, trimmed, record);
            }
        }
        rest = &rest[after..];
    }
    let trailing = rest.trim();
    if !trailing.is_empty() {
        push_user_segments(
            &mut entries,
            if matched_any { trailing } else { &content },
            record,
        );
    }
    entries
}

fn planner_response_entries(record: &Value) -> Vec<Entry> {
    let mut entries = Vec::new();
    if let Some(thinking) = string(record, "thinking").filter(|s| !s.trim().is_empty()) {
        let mut item = entry(
            "assistant",
            Kind::Meta,
            EntryOrigin::Assistant,
            thinking,
            record,
        );
        item.subtype = Some("reasoning".into());
        entries.push(item);
    }
    if let Some(content) = string(record, "content").filter(|s| !s.trim().is_empty()) {
        entries.push(entry(
            "assistant",
            Kind::Message,
            EntryOrigin::Assistant,
            content,
            record,
        ));
    }
    if let Some(calls) = record["tool_calls"].as_array() {
        let mut merged_text = Vec::new();
        let mut first_tool_name = None;
        for call in calls {
            let name = string(call, "name");
            let args = tool_text(&call["args"]);
            let text = [name.clone(), args]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n");
            if text.trim().is_empty() {
                continue;
            }
            if first_tool_name.is_none() {
                first_tool_name = name;
            }
            merged_text.push(text);
        }
        if !merged_text.is_empty() {
            let mut item = entry(
                "assistant",
                Kind::Tool,
                EntryOrigin::ToolCall,
                merged_text.join("\n"),
                record,
            );
            item.tool_name = first_tool_name;
            entries.push(item);
        }
    }
    entries
}

fn normalize(record: &Value) -> Vec<Entry> {
    let kind = record["type"].as_str().unwrap_or("");
    let source = record["source"].as_str().unwrap_or("");
    match kind {
        "USER_INPUT" => user_input_entries(record),
        "PLANNER_RESPONSE" => planner_response_entries(record),
        _ => {
            let text = string(record, "content")
                .or_else(|| string(record, "error"))
                .filter(|s| !s.trim().is_empty());
            let Some(text) = text else {
                return Vec::new();
            };
            let subtype = (!kind.is_empty()).then(|| kind.to_ascii_lowercase());
            if source == "MODEL" {
                let mut item = entry("tool", Kind::Tool, EntryOrigin::ToolResult, text, record);
                item.subtype = subtype;
                item.searchable = Searchable::ToolResult;
                vec![item]
            } else {
                let mut item = entry("system", Kind::Meta, EntryOrigin::System, text, record);
                item.subtype = subtype;
                item.automated = true;
                vec![item]
            }
        }
    }
}

fn record_id(record: &Value, line: u64) -> String {
    record["step_index"]
        .as_u64()
        .map_or_else(|| format!("record:{line}"), |step| format!("step:{step}"))
}

fn update_timestamps(session: &mut Session, record: &Value) {
    if let Some(ts) = timestamp(&record["created_at"]) {
        session.started_at = Some(session.started_at.map_or(ts, |old| old.min(ts)));
        session.updated_at = Some(session.updated_at.map_or(ts, |old| old.max(ts)));
    }
}

impl Antigravity {
    #[expect(
        clippy::too_many_lines,
        reason = "Keep the single pass over one open file together"
    )]
    fn parse_impl(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        mut observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        let deps = Dependencies::from_raw(raw)?;
        let path = deps.transcript;
        validate(options, path)?;
        let offset = options.start_offset;
        let mut file = open_regular(path)?;
        let id = if raw.key.id.is_empty() {
            session_id_from_path(path)
        } else {
            raw.key.id.clone()
        };
        let key = SessionKey {
            agent: Agent::Antigravity,
            id: id.clone(),
        };
        let metadata = file.metadata().map_err(|e| io(path, e))?;
        let identity = FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        // Only the per-session annotation belongs in ResumeGuard companions; the shared
        // conversation_summaries.db changes on every unrelated session turn.
        let companions = if let Some(annotation) = deps.annotation {
            fingerprint(&[annotation.to_path_buf()])?.signature
        } else {
            String::new()
        };
        if options.guard.as_ref().is_some_and(|guard| {
            guard.key != key || guard.identity != identity || guard.companions != companions
        }) {
            return Err(Error::ResumeRejected);
        }
        if metadata.len() < offset {
            return Err(rejected(
                options,
                Error::OffsetOutOfBounds {
                    path: path.into(),
                    offset,
                    len: metadata.len(),
                },
            ));
        }
        if options
            .seed_session
            .as_ref()
            .is_some_and(|seed| seed.key != key)
        {
            return Err(Error::ResumeRejected);
        }
        if let Some(observer) = observer.as_deref_mut() {
            observer
                .verify_prefix(&mut file, offset)
                .map_err(|error| match error {
                    Error::ResumeRejected | Error::Callback(_) => error,
                    _ if offset > 0 || options.guard.is_some() => Error::ResumeRejected,
                    _ => error,
                })?;
        }
        if offset > 0 && !newline_before(&file, path, offset)? {
            return Err(rejected(
                options,
                Error::InvalidArgument("byte offset must align to a newline boundary".into()),
            ));
        }

        let mut diagnostics = Vec::new();
        let (annotation, ann_diag) = deps
            .annotation
            .map_or_else(|| (Annotation::default(), None), read_annotation);
        let ann_unavailable = ann_diag
            .as_ref()
            .is_some_and(|d| d.code == "metadata_unavailable");
        diagnostics.extend(ann_diag);
        let (summary, db_diag) = deps.database.map_or_else(
            || (Summary::default(), None),
            |db| read_summary(db, raw.snapshot.as_ref(), self.staging.as_deref(), &id),
        );
        let db_unavailable = db_diag
            .as_ref()
            .is_some_and(|d| d.code == "metadata_unavailable");
        diagnostics.extend(db_diag);

        let native_title = annotation.title.or(summary.title);
        let session_origin = summary.subagent.then_some(EntryOrigin::Subagent);
        let derive = offset == 0 || options.seed_session.is_some();
        let mut session = options.seed_session.clone().unwrap_or_else(|| Session {
            key: key.clone(),
            title: native_title.clone(),
            title_origin: native_title.as_ref().map(|_| TitleOrigin::Native),
            source_updated_at: None,
            cwd: summary.cwd,
            branch: None,
            started_at: None,
            updated_at: None,
            parent: summary.parent.map(|pid| SessionKey {
                agent: Agent::Antigravity,
                id: pid,
            }),
            source: raw.source.clone(),
            archived: self.archived(path) || annotation.archived || summary.archived,
        });
        session.source_updated_at = Some(modified_ms(&metadata));
        let mut index = options.start_index;
        let mut boundary = None;
        let mut visit = |line: u64, record: &Value, terminated: bool| {
            if !terminated {
                boundary = Some((session.clone(), index));
            }
            update_timestamps(&mut session, record);
            let mut items = normalize(record);
            assign_source_ids(&record_id(record, line), &mut items);
            for mut item in items {
                if derive {
                    super::derive_title(&mut session, &item);
                }
                item.session = session.key.clone();
                item.index = index;
                origin::apply_session_automated(&mut item, session_origin);
                index += 1;
                emit(item)?;
            }
            Ok(true)
        };
        let is_recent = recent(&metadata, self.now_ms);
        let mut state = Scan::new(is_recent, options.emit_torn).resumed(
            offset,
            options.start_line,
            options.start_malformed,
        );
        let mut reader = BufReader::new(&file);
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io(path, e))?;
        scan(&mut reader, path, &mut state, observer, &mut visit)?;

        let (boundary_session, boundary_entries) =
            boundary.unwrap_or_else(|| (session.clone(), index));
        let malformed = state.reported_malformed();
        if malformed > 0 {
            diagnostics.push(diagnostic(
                Agent::Antigravity,
                path,
                "malformed_records",
                &format!("{malformed} nonempty records were not valid JSON objects"),
            ));
        }
        Ok(ParsedSession {
            session,
            complete: diagnostics.is_empty(),
            diagnostics,
            recheck: state.recheck || ann_unavailable || db_unavailable,
            consumed: Some(state.consumed),
            lines: Some(state.lines),
            entries: index,
            malformed: state.malformed,
            torn: state.torn,
            boundary_session: Some(boundary_session),
            boundary_entries: Some(boundary_entries),
            file_identity: Some(identity),
            companions: Some(companions),
            content_hash: None,
        })
    }
}

fn list_live_dirs(brain: &Path, diagnostics: &mut Vec<Diagnostic>) -> Vec<PathBuf> {
    let mut live_dirs = Vec::new();
    let Ok(meta) = fs::symlink_metadata(brain) else {
        diagnostics.push(unavailable(
            brain,
            "Required session store could not be enumerated",
        ));
        return live_dirs;
    };
    if !meta.is_dir() {
        diagnostics.push(unavailable(
            brain,
            "Required session store could not be enumerated",
        ));
        return live_dirs;
    }
    let Ok(entries) = fs::read_dir(brain) else {
        diagnostics.push(unavailable(
            brain,
            "Required session store could not be enumerated",
        ));
        return live_dirs;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            diagnostics.push(unavailable(
                brain,
                "Required session store could not be enumerated",
            ));
            continue;
        };
        let path = entry.path();
        match entry.file_type() {
            Ok(ty) if ty.is_dir() => live_dirs.push(path),
            Ok(_) => {}
            Err(_) => diagnostics.push(unavailable(
                &path,
                "Session directory metadata could not be read",
            )),
        }
    }
    live_dirs.sort();
    live_dirs
}

fn discover_archived(
    archive: &Path,
    lookup: Option<&dyn DiscoveryLookup>,
    chosen: &mut BTreeMap<String, Candidate>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut archived_files = Vec::new();
    let failed = match fs::symlink_metadata(archive) {
        Ok(meta) if meta.is_dir() => walk_archive(archive, &mut archived_files).is_err(),
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    };
    if failed {
        diagnostics.push(unavailable(archive, "Archive could not be enumerated"));
    }
    for path in archived_files {
        let source = path.to_string_lossy().into_owned();
        let dependencies = vec![path.clone()];
        let Ok(fp) = fingerprint(&dependencies) else {
            diagnostics.push(unavailable(&path, "Session metadata could not be read"));
            continue;
        };
        let cached = lookup
            .and_then(|l| l.known(&source))
            .filter(|k| k.key.agent == Agent::Antigravity && k.fingerprint == fp);
        if cached.is_none() {
            match archive_kind(&path) {
                Ok(ArchiveKind::Agent(Agent::Antigravity)) => {}
                Ok(_) => continue,
                Err(_) => {
                    diagnostics.push(unavailable(&path, "Archive transcript could not be read"));
                    continue;
                }
            }
        }
        let Ok(modified) = modified_ns(&path) else {
            diagnostics.push(unavailable(&path, "Session metadata could not be read"));
            continue;
        };
        let id = cached.map_or_else(|| session_id_from_path(&path), |k| k.key.id);
        let candidate = Candidate {
            live: false,
            modified,
            raw: RawSession {
                key: SessionKey {
                    agent: Agent::Antigravity,
                    id: id.clone(),
                },
                source,
                dependencies,
                fingerprint: fp,
                snapshot: None,
            },
        };
        if chosen.get(&id).is_none_or(|old| candidate.beats(old)) {
            chosen.insert(id, candidate);
        }
    }
}

enum LazySnapshot {
    Pending,
    Ready(Arc<PrivateSnapshot>, Fingerprint),
    Absent,
    Failed,
}

impl LazySnapshot {
    fn acquire(
        &mut self,
        database: &Path,
        staging: Option<&Path>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Option<(&Arc<PrivateSnapshot>, &Fingerprint)> {
        if matches!(self, Self::Pending) {
            match fs::symlink_metadata(database) {
                Ok(meta) if meta.is_file() => {
                    if let Ok((snap, fp)) = sqlite::snapshot_at(database, staging) {
                        *self = Self::Ready(snap, fp);
                    } else {
                        diagnostics.push(diagnostic(
                            Agent::Antigravity,
                            database,
                            "metadata_unavailable",
                            "Antigravity summaries database could not be snapshotted",
                        ));
                        *self = Self::Failed;
                    }
                }
                Ok(_) => {
                    diagnostics.push(diagnostic(
                        Agent::Antigravity,
                        database,
                        "metadata_unavailable",
                        "Antigravity summaries database is not a regular file",
                    ));
                    *self = Self::Failed;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => *self = Self::Absent,
                Err(_) => {
                    diagnostics.push(diagnostic(
                        Agent::Antigravity,
                        database,
                        "metadata_unavailable",
                        "Antigravity summaries database metadata could not be read",
                    ));
                    *self = Self::Failed;
                }
            }
        }
        match self {
            Self::Ready(snap, fp) => Some((snap, fp)),
            _ => None,
        }
    }
}

impl Source for Antigravity {
    fn agent(&self) -> Agent {
        Agent::Antigravity
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep live and archived discovery orchestration together"
    )]
    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        if ctx.roots.antigravity_data.as_os_str().is_empty() {
            return Ok(Discovery {
                sessions: Vec::new(),
                diagnostics: vec![unavailable(
                    &ctx.roots.antigravity_data,
                    "Required session store could not be enumerated",
                )],
                advisories: Vec::new(),
                complete_agents: BTreeSet::new(),
            });
        }
        let brain = ctx.roots.antigravity_data.join("brain");
        let annotations_dir = ctx.roots.antigravity_data.join("annotations");
        let summaries_db = ctx.roots.antigravity_data.join("conversation_summaries.db");
        let db_deps = sqlite::dependencies(&summaries_db);
        let mut diagnostics = Vec::new();
        let mut chosen: BTreeMap<String, Candidate> = BTreeMap::new();
        let live_dirs = list_live_dirs(&brain, &mut diagnostics);
        let mut lazy_snap = LazySnapshot::Pending;

        for dir in live_dirs {
            let Some(id) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                diagnostics.push(unavailable(
                    &dir,
                    "Session directory name is not valid UTF-8",
                ));
                continue;
            };
            let transcript = match pick_transcript(&dir) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(diag) => {
                    diagnostics.push(diag);
                    continue;
                }
            };
            let source = transcript.to_string_lossy().into_owned();
            let mut dependencies = vec![
                transcript.clone(),
                annotations_dir.join(format!("{id}.pbtxt")),
            ];
            dependencies.extend(db_deps.iter().cloned());
            let Ok(mut fp) = fingerprint(&dependencies) else {
                diagnostics.push(unavailable(
                    &transcript,
                    "Session metadata could not be read",
                ));
                continue;
            };
            let Ok(modified) = modified_ns(&transcript) else {
                diagnostics.push(unavailable(
                    &transcript,
                    "Session metadata could not be read",
                ));
                continue;
            };
            let key = SessionKey {
                agent: Agent::Antigravity,
                id: id.clone(),
            };
            let known = lookup
                .and_then(|l| l.known(&source))
                .filter(|k| k.key == key && k.fingerprint == fp);
            let snapshot = if known.is_some() {
                None
            } else if let Some((snap, snap_fp)) =
                lazy_snap.acquire(&summaries_db, self.staging.as_deref(), &mut diagnostics)
            {
                if fingerprint(&db_deps).ok().as_ref() == Some(snap_fp) {
                    Some(Arc::clone(snap))
                } else {
                    if let Ok(refreshed) = fingerprint(&dependencies) {
                        fp = refreshed;
                    }
                    None
                }
            } else {
                None
            };
            let candidate = Candidate {
                live: true,
                modified,
                raw: RawSession {
                    key,
                    source,
                    dependencies,
                    fingerprint: fp,
                    snapshot,
                },
            };
            if chosen.get(&id).is_none_or(|old| candidate.beats(old)) {
                chosen.insert(id, candidate);
            }
        }

        if let Some(archive) = &self.archive {
            discover_archived(archive, lookup, &mut chosen, &mut diagnostics);
        }

        let complete_agents = if diagnostics.is_empty() {
            BTreeSet::from([Agent::Antigravity])
        } else {
            BTreeSet::new()
        };
        Ok(Discovery {
            sessions: chosen.into_values().map(|c| c.raw).collect(),
            diagnostics,
            advisories: Vec::new(),
            complete_agents,
        })
    }

    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        self.parse_impl(raw, options, observer, emit)
    }

    fn transcript<'a>(&self, raw: &'a RawSession) -> Option<&'a Path> {
        jsonl::transcript(raw)
    }

    fn drifted(&self, raw: &RawSession) -> bool {
        fingerprint(&raw.dependencies).map_or(true, |current| current != raw.fingerprint)
    }
}

pub(crate) fn parse_file_from_offset(
    path: &Path,
    options: &ParseOptions,
    now_ms: Timestamp,
    observer: Option<&mut dyn ParseObserver>,
    emit: &mut dyn FnMut(Entry) -> Result<()>,
) -> Result<ParsedSession> {
    if compressed(path) {
        return Err(Error::InvalidArgument(
            "compressed transcripts cannot be read from a byte offset".into(),
        ));
    }
    let reader = Antigravity::standalone(now_ms);
    let raw = RawSession {
        key: SessionKey {
            agent: Agent::Antigravity,
            id: String::new(),
        },
        source: path.to_string_lossy().into_owned(),
        dependencies: vec![path.to_path_buf()],
        fingerprint: Fingerprint {
            signature: String::new(),
            title_mark: None,
        },
        snapshot: None,
    };
    reader.parse_impl(&raw, options, observer, emit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pbtxt_handles_non_ascii_comments_separators_and_nested_blocks() {
        let text = "# archived:true\n# café\nmeta { title:\"nested\" archived:true }\nmeta_colon:{ title:\"nested2\" }\ntitle:\"Real \\\"Title\\\"\" archived:true;\n";
        let ann = parse_annotation(text).unwrap();
        assert_eq!(ann.title.as_deref(), Some("Real \"Title\""));
        assert!(ann.archived);

        // Non-ASCII outside quotes never panics.
        let non_ascii = "café title:\"Ok\" archived:false,";
        let ann2 = parse_annotation(non_ascii).unwrap();
        assert_eq!(ann2.title.as_deref(), Some("Ok"));
        assert!(!ann2.archived);

        // Unclosed quote returns Err.
        assert!(parse_annotation("title:\"unclosed").is_err());
    }

    #[test]
    fn workspace_cwd_validates_uris_and_percent_encoding() {
        assert_eq!(
            workspace_cwd(r#"["file:///Users/me/my%20repo?x=1#y"]"#),
            Some(PathBuf::from("/Users/me/my repo"))
        );
        assert_eq!(
            workspace_cwd(r#"["file://localhost/tmp/work"]"#),
            Some(PathBuf::from("/tmp/work"))
        );
        assert_eq!(workspace_cwd(r#"["file://evil.example/etc/passwd"]"#), None);
        assert_eq!(workspace_cwd(r#"["file:///tmp/%+1"]"#), None);
        assert_eq!(workspace_cwd(r#"["file:///tmp/%00bad"]"#), None);
    }

    #[test]
    fn user_input_handles_any_tag_order_and_preserves_trailing_text() {
        let rec = json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "created_at": "2026-08-10T10:00:00Z",
            "content": "<USER_SETTINGS_CHANGE>\nModel\n</USER_SETTINGS_CHANGE>\n<USER_REQUEST>\nHello\n</USER_REQUEST>\nExtra note"
        });
        let entries = user_input_entries(&rec);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].subtype.as_deref(), Some("user_settings_change"));
        assert!(entries[0].automated);
        assert_eq!(entries[1].origin, EntryOrigin::Human);
        assert_eq!(entries[1].text, "Hello");
        assert_eq!(entries[2].origin, EntryOrigin::Human);
        assert_eq!(entries[2].text, "Extra note");

        let sys_rec = json!({
            "step_index": 1,
            "source": "SYSTEM_SDK",
            "type": "USER_INPUT",
            "content": "<USER_REQUEST>\nInjected\n</USER_REQUEST>"
        });
        let sys_entries = user_input_entries(&sys_rec);
        assert_eq!(sys_entries.len(), 1);
        assert_eq!(sys_entries[0].origin, EntryOrigin::System);
        assert!(sys_entries[0].automated);
    }

    #[test]
    fn compressed_offset_read_is_rejected_at_offset_zero() {
        let err = parse_file_from_offset(
            Path::new("/tmp/session.jsonl.zst"),
            &ParseOptions::default(),
            0,
            None,
            &mut |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
    }
}
