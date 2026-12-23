use crate::{
    Agent, Diagnostic,
    sources::{Fingerprint, PrivateSnapshot, jsonl::scan::open_regular, sqlite, value::diagnostic},
};
use rusqlite::OptionalExtension;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_ANNOTATION_BYTES: u64 = 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LINEAGE: usize = 64;

type Mapping = BTreeMap<String, BTreeSet<PathBuf>>;

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Annotation {
    pub(super) title: Option<String>,
    pub(super) archived: bool,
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

pub(super) fn read_annotation(path: &Path) -> (Annotation, Option<Diagnostic>) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_ANNOTATION_BYTES {
                return (
                    Annotation::default(),
                    Some(malformed_metadata(
                        path,
                        "Antigravity annotation exceeds maximum size",
                    )),
                );
            }
            let Ok(file) = open_regular(path) else {
                return (
                    Annotation::default(),
                    Some(metadata_unavailable(
                        path,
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
                    Some(metadata_unavailable(
                        path,
                        "Antigravity annotation could not be read",
                    )),
                );
            }
            if bytes.len() as u64 > MAX_ANNOTATION_BYTES {
                return (
                    Annotation::default(),
                    Some(malformed_metadata(
                        path,
                        "Antigravity annotation exceeds maximum size",
                    )),
                );
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return (
                    Annotation::default(),
                    Some(malformed_metadata(
                        path,
                        "Antigravity annotation is not valid UTF-8",
                    )),
                );
            };
            parse_annotation(&text).map_or_else(
                |()| {
                    (
                        Annotation::default(),
                        Some(malformed_metadata(
                            path,
                            "Antigravity annotation could not be parsed",
                        )),
                    )
                },
                |ann| (ann, None),
            )
        }
        Ok(_) => (
            Annotation::default(),
            Some(metadata_unavailable(
                path,
                "Antigravity annotation is not a regular file",
            )),
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (Annotation::default(), None),
        Err(_) => (
            Annotation::default(),
            Some(metadata_unavailable(
                path,
                "Antigravity annotation metadata could not be read",
            )),
        ),
    }
}

#[derive(Default)]
pub(super) struct Summary {
    pub(super) title: Option<String>,
    pub(super) cwd: Option<PathBuf>,
    pub(super) parent: Option<String>,
    pub(super) subagent: bool,
    pub(super) archived: bool,
    pub(super) step_count: Option<u64>,
    ancestors: Vec<Ancestor>,
}

struct Ancestor {
    id: String,
    cwd: Option<PathBuf>,
}

pub(super) fn malformed_metadata(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, "malformed_metadata", message)
}

const METADATA_UNAVAILABLE: &str = "metadata_unavailable";

pub(super) fn metadata_unavailable(path: &Path, message: &str) -> Diagnostic {
    diagnostic(Agent::Antigravity, path, METADATA_UNAVAILABLE, message)
}

pub(super) fn needs_recheck(diagnostics: &[Diagnostic]) -> bool {
    diagnostics
        .iter()
        .any(|diag| diag.code == METADATA_UNAVAILABLE)
}

pub(super) fn workspace_mapping_files(root: &Path) -> [PathBuf; 2] {
    [
        root.join("history.jsonl"),
        root.join("cache").join("last_conversations.json"),
    ]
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

pub(super) fn workspace_path(value: &str) -> Option<PathBuf> {
    if !value.starts_with("file:") {
        return (value.starts_with('/') && !value.contains('\0')).then(|| PathBuf::from(value));
    }
    let rest = value
        .strip_prefix("file://localhost/")
        .or_else(|| value.strip_prefix("file:///"))?;
    let path_part = rest.split(['?', '#']).next().unwrap_or(rest);
    let decoded = percent_decode(path_part)?;
    Some(PathBuf::from(format!("/{decoded}")))
}

fn workspace_cwd(raw_uris: &str) -> Option<PathBuf> {
    let uris: Vec<String> = serde_json::from_str(raw_uris).ok()?;
    uris.iter().find_map(|uri| workspace_path(uri))
}

fn query_summary_row(
    conn: &rusqlite::Connection,
    database: &Path,
    id: &str,
    summary: &mut Summary,
) -> Option<Diagnostic> {
    let Ok(exists) = sqlite::table_exists(conn, "conversation_summaries") else {
        return Some(malformed_metadata(
            database,
            "Antigravity summaries schema could not be inspected",
        ));
    };
    if !exists {
        return None;
    }
    let Ok(cols) = sqlite::columns(conn, "conversation_summaries") else {
        return Some(malformed_metadata(
            database,
            "Antigravity summaries schema could not be inspected",
        ));
    };
    if !cols.contains("conversation_id") {
        return None;
    }
    let query = format!(
        "SELECT {}, {}, {}, {}, {}, {} FROM conversation_summaries WHERE conversation_id = ?1 LIMIT 1",
        sqlite::optional(&cols, "title"),
        sqlite::optional(&cols, "preview"),
        sqlite::optional(&cols, "workspace_uris"),
        sqlite::optional(&cols, "parent_conversation_id"),
        sqlite::optional(&cols, "agent_name"),
        sqlite::optional(&cols, "step_count"),
    );
    let row = conn
        .query_row(&query, [id], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<i64>>(5)?,
            ))
        })
        .optional();
    match row {
        Ok(Some((title, preview, uris, parent, agent_name, count))) => {
            let clean =
                |s: Option<String>| s.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
            summary.title = clean(title).or_else(|| clean(preview));
            summary.cwd = clean(uris).and_then(|u| workspace_cwd(&u));
            summary.parent = clean(parent);
            summary.subagent = summary.parent.is_some() || clean(agent_name).is_some();
            summary.step_count = count.and_then(|count| u64::try_from(count).ok());
            None
        }
        Ok(None) => None,
        Err(_) => Some(malformed_metadata(
            database,
            "Antigravity summary row could not be read",
        )),
    }
}

fn query_fts(
    conn: &rusqlite::Connection,
    database: &Path,
    id: &str,
    summary: &mut Summary,
) -> Option<Diagnostic> {
    let Ok(exists) = sqlite::table_exists(conn, "conversations_fts") else {
        return Some(malformed_metadata(
            database,
            "Antigravity archive index schema could not be inspected",
        ));
    };
    if !exists {
        return None;
    }
    let Ok(cols) = sqlite::columns(conn, "conversations_fts") else {
        return Some(malformed_metadata(
            database,
            "Antigravity archive index schema could not be inspected",
        ));
    };
    if !cols.contains("conversation_id") {
        return None;
    }
    if summary.cwd.is_none() && cols.contains("workspace") && cols.contains("chunk_index") {
        match conn
            .query_row(
                "SELECT workspace FROM conversations_fts WHERE conversation_id = ?1 AND chunk_index = -1 ORDER BY rowid DESC LIMIT 1",
                [id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
        {
            Ok(workspace) => {
                summary.cwd = workspace.flatten().as_deref().and_then(workspace_path);
            }
            Err(_) => {
                return Some(malformed_metadata(database, "Antigravity archive index row could not be read"));
            }
        }
    }
    if !cols.contains("archived") {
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
        Err(_) => Some(malformed_metadata(
            database,
            "Antigravity archive index row could not be read",
        )),
    }
}

pub(super) fn snapshot_summaries(
    database: &Path,
    staging: Option<&Path>,
) -> std::result::Result<Option<(Arc<PrivateSnapshot>, Fingerprint)>, Diagnostic> {
    match fs::symlink_metadata(database) {
        Ok(meta) if meta.is_file() => {
            sqlite::snapshot_at(database, staging)
                .map(Some)
                .map_err(|_| {
                    metadata_unavailable(
                        database,
                        "Antigravity summaries database could not be snapshotted",
                    )
                })
        }
        Ok(_) => Err(metadata_unavailable(
            database,
            "Antigravity summaries database is not a regular file",
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(metadata_unavailable(
            database,
            "Antigravity summaries database metadata could not be read",
        )),
    }
}

pub(super) fn read_summary(
    database: &Path,
    snapshot: Option<&Arc<PrivateSnapshot>>,
    staging: Option<&Path>,
    id: &str,
) -> (Summary, Option<Diagnostic>) {
    let owned_snapshot;
    let snap = if let Some(existing) = snapshot {
        existing.as_ref()
    } else {
        match snapshot_summaries(database, staging) {
            Ok(Some((snap, _))) => {
                owned_snapshot = snap;
                owned_snapshot.as_ref()
            }
            Ok(None) => return (Summary::default(), None),
            Err(failure) => return (Summary::default(), Some(failure)),
        }
    };
    let Ok(conn) = sqlite::open(snap) else {
        return (
            Summary::default(),
            Some(metadata_unavailable(
                database,
                "Antigravity summaries database could not be opened",
            )),
        );
    };
    let Ok(tx) = conn.unchecked_transaction() else {
        return (
            Summary::default(),
            Some(metadata_unavailable(
                database,
                "Antigravity summaries transaction could not be started",
            )),
        );
    };
    let (mut summary, mut diag) = query_conversation(&tx, database, id);
    if summary.cwd.is_some() {
        return (summary, diag);
    }
    let mut seen = BTreeSet::from([id.to_owned()]);
    let mut next = summary.parent.clone();
    while let Some(parent) = next.filter(|parent| seen.insert(parent.clone())) {
        if summary.ancestors.len() >= MAX_LINEAGE {
            break;
        }
        let (ancestor, failure) = query_conversation(&tx, database, &parent);
        if let Some(failure) = failure {
            diag = diag.or(Some(failure));
            break;
        }
        next = ancestor.parent;
        summary.ancestors.push(Ancestor {
            id: parent,
            cwd: ancestor.cwd,
        });
    }
    (summary, diag)
}

fn query_conversation(
    conn: &rusqlite::Connection,
    database: &Path,
    id: &str,
) -> (Summary, Option<Diagnostic>) {
    let mut summary = Summary::default();
    let failure = query_summary_row(conn, database, id, &mut summary)
        .or_else(|| query_fts(conn, database, id, &mut summary));
    (summary, failure)
}

fn bounded_file(path: &Path) -> std::result::Result<Option<Vec<u8>>, Diagnostic> {
    let unreadable =
        || metadata_unavailable(path, "Antigravity workspace mappings could not be read");
    let oversized = || {
        malformed_metadata(
            path,
            "Antigravity workspace mappings exceed the supported size",
        )
    };
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() > MAX_METADATA_BYTES => Err(oversized()),
        Ok(meta) if meta.is_file() => {
            let mut bytes = Vec::new();
            open_regular(path)
                .map_err(|_| unreadable())?
                .take(MAX_METADATA_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| unreadable())?;
            if bytes.len() as u64 > MAX_METADATA_BYTES {
                return Err(oversized());
            }
            Ok(Some(bytes))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(unreadable()),
    }
}

#[derive(Default)]
struct Workspaces {
    history: Mapping,
    cache: Mapping,
}

#[derive(Default)]
struct Mapped {
    mapping: Mapping,
    malformed: u64,
    torn: bool,
}

fn history_record(line: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(line)
        .ok()
        .filter(Value::is_object)
}

fn history_workspaces(bytes: &[u8]) -> Mapped {
    let terminated = bytes.last().is_none_or(|byte| *byte == b'\n');
    let lines = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .collect::<Vec<_>>();
    let mut mapped = Mapped::default();
    for (index, line) in lines.iter().enumerate() {
        let Some(record) = history_record(line) else {
            if !terminated && index + 1 == lines.len() {
                mapped.torn = true;
            } else {
                mapped.malformed += 1;
            }
            continue;
        };
        if let (Some(id), Some(path)) = (
            record["conversationId"].as_str(),
            record["workspace"].as_str().and_then(workspace_path),
        ) {
            mapped
                .mapping
                .entry(id.to_owned())
                .or_default()
                .insert(path);
        }
    }
    mapped
}

fn cache_workspaces(bytes: &[u8]) -> Mapped {
    let Ok(entries) = serde_json::from_slice::<BTreeMap<String, String>>(bytes) else {
        return Mapped {
            malformed: 1,
            ..Mapped::default()
        };
    };
    let mut mapping: Mapping = BTreeMap::new();
    for (workspace, id) in entries {
        if let Some(path) = workspace_path(&workspace) {
            mapping.entry(id).or_default().insert(path);
        }
    }
    Mapped {
        mapping,
        ..Mapped::default()
    }
}

fn load_mapping(
    path: &Path,
    parse: fn(&[u8]) -> Mapped,
    diagnostics: &mut Vec<Diagnostic>,
) -> Mapping {
    let bytes = match bounded_file(path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return BTreeMap::new(),
        Err(diag) => {
            diagnostics.push(diag);
            return BTreeMap::new();
        }
    };
    let mapped = parse(&bytes);
    if mapped.malformed > 0 {
        diagnostics.push(malformed_metadata(
            path,
            &format!(
                "{} Antigravity workspace mapping records are malformed",
                mapped.malformed
            ),
        ));
    }
    if mapped.torn {
        diagnostics.push(metadata_unavailable(
            path,
            "Antigravity workspace mappings end in an incomplete record",
        ));
    }
    mapped.mapping
}

impl Workspaces {
    fn load(root: &Path) -> (Self, Vec<Diagnostic>) {
        let [history, cache] = workspace_mapping_files(root);
        let mut diagnostics = Vec::new();
        let workspaces = Self {
            history: load_mapping(&history, history_workspaces, &mut diagnostics),
            cache: load_mapping(&cache, cache_workspaces, &mut diagnostics),
        };
        (workspaces, diagnostics)
    }

    fn unique(&self, id: &str) -> Option<PathBuf> {
        let only = |map: &Mapping| {
            map.get(id)
                .filter(|paths| paths.len() == 1)
                .and_then(|paths| paths.first().cloned())
        };
        only(&self.history).or_else(|| only(&self.cache))
    }

    fn cwd_for(&self, id: &str, ancestors: &[Ancestor]) -> Option<PathBuf> {
        self.unique(id).or_else(|| {
            ancestors
                .iter()
                .find_map(|ancestor| ancestor.cwd.clone().or_else(|| self.unique(&ancestor.id)))
        })
    }
}

pub(super) fn resolve_cwd(
    root: Option<&Path>,
    id: &str,
    summary: &Summary,
    native: impl FnOnce() -> std::result::Result<Option<PathBuf>, Diagnostic>,
) -> (Option<PathBuf>, Vec<Diagnostic>) {
    if let Some(cwd) = &summary.cwd {
        return (Some(cwd.clone()), Vec::new());
    }
    let (native, mut diagnostics) = match native() {
        Ok(native) => (native, Vec::new()),
        Err(failure) => (None, vec![failure]),
    };
    if native.is_some() {
        return (native, diagnostics);
    }
    let Some(root) = root else {
        return (None, diagnostics);
    };
    let (workspaces, mapping_diagnostics) = Workspaces::load(root);
    diagnostics.extend(mapping_diagnostics);
    (workspaces.cwd_for(id, &summary.ancestors), diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn cwd_prefers_exact_history_then_cache_then_the_nearest_ancestor() {
        let map = |entries: &[(&str, &[&str])]| {
            entries
                .iter()
                .map(|(id, paths)| {
                    (
                        (*id).to_owned(),
                        paths.iter().map(PathBuf::from).collect::<BTreeSet<_>>(),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let workspaces = Workspaces {
            history: map(&[("a", &["/history"]), ("split", &["/one", "/two"])]),
            cache: map(&[
                ("a", &["/cache"]),
                ("split", &["/cached"]),
                ("p", &["/parent"]),
            ]),
        };
        let ancestor = |id: &str, cwd: Option<&str>| Ancestor {
            id: id.into(),
            cwd: cwd.map(PathBuf::from),
        };
        assert_eq!(
            workspaces.cwd_for("a", &[]),
            Some(PathBuf::from("/history"))
        );
        assert_eq!(
            workspaces.cwd_for("split", &[]),
            Some(PathBuf::from("/cached"))
        );
        assert_eq!(
            workspaces.cwd_for("x", &[ancestor("p", None), ancestor("q", Some("/q"))]),
            Some(PathBuf::from("/parent"))
        );
        assert_eq!(
            workspaces.cwd_for("x", &[ancestor("q", Some("/q")), ancestor("p", None)]),
            Some(PathBuf::from("/q"))
        );
        assert_eq!(workspaces.cwd_for("x", &[]), None);
    }

    #[test]
    fn resolve_cwd_prefers_the_summary_workspace_over_the_native_one() {
        let summary = Summary {
            cwd: Some(PathBuf::from("/summary")),
            ..Summary::default()
        };
        assert_eq!(
            resolve_cwd(None, "a", &summary, || Ok(Some(PathBuf::from("/native")))).0,
            Some(PathBuf::from("/summary"))
        );
        assert_eq!(
            resolve_cwd(None, "a", &Summary::default(), || Ok(Some(PathBuf::from(
                "/native"
            ))))
            .0,
            Some(PathBuf::from("/native"))
        );
    }

    #[test]
    fn history_mappings_keep_valid_records_around_bad_ones() {
        let mapped = history_workspaces(
            b"{\"conversationId\":\"a\",\"workspace\":\"/w\"}\n[]\n{\"conversationId\":\"b\",\"workspace\":\"/v\"}\n{\"conversationId\":\"c\",\"work",
        );
        assert_eq!(
            mapped
                .mapping
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(mapped.malformed, 1);
        assert!(mapped.torn);
        assert_eq!(cache_workspaces(b"[]").malformed, 1);
    }

    #[test]
    fn workspace_mapping_problems_reach_the_session_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        let [history, cache] = workspace_mapping_files(root.path());
        fs::write(
            &history,
            "{\"conversationId\":\"a\",\"workspace\":\"/history\"}\n{\"conversationId\":\"b\",\"work",
        )
        .unwrap();
        fs::create_dir(cache.parent().unwrap()).unwrap();
        fs::write(&cache, "[]").unwrap();
        let (cwd, diagnostics) =
            resolve_cwd(Some(root.path()), "a", &Summary::default(), || Ok(None));
        assert_eq!(cwd, Some(PathBuf::from("/history")));
        assert_eq!(
            diagnostics
                .iter()
                .map(|diag| (diag.code.as_str(), diag.source.clone()))
                .collect::<Vec<_>>(),
            [
                (
                    "metadata_unavailable",
                    Some(history.to_string_lossy().into_owned())
                ),
                (
                    "malformed_metadata",
                    Some(cache.to_string_lossy().into_owned())
                ),
            ]
        );
        assert!(needs_recheck(&diagnostics));
    }

    #[test]
    fn resolve_cwd_prefers_the_native_workspace_over_mappings() {
        let root = tempfile::tempdir().unwrap();
        let [history, _] = workspace_mapping_files(root.path());
        fs::write(
            &history,
            "{\"conversationId\":\"a\",\"workspace\":\"/history\"}\n",
        )
        .unwrap();
        assert_eq!(
            resolve_cwd(Some(root.path()), "a", &Summary::default(), || {
                Ok(Some(PathBuf::from("/native")))
            }),
            (Some(PathBuf::from("/native")), Vec::new())
        );
        assert_eq!(
            resolve_cwd(Some(root.path()), "a", &Summary::default(), || Ok(None)).0,
            Some(PathBuf::from("/history"))
        );
    }
}
