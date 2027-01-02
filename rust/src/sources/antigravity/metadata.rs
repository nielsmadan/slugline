use super::{
    Policy,
    discovery::LineageError,
    lineage::{MAX_LINEAGE, linked_id},
};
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
pub(super) const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

type Mapping = BTreeMap<String, BTreeSet<PathBuf>>;

#[derive(Default, Debug, PartialEq, Eq, Clone)]
pub(super) struct Annotation {
    pub(super) title: Option<String>,
    pub(super) archived: Option<bool>,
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
                    out.archived = match &bytes[val_start..i] {
                        b"true" => Some(true),
                        b"false" => Some(false),
                        _ => return Err(()),
                    };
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

#[derive(Default, Clone)]
struct FieldErrors {
    metadata: bool,
    parent: bool,
}

#[derive(Default, Clone)]
pub(super) struct Summary {
    pub(super) modified: Option<i64>,
    pub(super) present: bool,
    errors: FieldErrors,
    pub(super) title: Option<String>,
    pub(super) cwd: Option<PathBuf>,
    pub(super) parent: Option<String>,
    pub(super) subagent: Option<crate::EntryOrigin>,
    pub(super) archived: bool,
    pub(super) step_count: Option<u64>,
    pub(super) fallback: Option<PathBuf>,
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

pub(super) type Catalog = BTreeMap<String, Summary>;

const FILTER: &str = "conversation_id COLLATE BINARY IN (SELECT value FROM json_each(?1))";
const PARENT_FILTER: &str =
    "CAST(conversation_id AS TEXT) COLLATE BINARY IN (SELECT value FROM json_each(?1))";

pub(super) fn index_columns(
    conn: &rusqlite::Connection,
    table: &str,
) -> crate::Result<BTreeSet<String>> {
    Ok(sqlite::columns(conn, table)?
        .into_iter()
        .map(|column| column.to_ascii_lowercase())
        .collect())
}

fn field<T: rusqlite::types::FromSql>(
    row: &rusqlite::Row,
    index: usize,
    invalid: &mut bool,
) -> Option<T> {
    row.get(index).unwrap_or_else(|_| {
        *invalid = true;
        None
    })
}

fn clean(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn parent(row: &rusqlite::Row, column: usize, id: &str) -> rusqlite::Result<Option<String>> {
    Ok(row
        .get::<_, Option<String>>(column)?
        .filter(|parent| linked_id(id, parent).is_some()))
}

fn decode(row: &rusqlite::Row, id: &str, strict: bool) -> Summary {
    let mut invalid = false;
    let title = clean(field(row, 1, &mut invalid)).or_else(|| clean(field(row, 2, &mut invalid)));
    let uris = clean(field(row, 3, &mut invalid));
    let cwd = uris.as_deref().and_then(workspace_cwd);
    let parent = parent(row, 4, id);
    let parent_invalid = parent.is_err();
    let parent = parent.unwrap_or_default();
    let subagent = parent.is_some() || clean(field(row, 5, &mut invalid)).is_some();
    let step_count = field(row, 6, &mut invalid);
    let time = clean(field(row, 7, &mut invalid));
    let modified = time
        .as_ref()
        .and_then(|v| v.replacen(' ', "T", 1).parse::<jiff::Timestamp>().ok())
        .map(jiff::Timestamp::as_millisecond);
    invalid |= strict
        && (time.is_some() && modified.is_none()
            || uris.is_some_and(|u| u != "[]" && cwd.is_none()));
    Summary {
        errors: FieldErrors {
            metadata: invalid,
            parent: parent_invalid,
        },
        present: true,
        title,
        cwd,
        parent,
        subagent: subagent.then_some(crate::EntryOrigin::Subagent),
        step_count,
        modified,
        ..Summary::default()
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static FTS_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default, Clone, Copy)]
pub(super) struct CatalogStatus {
    pub(super) parents_failed: bool,
    pub(super) fts_failed: bool,
}

impl CatalogStatus {
    pub(super) const fn any_failed(self) -> bool {
        self.parents_failed || self.fts_failed
    }
}

pub(super) fn catalog_with_status(
    conn: &rusqlite::Connection,
    ids: &str,
    strict: bool,
) -> crate::Result<(Catalog, CatalogStatus)> {
    let mut catalog = Catalog::new();
    let cols = index_columns(conn, "conversation_summaries")?;
    if strict {
        sqlite::require(
            &cols,
            &["conversation_id"],
            "Antigravity conversation summary",
        )?;
    }
    if cols.contains("conversation_id") {
        let query = format!(
            "SELECT conversation_id, {}, {}, {}, {}, {}, {}, {} FROM conversation_summaries WHERE {PARENT_FILTER}",
            sqlite::optional(&cols, "title"),
            sqlite::optional(&cols, "preview"),
            sqlite::optional(&cols, "workspace_uris"),
            sqlite::optional(&cols, "parent_conversation_id"),
            sqlite::optional(&cols, "agent_name"),
            sqlite::optional(&cols, "step_count"),
            if strict {
                sqlite::optional(&cols, "last_modified_time")
            } else {
                "NULL".into()
            }
        );
        let mut statement = conn.prepare(&query)?;
        let mut rows = statement.query([ids])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let summary = decode(row, &id, strict);
            match catalog.entry(id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(summary);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let existing = slot.get_mut();
                    existing.errors.parent |= summary.errors.parent;
                    if existing.parent.is_none() {
                        existing.parent = summary.parent;
                        existing.subagent = existing.subagent.or(summary.subagent);
                    }
                }
            }
        }
    }
    let parents = supplement_parents(conn, ids, &mut catalog);
    let fts = if strict {
        supplement_fts(conn, ids, &mut catalog)
    } else {
        Ok(())
    };
    let status = CatalogStatus {
        parents_failed: parents.is_err(),
        fts_failed: fts.is_err(),
    };
    Ok((catalog, status))
}

pub(super) fn catalog(
    conn: &rusqlite::Connection,
    ids: &str,
    policy: &Policy,
) -> crate::Result<Catalog> {
    let (catalog, status) = catalog_with_status(conn, ids, policy.strict)?;
    if status.parents_failed {
        policy.parents_failed.set(true);
    }
    if status.any_failed() {
        policy.supplement_failed.set(true);
    }
    Ok(catalog)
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
                "SELECT workspace FROM conversations_fts WHERE conversation_id COLLATE BINARY = ?1 AND chunk_index = -1 ORDER BY rowid DESC LIMIT 1",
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
            "SELECT MAX(archived) FROM conversations_fts WHERE conversation_id COLLATE BINARY = ?1",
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

fn invalid_summary(database: &Path) -> Diagnostic {
    malformed_metadata(
        database,
        "Antigravity conversation summary contains invalid metadata",
    )
}

fn supplement_parents(
    conn: &rusqlite::Connection,
    ids: &str,
    catalog: &mut Catalog,
) -> crate::Result<()> {
    if !index_columns(conn, "conversation_parents")?.is_empty() {
        let from_summaries: BTreeSet<String> = catalog
            .iter()
            .filter(|(_, summary)| summary.parent.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        parent_rows(
            conn,
            ids,
            "conversation_parents",
            "parent_id",
            |id, parent| {
                if from_summaries.contains(&id) {
                    return;
                }
                let summary = catalog.entry(id).or_default();
                summary.errors.parent |= parent.is_err();
                if summary.parent.is_none() {
                    summary.parent = parent.unwrap_or_default();
                }
            },
        )?;
    }
    Ok(())
}

fn parent_rows(
    conn: &rusqlite::Connection,
    ids: &str,
    table: &str,
    column: &str,
    mut add: impl FnMut(String, rusqlite::Result<Option<String>>),
) -> crate::Result<()> {
    let mut statement = conn.prepare(&format!(
        "SELECT conversation_id,{column} FROM {table} WHERE {PARENT_FILTER}"
    ))?;
    let mut rows = statement.query([ids])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let value = parent(row, 1, &id);
        add(id, value);
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct IndexedParents {
    pub(crate) links: BTreeMap<String, String>,
    malformed: BTreeSet<String>,
    incomplete: bool,
}

impl IndexedParents {
    pub(crate) fn unreadable(&self, id: &str) -> bool {
        self.malformed.contains(id) || (self.incomplete && !self.links.contains_key(id))
    }

    fn add_table(
        &mut self,
        conn: &rusqlite::Connection,
        table: &str,
        column: &str,
        visible: &impl Fn(&str) -> bool,
    ) -> crate::Result<()> {
        let columns = index_columns(conn, table)?;
        if columns.is_empty() || (table == "conversation_summaries" && !columns.contains(column)) {
            return Ok(());
        }
        let mut statement = conn.prepare(&format!(
            "SELECT conversation_id FROM {table} WHERE {column} IS NOT NULL"
        ))?;
        let mut ids = Vec::new();
        for row in statement.query_map([], |row| row.get::<_, String>(0))? {
            match row {
                Ok(id) if super::valid_id(&id) && visible(&id) => ids.push(id),
                Ok(_) => {}
                Err(_) => self.incomplete = true,
            }
        }
        parent_rows(
            conn,
            &serde_json::to_string(&ids)?,
            table,
            column,
            |id, parent| {
                if self.links.contains_key(&id) {
                    return;
                }
                match parent {
                    Ok(Some(parent)) => {
                        self.links.insert(id, parent);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.malformed.insert(id);
                    }
                }
            },
        )
    }
}

pub(crate) fn indexed_parents(
    conn: &rusqlite::Connection,
    visible: impl Fn(&str) -> bool,
) -> IndexedParents {
    let mut parents = IndexedParents::default();
    for (table, column) in [
        ("conversation_summaries", "parent_conversation_id"),
        ("conversation_parents", "parent_id"),
    ] {
        if parents.add_table(conn, table, column, &visible).is_err() {
            parents.incomplete = true;
        }
    }
    parents
}

fn summary_parent(
    conn: &rusqlite::Connection,
    id: &str,
    strict: bool,
) -> crate::Result<Option<rusqlite::Result<Option<String>>>> {
    let cols = index_columns(conn, "conversation_summaries")?;
    if strict {
        sqlite::require(
            &cols,
            &["conversation_id"],
            "Antigravity conversation summary",
        )?;
    }
    if !cols.contains("conversation_id") {
        return Ok(None);
    }
    let column = if cols.contains("parent_conversation_id") {
        "parent_conversation_id"
    } else {
        "NULL"
    };
    let ids = serde_json::json!([id]).to_string();
    let mut found: Option<rusqlite::Result<Option<String>>> = None;
    parent_rows(
        conn,
        &ids,
        "conversation_summaries",
        column,
        |_row_id, value| {
            found = match found.take() {
                None | Some(Ok(None)) => Some(value),
                Some(Err(err)) => Some(Err(err)),
                Some(Ok(Some(existing))) => match value {
                    Err(err) => Some(Err(err)),
                    Ok(_) => Some(Ok(Some(existing))),
                },
            };
        },
    )?;
    Ok(found)
}

pub(super) fn indexed_parent(
    policy: &Policy,
    database: &Path,
    snapshot: Option<&PrivateSnapshot>,
    id: &str,
) -> std::result::Result<Option<String>, Diagnostic> {
    if let Some(failure) = policy.summary_failure.get() {
        return Err(failure.clone());
    }
    let check_parent = |found: Option<String>, parent_err: bool| {
        if parent_err || (found.is_none() && policy.parents_failed.get()) {
            return Err(invalid_summary(database));
        }
        Ok(found)
    };
    if let Some(catalog) = policy.summaries() {
        let row = catalog.get(id);
        return check_parent(
            row.and_then(|s| s.parent.clone()),
            row.is_some_and(|s| s.errors.parent),
        );
    }
    let Some(snapshot) = snapshot else {
        return Ok(None);
    };
    let connection = sqlite::open(snapshot).map_err(|_| {
        metadata_unavailable(
            database,
            "Antigravity summaries database could not be opened",
        )
    })?;
    let (found, parent_err) = match summary_parent(&connection, id, policy.strict)
        .map_err(|_| invalid_summary(database))?
    {
        Some(Ok(parent)) => (parent, false),
        Some(Err(_)) => (None, true),
        None => (None, false),
    };
    if found.is_some() {
        return check_parent(found, parent_err);
    }
    let ids = serde_json::json!([id]).to_string();
    let mut parents = Catalog::new();
    if supplement_parents(&connection, &ids, &mut parents).is_err() {
        policy.parents_failed.set(true);
        policy.supplement_failed.set(true);
    }
    let row = parents.get(id);
    check_parent(
        row.and_then(|s| s.parent.clone()),
        parent_err || row.is_some_and(|s| s.errors.parent),
    )
}

fn supplement_fts(
    conn: &rusqlite::Connection,
    ids: &str,
    catalog: &mut Catalog,
) -> crate::Result<()> {
    let cols = sqlite::columns(conn, "conversations_fts")?;
    if !cols.contains("conversation_id") || !cols.contains("chunk_index") {
        return Ok(());
    }
    #[cfg(test)]
    FTS_SCANS.set(FTS_SCANS.get() + 1);
    let sql = format!(
        "SELECT conversation_id,{},{},{} FROM conversations_fts WHERE {FILTER} AND chunk_index=-1 ORDER BY rowid DESC",
        sqlite::optional(&cols, "archived"),
        sqlite::optional(&cols, "title"),
        sqlite::optional(&cols, "workspace")
    );
    let mut statement = conn.prepare(&sql)?;
    let mut rows = statement.query([ids])?;
    let mut seen = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let Some(summary) = catalog.get_mut(&id).filter(|summary| summary.present) else {
            continue;
        };
        let latest = (
            field::<i64>(row, 1, &mut summary.errors.metadata),
            field::<String>(row, 2, &mut summary.errors.metadata),
            field::<String>(row, 3, &mut summary.errors.metadata),
        );
        if let Some(previous) = seen.get(&id) {
            summary.errors.metadata |= previous != &latest;
            continue;
        }
        seen.insert(id, latest.clone());
        let (archived, title, workspace) = latest;
        summary.archived = archived.unwrap_or_default() != 0;
        summary.title = summary.title.take().or_else(|| clean(title));
        if summary.cwd.is_none()
            && let Some(workspace) = clean(workspace)
        {
            summary.cwd = workspace_path(&workspace);
            summary.errors.metadata |= summary.cwd.is_none();
        }
    }
    Ok(())
}

pub(super) fn snapshot_summaries(
    policy: &Policy,
    database: &Path,
    staging: Option<&Path>,
) -> std::result::Result<Option<(Arc<PrivateSnapshot>, Fingerprint)>, LineageError> {
    match fs::symlink_metadata(database) {
        Ok(meta) if meta.is_file() => sqlite::guarded_snapshot(database, staging, &policy.guard)
            .map(Some)
            .map_err(|err| {
                if sqlite::transient_change(&err) {
                    LineageError::Changed
                } else {
                    LineageError::Diagnostic(metadata_unavailable(
                        database,
                        "Antigravity summaries database could not be snapshotted",
                    ))
                }
            }),
        Ok(_) => Err(LineageError::Diagnostic(metadata_unavailable(
            database,
            "Antigravity summaries database is not a regular file",
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(LineageError::Diagnostic(metadata_unavailable(
            database,
            "Antigravity summaries database metadata could not be read",
        ))),
    }
}

pub(super) fn read_summary(
    policy: &Policy,
    database: &Path,
    snapshot: Option<&Arc<PrivateSnapshot>>,
    staging: Option<&Path>,
    id: &str,
) -> (Summary, Option<Diagnostic>) {
    if let Some(failure) = policy.summary_failure.get() {
        return (Summary::default(), Some(failure.clone()));
    }
    if let Some(catalog) = policy.summaries() {
        return lineage(policy, database, id, |key| {
            query_conversation(
                policy,
                None,
                database,
                key,
                catalog.get(key).cloned().unwrap_or_default(),
            )
        });
    }
    let owned_snapshot;
    let snap = if let Some(existing) = snapshot {
        existing.as_ref()
    } else {
        match snapshot_summaries(policy, database, staging) {
            Ok(Some((snap, _))) => {
                owned_snapshot = snap;
                owned_snapshot.as_ref()
            }
            Ok(None) => return (Summary::default(), None),
            Err(LineageError::Diagnostic(failure)) => {
                return (Summary::default(), Some(failure));
            }
            Err(LineageError::Changed) => {
                return (
                    Summary::default(),
                    Some(metadata_unavailable(
                        database,
                        "Antigravity summaries database could not be snapshotted",
                    )),
                );
            }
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
    lineage(policy, database, id, |key| {
        catalog(&tx, &serde_json::json!([key]).to_string(), policy).map_or_else(
            |_| (Summary::default(), Some(invalid_summary(database))),
            |mut rows| {
                query_conversation(
                    policy,
                    Some(&tx),
                    database,
                    key,
                    rows.remove(key).unwrap_or_default(),
                )
            },
        )
    })
}

fn lineage(
    policy: &Policy,
    database: &Path,
    id: &str,
    read: impl Fn(&str) -> (Summary, Option<Diagnostic>),
) -> (Summary, Option<Diagnostic>) {
    let (mut summary, mut diag) = read(id);
    if summary
        .parent
        .as_ref()
        .is_some_and(|parent| policy.hidden_ancestor(id, parent))
    {
        summary.parent = None;
    }
    if summary.cwd.is_some() || summary.parent.is_none() {
        return (summary, diag);
    }
    summary.fallback = policy.workspace(id);
    let mut seen = BTreeSet::from([id.to_owned()]);
    let mut next = summary.parent.clone();
    while let Some(parent) = next.filter(|_| summary.fallback.is_none()) {
        if seen.len() > MAX_LINEAGE || !seen.insert(parent.clone()) {
            diag = diag.or_else(|| Some(invalid_summary(database)));
            break;
        }
        let (ancestor, failure) = read(&parent);
        summary.fallback = ancestor.cwd.or_else(|| policy.workspace(&parent));
        if let Some(failure) = failure {
            diag = diag.or(Some(failure));
            break;
        }
        next = ancestor
            .parent
            .filter(|parent| summary.fallback.is_none() && !policy.hidden_ancestor(id, parent));
    }
    (summary, diag)
}

fn query_conversation(
    policy: &Policy,
    conn: Option<&rusqlite::Connection>,
    database: &Path,
    id: &str,
    mut summary: Summary,
) -> (Summary, Option<Diagnostic>) {
    let mut failure =
        (summary.errors.metadata || summary.errors.parent).then(|| invalid_summary(database));
    if !policy.strict
        && failure.is_none()
        && let Some(conn) = conn
    {
        failure = query_fts(conn, database, id, &mut summary);
    }
    if summary.parent.is_some() {
        summary.subagent = Some(crate::EntryOrigin::Subagent);
    }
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
pub(super) struct Workspaces {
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

fn history_workspaces(bytes: &[u8], policy: Option<&Policy>, wanted: Option<&str>) -> Mapped {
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
        if let Some(id) = record["conversationId"].as_str()
            && wanted.is_none_or(|wanted| wanted == id)
            && !policy.is_some_and(|p| p.hidden(id))
            && let Some(path) = record["workspace"].as_str().and_then(workspace_path)
        {
            mapped
                .mapping
                .entry(id.to_owned())
                .or_default()
                .insert(path);
        }
    }
    mapped
}

fn cache_workspaces(bytes: &[u8], policy: Option<&Policy>, wanted: Option<&str>) -> Mapped {
    let Ok(entries) = serde_json::from_slice::<BTreeMap<String, String>>(bytes) else {
        return Mapped {
            malformed: 1,
            ..Mapped::default()
        };
    };
    let mut mapping: Mapping = BTreeMap::new();
    for (workspace, id) in entries {
        if wanted.is_none_or(|wanted| wanted == id)
            && !policy.is_some_and(|p| p.hidden(&id))
            && let Some(path) = workspace_path(&workspace)
        {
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
    parse: impl FnOnce(&[u8]) -> Mapped,
    diagnostics: &mut Vec<Diagnostic>,
    history_advisory: bool,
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
        let message = if history_advisory {
            "Antigravity prompt history contains malformed records".into()
        } else {
            format!(
                "{} Antigravity workspace mapping records are malformed",
                mapped.malformed
            )
        };
        diagnostics.push(malformed_metadata(path, &message));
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
    pub(super) fn load(
        root: &Path,
        policy: Option<&Policy>,
        wanted: Option<&str>,
    ) -> (Self, Vec<Diagnostic>) {
        let [history, cache] = workspace_mapping_files(root);
        let mut diagnostics = Vec::new();
        let mut load = |path: &Path, parse: fn(&[u8], Option<&Policy>, Option<&str>) -> Mapped| {
            if policy.is_some_and(|p| p.guard.hides(path)) {
                return Mapping::new();
            }
            let strict = policy.is_some_and(|p| p.strict);
            if path == cache && super::check_regular_dir(&root.join("cache")).is_err() {
                diagnostics.push(if strict {
                    malformed_metadata(path, "Antigravity workspace cache could not be read")
                } else {
                    metadata_unavailable(path, "Antigravity workspace mappings could not be read")
                });
                return Mapping::new();
            }
            load_mapping(
                path,
                |bytes| parse(bytes, policy, wanted),
                &mut diagnostics,
                strict && path == history,
            )
        };
        let workspaces = Self {
            history: load(&history, history_workspaces),
            cache: load(&cache, cache_workspaces),
        };
        (workspaces, diagnostics)
    }

    pub(super) fn unique(&self, id: &str) -> Option<PathBuf> {
        let only = |map: &Mapping| {
            map.get(id)
                .filter(|paths| paths.len() == 1)
                .and_then(|paths| paths.first().cloned())
        };
        only(&self.history).or_else(|| only(&self.cache))
    }
}

pub(super) fn resolve_cwd(
    summary: &Summary,
    native: impl FnOnce() -> std::result::Result<Option<PathBuf>, Diagnostic>,
    fallback: impl FnOnce() -> (Option<PathBuf>, Vec<Diagnostic>),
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
    let (cwd, mapping_diagnostics) = fallback();
    diagnostics.extend(mapping_diagnostics);
    (cwd, diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn resolve_cwd(
        root: Option<&Path>,
        id: &str,
        summary: &Summary,
        native: impl FnOnce() -> std::result::Result<Option<PathBuf>, Diagnostic>,
    ) -> (Option<PathBuf>, Vec<Diagnostic>) {
        super::resolve_cwd(summary, native, || {
            let Some(root) = root else {
                return (None, Vec::new());
            };
            let (workspaces, diagnostics) = Workspaces::load(root, None, Some(id));
            (workspaces.unique(id), diagnostics)
        })
    }

    #[test]
    fn pbtxt_handles_non_ascii_comments_separators_and_nested_blocks() {
        let text = "# archived:true\n# café\nmeta { title:\"nested\" archived:true }\nmeta_colon:{ title:\"nested2\" }\ntitle:\"Real \\\"Title\\\"\" archived:true;\n";
        let ann = parse_annotation(text).unwrap();
        assert_eq!(ann.title.as_deref(), Some("Real \"Title\""));
        assert_eq!(ann.archived, Some(true));

        let non_ascii = "café title:\"Ok\" archived:false,";
        let ann2 = parse_annotation(non_ascii).unwrap();
        assert_eq!(ann2.title.as_deref(), Some("Ok"));
        assert_eq!(ann2.archived, Some(false));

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
    fn cwd_prefers_exact_history_then_cache() {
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
        assert_eq!(workspaces.unique("a"), Some(PathBuf::from("/history")));
        assert_eq!(workspaces.unique("split"), Some(PathBuf::from("/cached")));
        assert_eq!(workspaces.unique("p"), Some(PathBuf::from("/parent")));
        assert_eq!(workspaces.unique("x"), None);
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
            b"{\"conversationId\":\"a\",\"workspace\":\"/w\"}\n[]\n{\"conversationId\":\"b\",\"workspace\":\"/v\"}\n{\"conversationId\":\"c\",\"work",None,None,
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
        assert_eq!(cache_workspaces(b"[]", None, None).malformed, 1);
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
