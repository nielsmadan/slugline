//! `OpenCode` 2 sessions in a private snapshot of its `opencode.db`.

use super::{
    Discovery, DiscoveryLookup, Fingerprint, ParseObserver, ParseOptions, ParsedSession,
    RawSession, Source, sqlite,
    value::{diagnostic, flatten, string, tool_text},
};
use crate::{
    Agent, DiscoveryContext, Entry, EntryOrigin, Kind, Result, Searchable, Session, SessionKey,
    Timestamp, TitleOrigin, exclude::Guard, hex::hex, origin,
};
use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

const LEGACY_MESSAGE: &str =
    "OpenCode 1.x storage is unsupported; start OpenCode 2 once to migrate it";
const UNAVAILABLE_MESSAGE: &str =
    "OpenCode database could not be read consistently or has an unsupported schema";
const MIGRATION_MESSAGE: &str =
    "OpenCode has not finished migrating 1.x sessions; start OpenCode 2 to complete it";
const UNSUPPORTED_SCHEMA_MESSAGE: &str = "OpenCode database has an unsupported schema";
const SCHEMA_LABEL: &str = "OpenCode database";

/// Reads `OpenCode` 2 sessions; not resumable from a byte offset.
pub struct Opencode(sqlite::Reader);

impl Opencode {
    pub fn new(ctx: &DiscoveryContext) -> Self {
        Self(sqlite::Reader {
            bound: ctx.clone(),
            staging: None,
            agent: Agent::Opencode,
        })
    }

    pub(crate) fn with_staging(ctx: &DiscoveryContext, staging: &Path) -> Self {
        let mut reader = Self::new(ctx);
        reader.0.staging = Some(staging.into());
        reader
    }
}

struct Queries {
    sessions: String,
    messages: String,
    parts: Option<String>,
    message_aggregates: String,
    part_aggregates: Option<String>,
}

impl Queries {
    fn new(connection: &Connection) -> Result<Self> {
        let unsupported = SCHEMA_LABEL;
        let session = sqlite::columns(connection, "session_v2")?;
        sqlite::require(
            &session,
            &["id", "directory", "title", "time_created", "time_updated"],
            unsupported,
        )?;
        let message = sqlite::columns(connection, "session_message")?;
        sqlite::require(
            &message,
            &["id", "session_id", "type", "seq", "data"],
            unsupported,
        )?;
        let part = sqlite::columns(connection, "session_part")?;
        let has_parts = !part.is_empty();
        if has_parts {
            sqlite::require(
                &part,
                &["message_id", "session_id", "ordinal", "data"],
                unsupported,
            )?;
        }
        let message_created = sqlite::optional(&message, "time_created");
        let message_updated = sqlite::optional(&message, "time_updated");
        let visible = sqlite::visible("session_id");
        let part_updated = sqlite::optional(&part, "time_updated");
        Ok(Self {
            sessions: format!(
                "SELECT id, {}, directory, title, time_created, time_updated, {}, {} FROM session_v2",
                sqlite::optional(&session, "parent_id"),
                sqlite::optional(&session, "time_archived"),
                sqlite::optional(&session, "revert"),
            ),
            messages: format!(
                "SELECT id, session_id, type, seq, data, {message_created}, {message_updated} FROM session_message"
            ),
            parts: has_parts
                .then(|| "SELECT message_id, ordinal, data FROM session_part".to_string()),
            message_aggregates: format!(
                "SELECT session_id, count(*), max(seq), max(rowid), max({message_updated}) FROM session_message WHERE {visible} GROUP BY session_id COLLATE BINARY"
            ),
            part_aggregates: has_parts.then(|| {
                format!(
                    "SELECT session_id, count(*), max(rowid), max({part_updated}) FROM session_part WHERE {visible} GROUP BY session_id COLLATE BINARY"
                )
            }),
        })
    }

    fn header(&self) -> String {
        format!("{} WHERE id COLLATE BINARY=?", self.sessions)
    }

    fn messages_of(&self) -> String {
        format!(
            "{} WHERE session_id COLLATE BINARY=? ORDER BY seq",
            self.messages
        )
    }

    fn parts_of(&self) -> Option<String> {
        self.parts.as_ref().map(|parts| {
            format!("{parts} WHERE session_id COLLATE BINARY=? ORDER BY message_id, ordinal")
        })
    }
}

fn change_keys(
    connection: &Connection,
    queries: &Queries,
    guard: &Guard<'_>,
    target: Option<&str>,
) -> Result<Vec<(String, Fingerprint)>> {
    sqlite::record_ids(
        connection,
        "session_v2",
        "id",
        Agent::Opencode,
        guard,
        target,
    )?;
    let hidden = guard.ids(Agent::Opencode);
    let params = (&hidden, target);
    let rows = connection
        .prepare(&format!(
            "{} WHERE {}",
            queries.sessions,
            sqlite::visible("id")
        ))?
        .query_map(params, |row| {
            Ok((row.get::<_, String>(0)?, sqlite::row_values(row)?))
        })?
        .collect::<std::result::Result<Vec<(String, Vec<Value>)>, _>>()?;
    let messages = sqlite::aggregates(connection, &queries.message_aggregates, params)?;
    let parts = queries
        .part_aggregates
        .as_deref()
        .map(|sql| sqlite::aggregates(connection, sql, params))
        .transpose()?
        .unwrap_or_default();
    rows.into_iter()
        .map(|(id, row)| {
            if id.is_empty() {
                return Err(crate::Error::InvalidArgument(
                    "OpenCode session has no identity".into(),
                ));
            }
            let key = json!([
                "session",
                row,
                messages.get(&id).cloned().unwrap_or(Value::Null),
                parts.get(&id).cloned().unwrap_or(Value::Null),
            ]);
            Ok((id, sqlite::change_fingerprint(&key)?))
        })
        .collect()
}

struct Header {
    parent: Option<String>,
    directory: Option<String>,
    title: Option<String>,
    created_at: Option<i64>,
    updated_at: Option<i64>,
    archived: bool,
    revert: Option<String>,
}

struct MessageRow {
    id: String,
    seq: i64,
    kind: String,
    created_at: Option<i64>,
    data: Option<Value>,
}

struct PartRow {
    ordinal: i64,
    data: Option<Value>,
}

fn json_object(text: Option<String>) -> Option<Value> {
    text.and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .filter(Value::is_object)
}

fn placeholder_title(title: &str) -> bool {
    const STAMP: &[u8] = b"0000-00-00T00:00:00.000Z";
    let Some(stamp) = title
        .strip_prefix("New session - ")
        .or_else(|| title.strip_prefix("Child session - "))
    else {
        return false;
    };
    stamp.len() == STAMP.len()
        && stamp
            .bytes()
            .zip(STAMP)
            .all(|(byte, &pattern)| match pattern {
                b'0' => byte.is_ascii_digit(),
                _ => byte == pattern,
            })
}

fn hashed_rows(
    connection: &Connection,
    sql: &str,
    id: &str,
    tag: u8,
    digest: &mut Sha256,
    mut on_row: impl FnMut(&Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut statement = connection.prepare_cached(sql)?;
    let mut rows = statement.query([id])?;
    while let Some(row) = rows.next()? {
        sqlite::hash_full_row(digest, tag, row)?;
        on_row(row)?;
    }
    Ok(())
}

fn load_header(
    connection: &Connection,
    queries: &Queries,
    id: &str,
    digest: &mut Sha256,
) -> Result<Header> {
    let mut header = None;
    hashed_rows(connection, &queries.header(), id, b'h', digest, |row| {
        header = Some(Header {
            parent: row.get::<_, Option<String>>(1)?.filter(|s| !s.is_empty()),
            directory: row.get::<_, Option<String>>(2)?.filter(|s| !s.is_empty()),
            title: row
                .get::<_, Option<String>>(3)?
                .filter(|s| !s.trim().is_empty() && !placeholder_title(s)),
            created_at: row.get(4)?,
            updated_at: row.get(5)?,
            archived: row.get::<_, Option<i64>>(6)?.is_some(),
            revert: row.get(7)?,
        });
        Ok(())
    })?;
    header.ok_or(rusqlite::Error::QueryReturnedNoRows.into())
}

fn load_messages(
    connection: &Connection,
    queries: &Queries,
    session: &str,
    digest: &mut Sha256,
) -> Result<(Vec<MessageRow>, u64)> {
    let mut messages = Vec::new();
    let mut malformed = 0;
    hashed_rows(
        connection,
        &queries.messages_of(),
        session,
        b'm',
        digest,
        |row| {
            let data = json_object(row.get(4)?);
            malformed += u64::from(data.is_none());
            messages.push(MessageRow {
                id: row.get(0)?,
                seq: row.get(3)?,
                kind: row.get(2)?,
                created_at: row.get(5)?,
                data,
            });
            Ok(())
        },
    )?;
    Ok((messages, malformed))
}

fn load_parts(
    connection: &Connection,
    queries: &Queries,
    session: &str,
    digest: &mut Sha256,
) -> Result<(BTreeMap<String, Vec<PartRow>>, u64)> {
    let Some(query) = queries.parts_of() else {
        return Ok((BTreeMap::new(), 0));
    };
    let mut parts: BTreeMap<String, Vec<PartRow>> = BTreeMap::new();
    let mut malformed = 0;
    hashed_rows(connection, &query, session, b'p', digest, |row| {
        let data = json_object(row.get(2)?);
        malformed += u64::from(data.is_none());
        parts.entry(row.get(0)?).or_default().push(PartRow {
            ordinal: row.get(1)?,
            data,
        });
        Ok(())
    })?;
    Ok((parts, malformed))
}

fn finish_digest(digest: Sha256) -> String {
    hex(digest.finalize())
}

fn content_hashes(
    connection: &Connection,
    queries: &Queries,
    ids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, String>> {
    ids.iter()
        .map(|id| Ok(((*id).to_owned(), content_hash(connection, queries, id)?)))
        .collect()
}

fn content_hash(connection: &Connection, queries: &Queries, id: &str) -> Result<String> {
    let mut digest = Sha256::default();
    let no_row = |_: &Row<'_>| Ok(());
    hashed_rows(connection, &queries.header(), id, b'h', &mut digest, no_row)?;
    hashed_rows(
        connection,
        &queries.messages_of(),
        id,
        b'm',
        &mut digest,
        no_row,
    )?;
    if let Some(query) = queries.parts_of() {
        hashed_rows(connection, &query, id, b'p', &mut digest, no_row)?;
    }
    Ok(finish_digest(digest))
}

enum Inventory {
    Ready {
        sessions: Vec<RawSession>,
        migration_pending: bool,
    },
    Legacy,
}

fn migration_pending(
    connection: &Connection,
    guard: &Guard<'_>,
    target: Option<&str>,
) -> Result<bool> {
    let value: Option<String> = if sqlite::table_exists(connection, "kv")? {
        connection
            .query_row(
                "SELECT value FROM kv WHERE key='migration.v1-v2'",
                [],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
    } else {
        None
    };
    let completed = value
        .and_then(|value| serde_json::from_str::<Value>(&value).ok())
        .and_then(|value| string(&value, "phase"))
        .is_some_and(|phase| phase == "completed");
    if completed || !sqlite::table_exists(connection, "session")? {
        return Ok(false);
    }
    legacy_rows(connection, guard, target)
}

fn legacy_rows(connection: &Connection, guard: &Guard<'_>, target: Option<&str>) -> Result<bool> {
    if !sqlite::columns(connection, "session")?.contains("id") {
        return Ok(
            connection.query_row("SELECT EXISTS(SELECT 1 FROM session)", [], |row| row.get(0))?
        );
    }
    sqlite::record_ids(connection, "session", "id", Agent::Opencode, guard, target)?;
    Ok(connection.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM session WHERE {})",
            sqlite::visible("id")
        ),
        (guard.ids(Agent::Opencode), target),
        |row| row.get(0),
    )?)
}

fn inventory(
    ctx: &DiscoveryContext,
    lookup: Option<&dyn DiscoveryLookup>,
    staging: Option<&Path>,
    guard: &Guard<'_>,
    target: Option<&str>,
) -> Result<Inventory> {
    let path = &ctx.roots.opencode_db;
    let dependencies = sqlite::dependencies(path);
    let (snapshot, _) = sqlite::guarded_snapshot(path, staging, guard)?;
    let connection = sqlite::open(&snapshot)?;
    let transaction = connection.unchecked_transaction()?;
    if !sqlite::table_exists(&transaction, "session_v2")? {
        if sqlite::table_exists(&transaction, "session")? {
            if !guard.exclusions().is_empty()
                && !legacy_rows(&transaction, guard, target)?
                && connection.query_row("SELECT EXISTS(SELECT 1 FROM session)", [], |row| {
                    row.get::<_, bool>(0)
                })?
            {
                return Ok(Inventory::Ready {
                    sessions: vec![],
                    migration_pending: false,
                });
            }
            return Ok(Inventory::Legacy);
        }
        return Err(crate::Error::InvalidArgument(
            UNSUPPORTED_SCHEMA_MESSAGE.into(),
        ));
    }
    let queries = Queries::new(&transaction)?;
    let found = change_keys(&transaction, &queries, guard, target)?;
    let store = sqlite::Store {
        agent: Agent::Opencode,
        path,
        dependencies: &dependencies,
        snapshot: &snapshot,
    };
    let sessions = sqlite::raw_sessions(&found, lookup, &store, |ids| {
        content_hashes(&transaction, &queries, ids)
    });
    Ok(Inventory::Ready {
        sessions,
        migration_pending: migration_pending(&transaction, guard, target)?,
    })
}

fn milliseconds(value: Option<i64>) -> Option<Timestamp> {
    value.filter(|time| *time > 0)
}

fn timestamp(message: &MessageRow) -> Option<Timestamp> {
    milliseconds(
        message
            .data
            .as_ref()
            .and_then(|data| data["time"]["created"].as_i64()),
    )
    .or_else(|| milliseconds(message.created_at))
}

struct Item {
    role: String,
    kind: Kind,
    origin: EntryOrigin,
    subtype: Option<String>,
    tool_name: Option<String>,
    automated: bool,
    searchable: Searchable,
    text: String,
}

fn item(role: &str, kind: Kind, origin: EntryOrigin, subtype: Option<&str>, text: String) -> Item {
    Item {
        role: role.into(),
        kind,
        origin,
        subtype: subtype.map(Into::into),
        tool_name: None,
        automated: false,
        searchable: Searchable::Text,
        text,
    }
}

fn meta_item(subtype: &str, text: String) -> Item {
    Item {
        automated: true,
        ..item("meta", Kind::Meta, EntryOrigin::System, Some(subtype), text)
    }
}

fn tool_call_text(name: String, state: &Value) -> String {
    [Some(name), tool_text(&state["input"])]
        .into_iter()
        .flatten()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn tool_output(state: &Value) -> Option<String> {
    if state["status"].as_str() == Some("error") {
        if let Some(message) = string(&state["error"], "message").filter(|s| !s.trim().is_empty()) {
            return Some(message);
        }
        if let Some(message) = state["error"].as_str().filter(|s| !s.trim().is_empty()) {
            return Some(message.into());
        }
    }
    let content = state["content"].as_array()?;
    let text = content
        .iter()
        .filter(|item| item["type"].as_str() == Some("text"))
        .filter_map(|item| item["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if !text.trim().is_empty() {
        return Some(text);
    }
    let flattened = content
        .iter()
        .filter(|item| item["type"].as_str() != Some("text"))
        .map(flatten)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    (!flattened.is_empty()).then_some(flattened)
}

fn content_items(content: &Value) -> Vec<Item> {
    match content["type"].as_str().unwrap_or("") {
        "text" => vec![item(
            "assistant",
            Kind::Message,
            EntryOrigin::Assistant,
            None,
            string(content, "text").unwrap_or_default(),
        )],
        "reasoning" => vec![item(
            "assistant",
            Kind::Meta,
            EntryOrigin::Assistant,
            Some("reasoning"),
            string(content, "text").unwrap_or_default(),
        )],
        "tool" => {
            let name = string(content, "name").unwrap_or_default();
            let state = &content["state"];
            let call = Item {
                tool_name: string(content, "name"),
                ..item(
                    "assistant",
                    Kind::Tool,
                    EntryOrigin::ToolCall,
                    Some("tool_call"),
                    tool_call_text(name, state),
                )
            };
            let result = tool_output(state).map(|text| Item {
                tool_name: string(content, "name"),
                searchable: Searchable::ToolResult,
                ..item(
                    "tool",
                    Kind::Tool,
                    EntryOrigin::ToolResult,
                    Some("tool_result"),
                    text,
                )
            });
            vec![Some(call), result].into_iter().flatten().collect()
        }
        other => vec![meta_item(other, flatten(content))],
    }
}

fn message_items(kind: &str, data: &Value) -> Vec<Item> {
    match kind {
        "user" => vec![item(
            "user",
            Kind::Message,
            EntryOrigin::Human,
            None,
            string(data, "text").unwrap_or_default(),
        )],
        "synthetic" | "system" | "skill" => {
            vec![meta_item(kind, string(data, "text").unwrap_or_default())]
        }
        "compaction" if data["status"].as_str() == Some("completed") => vec![meta_item(
            "compaction",
            string(data, "summary").unwrap_or_default(),
        )],
        "shell" => vec![Item {
            tool_name: Some("shell".into()),
            ..item(
                "user",
                Kind::Tool,
                EntryOrigin::Command,
                Some("shell"),
                format!(
                    "{}\n{}",
                    string(data, "command").unwrap_or_default(),
                    flatten(&data["output"])
                ),
            )
        }],
        "compaction" | "idle" | "agent-switched" | "model-switched" | "location-switched" => {
            Vec::new()
        }
        other => vec![meta_item(other, flatten(data))],
    }
}

fn assistant_contents<'a>(
    message: &'a MessageRow,
    parts: &'a BTreeMap<String, Vec<PartRow>>,
    data: &'a Value,
) -> Vec<(String, &'a Value)> {
    let mut contents = Vec::new();
    if let Some(parts) = parts.get(&message.id) {
        for part in parts {
            if let Some(content) = &part.data {
                contents.push((format!("{}:{}", message.id, part.ordinal), content));
            }
        }
    }
    if let Some(inline) = data["content"].as_array() {
        for (number, content) in inline.iter().enumerate() {
            contents.push((format!("{}:inline-{number}", message.id), content));
        }
    }
    contents
}

fn revert_seq(revert: Option<&str>, messages: &[MessageRow]) -> Option<i64> {
    revert
        .and_then(|revert| serde_json::from_str::<Value>(revert).ok())
        .filter(Value::is_object)
        .and_then(|revert| string(&revert, "messageID"))
        .and_then(|id| messages.iter().find(|message| message.id == id))
        .map(|message| message.seq)
}

fn source_id(prefix: &str, item: &Item) -> String {
    if item.searchable == Searchable::ToolResult {
        format!("{prefix}:result")
    } else {
        prefix.into()
    }
}

fn entries(item: Item, timestamp: Option<Timestamp>, source_id: String) -> Vec<Entry> {
    if item.text.trim().is_empty() {
        return Vec::new();
    }
    let template = Entry {
        session: SessionKey {
            agent: Agent::Opencode,
            id: String::new(),
        },
        index: 0,
        source_id,
        timestamp,
        timestamp_raw: None,
        role: item.role,
        kind: item.kind,
        origin: item.origin,
        subtype: item.subtype,
        tool_name: item.tool_name,
        automated: item.automated,
        searchable: item.searchable,
        text: String::new(),
    };
    if !(template.role == "user" && template.kind == Kind::Message) {
        return vec![Entry {
            text: item.text,
            ..template
        }];
    }
    origin::split_user_text(&item.text)
        .into_iter()
        .enumerate()
        .map(|(segment, part)| Entry {
            source_id: if segment == 0 {
                template.source_id.clone()
            } else {
                format!("{}.{segment}", template.source_id)
            },
            kind: part.kind,
            origin: part.origin,
            subtype: part.subtype,
            automated: part.automated,
            text: part.text,
            ..template.clone()
        })
        .collect()
}

impl Source for Opencode {
    fn agent(&self) -> Agent {
        Agent::Opencode
    }

    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        Ok(self
            .inventory(ctx, lookup, None)?
            .into_discovery(self.agent()))
    }

    fn inventory(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
        key: Option<&SessionKey>,
    ) -> Result<super::Inventory> {
        let guard = Guard::for_discovery(&self.0.bound, ctx)?;
        let staging = self.0.staging.as_deref();
        let discovery = if key.is_some_and(|key| key.agent != self.agent() || guard.lists(key))
            | sqlite::hidden_store(&guard, &ctx.roots.opencode_db, staging)
        {
            Discovery {
                complete_agents: BTreeSet::from([self.agent()]),
                ..Discovery::default()
            }
        } else {
            match inventory(ctx, lookup, staging, &guard, key.map(|key| key.id.as_str())) {
                Ok(Inventory::Ready {
                    sessions,
                    migration_pending,
                }) => Discovery {
                    sessions,
                    diagnostics: migration_pending
                        .then(|| {
                            diagnostic(
                                Agent::Opencode,
                                &ctx.roots.opencode_db,
                                "migration_pending",
                                MIGRATION_MESSAGE,
                            )
                        })
                        .into_iter()
                        .collect(),
                    complete_agents: if migration_pending {
                        BTreeSet::new()
                    } else {
                        BTreeSet::from([Agent::Opencode])
                    },
                    ..Discovery::default()
                },
                Ok(Inventory::Legacy) => Discovery {
                    diagnostics: vec![diagnostic(
                        Agent::Opencode,
                        &ctx.roots.opencode_db,
                        "unsupported_legacy_store",
                        LEGACY_MESSAGE,
                    )],
                    ..Discovery::default()
                },
                Err(crate::Error::Excluded(_)) => Discovery {
                    complete_agents: BTreeSet::from([Agent::Opencode]),
                    ..Discovery::default()
                },
                Err(_)
                    if !ctx.roots.opencode_db.exists()
                        && guard.hides(&ctx.roots.opencode_legacy_storage) =>
                {
                    Discovery {
                        complete_agents: BTreeSet::from([Agent::Opencode]),
                        ..Discovery::default()
                    }
                }
                Err(_) => {
                    let (code, message) = if !ctx.roots.opencode_db.exists()
                        && ctx.roots.opencode_legacy_storage.exists()
                    {
                        ("unsupported_legacy_store", LEGACY_MESSAGE)
                    } else {
                        ("source_unavailable", UNAVAILABLE_MESSAGE)
                    };
                    Discovery {
                        diagnostics: vec![diagnostic(
                            Agent::Opencode,
                            &ctx.roots.opencode_db,
                            code,
                            message,
                        )],
                        ..Discovery::default()
                    }
                }
            }
        };
        Ok(super::Inventory {
            discovery,
            matches: guard.met(),
        })
    }

    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        _observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        sqlite::require_full_read(Agent::Opencode, options)?;
        let guard = Guard::new(&self.0.bound)?;
        let snapshot = self.0.snapshot_for(raw, &guard)?;
        let connection = sqlite::open(&snapshot)?;
        let transaction = connection.unchecked_transaction()?;
        let queries = Queries::new(&transaction)?;
        let mut digest = Sha256::default();
        let header = load_header(&transaction, &queries, &raw.key.id, &mut digest)?;
        let (messages, mut malformed) =
            load_messages(&transaction, &queries, &raw.key.id, &mut digest)?;
        let (parts, malformed_parts) =
            load_parts(&transaction, &queries, &raw.key.id, &mut digest)?;
        malformed += malformed_parts;
        let parent = header.parent.map(|id| SessionKey {
            agent: Agent::Opencode,
            id,
        });
        let mut session = Session {
            key: raw.key.clone(),
            title_origin: header.title.as_ref().map(|_| TitleOrigin::Native),
            title: header.title,
            cwd: header.directory.map(PathBuf::from),
            branch: None,
            started_at: milliseconds(header.created_at),
            updated_at: milliseconds(header.updated_at),
            source_updated_at: milliseconds(header.updated_at),
            parent,
            archived: header.archived,
            source: raw.source.clone(),
        };
        let session_origin = session.parent.is_some().then_some(EntryOrigin::Subagent);
        let mut index = 0;
        let mut emit_item =
            |item: Item, timestamp: Option<Timestamp>, source_id: String| -> Result<()> {
                for mut entry in entries(item, timestamp, source_id) {
                    entry.session = session.key.clone();
                    entry.index = index;
                    super::derive_title(&mut session, &entry);
                    origin::apply_session_automated(&mut entry, session_origin);
                    emit(entry)?;
                    index += 1;
                }
                Ok(())
            };
        let reverted_from = revert_seq(header.revert.as_deref(), &messages);
        for message in &messages {
            if reverted_from.is_some_and(|seq| message.seq >= seq) {
                continue;
            }
            let Some(data) = &message.data else {
                continue;
            };
            let timestamp = timestamp(message);
            if message.kind == "assistant" {
                for (prefix, content) in assistant_contents(message, &parts, data) {
                    for output in content_items(content) {
                        let id = source_id(&prefix, &output);
                        emit_item(output, timestamp, id)?;
                    }
                }
            } else {
                for output in message_items(&message.kind, data) {
                    emit_item(output, timestamp, message.id.clone())?;
                }
            }
        }
        let diagnostics = if malformed == 0 {
            Vec::new()
        } else {
            vec![diagnostic(
                Agent::Opencode,
                Path::new(&raw.source),
                "malformed_records",
                "OpenCode session contains malformed message or part records",
            )]
        };
        Ok(ParsedSession {
            session,
            complete: diagnostics.is_empty(),
            diagnostics,
            recheck: false,
            consumed: None,
            lines: None,
            entries: index,
            malformed,
            torn: false,
            boundary_session: None,
            boundary_entries: None,
            file_identity: None,
            companions: None,
            content_hash: Some(finish_digest(digest)),
        })
    }

    fn drifted(&self, raw: &RawSession) -> bool {
        self.0.drifted(raw)
    }

    fn content_hashes(&self, sessions: &[&RawSession]) -> Result<BTreeMap<String, String>> {
        let mut hashes = BTreeMap::new();
        let guard = Guard::new(&self.0.bound)?;
        for (snapshot, raws) in self.0.grouped(sessions, &guard)? {
            let connection = sqlite::open(&snapshot)?;
            let transaction = connection.unchecked_transaction()?;
            let queries = Queries::new(&transaction)?;
            let ids = raws.iter().map(|raw| raw.key.id.as_str()).collect();
            let found = content_hashes(&transaction, &queries, &ids)?;
            for raw in raws {
                if let Some(hash) = found.get(&raw.key.id) {
                    hashes.insert(raw.source.clone(), hash.clone());
                }
            }
        }
        Ok(hashes)
    }
}
