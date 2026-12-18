//! Devin CLI sessions in a private snapshot of its `sessions.db`.

use super::{
    Discovery, DiscoveryLookup, ParseObserver, ParseOptions, ParsedSession, PrivateSnapshot,
    RawSession, Source, sqlite,
    value::{diagnostic, flatten, string},
};
use crate::{
    Agent, DiscoveryContext, Entry, EntryOrigin, Kind, Result, Searchable, Session, SessionKey,
    Timestamp, TitleOrigin, hex::hex, origin,
};
use rusqlite::{Connection, Row};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Reads Devin sessions and their subagent chains; not resumable from a byte offset.
pub struct Devin {
    staging: Option<PathBuf>,
}

impl Devin {
    fn snapshot_for(&self, raw: &RawSession) -> Result<Arc<PrivateSnapshot>> {
        sqlite::snapshot_for(raw, self.staging.as_deref(), "Devin")
    }

    pub const fn new(_: &DiscoveryContext) -> Self {
        Self { staging: None }
    }

    /// Takes database snapshots inside `staging`, a private `0700` directory.
    pub(crate) fn with_staging(staging: &Path) -> Self {
        Self {
            staging: Some(staging.into()),
        }
    }
}

struct Node {
    parent: Option<i64>,
    message: Option<Value>,
    metadata: Value,
    created_at: Option<i64>,
}

struct Header {
    title: Option<String>,
    cwd: Option<PathBuf>,
    created_at: Option<i64>,
    last_activity_at: Option<i64>,
    main_chain_id: Option<i64>,
}

fn session_query(connection: &Connection) -> Result<String> {
    let session = sqlite::columns(connection, "sessions")?;
    sqlite::require(
        &session,
        &["id", "main_chain_id"],
        "Devin sessions database",
    )?;
    sqlite::require(
        &sqlite::columns(connection, "message_nodes")?,
        &["session_id", "node_id", "parent_node_id", "chat_message"],
        "Devin sessions database",
    )?;
    Ok(format!(
        "SELECT id, {}, {}, {}, {}, main_chain_id FROM sessions",
        sqlite::optional(&session, "title"),
        sqlite::optional(&session, "working_directory"),
        sqlite::optional(&session, "created_at"),
        sqlite::optional(&session, "last_activity_at"),
    ))
}

struct Queries {
    sessions: String,
    heads: BTreeSet<String>,
    nodes: String,
}

impl Queries {
    fn new(connection: &Connection) -> Result<Self> {
        Ok(Self {
            sessions: session_query(connection)?,
            heads: sqlite::columns(connection, "subagent_heads")?,
            nodes: node_select(connection)?,
        })
    }

    fn header(&self) -> String {
        format!("{} WHERE id=?", self.sessions)
    }

    fn head(&self) -> String {
        format!(
            "SELECT chain_node_id, {} FROM subagent_heads WHERE session_id=? AND agent_id=?",
            sqlite::optional(&self.heads, "updated_at"),
        )
    }

    fn nodes_of(&self) -> String {
        format!("{} WHERE session_id=? ORDER BY node_id", self.nodes)
    }
}

fn subagent_heads(
    connection: &Connection,
    queries: &Queries,
) -> Result<Vec<(String, String, Value)>> {
    let heads = &queries.heads;
    if !["session_id", "agent_id", "chain_node_id"]
        .iter()
        .all(|name| heads.contains(*name))
    {
        return Ok(Vec::new());
    }
    Ok(connection
        .prepare(&format!(
            "SELECT session_id, agent_id, chain_node_id, {} FROM subagent_heads ORDER BY session_id, agent_id",
            sqlite::optional(heads, "updated_at"),
        ))?
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                json!([sqlite::key_value(row.get_ref(2)?), sqlite::key_value(row.get_ref(3)?)]),
            ))
        })?
        .collect::<std::result::Result<_, _>>()?)
}

#[derive(Default)]
struct Content {
    front: Sha256,
    nodes: Sha256,
}

fn hash_node(hasher: &mut Sha256, row: &Row<'_>) -> Result<()> {
    sqlite::hash_row(hasher, b'n', row, row.as_ref().column_count() - 1)
}

impl Content {
    fn row(&mut self, tag: u8, row: &Row<'_>) -> Result<()> {
        sqlite::hash_full_row(&mut self.front, tag, row)
    }

    fn finish(self) -> String {
        let nodes = self.nodes.clone().finalize().to_vec();
        self.finish_with(&nodes)
    }

    fn finish_with(mut self, nodes: &[u8]) -> String {
        self.front.update(nodes);
        hex(Sha256::digest(self.front.finalize()))
    }
}

fn split(id: &str) -> (&str, Option<&str>) {
    id.split_once('/')
        .map_or((id, None), |(parent, agent)| (parent, Some(agent)))
}

fn node_select(connection: &Connection) -> Result<String> {
    let node_columns = sqlite::columns(connection, "message_nodes")?;
    Ok(format!(
        "SELECT node_id, parent_node_id, chat_message, {}, {}, session_id FROM message_nodes",
        sqlite::optional(&node_columns, "metadata"),
        sqlite::optional(&node_columns, "created_at"),
    ))
}

fn node_digests(
    connection: &Connection,
    queries: &Queries,
    needed: &BTreeSet<&str>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let query = format!("{} ORDER BY session_id, node_id", queries.nodes);
    let mut statement = connection.prepare(&query)?;
    let mut rows = statement.query([])?;
    let mut digests = BTreeMap::new();
    let mut current: Option<(String, Sha256)> = None;
    while let Some(row) = rows.next()? {
        let Some(session) = row
            .get::<_, Option<String>>(5)?
            .filter(|session| needed.contains(session.as_str()))
        else {
            continue;
        };
        if current.as_ref().is_none_or(|(id, _)| *id != session) {
            if let Some((id, hasher)) = current.take() {
                digests.insert(id, hasher.finalize().to_vec());
            }
            current = Some((session, Sha256::default()));
        }
        if let Some((_, hasher)) = current.as_mut() {
            hash_node(hasher, row)?;
        }
    }
    if let Some((id, hasher)) = current {
        digests.insert(id, hasher.finalize().to_vec());
    }
    Ok(digests)
}

fn content(
    connection: &Connection,
    queries: &Queries,
    id: &str,
    digests: &BTreeMap<String, Vec<u8>>,
) -> Result<String> {
    let (parent, agent) = split(id);
    let mut content = Content::default();
    let header = load_header(connection, queries, parent, &mut content)?;
    chain_head(connection, queries, parent, agent, &header, &mut content)?;
    let nodes = digests
        .get(parent)
        .cloned()
        .unwrap_or_else(|| Sha256::default().finalize().to_vec());
    Ok(content.finish_with(&nodes))
}

fn content_hashes(
    connection: &Connection,
    queries: &Queries,
    ids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, String>> {
    let parents = ids.iter().map(|id| split(id).0).collect();
    let digests = node_digests(connection, queries, &parents)?;
    ids.iter()
        .map(|id| {
            Ok((
                (*id).to_owned(),
                content(connection, queries, id, &digests)?,
            ))
        })
        .collect()
}

fn discovery(
    ctx: &DiscoveryContext,
    lookup: Option<&dyn DiscoveryLookup>,
    staging: Option<&Path>,
) -> Result<Vec<RawSession>> {
    let path = &ctx.roots.devin_sessions_db;
    let dependencies = sqlite::dependencies(path);
    let (snapshot, _) = sqlite::snapshot_at(path, staging)?;
    let connection = sqlite::open(&snapshot)?;
    let transaction = connection.unchecked_transaction()?;
    let queries = Queries::new(&transaction)?;
    let rows = transaction
        .prepare(&queries.sessions)?
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, sqlite::row_values(row)?))
        })?
        .collect::<std::result::Result<Vec<(String, Vec<Value>)>, _>>()?;
    let mut by_id = BTreeMap::new();
    for (id, row) in &rows {
        by_id.entry(id.as_str()).or_insert(row);
    }
    let nodes = sqlite::aggregates(
        &transaction,
        "SELECT session_id, count(*), max(node_id), max(rowid) FROM message_nodes GROUP BY session_id",
    )?;
    let aggregate = |id: &str| nodes.get(id).cloned().unwrap_or(Value::Null);
    let parents = rows
        .iter()
        .map(|(id, row)| (id.clone(), json!(["session", row, aggregate(id)])));
    let children = subagent_heads(&transaction, &queries)?
        .into_iter()
        .filter_map(|(session, agent, head)| {
            let row = by_id.get(session.as_str())?;
            Some((
                format!("{session}/{agent}"),
                json!(["subagent", row, aggregate(&session), head]),
            ))
        })
        .collect::<Vec<_>>();
    let found = parents
        .chain(children)
        .map(|(id, key)| {
            if id.is_empty() {
                return Err(crate::Error::InvalidArgument(
                    "Devin session has no identity".into(),
                ));
            }
            let fingerprint = sqlite::change_fingerprint(&key)?;
            Ok((id, fingerprint))
        })
        .collect::<Result<Vec<_>>>()?;
    let store = sqlite::Store {
        agent: Agent::Devin,
        path,
        dependencies: &dependencies,
        snapshot: &snapshot,
    };
    Ok(sqlite::raw_sessions(&found, lookup, &store, |ids| {
        content_hashes(&transaction, &queries, ids)
    }))
}

fn seconds(value: Option<i64>) -> Option<Timestamp> {
    value.filter(|s| *s > 0).map(|s| s.saturating_mul(1000))
}

fn node_rows(
    connection: &Connection,
    queries: &Queries,
    session: &str,
    content: &mut Content,
    mut visit: impl FnMut(&Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut statement = connection.prepare_cached(&queries.nodes_of())?;
    let mut rows = statement.query([session])?;
    while let Some(row) = rows.next()? {
        hash_node(&mut content.nodes, row)?;
        visit(row)?;
    }
    Ok(())
}

fn load_nodes(
    connection: &Connection,
    queries: &Queries,
    session: &str,
    content: &mut Content,
) -> Result<(BTreeMap<i64, Node>, u64)> {
    let mut nodes = BTreeMap::new();
    let mut malformed = 0;
    node_rows(connection, queries, session, content, |row| {
        let message = row
            .get::<_, Option<String>>(2)?
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .filter(Value::is_object);
        if message.is_none() {
            malformed += 1;
        }
        let metadata = row
            .get::<_, Option<String>>(3)?
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or(Value::Null);
        nodes.insert(
            row.get(0)?,
            Node {
                parent: row.get(1)?,
                message,
                metadata,
                created_at: row.get(4)?,
            },
        );
        Ok(())
    })?;
    Ok((nodes, malformed))
}

fn chain(nodes: &BTreeMap<i64, Node>, head: i64) -> (Vec<i64>, bool) {
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current = Some(head);
    while let Some(id) = current {
        if !seen.insert(id) {
            return (ids.into_iter().rev().collect(), false);
        }
        let Some(node) = nodes.get(&id) else {
            return (ids.into_iter().rev().collect(), false);
        };
        ids.push(id);
        current = node.parent;
    }
    (ids.into_iter().rev().collect(), true)
}

fn telemetry_source(message: &Value) -> &str {
    message["metadata"]["telemetry"]["source"]
        .as_str()
        .unwrap_or("")
}

fn summarized_from(node: &Node) -> Option<i64> {
    node.metadata["summarized_from"].as_i64()
}

fn prior_ids(node: &Node) -> Vec<i64> {
    node.metadata["extensions"]["compact/prior_node_ids"]
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default()
}

// Compaction moves earlier turns off the live chain; `summarized_from` points at their head.
fn expand(
    nodes: &BTreeMap<i64, Node>,
    head: i64,
    expanded: &mut BTreeSet<i64>,
    order: &mut Vec<i64>,
) -> bool {
    let (ids, intact) = chain(nodes, head);
    let mut complete = intact;
    for id in ids {
        if let Some(previous) = summarized_from(&nodes[&id]).filter(|_| expanded.insert(id)) {
            complete &= expand(nodes, previous, expanded, order);
        }
        order.push(id);
    }
    complete
}

fn timestamp(message: &Value, node: &Node) -> (Option<Timestamp>, Option<String>) {
    let raw = string(&message["metadata"], "created_at");
    let parsed = raw
        .as_deref()
        .and_then(|text| text.parse::<jiff::Timestamp>().ok())
        .map(jiff::Timestamp::as_millisecond);
    (parsed.or_else(|| seconds(node.created_at)), raw)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Prompt {
    No,
    Human,
    Subagent,
}

struct Item {
    role: &'static str,
    kind: Kind,
    origin: EntryOrigin,
    subtype: Option<&'static str>,
    tool_name: Option<String>,
    automated: bool,
    searchable: Searchable,
    prompt: Prompt,
    text: String,
}

const fn item(
    role: &'static str,
    kind: Kind,
    origin: EntryOrigin,
    subtype: Option<&'static str>,
    text: String,
) -> Item {
    Item {
        role,
        kind,
        origin,
        subtype,
        tool_name: None,
        automated: false,
        searchable: Searchable::Text,
        prompt: Prompt::No,
        text,
    }
}

fn user_item(message: &Value, content: String) -> Item {
    let prompt = match telemetry_source(message) {
        "user" if message["metadata"]["is_user_input"].as_bool() == Some(true) => Prompt::Human,
        "subagent_task" => Prompt::Subagent,
        _ => Prompt::No,
    };
    Item {
        automated: prompt != Prompt::Human,
        prompt,
        ..item("user", Kind::Message, EntryOrigin::System, None, content)
    }
}

fn items(message: &Value) -> Vec<Item> {
    let content = flatten(&message["content"]);
    match message["role"].as_str().unwrap_or("") {
        "system" => match telemetry_source(message) {
            "compaction" => vec![Item {
                automated: true,
                ..item(
                    "meta",
                    Kind::Meta,
                    EntryOrigin::System,
                    Some("compaction"),
                    content,
                )
            }],
            "response_interrupted" => vec![Item {
                automated: true,
                ..item(
                    "meta",
                    Kind::Meta,
                    EntryOrigin::System,
                    Some("interrupted"),
                    content,
                )
            }],
            _ => Vec::new(),
        },
        "user" => vec![user_item(message, content)],
        "assistant" => {
            let reasoning = flatten(&message["thinking"]["thinking"]);
            let calls = message["tool_calls"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            [
                item(
                    "assistant",
                    Kind::Meta,
                    EntryOrigin::Assistant,
                    Some("reasoning"),
                    reasoning,
                ),
                item(
                    "assistant",
                    Kind::Message,
                    EntryOrigin::Assistant,
                    None,
                    content,
                ),
            ]
            .into_iter()
            .chain(calls.iter().map(|call| Item {
                tool_name: string(call, "name"),
                ..item(
                    "assistant",
                    Kind::Tool,
                    EntryOrigin::ToolCall,
                    Some("tool_call"),
                    flatten(&serde_json::json!({
                        "name": call["name"],
                        "arguments": call["arguments"],
                    })),
                )
            }))
            .collect()
        }
        "tool" => vec![Item {
            searchable: Searchable::ToolResult,
            ..item(
                "tool",
                Kind::Tool,
                EntryOrigin::ToolResult,
                Some("tool_result"),
                content,
            )
        }],
        _ => Vec::new(),
    }
}

fn load_header(
    connection: &Connection,
    queries: &Queries,
    id: &str,
    content: &mut Content,
) -> Result<Header> {
    let mut statement = connection.prepare_cached(&queries.header())?;
    let mut rows = statement.query([id])?;
    let row = rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    content.row(b'h', row)?;
    Ok(Header {
        title: row
            .get::<_, Option<String>>(1)?
            .filter(|s| !s.trim().is_empty()),
        cwd: row
            .get::<_, Option<String>>(2)?
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        created_at: row.get(3)?,
        last_activity_at: row.get(4)?,
        main_chain_id: row.get(5)?,
    })
}

fn chain_head(
    connection: &Connection,
    queries: &Queries,
    session: &str,
    agent: Option<&str>,
    header: &Header,
    content: &mut Content,
) -> Result<(Option<i64>, Option<Timestamp>)> {
    let Some(agent) = agent else {
        return Ok((header.main_chain_id, seconds(header.last_activity_at)));
    };
    let mut statement = connection.prepare_cached(&queries.head())?;
    let mut rows = statement.query([session, agent])?;
    let row = rows
        .next()?
        .ok_or_else(|| crate::Error::InvalidArgument("Devin subagent head is missing".into()))?;
    content.row(b's', row)?;
    let (head, updated): (i64, Option<i64>) = (row.get(0)?, row.get(1)?);
    Ok((
        Some(head),
        seconds(updated).or_else(|| seconds(header.last_activity_at)),
    ))
}

fn entries(
    item: Item,
    source_id: &str,
    timestamp: Option<Timestamp>,
    timestamp_raw: Option<&String>,
) -> Vec<Entry> {
    if item.text.trim().is_empty() {
        return Vec::new();
    }
    let template = Entry {
        session: SessionKey {
            agent: Agent::Devin,
            id: String::new(),
        },
        index: 0,
        source_id: source_id.into(),
        timestamp,
        timestamp_raw: timestamp_raw.cloned(),
        role: item.role.into(),
        kind: item.kind,
        origin: item.origin,
        subtype: item.subtype.map(Into::into),
        tool_name: item.tool_name,
        automated: item.automated,
        text: String::new(),
        searchable: item.searchable,
    };
    if item.prompt == Prompt::No {
        return vec![Entry {
            text: item.text,
            ..template
        }];
    }
    let prompt_origin = (item.prompt == Prompt::Subagent).then_some(EntryOrigin::Subagent);
    origin::split_user_text(&item.text)
        .into_iter()
        .enumerate()
        .map(|(segment, part)| {
            let mut entry = Entry {
                source_id: if segment == 0 {
                    source_id.into()
                } else {
                    format!("{source_id}.{segment}")
                },
                kind: part.kind,
                origin: part.origin,
                subtype: part.subtype,
                automated: part.automated,
                text: part.text,
                ..template.clone()
            };
            origin::apply_session_automated(&mut entry, prompt_origin);
            entry
        })
        .collect()
}

impl Source for Devin {
    fn agent(&self) -> Agent {
        Agent::Devin
    }

    fn discover_with(
        &self,
        ctx: &DiscoveryContext,
        lookup: Option<&dyn DiscoveryLookup>,
    ) -> Result<Discovery> {
        discovery(ctx, lookup, self.staging.as_deref()).map_or_else(
            |_| {
                Ok(Discovery {
                    diagnostics: vec![diagnostic(
                        Agent::Devin,
                        &ctx.roots.devin_sessions_db,
                        "source_unavailable",
                        "Devin sessions database could not be read consistently or has an unsupported schema",
                    )],
                    ..Discovery::default()
                })
            },
            |sessions| {
                Ok(Discovery {
                    sessions,
                    complete_agents: BTreeSet::from([Agent::Devin]),
                    ..Discovery::default()
                })
            },
        )
    }

    fn parse(
        &self,
        raw: &RawSession,
        options: &ParseOptions,
        _observer: Option<&mut dyn ParseObserver>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<ParsedSession> {
        sqlite::require_full_read(Agent::Devin, options)?;
        let snapshot = self.snapshot_for(raw)?;
        let connection = sqlite::open(&snapshot)?;
        let transaction = connection.unchecked_transaction()?;
        let queries = Queries::new(&transaction)?;
        let (parent_id, agent_id) = split(&raw.key.id);
        let mut content = Content::default();
        let header = load_header(&transaction, &queries, parent_id, &mut content)?;
        let (head, freshness) = chain_head(
            &transaction,
            &queries,
            parent_id,
            agent_id,
            &header,
            &mut content,
        )?;
        let (nodes, mut malformed) = load_nodes(&transaction, &queries, parent_id, &mut content)?;
        let mut order = Vec::new();
        let complete_chain =
            head.is_none_or(|head| expand(&nodes, head, &mut BTreeSet::new(), &mut order));
        let mut session = Session {
            key: raw.key.clone(),
            title_origin: header
                .title
                .as_ref()
                .filter(|_| agent_id.is_none())
                .map(|_| TitleOrigin::Native),
            title: header.title.filter(|_| agent_id.is_none()),
            cwd: header.cwd,
            branch: None,
            started_at: seconds(header.created_at),
            updated_at: freshness,
            source_updated_at: freshness,
            parent: agent_id.map(|_| SessionKey {
                agent: Agent::Devin,
                id: parent_id.into(),
            }),
            archived: false,
            source: raw.source.clone(),
        };
        let session_origin = session.parent.is_some().then_some(EntryOrigin::Subagent);
        let mut emitted = BTreeSet::new();
        let mut index = 0;
        let mut first = None;
        for id in order {
            let node = &nodes[&id];
            if prior_ids(node).iter().any(|prior| emitted.contains(prior)) || !emitted.insert(id) {
                continue;
            }
            let Some(message) = &node.message else {
                continue;
            };
            let (timestamp, timestamp_raw) = timestamp(message, node);
            for (ordinal, item) in items(message).into_iter().enumerate() {
                let source_id = format!("node:{id}:{ordinal}");
                for mut entry in entries(item, &source_id, timestamp, timestamp_raw.as_ref()) {
                    super::derive_title(&mut session, &entry);
                    origin::apply_session_automated(&mut entry, session_origin);
                    first = first.or(timestamp);
                    entry.session = session.key.clone();
                    entry.index = index;
                    emit(entry)?;
                    index += 1;
                }
            }
        }
        if session.parent.is_some() {
            session.started_at = first.or(session.started_at);
        }
        if !complete_chain {
            malformed += 1;
        }
        let diagnostics = if malformed == 0 {
            Vec::new()
        } else {
            vec![diagnostic(
                Agent::Devin,
                Path::new(&raw.source),
                "malformed_records",
                "Devin session contains malformed or unlinked message nodes",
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
            content_hash: Some(content.finish()),
        })
    }

    fn content_hashes(&self, sessions: &[&RawSession]) -> Result<BTreeMap<String, String>> {
        let mut hashes = BTreeMap::new();
        for (snapshot, raws) in sqlite::grouped(sessions, self.staging.as_deref(), "Devin")? {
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
