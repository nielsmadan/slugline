use crate::{Error, Exclusions, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, str::FromStr};

pub const SCHEMA_VERSION: u32 = 1;

pub type Timestamp = i64;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Agent {
    Antigravity,
    Claude,
    Codex,
    Cursor,
    Devin,
    Droid,
    Opencode,
    Pi,
}

impl Agent {
    pub const ALL: [Self; 8] = [
        Self::Antigravity,
        Self::Claude,
        Self::Codex,
        Self::Cursor,
        Self::Devin,
        Self::Droid,
        Self::Opencode,
        Self::Pi,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Devin => "devin",
            Self::Droid => "droid",
            Self::Opencode => "opencode",
            Self::Pi => "pi",
        }
    }
}

impl fmt::Display for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Agent {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|agent| agent.as_str() == value)
            .ok_or_else(|| Error::InvalidArgument("unknown agent".into()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
pub struct SessionKey {
    pub agent: Agent,
    pub id: String,
}

impl SessionKey {
    pub fn reference(&self) -> String {
        format!("{}:{}", self.agent, self.id)
    }
}

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reference())
    }
}

impl FromStr for SessionKey {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let (agent, id) = value
            .split_once(':')
            .filter(|(_, id)| !id.is_empty())
            .ok_or_else(|| Error::InvalidArgument("expected agent:id".into()))?;
        Ok(Self {
            agent: agent.parse()?,
            id: id.into(),
        })
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Kind {
    Message,
    Tool,
    Meta,
}

impl Kind {
    pub const ALL: [Self; 3] = [Self::Message, Self::Tool, Self::Meta];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Tool => "tool",
            Self::Meta => "meta",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
            .ok_or_else(|| Error::InvalidArgument("unknown kind".into()))
    }
}

#[derive(
    Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EntryOrigin {
    Human,
    Assistant,
    ToolCall,
    ToolResult,
    System,
    Command,
    Peer,
    Subagent,
    #[default]
    #[serde(other)]
    Unknown,
}

impl EntryOrigin {
    pub const ALL: [Self; 9] = [
        Self::Human,
        Self::Assistant,
        Self::ToolCall,
        Self::ToolResult,
        Self::System,
        Self::Command,
        Self::Peer,
        Self::Subagent,
        Self::Unknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Assistant => "assistant",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::System => "system",
            Self::Command => "command",
            Self::Peer => "peer",
            Self::Subagent => "subagent",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for EntryOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntryOrigin {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|origin| origin.as_str() == value)
            .ok_or_else(|| Error::InvalidArgument("unknown origin".into()))
    }
}

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Searchable {
    #[default]
    Text,
    ToolResult,
    Duplicate,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TitleOrigin {
    Native,
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roots {
    pub claude_projects: PathBuf,
    pub codex_sessions: PathBuf,
    pub codex_archived_sessions: PathBuf,
    pub codex_session_index: PathBuf,
    pub cursor_projects: PathBuf,
    pub cursor_chats: PathBuf,
    pub devin_sessions_db: PathBuf,
    pub droid_sessions: PathBuf,
    pub opencode_db: PathBuf,
    pub opencode_legacy_storage: PathBuf,
    pub pi_sessions: PathBuf,
    pub archive: Option<PathBuf>,
    #[serde(default)]
    pub antigravity_data: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DiscoveryContext {
    pub roots: Roots,
    pub now_ms: Timestamp,
    #[serde(default, skip_serializing_if = "Exclusions::is_empty")]
    exclusions: Exclusions,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) indexing: bool,
}

impl DiscoveryContext {
    pub const fn new(roots: Roots, now_ms: Timestamp) -> Self {
        Self {
            roots,
            now_ms,
            exclusions: Exclusions::empty(),
            indexing: false,
        }
    }

    #[must_use]
    pub fn with_exclusions(mut self, exclusions: Exclusions) -> Self {
        self.exclusions = exclusions;
        self
    }

    pub const fn exclusions(&self) -> &Exclusions {
        &self.exclusions
    }

    #[must_use]
    pub const fn with_indexing(mut self) -> Self {
        self.indexing = true;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub key: SessionKey,
    pub title: Option<String>,
    pub title_origin: Option<TitleOrigin>,
    pub source_updated_at: Option<Timestamp>,
    pub cwd: Option<PathBuf>,
    pub branch: Option<String>,
    pub started_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub parent: Option<SessionKey>,
    pub source: String,
    pub archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub session: SessionKey,
    pub index: u64,
    pub source_id: String,
    pub timestamp: Option<Timestamp>,
    pub timestamp_raw: Option<String>,
    pub role: String,
    pub kind: Kind,
    #[serde(default)]
    pub origin: EntryOrigin,
    pub subtype: Option<String>,
    pub tool_name: Option<String>,
    pub automated: bool,
    pub text: String,
    pub searchable: Searchable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub agent: Option<Agent>,
    pub source: Option<String>,
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn agents_parse_display_and_serialize() {
        assert_eq!(Agent::ALL.len(), 8);
        for agent in Agent::ALL {
            assert_eq!(agent.to_string(), agent.as_str());
            assert_eq!(agent.as_str().parse::<Agent>().unwrap(), agent);
            round_trip(&agent, &format!("\"{}\"", agent.as_str()));
        }
        let error = "nope".parse::<Agent>().unwrap_err();
        assert_eq!(error.to_string(), "invalid argument: unknown agent");
    }

    #[test]
    fn session_keys_reference_and_parse() {
        let key = SessionKey {
            agent: Agent::Codex,
            id: "a:b".into(),
        };
        assert_eq!(key.reference(), "codex:a:b");
        assert_eq!(key.to_string(), "codex:a:b");
        assert_eq!("codex:a:b".parse::<SessionKey>().unwrap(), key);
        for bad in ["codex", "codex:", ""] {
            let error = bad.parse::<SessionKey>().unwrap_err();
            assert_eq!(error.to_string(), "invalid argument: expected agent:id");
        }
        let error = "bogus:1".parse::<SessionKey>().unwrap_err();
        assert_eq!(error.to_string(), "invalid argument: unknown agent");
    }

    #[test]
    fn kinds_parse_display_and_serialize() {
        for (kind, name) in [
            (Kind::Message, "message"),
            (Kind::Tool, "tool"),
            (Kind::Meta, "meta"),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
            assert_eq!(name.parse::<Kind>().unwrap(), kind);
            round_trip(&kind, &format!("\"{name}\""));
        }
        assert!("other".parse::<Kind>().is_err());
    }

    #[test]
    fn origins_parse_display_and_serialize() {
        assert_eq!(EntryOrigin::default(), EntryOrigin::Unknown);
        for origin in EntryOrigin::ALL {
            assert_eq!(origin.to_string(), origin.as_str());
            assert_eq!(origin.as_str().parse::<EntryOrigin>().unwrap(), origin);
            round_trip(&origin, &format!("\"{}\"", origin.as_str()));
        }
        assert_eq!(EntryOrigin::ToolResult.as_str(), "tool_result");
        assert!("other".parse::<EntryOrigin>().is_err());
    }

    #[test]
    fn entries_from_a_newer_or_older_model_read_an_unknown_origin() {
        let newer: EntryOrigin = serde_json::from_str("\"future_origin\"").unwrap();
        assert_eq!(newer, EntryOrigin::Unknown);
        let older: Entry = serde_json::from_value(serde_json::json!({
            "session": {"agent": "claude", "id": "s"},
            "index": 0,
            "source_id": "u1:0",
            "timestamp": null,
            "timestamp_raw": null,
            "role": "user",
            "kind": "message",
            "subtype": null,
            "tool_name": null,
            "automated": false,
            "text": "hi",
            "searchable": "text"
        }))
        .unwrap();
        assert_eq!(older.origin, EntryOrigin::Unknown);
    }

    #[test]
    fn enums_without_names_serialize_snake_case() {
        round_trip(&Searchable::ToolResult, "\"tool_result\"");
        round_trip(&TitleOrigin::Derived, "\"derived\"");
        assert_eq!(Searchable::default(), Searchable::Text);
    }
}
