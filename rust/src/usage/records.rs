use super::{
    UsageCode, UsageCounterScope, UsageCounts, UsageCoverage, UsageFact, UsageField, UsageKind,
};
use crate::{Agent, SessionKey, Timestamp};
use serde_json::Value;
use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read},
    path::Path,
};

const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;

fn scan_to_newline(reader: &mut impl BufRead) -> io::Result<bool> {
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() || bytes.contains(&b'\n') {
            return Ok(!bytes.is_empty());
        }
        let length = bytes.len();
        reader.consume(length);
    }
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.is_empty())
}

fn owned(value: &Value) -> Option<String> {
    text(value).map(str::to_owned)
}

fn first<'a>(value: &'a Value, fallback: &'a Value) -> Option<&'a str> {
    text(value).or_else(|| text(fallback))
}

fn timestamp(value: &Value, numeric: bool) -> Option<Timestamp> {
    if numeric {
        value.as_i64()
    } else {
        text(value)?
            .parse::<jiff::Timestamp>()
            .ok()
            .map(jiff::Timestamp::as_millisecond)
    }
}

impl UsageCounts {
    fn parse(agent: Agent, value: &Value) -> (Self, bool) {
        let mut valid = value.is_object()
            && (agent != Agent::Claude
                || value["cache_creation"].is_object()
                || value["cache_creation"].is_null());
        let mut count = |field: &Value| {
            let number = field.as_u64();
            valid &= number.is_some() || field.is_null();
            number
        };
        let counts = match agent {
            Agent::Antigravity => Self {
                input_tokens: count(&value["input_tokens"]),
                output_tokens: count(&value["output_tokens"]),
                cache_read_input_tokens: count(&value["cache_read_tokens"]),
                ..Self::default()
            },
            Agent::Claude => Self {
                input_tokens: count(&value["input_tokens"]),
                output_tokens: count(&value["output_tokens"]),
                cache_read_input_tokens: count(&value["cache_read_input_tokens"]),
                cache_write_input_tokens: count(&value["cache_creation_input_tokens"]),
                cache_write_5m_input_tokens: count(
                    &value["cache_creation"]["ephemeral_5m_input_tokens"],
                ),
                cache_write_1h_input_tokens: count(
                    &value["cache_creation"]["ephemeral_1h_input_tokens"],
                ),
                ..Self::default()
            },
            Agent::Codex => Self {
                input_tokens: count(&value["input_tokens"]),
                output_tokens: count(&value["output_tokens"]),
                cache_read_input_tokens: count(&value["cached_input_tokens"]),
                cache_write_input_tokens: count(&value["cache_write_input_tokens"]),
                reasoning_output_tokens: count(&value["reasoning_output_tokens"]),
                total_tokens: count(&value["total_tokens"]),
                ..Self::default()
            },
            Agent::Pi => Self {
                input_tokens: count(&value["input"]),
                output_tokens: count(&value["output"]),
                cache_read_input_tokens: count(&value["cacheRead"]),
                cache_write_input_tokens: count(&value["cacheWrite"]),
                cache_write_1h_input_tokens: count(&value["cacheWrite1h"]),
                reasoning_output_tokens: count(&value["reasoning"]),
                image_output_tokens: count(&value["imageOutput"]),
                total_tokens: count(&value["totalTokens"]),
                ..Self::default()
            },
            _ => Self::default(),
        };
        (counts, valid)
    }
}

#[derive(Default)]
struct Meta {
    cwd: Option<String>,
    model: Option<String>,
    provider: Option<String>,
    effort: Option<String>,
}

#[derive(Clone, Copy)]
struct Observation<'a> {
    usage: &'a Value,
    timestamp: &'a Value,
    numeric_time: bool,
    field: UsageField,
    event_id: Option<&'a str>,
    cwd: Option<&'a str>,
    model: Option<&'a str>,
    provider: Option<&'a str>,
    effort: Option<&'a str>,
    provider_effort: Option<&'a str>,
    parent: Option<&'a str>,
    root_session: Option<&'a str>,
}

struct Reader<'a> {
    agent: Agent,
    path: &'a Path,
    subagent_dir: bool,
    session_id: Option<String>,
    parent_id: Option<String>,
    root_session_id: Option<String>,
    seen_header: bool,
    codex_subagent_start: Option<u64>,
    discard_file: bool,
    meta: Meta,
    pi_efforts: HashMap<String, String>,
    facts: Vec<UsageFact>,
    coverage: &'a mut UsageCoverage,
}

impl Reader<'_> {
    fn note(&mut self, code: UsageCode, line: Option<u64>, record_timestamp_ms: Option<Timestamp>) {
        self.coverage
            .note(code, Some(self.path), line, record_timestamp_ms);
    }

    fn identity(&mut self, id: Option<&str>, line: u64) {
        if let Some(id) = id {
            if self
                .session_id
                .as_deref()
                .is_none_or(|previous| previous == id)
            {
                self.session_id.get_or_insert_with(|| id.to_owned());
            } else {
                self.discard_file = true;
                self.note(UsageCode::UnsupportedFormat, Some(line), None);
            }
        }
    }

    fn emit(&mut self, observation: Observation<'_>, envelope_time: &Value, line: u64) {
        let record_timestamp_ms = timestamp(envelope_time, false);
        if observation.usage.is_null() {
            self.note(UsageCode::MissingUsage, Some(line), record_timestamp_ms);
            return;
        }
        let (counts, valid) = UsageCounts::parse(self.agent, observation.usage);
        let empty = counts == UsageCounts::default();
        if !valid || empty {
            self.note(UsageCode::InvalidUsage, Some(line), record_timestamp_ms);
        }
        if empty {
            return;
        }
        let Some(id) = self.session_id.clone() else {
            self.note(UsageCode::MissingSessionId, Some(line), record_timestamp_ms);
            return;
        };
        let timestamp_ms = timestamp(observation.timestamp, observation.numeric_time);
        if timestamp_ms.is_none() && !observation.timestamp.is_null()
            || record_timestamp_ms.is_none() && !envelope_time.is_null()
        {
            self.note(UsageCode::InvalidTimestamp, Some(line), record_timestamp_ms);
        }
        let cumulative = observation.field == UsageField::CodexTotalTokenUsage;
        let parent = observation
            .parent
            .or(self.parent_id.as_deref())
            .filter(|parent_id| *parent_id != id)
            .map(|parent_id| SessionKey {
                agent: self.agent,
                id: parent_id.to_owned(),
            });
        let root_session = observation
            .root_session
            .or(self.root_session_id.as_deref())
            .filter(|root_id| *root_id != id)
            .map(|root_id| SessionKey {
                agent: self.agent,
                id: root_id.to_owned(),
            });
        self.facts.push(UsageFact {
            session: SessionKey {
                agent: self.agent,
                id,
            },
            source: self.path.to_path_buf(),
            record_line: line,
            timestamp_ms,
            record_timestamp_ms,
            kind: if cumulative {
                UsageKind::Cumulative
            } else {
                UsageKind::Incremental
            },
            counter_scope: cumulative.then_some(UsageCounterScope::ReportedSessionInSource),
            native_field: observation.field,
            native_event_id: observation.event_id.map(str::to_owned),
            counts,
            cwd: observation
                .cwd
                .map(str::to_owned)
                .or_else(|| self.meta.cwd.clone()),
            model: observation
                .model
                .map(str::to_owned)
                .or_else(|| self.meta.model.clone()),
            provider: observation
                .provider
                .map(str::to_owned)
                .or_else(|| self.meta.provider.clone()),
            effort: observation
                .effort
                .map(str::to_owned)
                .or_else(|| self.meta.effort.clone()),
            provider_effort: observation.provider_effort.map(str::to_owned),
            parent,
            root_session,
        });
    }

    fn antigravity(&mut self, record: &Value, line: u64) {
        let has_tokens = !record["input_tokens"].is_null()
            || !record["output_tokens"].is_null()
            || !record["cache_read_tokens"].is_null();
        let field = match text(&record["type"]) {
            Some("PLANNER_RESPONSE") => UsageField::AntigravityPlannerResponseUsage,
            Some("CHECKPOINT") if has_tokens => UsageField::AntigravityCheckpointUsage,
            _ => return,
        };
        if !has_tokens {
            if record["step_index"].is_null()
                && record["created_at"].is_null()
                && record["model"].is_null()
            {
                return;
            }
            self.note(
                UsageCode::MissingUsage,
                Some(line),
                timestamp(&record["created_at"], false),
            );
            return;
        }
        let step_id = record["step_index"].as_u64().map(|step| step.to_string());
        self.emit(
            Observation {
                usage: record,
                timestamp: &record["created_at"],
                numeric_time: false,
                field,
                event_id: step_id.as_deref(),
                cwd: None,
                model: text(&record["model"]),
                provider: None,
                effort: None,
                provider_effort: None,
                parent: None,
                root_session: None,
            },
            &record["created_at"],
            line,
        );
    }

    fn claude(&mut self, record: &Value, line: u64) {
        let child = self.subagent_dir || record["isSidechain"] == true;
        let key = if child { "agentId" } else { "sessionId" };
        self.identity(text(&record[key]), line);
        if let Some(cwd) = owned(&record["cwd"]) {
            self.meta.cwd = Some(cwd);
        }
        if record["type"] != "assistant" {
            return;
        }
        let message = &record["message"];
        if child && !self.subagent_dir && text(&record[key]).is_none() {
            self.note(
                UsageCode::MissingSessionId,
                Some(line),
                timestamp(&record["timestamp"], false),
            );
            return;
        }
        let parent = child.then(|| text(&record["sessionId"])).flatten();
        self.emit(
            Observation {
                usage: &message["usage"],
                timestamp: &record["timestamp"],
                numeric_time: false,
                field: UsageField::ClaudeMessageUsage,
                event_id: text(&message["id"]),
                cwd: None,
                model: text(&message["model"]),
                provider: None,
                effort: None,
                provider_effort: None,
                parent,
                root_session: parent,
            },
            &record["timestamp"],
            line,
        );
    }

    fn codex_record_is_child(&mut self, record: &Value, line: u64) -> bool {
        let Some(start) = self.codex_subagent_start else {
            return true;
        };
        let Some(ordinal) = record["ordinal"].as_u64() else {
            self.discard_file = true;
            self.note(UsageCode::UnsupportedFormat, Some(line), None);
            return false;
        };
        ordinal >= start
    }

    fn codex(&mut self, record: &Value, line: u64) {
        let payload = &record["payload"];
        match text(&record["type"]) {
            Some("session_meta") => {
                if !self.seen_header {
                    self.seen_header = true;
                    let start = &payload["subagent_history_start_ordinal"];
                    if !start.is_null() {
                        let Some(ordinal) = start.as_u64() else {
                            self.discard_file = true;
                            self.note(UsageCode::UnsupportedFormat, Some(line), None);
                            return;
                        };
                        self.codex_subagent_start = Some(ordinal);
                    }
                    let parent = first(
                        &payload["parent_thread_id"],
                        &payload["source"]["subagent"]["thread_spawn"]["parent_thread_id"],
                    );
                    let is_subagent = parent.is_some()
                        || payload["source"]
                            .get("subagent")
                            .is_some_and(|value| !value.is_null());
                    self.parent_id = parent.map(str::to_owned);
                    if is_subagent {
                        self.root_session_id = owned(&payload["session_id"]);
                    }
                } else if !self.codex_record_is_child(record, line) {
                    return;
                }
                self.identity(first(&payload["id"], &payload["session_id"]), line);
                self.meta = Meta {
                    cwd: owned(&payload["cwd"]),
                    provider: owned(&payload["model_provider"]),
                    ..Meta::default()
                };
            }
            Some("turn_context") => {
                if !self.codex_record_is_child(record, line) {
                    return;
                }
                if let Some(cwd) = owned(&payload["cwd"]) {
                    self.meta.cwd = Some(cwd);
                }
                self.meta.model = owned(&payload["model"]);
                self.meta.effort = owned(&payload["effort"]);
            }
            Some("event_msg") if payload["type"] == "token_count" => {
                let info = &payload["info"];
                if info.is_null() || !self.codex_record_is_child(record, line) {
                    return;
                }
                let mut found = false;
                for (key, field) in [
                    ("last_token_usage", UsageField::CodexLastTokenUsage),
                    ("total_token_usage", UsageField::CodexTotalTokenUsage),
                ] {
                    if !info[key].is_null() {
                        found = true;
                        self.emit(
                            Observation {
                                usage: &info[key],
                                timestamp: &record["timestamp"],
                                numeric_time: false,
                                field,
                                event_id: None,
                                cwd: None,
                                model: None,
                                provider: None,
                                effort: None,
                                provider_effort: None,
                                parent: None,
                                root_session: None,
                            },
                            &record["timestamp"],
                            line,
                        );
                    }
                }
                if !found {
                    self.note(
                        UsageCode::InvalidUsage,
                        Some(line),
                        timestamp(&record["timestamp"], false),
                    );
                }
            }
            _ => (),
        }
    }

    fn pi(&mut self, record: &Value, line: u64) {
        let kind = text(&record["type"]);
        if kind == Some("session") {
            if !record["version"].is_null() && !matches!(record["version"].as_u64(), Some(1..=3)) {
                self.discard_file = true;
                self.note(UsageCode::UnsupportedFormat, Some(line), None);
                return;
            }
            self.identity(text(&record["id"]), line);
            self.meta.cwd = owned(&record["cwd"]);
            if !self.seen_header {
                self.seen_header = true;
                if self.subagent_dir || record["isSubagent"] == true {
                    self.parent_id = owned(&record["parentSessionId"]);
                }
            }
            return;
        }
        let effort = if kind == Some("thinking_level_change") {
            owned(&record["thinkingLevel"])
        } else {
            text(&record["parentId"])
                .and_then(|id| self.pi_efforts.get(id))
                .cloned()
        };
        if let (Some(id), Some(effort)) = (text(&record["id"]), &effort) {
            self.pi_efforts.insert(id.to_owned(), effort.clone());
        }
        let message = &record["message"];
        let (field, data) = match kind {
            Some("message") if message["role"] == "assistant" => {
                (UsageField::PiMessageUsage, message)
            }
            Some("message") if message["role"] == "toolResult" && !message["usage"].is_null() => {
                (UsageField::PiToolResultUsage, message)
            }
            Some("usage") => (UsageField::PiUsageEntry, record),
            Some("compaction") if !record["usage"].is_null() => {
                (UsageField::PiCompactionUsage, record)
            }
            Some("branch_summary") if !record["usage"].is_null() => {
                (UsageField::PiBranchSummaryUsage, record)
            }
            _ => return,
        };
        let numeric_time = field == UsageField::PiMessageUsage && !data["timestamp"].is_null();
        self.emit(
            Observation {
                usage: &data["usage"],
                timestamp: if numeric_time {
                    &data["timestamp"]
                } else {
                    &record["timestamp"]
                },
                numeric_time,
                field,
                event_id: text(&record["id"]),
                cwd: None,
                model: first(&data["responseModel"], &data["model"]),
                provider: text(&data["provider"]),
                effort: text(&data["thinkingLevel"]).or_else(|| {
                    (field == UsageField::PiMessageUsage)
                        .then_some(effort.as_deref())
                        .flatten()
                }),
                provider_effort: text(&data["providerThinkingLevel"]),
                parent: None,
                root_session: None,
            },
            &record["timestamp"],
            line,
        );
    }

    fn consume(mut self, input: impl Read) -> Vec<UsageFact> {
        let mut reader = BufReader::new(input);
        let mut buffer = Vec::new();
        let mut saw_line = false;
        for line in 1.. {
            buffer.clear();
            let complete_line = reader
                .by_ref()
                .take(MAX_RECORD_BYTES + 1)
                .read_until(b'\n', &mut buffer)
                .and_then(|size| {
                    if size as u64 > MAX_RECORD_BYTES && !buffer.ends_with(b"\n") {
                        return scan_to_newline(&mut reader);
                    }
                    Ok(buffer.ends_with(b"\n"))
                });
            match complete_line {
                Ok(false) => break,
                Ok(true) if buffer.len() as u64 <= MAX_RECORD_BYTES => (),
                Ok(true) => {
                    self.note(UsageCode::IncompleteRecord, Some(line), None);
                    break;
                }
                Err(_) => {
                    self.note(UsageCode::SourceUnavailable, Some(line), None);
                    break;
                }
            }
            saw_line = true;
            if buffer.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let record = match serde_json::from_slice::<Value>(&buffer) {
                Ok(value) if value.is_object() => value,
                _ => {
                    self.note(UsageCode::MalformedRecord, Some(line), None);
                    self.meta = Meta::default();
                    continue;
                }
            };
            match self.agent {
                Agent::Antigravity => self.antigravity(&record, line),
                Agent::Claude => self.claude(&record, line),
                Agent::Codex => self.codex(&record, line),
                Agent::Pi => self.pi(&record, line),
                _ => unreachable!(),
            }
            if self.discard_file {
                return Vec::new();
            }
        }
        if saw_line && self.session_id.is_none() {
            self.note(UsageCode::MissingSessionId, None, None);
        }
        self.facts
    }
}

pub(super) fn read(
    input: impl Read,
    agent: Agent,
    path: &Path,
    subagent_dir: bool,
    session_id: Option<&str>,
    coverage: &mut UsageCoverage,
) -> Vec<UsageFact> {
    Reader {
        agent,
        path,
        subagent_dir,
        session_id: session_id.map(str::to_owned),
        parent_id: None,
        root_session_id: None,
        seen_header: false,
        codex_subagent_start: None,
        discard_file: false,
        meta: Meta::default(),
        pi_efforts: HashMap::new(),
        facts: Vec::new(),
        coverage,
    }
    .consume(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_record_is_only_reported_when_terminated() {
        let path = Path::new("synthetic.jsonl");
        for (ending, expected) in [
            (b"\n".as_slice(), Some(UsageCode::IncompleteRecord)),
            (b"".as_slice(), None),
        ] {
            let input = io::repeat(b' ').take(MAX_RECORD_BYTES + 2).chain(ending);
            let mut coverage = UsageCoverage {
                agent: Agent::Codex,
                root: Path::new("synthetic").into(),
                complete: true,
                diagnostics: Vec::new(),
            };
            read(
                input,
                Agent::Codex,
                path,
                false,
                Some("session"),
                &mut coverage,
            );
            assert_eq!(coverage.complete, expected.is_none());
            assert_eq!(
                coverage
                    .diagnostics
                    .iter()
                    .map(|note| (note.code, note.record_line))
                    .collect::<Vec<_>>(),
                expected.map(|code| (code, Some(1))).as_slice()
            );
        }
    }
}
