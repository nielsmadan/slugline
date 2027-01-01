use super::{malformed_records, records::find_next_tag, unavailable};
use crate::{
    Diagnostic, Error, Result, Timestamp,
    sources::{
        jsonl::scan::{Scan, open_regular, recent, scan_positioned},
        value::io,
    },
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Seek, SeekFrom},
    path::{Path, PathBuf},
};

pub(super) const CODE_ACTION: &str = "CODE_ACTION";
pub(super) const GREP_SEARCH: &str = "GREP_SEARCH";
pub(super) const VIEW_FILE: &str = "VIEW_FILE";
pub(super) const LIST_DIRECTORY: &str = "LIST_DIRECTORY";
pub(super) const USER_INPUT: &str = "USER_INPUT";
pub(super) const PLANNER_RESPONSE: &str = "PLANNER_RESPONSE";
pub(super) const ERROR_MESSAGE: &str = "ERROR_MESSAGE";
pub(super) const RUN_COMMAND: &str = "RUN_COMMAND";
pub(super) const CHECKPOINT: &str = "CHECKPOINT";
pub(super) const TOOL_ERROR: &str = "TOOL_ERROR";
pub(super) const SEARCH_WEB: &str = "SEARCH_WEB";
pub(super) const EPHEMERAL_MESSAGE: &str = "EPHEMERAL_MESSAGE";
pub(super) const CONVERSATION_HISTORY: &str = "CONVERSATION_HISTORY";
pub(super) const SYSTEM_MESSAGE: &str = "SYSTEM_MESSAGE";
pub(super) const GENERIC: &str = "GENERIC";
pub(super) const ASK_QUESTION: &str = "ASK_QUESTION";

pub(super) const MODEL: &str = "MODEL";
pub(super) const SYSTEM: &str = "SYSTEM";
const USER_EXPLICIT: &str = "USER_EXPLICIT";

pub(super) const RUNNING: &str = "RUNNING";
pub(super) const DONE: &str = "DONE";
pub(super) const CANCELED: &str = "CANCELED";
pub(super) const ERROR: &str = "ERROR";

#[derive(Clone, Copy)]
pub(super) struct Spec {
    code: u64,
    pub(super) name: &'static str,
    pub(super) field: u32,
    pub(super) source: &'static str,
}

const fn step_spec(code: u64, name: &'static str, field: u32, source: &'static str) -> Spec {
    Spec {
        code,
        name,
        field,
        source,
    }
}

const SPECS: &[Spec] = &[
    step_spec(5, CODE_ACTION, 10, MODEL),
    step_spec(7, GREP_SEARCH, 13, MODEL),
    step_spec(8, VIEW_FILE, 14, MODEL),
    step_spec(9, LIST_DIRECTORY, 15, MODEL),
    step_spec(14, USER_INPUT, 19, USER_EXPLICIT),
    step_spec(15, PLANNER_RESPONSE, 20, MODEL),
    step_spec(17, ERROR_MESSAGE, 24, SYSTEM),
    step_spec(21, RUN_COMMAND, 28, MODEL),
    step_spec(23, CHECKPOINT, 30, SYSTEM),
    step_spec(28, TOOL_ERROR, 37, MODEL),
    step_spec(33, SEARCH_WEB, 42, MODEL),
    step_spec(90, EPHEMERAL_MESSAGE, 103, SYSTEM),
    step_spec(98, CONVERSATION_HISTORY, 111, SYSTEM),
    step_spec(101, SYSTEM_MESSAGE, 114, SYSTEM),
    step_spec(132, GENERIC, 140, MODEL),
    step_spec(138, ASK_QUESTION, 154, MODEL),
];

pub(super) fn spec(code: u64) -> Option<Spec> {
    SPECS.iter().find(|spec| spec.code == code).copied()
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct Call {
    pub(super) name: String,
    #[serde(default)]
    pub(super) args: Value,
}

impl Call {
    pub(super) fn new(name: String, args: Value) -> Self {
        let args = match args {
            Value::String(text) => serde_json::from_str(&text).unwrap_or(Value::String(text)),
            other => other,
        };
        Self { name, args }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(super) struct Step {
    #[serde(rename = "step_index")]
    pub(super) index: u64,
    #[serde(rename = "type")]
    pub(super) kind: String,
    #[serde(default)]
    pub(super) source: String,
    #[serde(default)]
    pub(super) status: String,
    pub(super) created_at: Option<String>,
    pub(super) content: Option<String>,
    pub(super) thinking: Option<String>,
    pub(super) tool_calls: Option<Vec<Call>>,
    pub(super) error: Option<String>,
    pub(super) truncated_fields: Option<Vec<String>>,
    #[serde(skip)]
    pub(super) tool_name: Option<String>,
    #[serde(skip)]
    pub(super) mixed_tool: bool,
    #[serde(skip)]
    pub(super) native_request: Option<UserMatch>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum UserMatch {
    Bare,
    Wrapped(String),
}

impl Step {
    pub(super) fn time(&self) -> Option<jiff::Timestamp> {
        self.created_at.as_deref()?.parse().ok()
    }

    pub(super) fn truncated(&self) -> bool {
        self.truncated_fields
            .as_ref()
            .is_some_and(|fields| !fields.is_empty())
    }

    pub(super) fn calls(&self) -> &[Call] {
        self.tool_calls.as_deref().unwrap_or_default()
    }

    pub(super) fn text(&self) -> &str {
        self.content.as_deref().unwrap_or_default()
    }

    pub(super) fn reasoning(&self) -> &str {
        self.thinking.as_deref().unwrap_or_default()
    }

    pub(super) fn has_content(&self) -> bool {
        !self.text().trim().is_empty()
            || !self.reasoning().trim().is_empty()
            || !self.calls().is_empty()
            || self
                .error
                .as_deref()
                .is_some_and(|error| !error.trim().is_empty())
            || matches!(self.status.as_str(), "ERROR" | "CANCELED")
    }

    pub(super) fn user_match(&self, native: &str) -> Option<UserMatch> {
        if self.text().trim() == native.trim() {
            return Some(UserMatch::Bare);
        }
        let (request, wrapped) = user_parts(self.text(), native)?;
        (request == native.trim()).then_some(if wrapped {
            UserMatch::Wrapped(request)
        } else {
            UserMatch::Bare
        })
    }

    fn truncates(&self, field: &str) -> bool {
        self.truncated_fields
            .as_ref()
            .is_some_and(|fields| fields.iter().any(|name| name == field))
    }

    fn compatible_text(&self, other: &Self, field: &str, a: &str, b: &str) -> bool {
        match (self.truncates(field), other.truncates(field)) {
            (true, false) => clipped_matches(b, a),
            (false, true) => clipped_matches(a, b),
            _ => a == b,
        }
    }

    pub(super) fn same_version(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.source == other.source
            && self.status == other.status
            && self.time() == other.time()
            && self.compatible_text(other, "content", self.text(), other.text())
            && self.compatible_text(other, "thinking", self.reasoning(), other.reasoning())
            && self.compatible_text(
                other,
                "error",
                self.error.as_deref().unwrap_or_default(),
                other.error.as_deref().unwrap_or_default(),
            )
            && self.compatible_calls(other)
    }

    fn compatible_calls(&self, other: &Self) -> bool {
        let (full, clipped) = match (self.truncates("tool_calls"), other.truncates("tool_calls")) {
            (true, false) => (other.calls(), self.calls()),
            (false, true) => (self.calls(), other.calls()),
            _ => return self.calls() == other.calls(),
        };
        full.len() == clipped.len()
            && full
                .iter()
                .zip(clipped)
                .all(|(a, b)| a.name == b.name && compatible_value(&a.args, &b.args))
    }

    pub(super) fn tool(&self) -> bool {
        self.source == MODEL
            && self.kind != PLANNER_RESPONSE
            && (self.tool_name.is_some()
                || SPECS
                    .iter()
                    .any(|spec| spec.name == self.kind && spec.source == MODEL))
    }

    pub(super) fn result_name(&self) -> Option<String> {
        self.tool_name.clone().or_else(|| match self.kind.as_str() {
            LIST_DIRECTORY => Some("list_dir".into()),
            GREP_SEARCH | VIEW_FILE | RUN_COMMAND | SEARCH_WEB | ASK_QUESTION => {
                Some(self.kind.to_ascii_lowercase())
            }
            _ => None,
        })
    }

    pub(super) fn take_record(&mut self) -> Value {
        let mut record = Map::new();
        record.insert("step_index".into(), self.index.into());
        record.insert("type".into(), self.kind.clone().into());
        record.insert("source".into(), self.source.clone().into());
        record.insert("status".into(), self.status.clone().into());
        if let Some(created_at) = self.created_at.take() {
            record.insert("created_at".into(), created_at.into());
        }
        if let Some(content) = self.content.take() {
            record.insert("content".into(), content.into());
        }
        if let Some(error) = self.error.take() {
            record.insert("error".into(), error.into());
        }
        if let Some(thinking) = self.thinking.take() {
            record.insert("thinking".into(), thinking.into());
        }
        if let Some(calls) = self.tool_calls.take().filter(|calls| !calls.is_empty()) {
            record.insert(
                "tool_calls".into(),
                calls
                    .into_iter()
                    .map(|call| json!({"name": call.name, "args": call.args}))
                    .collect(),
            );
        }
        Value::Object(record)
    }
}

fn clipped_matches(full: &str, clipped: &str) -> bool {
    if full == clipped {
        return true;
    }
    let prefix = full
        .bytes()
        .zip(clipped.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = full
        .bytes()
        .rev()
        .zip(clipped.bytes().rev())
        .take_while(|(a, b)| a == b)
        .count();
    clipped
        .match_indices("\n<truncated ")
        .any(|(start, marker)| {
            let rest = &clipped[start + marker.len()..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).take(21).count();
            let Some(after) = rest[digits..].strip_prefix(" bytes>\n") else {
                return false;
            };
            let before = &clipped[..start];
            rest[..digits].parse::<usize>().is_ok_and(|omitted| {
                before
                    .len()
                    .checked_add(after.len())
                    .and_then(|length| length.checked_add(omitted))
                    == Some(full.len())
            }) && before.len() <= prefix
                && after.len() <= suffix
        })
}

fn compatible_value(full: &Value, clipped: &Value) -> bool {
    let mut pending = vec![(full, clipped)];
    while let Some((full, clipped)) = pending.pop() {
        match (full, clipped) {
            (Value::String(full), Value::String(clipped)) if clipped_matches(full, clipped) => {}
            (Value::Array(full), Value::Array(clipped)) if full.len() == clipped.len() => {
                pending.extend(full.iter().zip(clipped));
            }
            (Value::Object(full), Value::Object(clipped)) if full.len() == clipped.len() => {
                for (key, value) in full {
                    let Some(other) = clipped.get(key) else {
                        return false;
                    };
                    pending.push((value, other));
                }
            }
            _ if full == clipped => {}
            _ => return false,
        }
    }
    true
}

fn user_parts(content: &str, native: &str) -> Option<(String, bool)> {
    let mut rest = content;
    let mut requests = Vec::new();
    let mut wrapped = false;
    while let Some((start, inner_start, inner_end, after, subtype)) =
        find_next_tag(rest, Some(native))
    {
        wrapped |= subtype.is_some() || !rest[..start].trim().is_empty();
        if subtype.is_none() {
            requests.push(rest[inner_start..inner_end].trim());
        }
        rest = &rest[after..];
    }
    wrapped |= !rest.trim().is_empty();
    (!requests.is_empty()).then(|| (requests.join("\n\n"), wrapped))
}

fn normalize(mut step: Step) -> Option<Step> {
    if step.kind.is_empty() || step.calls().iter().any(|call| call.name.is_empty()) {
        return None;
    }
    step.mixed_tool = step.kind == RUN_COMMAND;
    step.tool_calls = step.tool_calls.map(|calls| {
        calls
            .into_iter()
            .map(|call| Call::new(call.name, call.args))
            .collect()
    });
    Some(step)
}

fn invalid_record(value: &Value) -> &'static str {
    let present = |field: &str| value.get(field).filter(|value| !value.is_null());
    if value["step_index"].as_u64().is_none() {
        return "invalid step index";
    }
    if value["type"].as_str().is_none_or(str::is_empty) {
        return "invalid step type";
    }
    [
        ("source", "invalid source"),
        ("status", "invalid status"),
        ("created_at", "invalid timestamp"),
        ("content", "invalid content"),
        ("thinking", "invalid thinking"),
        ("error", "invalid error"),
    ]
    .into_iter()
    .find(|(field, _)| present(field).is_some_and(|value| !value.is_string()))
    .map_or_else(
        || {
            if present("tool_calls").is_some_and(|calls| {
                Vec::<Call>::deserialize(calls)
                    .map_or(true, |calls| calls.iter().any(|call| call.name.is_empty()))
            }) {
                "invalid tool calls"
            } else {
                "invalid field"
            }
        },
        |(_, reason)| reason,
    )
}

struct Transcript {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    offsets: BTreeMap<u64, Vec<u64>>,
    malformed: BTreeMap<&'static str, u64>,
    recheck: bool,
    unavailable: bool,
}

impl Transcript {
    fn empty(path: &Path) -> Self {
        Self {
            path: path.into(),
            reader: None,
            offsets: BTreeMap::new(),
            malformed: BTreeMap::new(),
            recheck: false,
            unavailable: false,
        }
    }

    fn read(path: &Path, local: &[PathBuf], now_ms: Timestamp) -> Self {
        let mut transcript = Self::empty(path);
        if !local.iter().any(|entry| entry == path) {
            transcript.unavailable = true;
            return transcript;
        }
        if fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return transcript;
        }
        let Ok(file) = open_regular(path) else {
            transcript.unavailable = true;
            return transcript;
        };
        let Ok(metadata) = file.metadata() else {
            transcript.unavailable = true;
            return transcript;
        };
        let mut state = Scan::new(recent(&metadata, now_ms), true);
        let mut reader = BufReader::new(file);
        let tally = scan_positioned(
            &mut reader,
            path,
            &mut state,
            None,
            &mut |_, offset, value, _| {
                if let Some(step) = Step::deserialize(value).ok().and_then(normalize) {
                    if step.created_at.is_some() && step.time().is_none() {
                        transcript.reject("invalid timestamp", 1);
                    }
                    transcript
                        .offsets
                        .entry(step.index)
                        .or_default()
                        .push(offset);
                } else {
                    transcript.reject(invalid_record(value), 1);
                }
                Ok(true)
            },
        );
        match tally {
            Ok(()) => {
                transcript.reject("not a JSON object", state.malformed);
                transcript.reject(
                    "incomplete last line",
                    state.reported_malformed() - state.malformed,
                );
                transcript.recheck = state.recheck;
            }
            Err(_) => transcript.unavailable = true,
        }
        transcript.reader = Some(reader);
        transcript
    }

    fn reject(&mut self, reason: &'static str, count: u64) {
        if count > 0 {
            *self.malformed.entry(reason).or_default() += count;
        }
    }

    fn malformed(&self) -> u64 {
        self.malformed.values().sum()
    }

    fn latest(&mut self, index: u64) -> Result<Option<Step>> {
        let Some(offset) = self
            .offsets
            .get(&index)
            .and_then(|offsets| offsets.last())
            .copied()
        else {
            return Ok(None);
        };
        let reader = self.reader.as_mut().ok_or_else(changed)?;
        read_step(reader, &self.path, index, offset).map(Some)
    }

    fn visit(&mut self, index: u64, visit: &mut dyn FnMut(Step) -> Result<()>) -> Result<()> {
        if let Some(offsets) = self.offsets.get(&index) {
            let reader = self.reader.as_mut().ok_or_else(changed)?;
            for offset in offsets.iter().rev() {
                visit(read_step(reader, &self.path, index, *offset)?)?;
            }
        }
        Ok(())
    }

    fn diagnostics(&self) -> impl Iterator<Item = Diagnostic> {
        let count = self.malformed();
        let malformed = (count > 0).then(|| {
            let details = self
                .malformed
                .iter()
                .map(|(reason, count)| format!("{count} {reason}"))
                .collect::<Vec<_>>()
                .join(", ");
            malformed_records(
                &self.path,
                &format!("Antigravity transcript contains {count} malformed records: {details}"),
            )
        });
        let unreadable = self
            .unavailable
            .then(|| unavailable(&self.path, "Antigravity transcript could not be read"));
        malformed.into_iter().chain(unreadable)
    }
}

fn changed() -> Error {
    Error::InvalidArgument("Antigravity transcript changed during parsing".into())
}

fn read_step(reader: &mut BufReader<File>, path: &Path, index: u64, offset: u64) -> Result<Step> {
    let mut bytes = Vec::new();
    reader
        .seek(SeekFrom::Start(offset))
        .and_then(|_| reader.read_until(b'\n', &mut bytes))
        .map_err(|source| io(path, source))?;
    let step = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| Step::deserialize(value).ok())
        .and_then(normalize)
        .filter(|step| step.index == index)
        .ok_or_else(changed)?;
    Ok(step)
}

pub(super) struct Logs {
    full: Transcript,
    compact: Transcript,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LogKind {
    Full,
    Compact,
}

impl Logs {
    pub(super) fn read(deps: &super::Dependencies, now_ms: Timestamp) -> Self {
        let read = |name| {
            deps.transcript
                .as_deref()
                .and_then(Path::parent)
                .map_or_else(
                    || Transcript::empty(Path::new("")),
                    |dir| Transcript::read(&dir.join(name), &deps.local, now_ms),
                )
        };
        Self {
            full: read("transcript_full.jsonl"),
            compact: read("transcript.jsonl"),
        }
    }

    pub(super) fn malformed(&self) -> u64 {
        self.full.malformed() + self.compact.malformed()
    }

    pub(super) fn visit_candidates(
        &mut self,
        index: u64,
        visit: &mut dyn FnMut(Step, LogKind) -> Result<()>,
    ) -> Result<()> {
        self.full
            .visit(index, &mut |step| visit(step, LogKind::Full))?;
        self.compact
            .visit(index, &mut |step| visit(step, LogKind::Compact))
    }

    pub(super) fn diagnostics(&self) -> impl Iterator<Item = Diagnostic> + '_ {
        self.full.diagnostics().chain(self.compact.diagnostics())
    }

    pub(super) const fn recheck(&self) -> bool {
        self.full.recheck
            || self.compact.recheck
            || self.full.unavailable
            || self.compact.unavailable
    }

    pub(super) fn legacy(
        &mut self,
        expected: Option<u64>,
        visit: &mut dyn FnMut(Step) -> Result<()>,
    ) -> Result<bool> {
        let indices: BTreeSet<_> = self
            .full
            .offsets
            .keys()
            .chain(self.compact.offsets.keys())
            .copied()
            .collect();
        let mut complete = expected.is_some_and(|count| count == indices.len() as u64)
            && self
                .full
                .offsets
                .values()
                .chain(self.compact.offsets.values())
                .all(|versions| versions.len() == 1);
        for index in indices {
            if expected.is_some_and(|count| index >= count) {
                complete = false;
                continue;
            }
            let full = self.full.latest(index)?;
            let compact = self.compact.latest(index)?;
            let selected = match (full, compact) {
                (Some(full), Some(compact)) => {
                    let agrees = full.same_version(&compact);
                    complete &= agrees;
                    if full.truncated() && !compact.truncated() && agrees {
                        compact
                    } else {
                        full
                    }
                }
                (Some(full), None) => full,
                (None, Some(compact)) => compact,
                (None, None) => {
                    complete = false;
                    continue;
                }
            };
            complete &= !selected.truncated();
            visit(selected)?;
        }
        Ok(complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipped_text_matches_only_when_the_marker_accounts_for_every_byte() {
        let full = "alpha\nbeta\ngamma";
        assert!(clipped_matches(full, "alpha\n<truncated 6 bytes>\ngamma"));
        assert!(!clipped_matches(full, "alpha\n<truncated 5 bytes>\ngamma"));
        assert!(!clipped_matches(full, "alpha\n<truncated 6 bytes>\ndelta"));
        assert!(!clipped_matches(full, "alphX\n<truncated 6 bytes>\ngamma"));
        assert!(!clipped_matches(
            full,
            "alpha\n<truncated six bytes>\ngamma"
        ));
        assert!(!clipped_matches(full, "alpha\n<truncated 6 bytes>gamma"));
    }

    #[test]
    fn user_match_tells_wrapped_prompts_from_bare_ones() {
        let step = |content: &str| Step {
            content: Some(content.into()),
            ..Step::default()
        };
        let wrapped = step(
            "<USER_REQUEST>Hello</USER_REQUEST>\n<ADDITIONAL_METADATA>t</ADDITIONAL_METADATA>",
        );
        assert_eq!(
            wrapped.user_match("Hello"),
            Some(UserMatch::Wrapped("Hello".into()))
        );
        assert_eq!(wrapped.user_match("Other"), None);
        assert_eq!(
            step("<USER_REQUEST> Hello </USER_REQUEST>").user_match("Hello"),
            Some(UserMatch::Bare)
        );
        assert_eq!(step("Hello\n").user_match("Hello"), Some(UserMatch::Bare));
        assert_eq!(
            step("note\n<USER_REQUEST>Hello</USER_REQUEST>").user_match("Hello"),
            Some(UserMatch::Wrapped("Hello".into()))
        );
    }
}
