use super::{malformed_records, records::find_next_tag, unavailable};
use crate::{Diagnostic, Timestamp, sources::jsonl::scan::records};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserMatch {
    Bare,
    Wrapped,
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

    pub(super) fn user_match(&self, native: &str) -> Option<UserMatch> {
        if self.text().trim() == native.trim() {
            return Some(UserMatch::Bare);
        }
        let (request, wrapped) = user_parts(self.text())?;
        (request == native.trim()).then_some(if wrapped {
            UserMatch::Wrapped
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

    fn failure_text(&self) -> String {
        self.error
            .as_deref()
            .filter(|error| !error.is_empty() && !self.text().contains(error))
            .map_or_else(
                || {
                    if self.text().is_empty() && matches!(self.status.as_str(), ERROR | CANCELED) {
                        self.status.clone()
                    } else {
                        String::new()
                    }
                },
                str::to_owned,
            )
    }

    pub(super) fn into_record(self) -> Value {
        let content = match self.kind.as_str() {
            USER_INPUT | PLANNER_RESPONSE => self.content,
            _ => Some(
                [self.text(), self.failure_text().as_str()]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
        };
        let mut record = Map::new();
        record.insert("step_index".into(), self.index.into());
        record.insert("type".into(), self.kind.into());
        record.insert("source".into(), self.source.into());
        record.insert("status".into(), self.status.into());
        if let Some(created_at) = self.created_at {
            record.insert("created_at".into(), created_at.into());
        }
        if let Some(content) = content {
            record.insert("content".into(), content.into());
        }
        if let Some(thinking) = self.thinking {
            record.insert("thinking".into(), thinking.into());
        }
        if let Some(calls) = self.tool_calls.filter(|calls| !calls.is_empty()) {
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

fn user_parts(content: &str) -> Option<(String, bool)> {
    let mut rest = content;
    let mut requests = Vec::new();
    let mut wrapped = false;
    while let Some((start, inner_start, inner_end, after, subtype)) = find_next_tag(rest) {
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
    step.tool_calls = step.tool_calls.map(|calls| {
        calls
            .into_iter()
            .map(|call| Call::new(call.name, call.args))
            .collect()
    });
    Some(step)
}

#[derive(Default)]
struct Transcript {
    path: PathBuf,
    versions: BTreeMap<u64, Vec<Step>>,
    malformed: u64,
    recheck: bool,
    unavailable: bool,
}

impl Transcript {
    fn read(path: &Path, now_ms: Timestamp) -> Self {
        let empty = |unavailable| Self {
            path: path.into(),
            versions: BTreeMap::new(),
            malformed: 0,
            recheck: false,
            unavailable,
        };
        if fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return empty(false);
        }
        let mut malformed = 0;
        let mut versions: BTreeMap<u64, Vec<Step>> = BTreeMap::new();
        let Ok(tally) = records(path, now_ms, &mut |_, value| {
            if let Some(step) = Step::deserialize(value).ok().and_then(normalize) {
                malformed += u64::from(step.created_at.is_some() && step.time().is_none());
                versions.entry(step.index).or_default().push(step);
            } else {
                malformed += 1;
            }
            Ok(true)
        }) else {
            return empty(true);
        };
        Self {
            path: path.into(),
            versions,
            malformed: malformed + tally.malformed,
            recheck: tally.recheck,
            unavailable: false,
        }
    }

    fn candidates(&self, index: u64) -> impl Iterator<Item = &Step> {
        self.versions.get(&index).into_iter().flatten().rev()
    }

    fn diagnostics(&self) -> impl Iterator<Item = Diagnostic> {
        let malformed = (self.malformed > 0).then(|| {
            malformed_records(
                &self.path,
                "Antigravity transcript contains malformed records",
            )
        });
        let unreadable = self
            .unavailable
            .then(|| unavailable(&self.path, "Antigravity transcript could not be read"));
        malformed.into_iter().chain(unreadable)
    }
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
    pub(super) fn empty() -> Self {
        Self {
            full: Transcript::default(),
            compact: Transcript::default(),
        }
    }

    pub(super) fn read(logs: &Path, now_ms: Timestamp) -> Self {
        Self {
            full: Transcript::read(&logs.join("transcript_full.jsonl"), now_ms),
            compact: Transcript::read(&logs.join("transcript.jsonl"), now_ms),
        }
    }

    pub(super) fn candidates(&self, index: u64) -> impl Iterator<Item = (&Step, LogKind)> {
        self.full
            .candidates(index)
            .map(|step| (step, LogKind::Full))
            .chain(
                self.compact
                    .candidates(index)
                    .map(|step| (step, LogKind::Compact)),
            )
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
        assert_eq!(wrapped.user_match("Hello"), Some(UserMatch::Wrapped));
        assert_eq!(wrapped.user_match("Other"), None);
        assert_eq!(
            step("<USER_REQUEST> Hello </USER_REQUEST>").user_match("Hello"),
            Some(UserMatch::Bare)
        );
        assert_eq!(step("Hello\n").user_match("Hello"), Some(UserMatch::Bare));
        assert_eq!(
            step("note\n<USER_REQUEST>Hello</USER_REQUEST>").user_match("Hello"),
            Some(UserMatch::Wrapped)
        );
    }
}
