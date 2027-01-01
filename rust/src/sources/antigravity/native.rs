use super::{
    metadata::{MAX_METADATA_BYTES, workspace_path},
    proto::{Malformed, Message},
    steps::{
        ASK_QUESTION, CANCELED, CHECKPOINT, CODE_ACTION, CONVERSATION_HISTORY, Call, DONE,
        EPHEMERAL_MESSAGE, ERROR, ERROR_MESSAGE, GENERIC, GREP_SEARCH, LIST_DIRECTORY, LogKind,
        Logs, PLANNER_RESPONSE, RUN_COMMAND, RUNNING, SEARCH_WEB, SYSTEM_MESSAGE, Step, TOOL_ERROR,
        USER_INPUT, UserMatch, VIEW_FILE, spec,
    },
};
use crate::{Result, sources::sqlite};
use rusqlite::{Connection, Row, types::ValueRef};
use serde_json::Value;
use std::{collections::BTreeSet, fmt, path::PathBuf};

const MAX_REPORTED_VALUES: usize = 8;
const CLEARED_STATUS: u64 = 5;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PromptlessStep {
    status: u64,
    body_fields: BTreeSet<u64>,
}

impl fmt::Display for PromptlessStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "status {}, body fields {}",
            self.status,
            format_values(&self.body_fields, ", ")
        )
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct BodilessStep {
    kind: u64,
    status: u64,
    payload_fields: BTreeSet<u64>,
}

impl fmt::Display for BodilessStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "type {}, status {}, payload fields {}",
            self.kind,
            self.status,
            format_values(&self.payload_fields, ", ")
        )
    }
}

enum MalformedReason {
    InvalidRow,
    InvalidProtobuf,
    PayloadHeaderMismatch,
    MissingUserPrompt(PromptlessStep),
}

enum UnverifiedReason {
    UnknownStepFormat(u64),
    UnknownStepType(u64),
    MissingPayload,
    InvalidTimestamp,
    EmptyRunningStepBody,
    MissingStepBody(BodilessStep),
    UnnamedToolCall,
    EmptyRunningStepHasExportContent,
    AmbiguousExport,
    UncorroboratedExport,
    UnknownStepStatus(u64),
    ClearedContent,
    NoMatchingExport,
}

enum DecodeError {
    Malformed(MalformedReason),
    Unsupported(UnverifiedReason),
}

impl From<Malformed> for DecodeError {
    fn from(_: Malformed) -> Self {
        Self::Malformed(MalformedReason::InvalidProtobuf)
    }
}

type DecodeResult<T> = std::result::Result<T, DecodeError>;

const fn status(code: u64) -> Option<&'static str> {
    match code {
        2 => Some(RUNNING),
        3 => Some(DONE),
        6 => Some(CANCELED),
        7 => Some(ERROR),
        _ => None,
    }
}

fn time(metadata: &Message<'_>) -> DecodeResult<Option<jiff::Timestamp>> {
    let Some(stamp) = metadata.message(1)? else {
        return Ok(None);
    };
    let seconds = i64::from_ne_bytes(stamp.integer(1)?.unwrap_or_default().to_ne_bytes());
    let nanos = i32::try_from(stamp.integer(2)?.unwrap_or_default())
        .map_err(|_| DecodeError::Unsupported(UnverifiedReason::InvalidTimestamp))?;
    jiff::Timestamp::new(seconds, nanos)
        .map(Some)
        .map_err(|_| DecodeError::Unsupported(UnverifiedReason::InvalidTimestamp))
}

fn text_fields(message: &Message<'_>, fields: &[u32]) -> DecodeResult<Vec<String>> {
    fields
        .iter()
        .map(|field| message.texts(*field))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(|texts| {
            texts
                .into_iter()
                .flatten()
                .filter(|text| !text.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .map_err(DecodeError::from)
}

fn nested_text(message: &Message<'_>, field: u32, parts: &[u32]) -> DecodeResult<Vec<String>> {
    Ok(message
        .messages(field)?
        .iter()
        .map(|nested| text_fields(nested, parts))
        .collect::<DecodeResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>())
}

fn joined(texts: &[String]) -> Option<String> {
    let mut seen = BTreeSet::new();
    let unique = texts
        .iter()
        .map(String::as_str)
        .filter(|text| seen.insert(*text))
        .collect::<Vec<_>>();
    (!unique.is_empty()).then(|| unique.join("\n"))
}

fn blob<'a>(row: &'a Row<'_>, index: usize) -> rusqlite::Result<Option<&'a [u8]>> {
    match row.get_ref(index)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) => Ok(Some(bytes)),
        other => Err(rusqlite::Error::InvalidColumnType(
            index,
            String::new(),
            other.data_type(),
        )),
    }
}

struct NativeRow<'a> {
    index: u64,
    kind: u64,
    status: u64,
    metadata: Option<&'a [u8]>,
    error: Option<&'a [u8]>,
    payload: Option<&'a [u8]>,
    format: Option<u64>,
}

impl<'a> NativeRow<'a> {
    fn read(row: &'a Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            index: row.get(0)?,
            kind: row.get(1)?,
            status: row.get(2)?,
            metadata: blob(row, 3)?,
            error: blob(row, 4)?,
            payload: blob(row, 5)?,
            format: row.get(6)?,
        })
    }

    fn stub(&self) -> DecodeResult<(Step, bool)> {
        let kind = spec(self.kind);
        let mut step = Step {
            index: self.index,
            kind: kind.map_or_else(String::new, |spec| spec.name.into()),
            source: kind.map_or_else(String::new, |spec| spec.source.into()),
            status: status(self.status).unwrap_or_default().into(),
            ..Step::default()
        };
        let malformed_tool_metadata = if let Some(metadata) = self.metadata {
            fill_metadata(&mut step, &Message::parse(metadata)?)?
        } else {
            false
        };
        Ok((step, malformed_tool_metadata))
    }
}

struct Decoded {
    step: Step,
    witness: Vec<String>,
    complete: bool,
    empty_running: bool,
    unread_items: usize,
    malformed_tool_metadata: bool,
}

fn tool_name<'a>(metadata: &Message<'a>) -> std::result::Result<Option<&'a str>, Malformed> {
    let Some(tool) = metadata.message(4)? else {
        return Ok(None);
    };
    tool.text(2)
}

fn fill_metadata(step: &mut Step, metadata: &Message<'_>) -> DecodeResult<bool> {
    if step.created_at.is_none() {
        step.created_at = time(metadata)?.map(|stamp| stamp.to_string());
    }
    let Ok(name) = tool_name(metadata) else {
        return Ok(true);
    };
    if step.tool_name.is_none() {
        step.tool_name = name.map(str::to_owned);
    }
    Ok(false)
}

fn planner(body: &Message<'_>, mut step: Step) -> DecodeResult<Step> {
    step.content = body.text(1)?.or(body.text(8)?).map(str::to_owned);
    step.thinking = body.text(3)?.map(str::to_owned);
    step.tool_calls = Some(
        body.messages(7)?
            .into_iter()
            .map(|call| {
                let name = call
                    .text(2)?
                    .or(call.text(9)?)
                    .filter(|name| !name.is_empty())
                    .ok_or(DecodeError::Unsupported(UnverifiedReason::UnnamedToolCall))?;
                let args = call
                    .text(3)?
                    .map_or(Value::Null, |args| Value::String(args.into()));
                Ok(Call::new(name.into(), args))
            })
            .collect::<DecodeResult<Vec<_>>>()?,
    );
    Ok(step)
}

fn prompt(row: &NativeRow<'_>, body: &Message<'_>) -> DecodeResult<(Option<String>, usize)> {
    if let Some(prompt) = body.text(2)? {
        return Ok((Some(prompt.to_owned()), 0));
    }
    let items = body.messages(3)?;
    let unread = items
        .iter()
        .filter(|item| item.has_other_fields(&[1]))
        .count();
    let texts = items
        .iter()
        .map(|item| item.text(1))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let text = texts.into_iter().flatten().collect::<String>();
    if row.status == CLEARED_STATUS {
        return Ok(((!text.is_empty()).then_some(text), unread));
    }
    if text.is_empty() || unread > 0 {
        return Err(missing_user_prompt(row, body));
    }
    Ok((Some(text), 0))
}

fn error_text(message: &Message<'_>) -> DecodeResult<Option<String>> {
    Ok(joined(&text_fields(message, &[2, 3])?))
}

fn code_action_text(body: &Message<'_>) -> DecodeResult<Vec<String>> {
    let mut edits = Vec::new();
    for action in body.messages(1)? {
        for change in action.messages(1)? {
            for location in change.messages(4)? {
                edits.extend(nested_text(&location, 6, &[2])?);
            }
        }
    }
    if !edits.is_empty() {
        return Ok(edits);
    }
    Ok(body
        .messages(2)?
        .iter()
        .map(|result| nested_text(result, 1, &[8]))
        .collect::<DecodeResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>())
}

fn question_text(body: &Message<'_>) -> DecodeResult<Vec<String>> {
    Ok(body
        .messages(1)?
        .iter()
        .map(|question| {
            Ok([
                text_fields(question, &[1, 4])?,
                nested_text(question, 2, &[1, 2])?,
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>())
        })
        .collect::<DecodeResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>())
}

fn tool_content(kind: &str, code: u64, body: &Message<'_>) -> DecodeResult<(Vec<String>, bool)> {
    let mut texts = match kind {
        GENERIC => nested_text(body, 2, &[1])?,
        RUN_COMMAND => [text_fields(body, &[2])?, nested_text(body, 21, &[1])?]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
        VIEW_FILE => text_fields(body, &[1, 4])?,
        LIST_DIRECTORY => nested_text(body, 3, &[1])?,
        GREP_SEARCH => nested_text(body, 4, &[1, 3, 4])?,
        SEARCH_WEB => text_fields(body, &[5])?,
        CODE_ACTION => code_action_text(body)?,
        ASK_QUESTION => question_text(body)?,
        TOOL_ERROR => Vec::new(),
        _ => {
            return Err(DecodeError::Unsupported(UnverifiedReason::UnknownStepType(
                code,
            )));
        }
    };
    // A completed `CODE_ACTION` needs a corroborated export because we decode only part of the edit.
    let complete = kind != CODE_ACTION
        && (!texts.is_empty() || matches!(kind, LIST_DIRECTORY | GREP_SEARCH | TOOL_ERROR));
    if kind == LIST_DIRECTORY {
        texts.splice(0..0, text_fields(body, &[1])?);
    }
    Ok((texts, complete))
}

fn system_text(name: &str, body: &Message<'_>) -> DecodeResult<Option<Vec<String>>> {
    Ok(Some(match name {
        CHECKPOINT => text_fields(body, &[4, 5])?,
        EPHEMERAL_MESSAGE => text_fields(body, &[1])?,
        SYSTEM_MESSAGE => [
            text_fields(body, &[1])?,
            nested_text(body, 2, &[2])?,
            nested_text(body, 4, &[2, 3, 4])?,
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>(),
        ERROR_MESSAGE => nested_text(body, 3, &[9, 2])?,
        CONVERSATION_HISTORY => Vec::new(),
        _ => return Ok(None),
    }))
}

fn missing_step_body(row: &NativeRow<'_>, payload: &Message<'_>) -> DecodeError {
    DecodeError::Unsupported(UnverifiedReason::MissingStepBody(BodilessStep {
        kind: row.kind,
        status: row.status,
        payload_fields: payload.field_numbers(),
    }))
}

fn missing_user_prompt(row: &NativeRow<'_>, body: &Message<'_>) -> DecodeError {
    DecodeError::Malformed(MalformedReason::MissingUserPrompt(PromptlessStep {
        status: row.status,
        body_fields: body.field_numbers(),
    }))
}

impl Decoded {
    const fn empty_running(step: Step, malformed_tool_metadata: bool) -> Self {
        Self {
            step,
            witness: Vec::new(),
            complete: true,
            empty_running: true,
            unread_items: 0,
            malformed_tool_metadata,
        }
    }

    fn decode(row: &NativeRow<'_>) -> DecodeResult<Self> {
        if let Some(format) = row.format.filter(|&format| format != 0) {
            return Err(DecodeError::Unsupported(
                UnverifiedReason::UnknownStepFormat(format),
            ));
        }
        let spec = spec(row.kind).ok_or(DecodeError::Unsupported(
            UnverifiedReason::UnknownStepType(row.kind),
        ))?;
        let can_be_empty_running =
            status(row.status) == Some(RUNNING) && spec.name != USER_INPUT && row.error.is_none();
        let Some(payload_bytes) = row.payload else {
            if can_be_empty_running {
                let (step, malformed_tool_metadata) = row.stub()?;
                return Ok(Self::empty_running(step, malformed_tool_metadata));
            }
            return Err(DecodeError::Unsupported(UnverifiedReason::MissingPayload));
        };
        let payload = Message::parse(payload_bytes)?;
        if payload.integer(1)? != Some(row.kind) || payload.integer(4)? != Some(row.status) {
            return Err(DecodeError::Malformed(
                MalformedReason::PayloadHeaderMismatch,
            ));
        }
        let (mut step, mut malformed_tool_metadata) = row.stub()?;
        if let Some(meta) = payload.message(5)? {
            malformed_tool_metadata |= fill_metadata(&mut step, &meta)?;
        }
        let body = match payload.message(spec.field)? {
            Some(body) if !body.is_empty() => body,
            Some(_)
                if can_be_empty_running && !payload.has_other_fields(&[1, 4, 5, spec.field]) =>
            {
                return Ok(Self::empty_running(step, malformed_tool_metadata));
            }
            Some(_) if status(row.status) == Some(RUNNING) => {
                return Err(DecodeError::Unsupported(
                    UnverifiedReason::EmptyRunningStepBody,
                ));
            }
            None if can_be_empty_running && !payload.has_other_fields(&[1, 4, 5]) => {
                return Ok(Self::empty_running(step, malformed_tool_metadata));
            }
            Some(body) => body,
            None if row.status == CLEARED_STATUS => Message::parse(&[])?,
            None => {
                return Err(missing_step_body(row, &payload));
            }
        };
        let mut complete = status(row.status).is_some();
        let mut unread_items = 0;
        let witness = match spec.name {
            USER_INPUT => {
                (step.content, unread_items) = prompt(row, &body)?;
                step.native_request = Some(UserMatch::Bare);
                Vec::new()
            }
            PLANNER_RESPONSE => {
                step = planner(&body, step)?;
                Vec::new()
            }
            name => {
                if let Some(text) = system_text(name, &body)? {
                    text
                } else {
                    let (text, recovered) = tool_content(name, row.kind, &body)?;
                    step.mixed_tool = name == RUN_COMMAND && body.text(2)?.is_some();
                    complete &=
                        recovered || matches!(step.status.as_str(), RUNNING | CANCELED | ERROR);
                    text
                }
            }
        };
        if !matches!(spec.name, PLANNER_RESPONSE | USER_INPUT) {
            step.content = joined(&witness);
        }
        if row.status == CLEARED_STATUS || matches!(step.status.as_str(), ERROR | CANCELED) {
            let error = row
                .error
                .map(Message::parse)
                .transpose()?
                .or(payload.message(31)?);
            if let Some(error) = error {
                step.error = error_text(&error)?;
            }
        }
        Ok(Self {
            step,
            witness,
            complete,
            empty_running: false,
            unread_items,
            malformed_tool_metadata,
        })
    }

    fn matches_content(&self, candidate: &Step) -> bool {
        if self.error_conflicts(candidate) {
            return false;
        }
        match self.step.kind.as_str() {
            USER_INPUT => candidate.user_match(self.step.text()).is_some(),
            PLANNER_RESPONSE => {
                candidate.text() == self.step.text()
                    && candidate.reasoning() == self.step.reasoning()
                    && candidate.calls() == self.step.calls()
            }
            GENERIC => candidate.text().trim() == self.step.text().trim(),
            _ => {
                !self.witness.is_empty()
                    && self
                        .witness
                        .iter()
                        .all(|text| contains_text(candidate.text(), text))
            }
        }
    }

    fn error_conflicts(&self, candidate: &Step) -> bool {
        matches!((&self.step.error, &candidate.error), (Some(native), Some(export)) if native != export)
    }

    fn agrees_with_remains(&self, candidate: &Step) -> bool {
        let text = self.step.text();
        let calls = self.step.calls();
        !self.error_conflicts(candidate)
            && (text.is_empty()
                || if self.step.kind == USER_INPUT {
                    candidate.user_match(text).is_some()
                } else {
                    contains_text(candidate.text(), text)
                })
            && contains_text(candidate.reasoning(), self.step.reasoning())
            && (calls.is_empty()
                || calls.len() == candidate.calls().len()
                    && calls.iter().zip(candidate.calls()).all(|(native, export)| {
                        native.name == export.name
                            && (native.args.is_null()
                                || native.args == ""
                                || native.args == export.args)
                    }))
    }

    fn with_export(self, export: Step) -> Step {
        let native_request = (self.step.kind == USER_INPUT && !self.step.text().is_empty())
            .then(|| export.user_match(self.step.text()))
            .flatten();
        if matches!(native_request, Some(UserMatch::Bare)) {
            return Step {
                error: self.step.error.or(export.error),
                ..self.step
            };
        }
        Step {
            native_request,
            mixed_tool: export.mixed_tool,
            ..enrich(export, &self.step)
        }
    }

    fn restore(self, logs: &mut Logs) -> Result<(Step, Option<UnverifiedReason>)> {
        for finished in [true, false] {
            let selection = select_export(logs, &self.step, |candidate| {
                (if finished {
                    finished_with_text(candidate)
                } else {
                    candidate.has_content()
                }) && self.agrees_with_remains(candidate)
            })?;
            if let Some(export) = selection
                .step
                .filter(|_| selection.corroborated && !selection.ambiguous)
            {
                let restored = finished && self.unread_items == 0;
                let reason = (!restored).then_some(UnverifiedReason::ClearedContent);
                return Ok((self.with_export(export), reason));
            }
        }
        Ok((self.step, Some(UnverifiedReason::ClearedContent)))
    }

    fn reconcile(
        mut self,
        status: u64,
        logs: &mut Logs,
    ) -> Result<(Step, Option<UnverifiedReason>)> {
        if status == CLEARED_STATUS {
            return self.restore(logs);
        }
        if self.empty_running {
            let mut has_export_content = false;
            logs.visit_candidates(self.step.index, &mut |candidate, _| {
                if (self.step.kind.is_empty() || self.step.kind == candidate.kind)
                    && (candidate.has_content() || candidate.truncated())
                {
                    has_export_content = true;
                }
                Ok(())
            })?;
            let reason =
                has_export_content.then_some(UnverifiedReason::EmptyRunningStepHasExportContent);
            return Ok((self.step, reason));
        }
        if self.complete && self.step.kind != USER_INPUT {
            return Ok((self.step, None));
        }
        let selection = select_export(logs, &self.step, |candidate| {
            self.matches_content(candidate)
        })?;
        if selection.ambiguous {
            return Ok((self.step, Some(UnverifiedReason::AmbiguousExport)));
        }
        let Some(export) = selection.step else {
            let reason = (!self.complete).then_some(if self.step.status.is_empty() {
                UnverifiedReason::UnknownStepStatus(status)
            } else {
                UnverifiedReason::NoMatchingExport
            });
            return Ok((self.step, reason));
        };
        if self.step.kind == USER_INPUT {
            let matched = export.user_match(self.step.text());
            if !matches!(matched, Some(UserMatch::Wrapped(_))) {
                return Ok((
                    self.step,
                    (!self.complete).then_some(UnverifiedReason::UnknownStepStatus(status)),
                ));
            }
            if selection.corroborated {
                self.step.native_request = matched;
                self.step.content = export.content;
                return Ok((
                    self.step,
                    (!self.complete).then_some(UnverifiedReason::UnknownStepStatus(status)),
                ));
            }
            let reason = if self.step.status.is_empty() {
                UnverifiedReason::UnknownStepStatus(status)
            } else {
                UnverifiedReason::UncorroboratedExport
            };
            return Ok((self.step, Some(reason)));
        }
        if selection.corroborated && !self.step.status.is_empty() {
            return Ok((enrich(export, &self.step), None));
        }
        let reason = if self.step.status.is_empty() {
            UnverifiedReason::UnknownStepStatus(status)
        } else {
            UnverifiedReason::UncorroboratedExport
        };
        Ok((self.step, Some(reason)))
    }
}

fn finished_with_text(step: &Step) -> bool {
    matches!(step.status.as_str(), DONE | ERROR | CANCELED)
        && (!step.calls().is_empty()
            || [
                step.text(),
                step.reasoning(),
                step.error.as_deref().unwrap_or_default(),
            ]
            .iter()
            .any(|text| !text.trim().is_empty()))
}

fn contains_text(content: &str, witness: &str) -> bool {
    if content.contains(witness) {
        return true;
    }
    let mut remaining = content;
    for line in witness.lines().filter(|line| !line.trim().is_empty()) {
        let Some((_, rest)) = remaining.split_once(line.trim_end()) else {
            return false;
        };
        remaining = rest;
    }
    true
}

fn native_identity_matches(native: &Step, export: &Step) -> bool {
    (native.kind.is_empty() || native.kind == export.kind)
        && (native.source.is_empty() || native.source == export.source)
        && (native.status.is_empty() || native.status == export.status)
        && matching_time(native, export)
}

fn matching_time(native: &Step, export: &Step) -> bool {
    let (Some(native), Some(timestamp)) = (native.time(), export.time()) else {
        return false;
    };
    if native.as_second() != timestamp.as_second() {
        return false;
    }
    let digits = export
        .created_at
        .as_deref()
        .and_then(|time| time.split_once('.'))
        .map_or(0, |(_, fraction)| {
            fraction
                .bytes()
                .take_while(u8::is_ascii_digit)
                .take(9)
                .count()
        });
    let precision = 10i32.pow(9 - u32::try_from(digits).unwrap_or_default());
    native.subsec_nanosecond() / precision == timestamp.subsec_nanosecond() / precision
}

#[derive(Default)]
struct ExportSelection {
    step: Option<Step>,
    ambiguous: bool,
    corroborated: bool,
}

fn select_export(
    logs: &mut Logs,
    native: &Step,
    matches: impl Fn(&Step) -> bool,
) -> Result<ExportSelection> {
    let mut selection = ExportSelection::default();
    let mut origin = LogKind::Full;
    logs.visit_candidates(native.index, &mut |candidate, kind| {
        if !candidate.truncated()
            && native_identity_matches(native, &candidate)
            && matches(&candidate)
        {
            if let Some(previous) = selection.step.as_ref() {
                selection.ambiguous |= !previous.same_version(&candidate);
            } else {
                selection.step = Some(candidate);
                origin = kind;
            }
        }
        Ok(())
    })?;
    if let Some(selected) = selection.step.as_ref().filter(|_| !selection.ambiguous) {
        selection.corroborated = native.time() == selected.time();
        if !selection.corroborated {
            logs.visit_candidates(native.index, &mut |candidate, kind| {
                if kind != origin
                    && native_identity_matches(native, &candidate)
                    && selected.same_version(&candidate)
                {
                    selection.corroborated = true;
                }
                Ok(())
            })?;
        }
    }
    Ok(selection)
}

fn enrich(export: Step, native: &Step) -> Step {
    Step {
        created_at: native.created_at.clone().or(export.created_at),
        tool_name: native.tool_name.clone(),
        mixed_tool: native.mixed_tool,
        error: native.error.clone().or(export.error),
        ..export
    }
}

fn format_values<T: fmt::Display>(values: &BTreeSet<T>, separator: &str) -> String {
    if values.is_empty() {
        return "none".into();
    }
    let mut parts = values
        .iter()
        .take(MAX_REPORTED_VALUES)
        .map(T::to_string)
        .collect::<Vec<_>>();
    if let Some(extra) = values.len().checked_sub(MAX_REPORTED_VALUES)
        && extra > 0
    {
        parts.push(format!("+{extra} more"));
    }
    parts.join(separator)
}

#[derive(Default)]
pub(super) struct MalformedBreakdown {
    invalid_row: u64,
    invalid_protobuf: u64,
    payload_header_mismatch: u64,
    missing_user_prompt: u64,
    promptless_steps: BTreeSet<PromptlessStep>,
}

impl MalformedBreakdown {
    fn record(&mut self, reason: MalformedReason) {
        match reason {
            MalformedReason::InvalidRow => self.invalid_row += 1,
            MalformedReason::InvalidProtobuf => self.invalid_protobuf += 1,
            MalformedReason::PayloadHeaderMismatch => self.payload_header_mismatch += 1,
            MalformedReason::MissingUserPrompt(step) => {
                self.missing_user_prompt += 1;
                self.promptless_steps.insert(step);
            }
        }
    }

    pub(super) const fn total(&self) -> u64 {
        self.invalid_row
            + self.invalid_protobuf
            + self.payload_header_mismatch
            + self.missing_user_prompt
    }

    pub(super) fn summary(&self) -> String {
        let missing_user_prompt = format!(
            "missing user prompt ({})",
            format_values(&self.promptless_steps, "; ")
        );
        [
            (self.invalid_row, "invalid row"),
            (self.invalid_protobuf, "invalid protobuf"),
            (self.payload_header_mismatch, "payload header mismatch"),
            (self.missing_user_prompt, missing_user_prompt.as_str()),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect::<Vec<_>>()
        .join(", ")
    }
}

#[derive(Default)]
pub(super) struct UnverifiedBreakdown {
    unknown_step_format: u64,
    unknown_step_formats: BTreeSet<u64>,
    unknown_step_type: u64,
    unknown_step_types: BTreeSet<u64>,
    missing_payload: u64,
    invalid_timestamp: u64,
    empty_running_step_body: u64,
    missing_step_body: u64,
    bodiless_steps: BTreeSet<BodilessStep>,
    unnamed_tool_call: u64,
    empty_running_step_has_export_content: u64,
    ambiguous_export: u64,
    uncorroborated_export: u64,
    unknown_step_status: u64,
    unknown_step_statuses: BTreeSet<u64>,
    cleared_content: u64,
    no_matching_export: u64,
}

impl UnverifiedBreakdown {
    fn record(&mut self, reason: UnverifiedReason) {
        match reason {
            UnverifiedReason::UnknownStepFormat(format) => {
                self.unknown_step_format += 1;
                self.unknown_step_formats.insert(format);
            }
            UnverifiedReason::UnknownStepType(kind) => {
                self.unknown_step_type += 1;
                self.unknown_step_types.insert(kind);
            }
            UnverifiedReason::MissingPayload => self.missing_payload += 1,
            UnverifiedReason::InvalidTimestamp => self.invalid_timestamp += 1,
            UnverifiedReason::EmptyRunningStepBody => self.empty_running_step_body += 1,
            UnverifiedReason::MissingStepBody(step) => {
                self.missing_step_body += 1;
                self.bodiless_steps.insert(step);
            }
            UnverifiedReason::UnnamedToolCall => self.unnamed_tool_call += 1,
            UnverifiedReason::EmptyRunningStepHasExportContent => {
                self.empty_running_step_has_export_content += 1;
            }
            UnverifiedReason::AmbiguousExport => self.ambiguous_export += 1,
            UnverifiedReason::UncorroboratedExport => self.uncorroborated_export += 1,
            UnverifiedReason::UnknownStepStatus(status) => {
                self.unknown_step_status += 1;
                self.unknown_step_statuses.insert(status);
            }
            UnverifiedReason::ClearedContent => self.cleared_content += 1,
            UnverifiedReason::NoMatchingExport => self.no_matching_export += 1,
        }
    }

    pub(super) const fn total(&self) -> u64 {
        self.unknown_step_format
            + self.unknown_step_type
            + self.missing_payload
            + self.invalid_timestamp
            + self.empty_running_step_body
            + self.missing_step_body
            + self.unnamed_tool_call
            + self.empty_running_step_has_export_content
            + self.ambiguous_export
            + self.uncorroborated_export
            + self.unknown_step_status
            + self.cleared_content
            + self.no_matching_export
    }

    pub(super) fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.unknown_step_format > 0 {
            parts.push(format!(
                "{} unknown step format ({})",
                self.unknown_step_format,
                format_values(&self.unknown_step_formats, ", ")
            ));
        }
        if self.unknown_step_type > 0 {
            parts.push(format!(
                "{} unknown step type ({})",
                self.unknown_step_type,
                format_values(&self.unknown_step_types, ", ")
            ));
        }
        let missing_step_body = format!(
            "missing step body ({})",
            format_values(&self.bodiless_steps, "; ")
        );
        let unknown_step_status = format!(
            "unknown step status ({})",
            format_values(&self.unknown_step_statuses, ", ")
        );
        parts.extend(
            [
                (self.missing_payload, "missing payload"),
                (self.invalid_timestamp, "invalid timestamp"),
                (self.empty_running_step_body, "empty running step body"),
                (self.missing_step_body, missing_step_body.as_str()),
                (self.unnamed_tool_call, "unnamed tool call"),
                (
                    self.empty_running_step_has_export_content,
                    "empty running step has export content",
                ),
                (self.ambiguous_export, "ambiguous export"),
                (self.uncorroborated_export, "uncorroborated export"),
                (self.unknown_step_status, unknown_step_status.as_str()),
                (self.cleared_content, "content cleared by Antigravity"),
                (self.no_matching_export, "no matching export"),
            ]
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, label)| format!("{count} {label}")),
        );
        parts.join(", ")
    }
}

#[derive(Default)]
pub(super) struct NativeRead {
    pub(super) unverified: UnverifiedBreakdown,
    pub(super) malformed: MalformedBreakdown,
    pub(super) malformed_tool_metadata: u64,
    pub(super) count: u64,
    pub(super) gaps: bool,
}

pub(super) fn check(connection: &Connection) -> Result<()> {
    sqlite::require(
        &sqlite::columns(connection, "steps")?,
        &["idx", "step_type", "status", "step_payload"],
        "Antigravity steps",
    )
}

pub(super) fn read(
    connection: &Connection,
    logs: &mut Logs,
    visit: &mut dyn FnMut(Step) -> Result<()>,
) -> Result<NativeRead> {
    let columns = sqlite::columns(connection, "steps")?;
    let sql = format!(
        "SELECT idx, step_type, status, {}, {}, step_payload, {} FROM steps ORDER BY idx",
        sqlite::optional(&columns, "metadata"),
        sqlite::optional(&columns, "error_details"),
        sqlite::optional(&columns, "step_format")
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut result = NativeRead::default();
    while let Some(row) = rows.next()? {
        let expected = result.count;
        result.count += 1;
        let Ok(row) = NativeRow::read(row) else {
            result.malformed.record(MalformedReason::InvalidRow);
            continue;
        };
        result.gaps |= row.index != expected;
        match Decoded::decode(&row) {
            Ok(decoded) => {
                result.malformed_tool_metadata += u64::from(decoded.malformed_tool_metadata);
                let (step, unverified) = decoded.reconcile(row.status, logs)?;
                if let Some(reason) = unverified {
                    result.unverified.record(reason);
                }
                visit(step)?;
            }
            Err(DecodeError::Malformed(reason)) => result.malformed.record(reason),
            Err(DecodeError::Unsupported(reason)) => {
                result.unverified.record(reason);
                if let Ok((stub, malformed_tool_metadata)) = row.stub() {
                    result.malformed_tool_metadata += u64::from(malformed_tool_metadata);
                    let selection =
                        select_export(logs, &stub, |candidate| stub.time() == candidate.time())?;
                    if let Some(step) = selection.step.filter(|_| !selection.ambiguous) {
                        visit(enrich(step, &stub))?;
                    }
                }
            }
        }
    }
    Ok(result)
}

pub(super) fn trajectory<T>(
    connection: &Connection,
    fields: &[u32],
    decode: impl FnOnce(&Message<'_>) -> Result<T>,
) -> Result<Option<T>> {
    if !sqlite::table_exists(connection, "trajectory_metadata_blob")? {
        return Ok(None);
    }
    let mut statement = connection.prepare(
        "SELECT CASE WHEN length(data) <= ?1 THEN data END FROM trajectory_metadata_blob WHERE id='main'",
    )?;
    let mut rows = statement.query([MAX_METADATA_BYTES])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let data = blob(row, 0)?.ok_or(Malformed)?;
    decode(&Message::selected(data, fields)?).map(Some)
}

pub(super) fn workspace(metadata: &Message<'_>) -> Result<Option<PathBuf>> {
    for workspace in metadata.messages(1)? {
        if let Some(uri) = workspace.text(1)?
            && let Some(path) = workspace_path(uri)
        {
            return Ok(Some(path));
        }
    }
    Ok(metadata.text(7)?.and_then(workspace_path))
}
