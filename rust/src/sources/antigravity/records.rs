use super::steps::{
    CANCELED, CHECKPOINT, ERROR, ERROR_MESSAGE, MODEL, PLANNER_RESPONSE, SYSTEM, Step, USER_INPUT,
    UserMatch,
};
use crate::{
    Agent, Entry, EntryOrigin, Kind, Result, Searchable, Session, SessionKey, origin,
    sources::{
        jsonl::{CONTINUATION, assign_source_ids},
        value::{string, timestamp, tool_text},
    },
};
use serde_json::Value;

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

fn tag_end(body: &str, open: &str, close: &str, request: Option<&str>) -> Option<usize> {
    if let Some(request) = request
        && let Some(tail) = body.trim_start().strip_prefix(request.trim())
    {
        let tail = tail.trim_start();
        if tail.starts_with(close) {
            return Some(body.len() - tail.len());
        }
    }
    let mut cursor = 0;
    let mut pending = 1;
    let mut end = None;
    while let Some(boundary) = body[cursor..].find(close) {
        let position = cursor + boundary;
        pending += body[cursor..position].matches(open).count();
        pending -= 1;
        end.get_or_insert(position);
        if pending == 0 {
            return Some(position);
        }
        cursor = position + close.len();
    }
    end
}

pub(super) fn find_next_tag(
    text: &str,
    request: Option<&str>,
) -> Option<(usize, usize, usize, usize, Option<&'static str>)> {
    USER_TAGS
        .iter()
        .filter_map(|(open, close, subtype)| {
            let start = text.find(open)?;
            let inner_start = start + open.len();
            let request = request.filter(|_| subtype.is_none());
            let inner_end = inner_start + tag_end(&text[inner_start..], open, close, request)?;
            Some((
                start,
                inner_start,
                inner_end,
                inner_end + close.len(),
                *subtype,
            ))
        })
        .min_by_key(|(start, _, _, _, _)| *start)
}

fn user_input_entries(record: &Value, native: Option<&UserMatch>) -> Vec<Entry> {
    let Some(content) = string(record, "content") else {
        return Vec::new();
    };
    let source = record["source"].as_str().unwrap_or("");
    if source == SYSTEM || source == "SYSTEM_SDK" {
        if content.trim().is_empty() {
            return Vec::new();
        }
        let mut item = entry("system", Kind::Meta, EntryOrigin::System, content, record);
        item.subtype = Some("user_input".into());
        item.automated = true;
        return vec![item];
    }
    let mut entries = Vec::new();
    let request = match native {
        Some(UserMatch::Bare) => {
            push_user_segments(&mut entries, &content, record);
            return entries;
        }
        Some(UserMatch::Wrapped(request)) => Some(request.as_str()),
        None => None,
    };
    let mut rest = content.as_str();
    let mut matched_any = false;
    while let Some((start, inner_start, inner_end, after, subtype)) = find_next_tag(rest, request) {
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

fn assistant_entries(record: &Value, indexing: bool) -> Vec<Entry> {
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
    if record["type"] == PLANNER_RESPONSE
        && let Some(content) = string(record, "content").filter(|s| !s.trim().is_empty())
    {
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
            item.subtype = indexing.then(|| "tool_call".into());
            entries.push(item);
        }
    }
    entries
}

fn failure_text(record: &Value) -> Option<&str> {
    let content = record["content"].as_str().unwrap_or_default();
    if let Some(error) = record["error"].as_str()
        && !error.is_empty()
        && !content.contains(error)
    {
        return Some(error);
    }
    let status = record["status"].as_str()?;
    (content.is_empty() && matches!(status, ERROR | CANCELED)).then_some(status)
}

fn normalize(record: &Value, step: Option<&Step>, indexing: bool) -> Vec<Entry> {
    let kind = record["type"].as_str().unwrap_or("");
    let indexed = step.filter(|_| indexing);
    let separate = matches!(kind, USER_INPUT | PLANNER_RESPONSE)
        || indexed.is_some_and(|step| !step.tool() && kind != ERROR_MESSAGE);
    let failure = failure_text(record);
    let mut items = match kind {
        USER_INPUT => {
            user_input_entries(record, step.and_then(|step| step.native_request.as_ref()))
        }
        PLANNER_RESPONSE => assistant_entries(record, indexing),
        _ => {
            let mut text = string(record, "content");
            if step.is_none() {
                text = text.or_else(|| string(record, "error"));
            } else if !separate && let Some(failure) = failure {
                let text = text.get_or_insert_default();
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(failure);
            }
            let text = text.filter(|s| !s.trim().is_empty());
            let mut items = Vec::new();
            if indexed.map_or_else(|| record["source"] == MODEL, Step::tool) {
                if let Some(text) = text {
                    let mut item = entry("tool", Kind::Tool, EntryOrigin::ToolResult, text, record);
                    item.searchable = Searchable::ToolResult;
                    if let Some(step) = indexed {
                        item.subtype = Some("tool_result".into());
                        item.tool_name = step.result_name();
                        if step.mixed_tool {
                            item.searchable = Searchable::Text;
                        }
                    } else {
                        item.subtype = (!kind.is_empty()).then(|| kind.to_ascii_lowercase());
                    }
                    items.push(item);
                }
            } else {
                if let Some(text) = text {
                    let mut item = entry("system", Kind::Meta, EntryOrigin::System, text, record);
                    item.subtype = match (indexed.is_some(), kind) {
                        (true, CHECKPOINT) => {
                            item.role = "meta".into();
                            Some("compaction".into())
                        }
                        (true, ERROR_MESSAGE) => Some("error".into()),
                        _ => (!kind.is_empty()).then(|| kind.to_ascii_lowercase()),
                    };
                    item.automated = true;
                    items.push(item);
                }
                if indexed.is_some() {
                    items.extend(assistant_entries(record, true));
                }
            }
            items
        }
    };
    if separate && let Some(failure) = failure {
        let mut item = entry(
            "system",
            Kind::Meta,
            EntryOrigin::System,
            failure.into(),
            record,
        );
        item.automated = true;
        item.subtype = Some("error".into());
        items.push(item);
    }
    items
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

pub(super) struct Emitter {
    pub(super) origin: Option<EntryOrigin>,
    pub(super) derive_title: bool,
    pub(super) index: u64,
}

impl Emitter {
    pub(super) fn step(
        &mut self,
        session: &mut Session,
        mut step: Step,
        indexing: bool,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<()> {
        let record = step.take_record();
        let items = normalize(&record, Some(&step), indexing);
        self.emit(session, 0, &record, items, emit)
    }

    pub(super) fn record(
        &mut self,
        session: &mut Session,
        line: u64,
        record: &Value,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<()> {
        self.emit(session, line, record, normalize(record, None, false), emit)
    }

    fn emit(
        &mut self,
        session: &mut Session,
        line: u64,
        record: &Value,
        mut items: Vec<Entry>,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<()> {
        update_timestamps(session, record);
        assign_source_ids(&record_id(record, line), &mut items);
        for mut item in items {
            if self.derive_title {
                super::super::derive_title(session, &item);
            }
            item.session = session.key.clone();
            item.index = self.index;
            origin::apply_session_automated(&mut item, self.origin);
            self.index += 1;
            emit(item)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn user_input_handles_any_tag_order_and_preserves_trailing_text() {
        let rec = json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "created_at": "2026-08-10T10:00:00Z",
            "content": "<USER_SETTINGS_CHANGE>\nModel\n</USER_SETTINGS_CHANGE>\n<USER_REQUEST>\nHello\n</USER_REQUEST>\nExtra note"
        });
        let entries = user_input_entries(&rec, None);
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
        let sys_entries = user_input_entries(&sys_rec, None);
        assert_eq!(sys_entries.len(), 1);
        assert_eq!(sys_entries[0].origin, EntryOrigin::System);
        assert!(sys_entries[0].automated);
    }
}
