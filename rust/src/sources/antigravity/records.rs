use super::steps::{MODEL, PLANNER_RESPONSE, SYSTEM, USER_INPUT};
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

pub(super) fn find_next_tag(
    text: &str,
) -> Option<(usize, usize, usize, usize, Option<&'static str>)> {
    USER_TAGS
        .iter()
        .filter_map(|(open, close, subtype)| {
            let start = text.find(open)?;
            let inner_start = start + open.len();
            let rel_end = text[inner_start..].find(close)?;
            Some((
                start,
                inner_start,
                inner_start + rel_end,
                inner_start + rel_end + close.len(),
                *subtype,
            ))
        })
        .min_by_key(|(start, _, _, _, _)| *start)
}

fn user_input_entries(record: &Value) -> Vec<Entry> {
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
    let mut rest = content.as_str();
    let mut matched_any = false;
    while let Some((start, inner_start, inner_end, after, subtype)) = find_next_tag(rest) {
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

fn planner_response_entries(record: &Value) -> Vec<Entry> {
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
    if let Some(content) = string(record, "content").filter(|s| !s.trim().is_empty()) {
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
            entries.push(item);
        }
    }
    entries
}

fn normalize(record: &Value) -> Vec<Entry> {
    let kind = record["type"].as_str().unwrap_or("");
    let source = record["source"].as_str().unwrap_or("");
    match kind {
        USER_INPUT => user_input_entries(record),
        PLANNER_RESPONSE => planner_response_entries(record),
        _ => {
            let text = string(record, "content")
                .or_else(|| string(record, "error"))
                .filter(|s| !s.trim().is_empty());
            let Some(text) = text else {
                return Vec::new();
            };
            let subtype = (!kind.is_empty()).then(|| kind.to_ascii_lowercase());
            if source == MODEL {
                let mut item = entry("tool", Kind::Tool, EntryOrigin::ToolResult, text, record);
                item.subtype = subtype;
                item.searchable = Searchable::ToolResult;
                vec![item]
            } else {
                let mut item = entry("system", Kind::Meta, EntryOrigin::System, text, record);
                item.subtype = subtype;
                item.automated = true;
                vec![item]
            }
        }
    }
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
    pub(super) fn record(
        &mut self,
        session: &mut Session,
        line: u64,
        record: &Value,
        emit: &mut dyn FnMut(Entry) -> Result<()>,
    ) -> Result<()> {
        update_timestamps(session, record);
        let mut items = normalize(record);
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
        let entries = user_input_entries(&rec);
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
        let sys_entries = user_input_entries(&sys_rec);
        assert_eq!(sys_entries.len(), 1);
        assert_eq!(sys_entries[0].origin, EntryOrigin::System);
        assert!(sys_entries[0].automated);
    }
}
