use crate::{Entry, EntryOrigin, Kind};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) kind: Kind,
    pub(crate) origin: EntryOrigin,
    pub(crate) subtype: Option<String>,
    pub(crate) automated: bool,
    pub(crate) text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tag {
    Reminder,
    Output,
    CommandName,
    CommandMessage,
    CommandArgs,
}

const TAGS: [(&str, Tag); 8] = [
    ("system-reminder", Tag::Reminder),
    ("local-command-stdout", Tag::Output),
    ("local-command-stderr", Tag::Output),
    ("bash-stdout", Tag::Output),
    ("bash-stderr", Tag::Output),
    ("command-name", Tag::CommandName),
    ("command-message", Tag::CommandMessage),
    ("command-args", Tag::CommandArgs),
];

#[derive(Debug, Clone, Copy)]
struct Block<'a> {
    tag: Tag,
    start: usize,
    end: usize,
    inner: &'a str,
}

type Item = (usize, usize, Option<Segment>);

pub(crate) fn split_user_text(text: &str) -> Vec<Segment> {
    let items = items(text, blocks(text));
    if items.is_empty() {
        return vec![human(text)];
    }
    let mut segments = Vec::new();
    let mut cursor = 0;
    for (start, end, segment) in items {
        push_human(&mut segments, &text[cursor..start]);
        segments.extend(segment);
        cursor = end;
    }
    push_human(&mut segments, &text[cursor..]);
    segments
}

pub(crate) fn classify_claude_user_record(
    record: &Value,
) -> Option<(EntryOrigin, Option<&'static str>, bool)> {
    let flag = |name: &str| record[name].as_bool().unwrap_or(false);
    if flag("isMeta") || flag("isCompactSummary") {
        return Some((EntryOrigin::System, None, true));
    }
    match record["origin"]["kind"]
        .as_str()
        .filter(|kind| !kind.is_empty())
    {
        Some("peer" | "channel" | "plugin") => return Some((EntryOrigin::Peer, None, true)),
        Some("task-notification") => {
            return Some((EntryOrigin::System, Some("task_notification"), true));
        }
        Some(kind) if kind != "human" => return Some((EntryOrigin::System, None, true)),
        _ => {}
    }
    flag("isSidechain").then_some((EntryOrigin::Subagent, None, true))
}

pub(crate) fn apply_session_automated(entry: &mut Entry, session_origin: Option<EntryOrigin>) {
    if let Some(origin) = session_origin {
        entry.automated = true;
        let slash = entry.origin == EntryOrigin::Command
            && entry.subtype.as_deref() == Some("slash_command");
        if entry.origin == EntryOrigin::Human || slash {
            entry.origin = origin;
        }
    }
    entry.automated |= matches!(
        entry.origin,
        EntryOrigin::System | EntryOrigin::Peer | EntryOrigin::Subagent
    ) || entry.subtype.as_deref() == Some("command_output");
}

fn human(text: &str) -> Segment {
    Segment {
        kind: Kind::Message,
        origin: EntryOrigin::Human,
        subtype: None,
        automated: false,
        text: text.to_owned(),
    }
}

fn push_human(segments: &mut Vec<Segment>, text: &str) {
    let text = text.trim();
    if !text.is_empty() {
        segments.push(human(text));
    }
}

fn meta(origin: EntryOrigin, subtype: &str, inner: &str) -> Option<Segment> {
    let text = inner.trim();
    (!text.is_empty()).then(|| Segment {
        kind: Kind::Meta,
        origin,
        subtype: Some(subtype.into()),
        automated: true,
        text: text.into(),
    })
}

fn items(text: &str, blocks: Vec<Block<'_>>) -> Vec<Item> {
    let mut items = Vec::new();
    let mut group: Vec<Block<'_>> = Vec::new();
    for block in blocks {
        let command = matches!(
            block.tag,
            Tag::CommandName | Tag::CommandMessage | Tag::CommandArgs
        );
        let joins = group.last().is_some_and(|last| {
            text[last.end..block.start].trim().is_empty()
                && group.iter().all(|member| member.tag != block.tag)
        });
        if command && joins {
            group.push(block);
            continue;
        }
        flush(&mut items, &mut group);
        match block.tag {
            Tag::Reminder => items.push((
                block.start,
                block.end,
                meta(EntryOrigin::System, "system_reminder", block.inner),
            )),
            Tag::Output => items.push((
                block.start,
                block.end,
                meta(EntryOrigin::Command, "command_output", block.inner),
            )),
            Tag::CommandName | Tag::CommandMessage | Tag::CommandArgs => group.push(block),
        }
    }
    flush(&mut items, &mut group);
    items
}

fn flush(items: &mut Vec<Item>, group: &mut Vec<Block<'_>>) {
    let (Some(first), Some(last)) = (group.first(), group.last()) else {
        return;
    };
    if group.iter().any(|block| block.tag == Tag::CommandName) {
        let part = |tag: Tag| {
            group
                .iter()
                .find(|block| block.tag == tag)
                .map(|block| block.inner.trim())
                .filter(|part| !part.is_empty())
        };
        let name = part(Tag::CommandName).or_else(|| part(Tag::CommandMessage));
        let text = name
            .into_iter()
            .chain(part(Tag::CommandArgs))
            .collect::<Vec<_>>()
            .join(" ");
        let segment = (!text.is_empty()).then(|| Segment {
            kind: Kind::Message,
            origin: EntryOrigin::Command,
            subtype: Some("slash_command".into()),
            automated: false,
            text,
        });
        items.push((first.start, last.end, segment));
    }
    group.clear();
}

// Wrappers count only at a block boundary outside fenced code, so prose quoting a tag stays literal.
fn blocks(text: &str) -> Vec<Block<'_>> {
    let mut found = Vec::new();
    let mut fence = None;
    let mut line = 0;
    let pairs = pairs(text);
    while line < text.len() {
        let mut at = skip_blanks(text, line);
        let mut chained = false;
        if fence.is_none() {
            while let Some(block) = block_at(text, at, &pairs) {
                at = skip_blanks(text, block.end);
                found.push(block);
                chained = true;
            }
        }
        let line_end = text[at..]
            .find('\n')
            .map_or(text.len(), |offset| at + offset);
        if !chained {
            fence = next_fence(fence, &text[line..line_end]);
        }
        line = line_end + 1;
    }
    found
}

fn skip_blanks(text: &str, from: usize) -> usize {
    from + text[from..]
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()
}

fn next_fence(fence: Option<(u8, usize)>, line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let marker = trimmed
        .bytes()
        .next()
        .filter(|byte| matches!(byte, b'`' | b'~'));
    let run = marker.map_or(0, |marker| {
        trimmed.bytes().take_while(|&byte| byte == marker).count()
    });
    match (fence, marker) {
        (None, Some(marker)) if run >= 3 => Some((marker, run)),
        (Some((open, length)), Some(marker))
            if marker == open && run >= length && trimmed[run..].trim().is_empty() =>
        {
            None
        }
        (state, _) => state,
    }
}

fn block_at<'a>(text: &'a str, start: usize, pairs: &Pairs) -> Option<Block<'a>> {
    let rest = &text[start..];
    TAGS.iter().enumerate().find_map(|(index, &(name, tag))| {
        let after = rest
            .strip_prefix('<')?
            .strip_prefix(name)?
            .strip_prefix('>')?;
        let body = text.len() - after.len();
        let inner_end = *pairs[index].get(&body)?;
        let end = inner_end + name.len() + 3;
        if !closes_cleanly(text, body, inner_end) {
            return None;
        }
        Some(Block {
            tag,
            start,
            end,
            inner: &text[body..inner_end],
        })
    })
}

type Pairs = Vec<HashMap<usize, usize>>;

fn pairs(text: &str) -> Pairs {
    if !text.contains('<') {
        return TAGS.iter().map(|_| HashMap::new()).collect();
    }
    TAGS.iter()
        .map(|&(name, _)| {
            let open = format!("<{name}>");
            let close = format!("</{name}>");
            let mut events: Vec<(usize, bool)> = text
                .match_indices(&open)
                .map(|(at, _)| (at, true))
                .chain(text.match_indices(&close).map(|(at, _)| (at, false)))
                .collect();
            events.sort_unstable();
            let mut stack = Vec::new();
            let mut matched = HashMap::new();
            for (at, is_open) in events {
                if is_open {
                    stack.push(at + open.len());
                } else if let Some(body) = stack.pop() {
                    matched.insert(body, at);
                }
            }
            matched
        })
        .collect()
}

fn closes_cleanly(text: &str, body: usize, inner_end: usize) -> bool {
    let inner = &text[body..inner_end];
    !((inner.contains("```") || inner.contains("~~~"))
        && inner.split('\n').fold(None, next_fence).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Agent, Searchable, SessionKey};
    use serde_json::json;

    fn segment(
        kind: Kind,
        origin: EntryOrigin,
        subtype: Option<&str>,
        automated: bool,
        text: &str,
    ) -> Segment {
        Segment {
            kind,
            origin,
            subtype: subtype.map(Into::into),
            automated,
            text: text.into(),
        }
    }

    fn reminder(text: &str) -> Segment {
        segment(
            Kind::Meta,
            EntryOrigin::System,
            Some("system_reminder"),
            true,
            text,
        )
    }

    fn slash(text: &str) -> Segment {
        segment(
            Kind::Message,
            EntryOrigin::Command,
            Some("slash_command"),
            false,
            text,
        )
    }

    fn output(text: &str) -> Segment {
        segment(
            Kind::Meta,
            EntryOrigin::Command,
            Some("command_output"),
            true,
            text,
        )
    }

    fn literal(text: &str) {
        assert_eq!(split_user_text(text), vec![human(text)], "{text:?}");
    }

    #[test]
    fn plain_text_is_one_untouched_human_segment() {
        literal("  Please fix the bug\n\n  with trailing space  \n");
        literal("");
    }

    #[test]
    fn inline_prose_about_a_wrapper_stays_literal() {
        literal("why does Claude add <system-reminder>foo</system-reminder>?");
        literal("see - <bash-stdout>x</bash-stdout> here");
    }

    #[test]
    fn fenced_code_about_a_wrapper_stays_literal() {
        literal("Look:\n```\n<system-reminder>foo</system-reminder>\n```\nok?");
        literal("Look:\n~~~xml\n<command-name>/commit</command-name>\n~~~\n");
        literal("````\n```\n<system-reminder>foo</system-reminder>\n````");
        literal("```\n<system-reminder>never closed fence</system-reminder>\n");
    }

    #[test]
    fn wrapper_after_a_closed_fence_splits() {
        assert_eq!(
            split_user_text("```\ncode\n```\n<system-reminder>ctx</system-reminder>"),
            vec![human("```\ncode\n```"), reminder("ctx")]
        );
    }

    #[test]
    fn block_boundary_reminder_splits_from_human_text() {
        assert_eq!(
            split_user_text("<system-reminder>ctx</system-reminder>\nPlease fix bug"),
            vec![reminder("ctx"), human("Please fix bug")]
        );
        assert_eq!(
            split_user_text("Fix it\n\t <system-reminder>\n ctx \n</system-reminder>\nthanks"),
            vec![human("Fix it"), reminder("ctx"), human("thanks")]
        );
    }

    #[test]
    fn nested_reminders_stay_inside_the_outer_one() {
        assert_eq!(
            split_user_text(
                "<system-reminder>outer <system-reminder>inner</system-reminder> end</system-reminder>\nHi"
            ),
            vec![
                reminder("outer <system-reminder>inner</system-reminder> end"),
                human("Hi")
            ]
        );
    }

    #[test]
    fn unclosed_wrappers_keep_their_text() {
        literal("<system-reminder>hello");
        literal("<system-reminder>a <system-reminder>b</system-reminder>");
        assert_eq!(
            split_user_text("<system-reminder>hello\n<system-reminder>ctx</system-reminder>"),
            vec![human("<system-reminder>hello"), reminder("ctx")]
        );
    }

    #[test]
    fn empty_wrappers_are_skipped() {
        assert_eq!(
            split_user_text("<system-reminder> \n</system-reminder>\nHi"),
            vec![human("Hi")]
        );
        assert_eq!(split_user_text("<bash-stdout></bash-stdout>"), Vec::new());
    }

    #[test]
    fn command_wrappers_in_any_order_are_one_slash_command() {
        for text in [
            "<command-message>commit</command-message><command-name>/commit</command-name><command-args>--amend</command-args>",
            "<command-name>/commit</command-name><command-args>--amend</command-args>",
            "<command-args> --amend </command-args>\n<command-message>commit</command-message>\n<command-name>/commit</command-name>",
        ] {
            assert_eq!(
                split_user_text(text),
                vec![slash("/commit --amend")],
                "{text:?}"
            );
        }
        assert_eq!(
            split_user_text(
                "<command-message>clear</command-message>\n<command-name>/clear</command-name>\n<command-args></command-args>"
            ),
            vec![slash("/clear")]
        );
    }

    #[test]
    fn repeated_command_names_start_a_new_command() {
        assert_eq!(
            split_user_text("<command-name>/a</command-name>\n<command-name>/b</command-name>"),
            vec![slash("/a"), slash("/b")]
        );
    }

    #[test]
    fn command_wrappers_without_a_name_stay_literal() {
        literal("<command-message>commit</command-message>\n<command-args>x</command-args>");
        assert_eq!(
            split_user_text(
                "<command-args>x</command-args>\n<system-reminder>ctx</system-reminder>"
            ),
            vec![human("<command-args>x</command-args>"), reminder("ctx")]
        );
    }

    #[test]
    fn command_output_wrappers_are_automated_meta() {
        for tag in [
            "local-command-stdout",
            "local-command-stderr",
            "bash-stdout",
            "bash-stderr",
        ] {
            assert_eq!(
                split_user_text(&format!("<{tag}>\nout\n</{tag}>")),
                vec![output("out")],
                "{tag}"
            );
        }
        assert_eq!(
            split_user_text(
                "<command-name>/cost</command-name>\n<local-command-stdout>$1</local-command-stdout>"
            ),
            vec![slash("/cost"), output("$1")]
        );
    }

    #[test]
    fn text_after_a_closing_tag_on_the_same_line_is_human() {
        assert_eq!(
            split_user_text(
                "<system-reminder>ctx</system-reminder> Hi <bash-stdout>x</bash-stdout>"
            ),
            vec![reminder("ctx"), human("Hi <bash-stdout>x</bash-stdout>")]
        );
        assert_eq!(
            split_user_text(
                "<system-reminder>a</system-reminder> <system-reminder>b</system-reminder>"
            ),
            vec![reminder("a"), reminder("b")]
        );
    }

    #[test]
    fn claude_records_classify_by_precedence() {
        let cases = [
            (json!({}), None),
            (json!({"origin": {"kind": "human"}}), None),
            (json!({"origin": {"kind": ""}}), None),
            (
                json!({"origin": {"kind": "peer"}}),
                Some((EntryOrigin::Peer, None, true)),
            ),
            (
                json!({"origin": {"kind": "channel"}}),
                Some((EntryOrigin::Peer, None, true)),
            ),
            (
                json!({"origin": {"kind": "plugin"}}),
                Some((EntryOrigin::Peer, None, true)),
            ),
            (
                json!({"origin": {"kind": "task-notification"}}),
                Some((EntryOrigin::System, Some("task_notification"), true)),
            ),
            (
                json!({"origin": {"kind": "cron"}}),
                Some((EntryOrigin::System, None, true)),
            ),
            (
                json!({"isMeta": true, "origin": {"kind": "peer"}, "isSidechain": true}),
                Some((EntryOrigin::System, None, true)),
            ),
            (
                json!({"isCompactSummary": true, "isSidechain": true}),
                Some((EntryOrigin::System, None, true)),
            ),
            (
                json!({"isSidechain": true}),
                Some((EntryOrigin::Subagent, None, true)),
            ),
            (
                json!({"isSidechain": true, "origin": {"kind": "human"}}),
                Some((EntryOrigin::Subagent, None, true)),
            ),
            (
                json!({"isSidechain": true, "origin": {"kind": "channel"}}),
                Some((EntryOrigin::Peer, None, true)),
            ),
            (json!({"isMeta": false, "isSidechain": false}), None),
        ];
        for (record, expected) in cases {
            assert_eq!(classify_claude_user_record(&record), expected, "{record}");
        }
    }

    fn entry(origin: EntryOrigin, subtype: Option<&str>) -> Entry {
        Entry {
            session: SessionKey {
                agent: Agent::Claude,
                id: "s".into(),
            },
            index: 0,
            source_id: "s".into(),
            timestamp: None,
            timestamp_raw: None,
            role: "user".into(),
            kind: Kind::Message,
            origin,
            subtype: subtype.map(Into::into),
            tool_name: None,
            automated: false,
            text: "t".into(),
            searchable: Searchable::Text,
        }
    }

    #[test]
    fn automated_sessions_upgrade_human_and_slash_entries() {
        for session in [EntryOrigin::Subagent, EntryOrigin::System] {
            for (origin, subtype, upgraded) in [
                (EntryOrigin::Human, None, true),
                (EntryOrigin::Command, Some("slash_command"), true),
                (EntryOrigin::Command, Some("command_output"), false),
                (EntryOrigin::Assistant, None, false),
                (EntryOrigin::ToolCall, None, false),
                (EntryOrigin::ToolResult, None, false),
                (EntryOrigin::System, Some("system_reminder"), false),
                (EntryOrigin::Peer, None, false),
            ] {
                let mut item = entry(origin, subtype);
                apply_session_automated(&mut item, Some(session));
                assert!(item.automated);
                assert_eq!(item.origin, if upgraded { session } else { origin });
                assert_eq!(item.subtype.as_deref(), subtype);
            }
        }
    }

    #[test]
    fn interactive_sessions_mark_only_injected_entries_automated() {
        for (origin, subtype, automated) in [
            (EntryOrigin::Human, None, false),
            (EntryOrigin::Assistant, None, false),
            (EntryOrigin::ToolCall, None, false),
            (EntryOrigin::ToolResult, None, false),
            (EntryOrigin::Command, Some("slash_command"), false),
            (EntryOrigin::Unknown, None, false),
            (EntryOrigin::Command, Some("command_output"), true),
            (EntryOrigin::System, None, true),
            (EntryOrigin::Peer, None, true),
            (EntryOrigin::Subagent, None, true),
        ] {
            let mut item = entry(origin, subtype);
            apply_session_automated(&mut item, None);
            assert_eq!(item.automated, automated, "{origin}");
            assert_eq!(item.origin, origin);
        }
    }

    #[test]
    fn unbalanced_openings_split_in_bounded_time() {
        let text = format!("{}</system-reminder>", "<system-reminder>x\n".repeat(5000));
        let started = std::time::Instant::now();
        let segments = split_user_text(&text);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(segments.len(), 2);
    }

    #[test]
    fn closing_tag_inside_a_fence_stays_literal() {
        literal(
            "<system-reminder> is what? The docs show:\n```\n</system-reminder>\n```\nPlease explain",
        );
    }
}
