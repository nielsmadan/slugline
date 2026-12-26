use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use slugline::{
    Agent, Diagnostic, DiscoveryContext, Entry, EntryOrigin, Error, Kind, Result, Searchable,
    TitleOrigin, resolve_roots,
    sources::{
        AppendObserver, AppendState, Discovery, DiscoveryLookup, KnownSource, PREFIX_CHUNK,
        ParseObserver, ParseOptions, ParsedSession, PrefixCheck, RawSession, ResumeGuard, Source,
        fingerprint_paths, jsonl, registry, source_for,
    },
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const JSONL_AGENTS: [Agent; 4] = [Agent::Claude, Agent::Codex, Agent::Droid, Agent::Pi];

fn context(base: &Path) -> DiscoveryContext {
    let env = BTreeMap::from([
        (
            "CODEX_HOME".to_owned(),
            base.join("codex").to_string_lossy().into_owned(),
        ),
        (
            "XDG_DATA_HOME".to_owned(),
            base.join("data").to_string_lossy().into_owned(),
        ),
    ]);
    DiscoveryContext::new(resolve_roots(base, &env).unwrap(), 0)
}

fn an_hour_later(ctx: &DiscoveryContext, path: &Path) -> DiscoveryContext {
    let written = fs::metadata(path).unwrap();
    DiscoveryContext::new(
        ctx.roots.clone(),
        written.mtime() * 1000 + written.mtime_nsec() / 1_000_000 + 3_600_000,
    )
}

fn root(ctx: &DiscoveryContext, agent: Agent) -> &Path {
    match agent {
        Agent::Claude => &ctx.roots.claude_projects,
        Agent::Codex => &ctx.roots.codex_sessions,
        Agent::Droid => &ctx.roots.droid_sessions,
        Agent::Pi => &ctx.roots.pi_sessions,
        _ => panic!("file source"),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn append(path: &Path, text: &str) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

fn lines(records: &[Value]) -> String {
    records.iter().map(|r| r.to_string() + "\n").collect()
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/jsonl/{name}"))
}

fn fixture(agent: Agent) -> String {
    fs::read_to_string(fixture_path(&format!("{agent}.jsonl"))).unwrap()
}

fn discover(source: &dyn Source, ctx: &DiscoveryContext) -> Discovery {
    source.discover(ctx).unwrap()
}

fn collect_with(
    source: &dyn Source,
    raw: &RawSession,
    options: &ParseOptions,
    observer: Option<&mut dyn ParseObserver>,
) -> (Result<ParsedSession>, Vec<Entry>) {
    let mut entries = Vec::new();
    let parsed = source.parse(raw, options, observer, &mut |entry| {
        entries.push(entry);
        Ok(())
    });
    (parsed, entries)
}

fn parse(source: &dyn Source, raw: &RawSession) -> (ParsedSession, Vec<Entry>) {
    let (parsed, entries) = collect_with(source, raw, &ParseOptions::default(), None);
    (parsed.unwrap(), entries)
}

fn only(agent: Agent, ctx: &DiscoveryContext) -> (Box<dyn Source>, RawSession) {
    let source = source_for(ctx, agent).unwrap();
    let mut discovery = discover(source.as_ref(), ctx);
    assert_eq!(discovery.sessions.len(), 1, "{:?}", discovery.diagnostics);
    let raw = discovery.sessions.remove(0);
    (source, raw)
}

fn resume_options(parsed: &ParsedSession) -> ParseOptions {
    ParseOptions {
        start_offset: parsed.consumed.unwrap(),
        start_line: parsed.lines.unwrap(),
        start_index: parsed.boundary_entries.unwrap(),
        start_malformed: parsed.malformed,
        seed_session: parsed.boundary_session.clone(),
        guard: Some(ResumeGuard {
            key: parsed.session.key.clone(),
            identity: parsed.file_identity.unwrap(),
            companions: parsed.companions.clone().unwrap(),
        }),
        emit_torn: true,
    }
}

struct Known(BTreeMap<String, KnownSource>);

impl Known {
    fn of(sessions: &[RawSession]) -> Self {
        Self(
            sessions
                .iter()
                .map(|raw| {
                    (
                        raw.source.clone(),
                        KnownSource {
                            key: raw.key.clone(),
                            dependencies: raw.dependencies.clone(),
                            fingerprint: raw.fingerprint.clone(),
                        },
                    )
                })
                .collect(),
        )
    }
}

impl DiscoveryLookup for Known {
    fn known(&self, source: &str) -> Option<KnownSource> {
        self.0.get(source).cloned()
    }
}

#[derive(Default)]
struct Recorder {
    verified: Vec<u64>,
    consumed: Vec<u8>,
    prefix: Option<String>,
}

impl ParseObserver for Recorder {
    fn verify_prefix(&mut self, file: &mut File, consumed: u64) -> Result<()> {
        self.verified.push(consumed);
        if let Some(expected) = &self.prefix {
            let mut bytes = Vec::new();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.take(consumed).read_to_end(&mut bytes).unwrap();
            if hex(&bytes) != *expected {
                return Err(Error::ResumeRejected);
            }
        }
        Ok(())
    }
    fn on_consumed(&mut self, bytes: &[u8]) {
        self.consumed.extend_from_slice(bytes);
    }
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            write!(out, "{b:02x}").unwrap();
            out
        })
}

#[test]
fn sources_are_send_and_sync_and_registry_lists_every_agent() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<dyn Source>();
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let agents: Vec<_> = registry(&ctx).iter().map(|s| s.agent()).collect();
    assert_eq!(agents, Agent::ALL);
    for agent in JSONL_AGENTS {
        assert_eq!(source_for(&ctx, agent).unwrap().agent(), agent);
    }
}

#[test]
fn checked_in_reference_goldens_match_four_sources() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in JSONL_AGENTS {
        write(
            &root(&ctx, agent).join("project/mismatching-filename.jsonl"),
            &fixture(agent),
        );
        let (source, raw) = only(agent, &ctx);
        assert_eq!(raw.key.id, format!("{agent}-canonical"));
        let (parsed, entries) = parse(source.as_ref(), &raw);
        assert!(parsed.complete);
        assert_eq!(parsed.session.key, raw.key);
        assert!(entries.iter().all(|e| e.session == parsed.session.key));
        let actual: Vec<Value> = entries
            .iter()
            .map(|e| json!({"role":e.role,"kind":e.kind,"text":e.text,"timestamp":e.timestamp_raw}))
            .collect();
        let expected: Value = serde_json::from_str(
            &fs::read_to_string(fixture_path(&format!("{agent}.golden.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(Value::Array(actual), expected, "{agent}");
        assert_eq!(parsed.session.cwd, Some("/fixture/project".into()));
        assert_eq!(entries[0].timestamp, Some(1_786_356_180_000));
        assert_eq!(
            parsed.session.title_origin,
            Some(if agent == Agent::Codex {
                TitleOrigin::Derived
            } else {
                TitleOrigin::Native
            })
        );
        let origins: Vec<_> = entries.iter().map(|e| e.origin).collect();
        let expected_origins: &[EntryOrigin] = match agent {
            Agent::Claude => &[
                EntryOrigin::Human,
                EntryOrigin::ToolCall,
                EntryOrigin::Assistant,
                EntryOrigin::System,
            ],
            Agent::Codex => &[
                EntryOrigin::Subagent,
                EntryOrigin::ToolCall,
                EntryOrigin::ToolResult,
                EntryOrigin::Assistant,
                EntryOrigin::System,
            ],
            _ => &[
                EntryOrigin::Human,
                EntryOrigin::ToolCall,
                EntryOrigin::Assistant,
            ],
        };
        assert_eq!(origins, expected_origins, "{agent}");
        if agent == Agent::Codex {
            assert_eq!(parsed.session.parent.unwrap().id, "root-thread");
            assert!(entries.iter().all(|e| e.automated));
            assert_eq!(entries[3].subtype.as_deref(), Some("reasoning"));
            assert_eq!(
                parsed.session.title.as_deref(),
                Some("Unicode café 🐌 second line")
            );
        }
    }
}

#[test]
fn malformed_and_truncated_records_preserve_good_entries_and_redact_content() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in JSONL_AGENTS {
        let path = root(&ctx, agent).join("session.jsonl");
        write(
            &path,
            &format!(
                "secret malformed\n{}\n[1]\n{{\"secret unfinished\"",
                fixture(agent)
            ),
        );
        let ctx = an_hour_later(&ctx, &path);
        let (source, raw) = only(agent, &ctx);
        let (parsed, entries) = parse(source.as_ref(), &raw);
        assert_ne!(entries, [] as [Entry; 0]);
        assert!(!parsed.complete);
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(
            parsed.diagnostics[0].message,
            "3 nonempty records were not valid JSON objects"
        );
        assert_eq!((parsed.malformed, parsed.torn), (2, true));
        assert_eq!(entries[0].session.id, format!("{agent}-canonical"));
    }
}

#[test]
fn ids_indices_and_metadata_stay_stable_across_rereads_and_append() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in JSONL_AGENTS {
        let path = root(&ctx, agent).join("session.jsonl");
        write(&path, &fixture(agent));
        let (source, raw) = only(agent, &ctx);
        let (first, entries) = parse(source.as_ref(), &raw);
        let expected_ids: &[&str] = match agent {
            Agent::Claude => &["u1:0", "u1:1", "record:2:0", "record:4:0"],
            Agent::Codex => &[
                "record:2:0",
                "record:3:0",
                "record:4:0",
                "record:5:0",
                "record:6:0",
            ],
            Agent::Droid => &["m1:0", "m1:1", "record:3:0"],
            Agent::Pi => &["p1:0", "p1:1", "record:3:0"],
            _ => unreachable!(),
        };
        assert_eq!(
            entries
                .iter()
                .map(|e| e.source_id.as_str())
                .collect::<Vec<_>>(),
            expected_ids
        );
        assert_eq!(
            entries.iter().map(|e| e.index).collect::<Vec<_>>(),
            (0..entries.len() as u64).collect::<Vec<_>>()
        );
        assert_eq!(parse(source.as_ref(), &raw), (first, entries.clone()));
        let appended = match agent {
            Agent::Claude => json!({"type":"user","message":"New"}),
            Agent::Codex => {
                json!({"type":"response_item","payload":{"id":"native-codex","type":"message","role":"user","content":"New"}})
            }
            _ => json!({"type":"message","message":{"role":"user","content":"New"}}),
        };
        append(&path, &format!("{appended}\n"));
        let (_, after) = parse(source.as_ref(), &raw);
        assert_eq!(&after[..entries.len()], entries);
        assert_eq!(after.last().unwrap().index, entries.len() as u64);
        assert_eq!(
            after.last().unwrap().source_id,
            if agent == Agent::Codex {
                "native-codex:0".into()
            } else {
                format!("record:{}:0", fixture(agent).lines().count() + 1)
            }
        );
        let ids: std::collections::BTreeSet<_> = after.iter().map(|e| &e.source_id).collect();
        assert_eq!(ids.len(), after.len());
    }
}

#[test]
fn claude_child_identity_parent_and_automation_are_retained() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(
        &ctx.roots
            .claude_projects
            .join("project/parent/subagents/agent-child.jsonl"),
        "{\"type\":\"user\",\"sessionId\":\"parent\",\"agentId\":\"child\",\"message\":\"Task\"}\n",
    );
    let (source, raw) = only(Agent::Claude, &ctx);
    let (p, e) = parse(source.as_ref(), &raw);
    assert_eq!(p.session.key.id, "child");
    assert_eq!(p.session.parent.unwrap().id, "parent");
    assert!(e[0].automated);
    assert_eq!(e[0].origin, EntryOrigin::Subagent);
    assert_eq!(p.session.title.as_deref(), Some("Task"));
}

#[test]
fn archive_duplicates_prefer_live_then_newest_then_path() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in [Agent::Claude, Agent::Codex] {
        let live = root(&ctx, agent).join("project/live.jsonl");
        write(&live, &fixture(agent));
        let archive = if agent == Agent::Claude {
            ctx.roots.archive.as_ref().unwrap()
        } else {
            &ctx.roots.codex_archived_sessions
        };
        let copy = archive.join("project/archive.jsonl");
        write(&copy, &fixture(agent));
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        File::open(&live).unwrap().set_modified(old).unwrap();
        let source = source_for(&ctx, agent).unwrap();
        let d = discover(source.as_ref(), &ctx);
        assert_eq!(d.sessions.len(), 1);
        assert_eq!(d.sessions[0].source, live.to_string_lossy());
        assert!(!parse(source.as_ref(), &d.sessions[0]).0.session.archived);
        fs::remove_file(&live).unwrap();
        let d = discover(source.as_ref(), &ctx);
        assert_eq!(d.sessions.len(), 1);
        assert!(parse(source.as_ref(), &d.sessions[0]).0.session.archived);
        let a = archive.join("project/a.jsonl");
        write(&a, &fixture(agent));
        File::open(&a).unwrap().set_modified(old).unwrap();
        File::open(&copy).unwrap().set_modified(old).unwrap();
        let d = discover(source.as_ref(), &ctx);
        assert_eq!(d.sessions[0].source, a.to_string_lossy());
    }
}

#[test]
fn pi_archive_copies_are_archived_and_lose_to_live_copies() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let archive = ctx.roots.archive.as_ref().unwrap();
    write(&archive.join("project/pi.jsonl"), &fixture(Agent::Pi));
    let (source, raw) = only(Agent::Pi, &ctx);
    assert!(parse(source.as_ref(), &raw).0.session.archived);
    let live = ctx.roots.pi_sessions.join("project/live.jsonl");
    write(&live, &fixture(Agent::Pi));
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
    File::open(&live).unwrap().set_modified(old).unwrap();
    let d = discover(source.as_ref(), &ctx);
    assert_eq!(d.sessions.len(), 1);
    assert_eq!(d.sessions[0].source, live.to_string_lossy());
    assert!(!parse(source.as_ref(), &d.sessions[0]).0.session.archived);
}

#[test]
fn droid_settings_fingerprint_and_parent_drive_automation() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.droid_sessions.join("btw/child.jsonl");
    write(&path, &fixture(Agent::Droid));
    let (source, before) = only(Agent::Droid, &ctx);
    let first = parse(source.as_ref(), &before).1;
    assert!(!first[0].automated);
    assert_eq!(first[0].origin, EntryOrigin::Human);
    write(
        &path.with_extension("settings.json"),
        "{\"tags\":[{\"name\":\"exec\"}]}",
    );
    let (_, exec) = only(Agent::Droid, &ctx);
    assert_ne!(before.fingerprint, exec.fingerprint);
    let entries = parse(source.as_ref(), &exec).1;
    assert!(entries[0].automated);
    assert_eq!(entries[0].origin, EntryOrigin::System);
    assert_eq!(entries[2].origin, EntryOrigin::Assistant);
    write(
        &path,
        "{\"type\":\"session_start\",\"id\":\"child\",\"callingSessionId\":\"parent\"}\n{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"Task\"}}\n",
    );
    let (_, child) = only(Agent::Droid, &ctx);
    let (p, e) = parse(source.as_ref(), &child);
    assert_eq!(p.session.parent.unwrap().id, "parent");
    assert!(e[0].automated);
    assert_eq!(e[0].origin, EntryOrigin::Subagent);
}

#[test]
fn pi_renames_and_nested_subagent_sessions_are_included() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(
        &ctx.roots
            .pi_sessions
            .join("project/subagents/date_wrong.jsonl"),
        &format!(
            "{}{{\"type\":\"session_info\",\"name\":\" Renamed\\n session \"}}\n",
            fixture(Agent::Pi)
        ),
    );
    let (source, raw) = only(Agent::Pi, &ctx);
    let (p, e) = parse(source.as_ref(), &raw);
    assert_eq!(p.session.key.id, "pi-canonical");
    assert_eq!(p.session.title.as_deref(), Some("Renamed  session"));
    assert_eq!(e[0].origin, EntryOrigin::Subagent);
    assert!(e.iter().all(|e| e.automated));
    assert_eq!(e[2].origin, EntryOrigin::Assistant);
}

#[test]
fn missing_required_store_is_incomplete_and_symlinks_are_not_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let source = source_for(&ctx, Agent::Pi).unwrap();
    let d = discover(source.as_ref(), &ctx);
    assert_eq!(d.diagnostics[0].code, "source_unavailable");
    assert!(d.complete_agents.is_empty());
    fs::create_dir_all(&ctx.roots.pi_sessions).unwrap();
    let outside = dir.path().join("outside");
    write(&outside.join("session.jsonl"), &fixture(Agent::Pi));
    symlink(&outside, ctx.roots.pi_sessions.join("linked")).unwrap();
    symlink(&ctx.roots.pi_sessions, ctx.roots.pi_sessions.join("loop")).unwrap();
    let d = discover(source.as_ref(), &ctx);
    assert_eq!(d.sessions.len(), 0);
    assert!(d.complete_agents.contains(&Agent::Pi));
    assert!(fingerprint_paths(&[ctx.roots.pi_sessions.join("linked")]).is_err());
}

#[test]
fn changed_header_invalidates_known_identity() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("date_wrong.jsonl");
    write(&path, &fixture(Agent::Pi));
    let (source, raw) = only(Agent::Pi, &ctx);
    let known = Known::of(std::slice::from_ref(&raw));
    let same = source.discover_with(&ctx, Some(&known)).unwrap();
    assert_eq!(same.sessions[0].key.id, "pi-canonical");
    write(
        &path,
        &fixture(Agent::Pi).replace("pi-canonical", "new-identity"),
    );
    let changed = source.discover_with(&ctx, Some(&known)).unwrap();
    assert_eq!(changed.sessions[0].key.id, "new-identity");
    assert!(
        parse(source.as_ref(), &changed.sessions[0])
            .1
            .iter()
            .all(|e| e.session.id == "new-identity")
    );
}

#[test]
fn known_unchanged_sources_skip_header_reads() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("date_wrong.jsonl");
    write(&path, &fixture(Agent::Pi));
    let (source, raw) = only(Agent::Pi, &ctx);
    let mut known = Known::of(std::slice::from_ref(&raw));
    known.0.get_mut(&raw.source).unwrap().key.id = "remembered".into();
    let reused = source.discover_with(&ctx, Some(&known)).unwrap();
    assert_eq!(reused.sessions[0].key.id, "remembered");
}

#[test]
fn callback_failure_stops_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(
        &ctx.roots.pi_sessions.join("session.jsonl"),
        &fixture(Agent::Pi),
    );
    let (source, raw) = only(Agent::Pi, &ctx);
    let mut count = 0;
    let result = source.parse(&raw, &ParseOptions::default(), None, &mut |_| {
        count += 1;
        Err(Error::InvalidArgument("stop".into()))
    });
    assert!(result.is_err());
    assert_eq!(count, 1);
}

#[test]
fn completed_last_record_recovers_and_unknown_metadata_stays_searchable() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    write(
        &path,
        "{\"type\":\"user\",\"sessionId\":\"canonical\",\"message\":\"Hello\"}\n{\"type\":\"future_kind\",\"text\":\"Future metadata\"}\n{\"type\":\"assistant\",\"message\":",
    );
    let ctx = an_hour_later(&ctx, &path);
    let (source, raw) = only(Agent::Claude, &ctx);
    let (p, e) = parse(source.as_ref(), &raw);
    assert!(!p.complete);
    assert_eq!(e[1].kind, Kind::Meta);
    assert_eq!(e[1].origin, EntryOrigin::System);
    assert_eq!(e[1].text, "Future metadata");
    append(&path, "\"Done\"}");
    let (p, e) = parse(source.as_ref(), &raw);
    assert!(p.complete);
    assert!(p.torn);
    assert_eq!(e.last().unwrap().text, "Done");
}

#[test]
fn droid_hooks_are_automated_system_and_malformed_settings_are_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.droid_sessions.join("project/session.jsonl");
    write(
        &path,
        "{\"type\":\"session_start\",\"id\":\"session\"}\n{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"Hook output\",\"hookEventName\":\"SessionStart\"}}\n{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"Real prompt\"}}\n",
    );
    write(&path.with_extension("settings.json"), "malformed secret");
    let (source, raw) = only(Agent::Droid, &ctx);
    let (p, e) = parse(source.as_ref(), &raw);
    assert!(e[0].automated);
    assert_eq!(e[0].origin, EntryOrigin::System);
    assert_eq!((e[1].origin, e[1].automated), (EntryOrigin::Human, false));
    assert_eq!(p.session.title.as_deref(), Some("Real prompt"));
    assert!(!p.complete);
    assert_eq!(p.diagnostics[0].code, "malformed_metadata");
    assert_eq!(p.diagnostics[0].message, "Settings are not a JSON object");
}

#[test]
fn pi_native_tool_result_has_tool_classification_and_name() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(
        &ctx.roots.pi_sessions.join("project/session.jsonl"),
        "{\"type\":\"session\",\"id\":\"native\",\"parentSession\":\"/fixture/2026_parent.jsonl\"}\n{\"type\":\"message\",\"message\":{\"role\":\"toolResult\",\"toolName\":\"read\",\"content\":[{\"type\":\"text\",\"text\":\"File contents\"}]}}\n",
    );
    let (source, raw) = only(Agent::Pi, &ctx);
    let (p, e) = parse(source.as_ref(), &raw);
    assert_eq!(p.session.parent.unwrap().id, "parent");
    assert_eq!(e[0].kind, Kind::Tool);
    assert_eq!(e[0].origin, EntryOrigin::ToolResult);
    assert_eq!(e[0].tool_name.as_deref(), Some("read"));
    assert_eq!(e[0].text, "File contents");
}

#[test]
fn mixed_ringleader_archive_only_admits_identified_claude_records() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(&ctx.roots.claude_projects).unwrap();
    let archive = ctx.roots.archive.as_ref().unwrap();
    for agent in JSONL_AGENTS {
        write(
            &archive.join(format!("project/{agent}.jsonl")),
            &fixture(agent),
        );
    }
    let source = source_for(&ctx, Agent::Claude).unwrap();
    let d = discover(source.as_ref(), &ctx);
    assert_eq!(d.sessions.len(), 1);
    assert_eq!(d.sessions[0].key.id, "claude-canonical");
    assert_eq!(d.diagnostics, [] as [Diagnostic; 0]);
    assert!(d.complete_agents.contains(&Agent::Claude));
    write(
        &archive.join("project/unknown.jsonl"),
        "{\"type\":\"unrecognized\",\"text\":\"Unknown source\"}\n",
    );
    write(
        &archive.join("project/broken.jsonl"),
        "broken private content",
    );
    let d = discover(source.as_ref(), &ctx);
    assert_eq!(d.sessions.len(), 1);
    assert_eq!(d.diagnostics.len(), 2);
    assert!(
        d.diagnostics
            .iter()
            .all(|d| d.code == "archive_format_unknown")
    );
    assert!(d.complete_agents.is_empty());
}

#[test]
fn codex_native_names_refresh_for_live_and_archived_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for archived in [false, true] {
        let path = if archived {
            &ctx.roots.codex_archived_sessions
        } else {
            &ctx.roots.codex_sessions
        }
        .join("session.jsonl");
        write(&path, &fixture(Agent::Codex));
        fs::create_dir_all(&ctx.roots.codex_sessions).unwrap();
        let (source, before) = only(Agent::Codex, &ctx);
        let (first, _) = parse(source.as_ref(), &before);
        assert!(first.complete);
        assert_eq!(first.session.archived, archived);
        for name in ["Named thread", "Renamed thread", "", "   "] {
            write(
                &ctx.roots.codex_session_index,
                &format!(
                    "{}\n{}\n",
                    json!({"id":"codex-canonical","thread_name":"Old name"}),
                    json!({"id":"codex-canonical","thread_name":name})
                ),
            );
            let (_, raw) = only(Agent::Codex, &ctx);
            assert_eq!(
                raw.fingerprint == before.fingerprint,
                name.trim().is_empty(),
                "{name:?}"
            );
            let (parsed, _) = parse(source.as_ref(), &raw);
            assert!(parsed.complete);
            if name.trim().is_empty() {
                assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
            } else {
                assert_eq!(parsed.session.title.as_deref(), Some(name));
                assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Native));
                assert_eq!(
                    parsed.boundary_session.unwrap().title_origin,
                    Some(TitleOrigin::Derived)
                );
            }
        }
        fs::remove_file(&ctx.roots.codex_session_index).unwrap();
        assert_eq!(
            parse(source.as_ref(), &before).0.session.title_origin,
            Some(TitleOrigin::Derived)
        );
        write(&ctx.roots.codex_session_index, "malformed secret\n");
        assert!(parse(source.as_ref(), &before).0.complete);
        let discovered = discover(source.as_ref(), &ctx);
        assert_eq!(discovered.diagnostics, []);
        assert_eq!(discovered.advisories.len(), 1);
        assert_eq!(discovered.advisories[0].code, "malformed_metadata");
        fs::remove_file(&ctx.roots.codex_session_index).unwrap();
        fs::create_dir(&ctx.roots.codex_session_index).unwrap();
        let parsed = parse(source.as_ref(), &before).0;
        assert!(!parsed.complete);
        assert_eq!(parsed.diagnostics[0].code, "source_unavailable");
        fs::remove_dir(&ctx.roots.codex_session_index).unwrap();
        fs::remove_file(path).unwrap();
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn unreadable_codex_titles_fall_back_to_known_marks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for id in ["one", "two"] {
        write(
            &ctx.roots.codex_sessions.join(format!("{id}.jsonl")),
            &format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\"}}}}\n"),
        );
    }
    write(
        &ctx.roots.codex_session_index,
        "{\"id\":\"one\",\"thread_name\":\"Named\"}\n",
    );
    let source = source_for(&ctx, Agent::Codex).unwrap();
    let readable = discover(source.as_ref(), &ctx);
    assert_eq!(readable.advisories, []);
    let known = Known::of(&readable.sessions);
    jsonl::fail_title_reads(1);
    let retried = source.discover_with(&ctx, Some(&known)).unwrap();
    assert_eq!(jsonl::FAILING_TITLE_READS.get(), 0);
    assert_eq!(retried.advisories, []);
    let fingerprints = |d: &Discovery| -> Vec<_> {
        d.sessions
            .iter()
            .map(|raw| raw.fingerprint.clone())
            .collect()
    };
    assert_eq!(fingerprints(&retried), fingerprints(&readable));
    write(
        &ctx.roots.codex_sessions.join("three.jsonl"),
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"three\"}}\n",
    );
    jsonl::fail_title_reads(usize::MAX);
    let outage = source.discover_with(&ctx, Some(&known)).unwrap();
    let parsed = parse(source.as_ref(), &outage.sessions[0]).0;
    jsonl::fail_title_reads(0);
    assert_eq!(outage.advisories.len(), 1);
    assert_eq!(outage.advisories[0].code, "source_unavailable");
    assert_eq!(outage.sessions.len(), 3);
    for raw in &outage.sessions {
        let mark = raw.fingerprint.title_mark.as_deref().unwrap();
        if let Some(cached) = known.0.get(&raw.source) {
            assert_eq!(cached.fingerprint, raw.fingerprint);
        } else {
            assert_eq!(
                (raw.key.id.as_str(), mark),
                ("three", jsonl::UNAVAILABLE_TITLE_MARK)
            );
            assert_eq!(mark, jsonl::hashed("unavailable"));
        }
    }
    assert!(!parsed.complete && parsed.recheck);
    assert_eq!(parsed.diagnostics[0].code, "source_unavailable");
}

#[test]
fn codex_structured_tool_values_remain_searchable() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for (field, subtype, origin) in [
        ("output", "function_call_output", EntryOrigin::ToolResult),
        ("output", "custom_tool_call_output", EntryOrigin::ToolResult),
        ("arguments", "function_call", EntryOrigin::ToolCall),
        ("input", "custom_tool_call", EntryOrigin::ToolCall),
    ] {
        for (value, expected) in [
            (
                json!([{"text":"Structured tool output"}]),
                "[{\"text\": \"Structured tool output\"}]",
            ),
            (
                json!({"z":"Object output", "a":false}),
                "{\"z\": \"Object output\", \"a\": false}",
            ),
            (json!(42), "42"),
            (json!(true), "true"),
        ] {
            let record = json!({"type":"response_item","payload":{"type":subtype,field:value}});
            write(
                &ctx.roots.codex_sessions.join("session.jsonl"),
                &format!("{}\n{record}\n", fixture(Agent::Codex)),
            );
            let (source, raw) = only(Agent::Codex, &ctx);
            let (parsed, entries) = parse(source.as_ref(), &raw);
            assert!(parsed.complete);
            let last = entries.last().unwrap();
            assert_eq!((last.kind, last.origin), (Kind::Tool, origin));
            assert_eq!(last.text, expected);
        }
    }
}

#[test]
fn meaningful_metadata_is_preserved_across_agents() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in JSONL_AGENTS {
        let records = [
            json!({"type":"compaction","summary":"Retained summary"}),
            json!({"type":"future","text":"Retained text"}),
            json!({"type":"usage","tokens":42}),
            json!({"type":"structural","id":"ignored"}),
        ];
        write(
            &root(&ctx, agent).join("session.jsonl"),
            &format!("{}{}", fixture(agent), lines(&records)),
        );
        let (source, raw) = only(agent, &ctx);
        let (_, entries) = parse(source.as_ref(), &raw);
        let meta: Vec<_> = entries
            .iter()
            .filter(|e| e.text.starts_with("Retained"))
            .collect();
        assert_eq!(meta.len(), 2);
        assert!(meta.iter().all(|e| e.kind == Kind::Meta));
        assert!(meta.iter().all(|e| e.origin == EntryOrigin::System));
        assert_eq!(entries.last().unwrap().text, "Retained text");
    }
}

#[test]
fn pi_empty_and_whitespace_names_clear_native_titles() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for name in ["", "  \n\r  "] {
        write(
            &ctx.roots.pi_sessions.join("session.jsonl"),
            &format!(
                "{}{}\n",
                fixture(Agent::Pi),
                json!({"type":"session_info","name":name})
            ),
        );
        let (source, raw) = only(Agent::Pi, &ctx);
        let (parsed, _) = parse(source.as_ref(), &raw);
        assert_eq!(parsed.session.title, None);
        assert_eq!(parsed.session.title_origin, None);
    }
}

#[test]
fn resume_emits_only_new_entries_and_matches_a_cold_parse() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for agent in JSONL_AGENTS {
        let path = root(&ctx, agent).join("session.jsonl");
        let fixture = fixture(agent);
        write(&path, &fixture);
        let (source, raw) = only(agent, &ctx);
        let (first, entries) = parse(source.as_ref(), &raw);
        assert_eq!(first.consumed, Some(fixture.len() as u64));
        assert_eq!(first.lines, Some(fixture.lines().count() as u64));
        assert_eq!(first.boundary_entries, Some(entries.len() as u64));
        assert_eq!((first.malformed, first.torn), (0, false));
        let added = match agent {
            Agent::Claude => {
                json!({"type":"user","timestamp":"2026-08-10T13:00:00Z","message":"resumed prompt"})
            }
            Agent::Codex => {
                json!({"type":"response_item","timestamp":"2026-08-10T13:00:00Z","payload":{"type":"message","role":"user","content":"resumed prompt"}})
            }
            _ => {
                json!({"type":"message","timestamp":"2026-08-10T13:00:00Z","message":{"role":"user","content":"resumed prompt"}})
            }
        };
        append(&path, &format!("{added}\n"));
        let (cold, all) = parse(source.as_ref(), &raw);
        let mut recorder = Recorder::default();
        let (resumed, tail) = collect_with(
            source.as_ref(),
            &raw,
            &resume_options(&first),
            Some(&mut recorder),
        );
        assert_eq!(tail, all[entries.len()..], "{agent}");
        assert_eq!(resumed.unwrap(), cold, "{agent}");
        assert_eq!(recorder.verified, [fixture.len() as u64]);
        assert_eq!(recorder.consumed, format!("{added}\n").as_bytes());
    }
}

#[test]
fn observer_sees_exact_consumed_bytes_and_can_reject_the_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    let fixture = fixture(Agent::Claude);
    write(&path, &format!("{fixture}\n  \n{{\"type\":\"assistant\""));
    let (source, raw) = only(Agent::Claude, &ctx);
    let mut recorder = Recorder::default();
    let (first, _) = collect_with(
        source.as_ref(),
        &raw,
        &ParseOptions::default(),
        Some(&mut recorder),
    );
    let first = first.unwrap();
    let bytes = fs::read(&path).unwrap();
    let consumed = usize::try_from(first.consumed.unwrap()).unwrap();
    assert_eq!(recorder.verified, [0]);
    assert_eq!(recorder.consumed, bytes[..consumed]);
    assert_eq!(consumed, fixture.len() + 4);
    let prefix = hex(&bytes[..consumed]);
    append(&path, "}\n");
    let mut verifying = Recorder {
        prefix: Some(prefix.clone()),
        ..Recorder::default()
    };
    let (resumed, tail) = collect_with(
        source.as_ref(),
        &raw,
        &resume_options(&first),
        Some(&mut verifying),
    );
    assert!(resumed.is_ok());
    assert_eq!(tail.len(), 0);
    assert_eq!(verifying.consumed, b"{\"type\":\"assistant\"}\n");
    let rewritten = fs::read_to_string(&path)
        .unwrap()
        .replacen("Unicode", "Unicodf", 1);
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(rewritten.as_bytes())
        .unwrap();
    let mut rejecting = Recorder {
        prefix: Some(prefix),
        ..Recorder::default()
    };
    let (rejected, emitted) = collect_with(
        source.as_ref(),
        &raw,
        &resume_options(&first),
        Some(&mut rejecting),
    );
    assert!(matches!(rejected, Err(Error::ResumeRejected)));
    assert_eq!(emitted, [] as [Entry; 0]);
    assert_eq!(rejecting.consumed, [] as [u8; 0]);
}

struct Failing(fn() -> Error);

impl ParseObserver for Failing {
    fn verify_prefix(&mut self, _file: &mut File, _consumed: u64) -> Result<()> {
        Err(self.0())
    }
}

#[test]
fn observer_callback_errors_pass_through_and_others_reject_the_resume() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    write(&path, &fixture(Agent::Claude));
    let (source, raw) = only(Agent::Claude, &ctx);
    let (first, _) = parse(source.as_ref(), &raw);
    let resume = |error: fn() -> Error| {
        let (result, emitted) = collect_with(
            source.as_ref(),
            &raw,
            &resume_options(&first),
            Some(&mut Failing(error)),
        );
        assert_eq!(emitted, [] as [Entry; 0]);
        result.unwrap_err()
    };
    let callback = resume(|| Error::Callback("caller failure".into()));
    assert!(matches!(&callback, Error::Callback(_)));
    assert_eq!(callback.to_string(), "caller failure");
    let other = resume(|| Error::InvalidArgument("caller failure".into()));
    assert!(matches!(other, Error::ResumeRejected));
}

#[test]
fn resume_guard_and_seed_key_mismatches_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.droid_sessions.join("project/session.jsonl");
    write(&path, &fixture(Agent::Droid));
    let (source, raw) = only(Agent::Droid, &ctx);
    let (first, _) = parse(source.as_ref(), &raw);
    let rejected = |options: &ParseOptions| {
        let (result, emitted) = collect_with(source.as_ref(), &raw, options, None);
        matches!(result, Err(Error::ResumeRejected)) && emitted.is_empty()
    };
    let base = resume_options(&first);
    assert!(!rejected(&base));
    let mut inode = base.clone();
    inode.guard.as_mut().unwrap().identity.ino += 1;
    assert!(rejected(&inode));
    let mut companions = base.clone();
    companions.guard.as_mut().unwrap().companions = "other".into();
    assert!(rejected(&companions));
    let mut key = base.clone();
    key.seed_session.as_mut().unwrap().key.id = "someone-else".into();
    assert!(rejected(&key));
    let mut guarded_key = base.clone();
    guarded_key.guard.as_mut().unwrap().key.id = "someone-else".into();
    assert!(rejected(&guarded_key));
    let from_start = |guard: Option<ResumeGuard>| ParseOptions {
        guard,
        ..ParseOptions::default()
    };
    assert!(!rejected(&from_start(base.guard.clone())));
    assert!(rejected(&from_start(guarded_key.guard.clone())));
    write(&path.with_extension("settings.json"), "{}");
    assert!(rejected(&base));
    fs::remove_file(path.with_extension("settings.json")).unwrap();
    let copy = fs::read(&path).unwrap();
    let replacement = path.with_extension("replacement.jsonl");
    fs::write(&replacement, &copy).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert!(rejected(&base));
    let mut truncated = resume_options(&parse(source.as_ref(), &raw).0);
    let header = copy.iter().position(|b| *b == b'\n').unwrap() + 1;
    fs::write(&path, &copy[..header]).unwrap();
    assert!(rejected(&truncated));
    truncated.guard = None;
    let (result, _) = collect_with(source.as_ref(), &raw, &truncated, None);
    assert!(matches!(
        result,
        Err(Error::OffsetOutOfBounds { len, .. }) if len == header as u64
    ));
}

#[test]
fn invalid_offset_options_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    write(&path, &fixture(Agent::Claude));
    let (source, raw) = only(Agent::Claude, &ctx);
    let (first, _) = parse(source.as_ref(), &raw);
    let error = |options: ParseOptions| {
        collect_with(source.as_ref(), &raw, &options, None)
            .0
            .unwrap_err()
    };
    for options in [
        ParseOptions {
            start_line: 1,
            ..ParseOptions::default()
        },
        ParseOptions {
            start_index: 1,
            ..ParseOptions::default()
        },
        ParseOptions {
            start_malformed: 1,
            ..ParseOptions::default()
        },
        ParseOptions {
            seed_session: Some(first.session.clone()),
            ..ParseOptions::default()
        },
    ] {
        assert!(matches!(error(options), Error::InvalidArgument(_)));
    }
    let mid_line = ParseOptions {
        start_offset: 5,
        ..ParseOptions::default()
    };
    assert_eq!(
        error(mid_line.clone()).to_string(),
        "invalid argument: byte offset must align to a newline boundary"
    );
    let guarded = ParseOptions {
        guard: resume_options(&first).guard,
        ..mid_line
    };
    assert!(matches!(error(guarded), Error::ResumeRejected));
}

#[test]
fn carried_malformed_counts_keep_resumed_sessions_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("session.jsonl");
    write(&path, &format!("{}not json\n", fixture(Agent::Pi)));
    let (source, raw) = only(Agent::Pi, &ctx);
    let (first, _) = parse(source.as_ref(), &raw);
    assert_eq!(first.malformed, 1);
    assert!(!first.complete);
    append(
        &path,
        &format!(
            "{}\n",
            json!({"type":"message","message":{"role":"user","content":"later"}})
        ),
    );
    let (resumed, tail) = collect_with(source.as_ref(), &raw, &resume_options(&first), None);
    let resumed = resumed.unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(resumed.malformed, 1);
    assert!(!resumed.complete);
    assert_eq!(
        resumed.diagnostics[0].message,
        "1 nonempty records were not valid JSON objects"
    );
}

#[test]
fn torn_final_line_is_outside_the_boundary_and_malformed_only_when_old() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    let fixture = fixture(Agent::Claude);
    write(&path, &format!("{fixture}{{\"type\":\"assistant\",\"mess"));
    let (source, raw) = only(Agent::Claude, &ctx);
    let (parsed, _) = parse(source.as_ref(), &raw);
    assert!(parsed.complete);
    assert!(parsed.recheck);
    assert!(parsed.torn);
    assert_eq!(parsed.diagnostics, []);
    assert_eq!(parsed.consumed, Some(fixture.len() as u64));
    assert_eq!(parsed.malformed, 0);
    let later = an_hour_later(&ctx, &path);
    let source = source_for(&later, Agent::Claude).unwrap();
    let (old, _) = parse(source.as_ref(), &raw);
    assert_eq!(
        old.diagnostics[0].message,
        "1 nonempty records were not valid JSON objects"
    );
    assert!(!old.recheck);
    assert_eq!(old.malformed, 0);
    append(&path, "age\":\"Done\"}\n");
    let (completed, tail) = collect_with(source.as_ref(), &raw, &resume_options(&old), None);
    let completed = completed.unwrap();
    assert!(!completed.torn);
    assert_eq!(completed.malformed, 0);
    assert!(completed.complete);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].text, "Done");
}

#[test]
fn emitted_torn_lines_are_reemitted_at_the_boundary_index() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    let fixture = fixture(Agent::Claude);
    write(
        &path,
        &format!("{fixture}{{\"type\":\"assistant\",\"message\":\"Partial\"}}"),
    );
    let (source, raw) = only(Agent::Claude, &ctx);
    let (first, entries) = parse(source.as_ref(), &raw);
    assert!(first.torn);
    assert_eq!(entries.last().unwrap().text, "Partial");
    assert_eq!(first.entries, entries.len() as u64);
    assert_eq!(first.boundary_entries, Some(entries.len() as u64 - 1));
    append(&path, "\n");
    let (_, tail) = collect_with(source.as_ref(), &raw, &resume_options(&first), None);
    assert_eq!(tail, entries[entries.len() - 1..]);
}

#[test]
fn tail_reads_skip_unterminated_lines_and_resume_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    let fixture = fixture(Agent::Claude);
    write(
        &path,
        &format!("{fixture}{{\"type\":\"assistant\",\"message\":\"Partial\"}}"),
    );
    let tail = |options: &ParseOptions| {
        let mut entries = Vec::new();
        let parsed =
            jsonl::parse_file_from_offset(Agent::Claude, &path, options, 0, None, &mut |entry| {
                entries.push(entry);
                Ok(())
            });
        (parsed, entries)
    };
    let start = ParseOptions {
        emit_torn: false,
        ..ParseOptions::default()
    };
    let (first, entries) = tail(&start);
    let first = first.unwrap();
    assert!(first.torn && first.recheck && first.complete);
    assert_eq!(entries.len(), 4);
    assert_eq!(first.entries, 4);
    assert_eq!(first.boundary_session.as_ref(), Some(&first.session));
    assert_eq!(first.session.title.as_deref(), Some("Native title"));
    append(&path, "\n");
    let next = ParseOptions {
        emit_torn: false,
        guard: None,
        ..resume_options(&first)
    };
    let (second, more) = tail(&next);
    let second = second.unwrap();
    assert!(!second.torn);
    assert_eq!(
        more.iter()
            .map(|e| (e.index, e.text.as_str()))
            .collect::<Vec<_>>(),
        [(4, "Partial")]
    );
    assert_eq!(second.consumed, Some(fs::metadata(&path).unwrap().len()));
    let unseeded = ParseOptions {
        start_offset: first.consumed.unwrap(),
        emit_torn: false,
        ..ParseOptions::default()
    };
    let (third, _) = tail(&unseeded);
    let third = third.unwrap();
    assert_eq!(third.session.title, None);
    assert_eq!(third.session.key.id, "claude-canonical");
}

#[test]
fn tail_reads_derive_no_title_from_the_middle_of_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.jsonl");
    let first = json!({"type":"user","sessionId":"s","message":"First prompt"}).to_string() + "\n";
    write(
        &path,
        &(first.clone() + &json!({"type":"user","message":"Second prompt"}).to_string() + "\n"),
    );
    let parse_from = |offset| {
        jsonl::parse_file_from_offset(
            Agent::Claude,
            &path,
            &ParseOptions {
                start_offset: offset,
                ..ParseOptions::default()
            },
            0,
            None,
            &mut |_| Ok(()),
        )
        .unwrap()
    };
    assert_eq!(parse_from(0).session.title.as_deref(), Some("First prompt"));
    assert_eq!(parse_from(first.len() as u64).session.title, None);
    for agent in [Agent::Cursor, Agent::Devin, Agent::Opencode] {
        let result = jsonl::parse_file_from_offset(
            agent,
            &path,
            &ParseOptions::default(),
            0,
            None,
            &mut |_| Ok(()),
        );
        assert!(matches!(result, Err(Error::InvalidArgument(_))));
    }
}

fn compress(text: &str) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(text.as_bytes(), ruzstd::encoding::CompressionLevel::Fastest)
}

fn rollout(id: &str, source: &Value, text: &str) -> String {
    lines(&[
        json!({"type":"session_meta","payload":{"id":id,"cwd":"/fixture/project","source":source}}),
        json!({"type":"response_item","timestamp":"2026-11-01T10:00:00Z","payload":{"type":"message","role":"user","content":text}}),
    ])
}

#[test]
fn compressed_rollouts_read_like_plain_ones_but_cannot_resume() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let text = rollout("rollout", &json!("cli"), "needle prompt");
    let day = ctx.roots.codex_sessions.join("2026/11/01");
    let plain = day.join("rollout-x.jsonl");
    write(&plain, &text);
    let (source, raw) = only(Agent::Codex, &ctx);
    let (plain_parsed, plain_entries) = parse(source.as_ref(), &raw);
    let zst = day.join("rollout-x.jsonl.zst");
    fs::write(&zst, compress(&text)).unwrap();
    let (_, beside) = only(Agent::Codex, &ctx);
    assert_eq!(beside.source, plain.to_string_lossy());
    fs::remove_file(&plain).unwrap();
    let (_, raw) = only(Agent::Codex, &ctx);
    assert_eq!(raw.source, zst.to_string_lossy());
    let (parsed, entries) = parse(source.as_ref(), &raw);
    assert_eq!(entries, plain_entries);
    assert_eq!(parsed.session.title, plain_parsed.session.title);
    assert_eq!((parsed.consumed, parsed.lines), (None, None));
    assert_eq!(parsed.boundary_session, None);
    let resumed = ParseOptions {
        start_offset: 1,
        ..ParseOptions::default()
    };
    let (result, _) = collect_with(source.as_ref(), &raw, &resumed, None);
    assert!(matches!(result, Err(Error::InvalidArgument(_))));
    let tail = jsonl::parse_file_from_offset(
        Agent::Codex,
        &zst,
        &ParseOptions::default(),
        0,
        None,
        &mut |_| Ok(()),
    );
    assert!(matches!(tail, Err(Error::InvalidArgument(_))));
    let mut frames = compress(&text[..text.len() / 2]);
    frames.extend(compress(&text[text.len() / 2..]));
    fs::write(&zst, frames).unwrap();
    assert_eq!(parse(source.as_ref(), &raw).1, plain_entries);
}

#[test]
fn codex_sources_set_session_origins() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let cases = [
        ("cli", json!("cli"), EntryOrigin::Human, false),
        ("vscode", json!("vscode"), EntryOrigin::Human, false),
        ("exec", json!("exec"), EntryOrigin::System, true),
        (
            "subagent",
            json!({"subagent":{"thread_spawn":{"parent_thread_id":"cli"}}}),
            EntryOrigin::Subagent,
            true,
        ),
    ];
    for (id, source, _, _) in &cases {
        write(
            &ctx.roots.codex_sessions.join(format!("rollout-{id}.jsonl")),
            &rollout(id, source, &format!("prompt from {id}")),
        );
    }
    let source = source_for(&ctx, Agent::Codex).unwrap();
    let discovery = discover(source.as_ref(), &ctx);
    for (id, _, origin, automated) in cases {
        let raw = discovery.sessions.iter().find(|r| r.key.id == id).unwrap();
        let (parsed, entries) = parse(source.as_ref(), raw);
        assert_eq!(
            (entries[0].origin, entries[0].automated),
            (origin, automated),
            "{id}"
        );
        assert_eq!(
            parsed.session.title,
            Some(format!("prompt from {id}")),
            "{id}"
        );
    }
}

fn claude_entries(ctx: &DiscoveryContext, records: &[Value]) -> (ParsedSession, Vec<Entry>) {
    write(
        &ctx.roots.claude_projects.join("project/s.jsonl"),
        &lines(records),
    );
    let (source, raw) = only(Agent::Claude, ctx);
    parse(source.as_ref(), &raw)
}

type Row<'a> = (&'a str, Kind, EntryOrigin, Option<&'a str>, bool, &'a str);

fn summary(entries: &[Entry]) -> Vec<Row<'_>> {
    entries
        .iter()
        .map(|e| {
            (
                e.source_id.as_str(),
                e.kind,
                e.origin,
                e.subtype.as_deref(),
                e.automated,
                e.text.as_str(),
            )
        })
        .collect()
}

#[test]
#[expect(clippy::too_many_lines, reason = "One table of expected rows")]
fn claude_wrapper_segments_split_into_their_own_entries() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (parsed, entries) = claude_entries(
        &ctx,
        &[
            json!({"type":"user","sessionId":"s","uuid":"a","message":{"content":"<system-reminder>secret-ctx</system-reminder>\nReal user question"}}),
            json!({"type":"user","uuid":"b","message":"why does Claude add <system-reminder>foo</system-reminder>?"}),
            json!({"type":"user","uuid":"c","message":"<command-message>commit</command-message><command-name>/commit</command-name><command-args>--amend</command-args>"}),
            json!({"type":"user","uuid":"d","message":"<local-command-stdout>built ok</local-command-stdout>"}),
            json!({"type":"user","uuid":"e","message":{"content":[{"type":"text","text":"<system-reminder>one</system-reminder>\nhi"},{"type":"text","text":"there\n<system-reminder>two</system-reminder>"},{"type":"thinking","thinking":"hm"}]}}),
        ],
    );
    assert_eq!(parsed.session.title.as_deref(), Some("Real user question"));
    let rows = summary(&entries);
    assert_eq!(
        rows[..3],
        [
            (
                "a:0",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder"),
                true,
                "secret-ctx"
            ),
            (
                "a:0.1",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "Real user question"
            ),
            (
                "b:0",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "why does Claude add <system-reminder>foo</system-reminder>?"
            ),
        ]
    );
    assert_eq!(
        (rows[3].0, rows[3].1, rows[3].2, rows[3].3, rows[3].4),
        (
            "c:0",
            Kind::Message,
            EntryOrigin::Command,
            Some("slash_command"),
            false
        )
    );
    assert!(rows[3].5.contains("/commit") && rows[3].5.contains("--amend"));
    assert_eq!(
        rows[4],
        (
            "d:0",
            Kind::Meta,
            EntryOrigin::Command,
            Some("command_output"),
            true,
            "built ok"
        )
    );
    assert_eq!(
        rows[5..],
        [
            (
                "e:0",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder"),
                true,
                "one"
            ),
            (
                "e:0.1",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "hi\nthere"
            ),
            (
                "e:0.2",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder"),
                true,
                "two"
            ),
            (
                "e:1",
                Kind::Meta,
                EntryOrigin::Unknown,
                Some("reasoning"),
                false,
                "hm"
            ),
        ]
    );
}

#[test]
fn claude_titles_skip_reminders_peers_and_command_output() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (parsed, _) = claude_entries(
        &ctx,
        &[
            json!({"type":"user","sessionId":"s","message":"<system-reminder>only context</system-reminder>"}),
            json!({"type":"user","message":"<local-command-stdout>out</local-command-stdout>"}),
            json!({"type":"user","origin":{"kind":"peer"},"message":"peer text"}),
            json!({"type":"user","isMeta":true,"message":"meta text"}),
            json!({"type":"user","message":"<command-name>/review</command-name>"}),
        ],
    );
    assert_eq!(parsed.session.title.as_deref(), Some("/review"));
}

#[test]
fn claude_tool_results_with_reminders_stay_whole_and_deduplicated() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let output = "out\n<system-reminder>ctx</system-reminder>";
    let (_, entries) = claude_entries(
        &ctx,
        &[
            json!({"type":"user","sessionId":"s","message":{"content":[{"type":"tool_result","content":output}]},"toolUseResult":output}),
        ],
    );
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.kind, e.origin, e.searchable, e.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                Kind::Tool,
                EntryOrigin::ToolResult,
                Searchable::ToolResult,
                output
            ),
            (
                Kind::Tool,
                EntryOrigin::ToolResult,
                Searchable::Duplicate,
                output
            ),
        ]
    );
}

#[test]
fn claude_record_origins_classify_peers_notifications_and_queued_commands() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (parsed, entries) = claude_entries(
        &ctx,
        &[
            json!({"type":"user","sessionId":"s","origin":{"kind":"peer"},"message":"from a peer"}),
            json!({"type":"user","origin":{"kind":"task-notification"},"message":"task done"}),
            json!({"type":"user","origin":{"kind":"human"},"message":"typed"}),
            json!({"type":"attachment","attachment":{"type":"queued_command","prompt":"queued from peer","origin":{"kind":"channel"}}}),
            json!({"type":"attachment","attachment":{"type":"queued_command","prompt":"queued by human"}}),
            json!({"type":"attachment","attachment":{"type":"file","prompt":"ignored"}}),
            json!({"type":"assistant","isSidechain":true,"message":"side reply"}),
            json!({"type":"user","isSidechain":true,"message":"side prompt"}),
            json!({"type":"attachment","isSidechain":true,"attachment":{"type":"queued_command","prompt":"side peer","origin":{"kind":"peer"}}}),
        ],
    );
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.origin, e.subtype.as_deref(), e.automated, e.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (EntryOrigin::Peer, None, true, "from a peer"),
            (
                EntryOrigin::System,
                Some("task_notification"),
                true,
                "task done"
            ),
            (EntryOrigin::Human, None, false, "typed"),
            (EntryOrigin::Peer, None, true, "queued from peer"),
            (EntryOrigin::Human, None, false, "queued by human"),
            (EntryOrigin::Assistant, None, true, "side reply"),
            (EntryOrigin::Subagent, None, true, "side prompt"),
            (EntryOrigin::Peer, None, true, "side peer"),
        ]
    );
    assert!(entries[3].role == "user" && entries[3].kind == Kind::Message);
    assert_eq!(parsed.session.title.as_deref(), Some("typed"));
}

#[test]
fn readers_classify_tool_results_duplicates_and_mixed_entries() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let message = |role: &str, content: Value| json!({"type":"message","message":{"role":role,"content":content}});
    let cases = [
        (
            Agent::Claude,
            vec![
                json!({"type":"user","sessionId":"s","message":{"content":[{"type":"tool_result","content":"out"}]},"toolUseResult":" out\n"}),
                json!({"type":"user","message":{"content":[{"type":"tool_result","content":"out"}]},"toolUseResult":"different"}),
                json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Shell","input":"ls"},{"type":"tool_result","content":"mixed"}]}}),
                json!({"type":"assistant","message":{"content":[{"type":"thinking","thinking":"hm"},{"type":"text","text":"hello"}]}}),
            ],
            vec![
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::Duplicate),
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::Text),
                (Kind::Meta, Searchable::Text),
                (Kind::Message, Searchable::Text),
            ],
        ),
        (
            Agent::Codex,
            vec![
                json!({"type":"session_meta","payload":{"id":"s"}}),
                json!({"type":"response_item","payload":{"type":"function_call","name":"exec","arguments":"ls"}}),
                json!({"type":"response_item","payload":{"type":"function_call_output","output":"out"}}),
                json!({"type":"response_item","payload":{"type":"custom_tool_call","name":"patch","input":"diff"}}),
                json!({"type":"response_item","payload":{"type":"custom_tool_call_output","output":"done"}}),
                json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":"hello"}}),
            ],
            vec![
                (Kind::Tool, Searchable::Text),
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::Text),
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Message, Searchable::Text),
            ],
        ),
        (
            Agent::Pi,
            vec![
                json!({"type":"session","id":"s"}),
                message("toolResult", json!([{"type":"text","text":"out"}])),
                message(
                    "assistant",
                    json!([{"type":"toolCall","name":"read"},{"type":"text","text":"hello"}]),
                ),
            ],
            vec![
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::Text),
                (Kind::Message, Searchable::Text),
            ],
        ),
        (
            Agent::Droid,
            vec![
                json!({"type":"session_start","id":"s"}),
                message("tool", json!("out")),
                message(
                    "user",
                    json!([{"type":"tool_use","name":"Shell","input":"ls"},{"type":"tool_result","content":"mixed"}]),
                ),
            ],
            vec![
                (Kind::Tool, Searchable::ToolResult),
                (Kind::Tool, Searchable::Text),
            ],
        ),
    ];
    for (agent, records, expected) in cases {
        write(&root(&ctx, agent).join("project/s.jsonl"), &lines(&records));
        let (source, raw) = only(agent, &ctx);
        let (_, entries) = parse(source.as_ref(), &raw);
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.kind, e.searchable))
                .collect::<Vec<_>>(),
            expected,
            "{agent}"
        );
    }
}

fn checkpoint(
    source: &dyn Source,
    raw: &RawSession,
    previous: Option<(&AppendState, PrefixCheck)>,
) -> (ParsedSession, Vec<Entry>, AppendState) {
    let mut observer = previous.map_or_else(AppendObserver::default, |(state, check)| {
        AppendObserver::resume(state, check)
    });
    let options = previous.map_or_else(ParseOptions::default, |(state, _)| state.options());
    let (result, entries) = collect_with(source, raw, &options, Some(&mut observer));
    let parsed = result.unwrap();
    let state = observer.finish(&parsed).unwrap();
    (parsed, entries, state)
}

#[test]
fn append_torn_records_round_trip_from_the_last_newline() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.claude_projects.join("project/session.jsonl");
    write(
        &path,
        r#"{"type":"user","sessionId":"a","message":"first"}"#,
    );
    let (source, raw) = only(Agent::Claude, &ctx);
    let (first, initial, mut state) = checkpoint(source.as_ref(), &raw, None);
    assert!(first.torn);
    assert_eq!(initial.len(), 1);
    assert_eq!(state.options(), ParseOptions::default());
    assert_eq!(state.session.title, None);
    for addition in [
        "\ninvalid\n{\"type\":\"user\",",
        "\"message\":\"second\"}",
        "\n",
    ] {
        append(&path, addition);
        let saved: AppendState = serde_json::from_value(json!(state)).unwrap();
        let (parsed, entries, next) =
            checkpoint(source.as_ref(), &raw, Some((&saved, PrefixCheck::Whole)));
        let (cold, all, expected) = checkpoint(source.as_ref(), &raw, None);
        assert_eq!(parsed, cold);
        assert_eq!(next, expected);
        assert_eq!(entries, all[usize::try_from(saved.entries).unwrap()..]);
        assert_eq!(next.malformed, 1);
        state = next;
    }
    assert_eq!(state.entries, 2);
}

#[test]
fn append_skips_a_boundary_that_depends_on_a_torn_header() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("s.jsonl");
    let prefix = lines(&[json!({"type":"message","message":{"role":"user","content":"first"}})]);
    let torn = json!({"type":"session","id":"s","parentSessionId":"old","isSubagent":true});
    write(&path, &format!("{prefix}{torn}"));
    let (source, raw) = only(Agent::Pi, &ctx);
    for emit_torn in [true, false] {
        let options = ParseOptions {
            emit_torn,
            ..ParseOptions::default()
        };
        let mut observer = AppendObserver::default();
        let (parsed, entries) = collect_with(source.as_ref(), &raw, &options, Some(&mut observer));
        let parsed = parsed.unwrap();
        assert!(parsed.torn);
        assert_eq!(parsed.session.parent.as_ref().unwrap().id, "old");
        assert_eq!(entries[0].origin, EntryOrigin::Subagent);
        assert_eq!(parsed.consumed, Some(prefix.len() as u64));
        assert_eq!(parsed.boundary_entries, Some(1));
        assert_eq!(parsed.boundary_session, None);
        assert_eq!(observer.finish(&parsed), None);
    }

    let replacement = json!({"type":"session","id":"s","parentSessionId":"new"});
    write(&path, &format!("{prefix}{replacement}\n"));
    let (cold, entries, state) = checkpoint(source.as_ref(), &raw, None);
    assert_eq!(cold.session.parent.as_ref().unwrap().id, "new");
    assert_eq!(entries[0].origin, EntryOrigin::Human);
    assert_eq!(state.session, cold.session);
}

#[test]
fn append_rejects_a_header_that_first_appears_after_the_saved_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("s.jsonl");
    write(
        &path,
        &lines(&[json!({"type":"message","message":{"role":"user","content":"first"}})]),
    );
    let (source, raw) = only(Agent::Pi, &ctx);
    let (first, entries, state) = checkpoint(source.as_ref(), &raw, None);
    assert_eq!(first.session.parent, None);
    assert_eq!(entries[0].origin, EntryOrigin::Human);

    append(
        &path,
        &lines(&[
            json!({"type":"session","id":"s","parentSessionId":"parent","isSubagent":true}),
            json!({"type":"message","message":{"role":"user","content":"second"}}),
        ]),
    );
    let (cold, entries) = parse(source.as_ref(), &raw);
    assert_eq!(cold.session.key, first.session.key);
    assert_eq!(cold.session.parent.unwrap().id, "parent");
    assert_eq!(entries[0].origin, EntryOrigin::Subagent);
    assert_eq!(entries[1].text, "second");
    for check in [PrefixCheck::Whole, PrefixCheck::Ends] {
        let mut observer = AppendObserver::resume(&state, check);
        let (result, emitted) =
            collect_with(source.as_ref(), &raw, &state.options(), Some(&mut observer));
        assert!(matches!(result, Err(Error::ResumeRejected)), "{result:?}");
        assert_eq!(emitted, []);
    }
}

#[test]
fn append_rejects_mismatched_options_counters_and_dependencies_before_emitting() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.droid_sessions.join("project/session.jsonl");
    write(&path, &fixture(Agent::Droid));
    let (source, raw) = only(Agent::Droid, &ctx);
    let (_, _, state) = checkpoint(source.as_ref(), &raw, None);
    append(&path, &fixture(Agent::Droid));
    let reject = |saved: &AppendState, options: ParseOptions| {
        let mut observer = AppendObserver::resume(saved, PrefixCheck::Whole);
        let (result, entries) = collect_with(source.as_ref(), &raw, &options, Some(&mut observer));
        assert!(matches!(result, Err(Error::ResumeRejected)), "{result:?}");
        assert_eq!(entries, []);
    };
    let mut mismatch = state.options();
    mismatch.start_index += 1;
    reject(&state, mismatch);
    reject(
        &state,
        ParseOptions {
            guard: None,
            ..state.options()
        },
    );
    for invalid in [
        AppendState {
            lines: state.lines + 1,
            ..state.clone()
        },
        AppendState {
            malformed: u64::MAX,
            ..state.clone()
        },
        AppendState {
            entries: u64::MAX,
            ..state.clone()
        },
        AppendState {
            chunks: vec![],
            ..state.clone()
        },
        AppendState {
            consumed: u64::MAX,
            ..state.clone()
        },
    ] {
        reject(&invalid, invalid.options());
        assert_eq!(invalid.checked_bytes(PrefixCheck::Whole), invalid.consumed);
        assert!(invalid.checked_bytes(PrefixCheck::Ends) <= 3 * PREFIX_CHUNK);
    }
    let mut observer = AppendObserver::resume(&state, PrefixCheck::Whole);
    let err = source
        .parse(&raw, &state.options(), Some(&mut observer), &mut |_| {
            Err(Error::Callback("stop".into()))
        })
        .unwrap_err();
    assert!(matches!(err, Error::Callback(message) if message.to_string() == "stop"));
    let settings = path.with_extension("settings.json");
    write(&settings, "{}");
    reject(&state, state.options());
    fs::remove_file(settings).unwrap();
    let replacement = path.with_extension("copy");
    fs::copy(&path, &replacement).unwrap();
    fs::rename(replacement, &path).unwrap();
    reject(&state, state.options());
}

#[test]
fn append_verifies_overlapping_tail_chunks_and_retains_skipped_digests() {
    use std::os::unix::fs::FileExt;
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.pi_sessions.join("session.jsonl");
    let mut text = fixture(Agent::Pi);
    text.push_str(&" ".repeat(usize::try_from(4 * PREFIX_CHUNK).unwrap() - text.len() - 1));
    text.push('\n');
    write(&path, &text);
    let (source, raw) = only(Agent::Pi, &ctx);
    let read = |previous| checkpoint(source.as_ref(), &raw, previous);
    let (_, _, aligned) = read(None);
    assert_eq!(aligned.checked_bytes(PrefixCheck::Ends), 2 * PREFIX_CHUNK);
    append(&path, "   \n");
    let (_, _, partial) = read(Some((&aligned, PrefixCheck::Ends)));
    assert_eq!(
        partial.checked_bytes(PrefixCheck::Ends),
        2 * PREFIX_CHUNK + 4
    );
    assert!(partial.spot_checked);
    append(&path, &fixture(Agent::Pi));
    let (_, _, grown) = read(Some((&partial, PrefixCheck::Ends)));
    assert!(grown.spot_checked);
    assert_eq!(read(Some((&grown, PrefixCheck::Whole))).2, read(None).2);
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    let verify = |state: &AppendState, check| {
        let mut observer = AppendObserver::resume(state, check);
        let (result, entries) =
            collect_with(source.as_ref(), &raw, &state.options(), Some(&mut observer));
        if result.is_err() {
            assert_eq!(entries, []);
        }
        result
    };
    for offset in [PREFIX_CHUNK - 1, 3 * PREFIX_CHUNK, 4 * PREFIX_CHUNK] {
        file.write_all_at(b"\t", offset).unwrap();
        assert!(matches!(
            verify(&partial, PrefixCheck::Ends),
            Err(Error::ResumeRejected)
        ));
        file.write_all_at(b" ", offset).unwrap();
    }
    file.write_all_at(b"\t", 2 * PREFIX_CHUNK).unwrap();
    let (_, _, resumed) = read(Some((&partial, PrefixCheck::Ends)));
    assert!(matches!(
        verify(&resumed, PrefixCheck::Whole),
        Err(Error::ResumeRejected)
    ));
}

#[test]
fn append_looks_up_codex_names_again_after_an_outage() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(
        &ctx.roots.codex_sessions.join("session.jsonl"),
        &fixture(Agent::Codex),
    );
    let names = &ctx.roots.codex_session_index;
    write(
        names,
        "{\"id\":\"codex-canonical\",\"thread_name\":\"Named\"}\n",
    );
    let (source, raw) = only(Agent::Codex, &ctx);
    let (first, _, state) = checkpoint(source.as_ref(), &raw, None);
    assert_eq!(first.session.title.as_deref(), Some("Named"));
    assert_eq!(state.session.title_origin, Some(TitleOrigin::Derived));
    fs::remove_file(names).unwrap();
    fs::create_dir(names).unwrap();
    let (failed, _, again) = checkpoint(source.as_ref(), &raw, Some((&state, PrefixCheck::Whole)));
    assert!(!failed.complete && failed.recheck);
    assert_eq!(failed.session, state.session);
    assert_eq!(again, state);
    fs::remove_dir(names).unwrap();
    write(
        names,
        "{\"id\":\"codex-canonical\",\"thread_name\":\"Recovered\"}\n",
    );
    let (recovered, _, next) =
        checkpoint(source.as_ref(), &raw, Some((&again, PrefixCheck::Whole)));
    assert!(recovered.complete);
    assert_eq!(recovered.session.title.as_deref(), Some("Recovered"));
    assert_eq!(next, state);
}
