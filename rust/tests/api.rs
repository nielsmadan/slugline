use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use slugline::{
    Agent, DiscoveryContext, EntryOrigin, Error, SessionKey, TAIL_CHECK_BYTES, TailCursor,
    TitleOrigin, discover, discover_agent, find_session, list_sessions, locate_session,
    read_from_offset, read_raw, read_session, resolve_roots,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

const NOW: i64 = 1_786_360_200_000;

fn context(base: &Path) -> DiscoveryContext {
    let env: BTreeMap<String, String> = [
        ("ANTIGRAVITY_APP_DATA_DIR", "antigravity"),
        ("CODEX_HOME", "codex"),
        ("CODEX_SESSIONS_DIR", "codex/sessions"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("CURSOR_DATA_DIR", "cursor-data"),
        ("CURSOR_CONFIG_DIR", "cursor-config"),
        ("DEVIN_SESSIONS_DIR", "devin"),
        ("CLAUDE_CONFIG_DIR", "claude"),
        ("FACTORY_HOME_OVERRIDE", "factory"),
        ("PI_CODING_AGENT_DIR", "pi"),
    ]
    .into_iter()
    .map(|(name, dir)| (name.into(), base.join(dir).to_string_lossy().into_owned()))
    .collect();
    DiscoveryContext::new(resolve_roots(base, &env).unwrap(), NOW)
}

fn lines(records: &[Value]) -> String {
    records.iter().map(|r| r.to_string() + "\n").collect()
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

fn claude_record(id: &str, uuid: &str, role: &str, text: &str) -> Value {
    json!({"type": role, "sessionId": id, "uuid": uuid, "timestamp": "2026-08-10T10:00:00Z", "message": {"role": role, "content": text}})
}

fn claude(ctx: &DiscoveryContext, id: &str, records: &[Value]) -> PathBuf {
    let path = ctx.roots.claude_projects.join(format!("-p/{id}.jsonl"));
    write(&path, &lines(records));
    path
}

fn pi(ctx: &DiscoveryContext, id: &str) -> PathBuf {
    let path = ctx.roots.pi_sessions.join(format!("--p--/2026_{id}.jsonl"));
    write(
        &path,
        &lines(&[
            json!({"type": "session", "id": id, "cwd": "/p"}),
            json!({"type": "message", "id": "m1", "message": {"role": "user", "content": "Pi prompt"}}),
        ]),
    );
    path
}

fn codex(ctx: &DiscoveryContext, id: &str) -> PathBuf {
    let path = ctx
        .roots
        .codex_sessions
        .join(format!("2026/08/10/rollout-{id}.jsonl"));
    write(
        &path,
        &lines(&[
            json!({"type": "session_meta", "payload": {"id": id, "source": "cli"}}),
            json!({"type": "response_item", "payload": {"type": "message", "role": "user", "content": "Codex prompt"}}),
        ]),
    );
    path
}

fn key(agent: Agent, id: &str) -> SessionKey {
    SessionKey {
        agent,
        id: id.into(),
    }
}

fn codes(diagnostics: &[slugline::Diagnostic]) -> Vec<(Option<Agent>, &str)> {
    diagnostics
        .iter()
        .map(|d| (d.agent, d.code.as_str()))
        .collect()
}

#[test]
fn missing_stores_are_empty_and_complete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for ctx in [&ctx, &ctx.clone().with_indexing()] {
        let list = list_sessions(ctx).unwrap();
        assert_eq!(list.complete_agents, Agent::ALL.into());
        assert_eq!(list.sessions, []);
        assert_eq!(list.diagnostics, []);
        for agent in Agent::ALL {
            let found = discover_agent(ctx, agent).unwrap();
            assert_eq!(found.complete_agents, [agent].into());
            assert!(found.sessions.is_empty());
            assert_eq!(found.diagnostics, []);
            let located = locate_session(ctx, &key(agent, "absent")).unwrap();
            assert!(located.complete, "{agent}: {:?}", located.diagnostics);
            assert!(located.raw.is_none());
            assert_eq!(located.diagnostics, []);
        }
    }
}

#[test]
fn invalid_or_unreadable_stores_are_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let roots = &ctx.roots;
    for (agent, path, database) in [
        (Agent::Antigravity, &roots.antigravity_data, false),
        (Agent::Claude, &roots.claude_projects, false),
        (Agent::Codex, &roots.codex_sessions, false),
        (Agent::Cursor, &roots.cursor_projects, false),
        (Agent::Devin, &roots.devin_sessions_db, true),
        (Agent::Droid, &roots.droid_sessions, false),
        (Agent::Opencode, &roots.opencode_db, true),
        (Agent::Pi, &roots.pi_sessions, false),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let check = || {
            let expected = [(Some(agent), "source_unavailable")];
            let found = discover_agent(&ctx, agent).unwrap();
            assert!(found.complete_agents.is_empty(), "{agent}");
            assert!(codes(&found.diagnostics).starts_with(&expected));
            let located = locate_session(&ctx, &key(agent, "absent")).unwrap();
            assert!(!located.complete, "{agent}");
            assert!(codes(&located.diagnostics).starts_with(&expected));
            let list = list_sessions(&ctx).unwrap();
            assert!(!list.complete_agents.contains(&agent), "{agent}");
            assert_eq!(list.diagnostics, found.diagnostics);
        };
        symlink(dir.path().join("absent"), path).unwrap();
        check();
        fs::remove_file(path).unwrap();
        if database {
            fs::create_dir(path).unwrap();
            check();
            fs::remove_dir(path).unwrap();
            fs::write(path, "").unwrap();
        } else {
            fs::write(path, "").unwrap();
            check();
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        check();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        if database {
            fs::remove_file(path).unwrap();
        } else {
            fs::remove_dir(path).unwrap();
        }
    }
}

#[test]
fn trailing_components_do_not_hide_dangling_store_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let pi = &ctx.roots.pi_sessions;
    let opencode = &ctx.roots.opencode_db;
    for path in [pi, opencode] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(dir.path().join("absent"), path).unwrap();
    }
    for suffix in ["", "."] {
        let mut ctx = ctx.clone();
        ctx.roots.pi_sessions = pi.join(suffix);
        ctx.roots.opencode_db = opencode.join(suffix);
        for agent in [Agent::Pi, Agent::Opencode] {
            let found = discover_agent(&ctx, agent).unwrap();
            assert_eq!(
                codes(&found.diagnostics),
                [(Some(agent), "source_unavailable")]
            );
            assert!(found.complete_agents.is_empty());
        }
    }
}

#[test]
fn stores_are_checked_independently_and_respect_exclusions() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let live = codex(&ctx, "x1");
    let archive_root = &ctx.roots.codex_archived_sessions;
    fs::create_dir(archive_root).unwrap();
    let archived = archive_root.join(live.file_name().unwrap());
    fs::rename(live, &archived).unwrap();
    fs::remove_dir_all(&ctx.roots.codex_sessions).unwrap();

    let check_archive = |ctx: &DiscoveryContext| {
        let found = discover_agent(ctx, Agent::Codex).unwrap();
        assert_eq!(found.complete_agents, [Agent::Codex].into());
        assert_eq!(found.diagnostics, []);
        assert_eq!(found.sessions[0].source, archived.to_string_lossy());
        let list = list_sessions(ctx).unwrap();
        assert!(list.sessions[0].archived);
    };
    check_archive(&ctx);

    fs::write(&ctx.roots.codex_sessions, "").unwrap();
    let found = discover_agent(&ctx, Agent::Codex).unwrap();
    assert_eq!(found.sessions[0].source, archived.to_string_lossy());
    assert_eq!(
        codes(&found.diagnostics),
        [(Some(Agent::Codex), "source_unavailable")]
    );
    let exclusions =
        slugline::Exclusions::new(BTreeSet::new(), [ctx.roots.codex_sessions.clone()]).unwrap();
    check_archive(&ctx.with_exclusions(exclusions));
}

#[test]
fn discover_merges_agents_with_missing_stores() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "Hi")]);
    pi(&ctx, "p1");
    let all = discover(&ctx).unwrap();
    assert_eq!(all.complete_agents, Agent::ALL.into());
    let keys: BTreeSet<_> = all.sessions.iter().map(|raw| raw.key.clone()).collect();
    assert_eq!(
        keys,
        [key(Agent::Claude, "c1"), key(Agent::Pi, "p1")].into()
    );
    assert_eq!(all.diagnostics, []);
    let one = discover_agent(&ctx, Agent::Pi).unwrap();
    assert_eq!(one.complete_agents, [Agent::Pi].into());
    assert_eq!(one.sessions.len(), 1);
    assert_eq!(one.diagnostics, []);
}

#[test]
fn list_sessions_parses_every_agent_and_sorts_by_key() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    claude(&ctx, "c2", &[claude_record("c2", "u1", "user", "Second")]);
    claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "First")]);
    pi(&ctx, "p1");
    codex(&ctx, "x1");
    let list = list_sessions(&ctx).unwrap();
    assert_eq!(list.schema_version, slugline::SCHEMA_VERSION);
    assert_eq!(list.complete_agents, Agent::ALL.into());
    assert_eq!(
        list.sessions
            .iter()
            .map(|s| (s.key.reference(), s.title.as_deref().unwrap_or("")))
            .collect::<Vec<_>>(),
        [
            ("claude:c1".to_owned(), "First"),
            ("claude:c2".to_owned(), "Second"),
            ("codex:x1".to_owned(), "Codex prompt"),
            ("pi:p1".to_owned(), "Pi prompt"),
        ]
    );
    assert_eq!(list.diagnostics, []);
}

#[test]
fn list_sessions_drops_agents_with_incomplete_or_changing_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let corrupt = claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "Fine")]);
    append(&corrupt, "{not json\n");
    claude(
        &ctx,
        "c2",
        &[claude_record("c2", "u1", "user", "Also fine")],
    );
    let changing = pi(&ctx, "p1");
    append(&changing, "{\"type\":\"mess");
    let fresh = DiscoveryContext::new(ctx.roots, mtime_ms(&changing) + 1_000);
    let discovered = discover(&fresh).unwrap();
    assert!(discovered.complete_agents.contains(&Agent::Claude));
    assert!(discovered.complete_agents.contains(&Agent::Pi));
    let list = list_sessions(&fresh).unwrap();
    assert!(!list.complete_agents.contains(&Agent::Claude));
    assert!(!list.complete_agents.contains(&Agent::Pi));
    assert_eq!(list.sessions.len(), 3);
    let mine: Vec<_> = list
        .diagnostics
        .iter()
        .filter(|d| matches!(d.agent, Some(Agent::Claude | Agent::Pi)))
        .map(|d| (d.agent, d.code.as_str(), d.source.clone().unwrap()))
        .collect();
    assert_eq!(
        mine,
        [
            (
                Some(Agent::Claude),
                "malformed_records",
                corrupt.to_string_lossy().into_owned()
            ),
            (
                Some(Agent::Pi),
                "session_changing",
                changing.to_string_lossy().into_owned()
            ),
        ]
    );
}

fn mtime_ms(path: &Path) -> i64 {
    let metadata = fs::metadata(path).unwrap();
    metadata.mtime() * 1000 + metadata.mtime_nsec() / 1_000_000
}

#[test]
fn find_and_read_distinguish_missing_from_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(
        &ctx,
        "c1",
        &[
            claude_record("c1", "u1", "user", "Read me"),
            claude_record("c1", "a1", "assistant", "Done"),
        ],
    );

    let found = find_session(&ctx, &key(Agent::Claude, "c1")).unwrap();
    assert!(found.complete);
    assert_eq!(found.raw.unwrap().source, path.to_string_lossy());

    let read = read_session(&ctx, &key(Agent::Claude, "c1")).unwrap();
    assert!(read.complete && read.diagnostics.is_empty());
    let transcript = read.transcript.unwrap();
    assert_eq!(transcript.schema_version, slugline::SCHEMA_VERSION);
    assert_eq!(transcript.session.title.as_deref(), Some("Read me"));
    assert_eq!(
        transcript
            .entries
            .iter()
            .map(|e| e.origin)
            .collect::<Vec<_>>(),
        [EntryOrigin::Human, EntryOrigin::Assistant]
    );
    assert_eq!(
        transcript.next_offset,
        Some(fs::metadata(&path).unwrap().len())
    );

    let missing = read_session(&ctx, &key(Agent::Claude, "absent")).unwrap();
    assert!(missing.transcript.is_none());
    assert!(missing.complete, "absence is authoritative");

    let other = claude(&ctx, "c2", &[claude_record("c2", "u1", "user", "Hidden")]);
    fs::set_permissions(&other, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = fs::read(&other).is_err();
    let incomplete = find_session(&ctx, &key(Agent::Claude, "absent")).unwrap();
    let still_found = read_session(&ctx, &key(Agent::Claude, "c1")).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(unreadable, "permission checks need a non-root user");
    {
        assert!(incomplete.raw.is_none());
        assert!(!incomplete.complete, "absence may be a read failure");
        assert_eq!(
            codes(&incomplete.diagnostics),
            [(Some(Agent::Claude), "source_unavailable")]
        );
        assert!(still_found.transcript.is_some());
        assert!(!still_found.complete);
    }
}

#[test]
fn read_session_merges_transcript_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "Fine")]);
    append(&path, "[1]\n");
    let read = read_session(&ctx, &key(Agent::Claude, "c1")).unwrap();
    assert!(!read.complete);
    let transcript = read.transcript.unwrap();
    assert!(!transcript.complete);
    assert_eq!(read.diagnostics, transcript.diagnostics);
    assert_eq!(
        codes(&read.diagnostics),
        [(Some(Agent::Claude), "malformed_records")]
    );
}

#[test]
fn read_raw_includes_a_valid_unterminated_final_line() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "One")]);
    let terminated = fs::metadata(&path).unwrap().len();
    append(
        &path,
        &claude_record("c1", "u2", "user", "Two (unterminated)").to_string(),
    );
    let raw = find_session(&ctx, &key(Agent::Claude, "c1"))
        .unwrap()
        .raw
        .unwrap();
    let transcript = read_raw(&ctx, &raw).unwrap();
    assert_eq!(transcript.entries.len(), 2);
    assert_eq!(transcript.next_offset, Some(terminated));
}

fn tail(path: &Path, cursor: &TailCursor, seed: Option<&slugline::Session>) -> slugline::TailRead {
    read_from_offset(Agent::Claude, path, cursor, seed, mtime_ms(path) + 1_000).unwrap()
}

const fn counters(cursor: &TailCursor) -> (u64, u64, u64, u64) {
    (cursor.offset, cursor.line, cursor.index, cursor.malformed)
}

fn prefix_digest(path: &Path, offset: u64) -> String {
    let bytes = fs::read(path).unwrap();
    let end = usize::try_from(offset).unwrap();
    let digest = Sha256::digest(&bytes[end.saturating_sub(TAIL_CHECK_BYTES)..end]);
    digest.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

#[test]
fn read_from_offset_follows_appends_and_keeps_counters() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "Start")]);
    let first = tail(&path, &TailCursor::default(), None);
    let metadata = fs::metadata(&path).unwrap();
    assert_eq!(
        (first.file_identity.dev, first.file_identity.ino),
        (metadata.dev(), metadata.ino())
    );
    assert_eq!(counters(&first.next_cursor), (metadata.len(), 1, 1, 0));
    assert_eq!(first.next_cursor.file_identity, Some(first.file_identity));
    assert_eq!(
        first.next_cursor.prefix_digest,
        Some(prefix_digest(&path, metadata.len()))
    );
    assert_eq!(first.session.title_origin, Some(TitleOrigin::Derived));

    append(
        &path,
        &lines(&[
            claude_record("c1", "u2", "user", "Second"),
            claude_record("c1", "a2", "assistant", "Answer"),
        ]),
    );
    let second = tail(&path, &first.next_cursor, Some(&first.session));
    assert_eq!(
        second.entries.iter().map(|e| e.index).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(second.session.title.as_deref(), Some("Start"));
    assert_eq!((second.next_cursor.line, second.next_cursor.index), (3, 3));

    let torn = claude_record("c1", "u3", "user", "Torn").to_string();
    let (head, rest) = torn.split_at(10);
    append(&path, &format!("{{oops\n{head}"));
    let third = tail(&path, &second.next_cursor, Some(&second.session));
    assert_eq!(third.entries, []);
    assert!(third.recheck);
    assert_eq!(
        counters(&third.next_cursor),
        (second.next_cursor.offset + 6, 4, 3, 1)
    );

    append(&path, &format!("{rest}\n"));
    let fourth = tail(&path, &third.next_cursor, Some(&third.session));
    assert_eq!(fourth.entries.len(), 1);
    assert_eq!(fourth.entries[0].text, "Torn");
    assert_eq!(fourth.entries[0].index, 3);
    let len = fs::metadata(&path).unwrap().len();
    assert_eq!(counters(&fourth.next_cursor), (len, 5, 4, 1));
    assert_eq!(
        fourth.next_cursor.prefix_digest,
        Some(prefix_digest(&path, len))
    );
    assert!(!fourth.complete);
    assert_eq!(
        codes(&fourth.diagnostics),
        [(Some(Agent::Claude), "malformed_records")]
    );
    assert_eq!(fourth.file_identity, first.file_identity);

    let unseeded = tail(&path, &first.next_cursor, None);
    assert_eq!(unseeded.session.title, None);
    assert_eq!(unseeded.entries.len(), 3);

    let restarted = tail(&path, &TailCursor::default(), Some(&fourth.session));
    assert_eq!(restarted.entries.len(), 4);
    assert_eq!(restarted.next_cursor, fourth.next_cursor);
}

#[test]
fn read_from_offset_rejects_bad_offsets_and_unsupported_sources() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(&ctx, "c1", &[claude_record("c1", "u1", "user", "Start")]);
    let len = fs::metadata(&path).unwrap().len();
    let read = |agent, path: &Path, cursor: TailCursor| {
        read_from_offset(agent, path, &cursor, None, NOW).unwrap_err()
    };

    assert!(matches!(
        read(Agent::Claude, &path, TailCursor::from_offset(3)),
        Error::InvalidArgument(message) if message.contains("newline boundary")
    ));
    assert!(matches!(
        read(Agent::Claude, &path, TailCursor::from_offset(len + 1)),
        Error::OffsetOutOfBounds { offset, len: found, .. } if offset == len + 1 && found == len
    ));
    let first = tail(&path, &TailCursor::default(), None);
    write(&path, "\n");
    assert!(matches!(
        read(Agent::Claude, &path, first.next_cursor),
        Error::OffsetOutOfBounds { .. }
    ));

    let zst = ctx.roots.codex_sessions.join("rollout-x.jsonl.zst");
    write(&zst, "");
    assert!(matches!(
        read(Agent::Codex, &zst, TailCursor::default()),
        Error::InvalidArgument(_)
    ));
    for agent in [Agent::Cursor, Agent::Devin, Agent::Opencode] {
        assert!(matches!(
            read(agent, &path, TailCursor::default()),
            Error::InvalidArgument(_)
        ));
    }

    let other = claude(&ctx, "c2", &[claude_record("c2", "u1", "user", "Other")]);
    let foreign = tail(&other, &TailCursor::default(), None);
    write(&path, &lines(&[claude_record("c1", "u1", "user", "Start")]));
    let mine = tail(&path, &TailCursor::default(), None);
    assert!(matches!(
        read_from_offset(
            Agent::Claude,
            &path,
            &mine.next_cursor,
            Some(&foreign.session),
            NOW
        ),
        Err(Error::ResumeRejected)
    ));
}

#[test]
fn read_from_offset_rejects_replaced_and_rewritten_transcripts() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let record = |text: &str| claude_record("c1", "u1", "user", text);
    let path = claude(&ctx, "c1", &[record("First prompt")]);
    let first = tail(&path, &TailCursor::default(), None);
    let replacement = lines(&[
        record("Other prompt"),
        claude_record("c1", "u2", "user", "Second"),
    ]);
    let rejected = |cursor: &TailCursor| {
        matches!(
            read_from_offset(Agent::Claude, &path, cursor, Some(&first.session), NOW),
            Err(Error::ResumeRejected)
        )
    };

    fs::remove_file(&path).unwrap();
    write(&path, &replacement);
    assert!(rejected(&first.next_cursor));
    let identity_only = TailCursor {
        prefix_digest: None,
        ..first.next_cursor.clone()
    };
    let current = fs::metadata(&path).unwrap();
    if (current.dev(), current.ino()) != (first.file_identity.dev, first.file_identity.ino) {
        assert!(rejected(&identity_only));
    }

    write(&path, &lines(&[record("Other prompt")]));
    let kept = tail(&path, &TailCursor::default(), None);
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all(replacement.replace("Other", "Third").as_bytes())
        .unwrap();
    assert!(rejected(&kept.next_cursor));
    let unchecked = TailCursor {
        prefix_digest: None,
        ..kept.next_cursor
    };
    assert!(!rejected(&unchecked));
}

#[test]
fn prefix_digests_carry_across_reads_longer_than_the_checked_window() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = claude(&ctx, "c1", &[claude_record("c1", "u0", "user", "Start")]);
    let first = tail(&path, &TailCursor::default(), None);
    let many: Vec<_> = (1..200)
        .map(|n| claude_record("c1", &format!("u{n}"), "user", &"x".repeat(n)))
        .collect();
    append(&path, &lines(&many));
    let long = tail(&path, &first.next_cursor, Some(&first.session));
    assert_eq!(long.entries.len(), many.len());
    let len = fs::metadata(&path).unwrap().len();
    assert!(len - first.next_cursor.offset > 2 * TAIL_CHECK_BYTES as u64);
    assert_eq!(
        long.next_cursor.prefix_digest,
        Some(prefix_digest(&path, len))
    );
    append(
        &path,
        &lines(&[claude_record("c1", "a1", "assistant", "Done")]),
    );
    let short = tail(&path, &long.next_cursor, Some(&long.session));
    assert_eq!(short.entries.len(), 1);
    let len = fs::metadata(&path).unwrap().len();
    assert_eq!(
        short.next_cursor.prefix_digest,
        Some(prefix_digest(&path, len))
    );
}
