use rusqlite::{Connection, params};
use serde_json::{Value, json};
use slugline::{
    Agent, DiscoveryContext, Entry, EntryOrigin, Error, Kind, Result, Searchable, SessionKey,
    TitleOrigin, resolve_roots,
    sources::{
        Discovery, DiscoveryLookup, FileIdentity, Fingerprint, KnownSource, ParseOptions,
        ParsedSession, RawSession, ResumeGuard, Source, fingerprint_paths, source_for,
        source_for_in, sqlite,
    },
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::SystemTime,
};

fn context(base: &Path) -> DiscoveryContext {
    let env: BTreeMap<String, String> = [
        ("ANTIGRAVITY_APP_DATA_DIR", "antigravity"),
        ("CODEX_HOME", "codex"),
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
    DiscoveryContext::new(resolve_roots(base, &env).unwrap(), 0)
}

fn an_hour_later(ctx: &DiscoveryContext, path: &Path) -> DiscoveryContext {
    use std::os::unix::fs::MetadataExt;
    let written = fs::metadata(path).unwrap();
    DiscoveryContext::new(
        ctx.roots.clone(),
        written.mtime() * 1000 + written.mtime_nsec() / 1_000_000 + 3_600_000,
    )
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn fixture(name: &str) -> String {
    fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn discover(source: &dyn Source, ctx: &DiscoveryContext) -> Discovery {
    source.discover(ctx).unwrap()
}

fn parse(source: &dyn Source, raw: &RawSession) -> (ParsedSession, Vec<Entry>) {
    let mut entries = Vec::new();
    let parsed = source
        .parse(raw, &ParseOptions::default(), None, &mut |entry| {
            entries.push(entry);
            Ok(())
        })
        .unwrap();
    (parsed, entries)
}

fn find<'a>(discovery: &'a Discovery, id: &str) -> &'a RawSession {
    discovery
        .sessions
        .iter()
        .find(|raw| raw.key.id == id)
        .unwrap_or_else(|| panic!("missing {id}: {:?}", discovery.diagnostics))
}

fn parsed(ctx: &DiscoveryContext, agent: Agent, id: &str) -> (ParsedSession, Vec<Entry>) {
    let source = source_for(ctx, agent).unwrap();
    let found = discover(source.as_ref(), ctx);
    parse(source.as_ref(), find(&found, id))
}

type Shape = (String, Kind, EntryOrigin, Option<String>, bool, String);

fn shape(entries: &[Entry]) -> Vec<Shape> {
    entries
        .iter()
        .map(|e| {
            (
                e.role.clone(),
                e.kind,
                e.origin,
                e.subtype.clone(),
                e.automated,
                e.text.clone(),
            )
        })
        .collect()
}

type Row<'a> = (&'a str, Kind, EntryOrigin, Option<&'a str>, bool, &'a str);

fn rows(expected: &[Row<'_>]) -> Vec<Shape> {
    expected
        .iter()
        .map(|(role, kind, origin, subtype, automated, text)| {
            (
                (*role).to_string(),
                *kind,
                *origin,
                subtype.map(str::to_string),
                *automated,
                (*text).to_string(),
            )
        })
        .collect()
}

fn texts(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.text.as_str()).collect()
}

fn offset_read(source: &dyn Source, raw: &RawSession) -> Result<ParsedSession> {
    source.parse(
        raw,
        &ParseOptions {
            start_offset: 1,
            ..ParseOptions::default()
        },
        None,
        &mut |_| Ok(()),
    )
}

#[derive(Default)]
struct Lookup {
    known: BTreeMap<String, KnownSource>,
    hashes: Option<BTreeMap<String, String>>,
    verified: RefCell<Vec<String>>,
}

impl Lookup {
    fn of(sessions: &[RawSession]) -> Self {
        Self {
            known: sessions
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
            ..Self::default()
        }
    }

    fn verifying(mut self, hashes: BTreeMap<String, String>) -> Self {
        self.hashes = Some(hashes);
        self
    }
}

impl DiscoveryLookup for Lookup {
    fn known(&self, source: &str) -> Option<KnownSource> {
        self.known.get(source).cloned()
    }
    fn reuse_snapshot(&self, source: &str, candidate: &KnownSource) -> bool {
        self.known.get(source) == Some(candidate)
    }
    fn verify_content(&self, source: &str, content_hash: &str) -> bool {
        self.verified.borrow_mut().push(source.into());
        self.hashes
            .as_ref()
            .and_then(|hashes| hashes.get(source))
            .is_some_and(|hash| hash == content_hash)
    }
    fn wants_content_verify(&self) -> bool {
        self.hashes.is_some()
    }
}

fn all_hashes(source: &dyn Source, discovery: &Discovery) -> BTreeMap<String, String> {
    let sessions: Vec<&RawSession> = discovery.sessions.iter().collect();
    source.content_hashes(&sessions).unwrap()
}

type FileState = (Vec<u8>, SystemTime, u32);

fn tree(root: &Path) -> BTreeMap<PathBuf, FileState> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                found.insert(
                    path.clone(),
                    (
                        fs::read(&path).unwrap(),
                        meta.modified().unwrap(),
                        meta.permissions().mode(),
                    ),
                );
            }
        }
    }
    found
}

fn wal_database(path: &Path) -> Connection {
    let database = Connection::open(path).unwrap();
    database
        .execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE items(id INTEGER PRIMARY KEY);
            INSERT INTO items VALUES(1),(2),(3);",
        )
        .unwrap();
    database
}

fn files(database: &Path) -> Vec<Option<Vec<u8>>> {
    sqlite::dependencies(database)
        .into_iter()
        .map(|path| fs::read(path).ok())
        .collect()
}

#[test]
fn wal_snapshot_preserves_sources_and_restricts_private_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let _writer = wal_database(&path);
    let original = files(&path);
    let (snapshot, _) = sqlite::snapshot(&path).unwrap();
    assert_eq!(
        fs::metadata(snapshot.directory.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!sqlite::dependencies(&snapshot.database)[2].exists());
    let private = sqlite::open(&snapshot).unwrap();
    assert_eq!(
        private
            .query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert_eq!(
        private
            .query_row("PRAGMA query_only", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(private.execute("DELETE FROM items", []).is_err());
    for entry in fs::read_dir(snapshot.directory.path()).unwrap() {
        assert_eq!(
            entry.unwrap().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(private);
    let private_path = snapshot.directory.path().to_path_buf();
    drop(snapshot);
    assert_eq!(files(&path), original);
    assert!(!private_path.exists());
}

#[test]
fn snapshot_copies_are_private_and_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let _writer = wal_database(&path);
    let sources = sqlite::dependencies(&path);
    assert!(fs::metadata(&sources[1]).unwrap().len() > 0);
    let (snapshot, _) = sqlite::snapshot(&path).unwrap();
    for (source, copy) in sources
        .iter()
        .zip(sqlite::dependencies(&snapshot.database))
        .take(2)
    {
        assert_eq!(fs::read(&copy).unwrap(), fs::read(source).unwrap());
        assert_eq!(
            fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn snapshots_support_wal_without_source_shm_and_readonly_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let _writer = wal_database(&path);
    let dest = dir.path().join("readonly/source.db");
    fs::create_dir(dest.parent().unwrap()).unwrap();
    for (source, target) in sqlite::dependencies(&path)
        .iter()
        .zip(sqlite::dependencies(&dest))
        .take(2)
    {
        fs::copy(source, &target).unwrap();
        fs::set_permissions(target, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let before = tree(dest.parent().unwrap());
    let (snapshot, _) = sqlite::snapshot(&dest).unwrap();
    let private = sqlite::open(&snapshot).unwrap();
    assert_eq!(
        private
            .query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    drop(private);
    drop(snapshot);
    assert_eq!(tree(dest.parent().unwrap()), before);
}

#[test]
fn clean_rollback_database_creates_no_source_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE events(value); INSERT INTO events VALUES(42);")
        .unwrap();
    let before = tree(dir.path());
    let (snapshot, _) = sqlite::snapshot(&path).unwrap();
    assert_eq!(
        sqlite::open(&snapshot)
            .unwrap()
            .query_row("SELECT value FROM events", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        42
    );
    drop(snapshot);
    assert_eq!(tree(dir.path()), before);
}

#[test]
fn active_journals_and_symlink_dependencies_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE events(value);")
        .unwrap();
    let journal = sqlite::dependencies(&path)[3].clone();
    fs::write(&journal, b"unknown recovery journal").unwrap();
    let before = files(&path);
    assert!(sqlite::snapshot(&path).is_err());
    assert_eq!(files(&path), before);
    fs::remove_file(journal).unwrap();
    let linked = dir.path().join("alias.db");
    symlink(&path, &linked).unwrap();
    assert!(sqlite::snapshot(&linked).is_err());
    let wal = sqlite::dependencies(&path)[1].clone();
    symlink(&path, wal).unwrap();
    assert!(sqlite::snapshot(&path).is_err());
}

#[test]
fn staged_sources_snapshot_inside_the_private_staging_directory() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    opencode_session(&opencode_store(&ctx), "main", "staged prompt");
    let staging = dir.path().join("staging");
    fs::create_dir(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    let source = source_for_in(&ctx, Agent::Opencode, &staging).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let snapshot = found.sessions[0].snapshot.as_ref().unwrap();
    assert!(snapshot.database.starts_with(&staging));
    assert_eq!(
        texts(&parse(source.as_ref(), &found.sessions[0]).1),
        ["staged prompt"]
    );
}

#[test]
fn readers_leave_every_store_file_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (_, meta) = cursor(&ctx, "main");
    drop(cursor_store(&meta, &json!({"name":"Store title"})));
    let devin = devin_store(&ctx);
    main_session(&devin, "main");
    devin
        .execute(
            "INSERT INTO subagent_heads VALUES('main', 'agent1', 22, 1786356250)",
            [],
        )
        .unwrap();
    let opencode = opencode_store(&ctx);
    mapping_session(&opencode);
    antigravity_store(&ctx, "main");
    let before = tree(dir.path());
    for agent in [
        Agent::Cursor,
        Agent::Devin,
        Agent::Opencode,
        Agent::Antigravity,
    ] {
        let source = source_for(&ctx, agent).unwrap();
        let found = discover(source.as_ref(), &ctx);
        assert!(found.complete_agents.contains(&agent), "{agent}");
        for raw in &found.sessions {
            let (parsed, entries) = parse(source.as_ref(), raw);
            assert!(parsed.complete, "{agent}: {:?}", parsed.diagnostics);
            assert!(parsed.entries > 0 && parsed.entries == entries.len() as u64);
        }
        all_hashes(source.as_ref(), &found);
        let reused = source
            .discover_with(&ctx, Some(&Lookup::of(&found.sessions)))
            .unwrap();
        for raw in &reused.sessions {
            parse(source.as_ref(), raw);
        }
    }
    assert_eq!(tree(dir.path()), before);
}

#[test]
fn sqlite_backed_readers_reject_offset_reads() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    cursor(&ctx, "main");
    devin_session(&devin_store(&ctx), "main", "prompt");
    opencode_session(&opencode_store(&ctx), "main", "prompt");
    antigravity_store(&ctx, "main");
    for agent in [
        Agent::Cursor,
        Agent::Devin,
        Agent::Opencode,
        Agent::Antigravity,
    ] {
        let source = source_for(&ctx, agent).unwrap();
        let found = discover(source.as_ref(), &ctx);
        let raw = &found.sessions[0];
        assert!(
            matches!(
                offset_read(source.as_ref(), raw),
                Err(Error::InvalidArgument(_))
            ),
            "{agent}"
        );
        let seeded = source.parse(
            raw,
            &ParseOptions {
                start_index: 2,
                ..ParseOptions::default()
            },
            None,
            &mut |_| Ok(()),
        );
        assert!(matches!(seeded, Err(Error::InvalidArgument(_))), "{agent}");
        let (parsed, entries) = parse(source.as_ref(), raw);
        assert_eq!((parsed.consumed, parsed.lines), (None, None), "{agent}");
        assert_eq!(parsed.entries, entries.len() as u64, "{agent}");
    }
}

const NATIVE_PROMPT: &str = "080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074";
const NATIVE_ANSWER: &str = "080f20032a080a0608a1c2e6d306a2010f0a0d6e617469766520616e73776572";

fn antigravity_store(ctx: &DiscoveryContext, id: &str) -> PathBuf {
    let root = &ctx.roots.antigravity_data;
    fs::create_dir_all(root.join("brain")).unwrap();
    Connection::open(root.join("conversation_summaries.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, \
             title TEXT NOT NULL DEFAULT '', workspace_uris TEXT NOT NULL DEFAULT '', \
             step_count INTEGER, parent_conversation_id TEXT NOT NULL DEFAULT ''); \
             INSERT INTO conversation_summaries VALUES ('main', 'Native title', '', 2, '');",
        )
        .unwrap();
    let path = root.join("conversations").join(format!("{id}.db"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER NOT NULL, \
             status INTEGER NOT NULL, metadata BLOB, error_details BLOB, step_payload BLOB, \
             step_format INTEGER); \
             INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, X'{NATIVE_PROMPT}', 0); \
             INSERT INTO steps VALUES (1, 15, 3, NULL, NULL, X'{NATIVE_ANSWER}', 0);"
        ))
        .unwrap();
    path
}

#[test]
fn antigravity_native_sessions_are_read_whole_and_drift_with_their_database() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let database = antigravity_store(&ctx, "main");
    let source = source_for(&ctx, Agent::Antigravity).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let raw = find(&found, "main");
    assert_eq!(source.transcript(raw), None);
    assert_eq!(
        texts(&parse(source.as_ref(), raw).1),
        ["native prompt", "native answer"]
    );
    let guarded = source.parse(
        raw,
        &ParseOptions {
            guard: Some(ResumeGuard {
                key: raw.key.clone(),
                identity: FileIdentity { dev: 0, ino: 0 },
                companions: String::new(),
            }),
            ..ParseOptions::default()
        },
        None,
        &mut |_| Ok(()),
    );
    assert!(matches!(guarded, Err(Error::ResumeRejected)));
    assert!(!source.drifted(raw));
    Connection::open(&database)
        .unwrap()
        .execute("DELETE FROM steps WHERE idx = 1", [])
        .unwrap();
    assert!(source.drifted(raw));
}

#[test]
fn antigravity_native_conversations_beat_archived_exports() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let database = antigravity_store(&ctx, "main");
    write(
        &ctx.roots
            .archive
            .as_ref()
            .unwrap()
            .join("antigravity/main.jsonl"),
        "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\
         \"status\":\"DONE\",\"created_at\":\"2026-08-10T10:00:00Z\",\
         \"content\":\"archived prompt\"}\n",
    );
    let source = source_for(&ctx, Agent::Antigravity).unwrap();
    let found = discover(source.as_ref(), &ctx);
    assert_eq!(found.sessions.len(), 1);
    assert_eq!(found.sessions[0].source, database.to_string_lossy());
    assert_eq!(
        texts(&parse(source.as_ref(), &found.sessions[0]).1),
        ["native prompt", "native answer"]
    );
}

#[test]
fn antigravity_reports_conversations_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let database = antigravity_store(&ctx, "main");
    let root = &ctx.roots.antigravity_data;
    let conversations = root.join("conversations");
    write(&conversations.join("legacy.pb"), "legacy");
    write(&conversations.join("bad id.db"), "not a conversation");
    write(&conversations.join("notes.txt"), "not a conversation");
    symlink(&database, conversations.join("link.db")).unwrap();
    let source = source_for(&ctx, Agent::Antigravity).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let ids: Vec<_> = found
        .sessions
        .iter()
        .map(|raw| raw.key.id.as_str())
        .collect();
    assert_eq!(ids, ["main"]);
    let mut problems: Vec<_> = found
        .diagnostics
        .iter()
        .map(|diag| (diag.code.as_str(), diag.source.clone().unwrap()))
        .collect();
    problems.sort();
    let at = |name: &str| conversations.join(name).to_string_lossy().into_owned();
    assert_eq!(
        problems,
        [
            ("source_unavailable", at("bad id.db")),
            ("source_unavailable", at("link.db")),
            ("unsupported_transcript", at("legacy.pb")),
        ]
    );
    assert!(found.complete_agents.is_empty());

    fs::remove_file(conversations.join("bad id.db")).unwrap();
    fs::remove_file(conversations.join("link.db")).unwrap();
    write(
        &root.join("brain/legacy/.system_generated/logs/transcript_full.jsonl"),
        "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\
         \"status\":\"DONE\",\"created_at\":\"2026-08-10T10:00:00Z\",\"content\":\"exported\"}\n",
    );
    fs::create_dir(conversations.join("legacy.db")).unwrap();
    let found = discover(source.as_ref(), &ctx);
    assert_eq!(found.diagnostics, []);
    let (parsed, _) = parse(source.as_ref(), find(&found, "legacy"));
    assert_eq!(
        parsed
            .diagnostics
            .iter()
            .map(|diag| (diag.code.as_str(), diag.source.clone().unwrap()))
            .collect::<Vec<_>>(),
        [("source_unavailable", at("legacy.db"))]
    );
    let ids: Vec<_> = found
        .sessions
        .iter()
        .map(|raw| raw.key.id.as_str())
        .collect();
    assert_eq!(ids, ["legacy", "main"]);
    assert!(found.complete_agents.contains(&Agent::Antigravity));
}

#[test]
fn antigravity_unsnapshottable_native_conversations_fall_back_and_ask_for_a_recheck() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let database = antigravity_store(&ctx, "main");
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/main/.system_generated/logs/transcript_full.jsonl"),
        "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\
         \"status\":\"DONE\",\"created_at\":\"2026-08-10T10:00:00Z\",\"content\":\"exported prompt\"}\n",
    );
    let source = source_for(&ctx, Agent::Antigravity).unwrap();
    let found = discover(source.as_ref(), &ctx);
    fs::set_permissions(&database, fs::Permissions::from_mode(0o000)).unwrap();
    let (parsed, entries) = parse(source.as_ref(), find(&found, "main"));
    fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
    let export = ctx
        .roots
        .antigravity_data
        .join("brain/main/.system_generated/logs/transcript_full.jsonl");
    assert_eq!(texts(&entries), ["exported prompt"]);
    assert!(parsed.recheck);
    assert_eq!(
        parsed
            .diagnostics
            .iter()
            .map(|diag| (diag.code.as_str(), diag.source.clone().unwrap()))
            .collect::<Vec<_>>(),
        [
            (
                "unsupported_transcript",
                export.to_string_lossy().into_owned()
            ),
            (
                "source_unavailable",
                database.to_string_lossy().into_owned()
            ),
        ]
    );
}

#[test]
fn antigravity_sessions_drift_with_their_export_logs_and_workspace_mappings() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    antigravity_store(&ctx, "main");
    let root = ctx.roots.antigravity_data.clone();
    let logs = root.join("brain/main/.system_generated/logs");
    write(
        &logs.join("transcript_full.jsonl"),
        "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\
         \"status\":\"DONE\",\"created_at\":\"2026-08-10T10:00:00Z\",\"content\":\"native prompt\"}\n",
    );
    let source = source_for(&ctx, Agent::Antigravity).unwrap();
    for changed in [
        logs.join("transcript.jsonl"),
        root.join("history.jsonl"),
        root.join("cache/last_conversations.json"),
    ] {
        let found = discover(source.as_ref(), &ctx);
        let raw = find(&found, "main");
        assert!(!source.drifted(raw));
        write(&changed, "{}\n");
        assert!(source.drifted(raw), "{}", changed.display());
    }
}

fn cursor(ctx: &DiscoveryContext, id: &str) -> (PathBuf, PathBuf) {
    let transcript = ctx
        .roots
        .cursor_projects
        .join(format!("lossy-slug/agent-transcripts/{id}/{id}.jsonl"));
    write(&transcript, &fixture("jsonl/cursor.jsonl"));
    let meta = ctx.roots.cursor_chats.join(format!("hash/{id}/meta.json"));
    write(
        &meta,
        &json!({"cwd":"/fixture/project", "title":"Cursor title", "createdAtMs":1_786_356_360_000_i64,"updatedAtMs":1_786_356_480_000_i64}).to_string(),
    );
    (transcript, meta)
}

fn cursor_store(meta: &Path, value: &Value) -> Connection {
    let connection = Connection::open(meta.with_file_name("store.db")).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);",
        )
        .unwrap();
    connection
        .execute("INSERT INTO meta VALUES('0', ?)", [hex(value)])
        .unwrap();
    connection
}

fn hex(value: &Value) -> String {
    value
        .to_string()
        .bytes()
        .fold(String::new(), |mut hex, byte| {
            use std::fmt::Write;
            write!(hex, "{byte:02x}").unwrap();
            hex
        })
}

fn cursor_hidden(ctx: &DiscoveryContext, raw: &RawSession, path: &Path) {
    let list = slugline::Exclusions::new(BTreeSet::new(), [path.to_owned()]).unwrap();
    let ctx = ctx.clone().with_exclusions(list.clone());
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = source.inventory(&ctx, None, Some(&raw.key)).unwrap();
    assert_eq!(found.matches.entries, list);
    assert!(found.discovery.sessions.is_empty());
    assert!(found.discovery.complete_agents.contains(&Agent::Cursor));
    assert!(
        slugline::read_session(&ctx, &raw.key)
            .unwrap()
            .transcript
            .is_none()
    );
    assert!(source.drifted(raw));
    assert!(matches!(
        slugline::read_raw(&ctx, raw),
        Err(Error::Excluded(_))
    ));
    assert!(matches!(
        source.parse(raw, &ParseOptions::default(), None, &mut |_| panic!(
            "excluded entry"
        )),
        Err(Error::Excluded(_))
    ));
}

#[test]
fn cursor_listed_lookup_needs_no_store() {
    let dir = tempfile::tempdir().unwrap();
    let key = SessionKey {
        agent: Agent::Cursor,
        id: "listed".into(),
    };
    let list = slugline::Exclusions::new(BTreeSet::from([key.clone()]), []).unwrap();
    let ctx = context(dir.path()).with_exclusions(list.clone());
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = source.inventory(&ctx, None, Some(&key)).unwrap();
    assert_eq!(found.matches.entries, list);
    assert!(found.discovery.sessions.is_empty());
    assert!(found.discovery.complete_agents.contains(&Agent::Cursor));
    assert_eq!(found.discovery.diagnostics, [] as [slugline::Diagnostic; 0]);
}

#[test]
fn cursor_child_keeps_its_store_and_checks_missing_parent_before_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (main, meta) = cursor(&ctx, "main");
    let child = main.parent().unwrap().join("subagents/child.jsonl");
    write(&child, &fixture("jsonl/cursor.jsonl"));
    fs::remove_dir_all(meta.parent().unwrap()).unwrap();
    let own = ctx.roots.cursor_chats.join("hash/child/meta.json");
    fs::create_dir_all(own.parent().unwrap()).unwrap();
    drop(cursor_store(&own, &json!({"name":"Store child"})));
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let raw = find(&found, "child");
    assert_eq!(raw.dependencies[1], own);
    assert_eq!(raw.dependencies[2], own);
    let absent = ctx.roots.cursor_chats.join("main/meta.json");
    assert_eq!(
        parse(source.as_ref(), raw).0.session.title.as_deref(),
        Some("Store child")
    );
    for path in [
        &child,
        &own,
        &absent,
        &raw.dependencies[3],
        &raw.dependencies[4],
    ] {
        cursor_hidden(&ctx, raw, path);
    }
    write(&own, r#"{"cwd":"/child"}"#);
    let fallback = slugline::locate_session(&ctx, &raw.key).unwrap();
    assert!(fallback.complete);
    let parsed = slugline::read_raw(&ctx, &fallback.raw.unwrap()).unwrap();
    assert_eq!(parsed.session.cwd, Some("/child".into()));
    fs::create_dir_all(meta.parent().unwrap()).unwrap();
    let missing = slugline::locate_session(&ctx, &raw.key).unwrap();
    assert!(missing.complete);
    let missing = missing.raw.unwrap();
    assert_eq!(missing.dependencies[2], meta);
    let parsed = slugline::read_raw(&ctx, &missing).unwrap();
    assert_eq!(parsed.session.cwd, Some("/child".into()));
    assert!(parsed.complete);
    write(&meta, "{}");
    assert!(source.drifted(&missing));
    cursor_hidden(&ctx, raw, &meta);
    cursor_hidden(&ctx, raw, meta.parent().unwrap());
    cursor_hidden(&ctx, raw, meta.parent().unwrap().parent().unwrap());
    let alias = dir.path().join("title-alias");
    symlink(&meta, &alias).unwrap();
    cursor_hidden(&ctx, raw, &alias);
}

#[test]
fn cursor_checks_archived_companions_before_using_a_known_source() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (live, _) = cursor(&ctx, "live");
    write(&live.with_file_name("damaged.txt"), "legacy");
    let path = ctx.roots.archive.as_ref().unwrap().join("cursor/old.jsonl");
    write(&path, &fixture("jsonl/cursor.jsonl"));
    let meta = path.with_extension("").join("meta.json");
    write(&meta, "{}");
    drop(cursor_store(&meta, &json!({"name":"Stored"})));
    let key = SessionKey {
        agent: Agent::Cursor,
        id: "old".into(),
    };
    let found = slugline::locate_session(&ctx, &key).unwrap();
    assert!(found.complete);
    let raw = found.raw.unwrap();
    for companion in [
        &meta,
        &raw.dependencies[3],
        &raw.dependencies[5],
        &path.with_extension("settings.json"),
    ] {
        cursor_hidden(&ctx, &raw, companion);
    }
    let ctx = ctx.with_exclusions(
        slugline::Exclusions::new(BTreeSet::new(), [raw.dependencies[3].clone()]).unwrap(),
    );
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = source
        .inventory(&ctx, Some(&Lookup::of(&[raw])), Some(&key))
        .unwrap();
    assert!(found.discovery.sessions.is_empty());
    assert!(found.matches.left_out);
}

#[test]
fn cursor_rejects_displaced_snapshot_and_case_changed_key_under_exclusions() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    for id in ["first", "second"] {
        let (_, meta) = cursor(&ctx, id);
        drop(cursor_store(&meta, &json!({"name":id})));
    }
    let ctx = ctx.with_exclusions(
        slugline::Exclusions::new(BTreeSet::new(), [dir.path().join("unrelated")]).unwrap(),
    );
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let mut raw = find(&found, "first").clone();
    assert!(slugline::read_raw(&ctx, &raw).unwrap().complete);
    raw.snapshot = find(&found, "second").snapshot.clone();
    assert!(slugline::read_raw(&ctx, &raw).is_err());
    assert!(source.drifted(&raw));
    raw.snapshot = None;
    raw.key.id = "FIRST".into();
    assert!(slugline::read_raw(&ctx, &raw).is_err());
}

#[test]
fn cursor_matches_the_reference_golden() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    cursor(&ctx, "main");
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let discovery = discover(source.as_ref(), &ctx);
    assert_eq!(discovery.complete_agents, [Agent::Cursor].into());
    let (parsed, entries) = parse(source.as_ref(), &discovery.sessions[0]);
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(parsed.session.cwd, Some("/fixture/project".into()));
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Native));
    assert_eq!(
        (parsed.consumed, parsed.content_hash.as_ref()),
        (None, None)
    );
    assert_eq!(parsed.entries, 3);
    assert!(entries.iter().all(|e| e.session == parsed.session.key));
    assert!(entries.iter().all(|e| e.searchable == Searchable::Text));
    assert_eq!(
        entries.iter().map(|e| e.origin).collect::<Vec<_>>(),
        [
            EntryOrigin::Human,
            EntryOrigin::Assistant,
            EntryOrigin::ToolCall
        ]
    );
    assert_eq!(
        entries
            .iter()
            .map(|e| e.source_id.as_str())
            .collect::<Vec<_>>(),
        ["line:1:0", "line:2:0", "line:2:1"]
    );
    let actual: Vec<_> = entries
        .iter()
        .map(|e| json!({"role":e.role,"kind":e.kind,"text":e.text,"timestamp":e.timestamp}))
        .collect();
    let golden: Vec<Value> = serde_json::from_str(&fixture("jsonl/cursor.golden.json")).unwrap();
    assert_eq!(actual, golden);
    assert_eq!(
        parse(source.as_ref(), &discovery.sessions[0]),
        (parsed, entries)
    );
}

#[test]
fn cursor_user_wrappers_split_into_their_own_entries() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, _) = cursor(&ctx, "main");
    fs::remove_file(ctx.roots.cursor_chats.join("hash/main/meta.json")).unwrap();
    write(
        &transcript,
        &(json!({"role":"user","message":{"content":[{"type":"text","text":"<user_query>\n<system-reminder>context</system-reminder>\nReal question\n</user_query>"}]}}).to_string() + "\n"),
    );
    let (parsed, entries) = parsed(&ctx, Agent::Cursor, "main");
    assert_eq!(parsed.session.title.as_deref(), Some("Real question"));
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "user",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder"),
                true,
                "context"
            ),
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "Real question"
            ),
        ])
    );
    assert_eq!(entries[1].source_id, "line:1:0.1");
}

#[test]
fn cursor_inherits_child_cwd_and_preserves_missing_companion_state() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, meta) = cursor(&ctx, "main");
    let child = transcript.parent().unwrap().join("subagents/child.jsonl");
    write(
        &child,
        "{\"role\":\"user\",\"message\":{\"content\":\"child prompt\"}}\n",
    );
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let first = discover(source.as_ref(), &ctx);
    assert_eq!(first.sessions.len(), 2);
    let (parsed, entries) = parse(source.as_ref(), find(&first, "child"));
    assert!(parsed.complete);
    assert_eq!(parsed.session.cwd, Some("/fixture/project".into()));
    assert_eq!(parsed.session.parent.unwrap().id, "main");
    assert_eq!(parsed.session.title.as_deref(), Some("child prompt"));
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
    assert!(entries[0].automated);
    assert_eq!(entries[0].origin, EntryOrigin::Subagent);
    fs::remove_file(meta).unwrap();
    let missing = discover(source.as_ref(), &ctx);
    assert!(missing.complete_agents.is_empty());
    let (parsed, entries) = parse(source.as_ref(), find(&missing, "main"));
    assert!(!parsed.complete);
    assert_eq!(parsed.session.cwd, None);
    assert_eq!(entries[0].text, "needle cursor café 🦀");
    assert_eq!(entries[0].origin, EntryOrigin::Human);
}

#[test]
fn cursor_lookup_skips_snapshots_and_metadata_or_database_changes_refresh_flags() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (_, meta) = cursor(&ctx, "main");
    let writer = cursor_store(&meta, &json!({"name":"Store title"}));
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let first = discover(source.as_ref(), &ctx);
    assert!(first.sessions[0].snapshot.is_some());
    assert!(!source.drifted(&first.sessions[0]));
    assert!(!parse(source.as_ref(), &first.sessions[0]).1[0].automated);
    let unchanged = source
        .discover_with(&ctx, Some(&Lookup::of(&first.sessions)))
        .unwrap();
    assert!(unchanged.sessions[0].snapshot.is_none());
    assert_eq!(
        parse(source.as_ref(), &unchanged.sessions[0]),
        parse(source.as_ref(), &first.sessions[0])
    );
    writer
        .execute(
            "UPDATE meta SET value=? WHERE key='0'",
            [hex(&json!({"name":"Store title", "subagentInfo":{}}))],
        )
        .unwrap();
    assert!(source.drifted(&first.sessions[0]));
    let changed = source
        .discover_with(&ctx, Some(&Lookup::of(&first.sessions)))
        .unwrap();
    assert!(changed.sessions[0].snapshot.is_some());
    assert_ne!(
        first.sessions[0].fingerprint,
        changed.sessions[0].fingerprint
    );
    let (parsed, entries) = parse(source.as_ref(), &changed.sessions[0]);
    assert_eq!(parsed.session.parent, None);
    assert!(entries.iter().all(|e| e.automated));
    assert_eq!(entries[0].origin, EntryOrigin::Subagent);
    assert_eq!(entries[1].origin, EntryOrigin::Assistant);
    let before = files(&meta.with_file_name("store.db"));
    write(
        &meta,
        "{\"cwd\":\"/new/location\",\"title\":\"Changed title\"}",
    );
    let renamed = source
        .discover_with(&ctx, Some(&Lookup::of(&changed.sessions)))
        .unwrap();
    let parsed = parse(source.as_ref(), &renamed.sessions[0]).0;
    assert_eq!(parsed.session.title.as_deref(), Some("Changed title"));
    assert_eq!(parsed.session.cwd, Some("/new/location".into()));
    assert_eq!(files(&meta.with_file_name("store.db")), before);
}

#[test]
fn cursor_known_archived_transcripts_skip_sniffing() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let archived = ctx.roots.archive.clone().unwrap().join("cursor/old.jsonl");
    write(&archived, "{\"type\":\"turn_ended\"}\n");
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    fs::create_dir_all(&ctx.roots.cursor_projects).unwrap();
    fs::create_dir_all(&ctx.roots.cursor_chats).unwrap();
    assert!(discover(source.as_ref(), &ctx).sessions.is_empty());
    let own = archived.with_extension("").join("meta.json");
    let dependencies: Vec<PathBuf> = [archived.clone(), own.clone(), own.clone()]
        .into_iter()
        .chain(sqlite::dependencies(&own.with_file_name("store.db")))
        .collect();
    let known = KnownSource {
        key: SessionKey {
            agent: Agent::Cursor,
            id: "old".into(),
        },
        dependencies: dependencies.clone(),
        fingerprint: fingerprint_paths(&dependencies).unwrap(),
    };
    let lookup = Lookup {
        known: BTreeMap::from([(archived.to_string_lossy().into_owned(), known)]),
        ..Lookup::default()
    };
    let found = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert_eq!(found.sessions.len(), 1);
    assert_eq!(found.sessions[0].dependencies, dependencies);
    assert_eq!(
        source.transcript(&found.sessions[0]),
        Some(archived.as_path())
    );
}

#[test]
fn cursor_partial_transcripts_and_metadata_errors_are_sanitized() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, meta) = cursor(&ctx, "main");
    let writer = cursor_store(&meta, &json!({"name":"title"}));
    writer
        .execute("UPDATE meta SET value='private invalid hex'", [])
        .unwrap();
    write(
        &transcript,
        &format!("{}{{\"private incomplete", fixture("jsonl/cursor.jsonl")),
    );
    let ctx = an_hour_later(&ctx, &transcript);
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let discovery = discover(source.as_ref(), &ctx);
    let (parsed, entries) = parse(source.as_ref(), &discovery.sessions[0]);
    assert_eq!(entries.len(), 3);
    assert!(!parsed.complete);
    assert!(parsed.recheck);
    assert_eq!(
        parsed
            .diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>(),
        ["metadata_unavailable", "malformed_records"]
    );
    assert!(
        parsed
            .diagnostics
            .iter()
            .all(|d| !d.message.contains("private"))
    );
}

#[test]
fn unsupported_cursor_text_is_reported_and_transcript_symlinks_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, _) = cursor(&ctx, "main");
    write(&transcript.with_extension("txt"), "user:\nlegacy data");
    symlink(&transcript, transcript.with_file_name("alias.jsonl")).unwrap();
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let discovery = discover(source.as_ref(), &ctx);
    assert_eq!(discovery.sessions.len(), 1);
    assert!(discovery.complete_agents.is_empty());
    assert_eq!(discovery.diagnostics[0].code, "unsupported_transcript");
}

#[test]
fn cursor_wrapper_parses_full_month_negative_offsets_and_utc() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, _) = cursor(&ctx, "main");
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    for (time, expected) in [
        (
            "November 16, 2026, 1:23 AM (UTC-5:30)",
            "2026-11-16T06:53:00Z",
        ),
        ("Nov 16, 2026, 1:23 PM (UTC)", "2026-11-16T13:23:00Z"),
    ] {
        write(
            &transcript,
            &json!({"role":"user","message":{"content":format!("<timestamp>{time}</timestamp>\n<user_query>\ntext\n</user_query>")}}).to_string(),
        );
        let discovery = discover(source.as_ref(), &ctx);
        let (_, entries) = parse(source.as_ref(), &discovery.sessions[0]);
        assert_eq!(entries[0].text, "text");
        assert_eq!(entries[0].timestamp_raw.as_deref(), Some(expected));
    }
}

#[test]
fn cursor_companion_directory_symlink_reports_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (_, meta) = cursor(&ctx, "main");
    let unrelated = dir.path().join("unrelated");
    fs::rename(meta.parent().unwrap(), &unrelated).unwrap();
    symlink(&unrelated, ctx.roots.cursor_chats.join("main")).unwrap();
    let source = source_for(&ctx, Agent::Cursor).unwrap();
    let found = discover(source.as_ref(), &ctx);
    assert!(found.sessions.is_empty());
    assert!(found.complete_agents.is_empty());
    assert_eq!(found.diagnostics[0].code, "source_unavailable");
}

#[test]
fn cursor_entries_of_only_tool_results_are_tool_results() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (transcript, _) = cursor(&ctx, "tools");
    let records = [
        json!({"role":"assistant","message":{"content":[{"type":"tool-call","name":"Shell","input":{"command":"ls"}}]}}),
        json!({"role":"tool","message":{"content":[{"type":"tool-result","result":"one"},{"type":"toolResult","output":"two"},{"type":"tool_result","content":"three"}]}}),
        json!({"role":"assistant","message":{"content":[{"type":"tool_use","name":"Shell","input":"ls"},{"type":"tool_result","content":"mixed"}]}}),
    ];
    write(
        &transcript,
        &records
            .iter()
            .map(|r| r.to_string() + "\n")
            .collect::<String>(),
    );
    let (_, entries) = parsed(&ctx, Agent::Cursor, "tools");
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.kind, e.searchable, e.origin))
            .collect::<Vec<_>>(),
        [
            (Kind::Tool, Searchable::Text, EntryOrigin::ToolCall),
            (Kind::Tool, Searchable::ToolResult, EntryOrigin::ToolResult),
            (Kind::Tool, Searchable::Text, EntryOrigin::ToolCall),
        ]
    );
}

fn devin_store(ctx: &DiscoveryContext) -> Connection {
    let path = &ctx.roots.devin_sessions_db;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let store = Connection::open(path).unwrap();
    store
        .execute_batch(&fixture("sqlite/devin-schema.sql"))
        .unwrap();
    store
}

fn devin_session(store: &Connection, id: &str, text: &str) {
    store
        .execute(
            "INSERT INTO sessions VALUES(?, '/fixture/project', 'Devin title', 1786356000, 1786356300, 1, 0)",
            [id],
        )
        .unwrap();
    let chat = json!({"role":"user","content":text,"metadata":{"is_user_input":true,"telemetry":{"source":"user"}}});
    store
        .execute(
            "INSERT INTO message_nodes(session_id,node_id,parent_node_id,chat_message,created_at,metadata) VALUES(?,1,NULL,?,1786356060,'{}')",
            params![id, chat.to_string()],
        )
        .unwrap();
}

fn message(role: &str, source: &str, content: &str) -> Value {
    json!({
        "role": role,
        "content": content,
        "metadata": {
            "created_at": "2026-08-10T10:00:00Z",
            "is_user_input": (source == "user" || source == "subagent_task").then_some(true),
            "telemetry": {"source": source},
        },
    })
}

fn node(
    connection: &Connection,
    session: &str,
    id: i64,
    parent: Option<i64>,
    chat: &Value,
    metadata: &Value,
) {
    connection
        .execute(
            "INSERT INTO message_nodes(session_id, node_id, parent_node_id, chat_message, created_at, metadata) VALUES(?,?,?,?,?,?)",
            params![session, id, parent, chat.to_string(), 1_786_356_000_i64 + id, metadata.to_string()],
        )
        .unwrap();
}

#[expect(
    clippy::too_many_lines,
    reason = "One table mirrors the observed node forest"
)]
fn main_session(connection: &Connection, id: &str) {
    connection
        .execute(
            "INSERT INTO sessions VALUES(?, '/fixture/project', 'Devin title', 1786356000, 1786356300, 14, 0)",
            [id],
        )
        .unwrap();
    let prefix = json!({"is_system_prefix": true});
    let none = json!({});
    let copy = |ids: &[i64]| json!({"extensions": {"compact/prior_node_ids": ids}});
    let mut assistant = message("assistant", "assistant", "");
    assistant["thinking"] = json!({"thinking": "Consider paths", "signature": "sig"});
    assistant["tool_calls"] =
        json!([{"id": "t1", "name": "exec", "arguments": {"command": "echo needle"}}]);
    let mut result = message("tool", "tool_result", "needle result");
    result["tool_call_id"] = json!("t1");
    let nodes = [
        (
            0,
            None,
            message("system", "sysprompt", "System prompt"),
            prefix.clone(),
        ),
        (
            1,
            Some(0),
            message("user", "user", "needle devin café 🦀"),
            none.clone(),
        ),
        (
            2,
            None,
            message("system", "sysprompt", "System prompt"),
            prefix,
        ),
        (
            3,
            Some(2),
            message("user", "user", "needle devin café 🦀"),
            copy(&[1]),
        ),
        (
            4,
            Some(3),
            message("assistant", "assistant", "Placeholder"),
            none.clone(),
        ),
        (5, Some(3), assistant, none.clone()),
        (6, Some(5), result, none.clone()),
        (
            7,
            Some(6),
            message("assistant", "assistant", "Done before compaction"),
            none.clone(),
        ),
        (
            8,
            Some(2),
            message("system", "compaction", "Summary of earlier work"),
            json!({"summarized_from": 7}),
        ),
        (
            16,
            Some(8),
            message("assistant", "assistant", "Done before compaction"),
            copy(&[7]),
        ),
        (
            9,
            Some(16),
            message("user", "user", "Second prompt"),
            none.clone(),
        ),
        (
            10,
            Some(9),
            message("assistant", "assistant", "Second answer"),
            none.clone(),
        ),
        (
            11,
            Some(10),
            message("user", "user", "Reverted prompt"),
            none.clone(),
        ),
        (
            12,
            Some(10),
            message("assistant", "assistant", "Partial essay"),
            none.clone(),
        ),
        (
            13,
            Some(12),
            message("system", "response_interrupted", "Canceled"),
            none.clone(),
        ),
        (
            14,
            Some(13),
            message("system", "skills", "Skill listing"),
            none.clone(),
        ),
        (
            20,
            None,
            message("system", "sysprompt", "Subagent prompt"),
            none.clone(),
        ),
        (
            21,
            Some(20),
            message("user", "subagent_task", "Read notes.txt"),
            none.clone(),
        ),
        (
            22,
            Some(21),
            message("assistant", "assistant", "child answer needle"),
            none,
        ),
    ];
    for (node_id, parent, chat, metadata) in nodes {
        node(connection, id, node_id, parent, &chat, &metadata);
    }
}

fn with_child(connection: &Connection, session: &str) {
    connection
        .execute(
            "INSERT INTO subagent_heads VALUES(?, 'agent1', 22, 1786356250)",
            [session],
        )
        .unwrap();
}

#[test]
#[expect(clippy::too_many_lines, reason = "One table of expected rows")]
fn devin_reads_live_chain_and_restores_compacted_history() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    main_session(&devin_store(&ctx), "main");
    let (parsed, entries) = parsed(&ctx, Agent::Devin, "main");
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(parsed.session.title.as_deref(), Some("Devin title"));
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Native));
    assert_eq!(
        parsed.session.cwd.as_deref(),
        Some(Path::new("/fixture/project"))
    );
    assert_eq!(parsed.session.started_at, Some(1_786_356_000_000));
    assert_eq!(parsed.session.source_updated_at, Some(1_786_356_300_000));
    assert_eq!(parsed.entries, 10);
    assert_eq!(parsed.consumed, None);
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "needle devin café 🦀"
            ),
            (
                "assistant",
                Kind::Meta,
                EntryOrigin::Assistant,
                Some("reasoning"),
                false,
                "Consider paths"
            ),
            (
                "assistant",
                Kind::Tool,
                EntryOrigin::ToolCall,
                Some("tool_call"),
                false,
                "exec\n{\"command\": \"echo needle\"}"
            ),
            (
                "tool",
                Kind::Tool,
                EntryOrigin::ToolResult,
                Some("tool_result"),
                false,
                "needle result"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                false,
                "Done before compaction"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("compaction"),
                true,
                "Summary of earlier work"
            ),
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "Second prompt"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                false,
                "Second answer"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                false,
                "Partial essay"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("interrupted"),
                true,
                "Canceled"
            ),
        ])
    );
    assert_eq!(entries[3].searchable, Searchable::ToolResult);
    assert_eq!(entries[2].tool_name.as_deref(), Some("exec"));
    assert_eq!(entries[0].timestamp, Some(1_786_356_000_000));
    assert_eq!(entries[0].source_id, "node:3:0");
    assert_eq!(
        entries.iter().map(|e| e.index).collect::<Vec<_>>(),
        (0..10).collect::<Vec<_>>()
    );
}

#[test]
fn devin_subagent_task_child_keeps_its_derived_title() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "main");
    with_child(&connection, "main");
    let (child, entries) = parsed(&ctx, Agent::Devin, "main/agent1");
    assert!(child.complete);
    assert_eq!(
        child.session.parent,
        Some(SessionKey {
            agent: Agent::Devin,
            id: "main".into()
        })
    );
    assert_eq!(child.session.title.as_deref(), Some("Read notes.txt"));
    assert_eq!(child.session.title_origin, Some(TitleOrigin::Derived));
    assert_eq!(child.session.source_updated_at, Some(1_786_356_250_000));
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "user",
                Kind::Message,
                EntryOrigin::Subagent,
                None,
                true,
                "Read notes.txt"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                true,
                "child answer needle"
            ),
        ])
    );
}

#[test]
fn devin_non_prompt_user_messages_are_system_and_never_title() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    connection
        .execute(
            "INSERT INTO sessions VALUES('main', '/fixture/project', '', 1786356000, 1786356300, 3, 0)",
            [],
        )
        .unwrap();
    let none = json!({});
    node(
        &connection,
        "main",
        1,
        None,
        &message("user", "plan_reminder", "Injected reminder"),
        &none,
    );
    node(
        &connection,
        "main",
        2,
        Some(1),
        &message(
            "user",
            "user",
            "<system-reminder>hidden context</system-reminder>\nReal question",
        ),
        &none,
    );
    node(
        &connection,
        "main",
        3,
        Some(2),
        &message("user", "user", "Later question"),
        &none,
    );
    let (parsed, entries) = parsed(&ctx, Agent::Devin, "main");
    assert_eq!(parsed.session.title.as_deref(), Some("Real question"));
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "user",
                Kind::Message,
                EntryOrigin::System,
                None,
                true,
                "Injected reminder"
            ),
            (
                "user",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder"),
                true,
                "hidden context"
            ),
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "Real question"
            ),
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "Later question"
            ),
        ])
    );
    assert_eq!(
        entries
            .iter()
            .map(|e| e.source_id.as_str())
            .collect::<Vec<_>>(),
        ["node:1:0", "node:2:0", "node:2:0.1", "node:3:0"]
    );
}

#[test]
fn devin_fork_copy_is_an_independent_session_with_shared_history() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "main");
    main_session(&connection, "fork");
    connection
        .execute(
            "UPDATE sessions SET title='Devin title (fork)' WHERE id='fork'",
            [],
        )
        .unwrap();
    let (fork, entries) = parsed(&ctx, Agent::Devin, "fork");
    assert_eq!(fork.session.parent, None);
    assert_eq!(fork.session.title.as_deref(), Some("Devin title (fork)"));
    assert_eq!(entries[0].text, "needle devin café 🦀");
    assert_eq!(
        shape(&entries),
        shape(&parsed(&ctx, Agent::Devin, "main").1)
    );
}

#[test]
fn devin_untitled_session_derives_title_from_first_human_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "main");
    connection
        .execute("UPDATE sessions SET title='  '", [])
        .unwrap();
    let (parsed, _) = parsed(&ctx, Agent::Devin, "main");
    assert_eq!(
        parsed.session.title.as_deref(),
        Some("needle devin café 🦀")
    );
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
}

#[test]
fn devin_lookup_reuses_unchanged_snapshots_and_rereads_changes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "main");
    with_child(&connection, "main");
    let source = source_for(&ctx, Agent::Devin).unwrap();
    let initial = discover(source.as_ref(), &ctx);
    assert!(initial.sessions.iter().all(|r| r.snapshot.is_some()));
    let lookup = Lookup::of(&initial.sessions);
    let unchanged = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert_eq!(unchanged.complete_agents, [Agent::Devin].into());
    assert!(unchanged.sessions.iter().all(|r| r.snapshot.is_none()));
    assert!(lookup.verified.borrow().is_empty());
    let mut moved = Lookup::of(&initial.sessions);
    for known in moved.known.values_mut() {
        known.dependencies.push(dir.path().join("elsewhere.db"));
    }
    let relocated = source.discover_with(&ctx, Some(&moved)).unwrap();
    assert!(relocated.sessions.iter().all(|r| r.snapshot.is_some()));
    assert_eq!(
        parse(source.as_ref(), find(&unchanged, "main")),
        parse(source.as_ref(), find(&initial, "main"))
    );
    connection
        .execute("UPDATE sessions SET title='Renamed'", [])
        .unwrap();
    let changed = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert!(changed.sessions.iter().all(|r| r.snapshot.is_some()));
    assert_eq!(
        parse(source.as_ref(), find(&changed, "main"))
            .0
            .session
            .title
            .as_deref(),
        Some("Renamed")
    );
}

#[test]
fn devin_content_hashes_match_parse_and_track_row_updates() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "a");
    main_session(&connection, "b");
    with_child(&connection, "a");
    let source = source_for(&ctx, Agent::Devin).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let hashes = all_hashes(source.as_ref(), &found);
    assert_eq!(hashes.len(), 3);
    for raw in &found.sessions {
        let (parsed, _) = parse(source.as_ref(), raw);
        let hash = parsed.content_hash.unwrap();
        assert_eq!(hash.len(), 64);
        assert_eq!(hashes[&raw.source], hash, "{}", raw.key.id);
    }
    let reused = source
        .discover_with(&ctx, Some(&Lookup::of(&found.sessions)))
        .unwrap();
    assert_eq!(all_hashes(source.as_ref(), &reused), hashes);
    connection
        .execute(
            "UPDATE message_nodes SET chat_message=? WHERE session_id='b' AND node_id=9",
            [message("user", "user", "Rewritten prompt").to_string()],
        )
        .unwrap();
    let edited = discover(source.as_ref(), &ctx);
    assert_eq!(
        edited
            .sessions
            .iter()
            .map(|r| &r.fingerprint)
            .collect::<Vec<_>>(),
        found
            .sessions
            .iter()
            .map(|r| &r.fingerprint)
            .collect::<Vec<_>>()
    );
    let after = all_hashes(source.as_ref(), &edited);
    for raw in &found.sessions {
        assert_eq!(
            after[&raw.source] == hashes[&raw.source],
            raw.key.id != "b",
            "{}",
            raw.key.id
        );
    }
}

#[test]
fn devin_content_verification_finds_in_place_edits() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "a");
    main_session(&connection, "b");
    with_child(&connection, "a");
    let source = source_for(&ctx, Agent::Devin).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let lookup = Lookup::of(&found.sessions).verifying(all_hashes(source.as_ref(), &found));
    let verified = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert!(verified.sessions.iter().all(|r| r.snapshot.is_none()));
    assert_eq!(lookup.verified.borrow().len(), 3);
    connection
        .execute(
            "UPDATE message_nodes SET created_at=created_at+1 WHERE session_id='b' AND node_id=9",
            [],
        )
        .unwrap();
    let swept = source.discover_with(&ctx, Some(&lookup)).unwrap();
    for raw in &swept.sessions {
        assert_eq!(raw.snapshot.is_some(), raw.key.id == "b", "{}", raw.key.id);
    }
}

#[test]
fn devin_malformed_and_unlinked_nodes_are_diagnosed() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    main_session(&connection, "main");
    connection
        .execute_batch(
            "UPDATE message_nodes SET chat_message='private malformed payload' WHERE node_id=10;
            UPDATE message_nodes SET parent_node_id=99 WHERE node_id=2;",
        )
        .unwrap();
    let (parsed, entries) = parsed(&ctx, Agent::Devin, "main");
    assert!(!parsed.complete);
    assert_eq!(parsed.diagnostics[0].code, "malformed_records");
    assert_eq!(entries[0].text, "needle devin café 🦀");
    assert!(
        entries
            .iter()
            .all(|e| e.text != "private malformed payload")
    );
}

#[test]
fn devin_missing_store_is_complete_but_unsupported_schema_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let source = source_for(&ctx, Agent::Devin).unwrap();
    let missing = discover(source.as_ref(), &ctx);
    assert_eq!(missing.complete_agents, [Agent::Devin].into());
    assert!(missing.sessions.is_empty());
    assert_eq!(missing.diagnostics, []);
    fs::create_dir_all(ctx.roots.devin_sessions_db.parent().unwrap()).unwrap();
    Connection::open(&ctx.roots.devin_sessions_db)
        .unwrap()
        .execute_batch("CREATE TABLE sessions(private TEXT);")
        .unwrap();
    let broken = discover(source.as_ref(), &ctx);
    assert!(broken.complete_agents.is_empty());
    assert_eq!(
        broken.diagnostics[0].message,
        "Devin sessions database could not be read consistently or has an unsupported schema"
    );
}

#[test]
fn devin_minimal_schema_without_head_timestamps_or_unique_indexes_works() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(ctx.roots.devin_sessions_db.parent().unwrap()).unwrap();
    let connection = Connection::open(&ctx.roots.devin_sessions_db).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE sessions(id TEXT, working_directory TEXT, title TEXT, created_at INTEGER, last_activity_at INTEGER, main_chain_id INTEGER, hidden INTEGER);
            CREATE TABLE message_nodes(session_id TEXT, node_id INTEGER, parent_node_id INTEGER, chat_message TEXT, created_at INTEGER, metadata TEXT);
            CREATE TABLE subagent_heads(session_id TEXT, agent_id TEXT, chain_node_id INTEGER);
            INSERT INTO subagent_heads VALUES('main', 'agent1', 22);",
        )
        .unwrap();
    main_session(&connection, "main");
    let (child, entries) = parsed(&ctx, Agent::Devin, "main/agent1");
    assert!(child.complete);
    assert_eq!(texts(&entries), ["Read notes.txt", "child answer needle"]);
    assert_eq!(
        parsed(&ctx, Agent::Devin, "main").1[0].text,
        "needle devin café 🦀"
    );
}

#[test]
fn devin_fingerprint_and_content_hash_encoding_is_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(ctx.roots.devin_sessions_db.parent().unwrap()).unwrap();
    let connection = Connection::open(&ctx.roots.devin_sessions_db).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE sessions(id, working_directory, title, created_at, last_activity_at, main_chain_id, hidden);
            CREATE TABLE message_nodes(row_id INTEGER PRIMARY KEY, session_id, node_id, parent_node_id, chat_message, created_at, metadata);
            CREATE TABLE subagent_heads(session_id, agent_id, chain_node_id, updated_at, PRIMARY KEY(session_id, agent_id)) WITHOUT ROWID;",
        )
        .unwrap();
    let chat = json!({"role":"user","content":"needle","metadata":{"is_user_input":true,"telemetry":{"source":"user"}}});
    connection
        .execute(
            "INSERT INTO sessions VALUES('main','/fixture/project','Devin title',1786356000,1786356300,1,0)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO message_nodes(session_id,node_id,parent_node_id,chat_message,created_at,metadata) VALUES('main',1,NULL,?,1786356060,'{}')",
            params![chat.to_string()],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO subagent_heads VALUES('main','agent1',1,1786356250)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO sessions VALUES('types','/fixture/project',x'626c6f62',2.5,1786356400,1,0)",
            [],
        )
        .unwrap();
    let source = source_for(&ctx, Agent::Devin).unwrap();
    let found = discover(source.as_ref(), &ctx);
    assert_eq!(
        find(&found, "main").fingerprint.signature,
        "36f93b54f02a3bc9a0092f3ed29c61eedb283a3d1b06b0e232b69c4fb435a163"
    );
    assert_eq!(
        find(&found, "main/agent1").fingerprint.signature,
        "d9e97dbf11511f80e8c6920ee59736c061b929d0993651ed0909b63ef3cba322"
    );
    assert_eq!(
        find(&found, "types").fingerprint.signature,
        "f39b7c4de1f0cf1277fc6865603e6f7919d5167bf161524bf9350d46682814cd"
    );
    for (id, sha256) in [
        (
            "main",
            "d11ea1d5173a99fea8ed0a7e47726d3217003b3a8ebe9936df16173e0a4f86f0",
        ),
        (
            "main/agent1",
            "47ed348d03456f7db0e205fddb51d8591fc8d27e813e95463fc92d02fbcc03e3",
        ),
    ] {
        let (parsed, _) = parse(source.as_ref(), find(&found, id));
        assert_eq!(parsed.content_hash.as_deref(), Some(sha256), "{id}");
    }
}

fn opencode_store(ctx: &DiscoveryContext) -> Connection {
    let path = &ctx.roots.opencode_db;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let store = Connection::open(path).unwrap();
    store
        .execute_batch(&fixture("sqlite/opencode-schema.sql"))
        .unwrap();
    store
}

fn opencode_session(store: &Connection, id: &str, text: &str) {
    store
        .execute(
            "INSERT INTO session_v2(id,directory,path,title,time_created,time_updated) VALUES(?, '/fixture/project', '', 'OpenCode title', 1786356000000, 1786356300000)",
            [id],
        )
        .unwrap();
    let data = json!({"text": text, "time": {"created": 1_786_356_001_000_i64}});
    store
        .execute(
            "INSERT INTO session_message(id,session_id,type,seq,time_created,time_updated,data) VALUES(?, ?, 'user', 1, 1786356001000, 1786356001000, ?)",
            params![format!("{id}-m1"), id, data.to_string()],
        )
        .unwrap();
}

fn session(
    connection: &Connection,
    id: &str,
    parent: Option<&str>,
    fork: Option<&str>,
    title: &str,
) {
    connection
        .execute(
            "INSERT INTO session_v2(id,parent_id,fork_session_id,directory,path,title,time_created,time_updated,time_archived) VALUES(?,?,?,?,?,?,?,?,NULL)",
            params![id, parent, fork, "/fixture/project", "", title, 1_786_356_000_000_i64, 1_786_356_300_000_i64],
        )
        .unwrap();
}

fn oc_message(
    connection: &Connection,
    session: &str,
    id: &str,
    seq: i64,
    kind: &str,
    data: &Value,
) {
    connection
        .execute(
            "INSERT INTO session_message(id,session_id,type,seq,time_created,time_updated,data) VALUES(?,?,?,?,?,?,?)",
            params![id, session, kind, seq, 1_786_356_000_000_i64 + seq, 1_786_356_000_000_i64 + seq, data.to_string()],
        )
        .unwrap();
}

fn part(connection: &Connection, session: &str, message: &str, ordinal: i64, data: &Value) {
    connection
        .execute(
            "INSERT INTO session_part(message_id,session_id,ordinal,type,time_created,time_updated,data) VALUES(?,?,?,?,?,?,?)",
            params![message, session, ordinal, data["type"].as_str(), 1_786_356_100_000_i64 + ordinal, 1_786_356_100_000_i64 + ordinal, data.to_string()],
        )
        .unwrap();
}

fn mapping_session(connection: &Connection) {
    session(connection, "main", None, None, "OpenCode title");
    oc_message(
        connection,
        "main",
        "m1",
        1,
        "user",
        &json!({"text":"needle opencode café 🦀","files":[{"ignored":true}],"time":{"created":1_786_356_001_000_i64}}),
    );
    oc_message(
        connection,
        "main",
        "m2",
        2,
        "assistant",
        &json!({
            "time":{"created":1_786_356_002_000_i64},
            "content":[{"type":"text","text":"Inline answer"}]
        }),
    );
    part(
        connection,
        "main",
        "m2",
        0,
        &json!({"type":"reasoning","text":"Consider paths","state":{"native":true},"providerState":{"secret":true}}),
    );
    part(
        connection,
        "main",
        "m2",
        1,
        &json!({"type":"text","text":"Part answer","state":{"native":true},"providerState":{"secret":true}}),
    );
    part(
        connection,
        "main",
        "m2",
        2,
        &json!({
            "type":"tool",
            "name":"exec",
            "state":{
                "status":"completed",
                "input":{"command":"echo needle"},
                "content":[
                    {"type":"text","text":"needle result"},
                    {"type":"image","data":"not indexed as text"}
                ]
            },
            "providerState":{"secret":true}
        }),
    );
}

#[test]
fn opencode_maps_messages_parts_inline_content_and_tool_results() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    mapping_session(&opencode_store(&ctx));
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(parsed.session.title.as_deref(), Some("OpenCode title"));
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Native));
    assert_eq!(
        parsed.session.cwd.as_deref(),
        Some(Path::new("/fixture/project"))
    );
    assert_eq!(parsed.session.started_at, Some(1_786_356_000_000));
    assert_eq!(parsed.session.source_updated_at, Some(1_786_356_300_000));
    assert_eq!(parsed.entries, 6);
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "user",
                Kind::Message,
                EntryOrigin::Human,
                None,
                false,
                "needle opencode café 🦀"
            ),
            (
                "assistant",
                Kind::Meta,
                EntryOrigin::Assistant,
                Some("reasoning"),
                false,
                "Consider paths"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                false,
                "Part answer"
            ),
            (
                "assistant",
                Kind::Tool,
                EntryOrigin::ToolCall,
                Some("tool_call"),
                false,
                "exec\n{\"command\": \"echo needle\"}"
            ),
            (
                "tool",
                Kind::Tool,
                EntryOrigin::ToolResult,
                Some("tool_result"),
                false,
                "needle result"
            ),
            (
                "assistant",
                Kind::Message,
                EntryOrigin::Assistant,
                None,
                false,
                "Inline answer"
            ),
        ])
    );
    assert_eq!(entries[3].tool_name.as_deref(), Some("exec"));
    assert_eq!(entries[4].searchable, Searchable::ToolResult);
    assert_eq!(entries[0].timestamp, Some(1_786_356_001_000));
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.source_id.as_str())
            .collect::<Vec<_>>(),
        ["m1", "m2:0", "m2:1", "m2:2", "m2:2:result", "m2:inline-0"]
    );
    assert!(entries.iter().all(|entry| !entry.text.contains("secret")));
}

#[test]
fn opencode_type_specific_meta_shell_skips_and_unknowns() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "Types");
    for (seq, kind, data) in [
        (
            1,
            "synthetic",
            json!({"text":"synthetic text","time":{"created":1_786_356_001_000_i64}}),
        ),
        (2, "system", json!({"text":"system text"})),
        (3, "skill", json!({"text":"skill text"})),
        (
            4,
            "compaction",
            json!({"status":"completed","summary":"compact summary"}),
        ),
        (
            5,
            "compaction",
            json!({"status":"running","summary":"not yet"}),
        ),
        (6, "shell", json!({"command":"echo hi","output":"hi"})),
        (7, "idle", json!({"text":"ignored"})),
        (8, "agent-switched", json!({"text":"ignored"})),
        (9, "model-switched", json!({"text":"ignored"})),
        (10, "location-switched", json!({"text":"ignored"})),
        (
            11,
            "future-kind",
            json!({"text":"future text","providerState":{"secret":true}}),
        ),
    ] {
        oc_message(&connection, "main", &format!("m{seq}"), seq, kind, &data);
    }
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(parsed.session.title.as_deref(), Some("Types"));
    assert_eq!(
        shape(&entries),
        rows(&[
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("synthetic"),
                true,
                "synthetic text"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("system"),
                true,
                "system text"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("skill"),
                true,
                "skill text"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("compaction"),
                true,
                "compact summary"
            ),
            (
                "user",
                Kind::Tool,
                EntryOrigin::Command,
                Some("shell"),
                false,
                "echo hi\nhi"
            ),
            (
                "meta",
                Kind::Meta,
                EntryOrigin::System,
                Some("future-kind"),
                true,
                "future text"
            ),
        ])
    );
    assert_eq!(entries[4].tool_name.as_deref(), Some("shell"));
}

#[test]
fn opencode_user_wrappers_split_and_skip_titles() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "");
    oc_message(
        &connection,
        "main",
        "m1",
        1,
        "user",
        &json!({"text":"<system-reminder>hidden context</system-reminder>\n<command-name>/review</command-name>\n<command-args>src</command-args>"}),
    );
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.source_id.as_str(), e.kind, e.origin, e.subtype.as_deref()))
            .collect::<Vec<_>>(),
        [
            (
                "m1",
                Kind::Meta,
                EntryOrigin::System,
                Some("system_reminder")
            ),
            (
                "m1.1",
                Kind::Message,
                EntryOrigin::Command,
                Some("slash_command")
            ),
        ]
    );
    assert_eq!(
        parsed.session.title.as_deref(),
        Some(entries[1].text.as_str())
    );
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
}

#[test]
fn opencode_error_tool_output_uses_error_message() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "Errors");
    oc_message(&connection, "main", "m1", 1, "assistant", &json!({}));
    part(
        &connection,
        "main",
        "m1",
        0,
        &json!({"type":"tool","name":"exec","state":{"status":"error","input":{"command":"bad"},"error":{"message":"command failed"}}}),
    );
    let (_, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert_eq!(
        texts(&entries),
        ["exec\n{\"command\": \"bad\"}", "command failed"]
    );
    assert_eq!(entries[1].searchable, Searchable::ToolResult);
    assert_eq!(entries[1].origin, EntryOrigin::ToolResult);
}

#[test]
fn opencode_child_is_automated_and_fork_is_independent() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "parent", "parent prompt");
    session(&connection, "child", Some("parent"), None, "");
    oc_message(
        &connection,
        "child",
        "cm1",
        1,
        "user",
        &json!({"text":"child prompt"}),
    );
    session(&connection, "fork", None, Some("parent"), "Fork title");
    oc_message(
        &connection,
        "fork",
        "fm1",
        1,
        "user",
        &json!({"text":"copied prompt"}),
    );
    let (child, child_entries) = parsed(&ctx, Agent::Opencode, "child");
    assert_eq!(
        child.session.parent,
        Some(SessionKey {
            agent: Agent::Opencode,
            id: "parent".into()
        })
    );
    assert_eq!(child.session.title.as_deref(), Some("child prompt"));
    assert_eq!(child_entries.len(), 1);
    assert!(child_entries[0].automated);
    assert_eq!(child_entries[0].origin, EntryOrigin::Subagent);
    let (fork, fork_entries) = parsed(&ctx, Agent::Opencode, "fork");
    assert_eq!(fork.session.parent, None);
    assert_eq!(fork_entries[0].text, "copied prompt");
    assert!(!fork_entries[0].automated);
    assert_eq!(fork_entries[0].origin, EntryOrigin::Human);
}

#[test]
fn opencode_title_cwd_archive_and_timestamp_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "  ");
    connection
        .execute(
            "UPDATE session_v2 SET path='subdir', time_archived=1786356400000 WHERE id='main'",
            [],
        )
        .unwrap();
    oc_message(
        &connection,
        "main",
        "m1",
        1,
        "user",
        &json!({"text":"derived opencode title"}),
    );
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert_eq!(
        parsed.session.title.as_deref(),
        Some("derived opencode title")
    );
    assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
    assert_eq!(
        parsed.session.cwd.as_deref(),
        Some(Path::new("/fixture/project"))
    );
    assert!(parsed.session.archived);
    assert_eq!(entries[0].timestamp, Some(1_786_356_000_001));
}

#[test]
fn opencode_lookup_reuses_unchanged_snapshot_and_rereads_changes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "main", "initial prompt");
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let initial = discover(source.as_ref(), &ctx);
    let lookup = Lookup::of(&initial.sessions);
    let unchanged = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert_eq!(unchanged.sessions.len(), 1);
    assert!(unchanged.sessions[0].snapshot.is_none());
    connection
        .execute("UPDATE session_v2 SET title='Renamed'", [])
        .unwrap();
    let changed = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert!(changed.sessions[0].snapshot.is_some());
    assert_eq!(
        parse(source.as_ref(), &changed.sessions[0])
            .0
            .session
            .title
            .as_deref(),
        Some("Renamed")
    );
}

#[test]
fn opencode_content_hashes_match_parse_and_verification_finds_in_place_edits() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "a", "first prompt");
    opencode_session(&connection, "b", "second prompt");
    oc_message(&connection, "b", "b-assistant", 2, "assistant", &json!({}));
    part(
        &connection,
        "b",
        "b-assistant",
        0,
        &json!({"type":"text","text":"original part"}),
    );
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let hashes = all_hashes(source.as_ref(), &found);
    assert_eq!(hashes.len(), 2);
    for raw in &found.sessions {
        assert_eq!(
            parse(source.as_ref(), raw).0.content_hash.as_ref(),
            Some(&hashes[&raw.source])
        );
    }
    let lookup = Lookup::of(&found.sessions).verifying(hashes.clone());
    let verified = source.discover_with(&ctx, Some(&lookup)).unwrap();
    assert!(verified.sessions.iter().all(|raw| raw.snapshot.is_none()));
    assert_eq!(all_hashes(source.as_ref(), &verified), hashes);
    connection
        .execute(
            "UPDATE session_part SET data=? WHERE session_id='b' AND message_id='b-assistant' AND ordinal=0",
            [json!({"type":"text","text":"rewritten part"}).to_string()],
        )
        .unwrap();
    let unverified = source
        .discover_with(&ctx, Some(&Lookup::of(&found.sessions)))
        .unwrap();
    assert!(unverified.sessions.iter().all(|raw| raw.snapshot.is_none()));
    let swept = source.discover_with(&ctx, Some(&lookup)).unwrap();
    for raw in &swept.sessions {
        assert_eq!(raw.snapshot.is_some(), raw.key.id == "b", "{}", raw.key.id);
    }
    let (_, entries) = parse(source.as_ref(), find(&swept, "b"));
    assert!(texts(&entries).contains(&"rewritten part"));
}

#[test]
fn opencode_malformed_rows_are_diagnosed_without_indexing_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "main", "good prompt");
    connection
        .execute(
            "INSERT INTO session_part(message_id,session_id,ordinal,type,data) VALUES('main-m1','main',0,'text','not json')",
            [],
        )
        .unwrap();
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(!parsed.complete);
    assert_eq!(parsed.malformed, 1);
    assert_eq!(parsed.diagnostics[0].code, "malformed_records");
    assert_eq!(texts(&entries), ["good prompt"]);
}

#[test]
fn opencode_valid_json_nonobjects_are_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "main", "good prompt");
    oc_message(&connection, "main", "array", 2, "user", &json!({}));
    connection
        .execute("UPDATE session_message SET data='[]' WHERE id='array'", [])
        .unwrap();
    oc_message(&connection, "main", "null", 3, "user", &json!({}));
    connection
        .execute("UPDATE session_message SET data='null' WHERE id='null'", [])
        .unwrap();
    connection
        .execute(
            "INSERT INTO session_part(message_id,session_id,ordinal,type,data) VALUES('main-m1','main',1,'text','[]')",
            [],
        )
        .unwrap();
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(!parsed.complete);
    assert_eq!(parsed.diagnostics[0].code, "malformed_records");
    assert_eq!(texts(&entries), ["good prompt"]);
}

#[test]
fn opencode_missing_legacy_and_pending_migration_discovery_states() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let missing = discover(source.as_ref(), &ctx);
    assert_eq!(missing.complete_agents, [Agent::Opencode].into());
    assert!(missing.sessions.is_empty());
    assert_eq!(missing.diagnostics, []);

    fs::create_dir_all(&ctx.roots.opencode_legacy_storage).unwrap();
    let legacy_dir = discover(source.as_ref(), &ctx);
    assert!(legacy_dir.complete_agents.is_empty());
    assert_eq!(legacy_dir.diagnostics[0].code, "unsupported_legacy_store");
    assert_eq!(
        legacy_dir.diagnostics[0].message,
        "OpenCode 1.x storage is unsupported; start OpenCode 2 once to migrate it"
    );

    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(ctx.roots.opencode_db.parent().unwrap()).unwrap();
    Connection::open(&ctx.roots.opencode_db)
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE session(id TEXT); INSERT INTO session VALUES('legacy')")
        .unwrap();
    let legacy_db = discover(source.as_ref(), &ctx);
    assert_eq!(legacy_db.diagnostics[0].code, "unsupported_legacy_store");
    assert!(legacy_db.complete_agents.is_empty());

    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "main", "visible during migration");
    connection
        .execute_batch(
            "INSERT INTO session(id) VALUES('legacy');
             INSERT INTO kv(key,value,time_created,time_updated) VALUES('migration.v1-v2','{\"phase\":\"sessions\"}',1,1)",
        )
        .unwrap();
    let pending = discover(source.as_ref(), &ctx);
    assert!(pending.complete_agents.is_empty());
    assert_eq!(pending.diagnostics[0].code, "migration_pending");
    assert_eq!(pending.sessions.len(), 1);
}

#[test]
fn opencode_migration_completion_matrix() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "main", "visible during migration");
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    connection
        .execute_batch(
            "INSERT INTO session(id) VALUES('legacy');
             INSERT INTO kv(key,value,time_created,time_updated) VALUES('migration.v1-v2','{\"phase\":\"completed\"}',1,1)",
        )
        .unwrap();
    let completed = discover(source.as_ref(), &ctx);
    assert!(completed.complete_agents.contains(&Agent::Opencode));
    assert_eq!(completed.diagnostics, []);

    connection
        .execute("DELETE FROM kv WHERE key='migration.v1-v2'", [])
        .unwrap();
    let missing = discover(source.as_ref(), &ctx);
    assert_eq!(missing.diagnostics[0].code, "migration_pending");
    assert!(!missing.complete_agents.contains(&Agent::Opencode));

    connection
        .execute_batch(
            "DELETE FROM session;
             INSERT INTO kv(key,value,time_created,time_updated) VALUES('migration.v1-v2','{\"phase\":\"sessions\"}',1,1)",
        )
        .unwrap();
    let empty_legacy = discover(source.as_ref(), &ctx);
    assert!(empty_legacy.complete_agents.contains(&Agent::Opencode));
    assert_eq!(empty_legacy.diagnostics, []);

    connection
        .execute_batch(
            r#"INSERT INTO session(id) VALUES('legacy');
             UPDATE kv SET value=CAST('{"phase":"completed"}' AS BLOB) WHERE key='migration.v1-v2'"#,
        )
        .unwrap();
    let blob = discover(source.as_ref(), &ctx);
    assert_eq!(blob.diagnostics[0].code, "migration_pending");
    assert_eq!(
        blob.diagnostics[0].message,
        "OpenCode has not finished migrating 1.x sessions; start OpenCode 2 to complete it"
    );
}

#[test]
fn opencode_pending_revert_excludes_undone_suffix_until_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "Revert");
    for (seq, text) in [
        (1, "kept prompt"),
        (2, "undone prompt"),
        (3, "assistant answer"),
        (4, "later prompt"),
    ] {
        oc_message(
            &connection,
            "main",
            &format!("m{seq}"),
            seq,
            if seq == 3 { "assistant" } else { "user" },
            &json!({"text": text, "content": [{"type":"text","text":text}]}),
        );
    }
    connection
        .execute(
            r#"UPDATE session_v2 SET revert='{"messageID":"m2"}' WHERE id='main'"#,
            [],
        )
        .unwrap();
    assert_eq!(
        texts(&parsed(&ctx, Agent::Opencode, "main").1),
        ["kept prompt"]
    );
    connection
        .execute("UPDATE session_v2 SET revert=NULL WHERE id='main'", [])
        .unwrap();
    assert_eq!(
        texts(&parsed(&ctx, Agent::Opencode, "main").1),
        [
            "kept prompt",
            "undone prompt",
            "assistant answer",
            "later prompt"
        ]
    );
    connection
        .execute(
            r#"UPDATE session_v2 SET revert='{"messageID":"missing"}' WHERE id='main'"#,
            [],
        )
        .unwrap();
    assert_eq!(parsed(&ctx, Agent::Opencode, "main").1.len(), 4);
}

#[test]
fn opencode_two_schema_without_session_part_reads_inline_content() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    connection.execute("DROP TABLE session_part", []).unwrap();
    session(&connection, "main", None, None, "Inline legacy");
    oc_message(
        &connection,
        "main",
        "m1",
        1,
        "assistant",
        &json!({"content":[{"type":"text","text":"inline legacy answer"}],"time":{"created":1_786_356_001_000_i64}}),
    );
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let found = discover(source.as_ref(), &ctx);
    let (parsed, entries) = parse(source.as_ref(), &found.sessions[0]);
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(entries[0].text, "inline legacy answer");
    assert_eq!(entries[0].source_id, "m1:inline-0");
    assert_eq!(
        all_hashes(source.as_ref(), &found).values().next(),
        parsed.content_hash.as_ref()
    );
}

#[test]
fn opencode_discovery_edge_cases_are_source_unavailable() {
    for (name, schema) in [
        ("neither-table", "CREATE TABLE kv(key TEXT)"),
        (
            "unsupported-v2",
            "CREATE TABLE session_v2(id TEXT); CREATE TABLE session_message(id TEXT)",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        fs::create_dir_all(ctx.roots.opencode_db.parent().unwrap()).unwrap();
        Connection::open(&ctx.roots.opencode_db)
            .unwrap()
            .execute_batch(&format!("PRAGMA journal_mode=WAL; {schema}"))
            .unwrap();
        let source = source_for(&ctx, Agent::Opencode).unwrap();
        let found = discover(source.as_ref(), &ctx);
        assert_eq!(found.diagnostics[0].code, "source_unavailable", "{name}");
        assert!(found.complete_agents.is_empty(), "{name}");
    }

    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(ctx.roots.opencode_db.parent().unwrap()).unwrap();
    fs::write(&ctx.roots.opencode_db, b"not a sqlite database").unwrap();
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    assert_eq!(
        discover(source.as_ref(), &ctx).diagnostics[0].code,
        "source_unavailable"
    );

    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    drop(opencode_store(&ctx));
    fs::create_dir_all(&ctx.roots.opencode_legacy_storage).unwrap();
    fs::set_permissions(&ctx.roots.opencode_db, fs::Permissions::from_mode(0o000)).unwrap();
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let found = discover(source.as_ref(), &ctx);
    fs::set_permissions(&ctx.roots.opencode_db, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(found.diagnostics[0].code, "source_unavailable");
}

#[test]
fn opencode_placeholder_titles_are_derived_but_near_misses_are_native() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    for (id, title) in [
        ("new", "New session - 2026-12-03T01:02:03.456Z"),
        ("child", "Child session - 2026-12-03T01:02:03.456Z"),
        ("near", "New session - notes"),
        ("long", "New session - 2026-12-03T01:02:03.4567Z"),
    ] {
        session(&connection, id, None, None, title);
        oc_message(
            &connection,
            id,
            &format!("{id}-m1"),
            1,
            "user",
            &json!({"text": format!("derived {id} title")}),
        );
    }
    for id in ["new", "child"] {
        let (parsed, _) = parsed(&ctx, Agent::Opencode, id);
        assert_eq!(
            parsed.session.title.as_deref(),
            Some(format!("derived {id} title").as_str())
        );
        assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Derived));
    }
    for (id, title) in [
        ("near", "New session - notes"),
        ("long", "New session - 2026-12-03T01:02:03.4567Z"),
    ] {
        let (parsed, _) = parsed(&ctx, Agent::Opencode, id);
        assert_eq!(parsed.session.title.as_deref(), Some(title));
        assert_eq!(parsed.session.title_origin, Some(TitleOrigin::Native));
    }
}

#[test]
fn opencode_shared_snapshots_and_pinned_raw_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "a", "first prompt");
    opencode_session(&connection, "b", "second prompt");
    let source = source_for(&ctx, Agent::Opencode).unwrap();
    let initial = discover(source.as_ref(), &ctx);
    assert_eq!(initial.sessions.len(), 2);
    let first = initial.sessions[0].snapshot.as_ref().unwrap();
    let second = initial.sessions[1].snapshot.as_ref().unwrap();
    assert!(std::sync::Arc::ptr_eq(first, second));
    let pinned = initial.sessions[0].clone();
    connection
        .execute(
            "UPDATE session_message SET data=? WHERE session_id=? AND seq=1",
            params![
                json!({"text":"later replacement"}).to_string(),
                pinned.key.id
            ],
        )
        .unwrap();
    let (parsed, entries) = parse(source.as_ref(), &pinned);
    assert!(parsed.complete);
    assert_eq!(texts(&entries), ["first prompt"]);
}

#[test]
fn opencode_inline_tool_result_and_upstream_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "Shapes");
    oc_message(
        &connection,
        "main",
        "m1",
        1,
        "assistant",
        &json!({"content":[
            {"type":"reasoning","text":"inline reasoning"},
            {"type":"tool","name":"exec","state":{"status":"completed","input":{"command":"echo hi"},"content":[{"type":"text","text":"inline result"}]}},
            {"type":"tool","name":"exec","state":{"status":"streaming","input":"partial command"}}
        ]}),
    );
    part(
        &connection,
        "main",
        "m1",
        0,
        &json!({"type":"reasoning","text":""}),
    );
    part(
        &connection,
        "main",
        "m1",
        1,
        &json!({"type":"tool","name":"read","state":{"status":"completed","input":{"path":"notes.txt"},"content":[{"type":"file","uri":"file:///notes.txt","mime":"text/plain","name":"notes.txt"}]}}),
    );
    oc_message(
        &connection,
        "main",
        "m2",
        2,
        "shell",
        &json!({"command":"echo hi","output":{"output":"hi","cursor":2,"size":2,"truncated":false}}),
    );
    part(
        &connection,
        "main",
        "m1",
        2,
        &json!({"type":"tool","name":"exec","state":{"status":"error","input":{"command":"bad"},"error":"plain failure"}}),
    );
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert!(
        entries.iter().any(|entry| entry.source_id == "m1:inline-0"
            && entry.subtype.as_deref() == Some("reasoning"))
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.source_id == "m1:inline-1:result" && entry.text == "inline result")
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.source_id == "m1:inline-2" && entry.text == "exec\npartial command")
    );
    assert!(!entries.iter().any(|entry| entry.text.trim().is_empty()));
    assert!(entries.iter().any(|entry| entry.text == "notes.txt"));
    assert!(
        entries
            .iter()
            .any(|entry| entry.subtype.as_deref() == Some("shell") && entry.text == "echo hi\nhi")
    );
    assert!(entries.iter().any(|entry| entry.text == "plain failure"));
}

#[test]
fn opencode_legacy_keys_states_and_unknown_part_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    session(&connection, "main", None, None, "Fallbacks");
    oc_message(
        &connection,
        "main",
        "m1",
        1,
        "assistant",
        &json!({"content":[
            {"type":"text","text":"inline text","state":{"native":true},"providerState":{"secret":true}},
            {"type":"reasoning","text":"inline reasoning","state":{"native":true},"providerState":{"secret":true}},
            {"type":"tool","name":"exec","state":{"status":"running","input":{"command":"echo hi"}}},
            {"type":"tool","name":"exec","state":{"status":"error","input":{"command":"bad"},"error":{},"content":[{"type":"text","text":"partial output"}]}}
        ]}),
    );
    part(
        &connection,
        "main",
        "m1",
        0,
        &json!({"type":"future-part","text":"unknown part text","providerState":{"secret":true}}),
    );
    let (parsed, entries) = parsed(&ctx, Agent::Opencode, "main");
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert!(entries.iter().all(|entry| !entry.text.contains("secret")));
    assert!(entries.iter().any(|entry| entry.text == "inline text"));
    assert!(entries.iter().any(|entry| entry.text == "inline reasoning"));
    assert!(
        entries
            .iter()
            .any(|entry| entry.text == "exec\n{\"command\": \"echo hi\"}")
    );
    assert!(entries.iter().any(|entry| entry.text == "partial output"));
    assert!(entries.iter().any(|entry| {
        entry.role == "meta"
            && entry.kind == Kind::Meta
            && entry.origin == EntryOrigin::System
            && entry.subtype.as_deref() == Some("future-part")
            && entry.automated
            && entry.text == "unknown part text"
    }));
}

fn fingerprints(source: &dyn Source, ctx: &DiscoveryContext) -> BTreeMap<String, Fingerprint> {
    discover(source, ctx)
        .sessions
        .iter()
        .map(|raw| (raw.key.id.clone(), raw.fingerprint.clone()))
        .collect()
}

fn assert_only_changed(
    before: &BTreeMap<String, Fingerprint>,
    after: &BTreeMap<String, Fingerprint>,
    changed: &str,
) {
    for (id, fingerprint) in before {
        assert_eq!(
            fingerprint != &after[id],
            id == changed,
            "fingerprint change for {id}"
        );
    }
}

#[test]
fn opencode_changes_move_only_their_sessions_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = opencode_store(&ctx);
    opencode_session(&connection, "a", "first");
    opencode_session(&connection, "b", "second");
    oc_message(&connection, "a", "a-m2", 2, "assistant", &json!({}));
    part(
        &connection,
        "a",
        "a-m2",
        0,
        &json!({"type":"text","text":"one"}),
    );
    part(
        &connection,
        "a",
        "a-m2",
        1,
        &json!({"type":"text","text":"two"}),
    );
    let source = source_for(&ctx, Agent::Opencode).unwrap();

    let mut before = fingerprints(source.as_ref(), &ctx);
    oc_message(&connection, "a", "a-m3", 3, "user", &json!({"text":"more"}));
    let mut after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a");

    before = after;
    connection
        .execute(
            "UPDATE session_message SET time_updated=time_updated+1000 WHERE id='a-m2'",
            [],
        )
        .unwrap();
    after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a");

    before = after;
    connection
        .execute(
            "UPDATE session_part SET time_updated=time_updated+1000 WHERE message_id='a-m2'",
            [],
        )
        .unwrap();
    after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a");

    before = after;
    connection
        .execute(
            "DELETE FROM session_part WHERE message_id='a-m2' AND ordinal=0",
            [],
        )
        .unwrap();
    part(
        &connection,
        "a",
        "a-m2",
        0,
        &json!({"type":"text","text":"one"}),
    );
    after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a");
}

#[test]
fn devin_changes_move_only_their_sessions_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let connection = devin_store(&ctx);
    devin_session(&connection, "a", "first");
    devin_session(&connection, "b", "second");
    let source = source_for(&ctx, Agent::Devin).unwrap();

    let mut before = fingerprints(source.as_ref(), &ctx);
    node(
        &connection,
        "a",
        2,
        Some(1),
        &message("assistant", "model", "added"),
        &json!({}),
    );
    let mut after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a");

    before = after;
    connection
        .execute(
            "INSERT INTO subagent_heads VALUES('a','agent1',2,1786356250)",
            [],
        )
        .unwrap();
    after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "");
    assert!(after.contains_key("a/agent1"));

    before = after;
    connection
        .execute(
            "UPDATE subagent_heads SET chain_node_id=1 WHERE session_id='a'",
            [],
        )
        .unwrap();
    after = fingerprints(source.as_ref(), &ctx);
    assert_only_changed(&before, &after, "a/agent1");
}

fn excluding(ctx: &DiscoveryContext, ids: &[&str], paths: &[PathBuf]) -> DiscoveryContext {
    let list = slugline::Exclusions::new(
        ids.iter().map(|id| id.parse().unwrap()).collect(),
        paths.iter().cloned(),
    )
    .unwrap();
    ctx.clone().with_exclusions(list)
}

#[test]
fn guarded_database_sources_validate_all_dependencies_and_pinned_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    devin_session(&devin_store(&ctx), "main", "text");
    opencode_session(&opencode_store(&ctx), "main", "text");
    let staging = dir.path().join("stage");
    fs::create_dir(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
    for agent in [Agent::Devin, Agent::Opencode] {
        let raw = source_for(&ctx, agent)
            .unwrap()
            .discover(&ctx)
            .unwrap()
            .sessions
            .remove(0);
        let listed = excluding(&ctx, &["devin:main", "opencode:main"], &[]);
        assert!(source_for(&listed, agent).unwrap().drifted(&raw));
        let private = &raw.snapshot.as_ref().unwrap().database;
        for path in raw
            .dependencies
            .iter()
            .cloned()
            .chain(sqlite::dependencies(private))
        {
            let held = excluding(&ctx, &[], std::slice::from_ref(&path));
            let source = source_for(&held, agent).unwrap();
            assert!(source.drifted(&raw));
            assert!(matches!(
                slugline::read_raw(&held, &raw),
                Err(Error::Excluded(_))
            ));
            assert!(matches!(
                source.content_hashes(&[&raw]),
                Err(Error::Excluded(_))
            ));
            if raw.dependencies.contains(&path) {
                let found = source.inventory(&held, None, None).unwrap();
                assert_eq!(&found.matches.entries, held.exclusions());
                assert!(found.discovery.complete_agents.contains(&agent));
                assert!(found.discovery.sessions.is_empty());
                let mut stale = raw.clone();
                stale.snapshot = None;
                stale.dependencies.truncate(1);
                assert!(matches!(
                    source.content_hashes(&[&stale]),
                    Err(Error::Excluded(_))
                ));
            }
        }
        let held = excluding(&ctx, &[], std::slice::from_ref(&staging));
        let source = source_for_in(&held, agent, &staging).unwrap();
        let found = source.discover(&held).unwrap();
        assert_eq!(found.advisories[0].code, "sessions_excluded");
        let mut fresh = raw.clone();
        fresh.snapshot = None;
        assert!(matches!(
            source.content_hashes(&[&fresh]),
            Err(Error::Excluded(_))
        ));
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        let other = context(&dir.path().join("other"));
        let foreign = if agent == Agent::Devin {
            devin_session(&devin_store(&other), "main", "foreign");
            &other.roots.devin_sessions_db
        } else {
            opencode_session(&opencode_store(&other), "main", "foreign");
            &other.roots.opencode_db
        };
        fresh.snapshot = Some(sqlite::snapshot(foreign).unwrap().0);
        assert!(matches!(
            slugline::read_raw(&held, &fresh),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            source.content_hashes(&[&fresh]),
            Err(Error::InvalidArgument(_))
        ));
        fresh.snapshot = raw.snapshot.clone();
        fresh.source = "foreign".into();
        assert!(matches!(
            source.content_hashes(&[&fresh]),
            Err(Error::InvalidArgument(_))
        ));
    }
}

#[test]
fn devin_keeps_visible_chains_and_refreshes_when_visibility_changes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let db = devin_store(&ctx);
    main_session(&db, "main");
    with_child(&db, "main");
    node(
        &db,
        "main",
        23,
        None,
        &message("user", "subagent_task", "kept"),
        &json!({}),
    );
    db.execute_batch("INSERT INTO subagent_heads VALUES('main','second',23,1786356250);
        UPDATE message_nodes SET chat_message=x'ff',metadata=x'ff',parent_node_id=x'ff' WHERE node_id=22;").unwrap();
    let original = slugline::discover_agent(&ctx, Agent::Devin).unwrap();
    let held = excluding(&ctx, &["devin:main/agent1"], &[]);
    let source = source_for(&held, Agent::Devin).unwrap();
    let found = source
        .inventory(&held, Some(&Lookup::of(&original.sessions)), None)
        .unwrap();
    assert_eq!(&found.matches.entries, held.exclusions());
    let found = found.discovery;
    assert_eq!(found.sessions.len(), 2);
    assert!(found.sessions.iter().all(|raw| raw.snapshot.is_some()));
    let hashes = all_hashes(source.as_ref(), &found);
    for raw in &found.sessions {
        let (parsed, entries) = parse(source.as_ref(), raw);
        assert_eq!(hashes[&raw.source], parsed.content_hash.unwrap());
        assert!(parsed.complete);
        if raw.key.id == "main" {
            assert_eq!(entries.len(), 10);
            assert_eq!(entries[0].text, "needle devin café 🦀");
        } else {
            assert_eq!(texts(&entries), ["kept"]);
        }
        let target = source.locate(&held, &raw.key).unwrap();
        assert_eq!(target.sessions.len(), 1);
        assert_eq!(target.sessions[0].fingerprint, raw.fingerprint);
    }
    let hidden = find(&original, "main/agent1");
    assert!(matches!(
        slugline::read_raw(&held, hidden),
        Err(Error::Excluded(_))
    ));
    assert!(matches!(
        source.content_hashes(&[hidden]),
        Err(Error::Excluded(_))
    ));
    db.execute_batch("UPDATE message_nodes SET chat_message='changed' WHERE node_id=22;")
        .unwrap();
    let lookup = Lookup::of(&found.sessions).verifying(hashes.clone());
    let reused = source.discover_with(&held, Some(&lookup)).unwrap();
    assert_eq!(lookup.verified.borrow().len(), 2);
    assert!(reused.sessions.iter().all(|raw| raw.snapshot.is_none()));
    assert_eq!(all_hashes(source.as_ref(), &reused), hashes);
}

#[test]
fn devin_fingerprint_follows_the_visible_nodes_when_totals_match() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let db = devin_store(&ctx);
    devin_session(&db, "main", "prompt");
    for id in 2..=5 {
        let chat = message("user", "subagent_task", "child");
        node(&db, "main", id, None, &chat, &json!({}));
    }
    db.execute_batch(
        "INSERT INTO subagent_heads VALUES('main','hidden',4,1786356250);
         INSERT INTO subagent_heads VALUES('main','second',2,1786356250);
         INSERT INTO subagent_heads VALUES('main','third',5,1786356250);",
    )
    .unwrap();
    let held = excluding(&ctx, &["devin:main/hidden"], &[]);
    let source = source_for(&held, Agent::Devin).unwrap();
    let before = discover(source.as_ref(), &held);
    db.execute_batch("UPDATE subagent_heads SET chain_node_id=3 WHERE agent_id='second'")
        .unwrap();
    let after = discover(source.as_ref(), &held);
    assert_ne!(
        find(&before, "main").fingerprint,
        find(&after, "main").fingerprint
    );
}

#[test]
fn opencode_filters_before_projection_and_legacy_migration_checks() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let db = opencode_store(&ctx);
    opencode_session(&db, "visible", "kept");
    opencode_session(&db, "hidden", "other");
    db.execute_batch("INSERT INTO session(id) VALUES('hidden');
        ALTER TABLE session_message RENAME TO messages;
        CREATE VIEW session_message AS SELECT rowid AS rowid, id, session_id, type, seq, data,
            CASE WHEN session_id='hidden' THEN abs(-9223372036854775808) ELSE time_updated END AS time_updated FROM messages;").unwrap();
    let original = slugline::discover_agent(&ctx, Agent::Opencode).unwrap();
    assert_eq!(original.diagnostics[0].code, "source_unavailable");
    let held = excluding(&ctx, &["opencode:hidden"], &[]);
    let source = source_for(&held, Agent::Opencode).unwrap();
    let found = source.inventory(&held, None, None).unwrap();
    assert_eq!(&found.matches.entries, held.exclusions());
    assert!(found.discovery.complete_agents.contains(&Agent::Opencode));
    let raw = find(&found.discovery, "visible");
    let (parsed, entries) = parse(source.as_ref(), raw);
    assert_eq!(texts(&entries), ["kept"]);
    assert_eq!(
        source.content_hashes(&[raw]).unwrap()[&raw.source],
        parsed.content_hash.unwrap()
    );
    let located = slugline::locate_session(&ctx, &raw.key).unwrap();
    assert_eq!(located.raw.unwrap().fingerprint, raw.fingerprint);
}

#[test]
fn opencode_excluded_legacy_folder_is_an_intentional_omission() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    fs::create_dir_all(&ctx.roots.opencode_legacy_storage).unwrap();
    let held = excluding(
        &ctx,
        &[],
        std::slice::from_ref(&ctx.roots.opencode_legacy_storage),
    );
    let found = slugline::discover_agent(&held, Agent::Opencode).unwrap();
    assert!(found.complete_agents.contains(&Agent::Opencode));
    assert_eq!(found.advisories[0].code, "sessions_excluded");
}

#[test]
fn devin_filters_hidden_parent_and_child_heads_before_projection() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let db = devin_store(&ctx);
    for id in ["main", "other"] {
        devin_session(&db, id, "text");
        with_child(&db, id);
    }
    db.execute_batch(
        "ALTER TABLE subagent_heads RENAME TO heads;
        CREATE VIEW subagent_heads AS SELECT session_id,agent_id,
            abs(-9223372036854775808) AS chain_node_id,updated_at FROM heads;",
    )
    .unwrap();
    let original = slugline::discover_agent(&ctx, Agent::Devin).unwrap();
    assert_eq!(original.diagnostics[0].code, "source_unavailable");
    let held = excluding(
        &ctx,
        &["devin:main/agent1", "devin:other", "devin:other/agent1"],
        &[],
    );
    let source = source_for(&held, Agent::Devin).unwrap();
    let found = source.inventory(&held, None, None).unwrap();
    assert_eq!(&found.matches.entries, held.exclusions());
    assert_eq!(found.discovery.sessions.len(), 1);
    let raw = find(&found.discovery, "main");
    assert_eq!(texts(&parse(source.as_ref(), raw).1), ["text"]);
    assert_eq!(
        slugline::locate_session(&ctx, &raw.key)
            .unwrap()
            .raw
            .unwrap()
            .key,
        raw.key
    );
}

#[test]
fn guarded_snapshots_reject_a_retargeted_parent_directory() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first");
    let current = dir.path().join("current");
    let second = dir.path().join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    symlink(&first, &current).unwrap();
    let ctx = context(&current);
    devin_session(&devin_store(&ctx), "main", "first");
    let found = slugline::discover_agent(&ctx, Agent::Devin).unwrap();
    let raw = find(&found, "main");
    fs::remove_file(&current).unwrap();
    symlink(&second, &current).unwrap();
    devin_session(&devin_store(&ctx), "main", "second");
    let held = excluding(&ctx, &[], &[first]);
    let source = source_for(&held, Agent::Devin).unwrap();
    assert!(matches!(
        slugline::read_raw(&held, raw),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        source.content_hashes(&[raw]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(texts(&parsed(&held, Agent::Devin, "main").1), ["second"]);
}

#[test]
fn unrelated_exclusions_preserve_diagnostics_for_missing_identities() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let devin = devin_store(&ctx);
    let opencode = opencode_store(&ctx);
    let held = excluding(&ctx, &["devin:missing", "opencode:missing"], &[]);
    let diagnostic = |agent| {
        slugline::discover_agent(&held, agent).unwrap().diagnostics[0]
            .code
            .clone()
    };
    opencode
        .execute_batch("INSERT INTO session(id) VALUES(NULL)")
        .unwrap();
    assert_eq!(diagnostic(Agent::Opencode), "migration_pending");
    opencode
        .execute_batch("INSERT INTO session_v2(id) VALUES(NULL)")
        .unwrap();
    assert_eq!(diagnostic(Agent::Opencode), "source_unavailable");
    devin
        .execute_batch("INSERT INTO sessions(id) VALUES(NULL)")
        .unwrap();
    assert_eq!(diagnostic(Agent::Devin), "source_unavailable");
    devin
        .execute_batch(
            "DELETE FROM sessions; DROP TABLE subagent_heads;
        CREATE TABLE subagent_heads(session_id, agent_id, chain_node_id);
        INSERT INTO subagent_heads VALUES('main',NULL,1)",
        )
        .unwrap();
    devin_session(&devin, "main", "visible");
    assert_eq!(diagnostic(Agent::Devin), "source_unavailable");
}

#[test]
fn case_distinct_ids_keep_separate_fingerprints_and_hashes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let devin = devin_store(&ctx);
    let opencode = opencode_store(&ctx);
    for id in ["A", "a"] {
        devin_session(&devin, id, id);
        node(
            &devin,
            id,
            2,
            Some(1),
            &message("assistant", "assistant", id),
            &json!({}),
        );
        opencode_session(&opencode, id, id);
    }
    for (db, table) in [(&devin, "message_nodes"), (&opencode, "session_message")] {
        db.execute_batch(&format!(
            "ALTER TABLE {table} RENAME TO original;
             CREATE VIEW {table} AS SELECT rowid AS rowid, session_id COLLATE NOCASE AS session_id, * FROM original"
        )).unwrap();
    }
    for agent in [Agent::Devin, Agent::Opencode] {
        let source = source_for(&ctx, agent).unwrap();
        let found = discover(source.as_ref(), &ctx);
        let hashes = all_hashes(source.as_ref(), &found);
        assert_eq!(hashes.len(), 2);
        for raw in &found.sessions {
            let located = slugline::locate_session(&ctx, &raw.key)
                .unwrap()
                .raw
                .unwrap();
            assert_eq!(raw.fingerprint, located.fingerprint);
            let (parsed, entries) = parse(source.as_ref(), raw);
            assert_eq!(hashes[&raw.source], parsed.content_hash.unwrap());
            if agent == Agent::Opencode {
                assert_eq!(texts(&entries), [raw.key.id.as_str()]);
            }
        }
        if agent == Agent::Opencode {
            let data = json!({"text": "changed", "time": {"created": 1_786_356_001_000_i64}});
            let changed = opencode
                .execute(
                    "UPDATE original SET data=? WHERE session_id COLLATE BINARY='a'",
                    [data.to_string()],
                )
                .unwrap();
            assert_eq!(changed, 1);
            let after = all_hashes(source.as_ref(), &discover(source.as_ref(), &ctx));
            let upper = &find(&found, "A").source;
            let lower = &find(&found, "a").source;
            assert_eq!(hashes[upper], after[upper]);
            assert_ne!(hashes[lower], after[lower]);
        }
    }
}
