use rusqlite::Connection;
use sha2::{Digest, Sha256};
use slugline::{
    Agent, DiscoveryContext, Error, Exclusions, SessionKey, TailCursor, list_sessions,
    locate_session, read_from_offset, read_from_offset_in, read_raw, read_session, resolve_roots,
    sources::{
        AppendObserver, AppendState, Discovery, DiscoveryLookup, KnownSource, ParseOptions,
        ParsedSession, PrefixCheck, RawSession, Source, source_for, source_for_in,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

const AGENT: Agent = Agent::Antigravity;
const STEP: &str = "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"created_at\":\"2026-08-10T10:00:00Z\",\"content\":\"visible prompt\"}\n";

fn key(id: &str) -> SessionKey {
    SessionKey {
        agent: AGENT,
        id: id.into(),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn fixture(dir: &Path) -> (DiscoveryContext, Connection) {
    let ctx =
        DiscoveryContext::new(resolve_roots(dir, &BTreeMap::new()).unwrap(), 0).with_indexing();
    let root = &ctx.roots.antigravity_data;
    fs::create_dir_all(root).unwrap();
    let db = Connection::open(root.join("conversation_summaries.db")).unwrap();
    db.execute_batch("CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY,title TEXT,step_count INTEGER,workspace_uris TEXT,last_modified_time TEXT);
    INSERT INTO conversation_summaries VALUES ('parent','Parent',0,'[\"file:///project%20dir\"]',NULL),('child','',1,'','2099-01-01 01:00:00.123+01:00'),('missing','Missing',1,NULL,NULL);
    CREATE TABLE conversation_parents(conversation_id TEXT,parent_id TEXT);
    INSERT INTO conversation_parents VALUES('child','parent');
    CREATE TABLE conversations_fts(conversation_id TEXT,chunk_index INTEGER,title TEXT,archived INTEGER,workspace TEXT);
    INSERT INTO conversations_fts VALUES ('child',-1,'FTS title',1,NULL);").unwrap();
    (ctx, db)
}

fn find<'a>(found: &'a Discovery, id: &str) -> &'a RawSession {
    found
        .sessions
        .iter()
        .find(|raw| raw.key == key(id))
        .unwrap()
}

fn exclude(ctx: &DiscoveryContext, paths: impl IntoIterator<Item = PathBuf>) -> DiscoveryContext {
    ctx.clone()
        .with_exclusions(Exclusions::new(BTreeSet::new(), paths).unwrap())
}

fn log(root: &Path) -> PathBuf {
    root.join("brain/child/.system_generated/logs/transcript_full.jsonl")
}

fn native(root: &Path, id: &str) {
    let path = root.join("conversations").join(format!("{id}.db"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Connection::open(path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);
            INSERT INTO steps VALUES(0,14,3,NULL,NULL,X'080e20032a080a0608a0c2e6d3069a010f120d6e61746976652070726f6d7074',0);",
        )
        .unwrap();
}

fn trajectory(root: &Path, id: &str, data: &[u8]) {
    native(root, id);
    let db = Connection::open(root.join("conversations").join(format!("{id}.db"))).unwrap();
    db.execute_batch("CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    db.execute(
        "INSERT INTO trajectory_metadata_blob VALUES ('other', X'80'), ('main', ?1)",
        [data],
    )
    .unwrap();
}

fn native_context(home: &Path) -> DiscoveryContext {
    let ctx = DiscoveryContext::new(resolve_roots(home, &BTreeMap::new()).unwrap(), 0);
    fs::create_dir_all(ctx.roots.antigravity_data.join("brain")).unwrap();
    ctx
}

fn parse(source: &dyn Source, raw: &RawSession) -> ParsedSession {
    source
        .parse(raw, &ParseOptions::default(), None, &mut |_| Ok(()))
        .unwrap()
}

#[test]
fn native_parent_fills_the_index_gap_in_every_reader() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    trajectory(root, "top", b"\x2a\x03top\x32\x03top");
    trajectory(root, "middle", b"\x2a\x03top\x32\x03top");
    trajectory(root, "leaf", b"\x2a\x03top\x32\x06middle");
    trajectory(root, "indexed", b"\x2a\x03top\x32\x06middle");
    Connection::open(root.join("conversation_summaries.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT, workspace_uris TEXT);
             INSERT INTO conversation_summaries VALUES
                ('top', '', NULL), ('middle', NULL, NULL),
                ('leaf', '', '[\"file:///project\"]'), ('indexed', 'top', NULL);",
        )
        .unwrap();
    for ctx in [ctx.clone(), ctx.with_indexing()] {
        let reader = source_for(&ctx, AGENT).unwrap();
        let found = reader.discover(&ctx).unwrap();
        let listed = list_sessions(&ctx).unwrap();
        for (id, parent) in [
            ("top", None),
            ("middle", Some(key("top"))),
            ("leaf", Some(key("middle"))),
            ("indexed", Some(key("top"))),
        ] {
            let raw = find(&found, id);
            let located = locate_session(&ctx, &key(id)).unwrap().raw.unwrap();
            assert_eq!(raw.fingerprint, located.fingerprint);
            let parsed = parse(reader.as_ref(), raw);
            assert!(parsed.complete);
            assert_eq!(parsed.session.parent, parent);
            let direct = read_raw(&ctx, &located).unwrap();
            assert_eq!(direct.session, parsed.session);
            assert_eq!(direct.entries[0].automated, parent.is_some());
            assert!(listed.sessions.contains(&parsed.session));
            assert_eq!(
                read_session(&ctx, &key(id))
                    .unwrap()
                    .transcript
                    .unwrap()
                    .session,
                parsed.session
            );
        }
    }
}

#[test]
fn a_listed_ancestor_hides_blob_descendants_before_emission() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    native(root, "top");
    trajectory(root, "middle", b"\x2a\x03top\x32\x03top");
    trajectory(root, "leaf", b"\x32\x06middle");
    trajectory(root, "orphan", b"\x2a\x03top\x32\x07missing");
    trajectory(root, "sibling", b"\x32\x03top");
    native(root, "visible");
    Connection::open(root.join("conversation_summaries.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT);
             INSERT INTO conversation_summaries VALUES ('top'), ('middle'), ('leaf'), ('orphan'), ('sibling'), ('visible');",
        )
        .unwrap();
    let export = root.join("brain/leaf/.system_generated/logs/transcript.jsonl");
    write(&export, STEP);
    write(
        &ctx.roots
            .archive
            .as_ref()
            .unwrap()
            .join("antigravity/leaf.jsonl"),
        STEP,
    );
    for ctx in [ctx.clone(), ctx.with_indexing()] {
        let found = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
        for (ancestor, ids) in [
            ("top", &["leaf", "middle", "orphan", "sibling"][..]),
            ("middle", &["leaf"][..]),
        ] {
            let guarded = ctx
                .clone()
                .with_exclusions(Exclusions::new(BTreeSet::from([key(ancestor)]), []).unwrap());
            let reader = source_for(&guarded, AGENT).unwrap();
            let inventory = reader.inventory(&guarded, None, None).unwrap();
            assert_eq!(&inventory.matches.entries, guarded.exclusions());
            assert!(inventory.matches.left_out);
            assert_eq!(inventory.discovery.diagnostics, []);
            assert_eq!(find(&inventory.discovery, "visible").key, key("visible"));
            for id in ids {
                assert!(
                    inventory
                        .discovery
                        .sessions
                        .iter()
                        .all(|raw| raw.key != key(id))
                );
                let located = locate_session(&guarded, &key(id)).unwrap();
                assert!(located.complete);
                assert!(located.raw.is_none());
                assert_eq!(located.advisories[0].code, "sessions_excluded");
                assert!(
                    read_session(&guarded, &key(id))
                        .unwrap()
                        .transcript
                        .is_none()
                );
                let raw = find(&found, id);
                assert!(reader.drifted(raw));
                assert!(matches!(
                    reader.parse(raw, &ParseOptions::default(), None, &mut |_| panic!(
                        "excluded entry"
                    )),
                    Err(Error::Excluded(_))
                ));
            }
            assert!(matches!(
                read_from_offset_in(&guarded, AGENT, &export, &TailCursor::default(), None),
                Err(Error::Excluded(_))
            ));
        }
    }
}

#[test]
fn an_export_can_inherit_a_parent_from_a_database_without_steps() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    trajectory(root, "child", b"\x32\x06parent");
    Connection::open(root.join("conversations/child.db"))
        .unwrap()
        .execute_batch("DROP TABLE steps")
        .unwrap();
    let read = child_transcript(&ctx);
    assert_eq!(read.session.parent, Some(key("parent")));
    assert!(read.entries[0].automated);
    assert_eq!(read.entries[0].text, "visible prompt");
    assert_eq!(read.diagnostics[0].code, "source_unavailable");
}

#[test]
fn invalid_native_ids_and_bad_metadata_have_distinct_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    trajectory(root, "self", b"\x2a\x04self\x32\x04self");
    trajectory(root, "empty", b"\x2a\x00\x32\x00");
    trajectory(root, "invalid", b"\x2a\x03../\x32\x03a/b");
    trajectory(root, "broken", b"\x32\x06short");
    let reader = source_for(&ctx, AGENT).unwrap();
    let found = reader.discover(&ctx).unwrap();
    for id in ["self", "empty", "invalid"] {
        let parsed = read_raw(&ctx, find(&found, id)).unwrap();
        assert!(parsed.complete);
        assert_eq!(parsed.session.parent, None);
        assert!(!parsed.entries[0].automated);
    }
    let raw = find(&found, "broken");
    let parsed = read_raw(&ctx, raw).unwrap();
    assert_eq!(parsed.entries[0].text, "native prompt");
    assert_eq!(parsed.session.parent, None);
    assert_eq!(parsed.diagnostics[0].code, "malformed_metadata");
    assert!(!parsed.complete);
    let guarded = ctx.with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    let reader = source_for(&guarded, AGENT).unwrap();
    let found = reader.discover(&guarded).unwrap();
    assert!(!found.complete_agents.contains(&AGENT));
    assert_eq!(found.diagnostics[0].code, "malformed_metadata");
    let parsed = read_raw(&guarded, raw).unwrap();
    assert!(!parsed.complete);
    assert_eq!(parsed.entries, []);
}

#[test]
fn cached_discovery_rechecks_changed_ancestors_even_with_known_children() {
    struct Known(BTreeMap<String, KnownSource>);
    impl DiscoveryLookup for Known {
        fn known(&self, source: &str) -> Option<KnownSource> {
            self.0.get(source).cloned()
        }
    }

    for indexing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let ctx = native_context(dir.path())
            .with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
        let ctx = if indexing { ctx.with_indexing() } else { ctx };
        let root = &ctx.roots.antigravity_data;
        trajectory(root, "middle", b"");
        trajectory(root, "leaf", b"\x32\x06middle");
        let index = Connection::open(root.join("conversation_summaries.db")).unwrap();
        index
            .execute_batch(
                "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
                 INSERT INTO conversation_summaries VALUES ('leaf', NULL), ('middle', NULL);",
            )
            .unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let reader = source_for_in(&ctx, AGENT, &staging).unwrap();
        let first = reader.discover(&ctx).unwrap();
        let lookup = Known(
            first
                .sessions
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
        );
        let expected = find(&first, "leaf").fingerprint.clone();
        drop(first);
        fs::remove_dir(&staging).unwrap();
        let repeated = reader.discover_with(&ctx, Some(&lookup)).unwrap();
        assert_eq!(repeated.diagnostics, []);
        assert_eq!(find(&repeated, "leaf").fingerprint, expected);
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let middle = Connection::open(root.join("conversations/middle.db")).unwrap();
        middle
            .execute(
                "UPDATE trajectory_metadata_blob SET data=X'3203746f70' WHERE id='main'",
                [],
            )
            .unwrap();
        let changed = reader.discover_with(&ctx, Some(&lookup)).unwrap();
        assert_eq!(changed.sessions.len(), 0);
        assert!(changed.complete_agents.contains(&AGENT));
        assert_eq!(changed.advisories[0].code, "sessions_excluded");
        assert!(reader.drifted(find(&repeated, "leaf")));
        assert!(matches!(
            read_raw(&ctx, find(&repeated, "leaf")),
            Err(Error::Excluded(_))
        ));
        middle
            .execute(
                "UPDATE trajectory_metadata_blob SET data=X'' WHERE id='main'",
                [],
            )
            .unwrap();
        let restored = reader.discover_with(&ctx, Some(&lookup)).unwrap();
        assert_eq!(restored.sessions.len(), 2);
        index
            .execute(
                "UPDATE conversation_summaries SET parent_conversation_id='top' WHERE conversation_id='middle'",
                [],
            )
            .unwrap();
        let changed = reader.discover_with(&ctx, Some(&lookup)).unwrap();
        assert_eq!(changed.sessions.len(), 0);
        assert!(changed.complete_agents.contains(&AGENT));
    }
}

#[test]
fn parent_only_rows_and_invalid_primary_links_are_checked_before_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    native(root, "child");
    native(root, "visible");
    Connection::open(root.join("conversation_summaries.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
             INSERT INTO conversation_summaries VALUES ('child', 'child'), ('visible', 'bad/id'), ('padded', ' other ');
             CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);
             INSERT INTO conversation_parents VALUES ('child', 'missing'), ('missing', 'top'), ('padded', 'top');",
        )
        .unwrap();
    for ctx in [ctx.clone(), ctx.with_indexing()] {
        assert_eq!(child_transcript(&ctx).session.parent, Some(key("missing")));
        let visible = read_session(&ctx, &key("visible"))
            .unwrap()
            .transcript
            .unwrap();
        assert_eq!(visible.session.parent, None);
        assert!(!visible.entries[0].automated);
        let guarded =
            ctx.with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
        let reader = source_for(&guarded, AGENT).unwrap();
        let found = reader.discover(&guarded).unwrap();
        assert_eq!(found.sessions.len(), 1);
        assert_eq!(found.sessions[0].key, key("visible"));
        assert_eq!(
            reader
                .locate(&guarded, &key("child"))
                .unwrap()
                .sessions
                .len(),
            0
        );
    }
}

#[test]
fn unreadable_parent_index_blocks_guarded_emission() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    native(root, "child");
    let index = Connection::open(root.join("conversation_summaries.db")).unwrap();
    index
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
             INSERT INTO conversation_summaries VALUES ('child', X'ff');",
        )
        .unwrap();
    let guarded = ctx
        .clone()
        .with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    for sql in [
        "UPDATE conversation_summaries SET parent_conversation_id=X'ff'",
        "UPDATE conversation_summaries SET parent_conversation_id=NULL;
         CREATE TABLE conversation_parents(conversation_id TEXT);",
        "DROP TABLE conversation_parents;
         CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);
         INSERT INTO conversation_parents VALUES ('child', X'ff');",
        "UPDATE conversation_parents SET conversation_id=CAST('child' AS BLOB), parent_id='top';",
    ] {
        index.execute_batch(sql).unwrap();
        let reader = source_for(&guarded, AGENT).unwrap();
        let found = reader.discover(&guarded).unwrap();
        assert!(!found.complete_agents.contains(&AGENT));
        assert_eq!(found.diagnostics[0].code, "malformed_metadata");
        let target = locate_session(&guarded, &key("child")).unwrap();
        assert!(!target.complete);
        assert_eq!(target.diagnostics[0].code, "malformed_metadata");
        let parsed = read_raw(&guarded, find(&found, "child")).unwrap();
        assert!(!parsed.complete);
        assert_eq!(parsed.entries, []);
    }
}

#[test]
fn guarded_inventory_distinguishes_id_case_and_checks_a_supplemental_only_index() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path())
        .with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    let root = &ctx.roots.antigravity_data;
    native(root, "first");
    native(root, "second");
    let db = Connection::open(root.join("conversation_summaries.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE conversation_summaries(conversation_id TEXT COLLATE NOCASE, parent_conversation_id TEXT);
         INSERT INTO conversation_summaries VALUES ('first', 'mid'), ('second', 'MID');
         CREATE TABLE conversation_parents(Conversation_ID TEXT, parent_id TEXT);
         INSERT INTO conversation_parents VALUES ('mid', 'top'), ('MID', 'top');",
    )
    .unwrap();
    for ctx in [&ctx, &ctx.clone().with_indexing()] {
        let reader = source_for(ctx, AGENT).unwrap();
        let found = reader.discover(ctx).unwrap();
        assert!(found.complete_agents.contains(&AGENT));
        assert!(found.sessions.is_empty());
        for id in ["first", "second"] {
            let target = locate_session(ctx, &key(id)).unwrap();
            assert!(target.complete);
            assert!(target.raw.is_none());
        }
    }
    db.execute_batch(
        "DROP TABLE conversation_parents;
         CREATE TABLE conversation_parents(parent_id TEXT);
         UPDATE conversation_summaries SET parent_conversation_id='top';",
    )
    .unwrap();
    let found = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
    assert!(found.complete_agents.contains(&AGENT));
    assert!(found.sessions.is_empty());
    db.execute_batch(
        "DROP TABLE conversation_summaries;
         DROP TABLE conversation_parents;
         CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);
         INSERT INTO conversation_parents VALUES ('first', 'mid'), ('second', 'MID'), ('mid','top'), ('MID','top');",
    )
    .unwrap();
    let found = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
    assert!(found.complete_agents.contains(&AGENT));
    assert!(found.sessions.is_empty());
}

#[test]
fn an_oversized_trajectory_cannot_supply_a_parent() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path());
    let mut blob = vec![0x42, 0x80, 0x80, 0x80, 0x08];
    blob.resize(blob.len() + 16 * 1024 * 1024, 0);
    blob.extend(b"\x32\x03top");
    trajectory(&ctx.roots.antigravity_data, "child", &blob);
    let read = child_transcript(&ctx);
    assert_eq!(read.diagnostics[0].code, "malformed_metadata");
    assert_eq!(read.entries[0].text, "native prompt");
    let guarded = ctx.with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    let result = child_transcript(&guarded);
    assert!(!result.complete);
    assert_eq!(result.entries, []);
}

#[test]
fn summary_inventory_and_targeted_metadata_agree() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    assert!(found.complete_agents.contains(&AGENT));
    assert_eq!(found.sessions.len(), 3);
    let parent = find(&found, "parent");
    assert!(
        parent
            .source
            .ends_with("conversation_summaries.db#session=parent")
    );
    assert!(read_raw(&ctx, parent).unwrap().complete);
    assert!(!read_raw(&ctx, find(&found, "missing")).unwrap().complete);
    write(&log(root), STEP);
    write(&root.join("conversations/child.pb"), "opaque");
    write(&root.join("conversations/bad id.db"), "bad");
    write(&root.join("annotations/child.pbtxt"), "archived:false");
    let located = source.locate(&ctx, &key("child")).unwrap();
    assert_eq!(located.diagnostics, []);
    assert_eq!(located.sessions.len(), 1);
    let raw = find(&located, "child");
    assert!(raw.source.ends_with("child.pb"));
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.session.title.as_deref(), Some("FTS title"));
    assert_eq!(read.session.parent, Some(key("parent")));
    assert_eq!(read.session.cwd.as_deref(), Some(Path::new("/project dir")));
    assert!(!read.session.archived);
    assert_eq!(read.session.source_updated_at, Some(4_070_908_800_123));
    assert!(read.entries[0].automated);
    assert_eq!(read.next_offset, None);
    db.execute(
        "INSERT INTO conversations_fts VALUES ('child',-1,'New',1,'/new')",
        [],
    )
    .unwrap();
    let updated = source.discover(&ctx).unwrap();
    let read = read_raw(&ctx, find(&updated, "child")).unwrap();
    assert_eq!(read.session.title.as_deref(), Some("New"));
    assert_eq!(read.session.cwd.as_deref(), Some(Path::new("/new")));
    assert_eq!(read.diagnostics[0].code, "malformed_metadata");
}

#[test]
fn local_companions_hide_live_archived_and_offset_reads() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let path = log(root);
    write(&path, STEP);
    write(
        &ctx.roots
            .archive
            .as_ref()
            .unwrap()
            .join("antigravity/child.jsonl"),
        STEP,
    );
    let found = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
    let mut stale = find(&found, "child").clone();
    stale.dependencies.truncate(1);
    for hidden in [
        "annotations/child.pbtxt",
        "brain/child/.system_generated/logs/transcript.jsonl",
        "brain/child/.system_generated/logs/transcript_full.jsonl",
        "conversations/child.pb",
        "conversations/child.db-wal",
        "conversations/child.db-shm",
        "conversations/child.db-journal",
    ] {
        let guarded = exclude(&ctx, [root.join(hidden)]);
        let source = source_for(&guarded, AGENT).unwrap();
        let inventory = source.inventory(&guarded, None, None).unwrap();
        assert_eq!(&inventory.matches.entries, guarded.exclusions());
        assert_eq!(
            inventory
                .discovery
                .sessions
                .iter()
                .map(|r| &r.key.id)
                .collect::<Vec<_>>(),
            ["missing", "parent"]
        );
        assert!(inventory.discovery.complete_agents.contains(&AGENT));
        assert!(
            source
                .locate(&guarded, &key("child"))
                .unwrap()
                .sessions
                .is_empty()
        );
        assert!(matches!(
            read_raw(&guarded, &stale),
            Err(Error::Excluded(_))
        ));
        assert!(source.drifted(&stale));
        assert_eq!(source.transcript(&stale), None);
        assert!(matches!(
            read_from_offset_in(&guarded, AGENT, &path, &TailCursor::from_offset(0), None),
            Err(Error::Excluded(_))
        ));
    }
}

#[test]
fn hidden_shared_files_are_optional_and_hidden_parents_supply_no_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let path = log(root);
    write(&path, STEP);
    let history = root.join("history.jsonl");
    let cache = root.join("cache/last_conversations.json");
    write(
        &history,
        "{\"conversationId\":\"parent\",\"workspace\":\"/private\"}\n",
    );
    write(&cache, "{\"/cached\":\"parent\"}");
    db.execute(
        "UPDATE conversation_summaries SET title=X'FF' WHERE conversation_id='parent'",
        [],
    )
    .unwrap();
    let guarded = exclude(&ctx, [root.join("annotations/parent.pbtxt")]);
    let found = source_for(&guarded, AGENT)
        .unwrap()
        .discover(&guarded)
        .unwrap();
    let read = read_raw(&guarded, find(&found, "child")).unwrap();
    assert_eq!(read.session.parent, None);
    assert_eq!(read.session.cwd, None);
    assert_eq!(read.session.title.as_deref(), Some("FTS title"));
    let unguarded = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
    write(
        &history,
        "{\"conversationId\":\"child\",\"workspace\":\"/hidden\"}\n",
    );
    write(&cache, "{\"/public\":\"child\"}");
    let guarded = exclude(
        &ctx,
        [root.join("conversation_summaries.db-shm"), history.clone()],
    );
    let source = source_for(&guarded, AGENT).unwrap();
    let found = source.inventory(&guarded, None, None).unwrap();
    assert_eq!(found.discovery.sessions.len(), 1);
    assert!(found.discovery.complete_agents.contains(&AGENT));
    assert_eq!(&found.matches.entries, guarded.exclusions());
    let raw = find(&found.discovery, "child");
    assert!(!raw.dependencies.contains(&history));
    assert!(
        !raw.dependencies
            .contains(&root.join("conversation_summaries.db"))
    );
    assert!(raw.dependencies.contains(&cache));
    let read = read_raw(&guarded, raw).unwrap();
    assert_eq!(read.session.title.as_deref(), Some("visible prompt"));
    assert_eq!(read.session.cwd.as_deref(), Some(Path::new("/public")));
    assert!(matches!(
        read_raw(&guarded, find(&unguarded, "child")),
        Err(Error::Excluded(_))
    ));
    let tail =
        read_from_offset_in(&guarded, AGENT, &path, &TailCursor::from_offset(0), None).unwrap();
    assert_eq!(tail.entries[0].text, "visible prompt");
}

#[test]
fn strict_reuse_and_drift_are_scoped_to_resolved_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    write(&root.join("conversations/child.db"), "corrupt");
    let source = source_for(&ctx, AGENT).unwrap();
    let first = source.discover(&ctx).unwrap();
    let raw = find(&first, "child");
    assert!(raw.source.ends_with("child.db"));
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.entries[0].text, "visible prompt");
    assert_eq!(read.diagnostics[0].code, "source_unavailable");
    db.execute(
        "UPDATE conversation_summaries SET title='renamed' WHERE conversation_id='missing'",
        [],
    )
    .unwrap();
    let second = source.discover(&ctx).unwrap();
    assert_eq!(raw.fingerprint, find(&second, "child").fingerprint);
    assert_ne!(
        find(&first, "missing").fingerprint,
        find(&second, "missing").fingerprint
    );
    assert!(!source.drifted(raw));
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"child\",\"workspace\":\"/override\"}\n",
    );
    assert!(source.drifted(raw));
    let mut emitted = 0;
    assert!(
        source
            .parse(raw, &ParseOptions::default(), None, &mut |_| {
                emitted += 1;
                Ok(())
            })
            .is_err()
    );
    assert_eq!(emitted, 0);
    let third = source.discover(&ctx).unwrap();
    let raw = find(&third, "child");
    assert_eq!(
        read_raw(&ctx, raw).unwrap().session.cwd.as_deref(),
        Some(Path::new("/override"))
    );
    let result = source.parse(raw, &ParseOptions::default(), None, &mut |_| {
        write(&log(root).with_file_name("transcript.jsonl"), STEP);
        Ok(())
    });
    assert!(matches!(result, Err(Error::InvalidArgument(_))));
}

#[test]
fn full_discovery_reuses_metadata_until_the_shared_revision_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let staging = tempfile::tempdir().unwrap();
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let source = slugline::sources::source_for_in(&ctx, AGENT, staging.path()).unwrap();
    let found = source.discover(&ctx).unwrap();
    let raw = find(&found, "parent");
    assert!(raw.snapshot.is_none());
    let target = source.locate(&ctx, &key("child")).unwrap();
    assert_eq!(target.sessions.len(), 1);
    staging.close().unwrap();
    assert!(!source.drifted(raw));
    let read = source
        .parse(raw, &ParseOptions::default(), None, &mut |_| Ok(()))
        .unwrap();
    assert_eq!(read.session.title.as_deref(), Some("Parent"));
    db.execute(
        "UPDATE conversation_summaries SET title='New' WHERE conversation_id='parent'",
        [],
    )
    .unwrap();
    assert!(source.drifted(raw));
    assert!(
        source
            .parse(raw, &ParseOptions::default(), None, &mut |_| Ok(()))
            .is_err()
    );
}

#[test]
fn guarded_catalog_rechecks_a_previously_hidden_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    db.execute_batch(
        "UPDATE conversation_summaries SET workspace_uris=NULL;
         INSERT INTO conversation_parents VALUES('parent','missing');",
    )
    .unwrap();
    write(&log(root), STEP);
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"missing\",\"workspace\":\"/inherited\"}\n",
    );
    let hidden = dir.path().join("private");
    let alias = root.join("annotations/missing.pbtxt");
    write(&hidden, "");
    fs::create_dir_all(alias.parent().unwrap()).unwrap();
    symlink(&hidden, &alias).unwrap();
    let ctx = exclude(&ctx, [hidden]);
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    let old = find(&found, "child");
    assert_eq!(parse(source.as_ref(), old).session.cwd, None);
    fs::remove_file(alias).unwrap();
    let target = source.locate(&ctx, &key("child")).unwrap();
    let current = find(&target, "child");
    assert!(source.drifted(old));
    assert_eq!(
        parse(source.as_ref(), current).session.cwd.as_deref(),
        Some(Path::new("/inherited"))
    );
}

#[test]
fn guarded_parse_rechecks_an_ancestor_whose_companion_became_visible() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = native_context(dir.path()).with_indexing();
    let root = &ctx.roots.antigravity_data;
    native(root, "child");
    let db = Connection::open(root.join("conversation_summaries.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT, workspace_uris TEXT);
         INSERT INTO conversation_summaries VALUES ('child','middle','[\"file:///project\"]'), ('middle','missing',NULL);
         CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);
         INSERT INTO conversation_parents VALUES ('missing','top');",
    )
    .unwrap();
    let private = dir.path().join("private");
    write(&private, "");
    let alias = root.join("annotations/missing.pbtxt");
    fs::create_dir_all(alias.parent().unwrap()).unwrap();
    let ctx = ctx
        .with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), [private.clone()]).unwrap());
    for sql in [
        "",
        "CREATE TABLE conversations_fts(conversation_id TEXT PRIMARY KEY, chunk_index INTEGER) WITHOUT ROWID;",
    ] {
        db.execute_batch(sql).unwrap();
        symlink(&private, &alias).unwrap();
        let reader = source_for(&ctx, AGENT).unwrap();
        let first = reader.discover(&ctx).unwrap();
        let child = find(&first, "child");
        fs::remove_file(&alias).unwrap();
        assert!(reader.drifted(child));
        assert!(matches!(
            reader.parse(child, &ParseOptions::default(), None, &mut |_| panic!(
                "excluded entry"
            )),
            Err(Error::Excluded(_))
        ));
        assert!(reader.discover(&ctx).unwrap().sessions.is_empty());
    }
}

#[test]
fn guarded_default_discovery_drops_optional_metadata_and_rejects_stale_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let (index, _db) = fixture(dir.path());
    let ctx = DiscoveryContext::new(index.roots, 0);
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"child\",\"workspace\":\"/private\"}\n",
    );
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    let stale = find(&found, "child");
    assert!(stale.snapshot.is_some());
    let guarded = exclude(
        &ctx,
        [
            root.join("history.jsonl"),
            root.join("conversation_summaries.db-wal"),
        ],
    );
    let reader = source_for(&guarded, AGENT).unwrap();
    assert!(reader.discover(&ctx).is_err());
    assert!(matches!(read_raw(&guarded, stale), Err(Error::Excluded(_))));
    let found = reader.discover(&guarded).unwrap();
    assert!(found.complete_agents.contains(&AGENT));
    let raw = find(&found, "child");
    assert!(raw.snapshot.is_none());
    let read = read_raw(&guarded, raw).unwrap();
    assert_eq!(read.session.cwd, None);
    assert_eq!(read.entries[0].text, "visible prompt");
    assert_eq!(read.next_offset, Some(STEP.len() as u64));
}

#[test]
fn targeted_exclusion_returns_before_listing_other_stores() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    write(ctx.roots.archive.as_ref().unwrap(), "invalid archive");
    write(&root.join("brain"), "invalid brain");
    let exclusions = Exclusions::new(
        BTreeSet::from([key("child")]),
        [root.join("annotations/child.pbtxt")],
    )
    .unwrap();
    let ctx = ctx.with_exclusions(exclusions);
    let source = source_for(&ctx, AGENT).unwrap();
    let result = source.inventory(&ctx, None, Some(&key("child"))).unwrap();
    assert_eq!(result.discovery.diagnostics, []);
    assert!(result.discovery.complete_agents.contains(&AGENT));
    assert_eq!(&result.matches.entries, ctx.exclusions());
    assert!(result.discovery.sessions.is_empty());
}

#[test]
fn guarded_resumes_rebuild_shared_metadata_from_visible_sources() {
    let dir = tempfile::tempdir().unwrap();
    let (index, db) = fixture(dir.path());
    let ctx = DiscoveryContext::new(index.roots, 0);
    let root = &ctx.roots.antigravity_data;
    let path = log(root);
    let history = root.join("history.jsonl");
    db.execute(
        "UPDATE conversation_summaries SET title='Private title' WHERE conversation_id='child'",
        [],
    )
    .unwrap();
    write(
        &history,
        "{\"conversationId\":\"child\",\"workspace\":\"/private\"}\n",
    );
    write(&path, STEP);
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    let seed = read_raw(&ctx, find(&found, "child")).unwrap().session;
    assert_eq!(seed.title.as_deref(), Some("Private title"));
    assert_eq!(seed.cwd.as_deref(), Some(Path::new("/private")));
    assert!(seed.archived);
    let next = STEP.replace("visible prompt", "public tail");
    write(&path, &format!("{STEP}{next}"));
    let guarded = exclude(&ctx, [root.join("conversation_summaries.db-wal"), history]);
    let cursor = TailCursor::from_offset(STEP.len() as u64);
    let tail = read_from_offset_in(&guarded, AGENT, &path, &cursor, Some(&seed)).unwrap();
    assert_eq!(tail.session.title.as_deref(), Some("public tail"));
    assert_eq!(tail.session.cwd, None);
    assert!(!tail.session.archived);
    let source = source_for(&guarded, AGENT).unwrap();
    let found = source.locate(&guarded, &key("child")).unwrap();
    let options = ParseOptions {
        start_offset: cursor.offset,
        start_index: 1,
        start_line: 1,
        seed_session: Some(seed),
        ..ParseOptions::default()
    };
    let resumed = source
        .parse(find(&found, "child"), &options, None, &mut |_| Ok(()))
        .unwrap();
    assert_eq!(resumed.session, tail.session);
    assert_eq!(
        resumed.session.started_at,
        options.seed_session.unwrap().started_at
    );
}

#[test]
fn guarded_reads_reject_changed_metadata_before_emission() {
    let dir = tempfile::tempdir().unwrap();
    let (index, db) = fixture(dir.path());
    let ctx = DiscoveryContext::new(index.roots, 0);
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    let ctx = exclude(&ctx, [root.join("history.jsonl")]);
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    let raw = find(&found, "child");
    db.execute(
        "UPDATE conversation_summaries SET title='Changed title' WHERE conversation_id='child'",
        [],
    )
    .unwrap();
    assert!(source.drifted(raw));
    let result = source.parse(raw, &ParseOptions::default(), None, &mut |_| {
        panic!("stale entry")
    });
    assert!(matches!(result, Err(Error::InvalidArgument(_))));
    let fresh = source.locate(&ctx, &key("child")).unwrap();
    assert_eq!(
        parse(source.as_ref(), find(&fresh, "child"))
            .session
            .title
            .as_deref(),
        Some("Changed title")
    );
}

#[test]
fn damaged_supplement_keeps_base_rows_and_independent_fts_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    db.execute_batch(
        "DROP TABLE conversation_parents;
        CREATE TABLE conversation_parents(conversation_id TEXT);
        INSERT INTO conversation_parents VALUES('child');",
    )
    .unwrap();
    write(&log(root), STEP);
    native(root, "missing");
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.discover(&ctx).unwrap();
    assert_eq!(all.sessions.len(), 3);
    assert_eq!(all.advisories.len(), 1);
    assert_eq!(all.advisories[0].code, "malformed_metadata");
    assert_eq!(
        all.advisories[0].message,
        "Antigravity supplemental summary metadata could not be fully decoded"
    );
    for (id, title) in [
        ("parent", "Parent"),
        ("child", "FTS title"),
        ("missing", "Missing"),
    ] {
        let target = source.locate(&ctx, &key(id)).unwrap();
        assert_eq!(target.advisories, all.advisories);
        let raw = find(&target, id);
        assert_eq!(raw.fingerprint, find(&all, id).fingerprint);
        let read = read_raw(&ctx, raw).unwrap();
        assert_eq!(read.session.title.as_deref(), Some(title));
        assert!(read.complete);
    }
}

#[test]
fn targeted_lookup_distinguishes_unreadable_inventory_from_a_missing_id() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let source = source_for(&ctx, AGENT).unwrap();
    let lookup = || source.locate(&ctx, &key("unknown")).unwrap();
    let missing = lookup();
    assert_eq!(missing.sessions.len(), 0);
    assert_eq!(missing.diagnostics, []);
    assert!(missing.complete_agents.contains(&AGENT));
    db.execute_batch(
        "DROP TABLE conversation_summaries; CREATE TABLE conversation_summaries(title TEXT);",
    )
    .unwrap();
    let malformed = lookup();
    assert_eq!(malformed.diagnostics[0].code, "malformed_metadata");
    assert_eq!(malformed.complete_agents, BTreeSet::new());
    drop(db);
    write(
        &ctx.roots.antigravity_data.join("conversation_summaries.db"),
        "invalid SQLite",
    );
    let corrupt = lookup();
    assert_eq!(corrupt.diagnostics[0].code, "metadata_unavailable");
    assert_eq!(corrupt.complete_agents, BTreeSet::new());
}

#[test]
fn one_usable_live_transcript_is_still_a_live_session() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let path = log(root);
    write(&path, STEP);
    fs::create_dir(path.with_file_name("transcript.jsonl")).unwrap();
    write(&root.join("annotations"), "invalid directory");
    write(&root.join("conversations"), "invalid directory");
    let ctx = exclude(
        &ctx,
        [
            root.join("conversation_summaries.db-wal"),
            root.join("history.jsonl"),
            root.join("cache/last_conversations.json"),
        ],
    );
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.locate(&ctx, &key("child")).unwrap();
    let raw = find(&found, "child");
    assert_eq!(raw.dependencies, std::slice::from_ref(&path));
    assert_eq!(source.transcript(raw), Some(path.as_path()));
    assert!(!source.drifted(raw));
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.entries[0].text, "visible prompt");
    assert!(!read.session.archived);
}

#[test]
fn symlinked_directories_cannot_supply_native_or_optional_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let outside = dir.path().join("outside");
    native(&outside, "child");
    write(
        &outside.join("annotations/child.pbtxt"),
        "title:\"Outside\"",
    );
    write(
        &outside.join("cache/last_conversations.json"),
        "{\"/outside\":\"child\"}",
    );
    for name in ["conversations", "annotations", "cache"] {
        symlink(outside.join(name), root.join(name)).unwrap();
    }
    write(&log(root), STEP);
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.discover(&ctx).unwrap();
    let target = source.locate(&ctx, &key("child")).unwrap();
    assert_eq!(target.diagnostics, []);
    assert_eq!(target.advisories.len(), 1);
    for found in [&all, &target] {
        let raw = find(found, "child");
        assert_eq!(raw.source, log(root).to_str().unwrap());
        for name in ["conversations", "annotations", "cache"] {
            assert!(
                raw.dependencies
                    .iter()
                    .all(|p| !p.starts_with(root.join(name)))
            );
        }
        let read = read_raw(&ctx, raw).unwrap();
        assert_eq!(read.entries[0].text, "visible prompt");
        assert_eq!(read.session.title.as_deref(), Some("FTS title"));
        assert_eq!(read.session.cwd.as_deref(), Some(Path::new("/project dir")));
        assert!(
            read.diagnostics
                .iter()
                .any(|d| d.code == "source_unavailable")
        );
    }
}

#[test]
fn damaged_logs_preserve_summary_and_native_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let broken = root.join("brain/missing/.system_generated");
    write(&broken, "invalid directory");
    native(root, "child");
    let outside = dir.path().join("outside");
    write(&outside.join("transcript_full.jsonl"), "invalid log");
    let logs = log(root).parent().unwrap().to_path_buf();
    fs::create_dir_all(logs.parent().unwrap()).unwrap();
    symlink(&outside, &logs).unwrap();
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.discover(&ctx).unwrap();
    assert_eq!(all.diagnostics, []);
    for (id, component) in [("missing", &broken), ("child", &logs)] {
        let target = source.locate(&ctx, &key(id)).unwrap();
        assert_eq!(target.diagnostics, []);
        let raw = find(&target, id);
        assert_eq!(raw.fingerprint, find(&all, id).fingerprint);
        assert_eq!(source.transcript(raw), None);
        assert!(raw.dependencies.iter().all(|p| !p.starts_with(component)));
        assert!(!source.drifted(raw));
        let read = read_raw(&ctx, raw).unwrap();
        assert_eq!(read.diagnostics[0].code, "source_unavailable");
        assert_eq!(read.diagnostics[0].source.as_deref(), component.to_str());
        assert_eq!(
            read.diagnostics[0].message,
            "Antigravity transcript directory could not be read"
        );
        assert!(!read.recheck);
        if id == "missing" {
            assert_eq!(read.session.title.as_deref(), Some("Missing"));
            assert_eq!(read.diagnostics[1].code, "unsupported_transcript");
        } else {
            assert_eq!(read.entries[0].text, "native prompt");
            assert_eq!(read.diagnostics.len(), 1);
        }
    }
    assert!(read_from_offset_in(&ctx, AGENT, &log(root), &TailCursor::default(), None).is_err());
    fs::remove_file(broken).unwrap();
    assert!(source.drifted(find(&all, "missing")));
}

#[test]
fn standalone_exports_ignore_a_dangling_legacy_companion() {
    let dir = tempfile::tempdir().unwrap();
    let (index, _db) = fixture(dir.path());
    let ctx = DiscoveryContext::new(index.roots, 0);
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    let pb = root.join("conversations/child.pb");
    fs::create_dir_all(pb.parent().unwrap()).unwrap();
    symlink(dir.path().join("missing"), &pb).unwrap();
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    assert_eq!(found.diagnostics, []);
    let raw = find(&found, "child");
    assert!(!raw.dependencies.contains(&pb));
    let read = read_raw(&ctx, raw).unwrap();
    assert!(read.complete);
    assert_eq!(read.entries[0].text, "visible prompt");
    let guarded = exclude(&ctx, [pb]);
    assert!(
        source_for(&guarded, AGENT)
            .unwrap()
            .locate(&guarded, &key("child"))
            .unwrap()
            .sessions
            .is_empty()
    );
}

#[test]
fn indexing_reports_invalid_export_names_in_a_shared_archive() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let path = ctx.roots.archive.as_ref().unwrap().join("chat.2026.jsonl");
    write(&path, STEP);
    let found = source_for(&ctx, AGENT).unwrap().discover(&ctx).unwrap();
    assert_eq!(found.diagnostics.len(), 1);
    assert_eq!(found.diagnostics[0].source.as_deref(), path.to_str());
    assert_eq!(found.diagnostics[0].code, "source_unavailable");
    assert_eq!(found.complete_agents, BTreeSet::new());
}

#[test]
fn brain_validates_only_directories_and_default_lookup_matches_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let brain = ctx.roots.antigravity_data.join("brain");
    write(&brain.join(".DS_Store"), "ordinary file");
    let source = source_for(&ctx, AGENT).unwrap();
    assert!(
        source
            .discover(&ctx)
            .unwrap()
            .complete_agents
            .contains(&AGENT)
    );
    let team = brain.join("team.one");
    write(&team.join(".system_generated/logs/transcript.jsonl"), STEP);
    let strict = source.discover(&ctx).unwrap();
    assert_eq!(strict.diagnostics.len(), 1);
    assert_eq!(strict.diagnostics[0].source.as_deref(), team.to_str());
    let plain = DiscoveryContext::new(ctx.roots.clone(), 0);
    let reader = source_for(&plain, AGENT).unwrap();
    let found = reader.discover(&plain).unwrap();
    let target = reader.locate(&plain, &key("team.one")).unwrap();
    assert_eq!(target.sessions.len(), 1);
    assert_eq!(target.sessions[0].source, find(&found, "team.one").source);
    assert_eq!(
        reader
            .locate(&plain, &key("../brain/team.one"))
            .unwrap()
            .sessions
            .len(),
        0
    );
}

#[test]
fn invalid_brain_directories_need_a_visible_export_to_affect_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let brain = ctx.roots.antigravity_data.join("brain");
    let helper = brain.join("helper.dir");
    let logs = helper.join(".system_generated/logs");
    let source = source_for(&ctx, AGENT).unwrap();
    fs::create_dir_all(&helper).unwrap();
    let empty = source.discover(&ctx).unwrap();
    assert!(empty.complete_agents.contains(&AGENT));
    assert_eq!(empty.diagnostics, []);

    write(&logs.join("notes.jsonl"), STEP);
    write(&logs.join("transcript.txt"), STEP);
    fs::create_dir_all(logs.join("transcript_dir.jsonl")).unwrap();
    let other = source.discover(&ctx).unwrap();
    assert!(other.complete_agents.contains(&AGENT));
    assert_eq!(other.diagnostics, []);

    let export = logs.join("transcript_backup.jsonl");
    write(&export, STEP);
    fs::set_permissions(&export, fs::Permissions::from_mode(0o000)).unwrap();
    let found = source.discover(&ctx).unwrap();
    assert_eq!(found.diagnostics.len(), 1);
    assert_eq!(found.diagnostics[0].source.as_deref(), helper.to_str());
    assert_eq!(
        found.diagnostics[0].message,
        "Antigravity conversation directory name is not a valid session id"
    );
    assert!(!found.complete_agents.contains(&AGENT));
    for path in [export.clone(), logs.clone()] {
        let protected = exclude(&ctx, [path]);
        let inventory = source_for(&protected, AGENT)
            .unwrap()
            .inventory(&protected, None, None)
            .unwrap();
        assert_eq!(&inventory.matches.entries, protected.exclusions());
        assert!(inventory.discovery.complete_agents.contains(&AGENT));
        assert_eq!(inventory.discovery.diagnostics, []);
    }

    let full = logs.join("transcript_full.jsonl");
    write(&full, STEP);
    write(&logs.join("transcript.jsonl"), STEP);
    let partial = exclude(&ctx, [export, full]);
    let inventory = source_for(&partial, AGENT)
        .unwrap()
        .inventory(&partial, None, None)
        .unwrap();
    assert_eq!(&inventory.matches.entries, partial.exclusions());
    assert_eq!(inventory.discovery.diagnostics, found.diagnostics);
}

#[test]
fn an_unreadable_logs_folder_of_an_invalid_id_is_lost_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let team = ctx.roots.antigravity_data.join("brain/team.one");
    let logs = team.join(".system_generated/logs");
    fs::create_dir_all(&logs).unwrap();
    let source = source_for(&ctx, AGENT).unwrap();
    for folder in [&logs, logs.parent().unwrap()] {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
        let found = source.discover(&ctx).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!found.complete_agents.contains(&AGENT));
        assert_eq!(found.diagnostics.len(), 1);
        assert_eq!(found.diagnostics[0].source.as_deref(), team.to_str());
        assert_eq!(found.diagnostics[0].code, "source_unavailable");
    }
}

#[test]
fn default_discovery_lists_archived_exports_with_dotted_names() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0);
    fs::create_dir_all(ctx.roots.antigravity_data.join("brain")).unwrap();
    let archive = ctx.roots.archive.as_ref().unwrap();
    write(&archive.join("chat.2026.jsonl"), STEP);
    write(&archive.join("antigravity/team.one.jsonl"), STEP);
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    assert_eq!(found.diagnostics, []);
    assert!(found.complete_agents.contains(&AGENT));
    assert_eq!(found.sessions.len(), 2);
    for id in ["chat.2026", "team.one"] {
        let raw = find(&found, id);
        let located = source.locate(&ctx, &key(id)).unwrap();
        assert_eq!(find(&located, id).source, raw.source);
        let read = read_raw(&ctx, raw).unwrap();
        assert_eq!(read.entries[0].text, "visible prompt");
        assert!(read.complete);
    }
}

#[test]
fn invalid_store_ids_fail_before_archive_probing_and_guarded_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let archive = ctx.roots.archive.as_ref().unwrap().join("antigravity");
    let invalid = archive.join("bad id.jsonl");
    write(&invalid, STEP);
    write(&archive.join("ok.jsonl"), STEP);
    write(
        &ctx.roots
            .archive
            .as_ref()
            .unwrap()
            .join("codex/2026.08.10.jsonl"),
        "{\"type\":\"session_meta\",\"payload\":{\"id\":\"other\"}}\n",
    );
    write(
        &ctx.roots
            .archive
            .as_ref()
            .unwrap()
            .join("mixed/valid.jsonl"),
        STEP,
    );
    fs::create_dir_all(root.join("brain")).unwrap();
    let guarded = exclude(&ctx, [root.join("history.jsonl")]);
    let source = source_for(&guarded, AGENT).unwrap();
    let inventory = source.discover(&guarded).unwrap();
    assert_eq!(inventory.diagnostics.len(), 1);
    assert_eq!(inventory.diagnostics[0].source.as_deref(), invalid.to_str());
    assert_eq!(inventory.diagnostics[0].code, "source_unavailable");
    assert_eq!(
        find(&inventory, "ok").source,
        archive.join("ok.jsonl").to_str().unwrap()
    );
    assert!(
        read_raw(&guarded, find(&inventory, "valid"))
            .unwrap()
            .session
            .archived
    );
    assert_eq!(source.locate(&guarded, &key("ok")).unwrap().diagnostics, []);
    let store = root.join("brain/bad id/.system_generated/logs/transcript_full.jsonl");
    write(&store, STEP);
    for path in [&invalid, &store] {
        assert!(matches!(
            read_from_offset_in(&guarded, AGENT, path, &TailCursor::default(), None),
            Err(Error::InvalidArgument(_))
        ));
    }
    let standalone = read_from_offset(AGENT, &invalid, &TailCursor::default(), None, 0).unwrap();
    assert_eq!(standalone.entries[0].text, "visible prompt");
}

#[test]
fn lineage_stops_at_the_nearest_workspace_and_reports_unresolved_cycles() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    db.execute_batch("UPDATE conversation_summaries SET step_count=0;
        INSERT INTO conversation_summaries(conversation_id,title,step_count) VALUES
            ('loop-a','A',0),('loop-b','B',0),('mapped','Mapped',0);
        INSERT INTO conversation_parents VALUES
            ('missing','absent'),('parent','loop-a'),('loop-a','loop-b'),('loop-b','loop-a'),('mapped','loop-a');
        WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM seq WHERE i<66)
        INSERT INTO conversation_summaries(conversation_id,title,step_count)
            SELECT 'depth-'||i,'Depth',0 FROM seq;
        WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM seq WHERE i<65)
        INSERT INTO conversation_parents SELECT 'depth-'||i,'depth-'||(i+1) FROM seq;").unwrap();
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"absent\",\"workspace\":\"/from-parent\"}\n{\"conversationId\":\"mapped\",\"workspace\":\"/own\"}\n",
    );
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.discover(&ctx).unwrap();
    for (id, cwd) in [
        ("child", Some("/project dir")),
        ("missing", Some("/from-parent")),
        ("mapped", Some("/own")),
        ("loop-a", None),
        ("depth-0", None),
    ] {
        let raw = find(&all, id);
        let target = source.locate(&ctx, &key(id)).unwrap();
        assert_eq!(raw.fingerprint, find(&target, id).fingerprint);
        let memoized = parse(source.as_ref(), raw);
        let direct = read_raw(&ctx, find(&target, id)).unwrap();
        assert_eq!(memoized.session, direct.session);
        assert_eq!(memoized.diagnostics, direct.diagnostics);
        assert_eq!(direct.session.cwd.as_deref(), cwd.map(Path::new));
        assert_eq!(direct.complete, cwd.is_some());
        assert!(!direct.recheck);
        if cwd.is_none() {
            assert_eq!(direct.diagnostics[0].code, "malformed_metadata");
        }
    }
}

#[test]
fn scoped_mappings_skip_unrelated_ids_and_companions() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    db.execute_batch(
        "UPDATE conversation_parents SET parent_id='absent' WHERE conversation_id='child';
         INSERT INTO conversation_parents VALUES('absent','parent');
         INSERT INTO conversations_fts VALUES ('absent', -1, 'Orphan', 0, '/orphan');",
    )
    .unwrap();
    write(&log(root), STEP);
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"unrelated\",\"workspace\":\"/private\"}\n{\"conversationId\":\"absent\",\"workspace\":\"/parent\"}\n",
    );
    write(
        &root.join("cache/last_conversations.json"),
        "{\"/other\":\"unrelated\",\"/cached\":\"absent\"}",
    );
    let exclusions = Exclusions::new(
        BTreeSet::from([key("unrelated")]),
        [root.join("conversations/unrelated.db-wal")],
    )
    .unwrap();
    let ctx = ctx.with_exclusions(exclusions);
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.inventory(&ctx, None, None).unwrap();
    assert_eq!(&all.matches.entries, ctx.exclusions());
    let target = source.inventory(&ctx, None, Some(&key("child"))).unwrap();
    assert!(target.matches.entries.is_empty());
    let full = find(&all.discovery, "child");
    let targeted = find(&target.discovery, "child");
    assert_eq!(full.fingerprint, targeted.fingerprint);
    for raw in [full, targeted] {
        let fresh = read_raw(&ctx, raw).unwrap();
        let memoized = parse(source.as_ref(), raw);
        assert_eq!(fresh.session.cwd.as_deref(), Some(Path::new("/parent")));
        assert_eq!(fresh.session, memoized.session);
    }
}

#[test]
fn a_hidden_native_file_reports_every_companion_match_without_a_summary() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let path = root.join("conversations/lone.db");
    write(&path, "unreadable");
    let exclusions = Exclusions::new(
        BTreeSet::from([key("lone")]),
        [
            path,
            root.join("annotations/lone.pbtxt"),
            root.join("conversations/lone.db-shm"),
        ],
    )
    .unwrap();
    let ctx = ctx.with_exclusions(exclusions);
    let source = source_for(&ctx, AGENT).unwrap();
    let inventory = source.inventory(&ctx, None, None).unwrap();
    assert_eq!(&inventory.matches.entries, ctx.exclusions());
    assert_eq!(inventory.discovery.sessions.len(), 3);
    assert!(inventory.discovery.complete_agents.contains(&AGENT));
}

#[test]
fn malformed_history_is_an_inventory_advisory_only_when_indexing() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let history = root.join("history.jsonl");
    let valid = "{\"conversationId\":\"child\",\"workspace\":\"/history\"}\n";
    write(&log(root), STEP);
    write(&history, &format!("{valid}malformed history\n"));
    let source = source_for(&ctx, AGENT).unwrap();
    let all = source.discover(&ctx).unwrap();
    assert_eq!(all.advisories.len(), 1);
    let advisory = &all.advisories[0];
    assert_eq!(advisory.code, "malformed_metadata");
    assert_eq!(advisory.source.as_deref(), history.to_str());
    assert_eq!(
        advisory.message,
        "Antigravity prompt history contains malformed records"
    );
    let target = source.locate(&ctx, &key("child")).unwrap();
    assert_eq!(target.advisories, all.advisories);
    let raw = find(&all, "child");
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.session.cwd.as_deref(), Some(Path::new("/history")));
    assert!(read.complete);
    assert!(!read.recheck);
    let plain = DiscoveryContext::new(ctx.roots.clone(), 0);
    let reader = source_for(&plain, AGENT).unwrap();
    let found = reader.discover(&plain).unwrap();
    let read = read_raw(&plain, find(&found, "child")).unwrap();
    assert_eq!(read.diagnostics[0].code, "malformed_metadata");
    assert!(!read.complete);
    assert!(!read.recheck);
    write(&history, &format!("{valid}{{\"conversationId\":"));
    let found = reader.discover(&plain).unwrap();
    let read = read_raw(&plain, find(&found, "child")).unwrap();
    assert_eq!(read.diagnostics[0].code, "metadata_unavailable");
    assert!(read.recheck);
    write(&history, valid);
    let repaired = source.discover(&ctx).unwrap();
    assert_eq!(repaired.advisories, []);
    assert_eq!(raw.fingerprint, find(&repaired, "child").fingerprint);
}

#[test]
fn missing_summary_rows_and_databases_recover_on_metadata_change() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    write(&log(root), STEP);
    let source = source_for(&ctx, AGENT).unwrap();
    db.execute(
        "DELETE FROM conversation_summaries WHERE conversation_id='child'",
        [],
    )
    .unwrap();
    let row_missing = source.discover(&ctx).unwrap();
    let raw = find(&row_missing, "child");
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.diagnostics[0].code, "metadata_unavailable");
    assert!(!read.recheck);
    db.execute("INSERT INTO conversation_summaries(conversation_id,title,step_count) VALUES('child','Restored',1)", []).unwrap();
    assert!(source.drifted(raw));
    let recovered = source.discover(&ctx).unwrap();
    let read = read_raw(&ctx, find(&recovered, "child")).unwrap();
    assert!(read.complete);
    assert_eq!(read.session.title.as_deref(), Some("Restored"));
    drop(db);
    fs::remove_file(root.join("conversation_summaries.db")).unwrap();
    let absent = source.discover(&ctx).unwrap();
    assert_eq!(absent.diagnostics[0].code, "metadata_unavailable");
    let raw = find(&absent, "child");
    let read = read_raw(&ctx, raw).unwrap();
    assert_eq!(read.diagnostics[0].code, "metadata_unavailable");
    assert!(!read.recheck);
    assert_eq!(read.entries[0].text, "visible prompt");
    let (_ctx, _db) = fixture(dir.path());
    assert!(source.drifted(raw));
    let recovered = source.discover(&ctx).unwrap();
    assert!(read_raw(&ctx, find(&recovered, "child")).unwrap().complete);
}

fn child_transcript(ctx: &DiscoveryContext) -> slugline::SessionTranscript {
    let source = source_for(ctx, AGENT).unwrap();
    let found = source.locate(ctx, &key("child")).unwrap();
    read_raw(ctx, find(&found, "child")).unwrap()
}

#[test]
fn legacy_index_merges_versions_by_step_and_suppresses_rewound_records() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = fixture(dir.path());
    db.execute(
        "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
        [],
    )
    .unwrap();
    let path = log(&ctx.roots.antigravity_data);
    let compact = path.with_file_name("transcript.jsonl");
    let later = STEP
        .replace("index\":0", "index\":1")
        .replace("visible prompt", "later")
        .replace("00Z", "01Z");
    let stale = later
        .replace("index\":1", "index\":2")
        .replace("later", "stale");
    let older = STEP.replace("visible prompt", "older");
    let clipped = STEP
        .replace("visible prompt", "vis\\n<truncated 8 bytes>\\nmpt")
        .replace('}', r#","truncated_fields":["content"]}"#);
    for (full, other, complete, expected) in [
        (
            STEP.to_owned(),
            later.clone(),
            true,
            vec!["visible prompt", "later"],
        ),
        (
            clipped.clone(),
            format!("{later}{STEP}"),
            true,
            vec!["visible prompt", "later"],
        ),
        (
            STEP.into(),
            format!("{later}{clipped}"),
            true,
            vec!["visible prompt", "later"],
        ),
        (
            format!("{older}{STEP}"),
            later.clone(),
            false,
            vec!["visible prompt", "later"],
        ),
        (
            STEP.into(),
            format!("{older}{later}"),
            false,
            vec!["visible prompt", "later"],
        ),
        (
            STEP.into(),
            format!("{later}{stale}"),
            false,
            vec!["visible prompt", "later"],
        ),
        (STEP.into(), stale, false, vec!["visible prompt"]),
        (
            clipped,
            later,
            false,
            vec!["vis\n<truncated 8 bytes>\nmpt", "later"],
        ),
    ] {
        write(&path, &full);
        write(&compact, &other);
        let read = child_transcript(&ctx);
        assert_eq!(read.complete, complete, "{:?}", read.diagnostics);
        assert_eq!(
            read.entries
                .iter()
                .map(|entry| entry.text.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        if !complete {
            assert_eq!(read.diagnostics[0].code, "unsupported_transcript");
        }
    }
}

#[test]
fn damaged_optional_versions_leave_valid_steps_readable() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _db) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    let path = log(root);
    write(&path, STEP);
    write(
        &path.with_file_name("transcript.jsonl"),
        "bad\n{}\n{\"type\":\"\",\"step_index\":0}\n",
    );
    for expected in ["visible prompt", "native prompt"] {
        if expected == "native prompt" {
            native(root, "child");
        }
        let read = child_transcript(&ctx);
        assert!(!read.complete);
        assert_eq!(read.entries[0].text, expected);
        assert_eq!(read.diagnostics[0].code, "malformed_records");
        let source = source_for(&ctx, AGENT).unwrap();
        let found = source.locate(&ctx, &key("child")).unwrap();
        assert_eq!(parse(source.as_ref(), find(&found, "child")).malformed, 3);
    }
}

#[test]
fn export_coverage_requires_a_full_read_even_with_a_verified_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let (index, db) = fixture(dir.path());
    let ctx = DiscoveryContext::new(index.roots, 0);
    let path = log(&ctx.roots.antigravity_data);
    let source = source_for(&ctx, AGENT).unwrap();
    let clipped = STEP.replace('}', r#","truncated_fields":["content"]}"#);
    for (record, count, diagnostic) in [
        (
            clipped.as_str(),
            1,
            "1 Antigravity transcript records have clipped content",
        ),
        (
            STEP,
            2,
            "Antigravity transcript covers 1 of 2 recorded steps",
        ),
    ] {
        db.execute(
            "UPDATE conversation_summaries SET step_count=?1 WHERE conversation_id='child'",
            [count],
        )
        .unwrap();
        write(&path, record);
        let found = source.locate(&ctx, &key("child")).unwrap();
        let raw = find(&found, "child");
        let mut observer = AppendObserver::default();
        let parsed = source
            .parse(
                raw,
                &ParseOptions::default(),
                Some(&mut observer),
                &mut |_| Ok(()),
            )
            .unwrap();
        assert!(!parsed.complete);
        assert_eq!(parsed.diagnostics[0].code, "unsupported_transcript");
        assert_eq!(parsed.diagnostics[0].message, diagnostic);
        assert_eq!(observer.finish(&parsed), None);

        let identity = parsed.file_identity.unwrap();
        let digest =
            Sha256::digest(record.as_bytes())
                .iter()
                .fold(String::new(), |mut out, byte| {
                    use std::fmt::Write as _;
                    write!(out, "{byte:02x}").unwrap();
                    out
                });
        let saved = AppendState {
            consumed: parsed.consumed.unwrap(),
            chunks: vec![digest],
            spot_checked: false,
            lines: parsed.lines.unwrap(),
            entries: parsed.boundary_entries.unwrap(),
            malformed: parsed.malformed,
            dev: identity.dev,
            ino: identity.ino,
            others: parsed.companions.unwrap(),
            session: parsed.boundary_session.unwrap(),
        };
        let mut observer = AppendObserver::resume(&saved, PrefixCheck::Whole);
        let result = source.parse(raw, &saved.options(), Some(&mut observer), &mut |_| {
            panic!("unexpected entry")
        });
        assert!(matches!(result, Err(Error::ResumeRejected)), "{result:?}");

        let next = STEP
            .replace("index\":0", "index\":1")
            .replace("visible prompt", "later");
        write(&path, &format!("{record}{next}"));
        let cursor = TailCursor::from_offset(saved.consumed);
        let tail = read_from_offset_in(&ctx, AGENT, &path, &cursor, Some(&saved.session)).unwrap();
        assert_eq!(tail.entries[0].text, "later");
    }
}

#[test]
fn export_failures_keep_their_source_ids_and_tail_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let (index, db) = fixture(dir.path());
    db.execute(
        "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
        [],
    )
    .unwrap();
    let path = log(&index.roots.antigravity_data);
    let user = STEP
        .replace("DONE", "ERROR")
        .replace('}', r#","error":"user failed"}"#);
    let planner = concat!(
        r#"{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","status":"ERROR","#,
        r#""created_at":"2026-08-10T10:00:01Z","error":"planner failed"}"#,
        "\n"
    );
    write(&path, &user);
    let first = read_from_offset_in(&index, AGENT, &path, &TailCursor::default(), None).unwrap();
    assert_eq!(first.next_cursor.offset, user.len() as u64);
    assert_eq!(first.next_cursor.index, 2);
    write(&path, &format!("{user}{planner}"));
    let tail = read_from_offset_in(
        &index,
        AGENT,
        &path,
        &first.next_cursor,
        Some(&first.session),
    )
    .unwrap();
    assert_eq!(tail.next_cursor.offset, (user.len() + planner.len()) as u64);
    assert_eq!(tail.entries[0].text, "planner failed");
    assert_eq!(tail.entries[0].source_id, "step:1:0");
    for ctx in [DiscoveryContext::new(index.roots.clone(), 0), index] {
        let read = child_transcript(&ctx);
        assert!(read.complete, "{:?}", read.diagnostics);
        assert_eq!(read.entries.len(), 3);
        assert_eq!(read.entries[0].text, "visible prompt");
        assert_eq!(read.entries[0].source_id, "step:0:0");
        for (entry, id, text) in [
            (&read.entries[1], "step:0:1", "user failed"),
            (&read.entries[2], "step:1:0", "planner failed"),
        ] {
            assert_eq!(entry.source_id, id);
            assert_eq!(entry.text, text);
            assert_eq!(entry.origin, slugline::EntryOrigin::System);
            assert_eq!(entry.subtype.as_deref(), Some("error"));
            assert!(entry.automated);
        }
    }
}

#[test]
fn malformed_native_tool_metadata_keeps_prompt_and_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let (index, summaries) = fixture(dir.path());
    let root = &index.roots.antigravity_data;
    native(root, "child");
    summaries
        .execute(
            "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
            [],
        )
        .unwrap();
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch(
        "UPDATE steps SET metadata=X'0a0608a0c2e6d3062201ff';
         INSERT INTO steps VALUES
         (1,15,3,NULL,NULL,X'080f20032a0b0a0608a1c2e6d3062201ffa2010f0a0d6e617469766520616e73776572',0);",
    )
    .unwrap();
    for ctx in [DiscoveryContext::new(index.roots.clone(), 0), index] {
        let read = child_transcript(&ctx);
        assert!(!read.complete);
        assert_eq!(read.diagnostics[0].code, "malformed_metadata");
        assert_eq!(read.entries.len(), 2);
        assert_eq!(read.entries[0].text, "native prompt");
        assert_eq!(read.entries[0].timestamp, Some(1_786_356_000_000));
        assert_eq!(read.entries[1].text, "native answer");
        assert_eq!(read.entries[1].timestamp, Some(1_786_356_001_000));
    }
}

#[test]
fn native_prompt_keeps_literal_tags_inside_verified_context() {
    for prompt in [
        "Explain <USER_REQUEST>example</USER_REQUEST> here",
        "Explain </USER_REQUEST> here",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, _db) = fixture(dir.path());
        let root = &ctx.roots.antigravity_data;
        native(root, "child");
        let db = Connection::open(root.join("conversations/child.db")).unwrap();
        let len = u8::try_from(prompt.len()).unwrap();
        let payload = [
            &[8, 14, 32, 7, 154, 1, len + 2, 18, len][..],
            prompt.as_bytes(),
        ]
        .concat();
        db.execute(
            "UPDATE steps SET step_payload=?, status=7, metadata=X'0a0608a0c2e6d306', error_details=X'12046661696c'",
            [payload],
        )
        .unwrap();
        let read = child_transcript(&ctx);
        assert_eq!(read.entries[0].text, prompt);
        assert_eq!(read.entries[1].text, "fail");
        assert_eq!(read.entries[1].origin, slugline::EntryOrigin::System);
        let wrapped = STEP
            .replace(
                "visible prompt",
                &format!("<USER_REQUEST>{prompt}</USER_REQUEST><ADDITIONAL_METADATA>context</ADDITIONAL_METADATA>"),
            )
            .replace("DONE", "ERROR");
        write(&log(root), &wrapped);
        write(&log(root).with_file_name("transcript.jsonl"), &wrapped);
        let ordinary = DiscoveryContext::new(ctx.roots.clone(), 0);
        for mode in [&ordinary, &ctx] {
            let read = child_transcript(mode);
            assert!(read.complete, "{:?}", read.diagnostics);
            assert_eq!(
                read.entries
                    .iter()
                    .map(|entry| entry.text.as_str())
                    .collect::<Vec<_>>(),
                [prompt, "context", "fail"]
            );
            assert_eq!(read.entries[0].source_id, "step:0:0");
            assert_eq!(read.entries[1].source_id, "step:0:1");
            assert_eq!(
                read.entries[1].subtype.as_deref(),
                Some("additional_metadata")
            );
            assert!(read.entries[1].automated);
        }
        write(
            &log(root),
            &format!("{wrapped}{}", wrapped.replace("context", "older")),
        );
        let read = child_transcript(&ctx);
        assert!(!read.complete);
        assert_eq!(
            read.entries
                .iter()
                .map(|entry| entry.text.as_str())
                .collect::<Vec<_>>(),
            [prompt, "fail"]
        );
    }
}

#[test]
fn native_failures_command_search_and_tool_metadata_survive_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, summaries) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    native(root, "child");
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    summaries
        .execute(
            "UPDATE conversation_summaries SET step_count=8 WHERE conversation_id='child'",
            [],
        )
        .unwrap();
    db.execute_batch(
        "
        INSERT INTO steps VALUES
         (1,15,7,NULL,X'12046661696c',X'080f2007a20100',0),
         (2,101,7,NULL,X'12046f6f7073',X'086520079207060a046e6f7465',0),
         (3,21,3,NULL,NULL,X'08152003e2010c12026c73aa01050a036f7574',0),
         (4,132,3,X'22051203636174',NULL,X'08840120032a080a0608a0c2e6d306e2080712050a03616263',0),
         (5,132,3,NULL,NULL,X'0884012003e20800',0),
         (6,15,3,NULL,NULL,X'ff',0),
         (8,23,3,NULL,NULL,X'08172003f201062204646f6e65',0);
    ",
    )
    .unwrap();
    write(&log(root), STEP);
    let read = child_transcript(&ctx);
    assert!(!read.complete);
    assert_eq!(
        read.diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect::<Vec<_>>(),
        [
            "malformed_records",
            "unsupported_transcript",
            "unsupported_transcript"
        ]
    );
    assert_eq!(
        read.entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect::<Vec<_>>(),
        [
            "native prompt",
            "fail",
            "note",
            "oops",
            "ls\nout",
            "abc",
            "done"
        ]
    );
    for i in [1, 3] {
        assert_eq!(read.entries[i].subtype.as_deref(), Some("error"));
        assert!(read.entries[i].automated);
    }
    assert_eq!(read.entries[4].searchable, slugline::Searchable::Text);
    assert_eq!(read.entries[4].tool_name.as_deref(), Some("run_command"));
    assert_eq!(read.entries[5].searchable, slugline::Searchable::ToolResult);
    assert_eq!(read.entries[5].tool_name.as_deref(), Some("cat"));
    assert_eq!(read.entries[5].timestamp, Some(1_786_356_000_000));
    assert_eq!(read.entries[6].subtype.as_deref(), Some("compaction"));
    assert_eq!(read.entries[6].source_id, "step:8:0");
}

#[test]
fn active_native_session_ahead_of_summary_and_empty_running_step_are_complete() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, summaries) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    native(root, "child");
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch(
        "INSERT INTO steps VALUES
            (1,15,3,NULL,NULL,X'080f20032a080a0608a1c2e6d306a2010b0a09617373697374616e74',0),
            (2,21,2,X'0a0608a2c2e6d306220d120b72756e5f636f6d6d616e64',NULL,X'081520022a080a0608a2c2e6d306',0);",
    )
    .unwrap();
    let read = child_transcript(&ctx);
    assert!(read.complete, "{:?}", read.diagnostics);
    assert_eq!(
        read.entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect::<Vec<_>>(),
        ["native prompt", "assistant"]
    );

    db.execute("UPDATE steps SET step_payload=NULL WHERE idx=2", [])
        .unwrap();
    let read = child_transcript(&ctx);
    assert!(read.complete, "{:?}", read.diagnostics);
    assert_eq!(read.entries.len(), 2);

    let assert_incomplete = || {
        let read = child_transcript(&ctx);
        assert!(!read.complete);
        assert_eq!(read.diagnostics[0].code, "unsupported_transcript");
    };

    let running_export = concat!(
        r#"{"step_index":2,"type":"RUN_COMMAND","source":"MODEL","status":"RUNNING","#,
        r#""created_at":"2026-08-10T10:00:02Z","content":"ls output"}"#,
        "\n"
    );
    write(&log(root), running_export);
    db.execute(
        "UPDATE steps SET metadata=X'0a0b08a2c2e6d3061080c0d23a' WHERE idx=2",
        [],
    )
    .unwrap();
    assert_incomplete();

    let compact = log(root).with_file_name("transcript.jsonl");
    fs::remove_file(log(root)).unwrap();
    write(&compact, running_export);
    assert_incomplete();

    db.execute(
        "UPDATE steps SET step_payload=X'081520022a080a0608a2c2e6d306e20100' WHERE idx=2",
        [],
    )
    .unwrap();
    assert_incomplete();

    write(
        &compact,
        concat!(
            r#"{"step_index":2,"type":"RUN_COMMAND","source":"MODEL","status":"CANCELED","#,
            r#""created_at":"2026-08-10T10:00:02Z","content":""}"#,
            "\n"
        ),
    );
    assert_incomplete();
    fs::remove_file(&compact).unwrap();

    for sql in [
        "UPDATE steps SET step_type=14, status=2, step_payload=NULL WHERE idx=2",
        "UPDATE steps SET step_type=21, status=2, error_details=X'0a03657272', step_payload=NULL WHERE idx=2",
        "UPDATE steps SET error_details=NULL, step_payload=X'081520022a080a0608a2c2e6d3069a0603616263' WHERE idx=2",
        "UPDATE steps SET step_payload=X'081520022a080a0608a2c2e6d306e201009a0603616263' WHERE idx=2",
        "UPDATE steps SET status=3, step_payload=X'081520032a080a0608a2c2e6d306' WHERE idx=2",
    ] {
        db.execute(sql, []).unwrap();
        assert_incomplete();
    }

    db.execute("DELETE FROM steps WHERE idx=2", []).unwrap();
    summaries
        .execute(
            "UPDATE conversation_summaries SET step_count=5 WHERE conversation_id='child'",
            [],
        )
        .unwrap();
    assert_incomplete();
}

#[test]
fn native_parse_allows_live_writes_and_rejects_metadata_or_log_rewrites() {
    let dir = tempfile::tempdir().unwrap();
    let (base, summaries) = fixture(dir.path());
    let ctx = base.with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    let root = &ctx.roots.antigravity_data;
    summaries
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             UPDATE conversation_summaries SET workspace_uris='[\"file:///fixture/project\"]' WHERE conversation_id='child';
             DELETE FROM conversation_parents;",
        )
        .unwrap();
    native(root, "child");
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);",
    )
    .unwrap();
    let full = log(root);
    write(&full, STEP);
    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.locate(&ctx, &key("child")).unwrap();
    let raw = find(&found, "child");

    let mut emitted = Vec::new();
    let parsed = source
        .parse(raw, &ParseOptions::default(), None, &mut |entry| {
            emitted.push(entry.text);
            db.execute(
                "INSERT INTO steps VALUES(1,15,3,NULL,NULL,X'080f20032a080a0608a1c2e6d306a201050a036e6577',0)",
                [],
            )
            .unwrap();
            let next = STEP
                .replace("index\":0", "index\":1")
                .replace("visible prompt", "later");
            let mut file = fs::OpenOptions::new().append(true).open(&full).unwrap();
            std::io::Write::write_all(&mut file, next.as_bytes()).unwrap();
            summaries
                .execute(
                    "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
                    [],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(emitted, ["native prompt"]);

    let parse_with = |mutate: &dyn Fn()| {
        let found = source.locate(&ctx, &key("child")).unwrap();
        source.parse(
            find(&found, "child"),
            &ParseOptions::default(),
            None,
            &mut |_| {
                mutate();
                Ok(())
            },
        )
    };

    assert!(matches!(
        parse_with(&|| {
            summaries
                .execute(
                    "UPDATE conversation_summaries SET workspace_uris='[\"file:///fixture/other\"]' WHERE conversation_id='child'",
                    [],
                )
                .unwrap();
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        parse_with(&|| write(&root.join("annotations/child.pbtxt"), "title:\"Renamed\"")),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        parse_with(&|| write(&full, "")),
        Err(Error::InvalidArgument(_))
    ));
    write(&full, STEP);
    let same_len_rewrite = STEP.replace("visible prompt", "altered prompt");
    assert_eq!(same_len_rewrite.len(), STEP.len());
    assert!(matches!(
        parse_with(&|| {
            let mut file = fs::OpenOptions::new().write(true).open(&full).unwrap();
            std::io::Write::write_all(&mut file, same_len_rewrite.as_bytes()).unwrap();
        }),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn native_parse_rechecks_current_exclusions_after_live_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (base, summaries) = fixture(dir.path());
    let ctx = base.with_exclusions(Exclusions::new(BTreeSet::from([key("top")]), []).unwrap());
    let root = &ctx.roots.antigravity_data;
    summaries
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             UPDATE conversation_summaries SET workspace_uris='[\"file:///fixture/project\"]' WHERE conversation_id='child';
             DELETE FROM conversation_parents;",
        )
        .unwrap();
    native(root, "child");
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);",
    )
    .unwrap();
    let source = source_for(&ctx, AGENT).unwrap();

    let found = source.locate(&ctx, &key("child")).unwrap();
    let result = source.parse(
        find(&found, "child"),
        &ParseOptions::default(),
        None,
        &mut |_| {
            summaries
                .execute("INSERT INTO conversation_parents VALUES('child','top')", [])
                .unwrap();
            Ok(())
        },
    );
    assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
    summaries
        .execute("DELETE FROM conversation_parents", [])
        .unwrap();

    let found = source.locate(&ctx, &key("child")).unwrap();
    let result = source.parse(
        find(&found, "child"),
        &ParseOptions::default(),
        None,
        &mut |_| {
            db.execute(
                "INSERT OR REPLACE INTO trajectory_metadata_blob VALUES('main', X'3203746f70')",
                [],
            )
            .unwrap();
            Ok(())
        },
    );
    assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");

    db.execute("DELETE FROM trajectory_metadata_blob", [])
        .unwrap();
    let found = source.locate(&ctx, &key("child")).unwrap();
    let raw = find(&found, "child");
    db.execute("INSERT INTO steps VALUES(1,21,2,NULL,NULL,NULL,0)", [])
        .unwrap();
    summaries
        .execute(
            "UPDATE conversation_summaries SET step_count=2 WHERE conversation_id='child'",
            [],
        )
        .unwrap();
    let read = source
        .parse(raw, &ParseOptions::default(), None, &mut |_| Ok(()))
        .unwrap();
    assert!(read.complete);
    assert_eq!(read.diagnostics, []);

    let found = source.locate(&ctx, &key("child")).unwrap();
    let raw = find(&found, "child");
    db.execute(
        "INSERT OR REPLACE INTO trajectory_metadata_blob VALUES('main', X'3203746f70')",
        [],
    )
    .unwrap();
    let result = source.parse(raw, &ParseOptions::default(), None, &mut |_| {
        panic!("emitted after listed parent appeared before parse")
    });
    assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
}

#[test]
fn native_parse_rechecks_native_workspace_even_with_fallback_mapping() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, summaries) = fixture(dir.path());
    let root = &ctx.roots.antigravity_data;
    summaries
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             UPDATE conversation_summaries SET workspace_uris=NULL WHERE conversation_id='child';
             DELETE FROM conversation_parents;",
        )
        .unwrap();
    write(
        &root.join("history.jsonl"),
        "{\"conversationId\":\"child\",\"workspace\":\"/fixture/fallback\"}\n",
    );
    let mut uri_a = vec![0x3a, 17];
    uri_a.extend_from_slice(b"file:///fixture/a");
    let mut uri_b = vec![0x3a, 17];
    uri_b.extend_from_slice(b"file:///fixture/b");
    trajectory(root, "child", &uri_a);
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    let source = source_for(&ctx, AGENT).unwrap();

    let found = source.locate(&ctx, &key("child")).unwrap();
    let parsed = source
        .parse(
            find(&found, "child"),
            &ParseOptions::default(),
            None,
            &mut |_| {
                db.execute("INSERT INTO steps VALUES(1,21,2,NULL,NULL,NULL,0)", [])
                    .unwrap();
                Ok(())
            },
        )
        .unwrap();
    assert!(parsed.complete, "{:?}", parsed.diagnostics);
    assert_eq!(parsed.session.cwd.as_deref(), Some(Path::new("/fixture/a")));

    let found = source.locate(&ctx, &key("child")).unwrap();
    let rejected = source.parse(
        find(&found, "child"),
        &ParseOptions::default(),
        None,
        &mut |_| {
            db.execute(
                "UPDATE trajectory_metadata_blob SET data=?1 WHERE id='main'",
                [&uri_b],
            )
            .unwrap();
            Ok(())
        },
    );
    assert!(matches!(rejected, Err(Error::InvalidArgument(_))));
}

#[test]
fn native_parse_rejects_directory_swapped_for_link_into_listed_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let held = dir.path().join("held");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&held).unwrap();
    let (base, summaries) = fixture(&store);
    let ctx = exclude(&base, [held.clone()]);
    let root = &ctx.roots.antigravity_data;
    summaries
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             UPDATE conversation_summaries SET workspace_uris='[\"file:///fixture/project\"]' WHERE conversation_id='child';
             DELETE FROM conversation_parents;",
        )
        .unwrap();
    native(root, "child");
    write(&log(root), STEP);
    let db = Connection::open(root.join("conversations/child.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    let source = source_for(&ctx, AGENT).unwrap();
    let swap = |from: &Path, to: &Path| {
        fs::rename(from, to).unwrap();
        symlink(to, from).unwrap();
    };
    let restore = |from: &Path, to: &Path| {
        fs::remove_file(from).unwrap();
        fs::rename(to, from).unwrap();
    };

    let moved_store = held.join("store");
    for step in [None, Some(1)] {
        let found = source.locate(&ctx, &key("child")).unwrap();
        let result = source.parse(
            find(&found, "child"),
            &ParseOptions::default(),
            None,
            &mut |_| {
                if let Some(idx) = step {
                    db.execute("INSERT INTO steps VALUES(?1,21,2,NULL,NULL,NULL,0)", [idx])
                        .unwrap();
                }
                swap(&store, &moved_store);
                Ok(())
            },
        );
        assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
        restore(&store, &moved_store);
    }

    let brain_child = root.join("brain/child");
    let moved_brain = held.join("child");
    let found = source.locate(&ctx, &key("child")).unwrap();
    let result = source.parse(
        find(&found, "child"),
        &ParseOptions::default(),
        None,
        &mut |_| {
            db.execute("INSERT INTO steps VALUES(2,21,2,NULL,NULL,NULL,0)", [])
                .unwrap();
            swap(&brain_child, &moved_brain);
            Ok(())
        },
    );
    assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
    restore(&brain_child, &moved_brain);

    let found = source.locate(&ctx, &key("child")).unwrap();
    let raw = find(&found, "child");
    swap(&store, &moved_store);
    let result = source.parse(raw, &ParseOptions::default(), None, &mut |_| {
        panic!("emitted after directory swap into listed path")
    });
    assert!(matches!(result, Err(Error::Excluded(_))), "{result:?}");
    assert!(matches!(read_raw(&ctx, raw), Err(Error::Excluded(_))));
    restore(&store, &moved_store);

    summaries
        .execute("INSERT INTO conversation_parents VALUES('child','mid')", [])
        .unwrap();
    write(
        &root.join("brain/mid/.system_generated/logs/transcript_full.jsonl"),
        STEP,
    );
    let brain_mid = root.join("brain/mid");
    let moved_mid = held.join("mid");
    let found = source.locate(&ctx, &key("child")).unwrap();
    let result = source.parse(
        find(&found, "child"),
        &ParseOptions::default(),
        None,
        &mut |_| {
            db.execute("INSERT INTO steps VALUES(3,21,2,NULL,NULL,NULL,0)", [])
                .unwrap();
            swap(&brain_mid, &moved_mid);
            Ok(())
        },
    );
    assert!(
        matches!(result, Err(Error::InvalidArgument(_))),
        "{result:?}"
    );
}

fn pb_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn pb_field_varint(field: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    pb_varint(u64::from(field) << 3, &mut out);
    pb_varint(value, &mut out);
    out
}

fn pb_field_bytes(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pb_varint((u64::from(field) << 3) | 2, &mut out);
    pb_varint(bytes.len() as u64, &mut out);
    out.extend_from_slice(bytes);
    out
}

fn pb_concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flatten().copied().collect()
}

fn pb_timestamp(seconds: u64, nanos: u64) -> Vec<u8> {
    let inner = pb_concat(&[pb_field_varint(1, seconds), pb_field_varint(2, nanos)]);
    pb_field_bytes(1, &inner)
}

fn pb_step(kind: u64, status: u64, meta: Option<&[u8]>, body: Option<(u32, &[u8])>) -> Vec<u8> {
    let mut parts = vec![pb_field_varint(1, kind), pb_field_varint(4, status)];
    if let Some(meta) = meta {
        parts.push(pb_field_bytes(5, meta));
    }
    if let Some((field, body)) = body {
        parts.push(pb_field_bytes(field, body));
    }
    pb_concat(&parts)
}

fn open_empty_native(dir: &Path) -> (DiscoveryContext, Connection) {
    let ctx = native_context(dir);
    let root = &ctx.roots.antigravity_data;
    Connection::open(root.join("conversation_summaries.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY, title TEXT, step_count INTEGER, workspace_uris TEXT);
             INSERT INTO conversation_summaries VALUES ('reason-test', '', NULL, '');",
        )
        .unwrap();
    let path = root.join("conversations/reason-test.db");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, error_details BLOB, step_payload BLOB, step_format INTEGER);",
    )
    .unwrap();
    (ctx, db)
}

fn assert_native_diagnostic(
    ctx: &DiscoveryContext,
    expected_code: &str,
    default_message: &str,
    indexing_message: &str,
) {
    for (mode, expected_message) in [
        (ctx.clone(), default_message),
        (ctx.clone().with_indexing(), indexing_message),
    ] {
        let read = read_session(&mode, &key("reason-test")).unwrap();
        assert!(!read.complete, "{:?}", read.diagnostics);
        assert_eq!(read.diagnostics.len(), 1, "{:?}", read.diagnostics);
        assert_eq!(read.diagnostics[0].code, expected_code);
        assert_eq!(read.diagnostics[0].message, expected_message);
    }
}

#[test]
fn native_malformed_reason_invalid_row() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 'not-an-integer', 3, NULL, NULL, NULL, 0)",
        [],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 invalid row",
        "Could not decode 1 malformed Antigravity native steps: 1 invalid row",
    );
}

#[test]
fn native_malformed_reason_invalid_protobuf() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, X'ff', 0)",
        [],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 invalid protobuf",
        "Could not decode 1 malformed Antigravity native steps: 1 invalid protobuf",
    );
}

#[test]
fn native_malformed_reason_payload_header_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(15, 3, None, Some((20, &pb_field_bytes(1, b"hi"))));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 payload header mismatch",
        "Could not decode 1 malformed Antigravity native steps: 1 payload header mismatch",
    );
}

#[test]
fn native_malformed_reason_missing_user_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let body = pb_field_bytes(1, b"not field 2");
    let payload = pb_step(14, 3, None, Some((19, &body)));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 missing user prompt (status 3, body fields 1)",
        "Could not decode 1 malformed Antigravity native steps: 1 missing user prompt (status 3, body fields 1)",
    );
}

#[test]
fn native_unverified_reason_unknown_step_format() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(14, 3, None, Some((19, &pb_field_bytes(2, b"hi"))));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 2)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 unknown step format (2)",
        "Could not fully verify 1 Antigravity native steps: 1 unknown step format (2)",
    );
}

#[test]
fn native_unverified_reason_unknown_step_type() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(999, 3, None, None);
    db.execute(
        "INSERT INTO steps VALUES (0, 999, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 unknown step type (999)",
        "Could not fully verify 1 Antigravity native steps: 1 unknown step type (999)",
    );
}

#[test]
fn native_unverified_reason_missing_payload() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, NULL, 0)",
        [],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 missing payload",
        "Could not fully verify 1 Antigravity native steps: 1 missing payload",
    );
}

#[test]
fn native_unverified_reason_invalid_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let bad_meta = pb_timestamp(1_786_356_000, 1_000_000_000);
    let payload = pb_step(
        14,
        3,
        Some(&bad_meta),
        Some((19, &pb_field_bytes(2, b"hi"))),
    );
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 invalid timestamp",
        "Could not fully verify 1 Antigravity native steps: 1 invalid timestamp",
    );
}

#[test]
fn native_unverified_reason_empty_running_step_body() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(21, 2, None, Some((28, b"")));
    let error_details = pb_field_bytes(2, b"err");
    db.execute(
        "INSERT INTO steps VALUES (0, 21, 2, NULL, ?1, ?2, 0)",
        (error_details, payload),
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 empty running step body",
        "Could not fully verify 1 Antigravity native steps: 1 empty running step body",
    );
}

#[test]
fn native_unverified_reason_missing_step_body() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(14, 3, None, None);
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 missing step body (type 14, status 3, payload fields 1, 4)",
        "Could not fully verify 1 Antigravity native steps: 1 missing step body (type 14, status 3, payload fields 1, 4)",
    );
}

#[test]
fn native_unverified_reason_unnamed_tool_call() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let call = pb_field_bytes(3, b"{}");
    let body = pb_field_bytes(7, &call);
    let payload = pb_step(15, 3, None, Some((20, &body)));
    db.execute(
        "INSERT INTO steps VALUES (0, 15, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 unnamed tool call",
        "Could not fully verify 1 Antigravity native steps: 1 unnamed tool call",
    );
}

#[test]
fn native_unverified_reason_empty_running_step_has_export_content() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 21, 2, NULL, NULL, NULL, 0)",
        [],
    )
    .unwrap();
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/reason-test/.system_generated/logs/transcript_full.jsonl"),
        concat!(
            r#"{"step_index":0,"type":"RUN_COMMAND","source":"MODEL","status":"RUNNING","#,
            r#""created_at":"2026-08-10T10:00:00Z","content":"ls output"}"#,
            "\n"
        ),
    );
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 empty running step has export content",
        "Could not fully verify 1 Antigravity native steps: 1 empty running step has export content",
    );
}

#[test]
fn native_unverified_reason_ambiguous_export() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let meta = pb_timestamp(1_786_356_000, 0);
    let payload = pb_step(14, 3, Some(&meta), Some((19, &pb_field_bytes(2, b"hi"))));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    let logs_dir = ctx
        .roots
        .antigravity_data
        .join("brain/reason-test/.system_generated/logs");
    write(
        &logs_dir.join("transcript_full.jsonl"),
        concat!(
            r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","#,
            r#""created_at":"2026-08-10T10:00:00Z","content":"<USER_REQUEST>hi</USER_REQUEST><ADDITIONAL_METADATA>a</ADDITIONAL_METADATA>"}"#,
            "\n"
        ),
    );
    write(
        &logs_dir.join("transcript.jsonl"),
        concat!(
            r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","#,
            r#""created_at":"2026-08-10T10:00:00Z","content":"<USER_REQUEST>hi</USER_REQUEST><ADDITIONAL_METADATA>b</ADDITIONAL_METADATA>"}"#,
            "\n"
        ),
    );
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 ambiguous export",
        "Could not fully verify 1 Antigravity native steps: 1 ambiguous export",
    );
}

#[test]
fn native_unverified_reason_uncorroborated_export() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let meta = pb_timestamp(1_786_356_000, 500_000_001);
    let payload = pb_step(14, 3, Some(&meta), Some((19, &pb_field_bytes(2, b"hi"))));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/reason-test/.system_generated/logs/transcript_full.jsonl"),
        concat!(
            r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","#,
            r#""created_at":"2026-08-10T10:00:00.5Z","content":"<USER_REQUEST>hi</USER_REQUEST><ADDITIONAL_METADATA>a</ADDITIONAL_METADATA>"}"#,
            "\n"
        ),
    );
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 uncorroborated export",
        "Could not fully verify 1 Antigravity native steps: 1 uncorroborated export",
    );
}

#[test]
fn native_unverified_reason_unknown_step_status() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(14, 99, None, Some((19, &pb_field_bytes(2, b"hi"))));
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 99, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 unknown step status (99)",
        "Could not fully verify 1 Antigravity native steps: 1 unknown step status (99)",
    );
}

#[test]
fn native_unverified_reason_no_matching_export() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let payload = pb_step(5, 3, None, Some((10, b"")));
    db.execute(
        "INSERT INTO steps VALUES (0, 5, 3, NULL, NULL, ?1, 0)",
        [payload],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "1 Antigravity native steps could not be fully verified: 1 no matching export",
        "Could not fully verify 1 Antigravity native steps: 1 no matching export",
    );
}

#[test]
fn native_unknown_types_and_formats_bound_distinct_values() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let mut idx = 0_u64;
    for kind in (500..510).chain(std::iter::once(500)) {
        db.execute(
            "INSERT INTO steps VALUES (?1, ?2, 3, NULL, NULL, NULL, 0)",
            (idx, kind),
        )
        .unwrap();
        idx += 1;
    }
    for format in (1..11).chain(std::iter::once(1)) {
        db.execute(
            "INSERT INTO steps VALUES (?1, 14, 3, NULL, NULL, NULL, ?2)",
            (idx, format),
        )
        .unwrap();
        idx += 1;
    }
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "22 Antigravity native steps could not be fully verified: 11 unknown step format (1, 2, 3, 4, 5, 6, 7, 8, +2 more), 11 unknown step type (500, 501, 502, 503, 504, 505, 506, 507, +2 more)",
        "Could not fully verify 22 Antigravity native steps: 11 unknown step format (1, 2, 3, 4, 5, 6, 7, 8, +2 more), 11 unknown step type (500, 501, 502, 503, 504, 505, 506, 507, +2 more)",
    );
}

fn pb_text_step(kind: u64, status: u64, body_field: u32, text_field: u32, text: &str) -> Vec<u8> {
    pb_step(
        kind,
        status,
        None,
        Some((body_field, &pb_field_bytes(text_field, text.as_bytes()))),
    )
}

#[test]
fn native_unknown_statuses_bound_distinct_values() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    for (idx, status) in (20_u64..30).chain(std::iter::once(20)).enumerate() {
        db.execute(
            "INSERT INTO steps VALUES (?1, 14, ?2, NULL, NULL, ?3, 0)",
            (idx, status, pb_text_step(14, status, 19, 2, "hi")),
        )
        .unwrap();
    }
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "11 Antigravity native steps could not be fully verified: 11 unknown step status (20, 21, 22, 23, 24, 25, 26, 27, +2 more)",
        "Could not fully verify 11 Antigravity native steps: 11 unknown step status (20, 21, 22, 23, 24, 25, 26, 27, +2 more)",
    );
}

#[test]
fn native_missing_user_prompts_bound_distinct_values() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    for (idx, status) in (20_u64..30).enumerate() {
        let field = u32::try_from(idx).unwrap() + 3;
        db.execute(
            "INSERT INTO steps VALUES (?1, 14, ?2, NULL, NULL, ?3, 0)",
            (idx, status, pb_text_step(14, status, 19, field, "hi")),
        )
        .unwrap();
    }
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "10 Antigravity native steps could not be decoded: 10 missing user prompt (status 20, body fields 3; status 21, body fields 4; status 22, body fields 5; status 23, body fields 6; status 24, body fields 7; status 25, body fields 8; status 26, body fields 9; status 27, body fields 10; +2 more)",
        "Could not decode 10 malformed Antigravity native steps: 10 missing user prompt (status 20, body fields 3; status 21, body fields 4; status 22, body fields 5; status 23, body fields 6; status 24, body fields 7; status 25, body fields 8; status 26, body fields 9; status 27, body fields 10; +2 more)",
    );
}

#[test]
fn native_missing_user_prompt_reports_an_empty_body() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_step(14, 3, None, Some((19, b"")))],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 missing user prompt (status 3, body fields none)",
        "Could not decode 1 malformed Antigravity native steps: 1 missing user prompt (status 3, body fields none)",
    );
}

#[test]
fn native_missing_user_prompt_bounds_the_fields_of_one_step() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let fields = (3..13)
        .map(|field| pb_field_bytes(field, b"hi"))
        .collect::<Vec<_>>();
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_step(14, 3, None, Some((19, &pb_concat(&fields))))],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 missing user prompt (status 3, body fields 3, 4, 5, 6, 7, 8, 9, 10, +2 more)",
        "Could not decode 1 malformed Antigravity native steps: 1 missing user prompt (status 3, body fields 3, 4, 5, 6, 7, 8, 9, 10, +2 more)",
    );
}

#[test]
fn native_missing_step_bodies_bound_distinct_values() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let kinds = [5_u64, 7, 8, 9, 14, 15, 17, 21, 23, 28];
    for (idx, (kind, status)) in kinds.into_iter().zip(20_u64..).enumerate() {
        let field = u32::try_from(idx).unwrap() + 200;
        db.execute(
            "INSERT INTO steps VALUES (?1, ?2, ?3, NULL, NULL, ?4, 0)",
            (
                idx,
                kind,
                status,
                pb_text_step(kind, status, field, 1, "hi"),
            ),
        )
        .unwrap();
    }
    assert_native_diagnostic(
        &ctx,
        "unsupported_transcript",
        "10 Antigravity native steps could not be fully verified: 10 missing step body (type 5, status 20, payload fields 1, 4, 200; type 7, status 21, payload fields 1, 4, 201; type 8, status 22, payload fields 1, 4, 202; type 9, status 23, payload fields 1, 4, 203; type 14, status 24, payload fields 1, 4, 204; type 15, status 25, payload fields 1, 4, 205; type 17, status 26, payload fields 1, 4, 206; type 21, status 27, payload fields 1, 4, 207; +2 more)",
        "Could not fully verify 10 Antigravity native steps: 10 missing step body (type 5, status 20, payload fields 1, 4, 200; type 7, status 21, payload fields 1, 4, 201; type 8, status 22, payload fields 1, 4, 202; type 9, status 23, payload fields 1, 4, 203; type 14, status 24, payload fields 1, 4, 204; type 15, status 25, payload fields 1, 4, 205; type 17, status 26, payload fields 1, 4, 206; type 21, status 27, payload fields 1, 4, 207; +2 more)",
    );
}

#[test]
fn native_diagnostic_never_includes_session_text_from_failing_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let sentinels = [
        "SENTINEL_ROW_TEXT",
        "SENTINEL_PROTO_TEXT",
        "SENTINEL_MISMATCH_TEXT",
        "SENTINEL_PROMPT_TEXT",
        "SENTINEL_TYPE_TEXT",
        "SENTINEL_FORMAT_TEXT",
        "SENTINEL_TOOL_ARGS",
        "SENTINEL_ERROR_TEXT",
        "SENTINEL_STATUS_TEXT",
        "SENTINEL_BODY_TEXT",
    ];
    let mut bad_proto = sentinels[1].as_bytes().to_vec();
    bad_proto.push(0xff);
    let unnamed_call = pb_step(
        15,
        3,
        None,
        Some((
            20,
            &pb_field_bytes(7, &pb_field_bytes(3, sentinels[6].as_bytes())),
        )),
    );
    let rows = [
        (1_u64, 14_u64, None, bad_proto, 0_u64),
        (2, 14, None, pb_text_step(15, 3, 20, 1, sentinels[2]), 0),
        (3, 14, None, pb_text_step(14, 3, 19, 1, sentinels[3]), 0),
        (4, 777, None, pb_text_step(777, 3, 19, 2, sentinels[4]), 0),
        (5, 14, None, pb_text_step(14, 3, 19, 2, sentinels[5]), 7),
        (
            6,
            15,
            Some(pb_field_bytes(2, sentinels[7].as_bytes())),
            unnamed_call,
            0,
        ),
        (7, 14, None, pb_text_step(14, 3, 200, 1, sentinels[9]), 0),
    ];
    db.execute(
        "INSERT INTO steps VALUES (0, ?1, 3, NULL, NULL, NULL, 0)",
        [sentinels[0]],
    )
    .unwrap();
    for (idx, kind, error, payload, format) in rows {
        db.execute(
            "INSERT INTO steps VALUES (?1, ?2, 3, NULL, ?3, ?4, ?5)",
            (idx, kind, error, payload, format),
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO steps VALUES (8, 14, 99, NULL, NULL, ?1, 0)",
        [pb_text_step(14, 99, 19, 2, sentinels[8])],
    )
    .unwrap();
    for (mode, expected_malformed, expected_unverified) in [
        (
            ctx.clone(),
            "4 Antigravity native steps could not be decoded: 1 invalid row, 1 invalid protobuf, 1 payload header mismatch, 1 missing user prompt (status 3, body fields 1)",
            "5 Antigravity native steps could not be fully verified: 1 unknown step format (7), 1 unknown step type (777), 1 missing step body (type 14, status 3, payload fields 1, 4, 200), 1 unnamed tool call, 1 unknown step status (99)",
        ),
        (
            ctx.with_indexing(),
            "Could not decode 4 malformed Antigravity native steps: 1 invalid row, 1 invalid protobuf, 1 payload header mismatch, 1 missing user prompt (status 3, body fields 1)",
            "Could not fully verify 5 Antigravity native steps: 1 unknown step format (7), 1 unknown step type (777), 1 missing step body (type 14, status 3, payload fields 1, 4, 200), 1 unnamed tool call, 1 unknown step status (99)",
        ),
    ] {
        let read = read_session(&mode, &key("reason-test")).unwrap();
        assert!(!read.complete);
        assert_eq!(read.diagnostics.len(), 2, "{:?}", read.diagnostics);
        assert_eq!(read.diagnostics[0].code, "malformed_records");
        assert_eq!(read.diagnostics[0].message, expected_malformed);
        assert_eq!(read.diagnostics[1].code, "unsupported_transcript");
        assert_eq!(read.diagnostics[1].message, expected_unverified);
        for diagnostic in &read.diagnostics {
            for sentinel in sentinels {
                assert!(
                    !diagnostic.message.contains(sentinel),
                    "diagnostic leaked {sentinel}: {}",
                    diagnostic.message
                );
            }
        }
    }
}

const CLEARED_AT: u64 = 1_786_356_000;

fn cleared_step(db: &Connection, idx: u64, kind: u64, body: Option<(u32, &[u8])>) {
    db.execute(
        "INSERT INTO steps VALUES (?1, ?2, 5, NULL, NULL, ?3, 0)",
        (
            idx,
            kind,
            pb_step(kind, 5, Some(&pb_timestamp(CLEARED_AT, 0)), body),
        ),
    )
    .unwrap();
}

fn prompt_items(parts: &[&str]) -> Vec<u8> {
    let items = parts
        .iter()
        .map(|part| pb_field_bytes(3, &pb_field_bytes(1, part.as_bytes())))
        .collect::<Vec<_>>();
    pb_concat(&items)
}

fn export_step(ctx: &DiscoveryContext, line: &str) {
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/reason-test/.system_generated/logs/transcript_full.jsonl"),
        &format!("{line}\n"),
    );
}

fn planner_export(status: &str, extra: &str) -> String {
    format!(
        r#"{{"step_index":0,"type":"PLANNER_RESPONSE","source":"MODEL","status":"{status}","created_at":"2026-08-10T10:00:00Z","content":"full answer"{extra}}}"#
    )
}

fn native_texts(ctx: &DiscoveryContext) -> (bool, Vec<String>) {
    let read = read_session(ctx, &key("reason-test")).unwrap();
    let entries = read.transcript.unwrap().entries;
    (
        read.complete,
        entries.into_iter().map(|entry| entry.text).collect(),
    )
}

const CLEARED: &str =
    "1 Antigravity native steps could not be fully verified: 1 content cleared by Antigravity";
const CLEARED_INDEXED: &str =
    "Could not fully verify 1 Antigravity native steps: 1 content cleared by Antigravity";

#[test]
fn native_cleared_step_without_a_body_is_not_reported_as_damage() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    cleared_step(&db, 0, 132, None);
    assert_native_diagnostic(&ctx, "unsupported_transcript", CLEARED, CLEARED_INDEXED);
}

#[test]
fn native_cleared_prompt_is_read_from_its_items() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    cleared_step(&db, 0, 14, Some((19, &prompt_items(&["first ", "second"]))));
    assert_native_diagnostic(&ctx, "unsupported_transcript", CLEARED, CLEARED_INDEXED);
    assert_eq!(native_texts(&ctx), (false, vec!["first second".into()]));
}

#[test]
fn native_finished_prompt_is_read_from_text_items() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_step(14, 3, None, Some((19, &prompt_items(&["hello"]))))],
    )
    .unwrap();
    assert_eq!(native_texts(&ctx), (true, vec!["hello".into()]));
}

#[test]
fn native_finished_prompt_with_a_reference_item_stays_partial() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let reference = pb_field_bytes(3, &pb_field_bytes(2, b"reference"));
    let body = pb_concat(&[prompt_items(&["see "]), reference]);
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_step(14, 3, None, Some((19, &body)))],
    )
    .unwrap();
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "1 Antigravity native steps could not be decoded: 1 missing user prompt (status 3, body fields 3)",
        "Could not decode 1 malformed Antigravity native steps: 1 missing user prompt (status 3, body fields 3)",
    );
}

#[test]
fn native_cleared_step_is_restored_from_a_finished_export() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    cleared_step(&db, 0, 15, None);
    export_step(&ctx, &planner_export("DONE", ""));
    assert_eq!(native_texts(&ctx), (true, vec!["full answer".into()]));
}

#[test]
fn native_cleared_prompt_takes_its_context_from_the_export() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    cleared_step(&db, 0, 14, Some((19, &prompt_items(&["hi"]))));
    export_step(
        &ctx,
        r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","created_at":"2026-08-10T10:00:00Z","content":"<USER_REQUEST>hi</USER_REQUEST><ADDITIONAL_METADATA>a</ADDITIONAL_METADATA>"}"#,
    );
    assert_eq!(native_texts(&ctx), (true, vec!["hi".into(), "a".into()]));
}

fn assert_cleared(name: &str, ctx: &DiscoveryContext, texts: &[&str]) {
    for (mode, message) in [
        (ctx.clone(), CLEARED),
        (ctx.clone().with_indexing(), CLEARED_INDEXED),
    ] {
        let read = read_session(&mode, &key("reason-test")).unwrap();
        assert!(!read.complete, "{name}");
        assert_eq!(read.diagnostics.len(), 1, "{name}: {:?}", read.diagnostics);
        assert_eq!(read.diagnostics[0].message, message, "{name}");
        assert_eq!(native_texts(&mode).1, texts, "{name}");
    }
}

#[test]
fn native_cleared_step_keeps_the_warning_when_the_export_cannot_restore_it() {
    let text = pb_field_bytes(1, b"other answer");
    let thinking = pb_field_bytes(3, b"other thought");
    let call = |name: &[u8], args: &[u8]| {
        pb_field_bytes(
            7,
            &pb_concat(&[pb_field_bytes(2, name), pb_field_bytes(3, args)]),
        )
    };
    let calls = r#","tool_calls":[{"name":"read","args":{"path":"export"}}]"#;
    let done = planner_export("DONE", "");
    for (name, body, export, texts) in [
        (
            "running",
            None,
            planner_export("RUNNING", ""),
            vec!["full answer"],
        ),
        (
            "cleared",
            None,
            planner_export("CLEARED", ""),
            vec!["full answer"],
        ),
        (
            "clipped",
            None,
            planner_export("DONE", r#","truncated_fields":["content"]"#),
            vec![],
        ),
        ("other text", Some(text), done.clone(), vec!["other answer"]),
        (
            "other reasoning",
            Some(thinking),
            planner_export("DONE", r#","thinking":"a thought""#),
            vec!["other thought"],
        ),
        (
            "other call name",
            Some(call(b"write", b"")),
            planner_export("DONE", calls),
            vec!["write\n"],
        ),
        (
            "other call arguments",
            Some(call(b"read", br#"{"path":"native"}"#)),
            planner_export("DONE", calls),
            vec!["read\n{\"path\": \"native\"}"],
        ),
        (
            "other time",
            None,
            done.replace("10:00:00Z", "10:00:01Z"),
            vec![],
        ),
        ("empty done", None, done.replace("full answer", ""), vec![]),
        (
            "empty error",
            None,
            planner_export("ERROR", "").replace("full answer", ""),
            vec!["ERROR"],
        ),
        (
            "two versions",
            None,
            format!("{done}\n{}", done.replace("full", "second")),
            vec![],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, db) = open_empty_native(dir.path());
        cleared_step(&db, 0, 15, body.as_deref().map(|body| (20, body)));
        export_step(&ctx, &export);
        assert_cleared(name, &ctx, &texts);
    }
}

#[test]
fn native_cleared_step_needs_a_second_log_when_only_the_native_time_is_exact() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 15, 5, NULL, NULL, ?1, 0)",
        [pb_step(15, 5, Some(&pb_timestamp(CLEARED_AT, 500)), None)],
    )
    .unwrap();
    export_step(&ctx, &planner_export("DONE", ""));
    assert_cleared("one log", &ctx, &[]);
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/reason-test/.system_generated/logs/transcript.jsonl"),
        &format!("{}\n", planner_export("DONE", "")),
    );
    assert_eq!(native_texts(&ctx), (true, vec!["full answer".into()]));
}

#[test]
fn native_cleared_step_emits_its_remaining_error_details() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 132, 5, NULL, ?1, ?2, 0)",
        (
            pb_field_bytes(2, b"native detail"),
            pb_step(132, 5, Some(&pb_timestamp(CLEARED_AT, 0)), None),
        ),
    )
    .unwrap();
    assert_cleared("no export", &ctx, &["native detail"]);
    let export = r#"{"step_index":0,"type":"GENERIC","source":"MODEL","status":"ERROR","created_at":"2026-08-10T10:00:00Z","content":"output","error":"other detail"}"#;
    export_step(&ctx, export);
    assert_cleared("other error", &ctx, &["native detail"]);
    export_step(&ctx, &export.replace("other detail", "native detail"));
    assert_eq!(
        native_texts(&ctx),
        (true, vec!["output\nnative detail".into()])
    );
}

#[test]
fn native_cleared_prompt_with_a_reference_item_stays_partial() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    let reference = pb_field_bytes(3, &pb_field_bytes(2, b"reference"));
    let body = pb_concat(&[prompt_items(&["see"]), reference]);
    cleared_step(&db, 0, 14, Some((19, &body)));
    export_step(
        &ctx,
        r#"{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","status":"DONE","created_at":"2026-08-10T10:00:00Z","content":"<USER_REQUEST>see</USER_REQUEST><ADDITIONAL_METADATA>a</ADDITIONAL_METADATA>"}"#,
    );
    assert_cleared("reference", &ctx, &["see", "a"]);
}

#[test]
fn transcript_warning_counts_malformed_records_by_reason() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, db) = open_empty_native(dir.path());
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_text_step(14, 3, 19, 2, "hi")],
    )
    .unwrap();
    let lines = [
        r#"{"type":"USER_INPUT","content":"SENTINEL"}"#,
        r#"{"step_index":1,"type":"","content":"SENTINEL"}"#,
        r#"{"step_index":2,"type":"GENERIC","content":["SENTINEL"]}"#,
        r#"{"step_index":3,"type":"GENERIC","content":["SENTINEL"]}"#,
        r#"{"step_index":4,"type":"GENERIC","created_at":"SENTINEL"}"#,
        r#"{"step_index":5,"type":"PLANNER_RESPONSE","tool_calls":[{"name":"","args":"SENTINEL"}]}"#,
        r#"{"step_index":6,"type":"GENERIC","tool_calls":[{"name":"x"}],"truncated_fields":"SENTINEL"}"#,
        "SENTINEL",
    ];
    export_step(&ctx, &lines.join("\n"));
    assert_native_diagnostic(
        &ctx,
        "malformed_records",
        "Antigravity transcript contains 8 malformed records: 2 invalid content, 1 invalid field, 1 invalid step index, 1 invalid step type, 1 invalid timestamp, 1 invalid tool calls, 1 not a JSON object",
        "Antigravity transcript contains 8 malformed records: 2 invalid content, 1 invalid field, 1 invalid step index, 1 invalid step type, 1 invalid timestamp, 1 invalid tool calls, 1 not a JSON object",
    );
}

#[test]
fn transcript_warning_names_an_incomplete_last_line() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ctx, db) = open_empty_native(dir.path());
    ctx.now_ms = i64::MAX;
    db.execute(
        "INSERT INTO steps VALUES (0, 14, 3, NULL, NULL, ?1, 0)",
        [pb_text_step(14, 3, 19, 2, "hi")],
    )
    .unwrap();
    write(
        &ctx.roots
            .antigravity_data
            .join("brain/reason-test/.system_generated/logs/transcript_full.jsonl"),
        r#"{"step_index":0"#,
    );
    let message = "Antigravity transcript contains 1 malformed records: 1 incomplete last line";
    assert_native_diagnostic(&ctx, "malformed_records", message, message);
}

fn excluded_native_context(home: &Path) -> DiscoveryContext {
    native_context(home).with_exclusions(
        Exclusions::new(BTreeSet::from([key("unrelated")]), BTreeSet::new()).unwrap(),
    )
}

fn set_trajectory_data(root: &Path, id: &str, data: &[u8]) {
    let path = root.join("conversations").join(format!("{id}.db"));
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE trajectory_metadata_blob SET data = ?1 WHERE id = 'main'",
        [data],
    )
    .unwrap();
    drop(db);
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified + std::time::Duration::from_secs(2))
        .unwrap();
}

fn parse_entries(source: &dyn Source, raw: &RawSession) -> (ParsedSession, Vec<String>) {
    let mut texts = Vec::new();
    let parsed = source
        .parse(raw, &ParseOptions::default(), None, &mut |entry| {
            texts.push(entry.text);
            Ok(())
        })
        .unwrap();
    (parsed, texts)
}

#[test]
fn lineage_cycle_under_exclusions_sets_recheck_and_recovers_after_repair() {
    for case in ["native-pair", "summary-and-native", "three-node"] {
        let dir = tempfile::tempdir().unwrap();
        let ctx = excluded_native_context(dir.path());
        let root = &ctx.roots.antigravity_data;
        match case {
            "native-pair" => {
                trajectory(root, "conv-a", b"\x32\x06conv-b");
                trajectory(root, "conv-b", b"\x32\x06conv-a");
            }
            "summary-and-native" => {
                native(root, "conv-a");
                trajectory(root, "conv-b", b"\x32\x06conv-a");
                Connection::open(root.join("conversation_summaries.db"))
                    .unwrap()
                    .execute_batch(
                        "CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY, title TEXT, step_count INTEGER);
                         INSERT INTO conversation_summaries VALUES ('conv-a', 'A', 1), ('conv-b', 'B', 1);
                         CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);
                         INSERT INTO conversation_parents VALUES ('conv-a', 'conv-b');",
                    )
                    .unwrap();
            }
            "three-node" => {
                trajectory(root, "conv-a", b"\x32\x06conv-b");
                trajectory(root, "conv-b", b"\x32\x06conv-c");
                trajectory(root, "conv-c", b"\x32\x06conv-a");
            }
            _ => unreachable!(),
        }

        let source = source_for(&ctx, AGENT).unwrap();
        let found = source.discover(&ctx).unwrap();
        let raw_a = find(&found, "conv-a");
        let (broken, broken_texts) = parse_entries(source.as_ref(), raw_a);
        assert!(!broken.complete, "{case}");
        assert!(broken.recheck, "{case}");
        assert_eq!(broken_texts, Vec::<String>::new(), "{case}");
        assert!(
            broken
                .diagnostics
                .iter()
                .any(|d| d.code == "malformed_metadata"),
            "{case}: {:?}",
            broken.diagnostics
        );

        let repaired = if case == "three-node" {
            "conv-c"
        } else {
            "conv-b"
        };
        set_trajectory_data(root, repaired, b"");

        let refreshed = source.discover(&ctx).unwrap();
        let raw_a_after = find(&refreshed, "conv-a");
        assert_eq!(raw_a_after.fingerprint, raw_a.fingerprint, "{case}");
        let (recovered, recovered_texts) = parse_entries(source.as_ref(), raw_a_after);
        assert!(recovered.complete, "{case}: {:?}", recovered.diagnostics);
        assert!(!recovered.recheck, "{case}");
        assert_eq!(recovered_texts, vec!["native prompt".to_string()], "{case}");
    }
}

#[test]
fn malformed_ancestor_under_exclusions_sets_recheck_and_recovers_after_repair() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = excluded_native_context(dir.path());
    let root = &ctx.roots.antigravity_data;
    trajectory(root, "conv-a", b"\x32\x06conv-b");
    trajectory(root, "conv-b", b"\xff");

    let source = source_for(&ctx, AGENT).unwrap();
    let found = source.discover(&ctx).unwrap();
    let raw_a = find(&found, "conv-a");
    let (broken, broken_texts) = parse_entries(source.as_ref(), raw_a);
    assert!(!broken.complete);
    assert!(broken.recheck);
    assert_eq!(broken_texts, Vec::<String>::new());
    assert!(
        broken
            .diagnostics
            .iter()
            .any(|d| d.code == "malformed_metadata"),
        "{:?}",
        broken.diagnostics
    );

    set_trajectory_data(root, "conv-b", b"");

    let refreshed = source.discover(&ctx).unwrap();
    let raw_a_after = find(&refreshed, "conv-a");
    assert_eq!(raw_a_after.fingerprint, raw_a.fingerprint);
    let (recovered, recovered_texts) = parse_entries(source.as_ref(), raw_a_after);
    assert!(recovered.complete, "{:?}", recovered.diagnostics);
    assert!(!recovered.recheck);
    assert_eq!(recovered_texts, vec!["native prompt".to_string()]);
}
