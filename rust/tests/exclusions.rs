use slugline::{
    Agent, DiscoveryContext, EntryOrigin, Error, Exclusions, SessionKey, TailCursor, TitleOrigin,
    discover_agent, find_session, locate_session, read_from_offset_in, read_raw, resolve_roots,
    sources::{ParseOptions, source_for},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::symlink,
    path::Path,
};

fn context(root: &Path) -> DiscoveryContext {
    DiscoveryContext::new(resolve_roots(root, &BTreeMap::new()).unwrap(), 0)
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn key(agent: Agent, id: &str) -> SessionKey {
    SessionKey {
        agent,
        id: id.into(),
    }
}

const CODEX: &str = concat!(
    r#"{"type":"session_meta","payload":{"id":"visible"}}"#,
    "\n",
    r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"derived"}}"#,
    "\n"
);

#[test]
fn hidden_names_change_fingerprint_and_cannot_survive_in_a_seed() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&path, CODEX);
    write(
        &ctx.roots.codex_session_index,
        "{\"id\":\"visible\",\"thread_name\":\"native\"}\n",
    );
    let raw = discover_agent(&ctx, Agent::Codex)
        .unwrap()
        .sessions
        .remove(0);
    let seed = read_raw(&ctx, &raw).unwrap().session;
    assert_eq!(seed.title.as_deref(), Some("native"));
    let list = Exclusions::new(BTreeSet::new(), [ctx.roots.codex_session_index.clone()]).unwrap();
    let ctx = ctx.with_exclusions(list);
    assert!(matches!(read_raw(&ctx, &raw), Err(Error::Excluded(_))));
    let mut found = discover_agent(&ctx, Agent::Codex).unwrap();
    assert!(found.complete_agents.contains(&Agent::Codex));
    assert_eq!(found.advisories[0].code, "sessions_excluded");
    let fresh = found.sessions.remove(0);
    assert_ne!(fresh.fingerprint, raw.fingerprint);
    assert_eq!(fresh.dependencies, std::slice::from_ref(&path));
    let session = read_raw(&ctx, &fresh).unwrap().session;
    assert_eq!(session.title.as_deref(), Some("derived"));
    assert_eq!(session.title_origin, Some(TitleOrigin::Derived));
    let read = read_from_offset_in(
        &ctx,
        Agent::Codex,
        &path,
        &TailCursor::from_offset(CODEX.len() as u64),
        Some(&seed),
    )
    .unwrap();
    assert_eq!(read.session.title, None);
    let mut changed = ctx;
    changed.roots.codex_session_index = dir.path().join("another-index.jsonl");
    let tail = read_from_offset_in(
        &changed,
        Agent::Codex,
        &path,
        &TailCursor::from_offset(CODEX.len() as u64),
        Some(&seed),
    )
    .unwrap();
    assert_eq!(tail.session.title, None);
}

#[test]
fn title_memo_replays_matches_only_within_the_operation() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(&ctx.roots.codex_sessions.join("visible.jsonl"), CODEX);
    let names = ctx.roots.codex_session_index.clone();
    write(&names, "{\"id\":\"secret\",\"thread_name\":\"ignored\"}\n");
    let list = Exclusions::new(BTreeSet::from([key(Agent::Codex, "secret")]), []).unwrap();
    let held = ctx.clone().with_exclusions(list.clone());
    let source = source_for(&held, Agent::Codex).unwrap();
    assert!(matches!(
        source.discover(&ctx),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        source_for(&ctx, Agent::Codex).unwrap().discover(&held),
        Err(Error::InvalidArgument(_))
    ));
    let check = || {
        let found = source.inventory(&held, None, None).unwrap();
        assert_eq!(found.matches.entries, list);
        assert_eq!(found.discovery.sessions[0].key.id, "visible");
    };
    check();
    std::thread::scope(|scope| {
        scope.spawn(check);
        scope.spawn(check);
    });
    write(&names, "{\"id\":\"visible\",\"thread_name\":\"updated\"}\n");
    let next = source.inventory(&held, None, None).unwrap();
    assert!(!next.matches.left_out);
    assert_eq!(
        read_raw(&held, &next.discovery.sessions[0])
            .unwrap()
            .session
            .title
            .as_deref(),
        Some("updated")
    );
}

#[test]
fn stale_raw_is_reidentified_before_callbacks_and_tail() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&path, CODEX);
    let raw = discover_agent(&ctx, Agent::Codex)
        .unwrap()
        .sessions
        .remove(0);
    write(&path, &CODEX.replace("visible", "hidden"));
    let list = Exclusions::new(BTreeSet::from([key(Agent::Codex, "hidden")]), []).unwrap();
    let held = ctx.with_exclusions(list.clone());
    let source = source_for(&held, Agent::Codex).unwrap();
    let mismatched = source_for(&held, Agent::Claude).unwrap();
    assert!(matches!(
        mismatched.parse(&raw, &ParseOptions::default(), None, &mut |_| panic!(
            "mismatched entry"
        )),
        Err(Error::InvalidArgument(_))
    ));
    let found = source.inventory(&held, None, None).unwrap();
    assert_eq!(found.matches.entries, list);
    assert!(found.discovery.sessions.is_empty());
    assert!(matches!(
        source.parse(&raw, &ParseOptions::default(), None, &mut |_| panic!(
            "excluded entry"
        )),
        Err(Error::Excluded(_))
    ));
    assert!(matches!(
        read_from_offset_in(&held, Agent::Codex, &path, &TailCursor::default(), None),
        Err(Error::Excluded(_))
    ));
    write(&path, &CODEX.replace("visible", "replacement"));
    assert!(matches!(
        source.parse(&raw, &ParseOptions::default(), None, &mut |_| panic!(
            "stale entry"
        )),
        Err(Error::InvalidArgument(_))
    ));
    let tail =
        read_from_offset_in(&held, Agent::Codex, &path, &TailCursor::default(), None).unwrap();
    assert_eq!(tail.session.key.id, "replacement");
    let unguarded = context(dir.path());
    assert_eq!(
        read_raw(&unguarded, &raw).unwrap().session.key,
        tail.session.key
    );
}

#[test]
fn renamed_live_session_beats_a_named_archive_in_both_searches() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("renamed.jsonl");
    write(&path, CODEX);
    write(
        &ctx.roots.archive.as_ref().unwrap().join("visible.jsonl"),
        CODEX,
    );
    let target = key(Agent::Codex, "visible");
    for found in [find_session(&ctx, &target), locate_session(&ctx, &target)] {
        assert_eq!(found.unwrap().raw.unwrap().source, path.to_string_lossy());
    }
}

#[test]
fn archive_companions_are_checked_through_directory_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let archive = ctx.roots.archive.as_ref().unwrap();
    write(&archive.join("visible.jsonl"), CODEX);
    let alias = dir.path().join("alias");
    symlink(archive, &alias).unwrap();
    let list = Exclusions::new(BTreeSet::new(), [archive.join("visible/meta.json")]).unwrap();
    let held = ctx.with_exclusions(list.clone());
    let tail = read_from_offset_in(
        &held,
        Agent::Codex,
        &alias.join("visible.jsonl"),
        &TailCursor::default(),
        None,
    );
    assert!(matches!(tail, Err(Error::Excluded(matches)) if matches == list));
}

#[test]
fn stored_exclusions_keep_a_retargeted_spelling_and_the_original_target() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original");
    let other = dir.path().join("other");
    let link = dir.path().join("link");
    write(&original.join("visible.jsonl"), CODEX);
    write(&other.join("visible.jsonl"), CODEX);
    symlink(&original, &link).unwrap();
    let list = Exclusions::new(BTreeSet::new(), [link.clone()]).unwrap();
    let stored = serde_json::to_value(&list).unwrap();
    fs::remove_file(&link).unwrap();
    symlink(&other, &link).unwrap();
    let restored: Exclusions = serde_json::from_value(stored).unwrap();
    assert_eq!(restored, list);
    assert_eq!(restored.entries().len(), 1);
    let held = context(dir.path()).with_exclusions(restored);
    for root in [&original, &link] {
        let tail = read_from_offset_in(
            &held,
            Agent::Codex,
            &root.join("visible.jsonl"),
            &TailCursor::default(),
            None,
        );
        assert!(matches!(tail, Err(Error::Excluded(matches)) if matches == list));
    }
    let malformed =
        serde_json::json!({"sessions": [], "paths": [other.join("a/../visible.jsonl")]});
    assert!(serde_json::from_value::<Exclusions>(malformed).is_err());
}

#[test]
fn locate_avoids_damaged_siblings_and_falls_back_for_renamed_files() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&path, CODEX);
    write(&path.with_file_name("broken.jsonl.zst"), "bad data");
    let target = key(Agent::Codex, "visible");
    let found = locate_session(&ctx, &target).unwrap();
    assert!(found.complete);
    assert_eq!(found.raw.unwrap().key, target);
    assert!(!find_session(&ctx, &target).unwrap().complete);
    fs::rename(&path, path.with_file_name("renamed.jsonl")).unwrap();
    let found = locate_session(&ctx, &target).unwrap();
    assert!(!found.complete);
    assert_eq!(found.raw.unwrap().key, target);
}

#[test]
fn archive_alias_folder_and_twin_omit_only_their_sources() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let archive = ctx.roots.archive.as_ref().unwrap();
    write(&archive.join("broken.jsonl.zst"), "bad data");
    write(&archive.join("pi.jsonl"), r#"{"type":"session","id":"pi"}"#);
    write(&archive.join("good.jsonl"), CODEX);
    let root = &ctx.roots.codex_sessions;
    write(&root.join("folder/hidden.jsonl"), CODEX);
    let alias = dir.path().join("alias");
    symlink(root, &alias).unwrap();
    let list = Exclusions::new(
        BTreeSet::new(),
        [alias.join("folder"), archive.join("broken.jsonl")],
    )
    .unwrap();
    let held = ctx.clone().with_exclusions(list.clone());
    let source = source_for(&held, Agent::Codex).unwrap();
    let result = source.inventory(&held, None, None).unwrap();
    assert_eq!(result.matches.entries, list);
    assert!(result.matches.folders);
    assert!(result.discovery.complete_agents.contains(&Agent::Codex));
    assert_eq!(result.discovery.sessions.len(), 1);
    assert_eq!(
        result.discovery.sessions[0].source,
        archive.join("good.jsonl").to_string_lossy()
    );
    let list = Exclusions::new(BTreeSet::new(), [archive.clone(), root.clone()]).unwrap();
    let held = ctx.with_exclusions(list.clone());
    let result = source_for(&held, Agent::Codex)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert_eq!(result.matches.entries, list);
    assert!(result.discovery.sessions.is_empty());
    assert!(result.discovery.complete_agents.contains(&Agent::Codex));
}

#[test]
fn nested_claude_workflow_has_distinct_child_identity() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let root = &ctx.roots.claude_projects;
    write(
        &root.join("parent.jsonl"),
        r#"{"type":"user","sessionId":"parent","message":{"role":"user","content":"main"}}"#,
    );
    write(
        &root.join("parent/subagents/workflows/step.jsonl"),
        r#"{"type":"user","agentId":"child","sessionId":"parent","message":{"role":"user","content":"nested"}}"#,
    );
    let found = discover_agent(&ctx, Agent::Claude).unwrap();
    assert_eq!(found.sessions.len(), 2);
    let child = read_raw(&ctx, &found.sessions[0]).unwrap();
    assert_eq!(child.session.key.id, "child");
    assert_eq!(child.session.parent.as_ref(), Some(&found.sessions[1].key));
    assert!(child.entries[0].automated);
    assert_eq!(child.entries[0].origin, EntryOrigin::Subagent);
}
