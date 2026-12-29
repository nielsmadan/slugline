use slugline::{
    Agent, DiscoveryContext, EntryOrigin, Error, Exclusions, SessionKey, TailCursor, TitleOrigin,
    discover_agent, find_session, locate_session, read_from_offset_in, read_raw, resolve_roots,
    sources::{ParseOptions, source_for},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{PermissionsExt, symlink},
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
fn codex_title_index_skips_listed_ids_regardless_of_key_order_or_case() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    write(&ctx.roots.codex_sessions.join("visible.jsonl"), CODEX);
    write(
        &ctx.roots.codex_session_index,
        concat!(
            "{\"thread_name\":\"held-before\",\"id\":\"secret\"}\n",
            "{\"id\":\"SECRET\",\"thread_name\":\"held-after\"}\n",
            "{\"thread_name\":\"kept\",\"id\":\"visible\"}\n",
        ),
    );
    let list = Exclusions::new(BTreeSet::from([key(Agent::Codex, "secret")]), []).unwrap();
    let held = ctx.with_exclusions(list.clone());
    let source = source_for(&held, Agent::Codex).unwrap();
    for _ in 0..2 {
        let found = source.inventory(&held, None, None).unwrap();
        assert_eq!(found.matches.entries, list);
        assert_eq!(found.discovery.sessions.len(), 1);
        assert_eq!(found.discovery.sessions[0].key.id, "visible");
        assert_eq!(
            source
                .parse(
                    &found.discovery.sessions[0],
                    &ParseOptions::default(),
                    None,
                    &mut |_| Ok(()),
                )
                .unwrap()
                .session
                .title
                .as_deref(),
            Some("kept")
        );
    }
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
fn locate_prefers_a_named_archive_to_a_renamed_live_session() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("renamed.jsonl");
    write(&path, CODEX);
    let archived = ctx.roots.archive.as_ref().unwrap().join("visible.jsonl");
    write(&archived, CODEX);
    let target = key(Agent::Codex, "visible");
    for (found, expected) in [
        (find_session(&ctx, &target), path),
        (locate_session(&ctx, &target), archived),
    ] {
        assert_eq!(
            found.unwrap().raw.unwrap().source,
            expected.to_string_lossy()
        );
    }
}

#[test]
fn an_unreadable_named_candidate_makes_both_searches_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let path = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&path, CODEX);
    let blocked = path.with_file_name("copy-visible.jsonl");
    write(&blocked, CODEX);
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    let target = key(Agent::Codex, "visible");
    for found in [find_session(&ctx, &target), locate_session(&ctx, &target)] {
        let found = found.unwrap();
        assert!(!found.complete);
        assert_eq!(found.diagnostics.len(), 1);
        assert_eq!(found.diagnostics[0].source.as_deref(), blocked.to_str());
        assert_eq!(found.raw.unwrap().source, path.to_string_lossy());
    }
}

#[test]
fn a_listed_antigravity_folder_keeps_every_agents_archive() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let archive = ctx.roots.archive.as_ref().unwrap();
    for (name, text) in [
        ("codex", CODEX),
        (
            "claude",
            r#"{"type":"user","sessionId":"claude","message":{"role":"user","content":"hi"}}"#,
        ),
        ("pi", r#"{"type":"session","id":"pi"}"#),
        ("droid", r#"{"type":"session_start","id":"droid"}"#),
        ("cursor", r#"{"role":"user","message":{"content":[]}}"#),
        (
            "antigravity",
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"hi"}"#,
        ),
    ] {
        write(&archive.join(name).with_extension("jsonl"), text);
    }
    let agents = [
        Agent::Antigravity,
        Agent::Claude,
        Agent::Codex,
        Agent::Cursor,
        Agent::Droid,
        Agent::Pi,
    ];
    for folder in ["", "brain", "conversations", "annotations"] {
        let folder = ctx.roots.antigravity_data.join(folder);
        write(&folder.join("placeholder"), "");
        let list = Exclusions::new(BTreeSet::new(), [folder]).unwrap();
        let held = ctx.clone().with_exclusions(list.clone());
        for agent in agents {
            let plain = discover_agent(&ctx, agent).unwrap();
            let found = discover_agent(&held, agent).unwrap();
            assert_eq!(found.sessions.len(), 1);
            let raw = &found.sessions[0];
            assert_eq!(raw.source, plain.sessions[0].source);
            assert!(
                list.matching(&ctx.roots, dir.path(), &raw.key, &raw.dependencies)
                    .is_empty()
            );
            let located = locate_session(&held, &raw.key).unwrap().raw.unwrap();
            assert_eq!(located.source, raw.source);
            read_raw(&held, raw).unwrap();
        }
    }
    let companion = ctx.roots.antigravity_data.join("annotations/claude.pbtxt");
    let list = Exclusions::new(BTreeSet::new(), [companion]).unwrap();
    let raw = discover_agent(&ctx, Agent::Claude)
        .unwrap()
        .sessions
        .remove(0);
    let held = ctx.clone().with_exclusions(list.clone());
    assert!(
        discover_agent(&held, Agent::Claude)
            .unwrap()
            .sessions
            .is_empty()
    );
    assert_eq!(
        list.matching(&ctx.roots, dir.path(), &raw.key, &raw.dependencies),
        list
    );
}

#[test]
fn a_listed_symlink_keeps_its_own_path_through_list_operations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let list_of = |name: &str| {
        let link = root.join(format!("{name}-link"));
        symlink(root.join(format!("{name}-target")), &link).unwrap();
        fs::create_dir(root.join(format!("{name}-target"))).unwrap();
        Exclusions::new(BTreeSet::new(), [link]).unwrap()
    };
    let (first, second) = (list_of("first"), list_of("second"));
    assert!(first.mentioned_in(&format!("could not read {}/first-link/x", root.display())));
    assert_eq!(first.clone().union(second.clone()).without(&first), second);
    let mut stored = serde_json::to_value(&first).unwrap();
    assert_eq!(
        serde_json::from_value::<Exclusions>(stored.clone()).unwrap(),
        first
    );
    stored["paths"] = serde_json::json!([]);
    assert!(serde_json::from_value::<Exclusions>(stored).is_err());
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
fn a_listed_antigravity_conversations_folder_hides_the_live_export() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let store = ctx.roots.antigravity_data.clone();
    let export = store.join("brain/held/.system_generated/logs/transcript.jsonl");
    write(&export, "{}\n");
    let list = Exclusions::new(BTreeSet::new(), [store.join("conversations")]).unwrap();
    let held = ctx.with_exclusions(list);
    assert!(matches!(
        read_from_offset_in(
            &held,
            Agent::Antigravity,
            &export,
            &TailCursor::default(),
            None
        ),
        Err(Error::Excluded(_))
    ));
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
fn a_path_alone_matches_ids_folders_twins_and_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let sessions = ctx.roots.codex_sessions.clone();
    write(&sessions.join("held/one.jsonl"), CODEX);
    let alias = dir.path().join("alias");
    symlink(&sessions, &alias).unwrap();
    let id = BTreeSet::from([key(Agent::Codex, "secret")]);
    let paths = [sessions.join("held"), sessions.join("two.jsonl")];
    let list = Exclusions::new(id, paths).unwrap();
    let matcher = list.matcher(&ctx.roots, dir.path());
    for path in [
        sessions.join("rollout-secret.jsonl"),
        sessions.join("held/one.jsonl"),
        sessions.join("two.jsonl.zst"),
        alias.join("held/one.jsonl"),
    ] {
        assert!(
            !matcher.matching_path(&path).is_empty(),
            "{}",
            path.display()
        );
    }
    assert!(
        matcher
            .matching_path(&sessions.join("visible.jsonl"))
            .is_empty()
    );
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

#[test]
fn unreadable_listed_paths_fail_closed_for_transcript_exclusions() {
    struct Restore(std::path::PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    let target = locked.join("target");
    write(&target.join("inside.jsonl"), CODEX);
    symlink(&target, locked.join("link")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = Restore(locked);

    let direct = Exclusions::new(BTreeSet::new(), [target.join("inside.jsonl")]);
    let via_parent = Exclusions::new(
        BTreeSet::new(),
        [dir.path().join("missing/../locked/link/../../elsewhere")],
    );

    assert!(
        matches!(
            direct,
            Err(Error::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "permission checks need a non-root user: {direct:?}"
    );
    assert!(
        matches!(
            via_parent,
            Err(Error::Io { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "permission checks need a non-root user: {via_parent:?}"
    );
}

#[test]
fn parent_components_past_a_missing_folder_cover_both_lexical_and_physical_targets() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let codex_file = ctx.roots.codex_sessions.join("2026/12/20/visible.jsonl");
    let pi_file = ctx.roots.pi_sessions.join("project/visible.jsonl");
    write(&codex_file, CODEX);
    write(&pi_file, r#"{"type":"session","id":"visible"}"#);
    fs::create_dir_all(&ctx.roots.codex_archived_sessions).unwrap();
    let link = dir.path().join("linked-archive");
    symlink(&ctx.roots.codex_archived_sessions, &link).unwrap();

    let lexical = Exclusions::new(
        BTreeSet::new(),
        [link.join("missing/../../.pi/agent/sessions/project")],
    )
    .unwrap();
    let held = ctx.clone().with_exclusions(lexical.clone());
    let pi_found = source_for(&held, Agent::Pi)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert!(pi_found.discovery.sessions.is_empty());
    assert_eq!(pi_found.matches.entries, lexical);

    let physical = Exclusions::new(
        BTreeSet::new(),
        [link.join("missing/../../sessions/2026/12/20")],
    )
    .unwrap();
    let held = ctx.clone().with_exclusions(physical.clone());
    let codex_found = source_for(&held, Agent::Codex)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert!(codex_found.discovery.sessions.is_empty());
    assert_eq!(codex_found.matches.entries, physical);

    // Cursor holds_chat must also match lexical aliases created by `..` after a missing folder.
    let cursor_lexical = Exclusions::new(
        BTreeSet::new(),
        [link.join("missing/../../.cursor/chats/hash/chat/store.db")],
    )
    .unwrap();
    let matcher = cursor_lexical.matcher(&ctx.roots, dir.path());
    assert_eq!(
        matcher.matching(
            &key(Agent::Cursor, "other"),
            &["chat/subagents/other.jsonl".into()],
        ),
        cursor_lexical
    );
}

#[test]
fn file_identity_hides_hard_links_renamed_folders_symlink_targets_and_restored_lists() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let outside = dir.path().join("elsewhere/held.jsonl");
    write(&outside, CODEX);
    let hard_linked = ctx.roots.codex_sessions.join("hard-linked.jsonl");
    fs::create_dir_all(hard_linked.parent().unwrap()).unwrap();
    fs::hard_link(&outside, &hard_linked).unwrap();

    let folder = ctx.roots.codex_sessions.join("before");
    write(&folder.join("sub/inside.jsonl"), CODEX);

    let list = Exclusions::new(BTreeSet::new(), [outside, folder.clone()]).unwrap();
    let serialized = serde_json::to_string(&list).unwrap();
    let moved = ctx.roots.codex_sessions.join("after");
    fs::rename(&folder, &moved).unwrap();
    let link_to_sub = dir.path().join("alias-to-sub");
    symlink(moved.join("sub"), &link_to_sub).unwrap();

    let restored: Exclusions = serde_json::from_str(&serialized).unwrap();
    assert_eq!(restored, list);
    for active in [&list, &restored] {
        let held = ctx.clone().with_exclusions(active.clone());
        let found = source_for(&held, Agent::Codex)
            .unwrap()
            .inventory(&held, None, None)
            .unwrap();
        assert!(found.discovery.sessions.is_empty());
        assert_eq!(found.matches.entries, *active);

        let via_symlink = read_from_offset_in(
            &held,
            Agent::Codex,
            &link_to_sub.join("inside.jsonl"),
            &TailCursor::default(),
            None,
        );
        assert!(matches!(via_symlink, Err(Error::Excluded(_))));
    }
}

#[test]
fn listed_symlink_under_symlinked_parent_or_parent_dir_stays_excluded_when_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let real_store = home.join("real-store");
    let alias_store = home.join("alias-store");
    let sub = real_store.join("sub");
    fs::create_dir_all(&sub).unwrap();
    symlink(&real_store, &alias_store).unwrap();

    let target = home.join("outside.jsonl");
    write(&target, CODEX);
    let link_a = real_store.join("link-a.jsonl");
    let link_b = real_store.join("link-b.jsonl");
    symlink(&target, &link_a).unwrap();
    symlink(&target, &link_b).unwrap();

    let list = Exclusions::new(
        BTreeSet::new(),
        [
            alias_store.join("link-a.jsonl"),
            sub.join("../link-b.jsonl"),
        ],
    )
    .unwrap();
    fs::remove_file(&link_a).unwrap();
    fs::remove_file(&link_b).unwrap();
    write(&link_a, CODEX);
    write(&link_b, CODEX);

    let ctx = context(&home).with_exclusions(list.clone());
    let matcher = list.matcher(&ctx.roots, &home);
    assert_eq!(matcher.matching_path(&link_a), list);
    assert_eq!(matcher.matching_path(&link_b), list);
    for replaced in [&link_a, &link_b] {
        assert!(matches!(
            read_from_offset_in(&ctx, Agent::Codex, replaced, &TailCursor::default(), None),
            Err(Error::Excluded(_))
        ));
    }
}

#[test]
fn trailing_slash_on_a_listed_file_hides_it_and_captures_its_identity() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let file = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&file, CODEX);
    let canonical = file.canonicalize().unwrap();
    let with_slash = std::path::PathBuf::from(format!("{}/", file.display()));
    let list = Exclusions::new(BTreeSet::new(), [with_slash]).unwrap();
    assert_eq!(list.entries(), [canonical.display().to_string()]);
    assert!(!list.entries()[0].ends_with('/'));

    let hard_linked = ctx.roots.codex_sessions.join("alias-copy.jsonl");
    fs::hard_link(&file, &hard_linked).unwrap();
    let held = ctx.with_exclusions(list.clone());
    let found = source_for(&held, Agent::Codex)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert!(found.discovery.sessions.is_empty());
    assert_eq!(found.matches.entries, list);
}

#[cfg(target_os = "macos")]
#[test]
fn data_volume_prefix_matches_either_spelling_in_transcript_reads() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let file = ctx.roots.codex_sessions.join("visible.jsonl");
    write(&file, CODEX);
    let canonical = file.canonicalize().unwrap();
    let on_data_volume =
        Path::new("/System/Volumes/Data").join(canonical.strip_prefix("/").unwrap());
    if !on_data_volume.exists() {
        return;
    }

    let list_data = Exclusions::new(BTreeSet::new(), [on_data_volume.clone()]).unwrap();
    assert_eq!(list_data.entries(), [canonical.display().to_string()]);
    let held = ctx.clone().with_exclusions(list_data.clone());
    let found = source_for(&held, Agent::Codex)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert!(found.discovery.sessions.is_empty());
    assert_eq!(found.matches.entries, list_data);

    let list_root = Exclusions::new(BTreeSet::new(), [canonical.clone()]).unwrap();
    let matcher = list_root.matcher(&ctx.roots, dir.path());
    assert_eq!(matcher.matching_path(&on_data_volume), list_root);

    // Verify `/System/Volumes/Data` stripping even on missing files where inodes cannot match.
    let missing_canonical = canonical.with_file_name("missing.jsonl");
    let missing_data = on_data_volume.with_file_name("missing.jsonl");
    let list_missing_data = Exclusions::new(BTreeSet::new(), [missing_data.clone()]).unwrap();
    assert_eq!(
        list_missing_data.entries(),
        [missing_canonical.display().to_string()]
    );
    assert_eq!(
        list_missing_data
            .matcher(&ctx.roots, dir.path())
            .matching_path(&missing_canonical),
        list_missing_data
    );
    let list_missing_root = Exclusions::new(BTreeSet::new(), [missing_canonical]).unwrap();
    assert_eq!(
        list_missing_root
            .matcher(&ctx.roots, dir.path())
            .matching_path(&missing_data),
        list_missing_root
    );
}

#[test]
fn session_ids_match_ascii_case_insensitively_across_transcript_readers() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());

    // JSONL file named differently from its uppercase-listed ID
    let renamed = ctx.roots.codex_sessions.join("renamed.jsonl");
    write(&renamed, CODEX);
    let codex_list = Exclusions::new(BTreeSet::from([key(Agent::Codex, "VISIBLE")]), []).unwrap();
    assert!(codex_list.lists(&key(Agent::Codex, "visible")));
    assert!(codex_list.mentioned_in("session visible failed"));
    assert!(!codex_list.lists(&key(Agent::Claude, "visible")));
    let held = ctx.clone().with_exclusions(codex_list.clone());
    let found = source_for(&held, Agent::Codex)
        .unwrap()
        .inventory(&held, None, None)
        .unwrap();
    assert!(found.discovery.sessions.is_empty());
    assert_eq!(found.matches.entries, codex_list);

    // SQLite Devin parent and subagent with uppercase-listed IDs
    fs::create_dir_all(ctx.roots.devin_sessions_db.parent().unwrap()).unwrap();
    let devin = rusqlite::Connection::open(&ctx.roots.devin_sessions_db).unwrap();
    devin
        .execute_batch(include_str!("fixtures/sqlite/devin-schema.sql"))
        .unwrap();
    devin
        .execute(
            "INSERT INTO sessions(id, title, working_directory, main_chain_id, created_at, last_activity_at) VALUES ('parent', 'Parent', '/w', 2, 1, 1), ('other', 'Other', '/w', 2, 1, 1)",
            [],
        )
        .unwrap();
    for session_id in ["parent", "other"] {
        devin
            .execute(
                "INSERT INTO message_nodes(session_id, node_id, parent_node_id, chat_message, created_at) VALUES (?1, 2, 1, '{\"role\":\"user\",\"content\":\"hi\"}', 1)",
                [session_id],
            )
            .unwrap();
    }
    devin
        .execute(
            "INSERT INTO message_nodes(session_id, node_id, parent_node_id, chat_message, created_at) VALUES ('other', 3, 2, '{\"role\":\"user\",\"content\":\"sub\"}', 2)",
            [],
        )
        .unwrap();
    devin
        .execute(
            "INSERT INTO subagent_heads(session_id, agent_id, chain_node_id, updated_at) VALUES ('parent', 'child', 2, 1), ('other', 'sub', 3, 2)",
            [],
        )
        .unwrap();
    let devin_list = Exclusions::new(
        BTreeSet::from([key(Agent::Devin, "PARENT"), key(Agent::Devin, "OTHER/SUB")]),
        [],
    )
    .unwrap();
    assert!(devin_list.lists(&key(Agent::Devin, "parent/child")));
    assert!(devin_list.lists(&key(Agent::Devin, "other/sub")));
    let held_devin = ctx.clone().with_exclusions(devin_list.clone());
    let devin_found = source_for(&held_devin, Agent::Devin)
        .unwrap()
        .inventory(&held_devin, None, None)
        .unwrap();
    assert_eq!(devin_found.discovery.sessions.len(), 1);
    assert_eq!(devin_found.discovery.sessions[0].key.id, "other");
    assert_eq!(devin_found.matches.entries, devin_list);

    // SQLite OpenCode session with uppercase-listed ID
    fs::create_dir_all(ctx.roots.opencode_db.parent().unwrap()).unwrap();
    let opencode = rusqlite::Connection::open(&ctx.roots.opencode_db).unwrap();
    opencode
        .execute_batch(include_str!("fixtures/sqlite/opencode-schema.sql"))
        .unwrap();
    opencode
        .execute(
            "INSERT INTO session_v2(id, title, directory, path, time_created, time_updated) VALUES ('hidden-oc', 'Hidden', '/w', '', 1, 1), ('shown-oc', 'Shown', '/w', '', 1, 1)",
            [],
        )
        .unwrap();
    let oc_list = Exclusions::new(BTreeSet::from([key(Agent::Opencode, "HIDDEN-OC")]), []).unwrap();
    let held_oc = ctx.with_exclusions(oc_list.clone());
    let oc_found = source_for(&held_oc, Agent::Opencode)
        .unwrap()
        .inventory(&held_oc, None, None)
        .unwrap();
    assert_eq!(oc_found.discovery.sessions.len(), 1);
    assert_eq!(oc_found.discovery.sessions[0].key.id, "shown-oc");
    assert_eq!(oc_found.matches.entries, oc_list);
}
