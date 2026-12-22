use super::{Access, UsageAdmission, UsageCode, UsageRead, UsageSource, read};
use crate::Agent;
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

const ROLLOUT: &str = "rollout-2026-12-20T23-58-00-11111111-1111-4111-8111-111111111111.jsonl";
const CONTENT: &str = concat!(
    "{\"type\":\"session_meta\",\"payload\":{\"id\":\"native-thread\"}}\n",
    "{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":4}}}}\n",
);

fn file(home: &Path, relative: impl AsRef<Path>, content: &str) -> PathBuf {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, content).unwrap();
    path
}

fn source(agent: Agent, home: &Path, name: &str, admission: UsageAdmission) -> UsageSource {
    UsageSource {
        agent,
        root: home.join(name),
        admission,
    }
}

fn probe(sources: &[UsageSource]) -> (UsageRead, Vec<(Access, PathBuf)>) {
    let mut access = Vec::new();
    let result = read(sources, &mut |action, path| {
        access.push((action, path.to_path_buf()));
    });
    (result, access)
}

#[test]
fn denied_homes_have_no_filesystem_access_even_with_valid_rollouts_and_sidecars() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let relative_rollout = format!("sessions/2026/12/20/{ROLLOUT}");
    for path in [
        format!("rejected/{relative_rollout}"),
        format!("mixed/{relative_rollout}"),
        "mixed/session_index.jsonl".into(),
        "unsupported/sessions.db".into(),
        "unsupported/sessions.db-wal".into(),
        "unsupported/sessions.db-shm".into(),
    ] {
        file(&home, path, CONTENT);
    }
    let live = file(&home, format!("approved/{relative_rollout}"), CONTENT);
    file(&home, "approved/session_index.jsonl", CONTENT);
    file(&home, format!("approved/{relative_rollout}-wal"), CONTENT);
    file(
        &home,
        "approved/sessions/2026/12/20/settings.jsonl",
        CONTENT,
    );
    let sources = [
        source(Agent::Codex, &home, "rejected", UsageAdmission::Excluded),
        source(Agent::Codex, &home, "mixed", UsageAdmission::MixedOrUnknown),
        source(
            Agent::Codex,
            &home,
            "MIXED/sessions",
            UsageAdmission::Exclusive,
        ),
        source(
            Agent::Devin,
            &home,
            "unsupported",
            UsageAdmission::Exclusive,
        ),
        source(Agent::Codex, &home, "approved", UsageAdmission::Exclusive),
    ];
    let (refused, access) = probe(&sources);
    assert_eq!(access, []);
    assert!(refused.facts.is_empty());
    let codes: Vec<_> = refused
        .coverage
        .iter()
        .map(|report| report.diagnostics[0].code)
        .collect();
    assert_eq!(
        codes,
        [
            UsageCode::Excluded,
            UsageCode::MixedOrUnknown,
            UsageCode::ConflictingAdmission,
            UsageCode::ConflictingAdmission,
            UsageCode::ConflictingAdmission,
        ]
    );

    let (result, access) = probe(&sources[3..]);
    assert_eq!(result.facts[0].source, live);
    assert_eq!(result.facts[0].counts.input_tokens, Some(4));
    assert_eq!(result.facts.len(), 1);
    assert_eq!(
        access,
        vec![
            (Access::OpenRoot, home.join("approved")),
            (Access::Discover, home.join("approved/sessions")),
            (Access::Discover, home.join("approved/sessions/2026")),
            (Access::Discover, home.join("approved/sessions/2026/12")),
            (Access::Discover, home.join("approved/sessions/2026/12/20")),
            (Access::OpenContent, live),
        ]
    );
    let codes: Vec<_> = result
        .coverage
        .iter()
        .map(|report| report.diagnostics[0].code)
        .collect();
    assert_eq!(
        codes,
        [UsageCode::UnsupportedHarness, UsageCode::UnsupportedFormat]
    );
}

fn assert_conflict(exclusive: &Path, refused: &Path) {
    for admission in [UsageAdmission::Excluded, UsageAdmission::MixedOrUnknown] {
        let inputs = [
            UsageSource {
                agent: Agent::Codex,
                root: exclusive.to_path_buf(),
                admission: UsageAdmission::Exclusive,
            },
            UsageSource {
                agent: Agent::Codex,
                root: refused.to_path_buf(),
                admission,
            },
        ];
        let (result, events) = probe(&inputs);
        assert_eq!(events, []);
        assert!(result.facts.is_empty());
        assert!(!result.complete);
        assert_eq!(
            result.coverage[0].diagnostics[0].code,
            UsageCode::ConflictingAdmission
        );
    }
}

#[test]
fn a_refusal_covers_parent_and_child_in_both_directions() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    file(
        &home,
        format!("codex/sessions/2026/12/20/{ROLLOUT}"),
        CONTENT,
    );
    let child = home.join("codex");
    assert_conflict(&child, &home);
    assert_conflict(&home, &child);
}

fn assert_admitted_overlap(a: &Path, b: &Path, unrelated: &Path) {
    for (first, second) in [(a, b), (b, a)] {
        let inputs = [first, second, unrelated].map(|root| UsageSource {
            agent: Agent::Codex,
            root: root.to_path_buf(),
            admission: UsageAdmission::Exclusive,
        });
        let (result, access) = probe(&inputs);
        assert_eq!(
            access[..3],
            [
                (Access::OpenRoot, first.to_path_buf()),
                (Access::OpenRoot, second.to_path_buf()),
                (Access::OpenRoot, unrelated.to_path_buf()),
            ]
        );
        assert!(
            access[3..]
                .iter()
                .all(|(_, path)| path.starts_with(unrelated))
        );
        assert_eq!(result.facts.len(), 1);
        assert!(result.facts[0].source.starts_with(unrelated));
        assert!(result.coverage[2].complete);
        let reasons: Vec<_> = result.coverage[..2]
            .iter()
            .map(|report| report.diagnostics[0].code)
            .collect();
        assert_eq!(reasons, [UsageCode::ConflictingAdmission; 2]);
        assert!(!result.complete);
    }
}

#[test]
fn exclusive_ancestor_and_descendant_are_refused_before_discovery() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let suffix = format!("sessions/2026/12/20/{ROLLOUT}");
    for prefix in ["parent", "parent/child", "unrelated"] {
        file(&home, format!("{prefix}/{suffix}"), CONTENT);
    }
    let parent = home.join("parent");
    let child = parent.join("child");
    let unrelated = home.join("unrelated");
    assert_admitted_overlap(&parent, &child, &unrelated);
    let inputs = [&parent, &unrelated].map(|root| UsageSource {
        agent: Agent::Codex,
        root: root.clone(),
        admission: UsageAdmission::Exclusive,
    });
    let (result, _) = probe(&inputs);
    assert!(result.complete);
    assert_eq!(result.facts.len(), 2);
}

#[cfg(target_os = "macos")]
#[test]
fn an_apfs_data_volume_alias_cannot_hide_a_refused_root() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    file(
        &home,
        format!("codex/sessions/2026/12/20/{ROLLOUT}"),
        CONTENT,
    );
    let root = home.join("codex");
    let alias = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
    assert_ne!(root, alias);
    for spelling in [&root, &alias] {
        let fixture = UsageSource {
            agent: Agent::Codex,
            root: spelling.clone(),
            admission: UsageAdmission::Exclusive,
        };
        let (positive, events) = probe(&[fixture]);
        assert!(positive.complete);
        assert_eq!(positive.facts[0].session.id, "native-thread");
        assert_eq!(events.last().unwrap().0, Access::OpenContent);
    }
    assert_conflict(&root, &alias);
    assert_conflict(&alias, &root);
    assert_conflict(&alias, &home);
    assert_conflict(&home, &alias);

    let unrelated_dir = tempfile::tempdir().unwrap();
    let unrelated = unrelated_dir.path().canonicalize().unwrap();
    file(
        &unrelated,
        format!("sessions/2026/12/20/{ROLLOUT}"),
        CONTENT,
    );
    assert_admitted_overlap(&root, &alias, &unrelated);
    assert_admitted_overlap(&home, &alias, &unrelated);
}

#[test]
fn symlink_components_and_hardlinks_are_not_opened_as_content() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let outside = file(&home, format!("outside/{ROLLOUT}"), CONTENT);
    let root = home.join("approved");
    let live = root.join("sessions/2026/12/20");
    fs::create_dir_all(&live).unwrap();
    symlink(&live, root.join("archived_sessions")).unwrap();
    symlink(&outside, live.join(ROLLOUT)).unwrap();
    let hard = root.join("sessions/2026/12/21");
    fs::create_dir(&hard).unwrap();
    fs::hard_link(&outside, hard.join(ROLLOUT)).unwrap();
    let alias = home.join("alias");
    symlink(&root, &alias).unwrap();
    let sources = [
        source(Agent::Codex, &home, "approved", UsageAdmission::Exclusive),
        source(
            Agent::Codex,
            &home,
            "alias/somewhere",
            UsageAdmission::Exclusive,
        ),
    ];
    let (result, access) = probe(&sources);
    assert!(result.facts.is_empty());
    assert!(
        access
            .iter()
            .all(|(event, path)| *event != Access::OpenContent
                && !path.starts_with(home.join("outside")))
    );
    let codes: Vec<_> = result
        .coverage
        .iter()
        .flat_map(|report| &report.diagnostics)
        .map(|d| d.code)
        .collect();
    assert_eq!(codes, [UsageCode::UnsafePath; 4]);
}

#[test]
fn no_follow_holds_if_a_candidate_changes_after_inspection() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let outside = file(&home, "outside", CONTENT);
    let live = file(
        &home,
        format!("approved/sessions/2026/12/20/{ROLLOUT}"),
        "{}",
    );
    let input = source(Agent::Codex, &home, "approved", UsageAdmission::Exclusive);
    let output = read(&[input], &mut |event, path| {
        if event == Access::OpenContent {
            assert_eq!(path, live);
            fs::remove_file(path).unwrap();
            symlink(&outside, path).unwrap();
        }
    });
    assert!(output.facts.is_empty());
    assert_eq!(
        output.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
}

#[test]
fn lexical_escapes_are_rejected_without_open() {
    let source = source(
        Agent::Pi,
        Path::new("/synthetic"),
        "approved/../other",
        UsageAdmission::Exclusive,
    );
    let (result, access) = probe(&[source]);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::InvalidRoot
    );
    assert_eq!(access, []);
}

#[test]
fn an_unknown_pi_version_does_not_yield_usage() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let stored = file(
        &home,
        "pi/project/2026-12-20T23-58-00.000Z_44444444-4444-4444-8444-444444444444.jsonl",
        concat!(
            "{\"type\":\"session\",\"version\":99,\"id\":\"native-pi\"}\n",
            "{\"type\":\"usage\",\"usage\":{\"input\":10}}\n",
        ),
    );
    let input = source(Agent::Pi, &home, "pi", UsageAdmission::Exclusive);
    let (result, _) = probe(&[input]);
    let diagnostic = &result.coverage[0].diagnostics[0];
    assert_eq!(diagnostic.code, UsageCode::UnsupportedFormat);
    assert_eq!(diagnostic.source, Some(stored));
    assert_eq!(diagnostic.record_line, Some(1));
    assert!(result.facts.is_empty());
}

#[test]
fn an_unsupported_codex_format_is_incomplete_and_unopened() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let compressed = file(
        &home,
        format!("codex/sessions/2026/12/20/{ROLLOUT}.zst"),
        CONTENT,
    );
    let input = source(Agent::Codex, &home, "codex", UsageAdmission::Exclusive);
    let (report, access) = probe(&[input]);
    let diagnostic = &report.coverage[0].diagnostics[0];
    assert_eq!(diagnostic.code, UsageCode::UnsupportedFormat);
    assert_eq!(diagnostic.source, Some(compressed));
    assert!(
        access
            .iter()
            .all(|(event, _)| *event != Access::OpenContent)
    );
    assert!(report.facts.is_empty());
    assert!(!report.complete);
}

#[test]
fn antigravity_usage_prefers_full_transcript_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let id1 = "11111111-1111-4111-8111-111111111111";
    let id2 = "22222222-2222-4222-8222-222222222222";
    let outside = file(
        &home,
        "outside.jsonl",
        "{\"step_index\":0,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-20T23:59:00Z\",\"input_tokens\":5,\"output_tokens\":2}\n",
    );
    let _compact = file(
        &home,
        format!("ag/brain/{id1}/.system_generated/logs/transcript.jsonl"),
        "{\"step_index\":0,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-20T23:59:00Z\",\"model\":\"compact\",\"input_tokens\":1}\n",
    );
    let full = file(
        &home,
        format!("ag/brain/{id1}/.system_generated/logs/transcript_full.jsonl"),
        "{\"step_index\":0,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-20T23:59:00Z\",\"model\":\"gemini-test\",\"input_tokens\":10,\"cache_read_tokens\":3,\"output_tokens\":4}\n",
    );
    let sym_dir = home.join(format!("ag/brain/{id2}/.system_generated/logs"));
    fs::create_dir_all(&sym_dir).unwrap();
    let sym_path = sym_dir.join("transcript_full.jsonl");
    symlink(&outside, &sym_path).unwrap();

    let (result, access) = probe(&[source(
        Agent::Antigravity,
        &home,
        "ag",
        UsageAdmission::Exclusive,
    )]);
    assert!(!result.complete);
    assert_eq!(result.facts.len(), 1);
    assert_eq!(result.facts[0].session.id, id1);
    assert_eq!(result.facts[0].source, full);
    assert_eq!(result.facts[0].model.as_deref(), Some("gemini-test"));
    assert_eq!(result.facts[0].counts.input_tokens, Some(10));
    assert_eq!(result.facts[0].counts.cache_read_input_tokens, Some(3));
    assert_eq!(result.facts[0].counts.output_tokens, Some(4));
    assert_eq!(result.coverage[0].diagnostics.len(), 1);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
    assert_eq!(result.coverage[0].diagnostics[0].source, Some(sym_path));
    assert!(access.contains(&(Access::OpenContent, full)));
    assert!(!access.iter().any(|(_, p)| p == &outside));
}
