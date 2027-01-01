use super::{
    Access, UsageAdmission, UsageCode, UsageRead, UsageSource, read, read_excluding,
    read_usage_excluding, read_usage_with_exclusions,
};
use crate::{Agent, Error, Exclusions};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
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
    let result = read(sources, &Exclusions::default(), &mut |action, path| {
        access.push((action, path.to_path_buf()));
    })
    .read;
    (result, access)
}

fn read_live_rollout(tail: &str, change: impl FnOnce(&Path)) -> UsageRead {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let rollout = file(
        &home,
        format!("codex/sessions/2026/12/20/{ROLLOUT}"),
        &format!("{CONTENT}{tail}"),
    );
    let sources = [source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )];
    let mut change = Some(change);
    read(&sources, &Exclusions::default(), &mut |event, path| {
        if event == Access::FileOpened && path == rollout {
            change.take().unwrap()(path);
        }
    })
    .read
}

fn append(path: &Path, text: &str) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

fn assert_retained_usage(result: &UsageRead) {
    assert!(result.complete, "{:?}", result.coverage[0].diagnostics);
    assert_eq!(result.facts.len(), 1);
    assert_eq!(result.facts[0].counts.input_tokens, Some(4));
}

fn assert_source_changed(result: &UsageRead) {
    assert!(result.facts.is_empty());
    assert!(!result.complete);
    assert_eq!(
        result.coverage[0]
            .diagnostics
            .iter()
            .map(|note| note.code)
            .collect::<Vec<_>>(),
        [UsageCode::SourceChanged]
    );
}

#[test]
fn codex_usage_counts_only_valid_worker_layouts() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let valid = [
        "2026/12/20",
        "worker-0123456789abcdef0123456789abcdef/2026/12/20",
        "worker-fedcba9876543210fedcba9876543210/2026/12/20",
    ];
    let invalid = [
        "worker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaB/2026/12/20",
        "worker-0123456789abcdef0123456789abcde/2026/12/20",
        "worker-0123456789abcdef0123456789abcdef/worker-fedcba9876543210fedcba9876543210/2026/12/20",
    ];
    for directory in valid.iter().chain(&invalid) {
        file(
            &home,
            format!("codex/sessions/{directory}/{ROLLOUT}"),
            CONTENT,
        );
    }
    file(
        &home,
        format!("codex/archived_sessions/{}/{ROLLOUT}", valid[1]),
        CONTENT,
    );
    let (result, access) = probe(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(result.complete, "{:?}", result.coverage[0].diagnostics);
    assert_eq!(result.facts.len(), 3);
    let expected: BTreeSet<_> = valid
        .iter()
        .map(|directory| home.join(format!("codex/sessions/{directory}/{ROLLOUT}")))
        .collect();
    assert_eq!(
        opened(&access),
        expected.iter().map(PathBuf::as_path).collect()
    );
}

#[test]
fn codex_worker_usage_survives_archiving() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let worker = "worker-0123456789abcdef0123456789abcdef";
    let live = file(
        &home,
        format!("codex/sessions/{worker}/2026/12/20/{ROLLOUT}"),
        CONTENT,
    );
    let archive_dir = home.join(format!("codex/archived_sessions/{worker}"));
    fs::create_dir_all(&archive_dir).unwrap();
    let sources = [source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )];
    let (before, _) = probe(&sources);
    assert_retained_usage(&before);
    let archived = archive_dir.join(ROLLOUT);
    fs::rename(live, &archived).unwrap();
    let flat = file(
        &home,
        "codex/archived_sessions/rollout-2026-12-20T23-58-00-22222222-2222-4222-8222-222222222222.jsonl",
        &CONTENT.replace("native-thread", "flat-thread"),
    );
    for directory in [
        "worker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaB",
        "worker-0123456789abcdef0123456789abcde",
        "worker-0123456789abcdef0123456789abcdef/2026/12/20",
        "worker-0123456789abcdef0123456789abcdef/worker-fedcba9876543210fedcba9876543210",
    ] {
        file(
            &home,
            format!("codex/archived_sessions/{directory}/{ROLLOUT}"),
            CONTENT,
        );
    }
    let (after, access) = probe(&sources);
    assert!(after.complete, "{:?}", after.coverage[0].diagnostics);
    assert_eq!(after.facts.len(), 2);
    assert_eq!(
        opened(&access),
        [archived.as_path(), flat.as_path()].into_iter().collect()
    );
    let moved = after
        .facts
        .iter()
        .find(|fact| fact.source == archived)
        .unwrap();
    let mut before_fact = serde_json::to_value(&before.facts[0]).unwrap();
    let mut after_fact = serde_json::to_value(moved).unwrap();
    before_fact.as_object_mut().unwrap().remove("source");
    after_fact.as_object_mut().unwrap().remove("source");
    assert_eq!(before_fact, after_fact);
    assert_eq!(
        after
            .facts
            .iter()
            .map(|fact| fact.counts.input_tokens.unwrap())
            .sum::<u64>(),
        8
    );
}

#[test]
fn codex_archive_worker_directory_symlink_is_unsafe() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let archive = home.join("codex/archived_sessions");
    fs::create_dir_all(&archive).unwrap();
    fs::create_dir_all(home.join("codex/sessions")).unwrap();
    let outside = home.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(
        outside,
        archive.join("worker-0123456789abcdef0123456789abcdef"),
    )
    .unwrap();
    let (result, _) = probe(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(!result.complete);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
}

#[test]
fn codex_worker_directory_symlink_is_unsafe() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let sessions = home.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let outside = home.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(
        outside,
        sessions.join("worker-0123456789abcdef0123456789abcdef"),
    )
    .unwrap();
    let (result, _) = probe(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(!result.complete);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
}

#[test]
fn usage_keeps_only_the_opening_prefix_when_a_rollout_grows() {
    let (_, event) = CONTENT.split_once('\n').unwrap();
    let (partial, rest) = event.split_at(event.len() - 3);
    let result = read_live_rollout(partial, |path| {
        append(path, rest);
        append(path, event);
    });
    assert_retained_usage(&result);
}

#[test]
fn usage_ignores_an_unfinished_final_line() {
    let result = read_live_rollout("{\"type\":\"event_msg\"", |_| {});
    assert_retained_usage(&result);
}

#[test]
fn usage_discards_a_rollout_shortened_after_opening() {
    let result = read_live_rollout("{}\n", |path| {
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(CONTENT.len() as u64)
            .unwrap();
    });
    assert_source_changed(&result);
}

#[test]
fn usage_discards_a_rollout_replaced_after_opening() {
    let result = read_live_rollout("", |path| {
        let replacement = path.with_extension("replacement");
        fs::write(&replacement, format!("{CONTENT}{{}}\n")).unwrap();
        fs::rename(replacement, path).unwrap();
    });
    assert_source_changed(&result);
}

#[test]
fn usage_discards_a_rollout_rewritten_in_place_while_growing() {
    let result = read_live_rollout("", |path| {
        let changed = CONTENT.replace("\"input_tokens\":4", "\"input_tokens\":9");
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .write_all(format!("{changed}{{}}\n").as_bytes())
            .unwrap();
    });
    assert_source_changed(&result);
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
            (Access::OpenDirectory, home.join("approved/sessions")),
            (Access::Discover, home.join("approved/sessions")),
            (Access::OpenDirectory, home.join("approved/sessions/2026")),
            (Access::Discover, home.join("approved/sessions/2026")),
            (
                Access::OpenDirectory,
                home.join("approved/sessions/2026/12")
            ),
            (Access::Discover, home.join("approved/sessions/2026/12")),
            (
                Access::OpenDirectory,
                home.join("approved/sessions/2026/12/20")
            ),
            (Access::Discover, home.join("approved/sessions/2026/12/20")),
            (Access::OpenContent, live.clone()),
            (Access::FileOpened, live),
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
        assert_eq!(events.last().unwrap().0, Access::FileOpened);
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
    let output = read(&[input], &Exclusions::default(), &mut |event, path| {
        if event == Access::OpenContent {
            assert_eq!(path, live);
            fs::remove_file(path).unwrap();
            symlink(&outside, path).unwrap();
        }
    })
    .read;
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

#[test]
fn antigravity_planner_response_skips_non_model_records_and_keeps_missing_usage() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let id = "11111111-1111-4111-8111-111111111111";
    let path = format!("ag/brain/{id}/.system_generated/logs/transcript.jsonl");

    file(
        &home,
        &path,
        concat!(
            "{\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"SYNTHETIC\"}\n",
            "{\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"step_index\":null,\"created_at\":null,\"model\":null,\"content\":\"SYNTHETIC\"}\n",
        ),
    );
    let skipped = super::read_usage(&[source(
        Agent::Antigravity,
        &home,
        "ag",
        UsageAdmission::Exclusive,
    )]);
    assert!(skipped.complete);
    assert!(skipped.facts.is_empty());
    assert!(skipped.coverage[0].diagnostics.is_empty());

    let transcript = file(
        &home,
        &path,
        concat!(
            "{\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"SYNTHETIC\"}\n",
            "{\"step_index\":0,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"SYNTHETIC\"}\n",
            "{\"created_at\":\"2026-12-21T00:00:00Z\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"SYNTHETIC\"}\n",
            "{\"model\":\"gemini-test\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"SYNTHETIC\"}\n",
        ),
    );
    let result = super::read_usage(&[source(
        Agent::Antigravity,
        &home,
        "ag",
        UsageAdmission::Exclusive,
    )]);
    assert!(!result.complete);
    assert!(result.facts.is_empty());
    let diagnostics = &result.coverage[0].diagnostics;
    assert_eq!(diagnostics.len(), 3);
    assert_eq!(diagnostics[0].code, UsageCode::MissingUsage);
    assert_eq!(diagnostics[0].source.as_ref(), Some(&transcript));
    assert_eq!(diagnostics[0].record_line, Some(2));
    assert_eq!(diagnostics[0].record_timestamp_ms, None);
    assert_eq!(diagnostics[1].code, UsageCode::MissingUsage);
    assert_eq!(diagnostics[1].source.as_ref(), Some(&transcript));
    assert_eq!(diagnostics[1].record_line, Some(3));
    assert_eq!(diagnostics[1].record_timestamp_ms, Some(1_797_811_200_000));
    assert_eq!(diagnostics[2].code, UsageCode::MissingUsage);
    assert_eq!(diagnostics[2].source.as_ref(), Some(&transcript));
    assert_eq!(diagnostics[2].record_line, Some(4));
    assert_eq!(diagnostics[2].record_timestamp_ms, None);
}

struct ExclusionSetup {
    _temp: tempfile::TempDir,
    home: PathBuf,
    sources: Vec<UsageSource>,
    list: PathBuf,
}

impl ExclusionSetup {
    fn new(files: &[&str]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        for relative in files {
            file(&home, relative, CONTENT);
        }
        let sources = vec![source(
            Agent::Codex,
            &home,
            "codex",
            UsageAdmission::Exclusive,
        )];
        let list = home.join("exclude.json");
        Self {
            _temp: temp,
            home,
            sources,
            list,
        }
    }

    fn write_list(&self, sessions: &[&str], paths: &[&Path]) {
        let list = serde_json::json!({"version": 1, "sessions": sessions, "paths": paths});
        fs::write(&self.list, list.to_string()).unwrap();
    }

    fn probe(&self, during: &mut dyn FnMut(Access, &Path)) -> (UsageRead, Vec<(Access, PathBuf)>) {
        let mut access = Vec::new();
        let result = read_excluding(&self.sources, &self.list, &mut |action, path| {
            during(action, path);
            access.push((action, path.to_path_buf()));
        })
        .unwrap()
        .read;
        (result, access)
    }
}

fn skipped(result: &UsageRead) -> Vec<&Path> {
    result
        .coverage
        .iter()
        .flat_map(|report| &report.diagnostics)
        .filter(|d| d.code == UsageCode::Excluded)
        .map(|d| d.source.as_deref().unwrap())
        .collect()
}

fn opened(access: &[(Access, PathBuf)]) -> BTreeSet<&Path> {
    access
        .iter()
        .filter(|(event, _)| *event == Access::OpenContent)
        .map(|(_, path)| path.as_path())
        .collect()
}

fn exclusion_fixture() -> Option<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/usage/exclusions.json");
    match fs::read(&path) {
        Ok(data) => Some(serde_json::from_slice(&data).unwrap()),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os("SLUGLINE_REQUIRE_FIXTURES").is_none() =>
        {
            None
        }
        Err(err) => panic!("{}: {err}", path.display()),
    }
}

fn entries(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
}

#[test]
fn nothing_excluded_by_a_shared_case_is_ever_opened() {
    let Some(fixture) = exclusion_fixture() else {
        return;
    };
    let mut setup = ExclusionSetup::new(&[]);
    for (relative, rows) in fixture["files"].as_object().unwrap() {
        let lines: String = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row.to_string() + "\n")
            .collect();
        file(&setup.home, relative, &lines);
    }
    for (link, target) in fixture["links"].as_object().unwrap() {
        symlink(target.as_str().unwrap(), setup.home.join(link)).unwrap();
    }
    let sources: Vec<UsageSource> = serde_json::from_value(fixture["sources"].clone()).unwrap();
    setup.sources = sources
        .into_iter()
        .map(|input| UsageSource {
            root: setup.home.join(&input.root),
            ..input
        })
        .collect();
    let readable: Vec<_> = entries(&fixture["readable"])
        .map(|relative| setup.home.join(relative))
        .collect();
    for case in fixture["valid"].as_array().unwrap() {
        let text = case["list"].to_string();
        fs::write(
            &setup.list,
            text.replace("{home}", setup.home.to_str().unwrap()),
        )
        .unwrap();
        let unread = case.get("unread").into_iter().flat_map(entries);
        let excluded: Vec<_> = entries(&case["excluded"])
            .chain(unread)
            .map(|relative| setup.home.join(relative))
            .collect();
        let (report, access) = {
            let mut access = Vec::new();
            let report = read_excluding(&setup.sources, &setup.list, &mut |action, path| {
                access.push((action, path.to_path_buf()));
            })
            .unwrap();
            (report, access)
        };
        let expected_unmatched: BTreeSet<String> = case
            .get("unmatched")
            .into_iter()
            .flat_map(entries)
            .map(|entry| entry.replace("{home}", setup.home.to_str().unwrap()))
            .collect();
        let actual_unmatched: BTreeSet<String> = report
            .unmatched
            .as_ref()
            .unwrap()
            .entries()
            .into_iter()
            .collect();
        assert_eq!(actual_unmatched, expected_unmatched, "{}", case["name"]);
        assert_eq!(
            report.matches.left_out,
            !case["excluded"].as_array().unwrap().is_empty(),
            "{}",
            case["name"]
        );
        for (event, path) in &access {
            assert!(
                !excluded.iter().any(|e| path.starts_with(e)),
                "{}: {event:?} {}",
                case["name"],
                path.display()
            );
        }
        let expected: BTreeSet<_> = readable
            .iter()
            .filter(|file| !excluded.iter().any(|e| file.starts_with(e)))
            .map(PathBuf::as_path)
            .collect();
        assert_eq!(opened(&access), expected, "{}", case["name"]);
    }
}

#[test]
fn a_bad_list_fails_before_any_store_access() {
    let setup = ExclusionSetup::new(&[&format!("codex/sessions/2026/12/20/{ROLLOUT}")]);
    let attempt = || {
        let mut access = Vec::new();
        let result = read_excluding(&setup.sources, &setup.list, &mut |action, path| {
            access.push((action, path.to_path_buf()));
        });
        assert_eq!(access, []);
        result.unwrap_err()
    };
    assert!(matches!(attempt(), Error::Io { path, .. } if path == setup.list));
    let mut refused = ExclusionSetup::new(&[]);
    refused.sources[0].admission = UsageAdmission::Excluded;
    let unread = |setup: &ExclusionSetup| {
        read_excluding(&setup.sources, &setup.list, &mut |_, _| {}).unwrap_err()
    };
    assert!(matches!(unread(&refused), Error::Io { .. }));
    fs::write(&refused.list, "{}").unwrap();
    assert!(matches!(unread(&refused), Error::InvalidArgument(_)));
    let Some(fixture) = exclusion_fixture() else {
        return;
    };
    for case in fixture["invalid"].as_array().unwrap() {
        fs::write(&setup.list, case["text"].as_str().unwrap()).unwrap();
        assert!(
            matches!(attempt(), Error::InvalidArgument(_)),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn an_invalid_list_is_not_quoted_back() {
    let setup = ExclusionSetup::new(&[]);
    for text in [
        r#"{"version":1,"sessions":[],"paths":[],"PRIVATE_KEY":1}"#,
        r#"{"version":"PRIVATE_VALUE","sessions":[],"paths":[]}"#,
        r#"{"version":1,"sessions":["PRIVATE_AGENT:x"],"paths":[]}"#,
        r#"{"version":1,"sessions":[],"paths":["PRIVATE/relative"]}"#,
    ] {
        fs::write(&setup.list, text).unwrap();
        let error = read_excluding(&setup.sources, &setup.list, &mut |_, _| {}).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("PRIVATE"), "{error}");
    }
    for (text, cause) in [
        (r#"{"version":1,"#, "not valid JSON"),
        (
            r#"{"version":1,"sessions":[],"paths":[],"x":1}"#,
            "expected only version, sessions and paths",
        ),
    ] {
        fs::write(&setup.list, text).unwrap();
        let error = read_excluding(&setup.sources, &setup.list, &mut |_, _| {}).unwrap_err();
        assert!(error.to_string().contains(cause), "{error}");
    }
}

#[test]
fn a_listed_path_that_cannot_be_checked_fails_unless_nothing_would_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let mut setup = ExclusionSetup::new(&["locked/inside.jsonl"]);
    let locked = setup.home.join("locked");
    setup.write_list(&[], &[&locked.join("inside.jsonl")]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let mut access = Vec::new();
    let exclusive = read_excluding(&setup.sources, &setup.list, &mut |action, path| {
        access.push((action, path.to_path_buf()));
    });
    setup.sources.push(source(
        Agent::Codex,
        &setup.home,
        "refused",
        UsageAdmission::Excluded,
    ));
    let refused = read_excluding(&setup.sources, &setup.list, &mut |_, _| {});
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(exclusive, Err(Error::Io { .. })),
        "permission checks need a non-root user"
    );
    assert_eq!(access, []);
    assert!(!refused.as_ref().unwrap().read.complete);
    assert!(refused.unwrap().unmatched.is_none());
}

#[test]
fn a_listed_file_replaced_during_the_read_stays_excluded() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let setup = ExclusionSetup::new(&[&relative]);
    symlink(&setup.home, setup.home.join("alias")).unwrap();
    let live = setup.home.join(&relative);
    for listed in [live.clone(), setup.home.join("alias").join(&relative)] {
        setup.write_list(&[], &[&listed]);
        let (result, access) = setup.probe(&mut |event, _| {
            if event == Access::OpenRoot {
                let replacement = setup.home.join("replacement");
                fs::write(&replacement, CONTENT).unwrap();
                fs::rename(replacement, &live).unwrap();
            }
        });
        assert_eq!(skipped(&result), [&live]);
        assert_eq!(opened(&access), BTreeSet::new());
    }
}

#[test]
fn a_listed_folder_renamed_during_the_read_stays_excluded() {
    let setup = ExclusionSetup::new(&[&format!("codex/sessions/2026/12/20/{ROLLOUT}")]);
    let month = setup.home.join("codex/sessions/2026/12");
    setup.write_list(&[], &[&month.join("20")]);
    let (result, access) = setup.probe(&mut |event, path| {
        if event == Access::Discover && path == month {
            fs::rename(month.join("20"), month.join("21")).unwrap();
        }
    });
    assert_eq!(opened(&access), BTreeSet::new());
    assert_eq!(skipped(&result), [month.join("21")]);
    assert!(result.facts.is_empty());
}

#[test]
fn a_listed_folder_swapped_in_as_the_root_is_not_read() {
    let setup = ExclusionSetup::new(&[
        &format!("codex/sessions/2026/12/20/{ROLLOUT}"),
        &format!("held/sessions/2026/12/20/{ROLLOUT}"),
    ]);
    let root = setup.home.join("codex");
    let held = setup.home.join("held");
    setup.write_list(&[], &[&held]);
    let (result, access) = setup.probe(&mut |event, _| {
        if event == Access::OpenRoot {
            fs::rename(&root, setup.home.join("before")).unwrap();
            fs::rename(&held, &root).unwrap();
        }
    });
    assert_eq!(access, [(Access::OpenRoot, root.clone())]);
    assert_eq!(skipped(&result), [&root]);
}

#[test]
fn a_listed_folder_swapped_in_above_the_root_is_not_read() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let mut setup =
        ExclusionSetup::new(&[&format!("parent/{relative}"), &format!("held/{relative}")]);
    let parent = setup.home.join("parent");
    let held = setup.home.join("held");
    let root = parent.join("codex");
    setup.sources[0].root = root.clone();
    setup.write_list(&[], &[&held]);
    let (result, access) = setup.probe(&mut |event, _| {
        if event == Access::OpenRoot {
            fs::rename(&parent, setup.home.join("before")).unwrap();
            fs::rename(&held, &parent).unwrap();
        }
    });
    assert_eq!(access, [(Access::OpenRoot, root.clone())]);
    assert_eq!(skipped(&result), [&root]);
}

#[test]
fn a_listed_path_that_cannot_be_followed_before_parent_components_fails() {
    use std::os::unix::fs::PermissionsExt;
    let setup = ExclusionSetup::new(&["locked/target/inside.jsonl"]);
    let locked = setup.home.join("locked");
    symlink(locked.join("target"), locked.join("link")).unwrap();
    let listed = setup.home.join("missing/../locked/link/../../elsewhere");
    setup.write_list(&[], &[&listed]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let result = read_excluding(&setup.sources, &setup.list, &mut |_, _| {});
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(result, Err(Error::Io { .. })),
        "permission checks need a non-root user"
    );
}

#[test]
fn a_listed_file_renamed_into_place_before_the_open_is_not_read() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let setup = ExclusionSetup::new(&[&relative, "held.jsonl"]);
    let live = setup.home.join(&relative);
    let held = setup.home.join("held.jsonl");
    setup.write_list(&[], &[&held]);
    let (result, _) = setup.probe(&mut |event, _| {
        if event == Access::OpenContent {
            fs::rename(&held, &live).unwrap();
        }
    });
    assert!(result.facts.is_empty());
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
}

#[test]
fn a_listed_folder_renamed_into_place_before_the_open_is_not_read() {
    let setup = ExclusionSetup::new(&[
        &format!("codex/sessions/2026/12/20/{ROLLOUT}"),
        &format!("held/{ROLLOUT}"),
    ]);
    let day = setup.home.join("codex/sessions/2026/12/20");
    let held = setup.home.join("held");
    setup.write_list(&[], &[&held]);
    let (result, access) = setup.probe(&mut |event, path| {
        if event == Access::OpenDirectory && path == day {
            fs::rename(&day, setup.home.join("before")).unwrap();
            fs::rename(&held, &day).unwrap();
        }
    });
    assert_eq!(opened(&access), BTreeSet::new());
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
}

#[test]
fn a_hard_link_to_a_listed_file_is_excluded() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let setup = ExclusionSetup::new(&["elsewhere/held.jsonl"]);
    let live = setup.home.join(&relative);
    fs::create_dir_all(live.parent().unwrap()).unwrap();
    fs::hard_link(setup.home.join("elsewhere/held.jsonl"), &live).unwrap();
    setup.write_list(&[], &[&setup.home.join("elsewhere/held.jsonl")]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(skipped(&result), [&live]);
    assert_eq!(opened(&access), BTreeSet::new());
}

#[test]
fn an_excluded_unsupported_file_is_reported_as_excluded() {
    let compressed = format!("codex/sessions/2026/12/20/{ROLLOUT}.zst");
    let setup = ExclusionSetup::new(&[&compressed]);
    setup.write_list(&["codex:11111111-1111-4111-8111-111111111111"], &[]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(skipped(&result), [setup.home.join(&compressed)]);
    assert_eq!(result.coverage[0].diagnostics.len(), 1);
    assert_eq!(opened(&access), BTreeSet::new());

    let mut setup = ExclusionSetup::new(&[
        "ag/brain/11111111-1111-4111-8111-111111111111/.system_generated/logs/other.jsonl",
    ]);
    let unknown = setup
        .home
        .join("ag/brain/11111111-1111-4111-8111-111111111111/.system_generated/logs/other.jsonl");
    setup.sources = vec![source(
        Agent::Antigravity,
        &setup.home,
        "ag",
        UsageAdmission::Exclusive,
    )];
    setup.write_list(&[], &[&unknown]);
    let (result, _) = setup.probe(&mut |_, _| {});
    assert_eq!(skipped(&result), [&unknown]);
    assert_eq!(result.coverage[0].diagnostics.len(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn other_spellings_of_a_listed_folder_are_excluded() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let setup = ExclusionSetup::new(&[&relative]);
    let store = setup.home.join("codex/sessions");
    let data_volume = Path::new("/System/Volumes/Data").join(store.strip_prefix("/").unwrap());
    let other_case = setup.home.join("CODEX/Sessions");
    for listed in [data_volume, other_case] {
        // A case-sensitive volume has no second spelling to test.
        if !listed.exists() {
            continue;
        }
        setup.write_list(&[], &[&listed]);
        let (result, access) = setup.probe(&mut |_, _| {});
        assert_eq!(skipped(&result), [&store], "{}", listed.display());
        assert_eq!(opened(&access), BTreeSet::new());
    }
}

#[cfg(target_os = "macos")]
fn on_data_volume(path: &Path) -> PathBuf {
    Path::new("/System/Volumes/Data").join(path.strip_prefix("/").unwrap())
}

#[cfg(target_os = "macos")]
#[test]
fn a_replaced_file_stays_excluded_in_any_spelling() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    for (root, listed_on_data_volume) in [("codex", true), ("CODEX", false)] {
        let mut setup = ExclusionSetup::new(&[&relative]);
        // A case-sensitive volume has no second spelling to test.
        if !setup.home.join(root).exists() {
            continue;
        }
        setup.sources[0].root = setup.home.join(root);
        let live = setup.home.join(&relative);
        let listed = if listed_on_data_volume {
            on_data_volume(&live)
        } else {
            live.clone()
        };
        setup.write_list(&[], &[&listed]);
        let (result, access) = setup.probe(&mut |event, _| {
            if event == Access::OpenRoot {
                let replacement = setup.home.join("replacement");
                fs::write(&replacement, CONTENT).unwrap();
                fs::rename(replacement, &live).unwrap();
            }
        });
        assert_eq!(skipped(&result).len(), 1, "{root}");
        assert_eq!(opened(&access), BTreeSet::new(), "{root}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_root_and_a_listed_folder_on_either_side_of_the_data_volume_match() {
    let setup = ExclusionSetup::new(&[&format!("codex/sessions/2026/12/20/{ROLLOUT}")]);
    let root = setup.home.join("codex");
    for (spelled, listed) in [
        (root.clone(), PathBuf::from("/System/Volumes/Data")),
        (root.clone(), on_data_volume(&root)),
        (on_data_volume(&root), root.clone()),
    ] {
        setup.write_list(&[], &[&listed]);
        let mut sources = setup.sources.clone();
        sources[0].root = spelled.clone();
        let mut access = Vec::new();
        let result = read_excluding(&sources, &setup.list, &mut |action, path| {
            access.push((action, path.to_path_buf()));
        })
        .unwrap()
        .read;
        assert_eq!(access, [], "{}", listed.display());
        assert_eq!(skipped(&result), [&spelled], "{}", listed.display());
    }
}

#[test]
fn diagnostic_record_timestamps_match_scope() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();

    let claude_timed = root.join("claude/proj/11111111-1111-4111-8111-111111111111.jsonl");
    fs::create_dir_all(claude_timed.parent().unwrap()).unwrap();
    fs::write(
        &claude_timed,
        concat!(
            "{\"type\":\"assistant\",\"sessionId\":\"s1\",\"timestamp\":\"2026-12-21T00:00:00Z\",\"message\":{\"id\":\"m1\"}}\n",
            "{\"type\":\"assistant\",\"sessionId\":\"s1\",\"message\":{\"id\":\"m2\"}}\n",
        ),
    )
    .unwrap();

    let claude_discarded =
        root.join("claude-discard/proj/22222222-2222-4222-8222-222222222222.jsonl");
    fs::create_dir_all(claude_discarded.parent().unwrap()).unwrap();
    fs::write(
        &claude_discarded,
        concat!(
            "{\"type\":\"assistant\",\"sessionId\":\"s1\",\"timestamp\":\"2026-12-21T00:00:00Z\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n",
            "{\"type\":\"assistant\",\"sessionId\":\"s2\",\"timestamp\":\"2026-12-21T00:01:00Z\",\"message\":{\"usage\":{\"input_tokens\":6}}}\n",
        ),
    )
    .unwrap();

    let pi_discarded = root.join(
        "pi-discard/proj/2026-12-21T00-00-00.000Z_33333333-3333-4333-8333-333333333333.jsonl",
    );
    fs::create_dir_all(pi_discarded.parent().unwrap()).unwrap();
    fs::write(
        &pi_discarded,
        "{\"type\":\"session\",\"version\":99,\"id\":\"p1\",\"timestamp\":\"2026-12-21T00:00:00Z\"}\n",
    )
    .unwrap();

    let result = super::read_usage(&[
        source(Agent::Claude, &root, "claude", UsageAdmission::Exclusive),
        source(
            Agent::Claude,
            &root,
            "claude-discard",
            UsageAdmission::Exclusive,
        ),
        source(Agent::Pi, &root, "pi-discard", UsageAdmission::Exclusive),
    ]);
    assert!(result.facts.is_empty());

    let timed_diags = &result.coverage[0].diagnostics;
    assert_eq!(timed_diags.len(), 2);
    assert_eq!(timed_diags[0].code, UsageCode::MissingUsage);
    assert_eq!(timed_diags[0].record_line, Some(1));
    assert_eq!(timed_diags[0].record_timestamp_ms, Some(1_797_811_200_000));
    assert_eq!(timed_diags[1].code, UsageCode::MissingUsage);
    assert_eq!(timed_diags[1].record_line, Some(2));
    assert_eq!(timed_diags[1].record_timestamp_ms, None);

    let claude_discard_diags = &result.coverage[1].diagnostics;
    assert_eq!(claude_discard_diags.len(), 1);
    assert_eq!(claude_discard_diags[0].code, UsageCode::UnsupportedFormat);
    assert_eq!(claude_discard_diags[0].record_line, Some(2));
    assert_eq!(claude_discard_diags[0].record_timestamp_ms, None);

    let pi_discard_diags = &result.coverage[2].diagnostics;
    assert_eq!(pi_discard_diags.len(), 1);
    assert_eq!(pi_discard_diags[0].code, UsageCode::UnsupportedFormat);
    assert_eq!(pi_discard_diags[0].record_line, Some(1));
    assert_eq!(pi_discard_diags[0].record_timestamp_ms, None);
}

#[test]
fn codex_paginated_subagent_skips_inherited_prefix_and_reads_child_records() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let rollout = format!("codex/sessions/2026/12/21/{ROLLOUT}");
    file(
        &home,
        &rollout,
        concat!(
            "{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{\"id\":\"child-1\",\"forked_from_id\":\"parent-1\",\"parent_thread_id\":\"parent-1\",\"history_mode\":\"paginated\",\"subagent_history_start_ordinal\":45,\"cwd\":\"/synthetic/child\",\"model_provider\":\"child-provider\"}}\n",
            "{\"ordinal\":1,\"type\":\"session_meta\",\"payload\":{\"id\":\"parent-1\",\"cwd\":\"/synthetic/parent\",\"model_provider\":\"parent-provider\"}}\n",
            "{\"ordinal\":2,\"type\":\"turn_context\",\"payload\":{\"cwd\":\"/synthetic/parent/sub\",\"model\":\"parent-model\",\"effort\":\"low\"}}\n",
            "{\"ordinal\":3,\"timestamp\":\"2026-12-21T00:00:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":999},\"total_token_usage\":{\"input_tokens\":999}}}}\n",
            "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"content\":\"unnumbered-non-usage\"}}\n",
            "{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":null}}\n",
            "{\"ordinal\":45,\"timestamp\":\"2026-12-21T00:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":12}}}}\n",
            "{\"ordinal\":46,\"type\":\"turn_context\",\"payload\":{\"model\":\"child-model\",\"effort\":\"high\"}}\n",
            "{\"ordinal\":47,\"timestamp\":\"2026-12-21T00:02:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":30}}}}\n",
        ),
    );
    let result = super::read_usage(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(result.complete);
    assert!(result.coverage[0].diagnostics.is_empty());
    assert_eq!(result.facts.len(), 2);

    assert_eq!(result.facts[0].session.id, "child-1");
    assert_eq!(result.facts[0].record_line, 7);
    assert_eq!(result.facts[0].counts.input_tokens, Some(12));
    assert_eq!(result.facts[0].cwd.as_deref(), Some("/synthetic/child"));
    assert_eq!(result.facts[0].provider.as_deref(), Some("child-provider"));
    assert_eq!(result.facts[0].model, None);
    assert_eq!(result.facts[0].effort, None);

    assert_eq!(result.facts[1].session.id, "child-1");
    assert_eq!(result.facts[1].record_line, 9);
    assert_eq!(result.facts[1].counts.input_tokens, Some(30));
    assert_eq!(result.facts[1].cwd.as_deref(), Some("/synthetic/child"));
    assert_eq!(result.facts[1].provider.as_deref(), Some("child-provider"));
    assert_eq!(result.facts[1].model.as_deref(), Some("child-model"));
    assert_eq!(result.facts[1].effort.as_deref(), Some("high"));
}

#[test]
fn codex_paginated_subagent_discards_conflicting_session_id_at_or_after_start() {
    for (name, second_ordinal) in [("at-start", 45), ("after-start", 46)] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        file(
            &home,
            format!("codex/sessions/2026/12/21/{ROLLOUT}"),
            &format!(
                concat!(
                    "{{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{{\"id\":\"child-1\",\"subagent_history_start_ordinal\":45}}}}\n",
                    "{{\"ordinal\":1,\"type\":\"session_meta\",\"payload\":{{\"id\":\"parent-1\"}}}}\n",
                    "{{\"ordinal\":45,\"timestamp\":\"2026-12-21T00:01:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":10}}}}}}}}\n",
                    "{{\"ordinal\":{second_ordinal},\"type\":\"session_meta\",\"payload\":{{\"id\":\"other-thread\"}}}}\n",
                ),
                second_ordinal = second_ordinal,
            ),
        );
        let result = super::read_usage(&[source(
            Agent::Codex,
            &home,
            "codex",
            UsageAdmission::Exclusive,
        )]);
        assert!(!result.complete, "{name}");
        assert!(result.facts.is_empty(), "{name}");
        let diags = &result.coverage[0].diagnostics;
        assert_eq!(diags.len(), 1, "{name}");
        assert_eq!(diags[0].code, UsageCode::UnsupportedFormat, "{name}");
        assert_eq!(diags[0].record_line, Some(4), "{name}");
        assert_eq!(diags[0].record_timestamp_ms, None, "{name}");
    }
}

#[test]
fn codex_paginated_subagent_fails_safe_on_missing_or_invalid_ordinals() {
    let header = "{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{\"id\":\"child-1\",\"subagent_history_start_ordinal\":45}}\n";
    let child_usage = "{\"ordinal\":45,\"timestamp\":\"2026-12-21T00:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":10}}}}\n";
    let cases = [
        (
            "token_count missing ordinal",
            format!(
                "{header}{{\"timestamp\":\"2026-12-21T00:00:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":5}}}}}}}}\n{child_usage}"
            ),
            2,
        ),
        (
            "token_count negative ordinal",
            format!(
                "{header}{{\"ordinal\":-1,\"timestamp\":\"2026-12-21T00:00:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":5}}}}}}}}\n{child_usage}"
            ),
            2,
        ),
        (
            "token_count string ordinal",
            format!(
                "{header}{{\"ordinal\":\"45\",\"timestamp\":\"2026-12-21T00:00:00Z\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":5}}}}}}}}\n{child_usage}"
            ),
            2,
        ),
        (
            "turn_context missing ordinal",
            format!(
                "{header}{{\"type\":\"turn_context\",\"payload\":{{\"model\":\"ambiguous-model\"}}}}\n{child_usage}"
            ),
            2,
        ),
        (
            "subsequent session_meta missing ordinal",
            format!(
                "{header}{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"parent-1\"}}}}\n{child_usage}"
            ),
            2,
        ),
        (
            "invalid start ordinal string",
            format!(
                "{{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{{\"id\":\"child-1\",\"subagent_history_start_ordinal\":\"45\"}}}}\n{child_usage}"
            ),
            1,
        ),
        (
            "invalid start ordinal negative",
            format!(
                "{{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{{\"id\":\"child-1\",\"subagent_history_start_ordinal\":-1}}}}\n{child_usage}"
            ),
            1,
        ),
    ];

    for (name, content, expected_line) in cases {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        file(
            &home,
            format!("codex/sessions/2026/12/21/{ROLLOUT}"),
            &content,
        );
        let result = super::read_usage(&[source(
            Agent::Codex,
            &home,
            "codex",
            UsageAdmission::Exclusive,
        )]);
        assert!(!result.complete, "{name}");
        assert!(result.facts.is_empty(), "{name}");
        let diags = &result.coverage[0].diagnostics;
        assert_eq!(diags.len(), 1, "{name}");
        assert_eq!(diags[0].code, UsageCode::UnsupportedFormat, "{name}");
        assert_eq!(diags[0].record_line, Some(expected_line), "{name}");
        assert_eq!(diags[0].record_timestamp_ms, None, "{name}");
    }
}

#[test]
fn codex_rollout_without_start_ordinal_still_discards_second_session_id() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    file(
        &home,
        format!("codex/sessions/2026/12/21/{ROLLOUT}"),
        concat!(
            "{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{\"id\":\"thread-1\"}}\n",
            "{\"ordinal\":1,\"type\":\"session_meta\",\"payload\":{\"id\":\"thread-2\",\"subagent_history_start_ordinal\":45}}\n",
            "{\"ordinal\":45,\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":5}}}}\n",
        ),
    );
    let result = super::read_usage(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(!result.complete);
    assert!(result.facts.is_empty());
    let diags = &result.coverage[0].diagnostics;
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].code, UsageCode::UnsupportedFormat);
    assert_eq!(diags[0].record_line, Some(2));
    assert_eq!(diags[0].record_timestamp_ms, None);
}

type Lineage = (
    crate::SessionKey,
    Option<crate::SessionKey>,
    Option<crate::SessionKey>,
);

fn lineage(result: &UsageRead) -> Vec<Lineage> {
    result
        .facts
        .iter()
        .map(|fact| {
            (
                fact.session.clone(),
                fact.parent.clone(),
                fact.root_session.clone(),
            )
        })
        .collect()
}

fn session_key(agent: Agent, id: &str) -> crate::SessionKey {
    crate::SessionKey {
        agent,
        id: id.to_owned(),
    }
}

const AG_TOP: &str = "11111111-1111-4111-8111-111111111111";
const AG_MIDDLE: &str = "22222222-2222-4222-8222-222222222222";
const AG_LEAF: &str = "33333333-3333-4333-8333-333333333333";

fn ag_usage() -> ExclusionSetup {
    let mut setup = ExclusionSetup::new(&[]);
    setup.sources = vec![source(
        Agent::Antigravity,
        &setup.home,
        "ag",
        UsageAdmission::Exclusive,
    )];
    for id in [AG_TOP, AG_LEAF] {
        file(
            &setup.home,
            format!("ag/brain/{id}/.system_generated/logs/transcript.jsonl"),
            concat!(
                "{\"type\":\"PLANNER_RESPONSE\",\"input_tokens\":1}\n",
                "{\"type\":\"CHECKPOINT\",\"output_tokens\":2}\n",
            ),
        );
    }
    setup
}

fn ag_metadata(root: &Path, id: &str, data: &[u8]) -> PathBuf {
    let path = root.join(format!("conversations/{id}.db"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE trajectory_metadata_blob(id TEXT PRIMARY KEY, data BLOB);")
        .unwrap();
    db.execute(
        "INSERT INTO trajectory_metadata_blob VALUES ('main', ?1)",
        [data],
    )
    .unwrap();
    path
}

fn ag_links(top: &str, parent: &str) -> Vec<u8> {
    let mut data = vec![0x2a, u8::try_from(top.len()).unwrap()];
    data.extend_from_slice(top.as_bytes());
    data.extend([0x32, u8::try_from(parent.len()).unwrap()]);
    data.extend_from_slice(parent.as_bytes());
    data
}

#[test]
fn antigravity_usage_keeps_the_direct_parent_and_root_across_a_silent_middle() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    ag_metadata(root, AG_TOP, &ag_links(AG_TOP, AG_TOP));
    ag_metadata(root, AG_MIDDLE, &ag_links(AG_TOP, AG_TOP));
    ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    let key = |id| session_key(Agent::Antigravity, id);
    let result = super::read_usage(&setup.sources);
    assert!(result.complete);
    let top = (key(AG_TOP), None, None);
    let leaf = (key(AG_LEAF), Some(key(AG_MIDDLE)), Some(key(AG_TOP)));
    assert_eq!(
        lineage(&result),
        [top.clone(), top.clone(), leaf.clone(), leaf]
    );
    let db = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO conversation_summaries VALUES (?1, ?2)",
        [AG_LEAF, AG_TOP],
    )
    .unwrap();
    let result = super::read_usage(&setup.sources);
    assert!(result.complete);
    let indexed = (key(AG_LEAF), Some(key(AG_TOP)), Some(key(AG_TOP)));
    assert_eq!(
        lineage(&result),
        [top.clone(), top, indexed.clone(), indexed]
    );
}

#[test]
fn antigravity_usage_omits_descendants_without_naming_them() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let top = ag_metadata(root, AG_TOP, &[0x80]);
    let middle = ag_metadata(root, AG_MIDDLE, &ag_links(AG_TOP, AG_TOP));
    let leaf = ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    setup.write_list(&[&format!("antigravity:{AG_TOP}")], &[]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert!(!result.complete);
    assert!(result.facts.is_empty());
    assert!(!opened(&access).contains(top.as_path()));
    assert!(opened(&access).contains(leaf.as_path()));
    assert!(
        !access
            .iter()
            .any(|(_, path)| path.starts_with(root.join("brain").join(AG_LEAF)))
    );
    let excluded = &result.coverage[0].diagnostics;
    assert_eq!(excluded.len(), 2);
    assert_eq!(excluded[1].code, UsageCode::Excluded);
    assert_eq!(excluded[1].source, None);
    assert_eq!(excluded[1].record_line, None);
    assert_eq!(excluded[1].record_timestamp_ms, None);

    fs::remove_file(middle).unwrap();
    let (result, _) = setup.probe(&mut |_, _| {});
    assert!(result.facts.is_empty());
    assert_eq!(result.coverage[0].diagnostics[1].code, UsageCode::Excluded);
    fs::remove_file(leaf).unwrap();
    ag_metadata(root, AG_LEAF, &ag_links("", AG_MIDDLE));
    ag_metadata(root, AG_MIDDLE, &ag_links("", AG_TOP));
    let (result, _) = setup.probe(&mut |_, _| {});
    assert!(result.facts.is_empty());
    assert_eq!(result.coverage[0].diagnostics[1].code, UsageCode::Excluded);
}

#[test]
fn antigravity_usage_requires_readable_lineage_only_for_exclusion_checks() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let leaf = ag_metadata(root, AG_LEAF, b"\x32\x04bad");
    let result = super::read_usage(&setup.sources);
    assert!(result.complete);
    assert_eq!(result.facts.len(), 4);
    assert!(
        result
            .facts
            .iter()
            .all(|fact| fact.parent.is_none() && fact.root_session.is_none())
    );
    setup.write_list(&["antigravity:other"], &[]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert!(!result.complete);
    assert_eq!(result.facts.len(), 2);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::MalformedRecord
    );
    assert!(
        !access
            .iter()
            .any(|(_, path)| path.starts_with(root.join("brain").join(AG_LEAF)))
    );
    fs::remove_file(&leaf).unwrap();
    let (result, _) = setup.probe(&mut |_, _| {});
    assert!(result.complete);
    assert_eq!(result.facts.len(), 4);
    symlink(setup.home.join("outside"), &leaf).unwrap();
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(result.facts.len(), 2);
    assert_eq!(
        result.coverage[0].diagnostics[0].code,
        UsageCode::UnsafePath
    );
    assert!(!opened(&access).contains(leaf.as_path()));
}

#[test]
fn antigravity_usage_rejects_a_database_changed_during_capture() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let leaf = ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    setup.write_list(&["antigravity:other"], &[]);
    let (result, _) = setup.probe(&mut |event, path| {
        if event == Access::FileOpened && path == leaf {
            append(path, "changed");
        }
    });
    assert_eq!(result.facts.len(), 2);
    let diagnostic = &result.coverage[0].diagnostics[0];
    assert_eq!(diagnostic.code, UsageCode::SourceChanged);
    assert_eq!(diagnostic.source.as_ref(), Some(&leaf));
}

#[test]
fn antigravity_usage_reads_parent_updates_from_a_live_wal() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let leaf = ag_metadata(root, AG_LEAF, b"");
    let writer = rusqlite::Connection::open(&leaf).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    writer
        .execute(
            "UPDATE trajectory_metadata_blob SET data=?1 WHERE id='main'",
            [ag_links(AG_TOP, AG_MIDDLE)],
        )
        .unwrap();
    let wal = leaf.with_extension("db-wal");
    let (result, access) = probe(&setup.sources);
    assert!(result.complete);
    assert!(opened(&access).contains(leaf.as_path()));
    assert!(opened(&access).contains(wal.as_path()));
    assert_eq!(
        result.facts[2].parent,
        Some(session_key(Agent::Antigravity, AG_MIDDLE))
    );
    assert_eq!(
        result.facts[2].root_session,
        Some(session_key(Agent::Antigravity, AG_TOP))
    );
    setup.write_list(&[&format!("antigravity:{AG_TOP}")], &[]);
    let (result, _) = setup.probe(&mut |_, _| {});
    assert_eq!(result.facts.len(), 0);
    assert_eq!(result.coverage[0].diagnostics[1].code, UsageCode::Excluded);
}

#[test]
fn antigravity_usage_checks_the_secondary_index_after_an_invalid_parent() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
    index
        .execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT, parent_conversation_id TEXT);
             CREATE TABLE conversation_parents(conversation_id TEXT, parent_id TEXT);",
        )
        .unwrap();
    index
        .execute(
            "INSERT INTO conversation_summaries VALUES (?1, ?1)",
            [AG_LEAF],
        )
        .unwrap();
    index
        .execute(
            "INSERT INTO conversation_parents VALUES (?1, ?2)",
            [AG_LEAF, AG_TOP],
        )
        .unwrap();
    let result = super::read_usage(&setup.sources);
    assert_eq!(
        result.facts[2].parent,
        Some(session_key(Agent::Antigravity, AG_TOP))
    );
    assert_eq!(result.facts[2].root_session, None);
    setup.write_list(&[&format!("antigravity:{AG_TOP}")], &[]);
    let (result, _) = setup.probe(&mut |_, _| {});
    assert_eq!(result.facts.len(), 0);
    assert_eq!(result.coverage[0].diagnostics[1].code, UsageCode::Excluded);
    index
        .execute(
            "UPDATE conversation_parents SET conversation_id=CAST(conversation_id AS BLOB)",
            [],
        )
        .unwrap();
    let (result, _) = setup.probe(&mut |_, _| {});
    assert_eq!(result.facts.len(), 0);
    assert_eq!(
        result.coverage[0].diagnostics[1].code,
        UsageCode::MalformedRecord
    );
}

#[test]
fn antigravity_usage_keeps_valid_primary_parents_when_other_rows_are_unreadable() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    let index = rusqlite::Connection::open(root.join("conversation_summaries.db")).unwrap();
    index
        .execute_batch(
            "CREATE TABLE Conversation_Summaries(conversation_id TEXT, parent_conversation_id TEXT);",
        )
        .unwrap();
    index
        .execute(
            "INSERT INTO Conversation_Summaries VALUES (?1, ?2)",
            [AG_LEAF, AG_TOP],
        )
        .unwrap();
    for sql in [
        "CREATE TABLE conversation_parents(conversation_id TEXT)",
        "DROP TABLE conversation_parents;
         INSERT INTO Conversation_Summaries VALUES (X'ff', 'other');",
    ] {
        index.execute_batch(sql).unwrap();
        let result = super::read_usage(&setup.sources);
        assert!(result.complete);
        assert_eq!(
            result.facts[2].parent,
            Some(session_key(Agent::Antigravity, AG_TOP))
        );
    }
    index
        .execute(
            "DELETE FROM Conversation_Summaries WHERE typeof(conversation_id)='blob'",
            [],
        )
        .unwrap();
    setup.write_list(&[&format!("antigravity:{AG_TOP}")], &[]);
    let (result, _) = setup.probe(&mut |_, _| {});
    assert!(result.facts.is_empty());
    assert_eq!(result.coverage[0].diagnostics[1].code, UsageCode::Excluded);
}

#[test]
fn antigravity_usage_defers_metadata_until_it_has_facts_without_exclusions() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let input = source(Agent::Antigravity, &home, "ag", UsageAdmission::Exclusive);
    let root = &input.root;
    let db = ag_metadata(root, AG_MIDDLE, &ag_links(AG_TOP, AG_TOP));
    let index = root.join("conversation_summaries.db");
    rusqlite::Connection::open(&index)
        .unwrap()
        .execute_batch("CREATE TABLE conversation_summaries(conversation_id TEXT);")
        .unwrap();
    file(
        root,
        format!("brain/{AG_MIDDLE}/.system_generated/logs/transcript.jsonl"),
        "{\"type\":\"USER_INPUT\"}\n",
    );
    let (result, access) = probe(std::slice::from_ref(&input));
    assert!(result.complete);
    assert!(result.facts.is_empty());
    assert!(!opened(&access).contains(db.as_path()));
    assert!(!opened(&access).contains(index.as_path()));
    assert!(!access.contains(&(Access::OpenDirectory, root.join("conversations"))));
}

#[test]
fn antigravity_usage_keeps_staging_outside_each_admitted_store() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let other = home.join("other");
    let staging = other.join("staging");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir(home.join("ag")).unwrap();
    let excluded = Exclusions::default();
    let roots = [home.join("ag"), other].map(|root| {
        Some(
            super::files::prepare(
                &root,
                &excluded,
                &mut crate::ExclusionMatches::default(),
                &mut |_, _| {},
            )
            .unwrap(),
        )
    });
    let check = |path: &Path| super::files::metadata_staging(path, &roots, &excluded);
    assert_eq!(check(&home).unwrap(), home);
    assert_eq!(check(&staging), Err(UsageCode::UnsafePath));
    #[cfg(target_os = "macos")]
    assert_eq!(check(&on_data_volume(&staging)), Err(UsageCode::UnsafePath));
}

#[test]
fn antigravity_usage_checks_sidecars_before_opening_a_database() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    let leaf = ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    let wal = file(root, format!("conversations/{AG_LEAF}.db-wal"), "listed");
    setup.write_list(&[], &[&wal]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(result.facts.len(), 2);
    assert_eq!(result.coverage[0].diagnostics[0].code, UsageCode::Excluded);
    assert!(!opened(&access).contains(leaf.as_path()));
    assert!(!opened(&access).contains(wal.as_path()));
}

#[test]
fn claude_usage_parent_and_root_session() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();

    file(
        &home,
        "claude/proj/11111111-1111-4111-8111-111111111111/subagents/agent-aa01.jsonl",
        concat!(
            "{\"type\":\"assistant\",\"sessionId\":\"root-c\",\"agentId\":\"agent-aa01\",\"message\":{\"usage\":{\"input_tokens\":1}}}\n",
            "{\"type\":\"assistant\",\"agentId\":\"agent-aa01\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n",
        ),
    );
    file(
        &home,
        "claude/proj/11111111-1111-4111-8111-111111111111/subagents/agent-aa02.jsonl",
        "{\"type\":\"assistant\",\"sessionId\":\"\",\"agentId\":\"agent-aa02\",\"message\":{\"usage\":{\"input_tokens\":2}}}\n",
    );
    file(
        &home,
        "claude/proj/11111111-1111-4111-8111-111111111111/subagents/agent-aa03.jsonl",
        "{\"type\":\"assistant\",\"sessionId\":\"agent-aa03\",\"agentId\":\"agent-aa03\",\"message\":{\"usage\":{\"input_tokens\":3}}}\n",
    );
    file(
        &home,
        "claude/proj/22222222-2222-4222-8222-222222222222.jsonl",
        "{\"type\":\"assistant\",\"sessionId\":\"root-side\",\"agentId\":\"side-1\",\"isSidechain\":true,\"message\":{\"usage\":{\"input_tokens\":4}}}\n",
    );

    let result = super::read_usage(&[source(
        Agent::Claude,
        &home,
        "claude",
        UsageAdmission::Exclusive,
    )]);
    assert!(result.complete);
    assert!(result.coverage[0].diagnostics.is_empty());
    assert_eq!(
        lineage(&result),
        vec![
            (
                session_key(Agent::Claude, "agent-aa01"),
                Some(session_key(Agent::Claude, "root-c")),
                Some(session_key(Agent::Claude, "root-c")),
            ),
            (session_key(Agent::Claude, "agent-aa01"), None, None),
            (session_key(Agent::Claude, "agent-aa02"), None, None),
            (session_key(Agent::Claude, "agent-aa03"), None, None),
            (
                session_key(Agent::Claude, "side-1"),
                Some(session_key(Agent::Claude, "root-side")),
                Some(session_key(Agent::Claude, "root-side")),
            ),
        ]
    );
}

const WORKFLOW_PARENT: &str = "11111111-1111-4111-8111-111111111111";

fn workflow_assistant(agent: Option<&str>, event: &str, tokens: u64) -> String {
    let mut record = serde_json::json!({
        "type": "assistant",
        "sessionId": WORKFLOW_PARENT,
        "message": {"id": event, "usage": {"input_tokens": tokens}},
    });
    if let Some(agent) = agent {
        record["agentId"] = agent.into();
    }
    format!("{record}\n")
}

fn assert_workflow_identity(relative: &str, agent: &str, event: &str, tokens: u64) {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let project = home.join(".claude/projects/-fixture");
    let workflows = project.join(WORKFLOW_PARENT).join("subagents/workflows");
    let inputs = [source(
        Agent::Claude,
        &home,
        ".claude/projects",
        UsageAdmission::Exclusive,
    )];
    let workflow = file(
        &workflows,
        relative,
        &workflow_assistant(Some(agent), event, tokens),
    );
    let journal = file(&workflows, "run-1/journal.jsonl", "synthetic journal");
    let workflow_result = serde_json::json!({
        "type": "user",
        "sessionId": WORKFLOW_PARENT,
        "message": {"content": [{"type": "tool_result", "content": event}]},
        "toolUseResult": {"agentId": agent, "totalTokens": tokens},
    });
    let parent = file(
        &project,
        format!("{WORKFLOW_PARENT}.jsonl"),
        &format!(
            "{}{workflow_result}\n",
            workflow_assistant(None, "msg-parent", 10)
        ),
    );
    let (result, access) = probe(&inputs);
    assert!(result.complete, "{:?}", result.coverage[0].diagnostics);
    assert_eq!(result.coverage[0].diagnostics.len(), 0);
    let facts: Vec<_> = result
        .facts
        .iter()
        .map(|fact| {
            (
                fact.source.as_path(),
                fact.native_event_id.as_deref(),
                fact.counts.input_tokens,
            )
        })
        .collect();
    assert_eq!(
        facts,
        [
            (workflow.as_path(), Some(event), Some(tokens)),
            (parent.as_path(), Some("msg-parent"), Some(10)),
        ]
    );
    assert!(!access.contains(&(Access::OpenContent, journal)));

    let roots = crate::resolve_roots(&home, &BTreeMap::new()).unwrap();
    let ctx = crate::DiscoveryContext::new(roots, 0);
    let discovered = crate::discover_agent(&ctx, Agent::Claude).unwrap();
    let key = session_key(Agent::Claude, agent);
    let transcript = discovered
        .sessions
        .iter()
        .find(|raw| raw.key == key)
        .unwrap();
    assert_eq!(transcript.dependencies, std::slice::from_ref(&workflow));
    let parent_key = session_key(Agent::Claude, WORKFLOW_PARENT);
    assert_eq!(
        lineage(&result),
        [
            (
                transcript.key.clone(),
                Some(parent_key.clone()),
                Some(parent_key.clone())
            ),
            (parent_key, None, None),
        ]
    );
}

#[test]
fn claude_workflow_usage_keeps_agent_identity_and_lineage_in_a_run() {
    assert_workflow_identity("run-1/agent-a123.jsonl", "a123", "msg-run", 20);
}

#[test]
fn claude_workflow_usage_keeps_agent_identity_and_lineage_for_a_step() {
    assert_workflow_identity("step.jsonl", "step-worker", "msg-step", 30);
}

#[test]
fn claude_workflow_usage_does_not_open_an_excluded_parent_or_path() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let project = home.join("claude/-fixture");
    let session_dir = project.join(WORKFLOW_PARENT);
    let workflows = session_dir.join("subagents/workflows");
    let parent = file(
        &project,
        format!("{WORKFLOW_PARENT}.jsonl"),
        &workflow_assistant(None, "msg-parent", 1),
    );
    let run_agent = file(
        &workflows,
        "run-1/agent-a123.jsonl",
        &workflow_assistant(Some("a123"), "msg-run", 2),
    );
    let step = file(
        &workflows,
        "step.jsonl",
        &workflow_assistant(Some("step-worker"), "msg-step", 3),
    );
    let inputs = [source(
        Agent::Claude,
        &home,
        "claude",
        UsageAdmission::Exclusive,
    )];
    let (_, admitted) = probe(&inputs);
    assert!(admitted.contains(&(Access::OpenContent, run_agent.clone())));
    assert!(admitted.contains(&(Access::OpenContent, step.clone())));

    for (sessions, paths, skipped) in [
        (
            vec![format!("claude:{WORKFLOW_PARENT}")],
            vec![],
            vec![session_dir.as_path(), parent.as_path()],
        ),
        (
            vec![],
            vec![run_agent.as_path(), step.as_path()],
            vec![run_agent.as_path(), step.as_path()],
        ),
    ] {
        let list = file(
            &home,
            "exclude.json",
            &serde_json::json!({"version": 1, "sessions": sessions, "paths": paths}).to_string(),
        );
        let output = read_excluding(&inputs, &list, &mut |event, path| {
            assert!(
                skipped.iter().all(|skip| !path.starts_with(skip)),
                "{event:?}: {path:?}"
            );
        })
        .unwrap()
        .read;
        let diagnostics: Vec<_> = output.coverage[0]
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.source.as_deref().unwrap()))
            .collect();
        let expected: Vec<_> = skipped
            .into_iter()
            .map(|path| (UsageCode::Excluded, path))
            .collect();
        assert_eq!(diagnostics, expected);
        assert!(!output.complete);
    }
}

#[test]
fn claude_workflow_usage_reports_unknown_jsonl_without_opening_it() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let subagents = home
        .join("claude/-fixture")
        .join(WORKFLOW_PARENT)
        .join("subagents");
    let unknown = [
        file(&subagents, "new-layout/nested/transcript.jsonl", "invalid"),
        file(
            &subagents,
            "workflows/run-1/nested/agent-a123.jsonl",
            "invalid",
        ),
        file(&subagents, "workflows/run-1/unknown.jsonl", "invalid"),
        file(&subagents, "workflows/unknown.jsonl", "invalid"),
    ];
    let inputs = [source(
        Agent::Claude,
        &home,
        "claude",
        UsageAdmission::Exclusive,
    )];
    let (result, access) = probe(&inputs);
    assert!(!result.complete);
    let diagnostics: Vec<_> = result.coverage[0]
        .diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.source.as_deref().unwrap()))
        .collect();
    assert_eq!(
        diagnostics,
        unknown
            .iter()
            .map(|path| (UsageCode::UnsupportedFormat, path.as_path()))
            .collect::<Vec<_>>()
    );
    assert!(
        access
            .iter()
            .all(|(event, _)| *event != Access::OpenContent)
    );
}

#[test]
fn codex_usage_parent_and_root_session() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();

    let cases = [
        (
            "00-01-00-11111111-1111-4111-8111-111111111111",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-child-1\",\"parent_thread_id\":\"c-mid\",\"session_id\":\"c-root\",\"source\":{\"subagent\":{\"thread_spawn\":{\"parent_thread_id\":\"c-ignored\"}}}}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":10}}}}\n",
        ),
        (
            "00-02-00-22222222-2222-4222-8222-222222222222",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-child-2\",\"parent_thread_id\":\"\",\"session_id\":\"c-root\",\"source\":{\"subagent\":{\"thread_spawn\":{\"parent_thread_id\":\"c-mid\"}}}}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":11}}}}\n",
        ),
        (
            "00-03-00-33333333-3333-4333-8333-333333333333",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-child-3\",\"parent_thread_id\":\"c-mid\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":12}}}}\n",
        ),
        (
            "00-04-00-44444444-4444-4444-8444-444444444444",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-child-4\",\"session_id\":\"c-root\",\"source\":{\"subagent\":\"review\"}}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":13}}}}\n",
        ),
        (
            "00-05-00-55555555-5555-4555-8555-555555555555",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-fork\",\"forked_from_id\":\"c-mid\",\"session_id\":\"c-root\",\"source\":\"cli\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":14}}}}\n",
        ),
        (
            "00-06-00-66666666-6666-4666-8666-666666666666",
            "{\"ordinal\":0,\"type\":\"session_meta\",\"payload\":{\"id\":\"c-paginated\",\"parent_thread_id\":\"c-mid\",\"session_id\":\"c-root\",\"subagent_history_start_ordinal\":10}}\n{\"ordinal\":1,\"type\":\"session_meta\",\"payload\":{\"id\":\"c-mid\",\"parent_thread_id\":\"c-other\",\"session_id\":\"c-other-root\"}}\n{\"ordinal\":10,\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":15}}}}\n",
        ),
        (
            "00-07-00-77777777-7777-4777-8777-777777777777",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-self\",\"parent_thread_id\":\"c-self\",\"session_id\":\"c-self\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":16}}}}\n",
        ),
        (
            "00-08-00-88888888-8888-4888-8888-888888888888",
            "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c-null-subagent\",\"session_id\":\"c-root\",\"source\":{\"subagent\":null}}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"last_token_usage\":{\"input_tokens\":17}}}}\n",
        ),
    ];
    for (suffix, body) in cases {
        file(
            &home,
            format!("codex/sessions/2026/12/21/rollout-2026-12-21T{suffix}.jsonl"),
            body,
        );
    }

    let result = super::read_usage(&[source(
        Agent::Codex,
        &home,
        "codex",
        UsageAdmission::Exclusive,
    )]);
    assert!(result.complete);
    assert!(result.coverage[0].diagnostics.is_empty());
    assert_eq!(
        lineage(&result),
        vec![
            (
                session_key(Agent::Codex, "c-child-1"),
                Some(session_key(Agent::Codex, "c-mid")),
                Some(session_key(Agent::Codex, "c-root")),
            ),
            (
                session_key(Agent::Codex, "c-child-2"),
                Some(session_key(Agent::Codex, "c-mid")),
                Some(session_key(Agent::Codex, "c-root")),
            ),
            (
                session_key(Agent::Codex, "c-child-3"),
                Some(session_key(Agent::Codex, "c-mid")),
                None,
            ),
            (
                session_key(Agent::Codex, "c-child-4"),
                None,
                Some(session_key(Agent::Codex, "c-root")),
            ),
            (session_key(Agent::Codex, "c-fork"), None, None),
            (
                session_key(Agent::Codex, "c-paginated"),
                Some(session_key(Agent::Codex, "c-mid")),
                Some(session_key(Agent::Codex, "c-root")),
            ),
            (session_key(Agent::Codex, "c-self"), None, None),
            (session_key(Agent::Codex, "c-null-subagent"), None, None),
        ]
    );
}

#[test]
fn pi_usage_parent_and_root_session() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();

    file(
        &home,
        "pi/proj/2026-12-21T00-01-00.000Z_11111111-1111-4111-8111-111111111111.jsonl",
        "{\"type\":\"session\",\"version\":3,\"id\":\"p-flag\",\"parentSessionId\":\"p-parent\",\"isSubagent\":true}\n{\"type\":\"session\",\"version\":3,\"id\":\"p-flag\",\"parentSessionId\":\"p-other\",\"isSubagent\":true}\n{\"type\":\"message\",\"id\":\"m1\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input\":20}}}\n",
    );
    file(
        &home,
        "pi/proj/2026-12-21T00-03-00.000Z_33333333-3333-4333-8333-333333333333.jsonl",
        "{\"type\":\"session\",\"version\":3,\"id\":\"p-unmarked\",\"parentSessionId\":\"p-parent\",\"isSubagent\":\"true\"}\n{\"type\":\"session\",\"version\":3,\"id\":\"p-unmarked\",\"parentSessionId\":\"p-parent\",\"isSubagent\":true}\n{\"type\":\"message\",\"id\":\"m3\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input\":22}}}\n",
    );
    file(
        &home,
        "pi/proj/subagents/2026-12-21T00-02-00.000Z_22222222-2222-4222-8222-222222222222.jsonl",
        "{\"type\":\"session\",\"version\":3,\"id\":\"p-dir\",\"parentSessionId\":\"p-parent\"}\n{\"type\":\"message\",\"id\":\"m2\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input\":21}}}\n",
    );
    file(
        &home,
        "pi/proj/subagents/2026-12-21T00-04-00.000Z_44444444-4444-4444-8444-444444444444.jsonl",
        "{\"type\":\"session\",\"version\":3,\"id\":\"p-fork\",\"parentSession\":\"/synthetic/pi/origin.jsonl\",\"isSubagent\":true}\n{\"type\":\"message\",\"id\":\"m4\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input\":23}}}\n",
    );
    file(
        &home,
        "pi/proj/subagents/2026-12-21T00-05-00.000Z_55555555-5555-4555-8555-555555555555.jsonl",
        "{\"type\":\"session\",\"version\":3,\"id\":\"p-self\",\"parentSessionId\":\"p-self\",\"isSubagent\":true}\n{\"type\":\"message\",\"id\":\"m5\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input\":24}}}\n",
    );

    let result = super::read_usage(&[source(Agent::Pi, &home, "pi", UsageAdmission::Exclusive)]);
    assert!(result.complete);
    assert!(result.coverage[0].diagnostics.is_empty());
    assert_eq!(
        lineage(&result),
        vec![
            (
                session_key(Agent::Pi, "p-flag"),
                Some(session_key(Agent::Pi, "p-parent")),
                None,
            ),
            (session_key(Agent::Pi, "p-unmarked"), None, None),
            (
                session_key(Agent::Pi, "p-dir"),
                Some(session_key(Agent::Pi, "p-parent")),
                None,
            ),
            (session_key(Agent::Pi, "p-fork"), None, None),
            (session_key(Agent::Pi, "p-self"), None, None),
        ]
    );
}

#[test]
fn a_root_that_is_not_the_session_store_is_not_complete() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let session = "11111111-1111-4111-8111-111111111111";
    file(
        &home,
        format!("claude-home/projects/-fixture-project/{session}.jsonl"),
        "",
    );
    file(&home, "claude-home/history.jsonl", "");
    file(
        &home,
        format!("pi-agent/sessions/--fixture-project--/2026-12-20T23-58-00.000Z_{session}.jsonl"),
        "",
    );
    file(&home, "pi-agent/settings.json", "{}");
    for (agent, name) in [(Agent::Claude, "claude-home"), (Agent::Pi, "pi-agent")] {
        let (result, access) = probe(&[source(agent, &home, name, UsageAdmission::Exclusive)]);
        let diagnostics: Vec<_> = result.coverage[0]
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.source.clone()))
            .collect();
        assert_eq!(
            diagnostics,
            [(UsageCode::SourceUnavailable, Some(home.join(name)))]
        );
        assert!(!result.complete);
        assert!(access.iter().all(|(kind, _)| *kind != Access::OpenContent));
    }
}

#[test]
fn an_empty_or_pruned_session_store_is_complete() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    file(&home, "new/.DS_Store", "");
    file(&home, "claude/-fixture-project/memory/MEMORY.md", "");
    fs::create_dir_all(home.join("pi/--fixture-project--")).unwrap();
    for (agent, name) in [
        (Agent::Claude, "new"),
        (Agent::Pi, "new"),
        (Agent::Claude, "claude"),
        (Agent::Pi, "pi"),
    ] {
        let (result, _) = probe(&[source(agent, &home, name, UsageAdmission::Exclusive)]);
        assert!(result.complete, "{name}");
    }
}

#[test]
fn a_session_store_with_only_excluded_sessions_reports_just_those() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let session = "11111111-1111-4111-8111-111111111111";
    let held = [
        file(&home, format!("by-id/custom/{session}.jsonl"), ""),
        file(&home, format!("by-folder/custom/{session}.jsonl"), ""),
    ];
    let list = file(
        &home,
        "exclude.json",
        &serde_json::json!({
            "version": 1,
            "sessions": [format!("claude:{session}")],
            "paths": [held[1].parent().unwrap()],
        })
        .to_string(),
    );
    for (name, skipped) in [
        ("by-id", held[0].as_path()),
        ("by-folder", held[1].parent().unwrap()),
    ] {
        let inputs = [source(
            Agent::Claude,
            &home,
            name,
            UsageAdmission::Exclusive,
        )];
        let result = read_excluding(&inputs, &list, &mut |_, _| {}).unwrap().read;
        let diagnostics: Vec<_> = result.coverage[0]
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.source.as_deref()))
            .collect();
        assert_eq!(diagnostics, [(UsageCode::Excluded, Some(skipped))]);
    }
}

#[test]
fn other_gaps_do_not_hide_that_a_root_is_not_the_session_store() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let session = "11111111-1111-4111-8111-111111111111";
    let held = file(
        &home,
        format!("claude-home/file-history/{session}/a@v1"),
        "",
    );
    file(&home, "claude-home/transcripts/notes.jsonl", "");
    file(&home, "claude-home/history.jsonl", "");
    let list = file(
        &home,
        "exclude.json",
        &serde_json::json!({"version": 1, "sessions": [format!("claude:{session}")], "paths": []})
            .to_string(),
    );
    let root = home.join("claude-home");
    let inputs = [source(
        Agent::Claude,
        &home,
        "claude-home",
        UsageAdmission::Exclusive,
    )];
    let result = read_excluding(&inputs, &list, &mut |_, _| {}).unwrap().read;
    let diagnostics: Vec<_> = result.coverage[0]
        .diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.source.as_deref()))
        .collect();
    assert_eq!(
        diagnostics,
        [
            (UsageCode::Excluded, held.parent()),
            (
                UsageCode::UnsupportedFormat,
                Some(root.join("transcripts/notes.jsonl").as_path())
            ),
            (UsageCode::SourceUnavailable, Some(root.as_path())),
        ]
    );
}

#[test]
fn a_listed_jsonl_or_zst_path_excludes_its_twin_in_usage_reads() {
    let relative_plain = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let relative_zst = format!("{relative_plain}.zst");

    let setup = ExclusionSetup::new(&[&relative_plain]);
    let plain = setup.home.join(&relative_plain);
    let zst = setup.home.join(&relative_zst);
    setup.write_list(&[], &[&zst]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(skipped(&result), [&plain]);
    assert!(result.facts.is_empty());
    assert_eq!(opened(&access), BTreeSet::new());

    let setup = ExclusionSetup::new(&[&relative_zst]);
    let plain = setup.home.join(&relative_plain);
    let zst = setup.home.join(&relative_zst);
    setup.write_list(&[], &[&plain]);
    let (result, access) = setup.probe(&mut |_, _| {});
    assert_eq!(skipped(&result), [&zst]);
    assert_eq!(result.coverage[0].diagnostics.len(), 1);
    assert_eq!(result.coverage[0].diagnostics[0].code, UsageCode::Excluded);
    assert_eq!(opened(&access), BTreeSet::new());
}

#[test]
fn usage_exclusion_report_tracks_matched_and_unmatched_ids_and_paths() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let archived = "codex/archived_sessions/rollout-2026-12-19T23-58-00-22222222-2222-4222-8222-222222222222.jsonl";
    let setup = ExclusionSetup::new(&[&relative, archived]);
    let matched_path = setup.home.join(archived);
    let unmatched_path = setup
        .home
        .join("codex/sessions/2026/12/20/PRIVATE-missing.jsonl");
    setup.write_list(
        &[
            "codex:11111111-1111-4111-8111-111111111111",
            "codex:PRIVATE-absent-id",
        ],
        &[&matched_path, &unmatched_path],
    );

    let report = read_usage_with_exclusions(&setup.sources, &setup.list).unwrap();
    assert!(!report.read.complete);
    assert!(report.read.facts.is_empty());
    assert!(report.matches.left_out);
    assert!(!report.matches.folders);
    assert_eq!(
        report.matches.entries.entries(),
        vec![
            "codex:11111111-1111-4111-8111-111111111111".to_owned(),
            matched_path.display().to_string(),
        ]
    );
    assert_eq!(
        report.unmatched.as_ref().unwrap().entries(),
        vec![
            "codex:PRIVATE-absent-id".to_owned(),
            unmatched_path.display().to_string(),
        ]
    );

    let serialized = serde_json::to_string(&report.read).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    let plain = read_usage_excluding(&setup.sources, &setup.list).unwrap();
    assert_eq!(serde_json::to_string(&plain).unwrap(), serialized);

    // Skipping a folder sets `matches.folders`.
    let day = setup.home.join("codex/sessions/2026/12/20");
    setup.write_list(&[], &[&day]);
    let folder_report = read_usage_with_exclusions(&setup.sources, &setup.list).unwrap();
    assert!(folder_report.matches.left_out);
    assert!(folder_report.matches.folders);
    assert_eq!(
        folder_report.matches.entries.entries(),
        vec![day.display().to_string()]
    );
    assert!(folder_report.unmatched.as_ref().unwrap().is_empty());
}

#[test]
fn moved_excluded_path_is_reported_as_unmatched() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let setup = ExclusionSetup::new(&[&relative]);
    let original = setup.home.join(&relative);
    let moved = setup
        .home
        .join(format!("codex/archived_sessions/{ROLLOUT}"));
    setup.write_list(&[], &[&original]);

    fs::create_dir_all(moved.parent().unwrap()).unwrap();
    fs::rename(&original, &moved).unwrap();

    let report = read_usage_with_exclusions(&setup.sources, &setup.list).unwrap();
    assert!(report.read.complete);
    assert_eq!(report.read.facts.len(), 1);
    assert_eq!(report.read.facts[0].source, moved);
    assert!(!report.matches.left_out);
    assert!(!report.matches.folders);
    assert!(report.matches.entries.is_empty());
    assert_eq!(
        report.unmatched.as_ref().unwrap().entries(),
        vec![original.display().to_string()]
    );
}

#[test]
fn refused_batch_reports_unmatched_as_none() {
    let relative = format!("codex/sessions/2026/12/20/{ROLLOUT}");
    let mut setup = ExclusionSetup::new(&[&relative]);
    let original = setup.home.join(&relative);
    setup.write_list(
        &["codex:11111111-1111-4111-8111-111111111111"],
        &[&original],
    );
    setup.sources.push(source(
        Agent::Codex,
        &setup.home,
        "mixed",
        UsageAdmission::MixedOrUnknown,
    ));

    let report = read_usage_with_exclusions(&setup.sources, &setup.list).unwrap();
    assert!(!report.read.complete);
    assert!(report.read.facts.is_empty());
    assert!(!report.matches.left_out);
    assert!(!report.matches.folders);
    assert!(report.matches.entries.is_empty());
    assert!(report.unmatched.is_none());
}

#[test]
fn antigravity_descendant_exclusion_records_matched_ancestor_id() {
    let setup = ag_usage();
    let root = &setup.sources[0].root;
    ag_metadata(root, AG_LEAF, &ag_links(AG_TOP, AG_MIDDLE));
    fs::remove_dir_all(root.join("brain").join(AG_TOP)).unwrap();
    let top = format!("antigravity:{AG_TOP}");
    let middle = format!("antigravity:{AG_MIDDLE}");
    let absent = "antigravity:absent-conversation";
    setup.write_list(&[&top, &middle, absent], &[]);

    let report = read_usage_with_exclusions(&setup.sources, &setup.list).unwrap();
    assert!(!report.read.complete);
    assert!(report.read.facts.is_empty());
    assert!(report.matches.left_out);
    assert!(!report.matches.folders);
    assert_eq!(report.matches.entries.entries(), vec![top, middle]);
    assert_eq!(
        report.unmatched.as_ref().unwrap().entries(),
        vec![absent.to_owned()]
    );
}
