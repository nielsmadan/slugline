use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use slugline::{
    Agent, DiscoveryContext, Error, SessionKey, TailCursor, TailRead, discover, discover_agent,
    list_sessions, read_from_offset, read_session, resolve_roots,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const REQUIRED: [&str; 12] = [
    "antigravity",
    "antigravity_native",
    "claude",
    "codex",
    "cursor",
    "devin",
    "droid",
    "opencode",
    "pi",
    "origins",
    "tail_read",
    "diagnostics",
];

const HOME: &str = "{home}";

#[derive(Deserialize)]
struct UsageFixture {
    files: BTreeMap<String, Content>,
    sources: Vec<slugline::usage::UsageSource>,
    refused_sources: Vec<slugline::usage::UsageSource>,
    expect: Value,
    expect_refused: Value,
}

fn usage_fixture<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    let path = fixtures_dir().with_file_name("usage").join(name);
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

fn write_files(root: &Path, files: BTreeMap<String, Content>) {
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content.bytes()).unwrap();
    }
}

fn rooted(
    root: &Path,
    sources: Vec<slugline::usage::UsageSource>,
) -> Vec<slugline::usage::UsageSource> {
    sources
        .into_iter()
        .map(|source| slugline::usage::UsageSource {
            root: root.join(&source.root),
            ..source
        })
        .collect()
}

#[test]
fn native_usage_fixture() {
    let Some(fixture) = usage_fixture::<UsageFixture>("native.json") else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    write_files(&root, fixture.files);
    for (inputs, expect) in [
        (fixture.sources, fixture.expect),
        (fixture.refused_sources, fixture.expect_refused),
    ] {
        let sources = rooted(&root, inputs);
        let output = serde_json::to_value(slugline::usage::read_usage(&sources)).unwrap();
        matches(&expect, &output, root.to_str().unwrap(), "usage").unwrap();
        assert!(!output.to_string().contains("TRANSCRIPT_CANARY"));
    }
}

#[derive(Deserialize)]
struct ExclusionFixture {
    files: BTreeMap<String, Content>,
    links: BTreeMap<String, String>,
    sources: Vec<slugline::usage::UsageSource>,
    readable: BTreeSet<String>,
    valid: Vec<ExclusionCase>,
    invalid: Vec<InvalidList>,
}

#[derive(Deserialize)]
struct ExclusionCase {
    name: String,
    list: Value,
    excluded: Vec<String>,
    #[serde(default)]
    unread: Vec<String>,
    #[serde(default)]
    unmatched: Vec<String>,
}

#[derive(Deserialize)]
struct InvalidList {
    name: String,
    text: String,
}

#[test]
fn usage_exclusion_fixture() {
    let Some(fixture) = usage_fixture::<ExclusionFixture>("exclusions.json") else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    write_files(&home, fixture.files);
    for (link, target) in fixture.links {
        std::os::unix::fs::symlink(target, home.join(link)).unwrap();
    }
    let sources = rooted(&home, fixture.sources);
    let list = home.join("exclude.json");
    let relative = |path: &Path| path.strip_prefix(&home).unwrap().display().to_string();

    for case in fixture.valid {
        let text = case.list.to_string();
        fs::write(&list, text.replace(HOME, home.to_str().unwrap())).unwrap();
        let read = slugline::usage::read_usage_excluding(&sources, &list).unwrap();
        let report = slugline::usage::read_usage_with_exclusions(&sources, &list).unwrap();
        assert_eq!(
            serde_json::to_string(&report.read).unwrap(),
            serde_json::to_string(&read).unwrap(),
            "{}",
            case.name
        );
        let expected_unmatched: BTreeSet<String> = case
            .unmatched
            .iter()
            .map(|entry| entry.replace(HOME, home.to_str().unwrap()))
            .collect();
        let actual_unmatched: BTreeSet<String> = report
            .unmatched
            .as_ref()
            .unwrap()
            .entries()
            .into_iter()
            .collect();
        assert_eq!(actual_unmatched, expected_unmatched, "{}", case.name);
        assert_eq!(
            report.matches.left_out,
            !case.excluded.is_empty(),
            "{}",
            case.name
        );
        let mut skipped = Vec::new();
        for diagnostic in read.coverage.iter().flat_map(|c| &c.diagnostics) {
            assert_eq!(
                diagnostic.code,
                slugline::usage::UsageCode::Excluded,
                "{}",
                case.name
            );
            skipped.push(relative(diagnostic.source.as_deref().unwrap()));
        }
        skipped.sort();
        let mut excluded = case.excluded.clone();
        excluded.sort();
        assert_eq!(skipped, excluded, "{}", case.name);
        assert_eq!(read.complete, case.excluded.is_empty(), "{}", case.name);
        let facts: BTreeSet<_> = read.facts.iter().map(|f| relative(&f.source)).collect();
        let expected: BTreeSet<_> = fixture
            .readable
            .iter()
            .filter(|file| {
                let mut unread = case.excluded.iter().chain(&case.unread);
                !unread.any(|e| Path::new(file).starts_with(e))
            })
            .cloned()
            .collect();
        assert_eq!(facts, expected, "{}", case.name);
    }

    for case in fixture.invalid {
        fs::write(&list, &case.text).unwrap();
        let error = slugline::usage::read_usage_excluding(&sources, &list).unwrap_err();
        assert!(matches!(error, Error::InvalidArgument(_)), "{}", case.name);
    }
}

const OPS: [&str; 4] = ["discover", "list_sessions", "read_session", "tail_read"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema_version: u32,
    description: String,
    now_ms: i64,
    mtime_ms: u64,
    #[serde(default)]
    files: BTreeMap<String, Content>,
    #[serde(default)]
    databases: BTreeMap<String, Database>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Lines(Vec<Value>),
}

impl Content {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Text(text) => text.as_bytes().to_vec(),
            Self::Lines(lines) => lines
                .iter()
                .map(|line| match line {
                    Value::String(text) => format!("{text}\n"),
                    value => format!("{value}\n"),
                })
                .collect::<String>()
                .into_bytes(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Database {
    schema_sql: String,
    #[serde(default)]
    seed_sql: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    op: String,
    agent: Option<Agent>,
    key: Option<String>,
    path: Option<String>,
    #[serde(default)]
    steps: Vec<Step>,
    expect: Option<Value>,
}

fn previous() -> Value {
    json!("previous")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    append: Option<Content>,
    replace: Option<Content>,
    cursor: Option<TailCursor>,
    #[serde(default = "previous")]
    seed: Value,
    expect: Option<Value>,
    error: Option<String>,
}

fn error_code(error: &Error) -> &'static str {
    match error {
        Error::InvalidArgument(_) => "invalid_argument",
        Error::ResumeRejected => "resume_rejected",
        Error::OffsetOutOfBounds { .. } => "offset_out_of_bounds",
        Error::Io { .. } => "io",
        Error::Json(_) => "json",
        Error::Time(_) => "time",
        Error::Sqlite(_) => "sqlite",
        Error::Callback(_) => "callback",
        _ => "other",
    }
}

fn set_mtime(path: &Path, mtime_ms: u64) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_millis(mtime_ms))
        .unwrap();
}

fn write(path: &Path, content: &Content, mtime_ms: u64) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content.bytes()).unwrap();
    set_mtime(path, mtime_ms);
}

fn append(path: &Path, content: &Content, mtime_ms: u64) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(&content.bytes())
        .unwrap();
    set_mtime(path, mtime_ms);
}

fn build(home: &Path, fixture: &Fixture) {
    for (relative, content) in &fixture.files {
        write(&home.join(relative), content, fixture.mtime_ms);
    }
    for (relative, database) in &fixture.databases {
        let path = home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(&database.schema_sql).unwrap();
        connection.execute_batch(&database.seed_sql).unwrap();
        connection.close().unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let file = PathBuf::from(format!("{}{suffix}", path.display()));
            if file.exists() {
                set_mtime(&file, fixture.mtime_ms);
            }
        }
    }
}

fn unordered(key: &str) -> bool {
    matches!(key, "diagnostics" | "advisories")
}

fn matches(expected: &Value, actual: &Value, home: &str, at: &str) -> Result<(), String> {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            for (key, value) in expected {
                let at = format!("{at}.{key}");
                let found = actual
                    .get(key)
                    .ok_or_else(|| format!("{at}: missing in actual"))?;
                if unordered(key)
                    && let (Value::Array(want), Value::Array(got)) = (value, found)
                {
                    unordered_matches(want, got, home, &at)?;
                } else {
                    matches(value, found, home, &at)?;
                }
            }
            Ok(())
        }
        (Value::Array(expected), Value::Array(actual)) => {
            if expected.len() != actual.len() {
                return Err(format!(
                    "{at}: expected {} items, found {}: {}",
                    expected.len(),
                    actual.len(),
                    Value::Array(actual.clone())
                ));
            }
            for (index, (want, got)) in expected.iter().zip(actual).enumerate() {
                matches(want, got, home, &format!("{at}[{index}]"))?;
            }
            Ok(())
        }
        (Value::String(expected), Value::String(actual)) => {
            let expected = expected.replace(HOME, home);
            if expected == *actual {
                Ok(())
            } else {
                Err(format!("{at}: expected {expected:?}, found {actual:?}"))
            }
        }
        _ if expected == actual => Ok(()),
        _ => Err(format!("{at}: expected {expected}, found {actual}")),
    }
}

fn unordered_matches(want: &[Value], got: &[Value], home: &str, at: &str) -> Result<(), String> {
    fn assign(want: &[Value], got: &[Value], used: &mut Vec<bool>, home: &str) -> bool {
        let Some((first, rest)) = want.split_first() else {
            return true;
        };
        for index in 0..got.len() {
            if !used[index] && matches(first, &got[index], home, "").is_ok() {
                used[index] = true;
                if assign(rest, got, used, home) {
                    return true;
                }
                used[index] = false;
            }
        }
        false
    }
    if want.len() == got.len() && assign(want, got, &mut vec![false; got.len()], home) {
        Ok(())
    } else {
        Err(format!(
            "{at}: expected (in any order) {}, found {}",
            Value::Array(want.to_vec()),
            Value::Array(got.to_vec())
        ))
    }
}

fn check(name: &str, expected: Option<&Value>, actual: &Value, home: &str) {
    let expected = expected.unwrap_or_else(|| panic!("{name}: missing expect"));
    if let Err(message) = matches(expected, actual, home, "$") {
        panic!("{name}: {message}\nactual: {actual:#}");
    }
}

fn run_tail(name: &str, case: &Case, home: &Path, now_ms: i64, mtime_ms: u64) {
    let agent = case
        .agent
        .unwrap_or_else(|| panic!("{name}: missing agent"));
    let path = home.join(case.path.as_deref().expect("tail_read needs a path"));
    assert!(!case.steps.is_empty(), "{name}: no steps");
    let mut last: Option<TailRead> = None;
    for (index, step) in case.steps.iter().enumerate() {
        let name = format!("{name} step {index}");
        if let Some(content) = &step.replace {
            write(&path, content, mtime_ms);
        }
        if let Some(content) = &step.append {
            append(&path, content, mtime_ms);
        }
        let cursor = step.cursor.clone().unwrap_or_else(|| {
            last.as_ref()
                .map_or_else(TailCursor::default, |read| read.next_cursor.clone())
        });
        let seed = match &step.seed {
            Value::Null => None,
            Value::String(choice) if choice == "previous" => {
                last.as_ref().map(|read| read.session.clone())
            }
            other => panic!("{name}: unknown seed {other}"),
        };
        let result = read_from_offset(agent, &path, &cursor, seed.as_ref(), now_ms);
        match (&step.error, result) {
            (Some(code), Err(error)) => assert_eq!(error_code(&error), code, "{name}: {error}"),
            (Some(code), Ok(read)) => panic!("{name}: expected {code}, read {read:?}"),
            (None, Err(error)) => panic!("{name}: {error}"),
            (None, Ok(read)) => {
                let actual = serde_json::to_value(&read).unwrap();
                check(
                    &name,
                    step.expect.as_ref(),
                    &actual,
                    &home.to_string_lossy(),
                );
                if let Some(earlier) = &last {
                    assert_eq!(read.file_identity, earlier.file_identity, "{name}");
                }
                last = Some(read);
            }
        }
    }
}

fn raw_json(discovery: &slugline::Discovery) -> Value {
    let mut sessions: Vec<_> = discovery.sessions.iter().collect();
    sessions.sort_by(|a, b| a.key.cmp(&b.key));
    json!({
        "sessions": sessions
            .iter()
            .map(|raw| json!({"key": raw.key, "source": raw.source}))
            .collect::<Vec<_>>(),
        "diagnostics": discovery.diagnostics,
        "advisories": discovery.advisories,
        "complete_agents": discovery.complete_agents,
    })
}

#[derive(Default)]
struct Coverage {
    ops: BTreeSet<String>,
    read_agents: BTreeSet<Agent>,
    tail_agents: BTreeSet<Agent>,
}

fn run_fixture(stem: &str, fixture: &Fixture, coverage: &mut Coverage) {
    assert_eq!(fixture.schema_version, slugline::SCHEMA_VERSION, "{stem}");
    assert!(!fixture.description.is_empty(), "{stem}: no description");
    assert!(!fixture.cases.is_empty(), "{stem}: no cases");
    let names: BTreeSet<_> = fixture.cases.iter().map(|case| &case.name).collect();
    assert_eq!(names.len(), fixture.cases.len(), "{stem}: duplicate names");
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    build(home, fixture);
    let ctx = DiscoveryContext::new(
        resolve_roots(home, &BTreeMap::new()).unwrap(),
        fixture.now_ms,
    );
    let home_text = home.to_string_lossy();
    for case in &fixture.cases {
        let name = format!("{stem}/{}", case.name);
        assert!(OPS.contains(&case.op.as_str()), "{name}: unknown op");
        coverage.ops.insert(case.op.clone());
        let actual = match case.op.as_str() {
            "discover" => raw_json(
                &case
                    .agent
                    .map_or_else(|| discover(&ctx), |agent| discover_agent(&ctx, agent))
                    .unwrap(),
            ),
            "list_sessions" => serde_json::to_value(list_sessions(&ctx).unwrap()).unwrap(),
            "read_session" => {
                let key: SessionKey = case
                    .key
                    .as_deref()
                    .expect("read_session key")
                    .parse()
                    .unwrap();
                coverage.read_agents.insert(key.agent);
                serde_json::to_value(read_session(&ctx, &key).unwrap()).unwrap()
            }
            _ => {
                coverage.tail_agents.extend(case.agent);
                run_tail(&name, case, home, fixture.now_ms, fixture.mtime_ms);
                continue;
            }
        };
        check(&name, case.expect.as_ref(), &actual, &home_text);
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/fixtures")
}

#[test]
fn every_spec_fixture_passes() {
    let dir = fixtures_dir();
    if !dir.is_dir() {
        assert_ne!(
            std::env::var("SLUGLINE_REQUIRE_FIXTURES").as_deref(),
            Ok("1"),
            "spec fixtures are required but {} is missing",
            dir.display()
        );
        eprintln!("skipping conformance: {} is absent", dir.display());
        return;
    }
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let mut coverage = Coverage::default();
    let mut ran = BTreeSet::new();
    for path in paths {
        assert!(
            path.extension().is_some_and(|x| x == "json"),
            "unexpected file in spec/fixtures: {}",
            path.display()
        );
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let fixture: Fixture = serde_json::from_reader(File::open(&path).unwrap())
            .unwrap_or_else(|e| panic!("{stem}: {e}"));
        run_fixture(&stem, &fixture, &mut coverage);
        ran.insert(stem);
    }
    let missing: Vec<_> = REQUIRED
        .iter()
        .filter(|name| !ran.contains(**name))
        .collect();
    assert!(missing.is_empty(), "missing fixtures: {missing:?}");
    assert_eq!(
        coverage.ops,
        OPS.iter().map(|op| (*op).to_owned()).collect()
    );
    assert_eq!(coverage.read_agents, Agent::ALL.into());
    assert_eq!(coverage.tail_agents, Agent::ALL.into());
}

#[test]
fn matcher_treats_objects_as_subsets_and_arrays_exactly() {
    let actual =
        json!({"a": 1, "b": [1, 2], "s": "/h/x", "diagnostics": [{"code": "x"}, {"code": "y"}]});
    assert!(matches(&json!({"a": 1}), &actual, "/h", "$").is_ok());
    assert!(matches(&json!({"s": "{home}/x"}), &actual, "/h", "$").is_ok());
    assert!(matches(&json!({"b": [1]}), &actual, "/h", "$").is_err());
    assert!(matches(&json!({"c": null}), &actual, "/h", "$").is_err());
    assert!(
        matches(
            &json!({"diagnostics": [{"code": "y"}, {"code": "x"}]}),
            &actual,
            "/h",
            "$"
        )
        .is_ok()
    );
    assert!(matches(&json!({"diagnostics": [{"code": "y"}]}), &actual, "/h", "$").is_err());
}
