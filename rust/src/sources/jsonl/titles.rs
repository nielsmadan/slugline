use super::{
    Dependencies, compressed,
    scan::{Tally, decoded, open_regular, recent, records},
};
use crate::{
    Agent, Diagnostic, Error, Result, Timestamp,
    exclude::Guard,
    hex::hex,
    sources::{
        Fingerprint, KnownSource, RawSession,
        value::{diagnostic, fingerprint, io},
    },
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

/// The title mark of a Codex session discovered while its names could not be read and no
/// earlier mark was known: the [`hashed`] form of `unavailable`.
pub const UNAVAILABLE_TITLE_MARK: &str =
    "ba691ba042bcedd9a61a36f5969026bc95859dccdc7e47f24e6bce35673baf2f";

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: the number of upcoming Codex title reads on this thread that fail.
    pub static FAILING_TITLE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test hook: makes the next `count` Codex title reads on this thread fail.
#[cfg(any(test, feature = "test-hooks"))]
pub fn fail_title_reads(count: usize) {
    FAILING_TITLE_READS.set(count);
}

struct Titles {
    omitted: BTreeSet<String>,
    names: BTreeMap<String, Option<String>>,
    diagnostics: Vec<Diagnostic>,
    recheck: bool,
}

impl Titles {
    fn unavailable(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.code == "source_unavailable")
    }

    fn mark(&self, id: &str) -> String {
        hashed(
            &self
                .names
                .get(id)
                .cloned()
                .flatten()
                .map_or_else(|| "none".into(), |title| format!("some:{title}")),
        )
    }
}

fn unreadable(path: &Path) -> Diagnostic {
    diagnostic(
        Agent::Codex,
        path,
        "source_unavailable",
        "Session names could not be read; unchanged sessions keep their titles and reparsed sessions may lack titles until the index is readable",
    )
}

#[derive(Deserialize)]
struct RowId {
    #[serde(default)]
    id: Option<String>,
}

enum FilteredRow {
    Skip(String),
    Record(Value),
}

// Check the row's id via serde's derived struct (which skips thread_name without building it)
// before deserializing the full record for unlisted rows.
fn parse_filtered<'a>(
    bytes: &'a [u8],
    guard: &Guard<'_>,
    parse_record: impl FnOnce(&'a str) -> serde_json::Result<Value>,
) -> std::result::Result<FilteredRow, ()> {
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    if !text.trim_start().starts_with('{') {
        return Err(());
    }
    let row: RowId = serde_json::from_str(text).map_err(|_| ())?;
    if let Some(id) = row.id
        && guard.lists_id(Agent::Codex, &id)
    {
        return Ok(FilteredRow::Skip(id));
    }
    let record = parse_record(text).map_err(|_| ())?;
    if record.is_object() {
        Ok(FilteredRow::Record(record))
    } else {
        Err(())
    }
}

fn insert_title(names: &mut BTreeMap<String, Option<String>>, record: &Value) {
    if let (Some(id), Some(name)) = (record["id"].as_str(), record["thread_name"].as_str()) {
        names.insert(
            id.to_owned(),
            (!name.trim().is_empty()).then(|| name.trim().to_owned()),
        );
    }
}

fn scan_filtered_titles(
    path: &Path,
    now_ms: Timestamp,
    guard: &Guard<'_>,
    omitted: &mut BTreeSet<String>,
    names: &mut BTreeMap<String, Option<String>>,
) -> Result<Tally> {
    let file = open_regular(path)?;
    let metadata = file.metadata().map_err(|e| io(path, e))?;
    let is_recent = recent(&metadata, now_ms) && !compressed(path);
    let mut reader = decoded(path, &file)?;
    let mut bytes = Vec::new();
    let mut malformed = 0_u64;
    let mut invalid_tail = false;
    let mut recheck = false;

    loop {
        bytes.clear();
        if reader
            .read_until(b'\n', &mut bytes)
            .map_err(|e| io(path, e))?
            == 0
        {
            break;
        }
        let terminated = bytes.last() == Some(&b'\n');
        if bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match parse_filtered(&bytes, guard, serde_json::from_str) {
            Ok(FilteredRow::Skip(id)) => {
                omitted.insert(id);
            }
            Ok(FilteredRow::Record(record)) => insert_title(names, &record),
            Err(()) if terminated => malformed += 1,
            Err(()) if is_recent => recheck = true,
            Err(()) => invalid_tail = true,
        }
    }
    Ok(Tally {
        malformed: malformed + u64::from(invalid_tail),
        recheck,
    })
}

fn read_titles(path: &Path, now_ms: Timestamp, guard: &Guard<'_>) -> Titles {
    let mut omitted = BTreeSet::new();
    let mut names = BTreeMap::new();
    let status = if guard.exclusions().has_session_ids_for(Agent::Codex) {
        scan_filtered_titles(path, now_ms, guard, &mut omitted, &mut names)
    } else {
        records(path, now_ms, &mut |_, record| {
            insert_title(&mut names, record);
            Ok(true)
        })
    };
    let recheck = status.as_ref().is_ok_and(|tally| tally.recheck);
    let diagnostic = match status {
        Ok(tally) if tally.malformed == 0 => None,
        Ok(_) => Some(diagnostic(
            Agent::Codex,
            path,
            "malformed_metadata",
            "Session names contain malformed records",
        )),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(unreadable(path)),
    };
    Titles {
        omitted,
        names,
        diagnostics: diagnostic.into_iter().collect(),
        recheck,
    }
}

/// Lowercase hex SHA-256 of a title mark's text.
pub fn hashed(title: &str) -> String {
    hex(Sha256::digest(title.as_bytes()))
}

type Memo = Option<(Fingerprint, Arc<Titles>)>;

pub(super) struct Names {
    path: PathBuf,
    now_ms: Timestamp,
    memo: Mutex<Memo>,
}

pub(super) struct Lookup {
    pub(super) title: Option<String>,
    pub(super) diagnostics: Vec<Diagnostic>,
    pub(super) recheck: bool,
}

pub(super) struct Marks {
    titles: Option<Arc<Titles>>,
    pub(super) advisories: Vec<Diagnostic>,
}

impl Marks {
    pub(super) fn sign(
        &self,
        base: &Fingerprint,
        id: &str,
        known: Option<&KnownSource>,
    ) -> Fingerprint {
        let mark = self.titles.as_ref().map_or_else(
            || {
                known
                    .filter(|known| known.key.id == id)
                    .and_then(|known| known.fingerprint.title_mark.clone())
                    .unwrap_or_else(|| UNAVAILABLE_TITLE_MARK.into())
            },
            |titles| titles.mark(id),
        );
        Fingerprint {
            signature: base.signature.clone(),
            title_mark: Some(mark),
        }
    }
}

impl Names {
    pub(super) const fn new(path: PathBuf, now_ms: Timestamp) -> Self {
        Self {
            path,
            now_ms,
            memo: Mutex::new(None),
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    fn memo(&self) -> std::sync::MutexGuard<'_, Memo> {
        self.memo.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn load(&self, guard: &Guard<'_>) -> Result<Arc<Titles>> {
        #[cfg(any(test, feature = "test-hooks"))]
        if FAILING_TITLE_READS.with(|left| left.replace(left.get().saturating_sub(1))) > 0 {
            return Err(Error::InvalidArgument(
                "synthetic title read failure".into(),
            ));
        }
        let names = std::slice::from_ref(&self.path);
        let signature = fingerprint(names)?;
        let cached = self
            .memo()
            .as_ref()
            .filter(|(old, _)| *old == signature)
            .map(|(_, titles)| Arc::clone(titles));
        if let Some(titles) = cached {
            for id in &titles.omitted {
                guard.lists_id(Agent::Codex, id);
            }
            return Ok(titles);
        }
        let titles = Arc::new(read_titles(&self.path, self.now_ms, guard));
        if fingerprint(names)? != signature {
            return Err(Error::InvalidArgument(
                "Session names changed during parsing".into(),
            ));
        }
        if !titles.unavailable() {
            *self.memo() = Some((signature, Arc::clone(&titles)));
        }
        Ok(titles)
    }

    pub(super) fn marks(&self, guard: &Guard<'_>) -> Marks {
        let read = || self.load(guard).ok().filter(|titles| !titles.unavailable());
        let titles = read().or_else(read);
        Marks {
            advisories: titles.as_ref().map_or_else(
                || vec![unreadable(&self.path)],
                |titles| titles.diagnostics.clone(),
            ),
            titles,
        }
    }

    pub(super) fn lookup(&self, id: &str, guard: &Guard<'_>) -> Lookup {
        self.load(guard).map_or_else(
            |_| Lookup {
                title: None,
                diagnostics: vec![unreadable(&self.path)],
                recheck: true,
            },
            |titles| Lookup {
                title: titles.names.get(id).cloned().flatten(),
                diagnostics: if titles.unavailable() {
                    titles.diagnostics.clone()
                } else {
                    Vec::new()
                },
                recheck: titles.recheck || titles.unavailable(),
            },
        )
    }
}

/// Reports drift if the signature changed since discovery or cannot be verified.
/// A title mark limits the check to the transcript. Otherwise all dependencies count.
pub fn drifted(raw: &RawSession) -> bool {
    let current = match raw.fingerprint.title_mark {
        Some(_) => Dependencies::of(raw)
            .map(|dependencies| fingerprint(std::slice::from_ref(dependencies.transcript))),
        None => Some(fingerprint(&raw.dependencies)),
    };
    !matches!(current, Some(Ok(current)) if current.signature == raw.fingerprint.signature)
}

#[cfg(test)]
mod tests {
    use super::{FilteredRow, UNAVAILABLE_TITLE_MARK, hashed, parse_filtered, read_titles};
    use crate::{
        Agent, DiscoveryContext, Exclusions, SessionKey,
        exclude::Guard,
        resolve_roots,
        sources::{
            ParseOptions,
            jsonl::{FileReader, scan::modified_ms},
        },
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        sync::Arc,
    };

    #[test]
    fn unavailable_mark_is_the_hash_of_unavailable() {
        assert_eq!(UNAVAILABLE_TITLE_MARK, hashed("unavailable"));
    }

    #[test]
    fn title_memo_reuses_final_map_and_tracks_revisions_and_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0);
        fs::create_dir_all(&ctx.roots.codex_sessions).unwrap();
        for id in ["one", "two"] {
            fs::write(
                ctx.roots.codex_sessions.join(format!("{id}.jsonl")),
                format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\"}}}}\n"),
            )
            .unwrap();
        }
        let names = &ctx.roots.codex_session_index;
        fs::write(names, "{\"id\":\"one\",\"thread_name\":\"earlier\"}\n{\"id\":\"one\",\"thread_name\":\"last\"}\n{\"id\":\"two\",\"thread_name\":\"title\"}\n{\"id\":\"two\",\"thread_name\":\" \"}\nmalformed\n").unwrap();
        let reader = FileReader::new(Agent::Codex, &ctx);
        let memo = || Arc::clone(&reader.names.as_ref().unwrap().memo().as_ref().unwrap().1);
        let parse = |raw| {
            reader
                .parse(raw, &ParseOptions::default(), None, &mut |_| Ok(()))
                .unwrap()
        };
        let discovery = reader.discover_with(&ctx, None).unwrap();
        let first = parse(&discovery.sessions[0]);
        let cached = memo();
        let second = parse(&discovery.sessions[1]);
        assert!(Arc::ptr_eq(&cached, &memo()));
        assert_eq!(first.session.title.as_deref(), Some("last"));
        assert_eq!(second.session.title, None);
        assert!(first.complete && second.complete);
        assert_eq!(discovery.diagnostics, []);
        assert_eq!(discovery.advisories.len(), 1);
        assert_eq!(discovery.advisories[0].code, "malformed_metadata");
        fs::write(names, "{\"id\":\"one\",\"thread_name\":\"revised\"}\n").unwrap();
        let revised = parse(&discovery.sessions[0]);
        assert_eq!(revised.session.title.as_deref(), Some("revised"));
        assert!(revised.complete);
        assert!(!Arc::ptr_eq(&cached, &memo()));
        fs::remove_file(names).unwrap();
        fs::create_dir(names).unwrap();
        let unavailable = parse(&discovery.sessions[0]);
        assert_eq!(unavailable.session.title, None);
        assert_eq!(unavailable.diagnostics[0].code, "source_unavailable");
        assert!(unavailable.recheck);
        assert!(!revised.recheck);
    }

    #[test]
    fn listed_and_malformed_codex_rows_stop_before_record_deserialization() {
        let dir = tempfile::tempdir().unwrap();
        let list = Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Codex,
                id: "secret".into(),
            }]),
            [],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(list.clone());
        let guard = Guard::new(&ctx).unwrap();

        for (line, expected_id) in [
            (r#"{"id":"secret","thread_name":"held title"}"#, "secret"),
            (r#"{"thread_name":"held title","id":"secret"}"#, "secret"),
            (r#"{"thread_name":"held title","id":"SECRET"}"#, "SECRET"),
            (
                r#"{"\u0069d":"secret","thread_name":"held title"}"#,
                "secret",
            ),
            (
                r#"{"id":"sec\u0072et","thread_name":"held title"}"#,
                "secret",
            ),
            (r#"{"id":"secret"}"#, "secret"),
        ] {
            let row = parse_filtered(line.as_bytes(), &guard, |_| {
                panic!("record must not be deserialized for listed row: {line}")
            });
            assert!(
                matches!(row, Ok(FilteredRow::Skip(ref id)) if id == expected_id),
                "unexpected result for {line}"
            );
        }
        assert_eq!(guard.met().entries, list);

        let guard = Guard::new(&ctx).unwrap();
        let malformed_rows: &[&[u8]] = &[
            br#"{"id":"secret","id":"visible","thread_name":"held title"}"#,
            br#"{"id":"visible","thread_name":"held title","id":"secret"}"#,
            br#"{"id":"secret","thread_name":broken}"#,
            br#"{"id":"secret","thread_name":"ok"} trailing"#,
            b"{\"id\":\"secret\",\"thread_name\":\"\xff\"}",
            br#"["secret"]"#,
            br#"["secret","held"]"#,
            b"[]",
            b"null",
        ];
        for bytes in malformed_rows {
            let row = parse_filtered(bytes, &guard, |_| {
                panic!("record must not be deserialized for malformed row")
            });
            assert!(row.is_err());
        }
        assert!(!guard.met().left_out);

        let visible = parse_filtered(
            br#"{"thread_name":"kept title","id":"visible"}"#,
            &guard,
            serde_json::from_str,
        );
        assert!(matches!(
            visible,
            Ok(FilteredRow::Record(ref record)) if record["thread_name"] == "kept title"
        ));
    }

    #[test]
    fn read_titles_handles_exclusions_key_order_malformed_and_recent_torn_tails() {
        let dir = tempfile::tempdir().unwrap();
        let list = Exclusions::new(
            BTreeSet::from([
                SessionKey {
                    agent: Agent::Codex,
                    id: "secret".into(),
                },
                SessionKey {
                    agent: Agent::Claude,
                    id: "claude-only".into(),
                },
            ]),
            [],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(list);
        let names = &ctx.roots.codex_session_index;
        fs::create_dir_all(names.parent().unwrap()).unwrap();
        fs::write(
            names,
            concat!(
                "\n   \n",
                "{\"thread_name\":\"held-before\",\"id\":\"secret\"}\n",
                "{\"id\":\"secret\",\"thread_name\":\"held-dup\"}\n",
                "{\"id\":\"SECRET\",\"thread_name\":\"held-after\"}\n",
                "{\"id\":\"claude-only\",\"thread_name\":\"kept-for-codex\"}\n",
                "{\"thread_name\":\" visible title \",\"id\":\"visible\"}\n",
                "{\"id\":\"visible\",\"thread_name\":null}\n",
                "{\"id\":\"cleared\",\"thread_name\":\"old\"}\n",
                "{\"id\":\"cleared\",\"thread_name\":\"  \"}\n",
                "{\"id\":\"unterminated\",\"thread_name\":\"tail ok\"}"
            ),
        )
        .unwrap();
        let guard = Guard::new(&ctx).unwrap();
        let titles = read_titles(names, 0, &guard);
        assert_eq!(
            titles.omitted,
            BTreeSet::from(["secret".to_owned(), "SECRET".to_owned()])
        );
        assert_eq!(
            titles.names,
            BTreeMap::from([
                ("claude-only".to_owned(), Some("kept-for-codex".to_owned())),
                ("visible".to_owned(), Some("visible title".to_owned())),
                ("cleared".to_owned(), None),
                ("unterminated".to_owned(), Some("tail ok".to_owned())),
            ])
        );
        assert_eq!(titles.diagnostics, []);
        assert!(!titles.recheck);
        assert_eq!(guard.met().entries.entries(), vec!["codex:secret"]);

        let claude_only_list = Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Claude,
                id: "secret".into(),
            }]),
            [],
        )
        .unwrap();
        let claude_only_ctx =
            DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0)
                .with_exclusions(claude_only_list);
        let claude_guard = Guard::new(&claude_only_ctx).unwrap();
        let claude_titles = read_titles(names, 0, &claude_guard);
        assert_eq!(
            claude_titles.names.get("secret").and_then(Option::as_deref),
            Some("held-dup")
        );
        assert!(!claude_guard.met().left_out);
    }

    #[test]
    fn read_titles_reports_duplicate_id_and_recent_or_old_torn_tails() {
        let dir = tempfile::tempdir().unwrap();
        let list = Exclusions::new(
            BTreeSet::from([SessionKey {
                agent: Agent::Codex,
                id: "secret".into(),
            }]),
            [],
        )
        .unwrap();
        let ctx = DiscoveryContext::new(resolve_roots(dir.path(), &BTreeMap::new()).unwrap(), 0)
            .with_exclusions(list);
        let names = &ctx.roots.codex_session_index;
        fs::create_dir_all(names.parent().unwrap()).unwrap();

        fs::write(
            names,
            concat!(
                "{\"id\":\"visible\",\"thread_name\":\"ok\"}\n",
                "{\"id\":\"secret\",\"id\":\"visible\",\"thread_name\":\"held\"}\n",
            ),
        )
        .unwrap();
        let dup_guard = Guard::new(&ctx).unwrap();
        let dup_titles = read_titles(names, 0, &dup_guard);
        assert_eq!(dup_titles.diagnostics[0].code, "malformed_metadata");
        assert_eq!(
            dup_titles.names,
            BTreeMap::from([("visible".to_owned(), Some("ok".to_owned()))])
        );
        assert!(!dup_guard.met().left_out);

        fs::write(
            names,
            "{\"id\":\"visible\",\"thread_name\":\"ok\"}\n{\"id\":\"secret\",\"thread_name\":\"torn",
        )
        .unwrap();
        let mtime = modified_ms(&fs::metadata(names).unwrap());
        let recent_guard = Guard::new(&ctx).unwrap();
        let recent_titles = read_titles(names, mtime + 1000, &recent_guard);
        assert!(recent_titles.recheck);
        assert_eq!(recent_titles.diagnostics, []);
        assert_eq!(
            recent_titles.names,
            BTreeMap::from([("visible".to_owned(), Some("ok".to_owned()))])
        );
        assert_eq!(recent_titles.omitted, BTreeSet::new());
        assert!(!recent_guard.met().left_out);

        let old_guard = Guard::new(&ctx).unwrap();
        let old_titles = read_titles(names, mtime + 700_000, &old_guard);
        assert!(!old_titles.recheck);
        assert_eq!(old_titles.diagnostics[0].code, "malformed_metadata");
        assert_eq!(
            old_titles.names,
            BTreeMap::from([("visible".to_owned(), Some("ok".to_owned()))])
        );
        assert_eq!(old_titles.omitted, BTreeSet::new());
        assert!(!old_guard.met().left_out);
    }
}
