use super::{Dependencies, scan::records};
use crate::{
    Agent, Diagnostic, Error, Result, Timestamp,
    exclude::Guard,
    hex::hex,
    sources::{
        Fingerprint, KnownSource, RawSession,
        value::{diagnostic, fingerprint},
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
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
    omitted: Vec<String>,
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

fn read_titles(path: &Path, now_ms: Timestamp, guard: &Guard<'_>) -> Titles {
    let mut omitted = Vec::new();
    let mut names = BTreeMap::new();
    let status = records(path, now_ms, &mut |_, record| {
        if let (Some(id), Some(name)) = (record["id"].as_str(), record["thread_name"].as_str()) {
            if guard.lists_id(Agent::Codex, id) {
                omitted.push(id.to_owned());
                return Ok(true);
            }
            names.insert(
                id.to_owned(),
                (!name.trim().is_empty()).then(|| name.trim().to_owned()),
            );
        }
        Ok(true)
    });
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
    use super::{UNAVAILABLE_TITLE_MARK, hashed};
    use crate::{
        Agent, DiscoveryContext, resolve_roots,
        sources::{ParseOptions, jsonl::FileReader},
    };
    use std::{collections::BTreeMap, fs, sync::Arc};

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
}
