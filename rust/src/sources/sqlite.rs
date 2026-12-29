//! Private snapshots of agent SQLite databases.
//!
//! An agent database is never opened in place: its file and WAL are copied into a private `0700`
//! temporary directory, and the copy is rejected if any sidecar changed during the copy.

use super::{
    DiscoveryLookup, Fingerprint, KnownSource, ParseOptions, PrivateSnapshot, RawSession,
    value::{fingerprint, io},
};
use crate::{
    Agent, DiscoveryContext, Error, Result, SessionKey,
    exclude::{Guard, source_identity},
    hex::hex,
};
use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

/// The database file and its `-wal`, `-shm` and `-journal` sidecars, in that order.
pub fn dependencies(database: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm", "-journal"]
        .map(|suffix| {
            let mut path = database.as_os_str().to_owned();
            path.push(suffix);
            PathBuf::from(path)
        })
        .into()
}

fn stamp(meta: &fs::Metadata) -> [i128; 7] {
    [
        meta.dev().into(),
        meta.ino().into(),
        meta.len().into(),
        meta.mtime().into(),
        meta.mtime_nsec().into(),
        meta.ctime().into(),
        meta.ctime_nsec().into(),
    ]
}

pub(crate) fn regular(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(m)),
        Ok(_) => Err(Error::InvalidArgument(
            "SQLite dependency is not a regular file".into(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(path, e)),
    }
}

struct Captured {
    path: PathBuf,
    file: Option<File>,
    stamp: Option<[i128; 7]>,
}

const CHANGED_CAPTURE: &str = "SQLite source changed during capture";
const CHANGED_COPY: &str = "SQLite source changed during copy";

fn capture(path: &Path) -> Result<Captured> {
    let before = regular(path)?.map(|m| stamp(&m));
    let file = if before.is_some() {
        let file = File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::InvalidArgument(CHANGED_CAPTURE.into())
            } else {
                io(path, e)
            }
        })?;
        let meta = file.metadata().map_err(|e| io(path, e))?;
        if !meta.is_file() || Some(stamp(&meta)) != before {
            return Err(Error::InvalidArgument(CHANGED_CAPTURE.into()));
        }
        Some(file)
    } else {
        None
    };
    Ok(Captured {
        path: path.into(),
        file,
        stamp: before,
    })
}

fn unchanged(captured: &Captured) -> Result<bool> {
    let path = regular(&captured.path)?.map(|m| stamp(&m));
    let handle = captured
        .file
        .as_ref()
        .map(|f| f.metadata().map(|m| stamp(&m)))
        .transpose()
        .map_err(|e| io(&captured.path, e))?;
    Ok(path == captured.stamp && handle == captured.stamp)
}

#[cfg(test)]
type Hook = Box<dyn FnOnce()>;

#[cfg(test)]
thread_local! {
    pub(super) static BEFORE_COPY: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn copy_captured(
    source: &Path,
    handle: Option<&File>,
    target: &Path,
    length: u64,
) -> Result<()> {
    let count = if let Some(file) = handle {
        let mut output = File::create_new(target).map_err(|e| io(target, e))?;
        std::io::copy(&mut file.take(length.saturating_add(1)), &mut output)
    } else {
        fs::copy(source, target)
    }
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::InvalidArgument(CHANGED_COPY.into())
        } else {
            io(target, e)
        }
    })?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o600)).map_err(|e| io(target, e))?;
    if count != length {
        return Err(Error::InvalidArgument(CHANGED_COPY.into()));
    }
    Ok(())
}

// Hash the resolved path so validation catches a parent symlink retargeted after capture.
fn snapshot_prefix(database: &Path) -> Result<String> {
    let path = source_identity(&std::path::absolute(database).map_err(|e| io(database, e))?)?;
    let digest = hex(Sha256::digest(path.as_os_str().as_encoded_bytes()));
    Ok(format!("slugline-snapshot-{digest}-"))
}

pub(crate) fn private_snapshot(directory: tempfile::TempDir) -> Result<PrivateSnapshot> {
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .map_err(|e| io(directory.path(), e))?;
    Ok(PrivateSnapshot {
        database: directory.path().join("snapshot.db"),
        directory,
    })
}

pub(crate) fn snapshot_matches(snapshot: &PrivateSnapshot, database: &Path) -> bool {
    snapshot
        .directory
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| snapshot_prefix(database).is_ok_and(|prefix| name.starts_with(&prefix)))
}

fn attempt(
    database: &Path,
    staging: Option<&Path>,
    guard: Option<&Guard<'_>>,
    copied: &mut dyn FnMut() -> Result<()>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    if let Some(guard) = guard {
        guard.refresh_paths();
        if hidden_store(guard, database, staging) {
            return Err(guard.excluded());
        }
        if let Some(staging) = staging {
            check_staging(staging)?;
        }
    }
    let paths = dependencies(database);
    let prefix = snapshot_prefix(database)?;
    let before = fingerprint(&paths)?;
    let captured = paths
        .iter()
        .map(|p| capture(p))
        .collect::<Result<Vec<_>>>()?;
    if captured[0].file.is_none() {
        return Err(Error::InvalidArgument("SQLite database is missing".into()));
    }
    if captured[3].stamp.is_some_and(|s| s[2] != 0) {
        return Err(Error::InvalidArgument(
            "SQLite rollback journal requires recovery".into(),
        ));
    }
    if fingerprint(&paths)? != before {
        return Err(Error::InvalidArgument(CHANGED_CAPTURE.into()));
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    let directory = staging
        .map_or_else(|| builder.tempdir(), |staging| builder.tempdir_in(staging))
        .map_err(|e| io(database, e))?;
    let snapshot = private_snapshot(directory)?;
    let destinations = dependencies(&snapshot.database);
    if let Some(guard) = guard
        && guard.hides_any(&destinations)
    {
        return Err(guard.excluded());
    }
    #[cfg(test)]
    if let Some(hook) = BEFORE_COPY.take() {
        hook();
    }
    for (source, target) in captured.iter().zip(&destinations).take(2) {
        if let (Some(file), Some(meta)) = (&source.file, source.stamp) {
            let length = u64::try_from(meta[2])
                .map_err(|_| Error::InvalidArgument("SQLite file is too large".into()))?;
            copy_captured(&source.path, guard.map(|_| file), target, length)?;
        }
    }
    copied()?;
    let after = captured.iter().map(unchanged).collect::<Result<Vec<_>>>()?;
    if after.iter().any(|same| !same)
        || fingerprint(&paths)? != before
        || snapshot_prefix(database)? != prefix
    {
        return Err(Error::InvalidArgument(CHANGED_COPY.into()));
    }
    Ok((Arc::new(snapshot), before))
}

fn snapshot_with(
    database: &Path,
    staging: Option<&Path>,
    guard: Option<&Guard<'_>>,
    copied: &mut dyn FnMut() -> Result<()>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    match attempt(database, staging, guard, copied) {
        Err(err @ Error::Excluded(_)) => Err(err),
        Err(_) => attempt(database, staging, guard, copied),
        ok => ok,
    }
}

/// Copies `database` and any WAL into a private temporary directory, retrying once on failure.
/// Returns the snapshot and the source fingerprint.
pub fn snapshot(database: &Path) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    snapshot_with(database, None, None, &mut || Ok(()))
}

/// Like [`snapshot`], but creates the private directory inside `staging`, which must be a `0700`
/// directory.
pub fn snapshot_in(database: &Path, staging: &Path) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    check_staging(staging)?;
    snapshot_with(database, Some(staging), None, &mut || Ok(()))
}

fn check_staging(staging: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(staging).map_err(|e| io(staging, e))?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Error::InvalidArgument(
            "snapshot staging must be a private directory".into(),
        ));
    }
    Ok(())
}

pub(crate) fn transient_change(err: &Error) -> bool {
    matches!(
        err,
        Error::InvalidArgument(message)
            if message == CHANGED_CAPTURE || message == CHANGED_COPY
    )
}

pub(crate) fn guarded_snapshot(
    database: &Path,
    staging: Option<&Path>,
    guard: &Guard<'_>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    if guard.exclusions().is_empty() {
        return snapshot_at(database, staging);
    }
    snapshot_with(database, staging, Some(guard), &mut || Ok(()))
}

pub(crate) fn snapshot_at(
    database: &Path,
    staging: Option<&Path>,
) -> Result<(Arc<PrivateSnapshot>, Fingerprint)> {
    staging.map_or_else(
        || snapshot(database),
        |staging| snapshot_in(database, staging),
    )
}

/// Opens the private snapshot read-write and sets `trusted_schema=OFF` and `query_only=ON`.
pub fn open(snapshot: &PrivateSnapshot) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        &snapshot.database,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(std::time::Duration::from_millis(100))?;
    connection.execute_batch(
        "PRAGMA trusted_schema=OFF; SELECT count(*) FROM sqlite_schema; PRAGMA query_only=ON;",
    )?;
    for path in dependencies(&snapshot.database) {
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| io(&path, e))?;
        }
    }
    Ok(connection)
}

pub(crate) fn require_full_read(agent: Agent, options: &ParseOptions) -> Result<()> {
    if options.start_offset > 0 {
        return Err(Error::InvalidArgument(format!(
            "{agent} sessions cannot be read from a byte offset"
        )));
    }
    if options.start_line > 0
        || options.start_index > 0
        || options.start_malformed > 0
        || options.seed_session.is_some()
    {
        return Err(Error::InvalidArgument(
            "resume counters and seed session require a nonzero start offset".into(),
        ));
    }
    Ok(())
}

pub(crate) fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>> {
    Ok(connection
        .prepare("SELECT name FROM pragma_table_info(?)")?
        .query_map([table], |row| row.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

pub(crate) fn table_exists(connection: &Connection, table: &str) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?",
        [table],
        |row| row.get::<_, i64>(0),
    )? != 0)
}

pub(crate) fn optional(columns: &BTreeSet<String>, name: &str) -> String {
    if columns.contains(name) {
        name.into()
    } else {
        "NULL".into()
    }
}

pub(crate) fn require(columns: &BTreeSet<String>, names: &[&str], label: &str) -> Result<()> {
    if names.iter().all(|name| columns.contains(*name)) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!(
            "{label} has an unsupported schema"
        )))
    }
}

pub(crate) fn key_value(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(number) => number.into(),
        ValueRef::Real(number) => {
            serde_json::Number::from_f64(number).map_or(Value::Null, Value::Number)
        }
        ValueRef::Text(text) => String::from_utf8_lossy(text).into(),
        ValueRef::Blob(blob) => json!({ "blob": hex(Sha256::digest(blob)) }),
    }
}

fn hash_bytes(hasher: &mut Sha256, tag: u8, bytes: &[u8]) {
    hasher.update([tag]);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(crate) fn hash_row(hasher: &mut Sha256, tag: u8, row: &Row<'_>, count: usize) -> Result<()> {
    hasher.update([tag]);
    for column in 0..count {
        match row.get_ref(column)? {
            ValueRef::Null => hasher.update([0]),
            ValueRef::Integer(number) => {
                hasher.update([1]);
                hasher.update(number.to_le_bytes());
            }
            ValueRef::Real(number) => {
                hasher.update([2]);
                hasher.update(number.to_bits().to_le_bytes());
            }
            ValueRef::Text(bytes) => hash_bytes(hasher, 3, bytes),
            ValueRef::Blob(bytes) => hash_bytes(hasher, 4, bytes),
        }
    }
    Ok(())
}

pub(crate) fn hash_full_row(hasher: &mut Sha256, tag: u8, row: &Row<'_>) -> Result<()> {
    hash_row(hasher, tag, row, row.as_ref().column_count())
}

pub(crate) fn source_name(path: &Path, id: &str) -> String {
    format!("{}#session={id}", path.to_string_lossy())
}

pub(crate) fn change_fingerprint(key: &Value) -> Result<Fingerprint> {
    Ok(Fingerprint {
        signature: hex(Sha256::digest(serde_json::to_string(key)?)),
        title_mark: None,
    })
}

pub(crate) fn hidden_store(guard: &Guard<'_>, database: &Path, staging: Option<&Path>) -> bool {
    if guard.exclusions().is_empty() {
        return false;
    }
    guard.hides_any(&dependencies(database)) | guard.hides(staging.unwrap_or(&std::env::temp_dir()))
}

pub(crate) struct Reader {
    pub(crate) bound: DiscoveryContext,
    pub(crate) staging: Option<PathBuf>,
    pub(crate) agent: Agent,
}

impl Reader {
    fn path(&self) -> &Path {
        match self.agent {
            Agent::Devin => &self.bound.roots.devin_sessions_db,
            Agent::Opencode => &self.bound.roots.opencode_db,
            _ => unreachable!(),
        }
    }

    fn validate(&self, raw: &RawSession, guard: &Guard<'_>) -> Result<()> {
        if guard.exclusions().is_empty() {
            return Ok(());
        }
        let path = self.path();
        let hidden = guard.hides_any(&dependencies(path));
        guard.check_raw(raw)?;
        if hidden {
            return Err(Error::Excluded(guard.met().entries));
        }
        if raw.key.agent != self.agent
            || raw.dependencies != dependencies(path)
            || raw.source != source_name(path, &raw.key.id)
            || raw
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| !snapshot_matches(snapshot, path))
        {
            return Err(Error::InvalidArgument("invalid database session".into()));
        }
        Ok(())
    }

    pub(crate) fn drifted(&self, raw: &RawSession) -> bool {
        !self.bound.exclusions().is_empty()
            && Guard::new(&self.bound)
                .and_then(|guard| self.validate(raw, &guard))
                .is_err()
    }

    pub(crate) fn snapshot_for(
        &self,
        raw: &RawSession,
        guard: &Guard<'_>,
    ) -> Result<Arc<PrivateSnapshot>> {
        self.validate(raw, guard)?;
        match &raw.snapshot {
            Some(snapshot) => Ok(Arc::clone(snapshot)),
            None => Ok(guarded_snapshot(database_of(raw)?, self.staging.as_deref(), guard)?.0),
        }
    }

    pub(crate) fn grouped<'a>(
        &self,
        sessions: &[&'a RawSession],
        guard: &Guard<'_>,
    ) -> Result<Vec<(Arc<PrivateSnapshot>, Vec<&'a RawSession>)>> {
        for raw in sessions {
            self.validate(raw, guard)?;
        }
        let mut fresh = BTreeMap::<PathBuf, Arc<PrivateSnapshot>>::new();
        let mut groups = BTreeMap::<PathBuf, (Arc<PrivateSnapshot>, Vec<&'a RawSession>)>::new();
        for raw in sessions {
            let snapshot = if let Some(snapshot) = &raw.snapshot {
                Arc::clone(snapshot)
            } else {
                let database = database_of(raw)?;
                if let Some(snapshot) = fresh.get(database) {
                    Arc::clone(snapshot)
                } else {
                    let snapshot = guarded_snapshot(database, self.staging.as_deref(), guard)?.0;
                    fresh.insert(database.clone(), Arc::clone(&snapshot));
                    snapshot
                }
            };
            groups
                .entry(snapshot.database.clone())
                .or_insert_with(|| (Arc::clone(&snapshot), Vec::new()))
                .1
                .push(raw);
        }
        Ok(groups.into_values().collect())
    }
}

fn database_of(raw: &RawSession) -> Result<&PathBuf> {
    raw.dependencies.first().ok_or_else(|| {
        Error::InvalidArgument(format!(
            "{} source has no database dependency",
            raw.key.agent
        ))
    })
}

pub(crate) fn unlisted(column: &str) -> String {
    format!(
        "({column} IS NULL OR {column} COLLATE NOCASE NOT IN (SELECT value FROM json_each(?1)))"
    )
}

pub(crate) fn visible(column: &str) -> String {
    format!(
        "{} AND (?2 IS NULL OR {column} COLLATE BINARY=?2)",
        unlisted(column)
    )
}

pub(crate) fn record_ids(
    connection: &Connection,
    table: &str,
    column: &str,
    agent: Agent,
    guard: &Guard<'_>,
    target: Option<&str>,
) -> Result<()> {
    let hidden = guard.ids(agent);
    if hidden == "[]" {
        return Ok(());
    }
    let sql = format!(
        "SELECT {column} FROM {table}
                     WHERE {column} COLLATE NOCASE IN (SELECT value FROM json_each(?1))
                     AND (?2 IS NULL OR {column} COLLATE BINARY=?2)"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query((hidden, target))?;
    while let Some(row) = rows.next()? {
        guard.lists_id(agent, &row.get::<_, String>(0)?);
    }
    Ok(())
}

pub(crate) fn row_values(row: &Row<'_>) -> std::result::Result<Vec<Value>, rusqlite::Error> {
    (1..row.as_ref().column_count())
        .map(|column| row.get_ref(column).map(key_value))
        .collect::<std::result::Result<Vec<_>, _>>()
}

pub(crate) fn aggregates(
    connection: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<BTreeMap<String, Value>> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query(params)?;
    let mut found = BTreeMap::new();
    while let Some(row) = rows.next()? {
        if let ValueRef::Text(session) = row.get_ref(0)? {
            found.insert(
                String::from_utf8_lossy(session).into_owned(),
                Value::Array(row_values(row)?),
            );
        }
    }
    Ok(found)
}

pub(crate) struct Store<'a> {
    pub(crate) agent: Agent,
    pub(crate) path: &'a Path,
    pub(crate) dependencies: &'a [PathBuf],
    pub(crate) snapshot: &'a Arc<PrivateSnapshot>,
}

/// Builds the raw sessions of one discovered database.
///
/// A session keeps no snapshot when the lookup reuses it and, if the lookup verifies contents,
/// its content hash (computed in one batch by `content_hashes` on the discovery connection) still
/// matches.
pub(crate) fn raw_sessions(
    found: &[(String, Fingerprint)],
    lookup: Option<&dyn DiscoveryLookup>,
    store: &Store<'_>,
    content_hashes: impl FnOnce(&BTreeSet<&str>) -> Result<BTreeMap<String, String>>,
) -> Vec<RawSession> {
    let key = |id: &str| SessionKey {
        agent: store.agent,
        id: id.into(),
    };
    let candidates: BTreeSet<&str> = lookup.map_or_else(BTreeSet::new, |lookup| {
        found
            .iter()
            .filter(|(id, fingerprint)| {
                let candidate = KnownSource {
                    key: key(id),
                    dependencies: store.dependencies.into(),
                    fingerprint: fingerprint.clone(),
                };
                lookup.reuse_snapshot(&source_name(store.path, id), &candidate)
            })
            .map(|(id, _)| id.as_str())
            .collect()
    });
    let verify = lookup.filter(|lookup| lookup.wants_content_verify());
    let hashes = match verify {
        Some(_) if !candidates.is_empty() => content_hashes(&candidates).unwrap_or_default(),
        _ => BTreeMap::new(),
    };
    found
        .iter()
        .map(|(id, fingerprint)| {
            let source = source_name(store.path, id);
            let reusable = candidates.contains(id.as_str())
                && verify.is_none_or(|lookup| {
                    hashes
                        .get(id)
                        .is_some_and(|hash| lookup.verify_content(&source, hash))
                });
            RawSession {
                key: key(id),
                source,
                dependencies: store.dependencies.into(),
                fingerprint: fingerprint.clone(),
                snapshot: (!reusable).then(|| Arc::clone(store.snapshot)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn copy_rejects_appends_and_truncations_after_capture() {
        for append in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("source.db");
            fs::write(&path, b"original").unwrap();
            let captured = capture(&path).unwrap();
            let writer = fs::OpenOptions::new()
                .append(append)
                .write(true)
                .open(&path)
                .unwrap();
            if append {
                std::io::Write::write_all(&mut &writer, b"appended").unwrap();
            } else {
                writer.set_len(2).unwrap();
            }
            let target = dir.path().join("private.db");
            let result = copy_captured(&path, captured.file.as_ref(), &target, 8);
            assert!(
                matches!(result, Err(Error::InvalidArgument(message)) if message == "SQLite source changed during copy")
            );
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!unchanged(&captured).unwrap());
        }
    }

    #[test]
    fn guarded_copy_uses_the_captured_file_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let hidden = dir.path().join("hidden.db");
        let target = dir.path().join("private.db");
        fs::write(&path, b"original").unwrap();
        fs::write(&hidden, b"replaced").unwrap();
        let captured = capture(&path).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(hidden, &path).unwrap();
        copy_captured(&path, captured.file.as_ref(), &target, 8).unwrap();
        assert_eq!(fs::read(target).unwrap(), b"original");
        assert!(unchanged(&captured).is_err());
    }

    #[test]
    fn a_guarded_snapshot_copies_the_captured_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let hidden = dir.path().join("hidden.db");
        let staging = dir.path().join("staging");
        fs::write(&path, b"original").unwrap();
        fs::write(&hidden, b"replaced").unwrap();
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_exclusions(crate::Exclusions::new(BTreeSet::new(), [hidden.clone()]).unwrap());
        let guard = Guard::new(&ctx).unwrap();
        let replaced = path.clone();
        BEFORE_COPY.set(Some(Box::new(move || {
            fs::remove_file(&replaced).unwrap();
            symlink(hidden, replaced).unwrap();
        })));
        let mut copies = Vec::new();
        let result = snapshot_with(&path, Some(&staging), Some(&guard), &mut || {
            let folder = fs::read_dir(&staging).unwrap().next().unwrap().unwrap();
            copies.push(fs::read(folder.path().join("snapshot.db")).unwrap());
            Ok(())
        });
        assert!(matches!(result, Err(Error::Excluded(_))));
        assert_eq!(copies, [b"original"]);
    }

    #[test]
    fn a_change_after_the_copy_rejects_the_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let result = attempt(&path, None, None, &mut || {
            db.execute("INSERT INTO events VALUES(2)", [])?;
            Ok(())
        });
        assert!(
            matches!(result, Err(Error::InvalidArgument(message)) if message == "SQLite source changed during copy")
        );
    }

    #[test]
    fn churn_retries_once_and_rejects_second_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let mut calls = 0;
        let result = snapshot_with(&path, None, None, &mut || {
            calls += 1;
            db.execute("INSERT INTO events VALUES(?)", [calls])?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_retry_checks_the_new_target_before_copying_it() {
        let dir = tempfile::tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let hidden = dir.path().join("hidden");
        let alias = dir.path().join("current");
        for folder in [&allowed, &hidden] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("db"), b"data").unwrap();
        }
        symlink(&allowed, &alias).unwrap();
        let ctx = DiscoveryContext::new(
            crate::resolve_roots(dir.path(), &BTreeMap::new()).unwrap(),
            0,
        )
        .with_exclusions(crate::Exclusions::new(BTreeSet::new(), [hidden.clone()]).unwrap());
        let guard = Guard::new(&ctx).unwrap();
        let mut calls = 0;
        let result = snapshot_with(&alias.join("db"), None, Some(&guard), &mut || {
            calls += 1;
            fs::remove_file(&alias).unwrap();
            symlink(&hidden, &alias).unwrap();
            Ok(())
        });
        assert!(matches!(result, Err(Error::Excluded(_))));
        assert_eq!(calls, 1);
        assert_eq!(&guard.met().entries, ctx.exclusions());
    }

    #[test]
    fn a_single_change_retries_with_new_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE events(value); INSERT INTO events VALUES(1);",
        )
        .unwrap();
        let mut calls = 0;
        let (copy, _) = snapshot_with(&path, None, None, &mut || {
            calls += 1;
            if calls == 1 {
                db.execute("INSERT INTO events VALUES(2)", [])?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            open(&copy)
                .unwrap()
                .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn journal_appearance_and_replacement_invalidate_capture() {
        for change in ["journal", "replacement", "shm"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("source.db");
            Connection::open(&path)
                .unwrap()
                .execute_batch("CREATE TABLE events(value);")
                .unwrap();
            let result = attempt(&path, None, None, &mut || {
                match change {
                    "journal" => fs::write(dependencies(&path)[3].clone(), b"journal").unwrap(),
                    "shm" => fs::write(dependencies(&path)[2].clone(), b"shared").unwrap(),
                    _ => {
                        let other = dir.path().join("replacement.db");
                        fs::copy(&path, &other).unwrap();
                        fs::rename(other, &path).unwrap();
                    }
                }
                Ok(())
            });
            assert!(result.is_err(), "{change}");
        }
    }

    #[test]
    fn staging_must_be_private_and_hosts_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE events(value);")
            .unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            snapshot_in(&path, &staging),
            Err(Error::InvalidArgument(_))
        ));
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        let (copy, _) = snapshot_in(&path, &staging).unwrap();
        assert!(copy.database.starts_with(&staging));
    }
}
