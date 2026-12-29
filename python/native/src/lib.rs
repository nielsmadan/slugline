use pyo3::{create_exception, exceptions::PyException, prelude::*};
use serde::Serialize;
use slugline::{
    Agent, Diagnostic, DiscoveryContext, Error, RawSession, SCHEMA_VERSION, Session, SessionKey,
    TAIL_CHECK_BYTES, TailCursor,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

create_exception!(slugline._native, NativeError, PyException);

#[derive(Serialize)]
struct DiscoveryMeta {
    diagnostics: Vec<Diagnostic>,
    advisories: Vec<Diagnostic>,
    complete_agents: BTreeSet<Agent>,
}

#[derive(Serialize)]
struct LookupMeta {
    diagnostics: Vec<Diagnostic>,
    advisories: Vec<Diagnostic>,
    complete: bool,
}

#[derive(Serialize)]
struct ErrorDetails<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<String>,
}

#[pyclass(frozen, module = "slugline._native", name = "NativeRawSession")]
struct NativeRawSession {
    inner: RawSession,
}

#[pymethods]
impl NativeRawSession {
    #[getter]
    fn source(&self) -> &str {
        &self.inner.source
    }

    #[getter]
    fn dependencies(&self) -> Vec<PathBuf> {
        self.inner.dependencies.clone()
    }

    fn key_json(&self) -> PyResult<String> {
        to_json(&self.inner.key).map_err(|err| to_py_err(&err))
    }

    fn fingerprint_json(&self) -> PyResult<String> {
        to_json(&self.inner.fingerprint).map_err(|err| to_py_err(&err))
    }
}

const fn error_code(err: &Error) -> &'static str {
    match err {
        Error::InvalidArgument(_) => "invalid_argument",
        Error::ResumeRejected => "resume_rejected",
        Error::OffsetOutOfBounds { .. } => "offset_out_of_bounds",
        Error::Io { .. } => "io",
        Error::Json(_) => "json",
        Error::Time(_) => "time",
        Error::Sqlite(_) => "sqlite",
        Error::Callback(_) => "callback",
        _ => "unknown",
    }
}

fn to_py_err(err: &Error) -> PyErr {
    let code = error_code(err);
    let cause = err.source().map(ToString::to_string);
    let message = match err {
        Error::Json(_) | Error::Time(_) | Error::Sqlite(_) => cause
            .as_ref()
            .map_or_else(|| err.to_string(), |detail| format!("{err}: {detail}")),
        _ => err.to_string(),
    };
    let details = match err {
        Error::OffsetOutOfBounds { path, offset, len } => ErrorDetails {
            path: Some(path.to_string_lossy().into_owned()),
            offset: Some(*offset),
            length: Some(*len),
            kind: None,
            errno: None,
            cause,
        },
        Error::Io { path, source } => ErrorDetails {
            path: Some(path.to_string_lossy().into_owned()),
            offset: None,
            length: None,
            kind: Some(io_kind_name(source.kind())),
            errno: source.raw_os_error(),
            cause,
        },
        _ => ErrorDetails {
            path: None,
            offset: None,
            length: None,
            kind: None,
            errno: None,
            cause,
        },
    };
    let details_json = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());
    NativeError::new_err((code, message, details_json))
}

const fn io_kind_name(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::InvalidInput => "invalid_input",
        std::io::ErrorKind::InvalidData => "invalid_data",
        std::io::ErrorKind::IsADirectory => "is_a_directory",
        std::io::ErrorKind::Interrupted => "interrupted",
        std::io::ErrorKind::UnexpectedEof => "unexpected_eof",
        _ => "other",
    }
}

fn to_json<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(Error::Json)
}

fn parse_ctx(ctx_json: &str) -> Result<DiscoveryContext, Error> {
    serde_json::from_str(ctx_json).map_err(Error::Json)
}

fn parse_key(key_json: &str) -> Result<SessionKey, Error> {
    serde_json::from_str(key_json).map_err(Error::Json)
}

fn parse_agent(agent: &str) -> Result<Agent, Error> {
    agent.parse()
}

fn run_detached<T: Send>(
    py: Python<'_>,
    work: impl FnOnce() -> Result<T, Error> + Send,
) -> PyResult<T> {
    let outcome = py.detach(move || catch_unwind(AssertUnwindSafe(work)));
    match outcome {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(to_py_err(&err)),
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic inside native code".into());
            Err(NativeError::new_err((
                "unknown",
                format!("internal panic: {msg}"),
                "{}",
            )))
        }
    }
}

#[pyfunction]
const fn schema_version() -> u32 {
    SCHEMA_VERSION
}

#[pyfunction]
const fn tail_check_bytes() -> usize {
    TAIL_CHECK_BYTES
}

#[pyfunction]
fn resolve_roots(py: Python<'_>, home: PathBuf, env: BTreeMap<String, String>) -> PyResult<String> {
    run_detached(py, move || {
        let roots = slugline::resolve_roots(&home, &env)?;
        to_json(&roots)
    })
}

#[pyfunction]
fn discover(py: Python<'_>, ctx_json: String) -> PyResult<(Vec<NativeRawSession>, String)> {
    let (sessions, meta_json) = run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let discovery = slugline::discover(&ctx)?;
        let meta = DiscoveryMeta {
            diagnostics: discovery.diagnostics,
            advisories: discovery.advisories,
            complete_agents: discovery.complete_agents,
        };
        Ok((discovery.sessions, to_json(&meta)?))
    })?;
    let wrapped = sessions
        .into_iter()
        .map(|inner| NativeRawSession { inner })
        .collect();
    Ok((wrapped, meta_json))
}

#[pyfunction]
fn discover_agent(
    py: Python<'_>,
    ctx_json: String,
    agent: String,
) -> PyResult<(Vec<NativeRawSession>, String)> {
    let (sessions, meta_json) = run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let agent = parse_agent(&agent)?;
        let discovery = slugline::discover_agent(&ctx, agent)?;
        let meta = DiscoveryMeta {
            diagnostics: discovery.diagnostics,
            advisories: discovery.advisories,
            complete_agents: discovery.complete_agents,
        };
        Ok((discovery.sessions, to_json(&meta)?))
    })?;
    let wrapped = sessions
        .into_iter()
        .map(|inner| NativeRawSession { inner })
        .collect();
    Ok((wrapped, meta_json))
}

#[pyfunction]
fn list_sessions(py: Python<'_>, ctx_json: String) -> PyResult<String> {
    run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let result = slugline::list_sessions(&ctx)?;
        to_json(&result)
    })
}

#[pyfunction]
fn find_session(
    py: Python<'_>,
    ctx_json: String,
    key_json: String,
) -> PyResult<(Option<NativeRawSession>, String)> {
    let (raw, meta_json) = run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let key = parse_key(&key_json)?;
        let lookup = slugline::find_session(&ctx, &key)?;
        let meta = LookupMeta {
            diagnostics: lookup.diagnostics,
            advisories: lookup.advisories,
            complete: lookup.complete,
        };
        Ok((lookup.raw, to_json(&meta)?))
    })?;
    Ok((raw.map(|inner| NativeRawSession { inner }), meta_json))
}

#[pyfunction]
fn read_session(py: Python<'_>, ctx_json: String, key_json: String) -> PyResult<String> {
    run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let key = parse_key(&key_json)?;
        let result = slugline::read_session(&ctx, &key)?;
        to_json(&result)
    })
}

#[pyfunction]
fn read_raw(py: Python<'_>, ctx_json: String, raw: &NativeRawSession) -> PyResult<String> {
    let raw_clone = raw.inner.clone();
    run_detached(py, move || {
        let ctx = parse_ctx(&ctx_json)?;
        let result = slugline::read_raw(&ctx, &raw_clone)?;
        to_json(&result)
    })
}

#[pyfunction]
#[pyo3(signature = (agent, path, cursor_json, seed_json, now_ms))]
fn read_from_offset(
    py: Python<'_>,
    agent: String,
    path: PathBuf,
    cursor_json: String,
    seed_json: Option<String>,
    now_ms: i64,
) -> PyResult<String> {
    run_detached(py, move || {
        let agent = parse_agent(&agent)?;
        let cursor: TailCursor = serde_json::from_str(&cursor_json).map_err(Error::Json)?;
        let seed: Option<Session> = match seed_json {
            Some(json) => Some(serde_json::from_str(&json).map_err(Error::Json)?),
            None => None,
        };
        let result = slugline::read_from_offset(agent, &path, &cursor, seed.as_ref(), now_ms)?;
        to_json(&result)
    })
}

#[derive(Serialize)]
struct UsageExclusionReport {
    entries: Vec<String>,
    folders: bool,
    left_out: bool,
    unmatched: Option<Vec<String>>,
}

#[pyfunction]
#[pyo3(signature = (sources_json, exclude_file))]
fn read_usage(
    py: Python<'_>,
    sources_json: String,
    exclude_file: Option<PathBuf>,
) -> PyResult<String> {
    run_detached(py, move || {
        let sources: Vec<slugline::usage::UsageSource> = serde_json::from_str(&sources_json)
            .map_err(|_| Error::InvalidArgument("invalid usage source specification".into()))?;
        let read = match exclude_file {
            Some(file) => slugline::usage::read_usage_excluding(&sources, &file)?,
            None => slugline::usage::read_usage(&sources),
        };
        to_json(&read)
            .map_err(|_| Error::InvalidArgument("usage result could not be serialized".into()))
    })
}

#[pyfunction]
#[pyo3(signature = (sources_json, exclude_file))]
fn read_usage_with_exclusions(
    py: Python<'_>,
    sources_json: String,
    exclude_file: PathBuf,
) -> PyResult<(String, String)> {
    run_detached(py, move || {
        let sources: Vec<slugline::usage::UsageSource> = serde_json::from_str(&sources_json)
            .map_err(|_| Error::InvalidArgument("invalid usage source specification".into()))?;
        let outcome = slugline::usage::read_usage_with_exclusions(&sources, &exclude_file)?;
        let report = UsageExclusionReport {
            entries: outcome.matches.entries.entries(),
            folders: outcome.matches.folders,
            left_out: outcome.matches.left_out,
            unmatched: outcome
                .unmatched
                .as_ref()
                .map(slugline::Exclusions::entries),
        };
        let read_json = to_json(&outcome.read)
            .map_err(|_| Error::InvalidArgument("usage result could not be serialized".into()))?;
        let report_json = to_json(&report)
            .map_err(|_| Error::InvalidArgument("usage result could not be serialized".into()))?;
        Ok((read_json, report_json))
    })
}

#[pymodule(name = "_native")]
fn native(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("NativeError", py.get_type::<NativeError>())?;
    module.add_class::<NativeRawSession>()?;
    module.add_function(wrap_pyfunction!(schema_version, module)?)?;
    module.add_function(wrap_pyfunction!(tail_check_bytes, module)?)?;
    module.add_function(wrap_pyfunction!(resolve_roots, module)?)?;
    module.add_function(wrap_pyfunction!(discover, module)?)?;
    module.add_function(wrap_pyfunction!(discover_agent, module)?)?;
    module.add_function(wrap_pyfunction!(list_sessions, module)?)?;
    module.add_function(wrap_pyfunction!(find_session, module)?)?;
    module.add_function(wrap_pyfunction!(read_session, module)?)?;
    module.add_function(wrap_pyfunction!(read_raw, module)?)?;
    module.add_function(wrap_pyfunction!(read_from_offset, module)?)?;
    module.add_function(wrap_pyfunction!(read_usage, module)?)?;
    module.add_function(wrap_pyfunction!(read_usage_with_exclusions, module)?)?;
    Ok(())
}
