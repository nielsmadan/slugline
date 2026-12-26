use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("session or dependency is on the exclusion list")]
    Excluded(crate::Exclusions),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("append resume state no longer matches the source")]
    ResumeRejected,
    #[error("byte offset {offset} exceeds file length {len} for {path}")]
    OffsetOutOfBounds {
        path: PathBuf,
        offset: u64,
        len: u64,
    },
    #[error("I/O failure at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON data")]
    Json(#[from] serde_json::Error),
    #[error("invalid timestamp")]
    Time(#[from] jiff::Error),
    #[error("SQLite operation failed")]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Callback(Box<dyn std::error::Error + Send + Sync>),
}

pub type Result<T> = std::result::Result<T, Error>;
