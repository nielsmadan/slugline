use super::Fingerprint;
use crate::{Agent, Diagnostic, Error, Result};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(crate) fn diagnostic(agent: Agent, path: &Path, code: &str, message: &str) -> Diagnostic {
    Diagnostic {
        agent: Some(agent),
        source: Some(path.to_string_lossy().into_owned()),
        code: code.into(),
        message: message.into(),
    }
}

pub(crate) fn string(value: &Value, name: &str) -> Option<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn python_json(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(python_json).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(items) => format!(
            "{{{}}}",
            items
                .iter()
                .map(|(k, v)| format!(
                    "{}: {}",
                    serde_json::to_string(k).expect("string serialization"),
                    python_json(v)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => value.to_string(),
    }
}

pub(crate) fn flatten(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(flatten)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(items) => [
            "text",
            "thinking",
            "reason",
            "name",
            "tool",
            "arguments",
            "input",
            "output",
            "content",
            "error",
        ]
        .into_iter()
        .filter_map(|key| items.get(key))
        .filter(|v| !v.is_null())
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Bool(true) => "True".into(),
            Value::Bool(false) => "False".into(),
            _ => python_json(v),
        })
        .collect::<Vec<_>>()
        .join("\n"),
        _ => String::new(),
    }
}

pub(crate) fn tool_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        _ => Some(python_json(value)),
    }
}

pub(crate) fn timestamp(value: &Value) -> Option<i64> {
    value
        .as_str()?
        .parse::<jiff::Timestamp>()
        .ok()
        .map(jiff::Timestamp::as_millisecond)
}

pub(crate) fn io(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.into(),
        source,
    }
}

pub(crate) fn fingerprint(paths: &[PathBuf]) -> Result<Fingerprint> {
    let mut values = Vec::with_capacity(paths.len());
    for path in paths {
        let value = match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(Error::InvalidArgument(
                    "source dependency is a symlink".into(),
                ));
            }
            Ok(m) => format!(
                "{}:{}:{}:{}:{}:{}:{}",
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing".into(),
            Err(e) => return Err(io(path, e)),
        };
        values.push((path, value));
    }
    Ok(Fingerprint {
        signature: serde_json::to_string(&values)?,
        title_mark: None,
    })
}
