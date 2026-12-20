//! Read token observations from explicitly admitted native session stores.

mod files;
mod records;

use crate::{Agent, SessionKey, Timestamp};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageAdmission {
    Exclusive,
    Excluded,
    MixedOrUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSource {
    pub agent: Agent,
    pub root: PathBuf,
    pub admission: UsageAdmission,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageKind {
    Incremental,
    Cumulative,
    WholeSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageCounterScope {
    ReportedSessionInSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageField {
    ClaudeMessageUsage,
    CodexLastTokenUsage,
    CodexTotalTokenUsage,
    PiMessageUsage,
    PiUsageEntry,
    PiCompactionUsage,
    PiBranchSummaryUsage,
    PiToolResultUsage,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct UsageCounts {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_input_tokens: Option<u64>,
    pub cache_write_input_tokens: Option<u64>,
    pub cache_write_5m_input_tokens: Option<u64>,
    pub cache_write_1h_input_tokens: Option<u64>,
    pub reasoning_output_tokens: Option<u64>,
    pub image_output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct UsageFact {
    pub session: SessionKey,
    pub source: PathBuf,
    pub record_line: u64,
    pub timestamp_ms: Option<Timestamp>,
    pub record_timestamp_ms: Option<Timestamp>,
    pub kind: UsageKind,
    pub counter_scope: Option<UsageCounterScope>,
    pub native_field: UsageField,
    pub native_event_id: Option<String>,
    pub counts: UsageCounts,
    pub cwd: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub effort: Option<String>,
    pub provider_effort: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageCode {
    Excluded,
    MixedOrUnknown,
    ConflictingAdmission,
    InvalidRoot,
    UnsupportedHarness,
    UnsupportedFormat,
    SourceUnavailable,
    UnsafePath,
    SourceChanged,
    MalformedRecord,
    IncompleteRecord,
    MissingSessionId,
    MissingUsage,
    InvalidUsage,
    InvalidTimestamp,
}

#[derive(Debug, Serialize)]
pub struct UsageDiagnostic {
    pub code: UsageCode,
    pub source: Option<PathBuf>,
    pub record_line: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct UsageCoverage {
    pub agent: Agent,
    pub root: PathBuf,
    pub complete: bool,
    pub diagnostics: Vec<UsageDiagnostic>,
}

#[derive(Debug, Serialize)]
pub struct UsageRead {
    pub facts: Vec<UsageFact>,
    pub coverage: Vec<UsageCoverage>,
    pub complete: bool,
}

impl UsageCoverage {
    fn note(&mut self, code: UsageCode, source: Option<&Path>, record_line: Option<u64>) {
        self.complete = false;
        self.diagnostics.push(UsageDiagnostic {
            code,
            source: source.map(Path::to_path_buf),
            record_line,
        });
    }
}

fn valid_root(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && path.to_str().is_some_and(|s| !s.contains('\0'))
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

fn possibly_overlap(left: &Path, right: &Path) -> bool {
    if !valid_root(right) {
        return true;
    }
    for (a, b) in left.iter().zip(right.iter()) {
        if a == b {
            continue;
        }
        let (Some(a), Some(b)) = (a.to_str(), b.to_str()) else {
            return true;
        };
        // On case-insensitive or normalization-insensitive filesystems, ambiguity is a refusal.
        if !a.is_ascii() || !b.is_ascii() {
            return true;
        }
        if !a.eq_ignore_ascii_case(b) {
            return false;
        }
    }
    true
}

fn refusal(sources: &[UsageSource], index: usize, has_refusal: bool) -> Option<UsageCode> {
    let input = &sources[index];
    match input.admission {
        UsageAdmission::Excluded => return Some(UsageCode::Excluded),
        UsageAdmission::MixedOrUnknown => return Some(UsageCode::MixedOrUnknown),
        UsageAdmission::Exclusive => (),
    }
    if has_refusal {
        return Some(UsageCode::ConflictingAdmission);
    }
    if !valid_root(&input.root) {
        return Some(UsageCode::InvalidRoot);
    }
    if sources
        .iter()
        .enumerate()
        .any(|(i, other)| i != index && possibly_overlap(&input.root, &other.root))
    {
        return Some(UsageCode::ConflictingAdmission);
    }
    if !matches!(input.agent, Agent::Claude | Agent::Codex | Agent::Pi) {
        return Some(UsageCode::UnsupportedHarness);
    }
    None
}

/// The caller must attest that the entire root is exclusive using external, trusted provenance.
/// A batch containing any excluded or uncertain root yields no facts and performs no filesystem access.
pub fn read_usage(sources: &[UsageSource]) -> UsageRead {
    read(sources, &mut |_, _| {})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    OpenRoot,
    Discover,
    OpenContent,
}

type Observe<'a> = dyn FnMut(Access, &Path) + 'a;

fn read(sources: &[UsageSource], observe: &mut Observe<'_>) -> UsageRead {
    let mut facts = Vec::new();
    // Distinct spellings can alias physically even without symlinks.
    let has_refusal = sources
        .iter()
        .any(|source| source.admission != UsageAdmission::Exclusive);
    let coverage: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(index, input)| {
            let mut coverage = UsageCoverage {
                agent: input.agent,
                root: input.root.to_string_lossy().into_owned().into(),
                complete: true,
                diagnostics: Vec::new(),
            };
            if let Some(code) = refusal(sources, index, has_refusal) {
                coverage.note(code, None, None);
            } else {
                files::read(input, &mut coverage, &mut facts, observe);
            }
            coverage
        })
        .collect();
    let complete = coverage.iter().all(|source| source.complete);
    UsageRead {
        facts,
        coverage,
        complete,
    }
}

#[cfg(test)]
mod tests;
