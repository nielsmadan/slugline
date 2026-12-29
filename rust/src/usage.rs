//! Read token observations from explicitly admitted native session stores.

mod files;
mod records;

use crate::{
    Agent, ExclusionMatches, Result, SessionKey, Timestamp,
    exclude::{Exclusions, ParseErrorStyle, ParsedList},
};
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
#[non_exhaustive]
pub enum UsageField {
    AntigravityPlannerResponseUsage,
    AntigravityCheckpointUsage,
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
    pub parent: Option<SessionKey>,
    pub root_session: Option<SessionKey>,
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
    pub record_timestamp_ms: Option<Timestamp>,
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

/// A usage read paired with the exclusion entries that matched and those that matched nothing.
///
/// Kept separate from [`UsageRead`] so serialized usage results never include exclusion list
/// entries by default. `unmatched` is `None` when the batch was refused before inspecting any
/// listed paths, and is conclusive only when every source was scanned without skipping directories
/// (`!matches.folders`) or hitting a scan-limiting diagnostic (note that `UsageCode::Excluded`
/// itself sets `read.complete = false`).
#[derive(Debug)]
pub struct UsageExclusionRead {
    pub read: UsageRead,
    pub matches: ExclusionMatches,
    pub unmatched: Option<Exclusions>,
}

impl UsageCoverage {
    fn note(
        &mut self,
        code: UsageCode,
        source: Option<&Path>,
        record_line: Option<u64>,
        record_timestamp_ms: Option<Timestamp>,
    ) {
        self.complete = false;
        self.diagnostics.push(UsageDiagnostic {
            code,
            source: source.map(Path::to_path_buf),
            record_line,
            record_timestamp_ms,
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

fn refusal(input: &UsageSource, has_refusal: bool) -> Option<UsageCode> {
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
    if !matches!(
        input.agent,
        Agent::Antigravity | Agent::Claude | Agent::Codex | Agent::Pi
    ) {
        return Some(UsageCode::UnsupportedHarness);
    }
    None
}

/// Reads usage from externally attested exclusive roots. Any refusal blocks all filesystem access.
/// This cannot detect refused homes omitted by the caller.
pub fn read_usage(sources: &[UsageSource]) -> UsageRead {
    read(sources, &Exclusions::default(), &mut |_, _| {}).read
}

/// [`read_usage`] that never opens what `exclude_file` lists, as [the contract](https://github.com/nielsmadan/slugline/blob/main/spec/usage/README.md#exclusion-list) sets out.
/// A list it cannot read, validate or check is an error before any store is opened.
pub fn read_usage_excluding(sources: &[UsageSource], exclude_file: &Path) -> Result<UsageRead> {
    read_excluding(sources, exclude_file, &mut |_, _| {}).map(|report| report.read)
}

/// [`read_usage_excluding`] that also reports which exclusion entries matched and which matched
/// nothing.
///
/// When the batch is refused by admission, the list is validated without inspecting listed paths on
/// disk, so `matches` is empty and `unmatched` is `None`. Otherwise `unmatched` is `Some`, and is
/// conclusive only when every source was scanned without skipping directories (`!matches.folders`)
/// or hitting a scan-limiting diagnostic.
pub fn read_usage_with_exclusions(
    sources: &[UsageSource],
    exclude_file: &Path,
) -> Result<UsageExclusionRead> {
    read_excluding(sources, exclude_file, &mut |_, _| {})
}

fn read_excluding(
    sources: &[UsageSource],
    exclude_file: &Path,
    observe: &mut Observe<'_>,
) -> Result<UsageExclusionRead> {
    // A refused batch reads nothing, so it does not look at any listed path either.
    let list = ParsedList::load(exclude_file, ParseErrorStyle::Redacted)?;
    if has_refusal(sources) {
        let mut report = read(sources, &Exclusions::default(), observe);
        report.unmatched = None;
        return Ok(report);
    }
    let excluded = list.resolve()?;
    Ok(read(sources, &excluded, observe))
}

// Distinct spellings can alias physically even without symlinks.
fn has_refusal(sources: &[UsageSource]) -> bool {
    sources
        .iter()
        .any(|source| source.admission != UsageAdmission::Exclusive)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    OpenRoot,
    OpenDirectory,
    Discover,
    OpenContent,
    #[cfg(test)]
    FileOpened,
}

type Observe<'a> = dyn FnMut(Access, &Path) + 'a;

fn read(
    sources: &[UsageSource],
    excluded: &Exclusions,
    observe: &mut Observe<'_>,
) -> UsageExclusionRead {
    let mut facts = Vec::new();
    let mut matches = ExclusionMatches::default();
    let has_refusal = has_refusal(sources);
    let (mut coverage, admitted): (Vec<_>, Vec<_>) = sources
        .iter()
        .map(|input| {
            let mut coverage = UsageCoverage {
                agent: input.agent,
                root: input.root.to_string_lossy().into_owned().into(),
                complete: true,
                diagnostics: Vec::new(),
            };
            let root = if let Some(code) = refusal(input, has_refusal) {
                coverage.note(code, None, None, None);
                None
            } else {
                match files::prepare(&input.root, excluded, &mut matches, observe) {
                    Ok(root) => Some(root),
                    Err(code) => {
                        coverage.note(code, Some(&input.root), None, None);
                        None
                    }
                }
            };
            (coverage, root)
        })
        .unzip();
    let conflicts: Vec<_> = admitted
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            entry.as_ref().is_some_and(|root| {
                admitted.iter().enumerate().any(|(other, candidate)| {
                    index != other
                        && candidate
                            .as_ref()
                            .is_some_and(|candidate| root.overlaps(candidate))
                })
            })
        })
        .collect();
    for (((input, coverage), entry), conflict) in sources
        .iter()
        .zip(&mut coverage)
        .zip(&admitted)
        .zip(conflicts)
    {
        if conflict {
            coverage.note(UsageCode::ConflictingAdmission, None, None, None);
        } else if let Some(root) = entry {
            files::read(
                input,
                root,
                &admitted,
                excluded,
                &mut matches,
                coverage,
                &mut facts,
                observe,
            );
        }
    }
    excluded.finalize_matches(&mut matches);
    let unmatched = Some(excluded.without(&matches.entries));
    let complete = coverage.iter().all(|source| source.complete);
    UsageExclusionRead {
        read: UsageRead {
            facts,
            coverage,
            complete,
        },
        matches,
        unmatched,
    }
}

#[cfg(test)]
mod tests;
