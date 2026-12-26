use super::{FileIdentity, ParseObserver, ParseOptions, ParsedSession, RawSession, ResumeGuard};
use crate::{Agent, Error, Result, Session, hex::hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
};

/// Bytes per SHA-256 digest in an append checkpoint.
pub const PREFIX_CHUNK: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixCheck {
    /// Verify the first chunk and every chunk overlapping the last MiB.
    Ends,
    /// Verify every consumed byte.
    Whole,
}

/// Caller-owned checkpoint at the last complete newline. Keep this in trusted storage.
/// The hashes check the file. They cannot authenticate the counters or session metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendState {
    pub consumed: u64,
    pub chunks: Vec<String>,
    pub spot_checked: bool,
    pub lines: u64,
    pub entries: u64,
    pub malformed: u64,
    pub dev: u64,
    pub ino: u64,
    pub others: String,
    pub session: Session,
}

impl AppendState {
    /// Pair these options with an append observer from the same checkpoint.
    /// A zero-length prefix starts a fresh parse without a seed or guard.
    pub fn options(&self) -> ParseOptions {
        if self.consumed == 0 {
            return ParseOptions::default();
        }
        ParseOptions {
            start_offset: self.consumed,
            start_line: self.lines,
            start_index: self.entries,
            start_malformed: self.malformed,
            seed_session: Some(self.session.clone()),
            guard: Some(ResumeGuard {
                key: self.session.key.clone(),
                identity: FileIdentity {
                    dev: self.dev,
                    ino: self.ino,
                },
                companions: self.others.clone(),
            }),
            emit_torn: true,
        }
    }

    const fn tail_start(&self, check: PrefixCheck) -> u64 {
        match check {
            PrefixCheck::Whole => 0,
            PrefixCheck::Ends => {
                self.consumed.saturating_sub(PREFIX_CHUNK) / PREFIX_CHUNK * PREFIX_CHUNK
            }
        }
    }

    pub const fn checked_bytes(&self, check: PrefixCheck) -> u64 {
        self.consumed - self.tail_start(check).saturating_sub(PREFIX_CHUNK)
    }
}

/// Use a fresh observer per parse, then call finish on success.
#[derive(Default)]
pub struct AppendObserver<'a> {
    previous: Option<(&'a AppendState, PrefixCheck)>,
    identity: Option<FileIdentity>,
    consumed: u64,
    lines: u64,
    chunks: Vec<String>,
    current: Sha256,
    spot_checked: bool,
}

impl<'a> AppendObserver<'a> {
    /// Resume with [`AppendState::options`]. A header beyond the saved JSONL prefix or a
    /// nonzero Antigravity checkpoint causes [`crate::Error::ResumeRejected`] before emission.
    pub fn resume(state: &'a AppendState, check: PrefixCheck) -> Self {
        Self {
            previous: Some((state, check)),
            ..Self::default()
        }
    }

    /// Return a checkpoint through the last newline, or `None` for a non-resumable read.
    /// A nonempty JSONL prefix needs a fresh read if its header lies beyond the boundary.
    /// Antigravity exports need a full read to check clipped records and step coverage.
    pub fn finish(mut self, parsed: &ParsedSession) -> Option<AppendState> {
        let identity = self.identity?;
        if parsed.session.key.agent == Agent::Antigravity
            || parsed.file_identity != Some(identity)
            || parsed.consumed != Some(self.consumed)
            || parsed.lines != Some(self.lines)
        {
            return None;
        }
        if !self.consumed.is_multiple_of(PREFIX_CHUNK) {
            self.chunks.push(hex(self.current.finalize()));
        }
        Some(AppendState {
            consumed: self.consumed,
            chunks: self.chunks,
            spot_checked: self.spot_checked,
            lines: self.lines,
            entries: parsed.boundary_entries?,
            malformed: parsed.malformed,
            dev: identity.dev,
            ino: identity.ino,
            others: parsed.companions.clone()?,
            session: parsed.boundary_session.clone()?,
        })
    }

    fn verify_chunks(
        &mut self,
        file: &File,
        state: &AppendState,
        check: PrefixCheck,
    ) -> Result<()> {
        let tail = state.tail_start(check);
        let mut buffer = vec![0; 65536];
        let mut offset = 0;
        let mut lines = 0;
        for digest in &state.chunks {
            let size = PREFIX_CHUNK.min(state.consumed - offset);
            if offset == 0 || offset >= tail {
                let mut hash = Sha256::new();
                let end = offset + size;
                while offset < end {
                    let len = usize::try_from(end - offset)
                        .unwrap_or(usize::MAX)
                        .min(buffer.len());
                    let bytes = &mut buffer[..len];
                    file.read_exact_at(bytes, offset)
                        .map_err(|_| Error::ResumeRejected)?;
                    hash.update(&*bytes);
                    lines += bytes.iter().map(|&b| u64::from(b == b'\n')).sum::<u64>();
                    offset += len as u64;
                }
                if hex(hash.clone().finalize()) != *digest {
                    return Err(Error::ResumeRejected);
                }
                if size < PREFIX_CHUNK {
                    self.current = hash;
                    break;
                }
            } else {
                offset += size;
            }
            self.chunks.push(digest.clone());
        }
        let skipped = state.consumed - state.checked_bytes(check);
        if state.lines < lines || state.lines > lines + skipped {
            return Err(Error::ResumeRejected);
        }
        self.spot_checked = check == PrefixCheck::Ends && (state.spot_checked || skipped > 0);
        self.lines = state.lines;
        self.consumed = state.consumed;
        Ok(())
    }
}

impl ParseObserver for AppendObserver<'_> {
    fn verify_options(&self, raw: &RawSession, options: &ParseOptions) -> Result<()> {
        if let Some((state, _)) = self.previous {
            let mut expected = state.options();
            expected.emit_torn = options.emit_torn;
            if *options != expected
                || (state.consumed > 0
                    && (raw.key.agent == Agent::Antigravity
                        || state.session.source != raw.source
                        || (!raw.key.id.is_empty() && raw.key != state.session.key)))
            {
                return Err(Error::ResumeRejected);
            }
        }
        Ok(())
    }

    fn verify_prefix(&mut self, file: &mut File, consumed: u64) -> Result<()> {
        let metadata = file.metadata().map_err(|_| Error::ResumeRejected)?;
        if self.identity.is_some()
            || self.previous.map_or(0, |(s, _)| s.consumed) != consumed
            || metadata.len() < consumed
        {
            return Err(Error::ResumeRejected);
        }
        if let Some((state, check)) = self.previous {
            if state.chunks.len() as u64 != consumed.div_ceil(PREFIX_CHUNK)
                || state.lines > consumed
                || state.malformed > state.lines
                || state.entries > consumed
                || (consumed > 0
                    && (state.lines == 0
                        || metadata.dev() != state.dev
                        || metadata.ino() != state.ino))
            {
                return Err(Error::ResumeRejected);
            }
            if consumed > 0 {
                self.verify_chunks(file, state, check)?;
            }
        }
        self.identity = Some(FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        });
        Ok(())
    }

    fn on_consumed(&mut self, mut bytes: &[u8]) {
        self.lines += 1;
        while !bytes.is_empty() {
            let room = PREFIX_CHUNK - self.consumed % PREFIX_CHUNK;
            let (part, rest) =
                bytes.split_at(usize::try_from(room).unwrap_or(usize::MAX).min(bytes.len()));
            self.current.update(part);
            self.consumed += part.len() as u64;
            if self.consumed.is_multiple_of(PREFIX_CHUNK) {
                self.chunks.push(hex(self.current.finalize_reset()));
            }
            bytes = rest;
        }
    }
}
