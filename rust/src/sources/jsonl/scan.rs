use super::compressed;
use crate::{
    Error, Result, Timestamp,
    sources::{ParseObserver, value::io},
};
use ruzstd::decoding::{
    BlockDecodingStrategy, FrameDecoder,
    errors::{FrameDecoderError, ReadFrameHeaderError},
};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::Path,
};

const RECENT_MS: Timestamp = 600_000;

#[derive(Clone, Copy)]
struct Policy {
    recent: bool,
    emit_torn: bool,
}

pub(crate) struct Scan {
    pub(crate) consumed: u64,
    pub(crate) lines: u64,
    pub(crate) malformed: u64,
    policy: Policy,
    pub(crate) torn: bool,
    invalid_tail: bool,
    pub(crate) recheck: bool,
}

/// A recent invalid final line without a newline sets `recheck` in a plain file.
pub struct Tally {
    pub malformed: u64,
    pub recheck: bool,
}

impl Scan {
    pub(crate) const fn new(recent: bool, emit_torn: bool) -> Self {
        Self {
            consumed: 0,
            lines: 0,
            malformed: 0,
            policy: Policy { recent, emit_torn },
            torn: false,
            invalid_tail: false,
            recheck: false,
        }
    }

    pub(crate) const fn resumed(mut self, consumed: u64, lines: u64, malformed: u64) -> Self {
        self.consumed = consumed;
        self.lines = lines;
        self.malformed = malformed;
        self
    }

    pub(crate) const fn reported_malformed(&self) -> u64 {
        self.malformed + self.invalid_tail as u64
    }

    const fn tally(&self) -> Tally {
        Tally {
            malformed: self.reported_malformed(),
            recheck: self.recheck,
        }
    }
}

pub(crate) fn recent(metadata: &fs::Metadata, now_ms: Timestamp) -> bool {
    now_ms.saturating_sub(modified_ms(metadata)) < RECENT_MS
}

pub(crate) fn modified_ms(metadata: &fs::Metadata) -> Timestamp {
    metadata.mtime() * 1000 + metadata.mtime_nsec() / 1_000_000
}

pub(crate) fn scan(
    reader: &mut dyn BufRead,
    path: &Path,
    state: &mut Scan,
    observer: Option<&mut dyn ParseObserver>,
    visit: &mut dyn FnMut(u64, &Value, bool) -> Result<bool>,
) -> Result<()> {
    scan_positioned(
        reader,
        path,
        state,
        observer,
        &mut |line, _, record, terminated| visit(line, record, terminated),
    )
}

pub(crate) fn scan_positioned(
    reader: &mut dyn BufRead,
    path: &Path,
    state: &mut Scan,
    mut observer: Option<&mut dyn ParseObserver>,
    visit: &mut dyn FnMut(u64, u64, &Value, bool) -> Result<bool>,
) -> Result<()> {
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        if reader
            .read_until(b'\n', &mut bytes)
            .map_err(|e| io(path, e))?
            == 0
        {
            break;
        }
        let line = state.lines + 1;
        let offset = state.consumed;
        let terminated = bytes.last() == Some(&b'\n');
        if terminated {
            state.lines = line;
            state.consumed += bytes.len() as u64;
            if let Some(observer) = observer.as_deref_mut() {
                observer.on_consumed(&bytes);
            }
        }
        if bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        state.torn |= !terminated;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) if value.is_object() && (terminated || state.policy.emit_torn) => {
                if !visit(line, offset, &value, terminated)? {
                    break;
                }
            }
            Ok(value) if value.is_object() => state.recheck |= state.policy.recent,
            _ if terminated => state.malformed += 1,
            _ if state.policy.recent => state.recheck = true,
            _ => state.invalid_tail = true,
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static OPENED:std::cell::RefCell<Vec<std::path::PathBuf>>=const{std::cell::RefCell::new(Vec::new())};
}

pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let metadata = fs::symlink_metadata(path).map_err(|e| io(path, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidArgument(
            "transcript must be a regular file".into(),
        ));
    }
    #[cfg(test)]
    OPENED.with_borrow_mut(|paths| paths.push(path.to_owned()));
    File::open(path).map_err(|e| io(path, e))
}

pub(super) fn decoded<'a>(path: &Path, file: &'a File) -> Result<Box<dyn BufRead + 'a>> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0)).map_err(|e| io(path, e))?;
    Ok(if compressed(path) {
        Box::new(BufReader::new(Frames {
            source: reader,
            decoder: FrameDecoder::new(),
            active: false,
        }))
    } else {
        Box::new(reader)
    })
}

pub(super) fn scan_file(
    path: &Path,
    file: &File,
    recent: bool,
    visit: &mut dyn FnMut(u64, &Value) -> Result<bool>,
) -> Result<Tally> {
    let mut state = Scan::new(recent && !compressed(path), true);
    scan(
        &mut *decoded(path, file)?,
        path,
        &mut state,
        None,
        &mut |line, record, _| visit(line, record),
    )?;
    Ok(state.tally())
}

/// Visits JSON objects with one-based line numbers. Return `Ok(false)` for the tally so far.
pub fn records(
    path: &Path,
    now_ms: Timestamp,
    visit: &mut dyn FnMut(u64, &Value) -> Result<bool>,
) -> Result<Tally> {
    let file = open_regular(path)?;
    let metadata = file.metadata().map_err(|e| io(path, e))?;
    scan_file(path, &file, recent(&metadata, now_ms), visit)
}

pub(super) fn leading(path: &Path, visit: &mut dyn FnMut(&Value) -> bool) -> Result<()> {
    scan_file(path, &open_regular(path)?, false, &mut |_, record| {
        Ok(visit(record))
    })
    .map(drop)
}

struct Frames<R> {
    source: R,
    decoder: FrameDecoder,
    active: bool,
}

impl<R: BufRead> Read for Frames<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.active {
                while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                    self.decoder
                        .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                        .map_err(std::io::Error::other)?;
                }
                let read = self.decoder.read(buf)?;
                if read > 0 || buf.is_empty() {
                    return Ok(read);
                }
                self.active = false;
            }
            if self.source.fill_buf()?.is_empty() {
                return Ok(0);
            }
            match self.decoder.reset(&mut self.source) {
                Ok(()) => self.active = true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skipped = std::io::copy(
                        &mut (&mut self.source).take(length.into()),
                        &mut std::io::sink(),
                    )?;
                    if skipped < u64::from(length) {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
    }
}
