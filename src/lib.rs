//! The parts behind the `verify-archive` command. Not a stable library.

#![forbid(unsafe_code)]

pub mod entry;
pub mod finding;
pub mod names;
pub mod report;
mod stream;
mod tar;
pub mod unpack;
pub mod zip;
mod zstd;

use entry::{Entry, Kind, Nowhere, Sink, looks_like_archive};
use finding::{Answer, Finding, Level};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use stream::{Packing, Stop, Stream};
pub use zip::Limits;

/// Read ahead to find out what a file is.
const HEAD: usize = EMPTY_TAR + 1;
/// What tar and Python write when there is nothing to put in.
const EMPTY_TAR: usize = 20 * 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub format: String,
    pub entries: Vec<Entry>,
    /// Worst first.
    pub findings: Vec<Finding>,
    pub answer: Answer,
    pub file_size: u64,
    /// Whether damaged contents would show. A plain tar has no checksums for them.
    pub has_checksums: bool,
}

/// The name a compressed file has after unpacking: "notes.txt.gz" becomes "notes.txt".
pub fn inner_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let lower = name.to_ascii_lowercase();
    let ending = [".gz", ".bz2", ".xz", ".zst"].iter().find(|e| lower.ends_with(**e)).map_or(0, |e| e.len());
    let stem = &name[..name.len() - ending];
    if ending > 0 && !stem.is_empty() { stem.to_owned() } else { format!("{name}.unpacked") }
}

/// Checks the archive at `path`. Writes nothing.
pub fn check(path: &Path, limits: &Limits) -> io::Result<Check> {
    check_reader(open(path)?, &inner_name(path), limits, &mut Nowhere)
}

pub fn open(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a file"));
    }
    Ok(file)
}

/// `inner` names the one file in something that is compressed but not an archive.
/// `sink` gets the contents, checked or not, so it must not be trusted with them before a
/// first check came out well.
pub fn check_reader<R: Read + Seek>(mut reader: R, inner: &str, limits: &Limits, sink: &mut dyn Sink) -> io::Result<Check> {
    let file_size = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    let mut head = Vec::with_capacity(HEAD);
    (&mut reader).take(HEAD as u64).read_to_end(&mut head)?;

    let starts_as_zip = head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06");
    let other = other_kind(&head);
    let mut has_checksums = true;
    let (format, mut findings, entries) = if starts_as_zip || (other.is_none() && zip::has_end(&mut reader)?) {
        let scan = zip::scan(&mut reader, limits, sink)?;
        let mut findings = scan.findings;
        findings.extend(names::findings(&scan.entries, false));
        ("zip".to_owned(), findings, scan.entries)
    } else if let Some(other) = other {
        let also_zip = zip::ends_as_zip(&mut reader)?;
        reader.seek(SeekFrom::Start(0))?;
        let (format, mut findings, entries) = match other {
            Other::Tar | Other::Packed => {
                let mut stream = Stream::new(&mut reader, &head, limits);
                let parts = streamed(&mut stream, inner, limits, sink)?;
                has_checksums = stream.end().has_checksum;
                parts
            }
            Other::SevenZip => cant_tell("7z", "7z archives are not checked; this reads zip and tar"),
            Other::Rar => cant_tell("RAR", "RAR archives are not checked; this reads zip and tar"),
        };
        if also_zip {
            let text = format!("the file starts as {format} and ends as a zip; tools disagree on what it is");
            findings.push(Finding::new(Level::Unsafe, None, text));
        }
        (format, findings, entries)
    } else if file_size == 0 {
        cant_tell("empty file", "the file is empty")
    } else {
        cant_tell("unknown", "this is neither a zip nor a tar")
    };
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    Ok(Check { format, answer: Answer::from_findings(&findings), entries, findings, file_size, has_checksums })
}

type Parts = (String, Vec<Finding>, Vec<Entry>);

fn cant_tell(format: &str, text: &str) -> Parts {
    (format.to_owned(), vec![Finding::new(Level::CantTell, None, text)], Vec::new())
}

#[derive(Clone, Copy)]
enum Other {
    Tar,
    Packed,
    SevenZip,
    Rar,
}

fn other_kind(head: &[u8]) -> Option<Other> {
    let packing = Packing::of(head);
    if packing != Packing::None {
        Some(Other::Packed)
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        Some(Other::SevenZip)
    } else if head.starts_with(b"Rar!\x1a\x07") {
        Some(Other::Rar)
    } else {
        looks_like_tar(head).then_some(Other::Tar)
    }
}

/// By its sum, so that very old tars count, or by the mark, so that damaged ones do.
/// `head` may hold more than the first block. A tar with nothing in it is a few zeros.
fn looks_like_tar(head: &[u8]) -> bool {
    tar::is_header(head)
        || head.get(257..262).is_some_and(|m| m == b"ustar")
        || ((2 * 512..=EMPTY_TAR).contains(&head.len()) && head.iter().all(|&b| b == 0))
}

/// A tar, a compressed tar, or one compressed file.
fn streamed<R: Read>(stream: &mut Stream<R>, inner: &str, limits: &Limits, sink: &mut dyn Sink) -> io::Result<Parts> {
    let packing = stream.packing;
    let stopped = |stop, entries| match stop {
        Stop::Io(e) => Err(e),
        Stop::Damaged(text) => Ok((packing.name().to_owned(), vec![Finding::new(Level::Damaged, None, text)], entries)),
        Stop::Limit(text) => Ok((packing.name().to_owned(), vec![Finding::new(Level::CantTell, None, text)], entries)),
    };
    let is_tar = match stream.peek(HEAD) {
        Ok(head) => looks_like_tar(head),
        Err(stop) => return stopped(stop, Vec::new()),
    };
    let (format, mut findings, entries) = if is_tar {
        let scan = tar::scan(stream, limits.max_entries, sink)?;
        let mut findings = scan.findings;
        findings.extend(names::findings(&scan.entries, true));
        let format = if packing == Packing::None { "tar".to_owned() } else { format!("tar, {}", packing.name()) };
        (format, findings, scan.entries)
    } else {
        let mut entry = Entry {
            name: inner.to_owned(),
            other_name: None,
            kind: Kind::File,
            mode: None,
            modified: None,
            size: None,
            packed: 0,
            is_archive: false,
        };
        let mut buf = vec![0; 1 << 16];
        let mut size = 0;
        let mut first = true;
        sink.start(0, &entry)?;
        loop {
            match stream.fill(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if std::mem::take(&mut first) {
                        entry.is_archive = looks_like_archive(&buf[..n]);
                    }
                    size += n as u64;
                    sink.data(&buf[..n])?;
                }
                Err(stop) => return stopped(stop, vec![entry]),
            }
        }
        sink.end()?;
        entry.size = Some(size);
        let entries = vec![entry];
        (packing.name().to_owned(), names::findings(&entries, true), entries)
    };
    let end = stream.end();
    if end.trailing > 0 {
        let text = format!("{} of other data come after the compressed data; most tools ignore them", report::bytes(end.trailing));
        findings.push(Finding::new(Level::LookFirst, None, text));
    }
    Ok((format, findings, entries))
}
