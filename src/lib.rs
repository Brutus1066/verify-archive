//! The parts behind the `verify-archive` command. Not a stable library.

#![forbid(unsafe_code)]

pub mod entry;
pub mod finding;
pub mod names;
pub mod report;
pub mod zip;

use entry::Entry;
use finding::{Answer, Finding, Level};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
pub use zip::Limits;

pub struct Check {
    pub format: &'static str,
    pub entries: Vec<Entry>,
    /// Worst first.
    pub findings: Vec<Finding>,
    pub answer: Answer,
    pub file_size: u64,
}

/// Checks the archive at `path`. Writes nothing.
pub fn check(path: &Path, limits: &Limits) -> io::Result<Check> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a file"));
    }
    check_reader(&mut file, limits)
}

pub fn check_reader<R: Read + Seek>(mut reader: R, limits: &Limits) -> io::Result<Check> {
    let file_size = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    let mut head = Vec::with_capacity(512);
    (&mut reader).take(512).read_to_end(&mut head)?;
    reader.seek(SeekFrom::Start(0))?;

    let (format, mut findings, entries) = match kind(&head) {
        Some(Kind::Zip) => zip_check(reader, limits)?,
        Some(other) => (other.name(), vec![cant_tell(other)], Vec::new()),
        None if zip::has_end(&mut reader)? => zip_check(reader, limits)?,
        None if file_size == 0 => (
            "empty file",
            vec![Finding::new(Level::CantTell, None, "the file is empty")],
            Vec::new(),
        ),
        None => (
            "unknown",
            vec![Finding::new(
                Level::CantTell,
                None,
                "this is not a zip or tar archive",
            )],
            Vec::new(),
        ),
    };
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    Ok(Check {
        format,
        answer: Answer::from_findings(&findings),
        entries,
        findings,
        file_size,
    })
}

type Parts = (&'static str, Vec<Finding>, Vec<Entry>);

fn zip_check<R: Read + Seek>(reader: R, limits: &Limits) -> io::Result<Parts> {
    let scan = zip::scan(reader, limits)?;
    let mut findings = scan.findings;
    findings.extend(names::findings(&scan.entries));
    Ok(("zip", findings, scan.entries))
}

#[derive(Clone, Copy)]
enum Kind {
    Zip,
    Tar,
    Compressed,
    SevenZip,
    Rar,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::Compressed => "compressed file",
            Self::SevenZip => "7z",
            Self::Rar => "RAR",
        }
    }
}

fn kind(head: &[u8]) -> Option<Kind> {
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        Some(Kind::Zip)
    } else if head.get(257..262).is_some_and(|m| m == b"ustar") {
        Some(Kind::Tar)
    } else if [
        &b"\x1f\x8b"[..],
        b"\xfd7zXZ\x00",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
    ]
    .iter()
    .any(|m| head.starts_with(m))
    {
        Some(Kind::Compressed)
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        Some(Kind::SevenZip)
    } else if head.starts_with(b"Rar!\x1a\x07") {
        Some(Kind::Rar)
    } else {
        None
    }
}

fn cant_tell(kind: Kind) -> Finding {
    let text = match kind {
        Kind::Tar | Kind::Compressed => {
            "tar and compressed tar files are not checked yet; this version checks zip only"
        }
        _ => "7z and RAR archives are not checked; only zip",
    };
    Finding::new(Level::CantTell, None, text)
}
