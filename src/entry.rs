//! One file, folder or link in an archive, whatever the format.

use serde::Serialize;
use std::io;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Folder,
    /// A symbolic link; the target as stored.
    Link(String),
    /// A second name for a file that came earlier in a tar.
    HardLink(String),
    /// A device, pipe or socket.
    Special,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// As the index names it, decoded.
    pub name: String,
    /// A second name that some tools show instead (the zip Unicode path field).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_name: Option<String>,
    pub kind: Kind,
    /// Unix permission bits, when the archive records them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Seconds since 1970, when the archive records them without a time zone riddle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<i64>,
    /// Size after unpacking, as measured. None when it was not measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Size stored in the archive.
    pub packed: u64,
    /// The contents start like an archive of their own.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_archive: bool,
}

/// Gets the contents of the files while they are checked. `index` counts the entries in the
/// order in which the archive lists them; the files may come in another order.
pub trait Sink {
    fn start(&mut self, index: usize, entry: &Entry) -> io::Result<()>;
    fn data(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn end(&mut self) -> io::Result<()>;
}

/// Only checking, not unpacking.
pub struct Nowhere;

impl Sink for Nowhere {
    fn start(&mut self, _: usize, _: &Entry) -> io::Result<()> {
        Ok(())
    }
    fn data(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn end(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether these first bytes of a file look like an archive or a compressed file.
pub fn looks_like_archive(head: &[u8]) -> bool {
    const MAGIC: &[&[u8]] =
        &[b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\xfd7zXZ\x00", b"BZh", b"\x28\xb5\x2f\xfd"];
    MAGIC.iter().any(|m| head.starts_with(m)) || head.get(257..262).is_some_and(|m| m == b"ustar")
}
