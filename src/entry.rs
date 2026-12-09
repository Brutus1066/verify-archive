//! One file, folder or link in an archive, whatever the format.

use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Folder,
    /// A symbolic link; the target as stored.
    Link(String),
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
    /// Size after unpacking, as measured. None when it was not measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Size stored in the archive.
    pub packed: u64,
    /// The contents start like an archive of their own.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_archive: bool,
}

/// Whether these first bytes of a file look like an archive or a compressed file.
pub fn looks_like_archive(head: &[u8]) -> bool {
    const MAGIC: &[&[u8]] = &[
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1f\x8b",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"\xfd7zXZ\x00",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
    ];
    MAGIC.iter().any(|m| head.starts_with(m)) || head.get(257..262).is_some_and(|m| m == b"ustar")
}
