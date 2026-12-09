//! What was found, and the one answer that follows from it.

use serde::Serialize;

/// How much a finding matters. Later variants win.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Worth knowing, does not change the answer.
    Note,
    LookFirst,
    CantTell,
    Damaged,
    Unsafe,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub level: Level,
    /// The entry it is about, as named in the index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    pub text: String,
}

impl Finding {
    pub fn new(level: Level, entry: Option<&str>, text: impl Into<String>) -> Self {
        Self {
            level,
            entry: entry.map(str::to_owned),
            text: text.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    NothingWrongFound,
    LookFirst,
    CantTell,
    Damaged,
    UnsafeToUnpack,
}

impl Answer {
    pub fn from_findings(findings: &[Finding]) -> Self {
        match findings.iter().map(|f| f.level).max() {
            None | Some(Level::Note) => Self::NothingWrongFound,
            Some(Level::LookFirst) => Self::LookFirst,
            Some(Level::CantTell) => Self::CantTell,
            Some(Level::Damaged) => Self::Damaged,
            Some(Level::Unsafe) => Self::UnsafeToUnpack,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NothingWrongFound => "NOTHING WRONG FOUND",
            Self::LookFirst => "LOOK FIRST",
            Self::CantTell => "CAN'T TELL",
            Self::Damaged => "DAMAGED",
            Self::UnsafeToUnpack => "UNSAFE TO UNPACK",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::NothingWrongFound => 0,
            Self::UnsafeToUnpack | Self::Damaged => 1,
            Self::LookFirst => 3,
            Self::CantTell => 4,
        }
    }
}
