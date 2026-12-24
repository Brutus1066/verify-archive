//! Reads a tar block by block and looks for the places where tools read the same tar in
//! different ways. Those are how files get past a scanner: a size written twice, a name
//! written twice, data where none belongs, files behind the end.
//!
//! The rules come from published flaws, among them CVE-2025-62518 and CVE-2026-33055 (two
//! sizes) and the advisories of node-tar of 2026.

use crate::entry::{Entry, Kind, Sink, looks_like_archive};
use crate::finding::{Finding, Level};
use crate::names;
use crate::report::bytes;
use crate::stream::{Stop, Stream};
use std::collections::BTreeMap;
use std::io::Read;

const BLOCK: usize = 512;
const CHUNK: usize = 1 << 16;
/// Largest long name or extended header read into memory.
const MAX_META: u64 = 1 << 20;
/// Largest size the plain field can hold: 8 GB minus one byte.
const MAX_OCTAL: u64 = 0o77_777_777_777;

type Block = [u8; BLOCK];

pub struct Scan {
    pub entries: Vec<Entry>,
    pub findings: Vec<Finding>,
}

/// A tar header has a sum over its own bytes, so it can be recognised without the "ustar" mark.
pub fn is_header(block: &[u8]) -> bool {
    let Some(block) = block.get(..BLOCK) else { return false };
    let written = number(&block[148..156]);
    let bytes = |i: usize| if (148..156).contains(&i) { b' ' } else { block[i] };
    let sum: u64 = (0..BLOCK).map(|i| u64::from(bytes(i))).sum();
    // Some old programs added the bytes up as signed numbers.
    let signed: i64 = (0..BLOCK).map(|i| i64::from(bytes(i) as i8)).sum();
    written == Some(sum) || (signed >= 0 && written == Some(signed as u64))
}

fn text(field: &[u8]) -> &[u8] {
    field.split(|&b| b == 0).next().unwrap_or(field)
}

/// A number in octal, or in binary when it is too large for that. None when it is neither.
fn number(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut value: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            value = value.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(value);
    }
    let start = field.iter().position(|&b| b != b' ').unwrap_or(field.len());
    let rest = &field[start..];
    let digits = rest.iter().take_while(|b| (b'0'..=b'7').contains(b)).count();
    if rest[digits..].first().is_some_and(|b| !matches!(b, 0 | b' ')) {
        return None;
    }
    rest[..digits].iter().try_fold(0u64, |v, b| v.checked_mul(8)?.checked_add(u64::from(b - b'0')))
}

/// Whether every number in a header is written the way all tools read. Python takes a header with
/// a broken date or owner for the end of the tar, and says nothing. bsdtar, the tar of macOS and
/// Windows, leaves out a file with an odd letter behind its sum.
fn has_clean_numbers(block: &Block) -> bool {
    if !block[148..156].iter().all(|b| matches!(b, 0 | b' ' | b'0'..=b'7')) {
        return false;
    }
    [100..108, 108..116, 116..124, 124..136, 136..148, 329..337, 337..345].into_iter().all(|field| {
        let field = &block[field];
        // Spaces, digits, and then nothing but spaces and zero bytes.
        let digits = field.trim_ascii_start();
        let end = digits.iter().position(|b| !(b'0'..=b'7').contains(b)).unwrap_or(digits.len());
        matches!(field[0], 0x80 | 0xff) || digits[end..].iter().all(|b| matches!(b, 0 | b' '))
    })
}

/// What came before an entry and changes it.
#[derive(Default)]
struct Extra {
    pax: Option<BTreeMap<String, Vec<u8>>>,
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
}

impl Extra {
    fn is_empty(&self) -> bool {
        self.pax.is_none() && self.long_name.is_none() && self.long_link.is_none()
    }

    fn get(&self, key: &str) -> Option<&[u8]> {
        self.pax.as_ref()?.get(key).map(Vec::as_slice).filter(|v| !v.is_empty())
    }
}

/// Records are "LENGTH KEY=VALUE\n", and only the length says where one ends.
fn records(data: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().take(20).position(|&b| b == b' ')?;
        let digits = std::str::from_utf8(&rest[..space]).ok().filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))?;
        let length: usize = digits.parse().ok()?;
        let record = rest.get(space + 1..length)?;
        let record = record.strip_suffix(b"\n")?;
        let equals = record.iter().position(|&b| b == b'=')?;
        out.push((record[..equals].to_vec(), record[equals + 1..].to_vec()));
        rest = &rest[length..];
    }
    Some(out)
}

/// A tool that splits at line ends, and not by length, would see another setting in here.
fn forges(value: &[u8]) -> bool {
    value.split(|&b| b == b'\n').skip(1).any(|line| {
        let after = line.iter().position(|b| !b.is_ascii_digit()).unwrap_or(0);
        let line = &line[after..];
        after > 0 && [&b" path="[..], b" linkpath=", b" size="].iter().any(|k| line.starts_with(k))
    })
}

struct Tar<'a, R: Read> {
    stream: &'a mut Stream<R>,
    sink: &'a mut dyn Sink,
    max_entries: u64,
    at: u64,
    entries: Vec<Entry>,
    findings: Vec<Finding>,
}

pub fn scan<R: Read>(stream: &mut Stream<R>, max_entries: u64, sink: &mut dyn Sink) -> std::io::Result<Scan> {
    let mut tar = Tar { stream, sink, max_entries, at: 0, entries: Vec::new(), findings: Vec::new() };
    match tar.read() {
        Ok(()) => {}
        Err(Stop::Io(e)) => return Err(e),
        Err(Stop::Damaged(text)) => tar.add(Level::Damaged, None, text),
        Err(Stop::Limit(text)) => tar.add(Level::CantTell, None, text),
    }
    Ok(Scan { entries: tar.entries, findings: tar.findings })
}

impl<R: Read> Tar<'_, R> {
    fn add(&mut self, level: Level, entry: Option<&str>, text: impl Into<String>) {
        self.findings.push(Finding::new(level, entry, text));
    }

    fn block(&mut self) -> Result<Option<Block>, Stop> {
        let mut block = [0; BLOCK];
        let n = self.stream.fill(&mut block)?;
        self.at += n as u64;
        match n {
            0 => Ok(None),
            BLOCK => Ok(Some(block)),
            _ => Err(Stop::Damaged("the tar is cut off in the middle of a block".into())),
        }
    }

    /// Reads `size` bytes and the padding behind them.
    fn contents(&mut self, size: u64, mut each: impl FnMut(&mut Self, &[u8]) -> Result<(), Stop>) -> Result<(), Stop> {
        let mut buf = vec![0; CHUNK];
        let mut left = size;
        while left > 0 {
            let want = left.min(CHUNK as u64) as usize;
            let n = self.stream.fill(&mut buf[..want])?;
            self.at += n as u64;
            each(self, &buf[..n])?;
            left -= n as u64;
            if n < want {
                return Err(Stop::Damaged("the tar is cut off inside a file".into()));
            }
        }
        let padding = (size.next_multiple_of(BLOCK as u64) - size) as usize;
        let n = self.stream.fill(&mut buf[..padding])?;
        self.at += n as u64;
        if n < padding { Err(Stop::Damaged("the tar is cut off after a file".into())) } else { Ok(()) }
    }

    fn meta(&mut self, size: u64) -> Result<Vec<u8>, Stop> {
        if size > MAX_META {
            return Err(Stop::Limit(format!("a header in the tar is larger than {}; the rest was not checked", bytes(MAX_META))));
        }
        let mut out = Vec::new();
        self.contents(size, |_, part| {
            out.extend_from_slice(part);
            Ok(())
        })?;
        Ok(out)
    }

    fn read(&mut self) -> Result<(), Stop> {
        let mut extra = Extra::default();
        let mut global = Extra::default();
        loop {
            let start = self.at;
            let Some(block) = self.block()? else {
                // A tar that was cut between two files looks fine otherwise.
                if self.stream.end().has_checksum {
                    self.add(
                        Level::LookFirst,
                        None,
                        "the mark at the end of every tar is missing, but the compressed data around it is complete",
                    );
                } else {
                    self.add(Level::Damaged, None, "the mark at the end of every tar is missing, so files may be missing too");
                }
                break;
            };
            if block == [0; BLOCK] {
                self.after_end()?;
                break;
            }
            if !is_header(&block) {
                return Err(Stop::Damaged(format!("the header at byte {start} of the tar is broken; what follows was not checked")));
            }
            let Some(size) = number(&block[124..136]) else {
                return Err(Stop::Damaged(format!("the header at byte {start} of the tar has a size that is not a number")));
            };
            if !has_clean_numbers(&block) {
                self.add(
                    Level::Unsafe,
                    None,
                    format!("the header at byte {start} of the tar has a broken number; some tools skip that file, or all that follow"),
                );
            }
            match block[156] {
                kind @ (b'L' | b'K') => {
                    self.no_size_before(&extra);
                    let data = self.meta(size)?;
                    let (name, rest) = data.split_at(text(&data).len());
                    if rest.iter().any(|&b| b != 0) {
                        self.add(Level::Unsafe, None, "a long name in the tar goes on after its end; tools disagree on the name");
                    }
                    let slot = if kind == b'L' { &mut extra.long_name } else { &mut extra.long_link };
                    let before = slot.replace(name.to_vec());
                    if before.is_some_and(|b| b != name) {
                        self.add(Level::Unsafe, None, "one file has two long names; tools disagree on which one counts");
                    }
                }
                b'x' | b'X' => {
                    self.no_size_before(&extra);
                    let settings = self.settings(size)?;
                    if extra.pax.replace(settings).is_some() {
                        self.add(Level::Unsafe, None, "one file has two extended headers; tools disagree on which one counts");
                    }
                }
                b'g' => {
                    self.no_size_before(&extra);
                    let settings = self.settings(size)?;
                    if ["path", "linkpath", "size", "GNU.sparse.name"].iter().any(|k| settings.contains_key(*k)) {
                        self.add(
                            Level::Unsafe,
                            None,
                            "a header for all files sets one name, link or size for every file; tools disagree on what is in the tar",
                        );
                    }
                    global.pax.get_or_insert_default().extend(settings);
                }
                // The name of a volume, not a file.
                b'V' => self.contents(size, |_, _| Ok(()))?,
                kind => {
                    self.entry(&block, kind, size, &extra, &global)?;
                    extra = Extra::default();
                }
            }
        }
        if !extra.is_empty() {
            self.add(Level::Damaged, None, "the last header of the tar belongs to a file that is not there");
        }
        Ok(())
    }

    /// Tools that apply the size to the next header, and not the next file, lose their place.
    fn no_size_before(&mut self, extra: &Extra) {
        if extra.get("size").is_some() {
            self.add(Level::Unsafe, None, "a size is followed by another header before its file; tools disagree on what is in the tar");
        }
    }

    fn settings(&mut self, size: u64) -> Result<BTreeMap<String, Vec<u8>>, Stop> {
        let data = self.meta(size)?;
        let Some(records) = records(&data) else {
            return Err(Stop::Damaged("an extended header in the tar is broken; what follows was not checked".into()));
        };
        let mut out = BTreeMap::new();
        for (key, value) in records {
            let key = String::from_utf8_lossy(&key).into_owned();
            if key.trim() != key || key.contains(['\0', '\n']) {
                self.add(Level::Unsafe, None, "an extended header has a setting that only some tools understand");
            }
            if forges(&value) {
                self.add(Level::Unsafe, None, "an extended header hides a second name or size inside another setting");
            }
            if out.insert(key, value.clone()).is_some_and(|before| before != value) {
                self.add(Level::Unsafe, None, "an extended header gives two values for one setting; tools disagree on which one counts");
            }
        }
        Ok(out)
    }

    fn entry(&mut self, block: &Block, kind: u8, header_size: u64, extra: &Extra, global: &Extra) -> Result<(), Stop> {
        if self.entries.len() as u64 >= self.max_entries {
            return Err(Stop::Limit(format!("the tar has more than {} entries, the most this checks", self.max_entries)));
        }
        let setting = |key: &str| extra.get(key).or_else(|| global.get(key));

        // The name in the header itself, which tools without extended headers use.
        let mut plain = text(&block[..100]).to_vec();
        let prefix = text(&block[345..500]);
        let is_ustar = &block[257..263] == b"ustar\0";
        let is_gnu = &block[257..265] == b"ustar  \0";
        let mut two_names = false;
        if !prefix.is_empty() && !is_gnu {
            two_names |= !is_ustar || &block[263..265] != b"00";
            plain = [prefix, b"/", &plain].concat();
        }
        let raw = match (setting("GNU.sparse.name").or_else(|| setting("path")), &extra.long_name) {
            (Some(pax), long) => {
                two_names |= long.as_ref().is_some_and(|l| l != pax);
                pax.to_vec()
            }
            (None, Some(long)) => long.clone(),
            (None, None) => plain.clone(),
        };
        let name = String::from_utf8_lossy(&raw).into_owned();
        let mut found: Vec<(Level, String)> = Vec::new();
        if std::str::from_utf8(&raw).is_err() {
            found.push((Level::LookFirst, "has a name that is not valid UTF-8".into()));
        }
        if two_names {
            found.push((Level::Unsafe, "has two names in its headers; tools disagree on which one counts".into()));
        } else if plain != raw && names::escapes(&String::from_utf8_lossy(&plain)) && !names::escapes(&name) {
            found.push((Level::Unsafe, "has an older name in its header that leads outside the folder".into()));
        }

        let mut size = header_size;
        if let Some(value) = setting("size") {
            let Some(real) = std::str::from_utf8(value).ok().filter(|v| v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse().ok())
            else {
                return Err(Stop::Damaged("an extended header has a size that is not a number".into()));
            };
            size = real;
            let too_large_for_header = real > MAX_OCTAL && matches!(header_size, 0 | MAX_OCTAL);
            if real != header_size && !too_large_for_header {
                found.push((
                    Level::Unsafe,
                    format!(
                        "has two sizes in its headers, {} and {}; tools disagree on what is in the tar",
                        bytes(header_size),
                        bytes(real)
                    ),
                ));
            }
        }

        let target = || {
            let long = extra.long_link.as_deref();
            let pax = setting("linkpath");
            let target = pax.or(long).unwrap_or_else(|| text(&block[157..257]));
            (String::from_utf8_lossy(target).into_owned(), pax.is_some() && long.is_some() && pax != long)
        };
        let mut has_data = false;
        let mut is_sparse = extra.pax.iter().flat_map(|p| p.keys()).any(|k| k.starts_with("GNU.sparse."));
        let what = match kind {
            b'0' | 0 | b'7' => {
                has_data = true;
                // Before 1988 a folder was a file whose name ends in a slash.
                if name.ends_with('/') { Kind::Folder } else { Kind::File }
            }
            b'1' | b'2' => {
                let (target, two) = target();
                if two {
                    found.push((Level::Unsafe, "has two link targets in its headers; tools disagree on which one counts".into()));
                }
                if kind == b'1' { Kind::HardLink(target) } else { Kind::Link(target) }
            }
            b'3' | b'4' | b'6' => Kind::Special,
            b'5' => Kind::Folder,
            b'S' => {
                has_data = true;
                is_sparse = true;
                let mut more = block[482];
                while more != 0 {
                    let Some(map) = self.block()? else {
                        return Err(Stop::Damaged("the tar is cut off inside a header".into()));
                    };
                    more = map[504];
                }
                Kind::File
            }
            other => {
                has_data = true;
                found.push((
                    Level::CantTell,
                    format!("is of a kind (\"{}\") that this version does not know", char::from(other).escape_default()),
                ));
                Kind::File
            }
        };
        if is_sparse {
            found.push((Level::CantTell, "is stored without its empty parts (sparse), which this version cannot put together".into()));
        }
        if size > 0 && (!has_data || what == Kind::Folder) {
            let word = if what == Kind::Folder { "folder" } else { "link or device" };
            found.push((Level::Unsafe, format!("is a {word} that comes with {} of data; tools disagree on what follows it", bytes(size))));
        }

        let modified = setting("mtime")
            .and_then(|v| std::str::from_utf8(v).ok()?.split('.').next()?.parse().ok())
            .or_else(|| number(&block[136..148]).and_then(|n| i64::try_from(n).ok()));
        let mut entry = Entry {
            name,
            other_name: None,
            mode: number(&block[100..108]).map(|m| (m & 0o7777) as u32),
            modified,
            size: None,
            packed: size,
            is_archive: false,
            kind: what,
        };
        for (level, text) in found {
            self.add(level, Some(&entry.name), text);
        }
        let index = self.entries.len();
        let is_file = entry.kind == Kind::File;
        if is_file {
            self.sink.start(index, &entry)?;
        }
        self.entries.push(entry.clone());
        let mut head: Vec<u8> = Vec::new();
        self.contents(size, |tar, part| {
            let take = BLOCK.saturating_sub(head.len()).min(part.len());
            head.extend_from_slice(&part[..take]);
            if is_file { Ok(tar.sink.data(part)?) } else { Ok(()) }
        })?;
        if is_file {
            self.sink.end()?;
            entry.is_archive = looks_like_archive(&head);
        }
        entry.size = Some(if is_file { size } else { 0 });
        self.entries[index] = entry;
        Ok(())
    }

    /// Two empty blocks end a tar. Some tools stop there, others go on.
    fn after_end(&mut self) -> Result<(), Stop> {
        let end = self.at;
        let mut other = 0;
        let mut buf = vec![0; CHUNK];
        loop {
            let n = self.stream.fill(&mut buf)?;
            if n == 0 {
                break;
            }
            for (i, block) in buf[..n].chunks(BLOCK).enumerate() {
                if is_header(block) {
                    let at = self.at + (i * BLOCK) as u64;
                    self.add(
                        Level::Unsafe,
                        None,
                        format!("another file comes after the end of the tar (at byte {at}); some tools show it, others do not"),
                    );
                    // Reading on still checks the compressed data to its end.
                    while self.stream.fill(&mut buf)? > 0 {}
                    return Ok(());
                }
            }
            other += buf[..n].iter().filter(|&&b| b != 0).count() as u64;
            self.at += n as u64;
        }
        if other > 0 {
            self.add(Level::LookFirst, None, format!("other data come after the end of the tar (at byte {end}); no tool shows them"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(number(b"0000644\0"), Some(0o644));
        assert_eq!(number(b"   644 \0"), Some(0o644));
        assert_eq!(number(b"00000000000"), Some(0));
        assert_eq!(number(&[0; 12]), Some(0));
        assert_eq!(number(&[0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0]), Some(8 << 30));
        assert_eq!(number(&[0xff; 12]), None);
        assert_eq!(number(b"0000-12\0"), None);
        assert_eq!(number(b"89"), None);
        let mut block = [0; BLOCK];
        assert!(has_clean_numbers(&block));
        block[136..148].copy_from_slice(b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\0"); // before 1970
        assert!(has_clean_numbers(&block));
        block[108..116].copy_from_slice(b"  1750 \0");
        assert!(has_clean_numbers(&block));
        block[148..156].copy_from_slice(b"010326\0$");
        assert!(!has_clean_numbers(&block));
        block[155] = b' ';
        for bad in [b"00:0000\0", b"0000 12\0", b"0000\x0012\0", b"\x810000000"[..8].try_into().unwrap()] {
            block[329..337].copy_from_slice(bad);
            assert!(!has_clean_numbers(&block), "{bad:?}");
        }
    }

    #[test]
    fn extended_records() {
        assert_eq!(records(b"9 path=a\n"), Some(vec![(b"path".to_vec(), b"a".to_vec())]));
        assert_eq!(records(b"12 path=a\nb\n").unwrap()[0].1, b"a\nb");
        for bad in [&b"8 path=a\n"[..], b"99 path=a\n", b"path=a\n", b"0 \n", b"+9 path=a\n", b"9 path a\n"] {
            assert_eq!(records(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(forges(b"x\n12 path=evil"));
        assert!(!forges(b"two\nlines and 12 path=x"));
    }
}
