//! Reads a zip from its raw bytes and accounts for every byte of it.
//!
//! Ordinary zip libraries read the index at the end and trust it. This reader also
//! reads each entry's own header, checks the two agree, and looks at every byte the
//! index does not explain, because that is where hidden files live.

use crate::entry::{Entry, Kind, Sink, looks_like_archive};
use crate::finding::{Finding, Level};
use crate::names::quote;
use crate::report::bytes;
use crate::zstd::Zstd;
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::time::Instant;

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const END64: &[u8] = b"PK\x06\x06";
const LOCATOR: &[u8] = b"PK\x06\x07";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";

const MAX16: u64 = 0xffff;
const MAX32: u64 = 0xffff_ffff;
const CHUNK: usize = 1 << 16;
/// Largest index read into memory.
const MAX_INDEX: u64 = 1 << 28;
/// Methods that real zips use, for telling a header from random bytes.
const KNOWN_METHODS: &[u16] = &[0, 1, 6, 8, 9, 12, 14, 19, 93, 95, 96, 97, 98, 99];

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Total bytes unpacked in memory before giving up.
    pub max_size: u64,
    pub max_entries: u64,
    pub max_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_size: 16 << 30, max_entries: 1_000_000, max_seconds: 600 }
    }
}

pub struct Scan {
    pub entries: Vec<Entry>,
    pub findings: Vec<Finding>,
}

/// Whether the file has a zip end record near its end.
pub fn has_end<R: Read + Seek>(reader: R) -> io::Result<bool> {
    Ok(Source::new(reader)?.find_end()?.is_some())
}

/// Whether the file ends exactly like a zip, comment included.
pub fn ends_as_zip<R: Read + Seek>(reader: R) -> io::Result<bool> {
    let mut src = Source::new(reader)?;
    let Some(at) = src.find_end()? else { return Ok(false) };
    let end = src.get(at, 22)?.unwrap_or_default();
    Ok(believable_end(&end, src.len - at) && at + 22 + u16_at(&end, 20) == src.len)
}

pub fn scan<R: Read + Seek>(reader: R, limits: &Limits, sink: &mut dyn Sink) -> io::Result<Scan> {
    let mut zip =
        Zip { src: Source::new(reader)?, limits: *limits, findings: Vec::new(), started: Instant::now(), measured: 0, stopped: false };
    let entries = zip.read(sink)?;
    Ok(Scan { entries, findings: zip.findings })
}

struct Source<R> {
    reader: R,
    len: u64,
}

impl<R: Read + Seek> Source<R> {
    fn new(mut reader: R) -> io::Result<Self> {
        let len = reader.seek(SeekFrom::End(0))?;
        Ok(Self { reader, len })
    }

    /// `n` bytes at `at`, or None when the file is shorter.
    fn get(&mut self, at: u64, n: u64) -> io::Result<Option<Vec<u8>>> {
        match at.checked_add(n) {
            Some(end) if end <= self.len => {}
            _ => return Ok(None),
        }
        self.reader.seek(SeekFrom::Start(at))?;
        let mut buf = vec![0; n as usize];
        self.reader.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    /// As many of `n` bytes at `at` as the file has.
    fn get_some(&mut self, at: u64, n: u64) -> io::Result<Vec<u8>> {
        let n = n.min(self.len.saturating_sub(at));
        Ok(self.get(at, n)?.unwrap_or_default())
    }

    /// The last end record that fits in the file, as most tools pick it.
    fn find_end(&mut self) -> io::Result<Option<u64>> {
        let tail = self.len.min(22 + MAX16);
        let start = self.len - tail;
        let buf = self.get_some(start, tail)?;
        if buf.len() < 22 {
            return Ok(None);
        }
        Ok((0..=buf.len() - 22).rev().find(|&i| &buf[i..i + 4] == END).map(|i| start + i as u64))
    }
}

fn u16_at(b: &[u8], at: usize) -> u64 {
    u64::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut x = [0; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

/// One extra field by its id.
fn field(extra: &[u8], id: u64) -> Option<&[u8]> {
    let mut at = 0;
    while at + 4 <= extra.len() {
        let this = u16_at(extra, at);
        let len = u16_at(extra, at + 2) as usize;
        let data = extra.get(at + 4..at + 4 + len)?;
        if this == id {
            return Some(data);
        }
        at += 4 + len;
    }
    None
}

/// Every name in the Info-ZIP Unicode path fields, and whether all of them are in order.
/// Tools differ in which of several they take, and in what they do with a wrong one.
fn names_in_extra(extra: &[u8], raw_name: &[u8]) -> (Vec<String>, bool) {
    let mut names = Vec::new();
    let mut good = true;
    let mut at = 0;
    while at + 4 <= extra.len() {
        let len = u16_at(extra, at + 2) as usize;
        let Some(data) = extra.get(at + 4..at + 4 + len) else { break };
        if u16_at(extra, at) == 0x7075 && data.len() >= 5 {
            good &= data[0] == 1 && u32_at(data, 1) == u64::from(crc32fast::hash(raw_name));
            names.push(String::from_utf8_lossy(&data[5..]).into_owned());
        }
        at += 4 + len;
    }
    (names, good)
}

fn count_fields(extra: &[u8], id: u64) -> usize {
    let (mut at, mut count) = (0, 0);
    while at + 4 <= extra.len() {
        count += usize::from(u16_at(extra, at) == id);
        at += 4 + u16_at(extra, at + 2) as usize;
    }
    count
}

/// Whether a comment or an extra field holds parts of another zip.
fn holds_records(data: &[u8]) -> bool {
    (0..data.len().saturating_sub(3)).any(|i| {
        let rest = &data[i..];
        rest.starts_with(b"PK")
            && (rest.starts_with(LOCAL) && believable_local(rest)
                || rest.starts_with(CENTRAL) && believable_central(rest)
                || believable_end64(rest))
    })
}

const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

fn decode(raw: &[u8], utf8: bool) -> (String, bool) {
    if utf8 {
        return match std::str::from_utf8(raw) {
            Ok(s) => (s.to_owned(), true),
            Err(_) => (String::from_utf8_lossy(raw).into_owned(), false),
        };
    }
    let high: Vec<char> = CP437.chars().collect();
    let name = raw.iter().map(|&b| if b < 0x80 { char::from(b) } else { high[usize::from(b - 0x80)] }).collect();
    (name, true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Before,
    Between,
    After,
}

struct Span {
    start: u64,
    end: u64,
    /// The entry's name, or a description of a record.
    what: String,
    entry: bool,
}

/// An entry as the index describes it, plus what its own header says.
struct Raw {
    name: String,
    raw_name: Vec<u8>,
    other_name: Option<String>,
    made_by: u64,
    flags: u64,
    method: u64,
    crc: u64,
    packed: u64,
    size: u64,
    attributes: u64,
    offset: u64,
    modified: Option<i64>,
    /// Its own header leaves the size open, to be written after the data.
    is_open_ended: bool,
    /// Where the data starts, once the entry's own header is read.
    data: Option<u64>,
}

enum End {
    Done,
    /// Bytes left over after the compressed data ended.
    Hidden(u64),
    TooBig,
    Cut,
    Broken,
    Limit,
}

struct Measured {
    size: u64,
    crc: u32,
    head: Vec<u8>,
    end: End,
}

struct Zip<R> {
    src: Source<R>,
    limits: Limits,
    findings: Vec<Finding>,
    started: Instant,
    /// Bytes unpacked so far, for the size limit.
    measured: u64,
    /// A limit was reached and measuring stopped.
    stopped: bool,
}

impl<R: Read + Seek> Zip<R> {
    fn add(&mut self, level: Level, entry: Option<&str>, text: impl Into<String>) {
        self.findings.push(Finding::new(level, entry, text));
    }

    fn read(&mut self, sink: &mut dyn Sink) -> io::Result<Vec<Entry>> {
        let len = self.src.len;
        let Some(end_at) = self.src.find_end()? else {
            self.add(Level::Damaged, None, "the index at the end of the zip is missing; the file is cut off or is not a zip");
            return Ok(Vec::new());
        };
        let e = self.src.get(end_at, 22)?.unwrap_or_default();
        let comment_end = end_at + 22 + u16_at(&e, 20);
        if comment_end > len {
            self.add(Level::Damaged, None, "the file is cut off inside the zip comment");
        }
        let comment = self.src.get_some(end_at + 22, u16_at(&e, 20))?;
        if holds_records(&comment) || comment.windows(4).any(|w| w == END) {
            self.add(Level::Unsafe, None, "the zip comment holds parts of another zip; tools may show different contents");
        }
        let mut spans = vec![Span { start: end_at, end: comment_end.min(len), what: "the end record".into(), entry: false }];

        let (disk, index_disk) = (u16_at(&e, 4), u16_at(&e, 6));
        let (on_disk, mut count) = (u16_at(&e, 8), u16_at(&e, 10));
        let (mut index_size, mut index_at) = (u32_at(&e, 12), u32_at(&e, 16));
        let mut records_start = end_at;
        let mut split = (disk != 0 && disk != MAX16) || (index_disk != 0 && index_disk != MAX16) || on_disk != count;

        let locator = match end_at.checked_sub(20) {
            Some(at) => self.src.get(at, 20)?.filter(|l| &l[..4] == LOCATOR),
            None => None,
        };
        if let Some(loc) = locator {
            records_start = end_at - 20;
            spans.push(Span { start: records_start, end: end_at, what: "the zip64 locator".into(), entry: false });
            split |= u32_at(&loc, 4) != 0 || u32_at(&loc, 16) > 1;
            let mut found = None;
            for at in [Some(u64_at(&loc, 8)), records_start.checked_sub(56)].into_iter().flatten() {
                if let Some(rec) = self.src.get(at, 56)?.filter(|r| &r[..4] == END64) {
                    found = Some((at, rec));
                    break;
                }
            }
            let Some((at, rec)) = found else {
                self.add(Level::Damaged, None, "the zip64 end record is missing");
                return Ok(Vec::new());
            };
            // Two versions of the record exist; the longer one is for encryption nobody uses.
            if u64_at(&rec, 4) != 44 {
                self.add(Level::LookFirst, None, "the zip64 end record is longer than usual");
            }
            let rec_end = at.saturating_add(u64_at(&rec, 4)).saturating_add(12);
            spans.push(Span { start: at, end: rec_end.min(len), what: "the zip64 end record".into(), entry: false });
            records_start = at;
            split |= u32_at(&rec, 16) != 0 || u32_at(&rec, 20) != 0;
            split |= u64_at(&rec, 24) != u64_at(&rec, 32);
            let mut differ = false;
            let mut pick = |small: u64, max: u64, big: u64| {
                if small != max && small != big {
                    differ = true;
                }
                big
            };
            count = pick(count, MAX16, u64_at(&rec, 32));
            index_size = pick(index_size, MAX32, u64_at(&rec, 40));
            index_at = pick(index_at, MAX32, u64_at(&rec, 48));
            if differ {
                self.add(
                    Level::Unsafe,
                    None,
                    "the zip has two end records that disagree about its index; tools may show different contents",
                );
            }
        } else if index_at == MAX32 {
            self.add(Level::Damaged, None, "the zip64 end record is missing");
            return Ok(Vec::new());
        }
        if split {
            self.add(Level::CantTell, None, "the zip is split across several files; only single-file zips can be checked");
            return Ok(Vec::new());
        }
        if count > self.limits.max_entries {
            self.too_many();
            return Ok(Vec::new());
        }

        // Where the index really is. Some self-extracting programs keep offsets that
        // leave out the program in front; tools like unzip then shift every offset.
        let Some(actual) = records_start.checked_sub(index_size) else {
            self.add(Level::Damaged, None, "the index is larger than the file");
            return Ok(Vec::new());
        };
        let starts_index = |src: &mut Source<R>, at: u64| -> io::Result<bool> { Ok(src.get(at, 4)?.is_some_and(|s| s == CENTRAL)) };
        let shift = if index_at == actual || (index_at < actual && (count == 0 || starts_index(&mut self.src, index_at)?)) {
            0
        } else if index_at < actual && starts_index(&mut self.src, actual)? {
            let shift = actual - index_at;
            self.add(
                Level::LookFirst,
                None,
                format!("the offsets inside the zip leave out the {} in front of it; most tools cope, some do not", bytes(shift)),
            );
            shift
        } else {
            self.add(Level::Damaged, None, "the index is not where the zip says it is");
            return Ok(Vec::new());
        };
        let index_start = index_at + shift;
        if index_size > MAX_INDEX {
            self.add(Level::CantTell, None, format!("the index is larger than {}", bytes(MAX_INDEX)));
            return Ok(Vec::new());
        }
        spans.push(Span { start: index_start, end: index_start + index_size, what: "the index".into(), entry: false });
        let index = self.src.get(index_start, index_size)?.unwrap_or_default();

        let Some(mut raws) = self.read_index(&index, count, shift) else {
            return Ok(Vec::new());
        };

        for raw in &mut raws {
            // Stopping here, not later: with headers missing, every gap would look hidden.
            if self.out_of_time() {
                return Ok(raws.iter().map(entry).collect());
            }
            if raw.offset >= index_start {
                let name = raw.name.clone();
                self.add(Level::Unsafe, Some(&name), "lies behind the index, where tools that read from the front do not look");
            }
            if let Some(span) = self.read_local(raw)? {
                spans.push(span);
            }
        }
        self.cover(&mut spans, comment_end)?;
        self.measure_all(raws, sink)
    }

    fn too_many(&mut self) {
        self.add(Level::CantTell, None, format!("the zip has more than {} entries, the most this checks", self.limits.max_entries));
    }

    fn read_index(&mut self, index: &[u8], count: u64, shift: u64) -> Option<Vec<Raw>> {
        let mut raws = Vec::new();
        let mut p = 0;
        while p + 46 <= index.len() && &index[p..p + 4] == CENTRAL {
            let h = &index[p..];
            let name_len = u16_at(h, 28) as usize;
            let extra_len = u16_at(h, 30) as usize;
            let total = 46 + name_len + extra_len + u16_at(h, 32) as usize;
            if total > h.len() {
                break;
            }
            let raw_name = h[46..46 + name_len].to_vec();
            let extra = &h[46 + name_len..46 + name_len + extra_len];
            let flags = u16_at(h, 8);
            let (name, valid) = decode(&raw_name, flags & 0x800 != 0);
            if !valid {
                self.add(Level::LookFirst, Some(&name), "has a name that is not valid UTF-8");
            }
            if h[6] > 63 {
                self.add(Level::LookFirst, Some(&name), "asks for a version of zip that does not exist; some tools refuse it");
            }
            let (mut size, mut packed, mut offset) = (u32_at(h, 24), u32_at(h, 20), u32_at(h, 42));
            if let Some(z) = field(extra, 1) {
                let mut at = 0;
                for value in [&mut size, &mut packed, &mut offset] {
                    if *value == MAX32 {
                        if let Some(b) = z.get(at..at + 8) {
                            *value = u64_at(b, 0);
                        }
                        at += 8;
                    }
                }
            }
            if count_fields(extra, 1) > 1 {
                self.add(Level::Unsafe, Some(&name), "has its sizes in the index more than once; tools disagree on which count");
            }
            let (names, good) = names_in_extra(extra, &raw_name);
            let mut others = names.into_iter().filter(|n| *n != name);
            let other_name = others.next();
            if other_name.is_some() && (!good || flags & 0x800 != 0) || others.any(|n| Some(&n) != other_name.as_ref()) {
                self.add(Level::Unsafe, Some(&name), "has another name in the index that only some tools use");
            }
            if holds_records(&h[46 + name_len..total]) {
                self.add(
                    Level::Unsafe,
                    Some(&name),
                    "has parts of another zip in its comment or extra data; tools may show different contents",
                );
            }
            // The time in the header itself is a local time of an unknown place.
            let modified = field(extra, 0x5455).filter(|t| t.len() >= 5 && t[0] & 1 != 0).map(|t| i64::from(u32_at(t, 1) as u32 as i32));
            raws.push(Raw {
                name,
                raw_name,
                other_name,
                made_by: u16_at(h, 4),
                flags,
                method: u16_at(h, 10),
                crc: u32_at(h, 16),
                packed,
                size,
                attributes: u32_at(h, 38),
                offset: offset.saturating_add(shift),
                modified,
                is_open_ended: false,
                data: None,
            });
            if raws.len() as u64 > self.limits.max_entries {
                self.too_many();
                return None;
            }
            p += total;
        }
        let found = raws.len() as u64;
        if found < count {
            self.add(Level::Damaged, None, format!("the index says it lists {count} entries, but only {found} could be read"));
        } else if found > count {
            if found > MAX16 && found % (MAX16 + 1) == count % (MAX16 + 1) {
                self.add(Level::LookFirst, None, "the zip has more than 65,535 entries but not the zip64 records; older tools miss some");
            } else {
                self.add(
                    Level::Unsafe,
                    None,
                    format!("the index lists {found} entries but says it has {count}; tools disagree on which files are in it"),
                );
            }
        } else if p < index.len() {
            self.add(Level::Damaged, None, format!("the index has {} that belong to no entry", bytes((index.len() - p) as u64)));
        }
        Some(raws)
    }

    /// Reads an entry's own header, compares it with the index, and returns the bytes it covers.
    fn read_local(&mut self, raw: &mut Raw) -> io::Result<Option<Span>> {
        let name = raw.name.clone();
        let Some(h) = self.src.get(raw.offset, 30)? else {
            self.add(Level::Damaged, Some(&name), "is missing: the file is cut off before it");
            return Ok(None);
        };
        if &h[..4] != LOCAL {
            self.add(Level::Damaged, Some(&name), "has no header where the index says it starts");
            return Ok(None);
        }
        let flags = u16_at(&h, 6);
        let name_len = u16_at(&h, 26);
        let extra_len = u16_at(&h, 28);
        let Some(var) = self.src.get(raw.offset + 30, name_len + extra_len)? else {
            self.add(Level::Damaged, Some(&name), "is cut off");
            return Ok(None);
        };
        let (local_name, extra) = var.split_at(name_len as usize);
        if local_name != raw.raw_name {
            let (shown, _) = decode(local_name, flags & 0x800 != 0);
            self.add(Level::Unsafe, Some(&name), format!("is called {} in its own header; tools disagree on its name", quote(&shown)));
        }
        if u16_at(&h, 8) != raw.method {
            self.add(Level::Unsafe, Some(&name), "has a header and an index entry that disagree on how it is compressed");
        }
        let watched = if raw.raw_name.is_ascii() { 0x2049 } else { 0x2849 };
        if (flags ^ raw.flags) & watched != 0 {
            self.add(Level::Unsafe, Some(&name), "has a header and an index entry that disagree on its flags, such as encryption");
        }
        // A second name that is not in the index as well, or is another one there.
        let (names, good) = names_in_extra(extra, local_name);
        let mut others = names.iter().filter(|n| **n != name).peekable();
        if others.peek().is_some() && (!good || others.any(|n| Some(n) != raw.other_name.as_ref())) {
            self.add(Level::Unsafe, Some(&name), "has another name in its own header that only some tools use");
        }
        if count_fields(extra, 1) > 1 {
            self.add(Level::Unsafe, Some(&name), "has its sizes in its own header more than once; tools disagree on which count");
        }
        if holds_records(extra) {
            self.add(Level::Unsafe, Some(&name), "has parts of another zip in its extra data; tools may show different contents");
        }
        let (crc, mut packed, mut size) = (u32_at(&h, 14), u32_at(&h, 18), u32_at(&h, 22));
        if (packed == MAX32 || size == MAX32)
            && let Some(z) = field(extra, 1)
        {
            if let Some(b) = z.get(0..8) {
                size = u64_at(b, 0);
            }
            if let Some(b) = z.get(8..16) {
                packed = u64_at(b, 0);
            }
        }
        let agree = |local: u64, index: u64| local == index || (flags & 8 != 0 && local == 0);
        if !(agree(crc, raw.crc) && agree(packed, raw.packed) && agree(size, raw.size)) {
            self.add(Level::Unsafe, Some(&name), "has a header and an index entry that disagree on its size or checksum");
        }

        raw.is_open_ended = flags & 8 != 0 && packed != raw.packed;
        let data = raw.offset + 30 + name_len + extra_len;
        raw.data = Some(data);
        let Some(data_end) = data.checked_add(raw.packed).filter(|&e| e <= self.src.len) else {
            self.add(Level::Damaged, Some(&name), "is cut off");
            raw.data = None;
            return Ok(Some(Span { start: raw.offset, end: self.src.len, what: name, entry: true }));
        };
        let mut end = data_end;
        if flags & 8 != 0 {
            let d = self.src.get_some(data_end, 24)?;
            let base = if d.starts_with(DESCRIPTOR) { 4 } else { 0 };
            let short = d.len() >= base + 12
                && u32_at(&d, base) == raw.crc
                && u32_at(&d, base + 4) == raw.packed
                && u32_at(&d, base + 8) == raw.size;
            let long = d.len() >= base + 20
                && u32_at(&d, base) == raw.crc
                && u64_at(&d, base + 4) == raw.packed
                && u64_at(&d, base + 12) == raw.size;
            if short {
                end += base as u64 + 12;
            } else if long {
                end += base as u64 + 20;
            } else if d.len() < base + 12 {
                self.add(Level::Damaged, Some(&name), "is cut off");
                end = self.src.len;
            } else {
                self.add(Level::Unsafe, Some(&name), "has a size record after its data that disagrees with the index");
                end += base as u64 + 12;
            }
        }
        Ok(Some(Span { start: raw.offset, end, what: name, entry: true }))
    }

    /// Accounts for every byte: overlaps, and bytes that belong to nothing.
    fn cover(&mut self, spans: &mut [Span], comment_end: u64) -> io::Result<()> {
        spans.sort_by_key(|s| (s.start, s.end));
        let mut cursor = 0;
        let mut last: Option<usize> = None;
        for i in 0..spans.len() {
            let (start, end) = (spans[i].start, spans[i].end);
            if let Some(j) = last.filter(|_| start < cursor) {
                let (a, b) = (&spans[j], &spans[i]);
                let (entry, other) = if b.entry { (b, a) } else { (a, b) };
                let other = if other.entry { quote(&other.what) } else { other.what.clone() };
                let text = if entry.entry {
                    format!("overlaps {other}; overlapping entries are a zip bomb trick and hide data")
                } else {
                    format!("{} overlaps {other}", entry.what)
                };
                let name = entry.entry.then(|| entry.what.clone());
                self.add(Level::Unsafe, name.as_deref(), text);
            } else if start > cursor {
                let place = if last.is_none() { Place::Before } else { Place::Between };
                self.classify(cursor, start, place)?;
            }
            if end > cursor {
                cursor = end;
                last = Some(i);
            }
        }
        if comment_end < self.src.len {
            self.classify(comment_end, self.src.len, Place::After)?;
        }
        Ok(())
    }

    /// Bytes the index does not explain.
    fn classify(&mut self, start: u64, end: u64, place: Place) -> io::Result<()> {
        let size = bytes(end - start);
        let (local, index) = self.signatures(start, end)?;
        let whose = match place {
            Place::Before => "the data before the zip".to_owned(),
            Place::Between => "the gap between entries".to_owned(),
            Place::After => "the data after the zip".to_owned(),
        };
        if let Some(at) = local {
            self.add(
                Level::Unsafe,
                None,
                format!("{whose} holds a file the index does not list (at byte {at}); some tools show it, others do not"),
            );
        } else if index {
            self.add(Level::Unsafe, None, format!("{whose} holds a second zip index; tools may show different contents"));
        } else if place == Place::Between && self.src.get(end.saturating_sub(16), 16)?.is_some_and(|m| m == b"APK Sig Block 42") {
            self.add(Level::Note, None, "the zip holds an Android signature, which was not checked");
        } else {
            let text = match place {
                Place::Before => format!("{size} of other data come before the zip (normal for a self-extracting program)"),
                Place::Between => format!("{size} between entries at byte {start} belong to no file; no tool shows them"),
                Place::After => format!("{size} of other data come after the zip"),
            };
            self.add(Level::LookFirst, None, text);
        }
        Ok(())
    }

    /// The first believable entry header, and whether a believable index record, in a range.
    /// Works from one buffer per megabyte, so a file full of fake signatures stays fast.
    fn signatures(&mut self, start: u64, end: u64) -> io::Result<(Option<u64>, bool)> {
        // Room after the range for a whole header and name.
        const AHEAD: u64 = 46 + 1024;
        let mut index = false;
        let mut at = start;
        while at < end {
            if self.out_of_time() {
                return Ok((None, index));
            }
            let n = (end - at).min(1 << 20);
            let buf = self.src.get_some(at, n + AHEAD)?;
            for i in 0..(n as usize).min(buf.len()) {
                let rest = &buf[i..];
                if !rest.starts_with(b"PK") {
                    continue;
                }
                if rest.starts_with(LOCAL) && believable_local(rest) {
                    return Ok((Some(at + i as u64), index));
                }
                index |= rest.starts_with(CENTRAL) && believable_central(rest) || believable_end64(rest);
                index |= rest.starts_with(END) && believable_end(rest, self.src.len - (at + i as u64));
            }
            at += n;
        }
        Ok((None, index))
    }

    /// True, and said once, when the time limit has passed.
    fn out_of_time(&mut self) -> bool {
        if self.started.elapsed().as_secs() <= self.limits.max_seconds {
            return false;
        }
        if !self.stopped {
            self.stopped = true;
            self.add(Level::CantTell, None, self.limits.time_text());
        }
        true
    }

    fn measure_all(&mut self, raws: Vec<Raw>, sink: &mut dyn Sink) -> io::Result<Vec<Entry>> {
        let mut entries: Vec<Entry> = raws.iter().map(entry).collect();
        let mut order: Vec<usize> = (0..raws.len()).filter(|&i| raws[i].data.is_some()).collect();
        order.sort_by_key(|&i| raws[i].data);
        for i in order {
            if self.stopped {
                break;
            }
            let raw = &raws[i];
            let name = raw.name.as_str();
            if raw.flags & 0x41 != 0 {
                self.add(Level::CantTell, Some(name), "is encrypted, so its contents cannot be checked");
                continue;
            }
            if raw.flags & 0x20 != 0 {
                self.add(Level::CantTell, Some(name), "is a patch for another file, which this version cannot read");
                continue;
            }
            if !matches!(raw.method, 0 | 8 | 12 | 93 | 95) {
                self.add(
                    Level::CantTell,
                    Some(name),
                    format!("uses compression method {} ({}), which this version cannot read", raw.method, method_name(raw.method)),
                );
                continue;
            }
            let stored_differs = raw.method == 0 && raw.packed != raw.size;
            if stored_differs {
                self.add(
                    Level::Unsafe,
                    Some(name),
                    "is stored without compression, but its two sizes differ; tools disagree on where it ends",
                );
            }
            if raw.method == 0 && raw.is_open_ended && self.fake_end(raw)? {
                self.add(
                    Level::Unsafe,
                    Some(name),
                    "holds a false mark for its own end; tools that read from the front go on in the middle of it",
                );
            }
            let head_len = if matches!(entries[i].kind, Kind::Link(_)) { 4096 } else { 512 };
            let is_file = entries[i].kind == Kind::File;
            if is_file {
                sink.start(i, &entries[i])?;
            }
            let mut take = |part: &[u8]| if is_file { sink.data(part) } else { Ok(()) };
            let m = if matches!(raw.method, 0 | 8) {
                self.measure(raw, head_len, &mut take)?
            } else {
                self.measure_other(raw, head_len, &mut take)?
            };
            if is_file {
                sink.end()?;
            }
            self.measured += m.size;
            match m.end {
                End::Limit => {
                    self.stopped = true;
                    continue;
                }
                End::TooBig => self.add(Level::Unsafe, Some(name), "unpacks to more than its header says (a zip bomb trick)"),
                End::Cut => self.add(Level::Damaged, Some(name), "has compressed data that is cut off"),
                End::Broken => self.add(Level::Damaged, Some(name), "has compressed data that is broken"),
                End::Done | End::Hidden(_) => {
                    if let End::Hidden(n) = m.end {
                        self.add(Level::Unsafe, Some(name), format!("has {} hidden after its compressed data", bytes(n)));
                    }
                    if m.size < raw.size && !stored_differs {
                        self.add(Level::Damaged, Some(name), "unpacks to fewer bytes than its header says");
                    } else if u64::from(m.crc) != raw.crc {
                        self.add(Level::Damaged, Some(name), "has a checksum that does not match: the data is damaged");
                    }
                    let e = &mut entries[i];
                    e.size = Some(m.size);
                    match &mut e.kind {
                        Kind::Folder if m.size > 0 => {
                            self.add(Level::Unsafe, Some(name), "is a folder entry that holds data; unpacking tools skip it")
                        }
                        Kind::Link(target) if m.size <= 4096 => {
                            *target = String::from_utf8_lossy(&m.head).into_owned();
                        }
                        Kind::File => e.is_archive = looks_like_archive(&m.head),
                        _ => {}
                    }
                }
            }
        }
        Ok(entries)
    }

    /// Whether stored data holds a size record that fits the data before it. A tool that
    /// does not know the size would stop there. A zip inside the zip has such records too,
    /// but they fit only their own files.
    fn fake_end(&mut self, raw: &Raw) -> io::Result<bool> {
        const RECORD: u64 = 16;
        let Some(data) = raw.data else { return Ok(false) };
        let mut at = 0;
        while at + RECORD <= raw.packed {
            if self.out_of_time() {
                return Ok(false);
            }
            let n = (raw.packed - at).min(1 << 20);
            let buf = self.src.get_some(data + at, n)?;
            for i in 0..buf.len().saturating_sub(RECORD as usize - 1) {
                let here = at + i as u64;
                if buf[i..].starts_with(DESCRIPTOR) && u32_at(&buf, i + 8) == here && u32_at(&buf, i + 12) == here {
                    return Ok(true);
                }
            }
            at += if n < 1 << 20 { n } else { n - RECORD };
        }
        Ok(false)
    }

    /// bzip2, Zstandard and xz, which come as one stream each.
    fn measure_other(&mut self, raw: &Raw, head_len: usize, take: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<Measured> {
        let Some(at) = raw.data else {
            return Ok(Measured { size: 0, crc: 0, head: Vec::new(), end: End::Cut });
        };
        self.src.reader.seek(SeekFrom::Start(at))?;
        let source = BufReader::with_capacity(CHUNK, (&mut self.src.reader).take(raw.packed));
        let mut from = match raw.method {
            12 => Other::Bzip2(bzip2::bufread::BzDecoder::new(source)),
            93 => Other::Zstd(Box::new(Zstd::new(source))),
            _ => Other::Xz(Box::new(lzma_rust2::XzReader::new_mem_limit(source, false, 1 << 20))),
        };
        let allowance = self.limits.max_size.saturating_sub(self.measured);
        let mut hasher = crc32fast::Hasher::new();
        let mut m = Measured { size: 0, crc: 0, head: Vec::new(), end: End::Done };
        let mut out = vec![0; CHUNK];
        let mut limit = None;
        loop {
            let made = match from.read(&mut out) {
                Ok(0) => break,
                Ok(n) => &out[..n],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    m.end = if e.kind() == io::ErrorKind::UnexpectedEof { End::Cut } else { End::Broken };
                    break;
                }
            };
            m.size += made.len() as u64;
            if m.size > allowance {
                limit = Some(self.limits.size_text());
                break;
            }
            if self.started.elapsed().as_secs() > self.limits.max_seconds {
                limit = Some(self.limits.time_text());
                break;
            }
            if m.size > raw.size {
                m.end = End::TooBig;
                break;
            }
            hasher.update(made);
            m.head.extend_from_slice(&made[..made.len().min(head_len.saturating_sub(m.head.len()))]);
            take(made)?;
        }
        if matches!(m.end, End::Done) && limit.is_none() {
            let rest = from.left_over();
            if rest > 0 {
                m.end = End::Hidden(rest);
            }
        }
        if let Some(text) = limit {
            self.stopped = true;
            self.add(Level::CantTell, None, text);
            m.end = End::Limit;
        }
        m.crc = hasher.finalize();
        Ok(m)
    }

    fn measure(&mut self, raw: &Raw, head_len: usize, take_out: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<Measured> {
        let mut m = Measured { size: 0, crc: 0, head: Vec::new(), end: End::Done };
        let Some(mut at) = raw.data else {
            m.end = End::Cut;
            return Ok(m);
        };
        let allowance = self.limits.max_size.saturating_sub(self.measured);
        let mut hasher = crc32fast::Hasher::new();
        let mut left = raw.packed;
        let mut decompress = (raw.method == 8).then(|| Decompress::new(false));
        let mut out = vec![0; CHUNK];
        let mut input = Vec::new();
        let mut pos = 0;
        loop {
            if pos == input.len() && left > 0 {
                let n = left.min(CHUNK as u64);
                let Some(buf) = self.src.get(at, n)? else {
                    m.end = End::Cut;
                    break;
                };
                input = buf;
                pos = 0;
                at += n;
                left -= n;
            }
            let (used, made, status) = match &mut decompress {
                None => {
                    let n = input.len() - pos;
                    out[..n].copy_from_slice(&input[pos..]);
                    let status = if left == 0 { Ok(Status::StreamEnd) } else { Ok(Status::Ok) };
                    (n, n, status)
                }
                Some(d) => {
                    let (before_in, before_out) = (d.total_in(), d.total_out());
                    let status = d.decompress(&input[pos..], &mut out, FlushDecompress::None);
                    ((d.total_in() - before_in) as usize, (d.total_out() - before_out) as usize, status)
                }
            };
            pos += used;
            let produced = &out[..made];
            hasher.update(produced);
            if m.head.len() < head_len {
                let take = (head_len - m.head.len()).min(made);
                m.head.extend_from_slice(&produced[..take]);
            }
            m.size += made as u64;
            if m.size > allowance {
                self.stopped = true;
                self.add(Level::CantTell, None, self.limits.size_text());
                m.end = End::Limit;
                break;
            }
            if self.out_of_time() {
                m.end = End::Limit;
                break;
            }
            if raw.method == 8 && m.size > raw.size {
                m.end = End::TooBig;
                break;
            }
            take_out(produced)?;
            match status {
                Ok(Status::StreamEnd) => {
                    let rest = (input.len() - pos) as u64 + left;
                    if rest > 0 {
                        m.end = End::Hidden(rest);
                    }
                    break;
                }
                Ok(_) if used == 0 && made == 0 => {
                    m.end = if pos == input.len() && left == 0 { End::Cut } else { End::Broken };
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    m.end = End::Broken;
                    break;
                }
            }
        }
        m.crc = hasher.finalize();
        Ok(m)
    }
}

/// Decoders that say how much of the entry they left unread.
enum Other<R: Read> {
    Bzip2(bzip2::bufread::BzDecoder<BufReader<io::Take<R>>>),
    Zstd(Box<Zstd<BufReader<io::Take<R>>>>),
    Xz(Box<lzma_rust2::XzReader<BufReader<io::Take<R>>>>),
}

impl<R: Read> Other<R> {
    fn left_over(&self) -> u64 {
        let source = match self {
            Self::Bzip2(d) => d.get_ref(),
            Self::Zstd(d) => d.source(),
            Self::Xz(d) => d.inner(),
        };
        source.buffer().len() as u64 + source.get_ref().limit()
    }
}

impl<R: Read> Read for Other<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Bzip2(d) => d.read(buf),
            Self::Zstd(d) => d.read(buf),
            Self::Xz(d) => d.read(buf),
        }
    }
}

fn entry(raw: &Raw) -> Entry {
    let unix = matches!(raw.made_by >> 8, 3 | 19);
    let high = (raw.attributes >> 16) as u32;
    // Some tools take a link for a link whatever system the zip says it is from.
    let mode = (high != 0 && (unix || high & 0o170000 == 0o120000)).then_some(high);
    let slash = raw.name.ends_with('/') || raw.name.ends_with('\\');
    let kind = match mode.map(|m| m & 0o170000) {
        Some(0o120000) => Kind::Link(String::new()),
        Some(0o040000) => Kind::Folder,
        Some(0o020000 | 0o060000 | 0o010000 | 0o140000) => Kind::Special,
        _ if slash || (!unix && raw.attributes & 0x10 != 0) => Kind::Folder,
        _ => Kind::File,
    };
    Entry {
        name: raw.name.clone(),
        other_name: raw.other_name.clone(),
        kind,
        mode,
        modified: raw.modified,
        size: None,
        packed: raw.packed,
        is_archive: false,
    }
}

fn method_name(method: u64) -> &'static str {
    match method {
        9 => "Deflate64",
        12 => "bzip2",
        14 => "LZMA",
        93 => "Zstandard",
        95 => "XZ",
        98 => "PPMd",
        99 => "AES encryption",
        _ => "unknown",
    }
}

fn believable_name(name: Option<&[u8]>) -> bool {
    name.is_some_and(|n| !n.is_empty() && n.len() <= 1024 && n.iter().all(|&b| b >= 0x20 && b != 0x7f))
}

fn believable_local(h: &[u8]) -> bool {
    h.len() >= 30
        && u16_at(h, 4) <= 63
        && KNOWN_METHODS.contains(&(u16_at(h, 8) as u16))
        && believable_name(h.get(30..30 + u16_at(h, 26) as usize))
}

fn believable_central(h: &[u8]) -> bool {
    h.len() >= 46
        && u16_at(h, 6) <= 63
        && KNOWN_METHODS.contains(&(u16_at(h, 10) as u16))
        && believable_name(h.get(46..46 + u16_at(h, 28) as usize))
}

/// A zip64 end record, or the locator that points to one.
fn believable_end64(h: &[u8]) -> bool {
    h.starts_with(END64) && h.len() >= 56 && (44..1 << 20).contains(&u64_at(h, 4)) && u32_at(h, 16) == 0
        || h.starts_with(LOCATOR) && h.len() >= 20 && u32_at(h, 4) == 0 && u32_at(h, 16) <= 1
}

/// `left` is the number of bytes from the record to the end of the file.
fn believable_end(h: &[u8], left: u64) -> bool {
    h.len() >= 22 && u16_at(h, 4) == 0 && u16_at(h, 6) == 0 && u16_at(h, 8) == u16_at(h, 10) && 22 + u16_at(h, 20) <= left
}
