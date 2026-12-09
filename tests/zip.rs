//! Hand-built zips, one for each thing the check must find.

use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::io::{Cursor, Write};
use verify_archive::finding::{Answer, Level};
use verify_archive::{Check, Limits, check_reader};

#[derive(Clone)]
struct E {
    name: Vec<u8>,
    data: Vec<u8>,
    deflate: bool,
    made_by: u16,
    attributes: u32,
    flags: u16,
    method: Option<u16>,
    /// A different name in the entry's own header.
    local_name: Option<Vec<u8>>,
    /// Left out of the index.
    hidden: bool,
    descriptor: bool,
    /// Pretend the data unpacks to this size.
    declared_size: Option<u32>,
    crc: Option<u32>,
    /// Bytes added after the compressed data, counted in its size.
    padding: Vec<u8>,
}

fn e(name: &str, data: &str) -> E {
    E {
        name: name.as_bytes().to_vec(),
        data: data.as_bytes().to_vec(),
        deflate: true,
        made_by: 20,
        attributes: 0,
        flags: 0,
        method: None,
        local_name: None,
        hidden: false,
        descriptor: false,
        declared_size: None,
        crc: None,
        padding: Vec::new(),
    }
}

fn link(name: &str, target: &str) -> E {
    E {
        made_by: 3 << 8 | 20,
        attributes: 0o120777 << 16,
        deflate: false,
        ..e(name, target)
    }
}

struct Built {
    bytes: Vec<u8>,
    /// Where each entry's header starts.
    offsets: Vec<u32>,
    index: usize,
}

fn build(entries: &[E], prefix: &[u8], comment: &[u8]) -> Built {
    let mut out = prefix.to_vec();
    let mut index = Vec::new();
    let mut offsets = Vec::new();
    let mut listed = 0u16;
    for x in entries {
        let packed = if x.deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&x.data).unwrap();
            enc.finish().unwrap()
        } else {
            x.data.clone()
        };
        let mut packed = packed;
        packed.extend_from_slice(&x.padding);
        let crc = x.crc.unwrap_or_else(|| crc32fast::hash(&x.data));
        let size = x.declared_size.unwrap_or(x.data.len() as u32);
        let method = x.method.unwrap_or(if x.deflate { 8 } else { 0 });
        let flags = x.flags | if x.descriptor { 8 } else { 0 };
        let offset = out.len() as u32;
        offsets.push(offset);
        let local_name = x.local_name.as_ref().unwrap_or(&x.name);
        let (lcrc, lpacked, lsize) = if x.descriptor {
            (0, 0, 0)
        } else {
            (crc, packed.len() as u32, size)
        };
        out.extend_from_slice(b"PK\x03\x04");
        for v in [20u16, flags, method, 0, 0x21] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [lcrc, lpacked, lsize] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(local_name);
        out.extend_from_slice(&packed);
        if x.descriptor {
            out.extend_from_slice(b"PK\x07\x08");
            for v in [crc, packed.len() as u32, size] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        if x.hidden {
            continue;
        }
        listed += 1;
        index.extend_from_slice(b"PK\x01\x02");
        for v in [x.made_by, 20, flags, method, 0, 0x21] {
            index.extend_from_slice(&v.to_le_bytes());
        }
        for v in [crc, packed.len() as u32, size] {
            index.extend_from_slice(&v.to_le_bytes());
        }
        for v in [x.name.len() as u16, 0, 0, 0, 0] {
            index.extend_from_slice(&v.to_le_bytes());
        }
        index.extend_from_slice(&x.attributes.to_le_bytes());
        index.extend_from_slice(&offset.to_le_bytes());
        index.extend_from_slice(&x.name);
    }
    let index_at = out.len();
    out.extend_from_slice(&index);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&listed.to_le_bytes());
    out.extend_from_slice(&listed.to_le_bytes());
    out.extend_from_slice(&(index.len() as u32).to_le_bytes());
    out.extend_from_slice(&(index_at as u32).to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    Built {
        bytes: out,
        offsets,
        index: index_at,
    }
}

fn zip(entries: &[E]) -> Vec<u8> {
    build(entries, b"", b"").bytes
}

fn run(bytes: &[u8]) -> Check {
    check_reader(Cursor::new(bytes), &Limits::default()).unwrap()
}

fn answer(bytes: &[u8]) -> Answer {
    run(bytes).answer
}

#[track_caller]
fn expect(bytes: &[u8], want: Answer, words: &str) {
    let check = run(bytes);
    let texts: Vec<_> = check.findings.iter().map(|f| f.text.as_str()).collect();
    assert_eq!(check.answer, want, "{texts:#?}");
    assert!(
        texts.iter().any(|t| t.contains(words)),
        "no finding with {words:?} in {texts:#?}"
    );
}

fn plain() -> Vec<E> {
    vec![
        e("readme.txt", "hello hello hello hello"),
        E {
            deflate: false,
            ..e("dir/stored.bin", "abc")
        },
        e("dir/", ""),
    ]
}

#[test]
fn ordinary_zip() {
    let check = run(&zip(&plain()));
    assert_eq!(
        check.answer,
        Answer::NothingWrongFound,
        "{:#?}",
        check.findings
    );
    assert_eq!(check.entries.len(), 3);
    assert_eq!(check.entries[0].size, Some(23));
}

#[test]
fn empty_zip() {
    assert_eq!(answer(&zip(&[])), Answer::NothingWrongFound);
}

#[test]
fn not_a_zip() {
    assert_eq!(answer(b""), Answer::CantTell);
    assert_eq!(answer(b"hello, world"), Answer::CantTell);
    assert_eq!(answer(b"\x1f\x8b\x08\0\0\0"), Answer::CantTell);
}

#[test]
fn data_descriptors() {
    let entries: Vec<E> = plain()
        .into_iter()
        .map(|x| E {
            descriptor: true,
            ..x
        })
        .collect();
    let check = run(&zip(&entries));
    assert_eq!(
        check.answer,
        Answer::NothingWrongFound,
        "{:#?}",
        check.findings
    );
}

#[test]
fn path_escape() {
    expect(
        &zip(&[e("../evil.txt", "x")]),
        Answer::UnsafeToUnpack,
        "outside",
    );
}

#[test]
fn entry_missing_from_the_index() {
    let mut entries = plain();
    entries.insert(
        1,
        E {
            hidden: true,
            ..e("secret.exe", "MZ hidden")
        },
    );
    expect(&zip(&entries), Answer::UnsafeToUnpack, "does not list");
    // The same, as the last entry.
    let mut entries = plain();
    entries.push(E {
        hidden: true,
        ..e("secret.exe", "MZ hidden")
    });
    expect(&zip(&entries), Answer::UnsafeToUnpack, "does not list");
}

#[test]
fn self_extractor_prefix_is_only_a_note() {
    let built = build(&plain(), b"MZ\x90\0 pretend program", b"");
    expect(&built.bytes, Answer::LookFirst, "self-extracting");
}

#[test]
fn prefix_without_adjusted_offsets() {
    let prefix = b"MZ\x90\0 pretend program";
    let mut built = build(&plain(), b"", b"");
    // Offsets as if the program were not there.
    let mut bytes = prefix.to_vec();
    bytes.append(&mut built.bytes);
    built.bytes = bytes;
    let check = run(&built.bytes);
    assert_eq!(check.answer, Answer::LookFirst, "{:#?}", check.findings);
    assert_eq!(check.entries.len(), 3);
    assert!(check.entries.iter().all(|e| e.size.is_some()));
}

#[test]
fn two_zips_joined() {
    let first = zip(&[e("first.txt", "one")]);
    let second = zip(&[e("second.txt", "two")]);
    let mut joined = first.clone();
    joined.extend_from_slice(&second);
    // Offsets of the second zip are relative to its own start.
    expect(&joined, Answer::UnsafeToUnpack, "does not list");
}

#[test]
fn data_after_the_zip() {
    let mut bytes = zip(&plain());
    bytes.extend_from_slice(b"trailing junk");
    expect(&bytes, Answer::LookFirst, "after the zip");
}

#[test]
fn names_disagree() {
    let entries = [E {
        local_name: Some(b"other.exe".to_vec()),
        ..e("readme.txt", "x")
    }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "in its own header");
}

#[test]
fn overlapping_entries() {
    let built = build(&[e("a.txt", "aaaa"), e("b.txt", "bbbb")], b"", b"");
    let mut bytes = built.bytes.clone();
    // Point the second index entry at the first entry's header.
    let second = bytes[built.index..]
        .windows(4)
        .enumerate()
        .filter(|(_, w)| w == b"PK\x01\x02")
        .nth(1)
        .unwrap()
        .0
        + built.index;
    bytes[second + 42..second + 46].copy_from_slice(&built.offsets[0].to_le_bytes());
    let check = run(&bytes);
    assert_eq!(
        check.answer,
        Answer::UnsafeToUnpack,
        "{:#?}",
        check.findings
    );
    assert!(check.findings.iter().any(|f| f.text.contains("overlaps")));
}

#[test]
fn bad_checksum() {
    let entries = [E {
        crc: Some(1234),
        ..e("a.txt", "hello")
    }];
    expect(&zip(&entries), Answer::Damaged, "checksum");
}

#[test]
fn bigger_than_it_says() {
    let entries = [E {
        declared_size: Some(10),
        ..e("bomb.bin", &"0".repeat(100_000))
    }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "zip bomb");
}

#[test]
fn bytes_hidden_after_compressed_data() {
    let entries = [E {
        padding: b"PAYLOAD".to_vec(),
        ..e("a.txt", "hello hello")
    }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "hidden after");
}

#[test]
fn link_outside() {
    expect(
        &zip(&[link("l", "../../etc")]),
        Answer::UnsafeToUnpack,
        "outside",
    );
    expect(
        &zip(&[link("dir/l", "../other"), e("other", "x")]),
        Answer::LookFirst,
        "inside the folder",
    );
    expect(
        &zip(&[link("l", "."), e("l/x", "x")]),
        Answer::UnsafeToUnpack,
        "through the link",
    );
}

#[test]
fn encrypted_and_unknown_methods() {
    expect(
        &zip(&[E {
            flags: 1,
            ..e("a.txt", "x")
        }]),
        Answer::CantTell,
        "encrypted",
    );
    expect(
        &zip(&[E {
            method: Some(12),
            ..e("a.txt", "x")
        }]),
        Answer::CantTell,
        "bzip2",
    );
}

#[test]
fn same_name_twice() {
    expect(
        &zip(&[e("a.txt", "1"), e("A.TXT", "2")]),
        Answer::LookFirst,
        "upper and lower case",
    );
    expect(
        &zip(&[e("a.txt", "1"), e("a.txt", "2")]),
        Answer::LookFirst,
        "more than once",
    );
}

#[test]
fn fake_end_record_in_the_comment() {
    let built = build(&plain(), b"", b"");
    // A second end record, at the very end, inside the comment of the first.
    let real_end = built.bytes.len() - 22;
    let mut fake = built.bytes[real_end..].to_vec();
    fake[8..10].copy_from_slice(&1u16.to_le_bytes());
    fake[10..12].copy_from_slice(&1u16.to_le_bytes());
    let mut bytes = built.bytes.clone();
    bytes[real_end + 20..real_end + 22].copy_from_slice(&22u16.to_le_bytes());
    bytes.extend_from_slice(&fake);
    let check = run(&bytes);
    assert_eq!(
        check.answer,
        Answer::UnsafeToUnpack,
        "{:#?}",
        check.findings
    );
}

#[test]
fn more_entries_than_counted() {
    let mut bytes = zip(&plain());
    let end = bytes.len() - 22;
    bytes[end + 8..end + 12].copy_from_slice(&[2, 0, 2, 0]);
    expect(&bytes, Answer::UnsafeToUnpack, "disagree on which files");
}

#[test]
fn cut_at_every_length() {
    let mut entries = plain();
    entries.push(link("l", "readme.txt"));
    let bytes = build(&entries, b"", b"a comment").bytes;
    for len in 0..bytes.len() {
        let got = answer(&bytes[..len]);
        assert_ne!(got, Answer::NothingWrongFound, "cut at {len}");
        assert_ne!(got, Answer::LookFirst, "cut at {len}");
    }
}

#[test]
fn every_byte_changed() {
    let built = build(&plain(), b"", b"c");
    let bytes = &built.bytes;
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    // Bytes that must never change unnoticed: every name, checksum and size, and
    // stored data. Deflate data is left out: its last byte has padding bits that no
    // decoder reads, and any change that alters the contents fails the checksum.
    let mut watched = Vec::new();
    for (n, &offset) in built.offsets.iter().enumerate() {
        let at = offset as usize;
        let packed = u16_at(at + 18);
        let name = u16_at(at + 26);
        let stored = u16_at(at + 8) == 0;
        watched.extend(at + 14..at + 30 + name + if stored { packed } else { 0 });
        let central = (built.index..bytes.len())
            .filter(|&i| bytes[i..].starts_with(b"PK\x01\x02"))
            .nth(n)
            .unwrap();
        watched.extend(central + 16..central + 28);
        watched.extend(central + 46..central + 46 + u16_at(central + 28));
    }
    for i in 0..bytes.len() {
        for x in [0x01, 0x80, 0xff] {
            let mut changed = bytes.clone();
            changed[i] ^= x;
            // Never panics, whatever the byte.
            let check = run(&changed);
            if watched.contains(&i) {
                assert_ne!(check.answer, Answer::NothingWrongFound, "byte {i} ^ {x:#x}");
            }
        }
    }
}

#[test]
fn many_overlapping_entries_hit_the_limit() {
    // One entry of 1 MB of zeros, listed 64 times.
    let built = build(&[e("zeros", &"\0".repeat(1 << 20))], b"", b"");
    let entry_end = built.index;
    let one = built.bytes[entry_end..built.bytes.len() - 22].to_vec();
    let mut bytes = built.bytes[..entry_end].to_vec();
    for i in 0..64u16 {
        let mut copy = one.clone();
        let name_at = 46;
        copy[name_at..name_at + 5].copy_from_slice(format!("z{i:04}").as_bytes());
        bytes.extend_from_slice(&copy);
    }
    let index_len = (one.len() * 64) as u32;
    bytes.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    bytes.extend_from_slice(&64u16.to_le_bytes());
    bytes.extend_from_slice(&64u16.to_le_bytes());
    bytes.extend_from_slice(&index_len.to_le_bytes());
    bytes.extend_from_slice(&(entry_end as u32).to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    let limits = Limits {
        max_size: 8 << 20,
        ..Limits::default()
    };
    let check = check_reader(Cursor::new(&bytes), &limits).unwrap();
    assert_eq!(check.answer, Answer::UnsafeToUnpack);
    assert!(check.findings.iter().any(|f| f.level == Level::CantTell));
}

#[test]
fn fake_signatures_everywhere_stay_fast() {
    // 20 MB of "PK\x03\x04" that never makes a believable header, before a real zip.
    let mut bytes = b"PK\x03\x04".repeat(5 << 20);
    let offset = bytes.len();
    bytes.extend_from_slice(&zip(&plain()));
    let start = std::time::Instant::now();
    let check = run(&bytes);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    // The zip's offsets leave out the 20 MB in front, which is noticed and allowed.
    assert_eq!(check.answer, Answer::LookFirst, "{:#?}", check.findings);
    assert!(offset > 0);
}
