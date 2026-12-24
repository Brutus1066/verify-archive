//! Hand-built zips, one for each thing the check must find.

use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::io::{Cursor, Write};
use verify_archive::entry::Nowhere;
use verify_archive::finding::{Answer, Level};
use verify_archive::{Check, Limits};

fn check_reader(reader: Cursor<&[u8]>, limits: &Limits) -> std::io::Result<Check> {
    verify_archive::check_reader(reader, "inner", limits, &mut Nowhere)
}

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
    /// Extra fields in its own header, and in the index.
    extra: [Vec<u8>; 2],
    comment: Vec<u8>,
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
        extra: [Vec::new(), Vec::new()],
        comment: Vec::new(),
    }
}

fn link(name: &str, target: &str) -> E {
    E { made_by: 3 << 8 | 20, attributes: 0o120777 << 16, deflate: false, ..e(name, target) }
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
        let (lcrc, lpacked, lsize) = if x.descriptor { (0, 0, 0) } else { (crc, packed.len() as u32, size) };
        out.extend_from_slice(b"PK\x03\x04");
        for v in [20u16, flags, method, 0, 0x21] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [lcrc, lpacked, lsize] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(x.extra[0].len() as u16).to_le_bytes());
        out.extend_from_slice(local_name);
        out.extend_from_slice(&x.extra[0]);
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
        for v in [x.name.len() as u16, x.extra[1].len() as u16, x.comment.len() as u16, 0, 0] {
            index.extend_from_slice(&v.to_le_bytes());
        }
        index.extend_from_slice(&x.attributes.to_le_bytes());
        index.extend_from_slice(&offset.to_le_bytes());
        index.extend_from_slice(&x.name);
        index.extend_from_slice(&x.extra[1]);
        index.extend_from_slice(&x.comment);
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
    Built { bytes: out, offsets, index: index_at }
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
    assert!(texts.iter().any(|t| t.contains(words)), "no finding with {words:?} in {texts:#?}");
}

fn plain() -> Vec<E> {
    vec![e("readme.txt", "hello hello hello hello"), E { deflate: false, ..e("dir/stored.bin", "abc") }, e("dir/", "")]
}

#[test]
fn ordinary_zip() {
    let check = run(&zip(&plain()));
    assert_eq!(check.answer, Answer::NothingWrongFound, "{:#?}", check.findings);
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
    assert_eq!(answer(b"\x1f\x8b\x08\0\0\0"), Answer::Damaged);
    assert_eq!(answer(b"7z\xbc\xaf\x27\x1c"), Answer::CantTell);
}

#[test]
fn data_descriptors() {
    let entries: Vec<E> = plain().into_iter().map(|x| E { descriptor: true, ..x }).collect();
    let check = run(&zip(&entries));
    assert_eq!(check.answer, Answer::NothingWrongFound, "{:#?}", check.findings);
}

#[test]
fn path_escape() {
    expect(&zip(&[e("../evil.txt", "x")]), Answer::UnsafeToUnpack, "outside");
}

#[test]
fn entry_missing_from_the_index() {
    let mut entries = plain();
    entries.insert(1, E { hidden: true, ..e("secret.exe", "MZ hidden") });
    expect(&zip(&entries), Answer::UnsafeToUnpack, "does not list");
    // The same, as the last entry.
    let mut entries = plain();
    entries.push(E { hidden: true, ..e("secret.exe", "MZ hidden") });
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
    let entries = [E { local_name: Some(b"other.exe".to_vec()), ..e("readme.txt", "x") }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "in its own header");
}

#[test]
fn overlapping_entries() {
    let built = build(&[e("a.txt", "aaaa"), e("b.txt", "bbbb")], b"", b"");
    let mut bytes = built.bytes.clone();
    // Point the second index entry at the first entry's header.
    let second = bytes[built.index..].windows(4).enumerate().filter(|(_, w)| w == b"PK\x01\x02").nth(1).unwrap().0 + built.index;
    bytes[second + 42..second + 46].copy_from_slice(&built.offsets[0].to_le_bytes());
    let check = run(&bytes);
    assert_eq!(check.answer, Answer::UnsafeToUnpack, "{:#?}", check.findings);
    assert!(check.findings.iter().any(|f| f.text.contains("overlaps")));
}

#[test]
fn bad_checksum() {
    let entries = [E { crc: Some(1234), ..e("a.txt", "hello") }];
    expect(&zip(&entries), Answer::Damaged, "checksum");
}

#[test]
fn bigger_than_it_says() {
    let entries = [E { declared_size: Some(10), ..e("bomb.bin", &"0".repeat(100_000)) }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "zip bomb");
}

#[test]
fn bytes_hidden_after_compressed_data() {
    let entries = [E { padding: b"PAYLOAD".to_vec(), ..e("a.txt", "hello hello") }];
    expect(&zip(&entries), Answer::UnsafeToUnpack, "hidden after");
}

#[test]
fn link_outside() {
    expect(&zip(&[link("l", "../../etc")]), Answer::UnsafeToUnpack, "outside");
    expect(&zip(&[link("dir/l", "../other"), e("other", "x")]), Answer::NothingWrongFound, "inside the folder");
    expect(&zip(&[link("l", "."), e("l/x", "x")]), Answer::UnsafeToUnpack, "through the link");
}

#[test]
fn encrypted_and_unknown_methods() {
    expect(&zip(&[E { flags: 1, ..e("a.txt", "x") }]), Answer::CantTell, "encrypted");
    expect(&zip(&[E { method: Some(14), ..e("a.txt", "x") }]), Answer::CantTell, "LZMA");
}

#[test]
fn same_name_twice() {
    expect(&zip(&[e("a.txt", "1"), e("A.TXT", "2")]), Answer::LookFirst, "same name as");
    expect(&zip(&[e("a.txt", "1"), e("a.txt", "2")]), Answer::LookFirst, "more than once");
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
    assert_eq!(check.answer, Answer::UnsafeToUnpack, "{:#?}", check.findings);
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
        let central = (built.index..bytes.len()).filter(|&i| bytes[i..].starts_with(b"PK\x01\x02")).nth(n).unwrap();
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
    let limits = Limits { max_size: 8 << 20, ..Limits::default() };
    let check = check_reader(Cursor::new(&bytes[..]), &limits).unwrap();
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

fn field(id: u16, data: &[u8]) -> Vec<u8> {
    [&id.to_le_bytes()[..], &(data.len() as u16).to_le_bytes(), data].concat()
}

/// The Info-ZIP field with a second name.
fn second_name(version: u8, for_name: &[u8], name: &str) -> Vec<u8> {
    field(0x7075, &[&[version][..], &crc32fast::hash(for_name).to_le_bytes(), name.as_bytes()].concat())
}

/// "A3" in the paper "My ZIP isn't your ZIP" (USENIX Security 2025).
#[test]
fn second_names() {
    let evil = |version, for_name: &[u8]| second_name(version, for_name, "evil.exe");
    let none = Vec::new;
    for extra in [
        [none(), evil(1, b"a.txt")],
        [evil(1, b"a.txt"), none()],
        [none(), evil(0, b"a.txt")],
        [evil(1, b"another"), none()],
        [none(), [second_name(1, b"a.txt", "a.txt"), evil(1, b"a.txt")].concat()],
    ] {
        let check = run(&zip(&[E { extra, ..e("a.txt", "x") }]));
        assert_eq!(check.answer, Answer::UnsafeToUnpack, "{:#?}", check.findings);
    }
    // What Info-ZIP writes for a name in an old code page.
    let name = b"caf\x82.txt".to_vec();
    let same = second_name(1, &name, "caf\u{e9}.txt");
    let normal = E { name: name.clone(), extra: [same.clone(), same.clone()], ..e("", "x") };
    assert_eq!(answer(&zip(&[normal])), Answer::NothingWrongFound);
    let other = second_name(1, &name, "other.txt");
    expect(&zip(&[E { name, extra: [other, same], ..e("", "x") }]), Answer::UnsafeToUnpack, "in its own header");
}

/// "A2": sizes in more than one zip64 field.
#[test]
fn sizes_given_twice() {
    let twice = [field(1, &[0; 16]), field(1, &[9; 16])].concat();
    expect(&zip(&[E { extra: [twice.clone(), Vec::new()], ..e("a", "x") }]), Answer::UnsafeToUnpack, "more than once");
    expect(&zip(&[E { extra: [Vec::new(), twice], ..e("a", "x") }]), Answer::UnsafeToUnpack, "more than once");
}

/// "A5": encrypted in one place only.
#[test]
fn encrypted_in_the_index_only() {
    let built = build(&[e("a.txt", "x")], b"", b"");
    let mut bytes = built.bytes;
    bytes[built.index + 8] |= 1;
    expect(&bytes, Answer::UnsafeToUnpack, "disagree on its flags");
}

/// "C1": what tools see that read from the front.
#[test]
fn read_from_the_front() {
    // A whole zip in the comment of an entry, and in the comment of the zip.
    let inner = zip(&[e("evil.exe", "MZ")]);
    expect(&zip(&[E { comment: inner.clone(), ..e("a", "x") }]), Answer::UnsafeToUnpack, "parts of another zip");
    expect(&zip(&[E { extra: [field(0x9999, &inner), Vec::new()], ..e("a", "x") }]), Answer::UnsafeToUnpack, "parts of another zip");
    let entry = &inner[..inner.len() - 22];
    expect(&build(&plain(), b"", entry).bytes, Answer::UnsafeToUnpack, "comment holds parts");
    // Python looks for the last mark and gives up on this one.
    expect(&build(&plain(), b"", b"PK\x05\x06").bytes, Answer::UnsafeToUnpack, "comment holds parts");

    // A stored file with a mark for its own end in the middle, and then another file.
    let mut data = b"harmless".to_vec();
    data.extend(b"PK\x07\x08");
    data.extend(crc32fast::hash(b"harmless").to_le_bytes());
    data.extend(8u32.to_le_bytes());
    data.extend(8u32.to_le_bytes());
    data.extend(entry);
    let trick = E { data, deflate: false, descriptor: true, ..e("a.txt", "") };
    expect(&zip(&[trick]), Answer::UnsafeToUnpack, "false mark");
    // A zip stored in a zip has such marks too, but they fit its own files.
    let inner = zip(&plain().into_iter().map(|x| E { descriptor: true, ..x }).collect::<Vec<_>>());
    let nested = E { data: inner, deflate: false, descriptor: true, ..e("a.zip", "") };
    assert_eq!(answer(&zip(&[nested])), Answer::NothingWrongFound);
}

#[test]
fn an_entry_behind_the_index() {
    let built = build(&[e("a", "x"), e("b", "y")], b"", b"");
    let (first, rest) = built.bytes.split_at(built.offsets[1] as usize);
    let (second, rest) = rest.split_at(built.index - first.len());
    let (index, end) = rest.split_at(rest.len() - 22);
    let mut index = index.to_vec();
    let at = index.len() / 2;
    let new = (first.len() + index.len()) as u32;
    index[at + 42..at + 46].copy_from_slice(&new.to_le_bytes());
    let mut end = end.to_vec();
    end[16..20].copy_from_slice(&(first.len() as u32).to_le_bytes());
    let check = run(&[first, &index, second, &end].concat());
    assert_eq!(check.answer, Answer::UnsafeToUnpack, "{:#?}", check.findings);
    assert!(check.findings.iter().any(|f| f.text.contains("behind the index")), "{:#?}", check.findings);
}

/// "C5": both kinds of end record, and they disagree.
#[test]
fn a_second_index_for_zip64() {
    let mut fake = b"PK\x06\x06".to_vec();
    fake.extend(44u64.to_le_bytes());
    fake.extend([45, 0, 45, 0]);
    fake.extend([0; 8]);
    for v in [1u64, 1, 50, 0] {
        fake.extend(v.to_le_bytes());
    }
    let last = plain().len() - 1;
    let mut entries = plain();
    entries[last].comment = fake;
    expect(&zip(&entries), Answer::UnsafeToUnpack, "parts of another zip");
}

#[test]
fn bzip2_and_xz_inside() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let check = run(&std::fs::read(dir.join("bzip2.zip")).unwrap());
    assert_eq!(check.answer, Answer::NothingWrongFound, "{:#?}", check.findings);
    assert_eq!(check.entries[0].size, Some(1200));

    let xz = std::fs::read(dir.join("hello.txt.xz")).unwrap();
    let text = "hello ".repeat(200);
    let packed = |data: Vec<u8>, size| E {
        data,
        deflate: false,
        method: Some(95),
        declared_size: Some(size),
        crc: Some(crc32fast::hash(text.as_bytes())),
        ..e("a.txt", "")
    };
    assert_eq!(answer(&zip(&[packed(xz.clone(), 1200)])), Answer::NothingWrongFound);
    expect(&zip(&[packed(xz.clone(), 100)]), Answer::UnsafeToUnpack, "zip bomb");
    expect(&zip(&[packed([xz.clone(), b"PAYLOAD!".to_vec()].concat(), 1200)]), Answer::UnsafeToUnpack, "hidden after");
    expect(&zip(&[packed(xz[..xz.len() - 9].to_vec(), 1200)]), Answer::Damaged, "cut off");
}

#[test]
fn an_android_signature_is_no_alarm() {
    let built = build(&plain(), b"", b"");
    let (files, rest) = built.bytes.split_at(built.index);
    let block = [&[7; 100][..], b"APK Sig Block 42"].concat();
    let mut rest = rest.to_vec();
    let at = rest.len() - 6;
    rest[at..at + 4].copy_from_slice(&((built.index + block.len()) as u32).to_le_bytes());
    expect(&[files, &block, &rest].concat(), Answer::NothingWrongFound, "Android signature");
}

#[test]
fn a_program_is_not_a_tar() {
    // A tar in front of a zip is two archives, not a self-extracting program.
    let mut tar = vec![0; 512];
    tar[0] = b'a';
    tar[257..263].copy_from_slice(b"ustar\0");
    let bytes = build(&plain(), &tar, b"").bytes;
    expect(&bytes, Answer::UnsafeToUnpack, "ends as a zip");
}

/// "A1" and "A4": how it is compressed, and whether it is a folder.
#[test]
fn method_and_folder_confusion() {
    let built = build(&[e("a.txt", "hello hello hello")], b"", b"");
    let mut bytes = built.bytes.clone();
    bytes[built.index + 10] = 0; // stored, says the index only
    expect(&bytes, Answer::UnsafeToUnpack, "disagree on how it is compressed");
    expect(&zip(&[e("dir/", "data")]), Answer::UnsafeToUnpack, "a folder entry that holds data");
    expect(&zip(&[E { attributes: 0x10, ..e("dir", "data") }]), Answer::UnsafeToUnpack, "a folder entry that holds data");
}

/// "C3": more entries than one of the two counters says.
#[test]
fn two_counters() {
    let mut bytes = zip(&plain());
    let end = bytes.len() - 22;
    bytes[end + 8] = 1;
    expect(&bytes, Answer::CantTell, "split across several files");
}
