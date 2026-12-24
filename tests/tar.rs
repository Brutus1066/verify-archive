//! Hand-built tars, one for each way in which tools read the same tar differently.

use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::{Cursor, Write};
use std::path::Path;
use verify_archive::entry::{Kind, Nowhere};
use verify_archive::finding::Answer;
use verify_archive::{Check, Limits, check, check_reader};

struct H {
    name: Vec<u8>,
    kind: u8,
    size: u64,
    link: &'static str,
    mode: u32,
    magic: &'static [u8; 8],
    prefix: &'static str,
}

fn h(name: &str, kind: u8, size: usize) -> H {
    H { name: name.as_bytes().to_vec(), kind, size: size as u64, link: "", mode: 0o644, magic: b"ustar\x0000", prefix: "" }
}

fn header(x: &H) -> Vec<u8> {
    let mut b = vec![0; 512];
    let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    put(0, &x.name);
    put(100, format!("{:07o}\0", x.mode).as_bytes());
    put(124, format!("{:011o}\0", x.size).as_bytes());
    put(136, b"14524720400\0");
    put(156, &[x.kind]);
    put(157, x.link.as_bytes());
    put(257, x.magic);
    put(345, x.prefix.as_bytes());
    put(148, b"        ");
    let sum: u32 = b.iter().map(|&v| u32::from(v)).sum();
    b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    b
}

fn padded(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(data.len().next_multiple_of(512), 0);
    out
}

/// A header and its data.
fn one(name: &str, kind: u8, data: &[u8]) -> Vec<u8> {
    [header(&h(name, kind, data.len())), padded(data)].concat()
}

fn file(name: &str) -> Vec<u8> {
    one(name, b'0', b"contents")
}

fn link(name: &str, kind: u8, target: &'static str) -> Vec<u8> {
    header(&H { link: target, ..h(name, kind, 0) })
}

fn pax(kind: u8, settings: &[(&str, &str)]) -> Vec<u8> {
    let mut data = Vec::new();
    for (key, value) in settings {
        let rest = key.len() + value.len() + 3;
        let mut length = rest + 1;
        while length != rest + length.to_string().len() {
            length = rest + length.to_string().len();
        }
        data.extend(format!("{length} {key}={value}\n").as_bytes());
    }
    one("PaxHeader", kind, &data)
}

fn tar(parts: &[Vec<u8>]) -> Vec<u8> {
    [parts.concat(), vec![0; 1024]].concat()
}

fn run(bytes: &[u8]) -> Check {
    check_reader(Cursor::new(bytes), "inner", &Limits::default(), &mut Nowhere).unwrap()
}

#[track_caller]
fn expect(parts: &[Vec<u8>], want: Answer, words: &str) {
    let found = run(&tar(parts));
    let texts: Vec<_> = found.findings.iter().map(|f| f.text.as_str()).collect();
    assert_eq!(found.answer, want, "{texts:#?}");
    assert!(texts.iter().any(|t| t.contains(words)), "no finding with {words:?} in {texts:#?}");
}

#[track_caller]
fn fine(bytes: &[u8]) -> Check {
    let found = run(bytes);
    assert_eq!(found.answer, Answer::NothingWrongFound, "{:#?}", found.findings);
    found
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn ordinary_tar() {
    let parts = [one("./", b'5', b""), file("./a.txt"), one("dir/", b'5', b""), link("dir/l", b'2', "../a.txt"), link("b", b'1', "a.txt")];
    let found = fine(&tar(&parts));
    assert_eq!(found.entries.len(), 5);
    assert_eq!((found.format.as_str(), found.has_checksums), ("tar", false));
    let found = fine(&gz(&tar(&parts)));
    assert_eq!((found.format.as_str(), found.has_checksums), ("tar, gzip", true));
    assert_eq!(found.entries[1].size, Some(8));
    assert_eq!(fine(&tar(&[])).format, "tar");
    // An image that starts black is not an empty tar.
    let mut image = vec![0; 20_000];
    image.extend([5; 9]);
    assert_eq!(fine(&gz(&image)).format, "gzip");
    assert_eq!(run(&image).answer, Answer::CantTell);
    fine(&tar(&[pax(b'g', &[("comment", "two\nlines")]), pax(b'x', &[("path", "long"), ("mtime", "5.25")]), file("short")]));
}

#[test]
fn real_tars() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (name, format, entries) in [
        ("gnu.tar.gz", "tar, gzip", 10),
        ("pax.tar.xz", "tar, xz", 10),
        ("python.tar.gz", "tar, gzip", 10),
        ("ustar.tar", "tar", 8),
        ("v7.tar.bz2", "tar, bzip2", 8),
        ("bsdtar.tar.zst", "tar, zstd", 4),
        ("hello.txt.xz", "xz", 1),
    ] {
        let found = check(&dir.join(name), &Limits::default()).unwrap();
        assert_eq!(found.answer, Answer::NothingWrongFound, "{name}: {:#?}", found.findings);
        assert_eq!(found.format, format, "{name}");
        let names: Vec<_> = found.entries.iter().map(|e| &e.name).collect();
        assert_eq!(names.len(), entries, "{name}: {names:?}");
        if name != "hello.txt.xz" {
            let readme = found.entries.iter().find(|e| e.name.ends_with("readme.txt") && e.kind == Kind::File);
            assert!(readme.is_some_and(|e| e.size > Some(5)), "{name}: {names:?}");
        }
    }
    let found = check(&dir.join("gnu.tar.gz"), &Limits::default()).unwrap();
    assert!(found.entries.iter().any(|e| e.name.len() > 180), "the long name");
    assert!(found.entries.iter().any(|e| e.name == "tree/ä.txt"));
}

/// CVE-2025-62518: the header says 0 bytes, the extended header says how many there are, and
/// they are a tar of their own.
#[test]
fn two_sizes() {
    let inner = file("evil.sh");
    let size = inner.len().to_string();
    let outer = [pax(b'x', &[("size", &size)]), header(&h("data.bin", b'0', 0)), inner].concat();
    expect(&[outer], Answer::UnsafeToUnpack, "two sizes");
    // CVE-2026-33055: the other way round.
    let both = [pax(b'x', &[("size", "0")]), one("data.bin", b'0', &file("evil.sh"))].concat();
    expect(&[both], Answer::UnsafeToUnpack, "two sizes");
    // The same size twice is fine.
    fine(&tar(&[pax(b'x', &[("size", "8")]), file("a")]));
}

#[test]
fn a_size_meant_for_another_header() {
    let parts = [pax(b'x', &[("size", "8")]), one("././@LongLink", b'L', b"name\0"), file("a")];
    expect(&parts, Answer::UnsafeToUnpack, "followed by another header");
    expect(&[pax(b'g', &[("size", "8")]), file("a")], Answer::UnsafeToUnpack, "for all files");
    expect(&[pax(b'g', &[("linkpath", "/etc/passwd")]), file("a")], Answer::UnsafeToUnpack, "for all files");
}

#[test]
fn two_names() {
    expect(&[pax(b'x', &[("path", "a")]), one("L", b'L', b"b\0"), file("c")], Answer::UnsafeToUnpack, "two names");
    expect(&[pax(b'x', &[("path", "a")]), pax(b'x', &[("path", "b")]), file("c")], Answer::UnsafeToUnpack, "two extended headers");
    expect(&[pax(b'x', &[("path", "a"), ("path", "b")]), file("c")], Answer::UnsafeToUnpack, "two values");
    expect(&[one("L", b'L', b"a\0"), one("L", b'L', b"b\0"), file("c")], Answer::UnsafeToUnpack, "two long names");
    expect(&[one("L", b'L', b"a\0evil"), file("c")], Answer::UnsafeToUnpack, "goes on after its end");
    expect(&[pax(b'x', &[("path", "a")]), file("../c")], Answer::UnsafeToUnpack, "older name");
    let wrong_version = header(&H { magic: b"ustar\x0001", prefix: "etc", ..h("a", b'0', 0) });
    expect(&[wrong_version], Answer::UnsafeToUnpack, "two names");
}

#[test]
fn extended_headers_that_only_some_tools_understand() {
    expect(&[pax(b'x', &[(" path", "../x")]), file("a")], Answer::UnsafeToUnpack, "only some tools");
    expect(&[pax(b'x', &[("comment", "x\n16 path=../evil")]), file("a")], Answer::UnsafeToUnpack, "inside another setting");
    expect(&[pax(b'x', &[("path", "a\0b")]), file("a")], Answer::UnsafeToUnpack, "NUL");
    expect(&[pax(b'x', &[("size", "Infinity")]), file("a")], Answer::Damaged, "not a number");
    expect(&[one("x", b'x', b"path=a\n"), file("a")], Answer::Damaged, "broken");
}

#[test]
fn data_where_none_belongs() {
    let inner = file("evil.sh");
    for kind in *b"1235" {
        let x = header(&H { link: "a", ..h("b", kind, inner.len()) });
        expect(&[file("a"), x, inner.clone()], Answer::UnsafeToUnpack, "disagree on what follows");
    }
    expect(&[one("dir/", b'0', &inner)], Answer::UnsafeToUnpack, "disagree on what follows");
}

#[test]
fn files_behind_the_end() {
    let mut joined = tar(&[file("a")]);
    joined.extend(tar(&[file("evil")]));
    let found = run(&joined);
    assert_eq!(found.answer, Answer::UnsafeToUnpack, "{:#?}", found.findings);
    // One empty block already stops some tools.
    let found = run(&tar(&[file("a"), vec![0; 512], file("evil")]));
    assert_eq!(found.answer, Answer::UnsafeToUnpack, "{:#?}", found.findings);
    let mut junk = tar(&[file("a")]);
    junk.extend([7; 700]);
    assert_eq!(run(&junk).answer, Answer::LookFirst);
    let mut junk = gz(&tar(&[file("a")]));
    junk.extend(b"something else");
    assert_eq!(run(&junk).answer, Answer::LookFirst);
    // Two gzip members are one stream, and zeros are padding.
    let whole = tar(&[file("a"), file("b")]);
    let mut two = [gz(&whole[..700]), gz(&whole[700..])].concat();
    two.extend([0; 300]);
    assert_eq!(fine(&two).entries.len(), 2);
}

#[test]
fn a_tar_that_is_also_a_zip() {
    let zip = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/basic.zip")).unwrap();
    let found = run(&[tar(&[file("a")]), zip.clone()].concat());
    assert_eq!(found.answer, Answer::UnsafeToUnpack);
    assert!(found.findings.iter().any(|f| f.text.contains("ends as a zip")), "{:#?}", found.findings);
    // A zip inside is an ordinary file.
    fine(&tar(&[one("a.zip", b'0', &zip)]));
}

#[test]
fn links_and_second_names() {
    expect(&[link("l", b'2', "/etc")], Answer::UnsafeToUnpack, "outside");
    expect(&[link("l", b'2', "dir"), file("l/x")], Answer::UnsafeToUnpack, "through the link");
    // RUSTSEC-2018-0002 and RUSTSEC-2026-0067: a link, then something else in its place.
    expect(&[link("l", b'2', "dir"), file("l")], Answer::UnsafeToUnpack, "one of the two is a link");
    expect(&[link("l", b'2', "dir"), one("l/", b'5', b"")], Answer::UnsafeToUnpack, "one of the two is a link");
    // Man pages come like this. The link stays inside, so nothing outside is at risk.
    expect(&[file("PAM.7"), link("pam.7", b'2', "x")], Answer::LookFirst, "on Windows or macOS");
    // CVE-2026-23950: one folder on macOS, two names.
    expect(&[link("stra\u{df}e", b'2', "dir"), file("STRASSE/x")], Answer::UnsafeToUnpack, "through the link");
    expect(&[link("caf\u{e9}", b'2', "dir"), file("cafe\u{301}/x")], Answer::UnsafeToUnpack, "through the link");
    expect(&[file("dir/x"), link("pam", b'2', "PAM"), link("PAM", b'2', "dir/x")], Answer::LookFirst, "on Windows or macOS");
    // The harmless "a" must not hide the "A" that leads out on Linux.
    let decoy = [link("d/e/A", b'2', "../.."), link("d/e/a", b'2', "x"), link("l", b'2', "d/e/A/..")];
    expect(&decoy, Answer::UnsafeToUnpack, "outside");
    // Windows drops the dot.
    expect(&[link("l", b'2', "dir"), file("l./x")], Answer::UnsafeToUnpack, "through the link");
    // Only where a backslash is a letter does this lead outside.
    expect(&[link("l", b'2', "a\\b/../..")], Answer::UnsafeToUnpack, "outside");
    // Through another link this stays inside, but Windows never looks at that link.
    expect(&[link("a", b'2', "b/c/d"), link("l", b'2', "a/../../x")], Answer::UnsafeToUnpack, "outside");
    expect(&[link("a", b'1', "../../etc/passwd")], Answer::UnsafeToUnpack, "outside");
    expect(&[link("a", b'1', "c:evil")], Answer::UnsafeToUnpack, "outside");
    expect(&[link("d", b'2', "x"), link("a", b'1', "d/y")], Answer::UnsafeToUnpack, "leads through the link");
    expect(&[link("a", b'1', "nowhere")], Answer::LookFirst, "does not come before");
}

#[test]
fn what_cannot_be_checked() {
    let mut sparse = h("s", b'S', 8);
    sparse.magic = b"ustar  \0";
    expect(&[header(&sparse), padded(b"contents")], Answer::CantTell, "sparse");
    expect(&[pax(b'x', &[("GNU.sparse.name", "real")]), file("a")], Answer::CantTell, "sparse");
    expect(&[file("a"), one("d", b'D', b"x")], Answer::CantTell, "does not know");
    let limits = Limits { max_size: 1000, ..Limits::default() };
    let found = check_reader(Cursor::new(gz(&tar(&[file("a")]))), "", &limits, &mut Nowhere).unwrap();
    assert_eq!(found.answer, Answer::CantTell, "{:#?}", found.findings);
    let limits = Limits { max_entries: 1, ..Limits::default() };
    let found = check_reader(Cursor::new(tar(&[file("a"), file("b")])), "", &limits, &mut Nowhere).unwrap();
    assert_eq!(found.answer, Answer::CantTell, "{:#?}", found.findings);
}

#[test]
fn a_colon_is_a_letter_in_a_tar() {
    expect(&[file("man/Foo::Bar.3pm")], Answer::LookFirst, "colon");
}

#[test]
fn cut_at_every_length() {
    let bytes = tar(&[pax(b'x', &[("path", "a")]), file("a"), file("b")]);
    // Without the last empty block a tar is still complete.
    for len in 0..bytes.len() - 1024 {
        assert_ne!(run(&bytes[..len]).answer, Answer::NothingWrongFound, "cut at {len}");
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["gnu.tar.gz", "pax.tar.xz", "v7.tar.bz2", "bsdtar.tar.zst"] {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        for len in 0..bytes.len() {
            assert_ne!(run(&bytes[..len]).answer, Answer::NothingWrongFound, "{name} cut at {len}");
        }
    }
}

/// Whatever byte of a real compressed tar changes: the answer changes, or nothing that
/// comes out of it does.
#[test]
fn every_byte_changed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["gnu.tar.gz", "python.tar.gz", "pax.tar.xz", "v7.tar.bz2", "bsdtar.tar.zst"] {
        let good = std::fs::read(dir.join(name)).unwrap();
        let before = run(&good);
        let mut unnoticed = 0;
        for at in 0..good.len() {
            for flip in [0x01, 0x20, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] ^= flip;
                let after = run(&bad);
                if after.answer == Answer::NothingWrongFound {
                    assert_eq!(after.entries, before.entries, "{name}, byte {at}");
                    // A gzip header holds a date, a system and a file name, which nobody checks.
                    unnoticed += usize::from(at > 32);
                }
            }
        }
        // Unused bits.
        assert!(unnoticed < 16, "{name}: {unnoticed} changes");
    }
}
