//! Unpacks real archives into temporary folders and compares what comes out.

use std::fs;
use std::path::{Path, PathBuf};
use verify_archive::unpack::{Unpacked, unpack};
use verify_archive::{Limits, check};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn go(archive: &Path, to: &Path) -> Result<Unpacked, String> {
    let limits = Limits::default();
    let found = check(archive, &limits).unwrap();
    unpack(archive, &found, &limits, to).map_err(|e| e.why)
}

#[test]
fn real_tars() {
    for name in ["gnu.tar.gz", "pax.tar.xz", "python.tar.gz", "ustar.tar", "v7.tar.bz2"] {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("new/folder");
        let done = go(&fixture(name), &to).unwrap();
        let tree = to.join("tree");
        assert_eq!(fs::read(tree.join("readme.txt")).unwrap(), b"hello hello hello\n", "{name}");
        assert_eq!(fs::read(tree.join("second")).unwrap(), b"hello hello hello\n", "{name}");
        assert_eq!(fs::read(tree.join("dir/a.bin")).unwrap(), [b'a'; 3000], "{name}");
        assert!(tree.join("dir/empty").is_dir(), "{name}");
        let time = tree.join("dir/a.bin").metadata().unwrap().modified().unwrap();
        assert_eq!(time.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), 1_700_000_000, "{name}");
        // Windows makes links only for some users.
        assert_eq!(done.links + done.left_out.len() as u64, 1, "{name}: {done:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::read(tree.join("dir/link")).unwrap(), b"hello hello hello\n", "{name}");
            assert_eq!(fs::read_link(tree.join("dir/link")).unwrap(), Path::new("../readme.txt"));
            assert_eq!(tree.join("dir/a.bin").metadata().unwrap().permissions().mode() & 0o100, 0o100, "{name}");
            assert_eq!(tree.join("readme.txt").metadata().unwrap().permissions().mode() & 0o100, 0, "{name}");
        }
    }
}

#[test]
fn zips_and_single_files() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["basic.zip", "stream.zip", "zip64.zip", "bzip2.zip", "bsdtar.tar.zst"] {
        let to = dir.path().join(name);
        let found = check(&fixture(name), &Limits::default()).unwrap();
        let done = go(&fixture(name), &to).unwrap();
        assert!(done.files > 0 && done.left_out.is_empty(), "{name}: {done:?}");
        assert_eq!(done.bytes, found.entries.iter().filter_map(|e| e.size).sum::<u64>(), "{name}");
    }
    assert_eq!(fs::read(dir.path().join("bzip2.zip/a.txt")).unwrap(), "hello ".repeat(200).as_bytes());
    go(&fixture("hello.txt.xz"), &dir.path().join("x")).unwrap();
    assert_eq!(fs::read(dir.path().join("x/hello.txt")).unwrap(), "hello ".repeat(200).as_bytes());
}

#[test]
fn nothing_that_exists_is_touched() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("mine"), "mine").unwrap();
    assert!(go(&fixture("basic.zip"), dir.path()).unwrap_err().contains("not empty"));
    assert!(go(&fixture("basic.zip"), &dir.path().join("mine")).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    assert_eq!(fs::read(dir.path().join("mine")).unwrap(), b"mine");
}

#[test]
fn a_bad_answer_makes_no_folder() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.tar.gz");
    let mut bytes = fs::read(fixture("gnu.tar.gz")).unwrap();
    let last = bytes.len() - 6;
    bytes[last] ^= 1; // the checksum
    fs::write(&bad, bytes).unwrap();
    let to = dir.path().join("out");
    assert!(go(&bad, &to).unwrap_err().contains("answer above"));
    assert!(!to.exists());
}

#[test]
fn an_archive_that_changes_in_between() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.tar.gz");
    fs::copy(fixture("gnu.tar.gz"), &archive).unwrap();
    let found = check(&archive, &Limits::default()).unwrap();
    fs::copy(fixture("bsdtar.tar.zst"), &archive).unwrap();
    let to = dir.path().join("out");
    let failed = unpack(&archive, &found, &Limits::default(), &to).unwrap_err();
    assert!(failed.why.contains("changed"), "{}", failed.why);
}

#[cfg(windows)]
#[test]
fn the_mark_of_the_internet_goes_along() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("a.zip");
    fs::copy(fixture("basic.zip"), &archive).unwrap();
    let mark = "[ZoneTransfer]\r\nZoneId=3\r\n";
    fs::write(dir.path().join("a.zip:Zone.Identifier"), mark).unwrap();
    let to = dir.path().join("out");
    go(&archive, &to).unwrap();
    let found = check(&archive, &Limits::default()).unwrap();
    let file = found.entries.iter().find(|e| !e.name.ends_with('/')).unwrap();
    let written = fs::read_to_string(to.join(format!("{}:Zone.Identifier", file.name))).unwrap();
    assert_eq!(written, mark);
}
