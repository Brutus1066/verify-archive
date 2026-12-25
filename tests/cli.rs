//! Runs the program itself.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_verify-archive"))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"))
        .output()
        .unwrap()
}

fn text(out: &[u8]) -> String {
    String::from_utf8(out.to_vec()).unwrap()
}

#[test]
fn answers_and_exit_codes() {
    let good = run(&["gnu.tar.gz"]);
    assert_eq!(good.status.code(), Some(0));
    let shown = text(&good.stdout);
    assert!(shown.starts_with("NOTHING WRONG FOUND  gnu.tar.gz\n") && !shown.contains('\x1b'), "{shown}");
    assert!(shown.contains("tar, gzip, 4 files, 4 folders, 2 links"), "{shown}");
    assert!(text(&run(&["ustar.tar"]).stdout).contains("This format has no"));

    let missing = run(&["missing.zip"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(text(&missing.stderr).starts_with("error: missing.zip: "));
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["--max-size", "100", "gnu.tar.gz"]).status.code(), Some(2));
    // The most serious one decides, and the others are still checked.
    let both = run(&["missing.zip", "basic.zip"]);
    assert_eq!(both.status.code(), Some(2));
    assert!(text(&both.stdout).contains("basic.zip"));
}

#[test]
fn json() {
    let one: serde_json::Value = serde_json::from_slice(&run(&["--json", "--list", "gnu.tar.gz"]).stdout).unwrap();
    assert_eq!(one["answer"], "nothing_wrong_found");
    assert_eq!(one["exit_code"], 0);
    assert_eq!(one["entries"].as_array().unwrap().len(), 10);
    let two: serde_json::Value = serde_json::from_slice(&run(&["--json", "gnu.tar.gz", "missing"]).stdout).unwrap();
    assert_eq!(two[1]["exit_code"], 2);
}

#[test]
fn unpacking() {
    let dir = tempfile::tempdir().unwrap();
    let to = dir.path().join("out");
    let to = to.to_str().unwrap();
    let done = run(&["basic.zip", "--unpack", to]);
    assert_eq!(done.status.code(), Some(0), "{}", text(&done.stderr));
    assert!(text(&done.stdout).contains("Unpacked "));
    let again = run(&["basic.zip", "--unpack", to]);
    assert_eq!(again.status.code(), Some(2));
    assert!(text(&again.stderr).contains("not empty"));
    assert_eq!(run(&["basic.zip", "gnu.tar.gz", "--unpack", to]).status.code(), Some(2));
}

/// Other systems do this in the shell.
#[cfg(windows)]
#[test]
fn wildcards() {
    let all = run(&["--json", "*.zip"]);
    let list: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
    let zips = std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")).unwrap();
    let zips = zips.filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "zip")).count();
    assert!(zips > 2);
    assert_eq!(list.as_array().unwrap().len(), zips);
}
