//! Findings about names and links. A pure function of the entries, whatever the format.

use crate::entry::{Entry, Kind};
use crate::finding::{Finding, Level};
use std::collections::{HashMap, HashSet};
use unicode_normalization::{UnicodeNormalization, is_nfd};

/// Links followed in a row before giving up. Windows stops after 63, the others earlier.
const MAX_HOPS: usize = 64;

/// What separates the parts of a path. A backslash is one on Windows, and in zips made by some
/// Windows programs; elsewhere it is an ordinary letter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Split {
    Both,
    Slash,
}

/// `is_tar` because a tar comes from systems where a colon is an ordinary letter.
pub fn findings(entries: &[Entry], is_tar: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for entry in entries {
        path(&mut out, entry, &entry.name, is_tar);
        if let Some(other) = &entry.other_name {
            if other != &entry.name {
                path(&mut out, entry, other, is_tar);
            }
            if entry.name.is_ascii() && other != &entry.name {
                out.push(Finding::new(
                    Level::Unsafe,
                    Some(&entry.name),
                    format!("has a second name, {}, which some tools use instead", quote(other)),
                ));
            }
        }
        kind(&mut out, entry);
    }
    same_names(&mut out, entries);
    all_links(&mut out, entries);
    archives(&mut out, entries);
    out
}

/// Path components, split on both separators. Empty and `.` parts are dropped.
pub fn parts(name: &str) -> Vec<&str> {
    split(name, Split::Both)
}

pub fn split(name: &str, how: Split) -> Vec<&str> {
    name.split(|c| c == '/' || (c == '\\' && how == Split::Both)).filter(|p| !p.is_empty() && *p != ".").collect()
}

/// Whether unpacking this name without care would write outside the folder.
pub fn escapes(name: &str) -> bool {
    is_absolute(name) || parts(name).contains(&"..")
}

fn is_absolute(name: &str) -> bool {
    let bytes = name.as_bytes();
    name.starts_with(['/', '\\']) || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn path(out: &mut Vec<Finding>, entry: &Entry, name: &str, is_tar: bool) {
    let mut add = |level, text: &str| out.push(Finding::new(level, Some(&entry.name), text));
    if parts(name).is_empty() {
        // An entry for the top folder itself writes nothing: "./" in most tars, "/" in some zips.
        if !matches!(entry.kind, Kind::Folder) || name.contains('\0') {
            add(Level::Unsafe, "has no usable name");
        } else if !name.starts_with('.') {
            add(Level::LookFirst, "is a folder entry without a name; it will be skipped");
        }
        return;
    }
    if name.contains('\0') {
        add(Level::Unsafe, "has a NUL character in its name");
    }
    if is_absolute(name) {
        add(Level::Unsafe, "has an absolute path, so it would be written outside the folder");
    } else if name.contains(':') && is_tar {
        add(Level::LookFirst, "has a colon in its name, which Windows does not allow");
    } else if name.contains(':') {
        add(Level::Unsafe, "has a colon in its name: on Windows that writes a hidden stream or to another drive");
    }
    if parts(name).contains(&"..") {
        add(Level::Unsafe, "has `..` in its path, so it would be written outside the folder");
    }
    let mut reserved = false;
    let mut trailing = false;
    let mut invalid = false;
    for part in parts(name) {
        reserved |= is_reserved(part);
        trailing |= part != ".." && part.ends_with(['.', ' ']);
        invalid |= part.contains(['<', '>', '"', '|', '?', '*']);
    }
    if reserved {
        add(Level::LookFirst, "uses a name Windows reserves for devices (like CON or NUL)");
    }
    if trailing {
        add(Level::LookFirst, "has a name ending in a dot or space, which Windows drops");
    }
    if invalid {
        add(Level::LookFirst, "has a character Windows does not allow in names (< > \" | ? *)");
    }
    if name.chars().any(is_hidden_char) {
        add(Level::LookFirst, "has an invisible or direction-changing character in its name");
    }
    if !matches!(entry.kind, Kind::Folder)
        && let Some(last) = parts(name).last()
        && is_double_extension(last)
    {
        add(Level::LookFirst, "looks like a document but is a program (double extension)");
    }
}

pub fn is_reserved(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && stem.chars().count() == 4
            && stem.chars().last().is_some_and(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')))
}

pub fn is_hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{061c}' | '\u{feff}' | '\u{00ad}')
}

fn is_double_extension(last: &str) -> bool {
    const PROGRAMS: &[&str] =
        &["exe", "scr", "com", "bat", "cmd", "pif", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "lnk", "ps1", "cpl", "jar"];
    const DOCUMENTS: &[&str] = &[
        "jpg", "jpeg", "png", "gif", "bmp", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "mp3", "mp4", "avi", "mkv",
        "mov", "wav", "zip", "rar", "7z",
    ];
    let lower = last.to_lowercase();
    let mut pieces = lower.rsplit('.');
    let (Some(ext), Some(rest)) = (pieces.next(), pieces.next()) else {
        return false;
    };
    if !PROGRAMS.contains(&ext) {
        return false;
    }
    // "photo.jpg.exe", and also "photo.jpg      .exe".
    let inner = rest.trim_end();
    let padded = rest.len() - inner.len() >= 3;
    (pieces.next().is_some() && DOCUMENTS.contains(&inner)) || (padded && inner.contains('.'))
}

fn kind(out: &mut Vec<Finding>, entry: &Entry) {
    if matches!(entry.kind, Kind::Special) {
        out.push(Finding::new(Level::LookFirst, Some(&entry.name), "is a device, pipe or socket, not a file"));
    }
    // Only files: on folders, setgid just passes the group on to new files.
    if entry.mode.is_some_and(|m| m & 0o6000 != 0) && matches!(entry.kind, Kind::File) {
        out.push(Finding::new(Level::LookFirst, Some(&entry.name), "is marked to run as its owner (setuid or setgid)"));
    }
}

/// One part of a path as a file system sees it that ignores case: macOS also ignores how an
/// accent is written and takes "ß" for "ss", and Windows drops dots and spaces at the end.
fn fold(part: &str) -> String {
    let trimmed = part.trim_end_matches(['.', ' ']);
    let part = if trimmed.is_empty() { part } else { trimmed };
    if part.is_ascii() {
        return part.to_ascii_lowercase();
    }
    let lower = part.nfd().collect::<String>().to_uppercase().to_lowercase();
    if is_nfd(&lower) { lower } else { lower.nfd().collect() }
}

fn same_names(out: &mut Vec<Finding>, entries: &[Entry]) {
    let mut seen: HashMap<String, &Entry> = HashMap::new();
    for entry in entries {
        let key = parts(&entry.name).into_iter().map(fold).collect::<Vec<_>>().join("/");
        if key.is_empty() {
            continue;
        }
        let Some(first) = seen.get(key.as_str()) else {
            seen.insert(key, entry);
            continue;
        };
        let is_folder = |e: &Entry| matches!(e.kind, Kind::Folder);
        let is_same_name = parts(&first.name) == parts(&entry.name);
        let is_link = |e: &Entry| matches!(e.kind, Kind::Link(_));
        let text = if is_same_name && (is_link(first) || is_link(entry)) && first.kind != entry.kind {
            // The second one is written to wherever the first one leads.
            out.push(Finding::new(Level::Unsafe, Some(&entry.name), "has the same name as another entry, and one of the two is a link"));
            continue;
        } else if is_folder(first) && is_folder(entry) && is_same_name {
            // Making a folder twice changes nothing.
            continue;
        } else if is_same_name {
            "appears more than once; tools differ in which copy they keep".to_owned()
        } else {
            format!("is the same name as {} on Windows or macOS; there one replaces the other", quote(&first.name))
        };
        out.push(Finding::new(Level::LookFirst, Some(&entry.name), text));
    }
}

/// Link paths as a tree of folded parts, so every step costs one lookup however deep the
/// path is.
struct Links<'a> {
    children: HashMap<(usize, String), usize>,
    /// The target, for nodes that are links.
    targets: Vec<Option<&'a str>>,
    split: Split,
    case: Case,
    /// Two links share one place, so only one of them was followed.
    has_clash: bool,
}

/// Windows and macOS take "A" and "a" for one name, Linux does not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Ignored,
    Exact,
}

impl Case {
    fn key(self, part: &str) -> String {
        if self == Self::Exact { part.to_owned() } else { fold(part) }
    }
}

impl<'a> Links<'a> {
    const ROOT: usize = 0;

    fn new(entries: &'a [Entry], how: Split, case: Case) -> Self {
        let mut links = Self { children: HashMap::new(), targets: vec![None], split: how, case, has_clash: false };
        for entry in entries {
            if let Kind::Link(target) = &entry.kind {
                let mut node = Self::ROOT;
                for part in split(&entry.name, how) {
                    let next = links.targets.len();
                    node = *links.children.entry((node, case.key(part))).or_insert(next);
                    if node == next {
                        links.targets.push(None);
                    }
                }
                if node != Self::ROOT {
                    links.has_clash |= links.targets[node].is_some();
                    links.targets[node] = Some(target);
                }
            }
        }
        links
    }

    /// The node for a part below `node`, if any link lies there or deeper.
    fn child(&self, node: Option<usize>, part: &str) -> Option<usize> {
        self.children.get(&(node?, self.case.key(part))).copied()
    }

    fn target(&self, node: Option<usize>) -> Option<&'a str> {
        self.targets[node?]
    }

    /// The first link on the way along these parts, as a path.
    fn on_the_way(&self, path: &[&str]) -> Option<String> {
        let mut node = Some(Self::ROOT);
        for (i, part) in path.iter().enumerate() {
            node = self.child(node, part);
            node?;
            if self.target(node).is_some() {
                return Some(path[..=i].join("/"));
            }
        }
        None
    }
}

/// Steps all link-following may take, so an archive full of deep links cannot stall the check.
const MAX_STEPS: usize = 50_000_000;

fn all_links(out: &mut Vec<Finding>, entries: &[Entry]) {
    let backslash = |e: &Entry| {
        let target = match &e.kind {
            Kind::Link(t) | Kind::HardLink(t) => t.contains('\\'),
            _ => false,
        };
        target || e.name.contains('\\')
    };
    let before = out.len();
    let first = Links::new(entries, Split::Both, Case::Ignored);
    links(out, entries, &first);
    // Read the same links again as other systems do. "a\\b/../.." leads outside only where a
    // backslash is an ordinary letter, and "A" can hide "a" only where they are one name.
    let mut others = Vec::new();
    if first.has_clash {
        others.push((Split::Both, Case::Exact));
    }
    if entries.iter().any(backslash) {
        others.extend([(Split::Slash, Case::Ignored), (Split::Slash, Case::Exact)]);
    }
    for (how, case) in others {
        let known: HashSet<Option<String>> = out[before..].iter().filter(|f| f.level == Level::Unsafe).map(|f| f.entry.clone()).collect();
        let mut more = Vec::new();
        links(&mut more, entries, &Links::new(entries, how, case));
        out.extend(more.into_iter().filter(|f| f.level == Level::Unsafe && !known.contains(&f.entry)));
    }
}

fn links(out: &mut Vec<Finding>, entries: &[Entry], links: &Links) {
    let how = links.split;
    let mut budget = MAX_STEPS;
    let mut inside: Vec<(&str, &str)> = Vec::new();
    let mut files: HashSet<Vec<&str>> = HashSet::new();
    let has_hard_links = entries.iter().any(|e| matches!(e.kind, Kind::HardLink(_)));
    for entry in entries {
        let own = split(&entry.name, how);
        let parent = &own[..own.len().saturating_sub(1)];
        let mut add = |level, text: String| out.push(Finding::new(level, Some(&entry.name), text));
        if let Some(link) = links.on_the_way(parent) {
            add(Level::Unsafe, format!("would be written through the link {}", quote(&link)));
        }
        match &entry.kind {
            Kind::Link(target) => match resolve(links, parent, target, &mut budget) {
                Ok(true) => inside.push((&entry.name, target)),
                Ok(false) => add(Level::LookFirst, format!("is a link to {} that goes round in a loop", quote(target))),
                Err(None) => {
                    out.push(Finding::new(Level::CantTell, None, "there are too many links to follow them all"));
                    return;
                }
                Err(Some(why)) => add(Level::Unsafe, format!("is a link to {} that {why}", quote(target))),
            },
            Kind::HardLink(target) => {
                let to = split(target, how);
                if to.is_empty() || target.contains('\0') {
                    add(Level::Unsafe, format!("is a second name for {}, which is not a usable path", quote(target)));
                } else if is_absolute(target) || to.contains(&"..") {
                    add(Level::Unsafe, format!("is a second name for {}, a file outside the folder", quote(target)));
                } else if let Some(link) = links.on_the_way(&to) {
                    add(Level::Unsafe, format!("is a second name for {}, which leads through the link {}", quote(target), quote(&link)));
                } else if files.contains(&to) {
                    files.insert(own);
                } else {
                    add(Level::LookFirst, format!("is a second name for {}, which does not come before it in the archive", quote(target)));
                }
            }
            Kind::File if has_hard_links => {
                files.insert(own);
            }
            _ => {}
        }
    }
    match inside[..] {
        [] => {}
        [(name, target)] => {
            out.push(Finding::new(Level::Note, Some(name), format!("is a link to {}, inside the folder", quote(target))));
        }
        _ => out.push(Finding::new(Level::Note, None, format!("there are {} links; all of them stay inside the folder", inside.len()))),
    }
}

/// Follows a link target from its folder, through other links, inside an imaginary root.
/// False when it goes round in a loop, which leads nowhere. `Err(None)` means the step budget ran out.
fn resolve(links: &Links, parent: &[&str], target: &str, budget: &mut usize) -> Result<bool, Option<&'static str>> {
    if target.is_empty() || target.contains('\0') {
        return Err(Some("is not a usable path"));
    }
    if is_absolute(target) {
        return Err(Some("leads outside the folder"));
    }
    // Windows works out ".." before it follows any link, so that must stay inside as well.
    let mut depth = parent.len();
    for part in split(target, links.split) {
        *budget = budget.checked_sub(1).ok_or(None)?;
        depth = match part {
            ".." => depth.checked_sub(1).ok_or(Some("leads outside the folder"))?,
            _ => depth + 1,
        };
    }
    // The path so far, as tree nodes; None once it is off every link's path.
    let mut at: Vec<Option<usize>> = Vec::new();
    let mut node = Some(Links::ROOT);
    for part in parent {
        node = links.child(node, part);
        at.push(node);
    }
    let mut todo: Vec<&str> = split(target, links.split).into_iter().rev().collect();
    let mut hops = 0;
    while let Some(part) = todo.pop() {
        *budget = budget.checked_sub(1).ok_or(None)?;
        if part == ".." {
            if at.pop().is_none() {
                return Err(Some("leads outside the folder"));
            }
            continue;
        }
        let here = at.last().copied().unwrap_or(Some(Links::ROOT));
        let next = links.child(here, part);
        if let Some(link) = links.target(next) {
            hops += 1;
            if hops > MAX_HOPS {
                return Ok(false);
            }
            if link.is_empty() || is_absolute(link) {
                return Err(Some("leads outside the folder through another link"));
            }
            todo.extend(split(link, links.split).into_iter().rev());
        } else {
            at.push(next);
        }
    }
    Ok(true)
}

fn archives(out: &mut Vec<Finding>, entries: &[Entry]) {
    let count = entries.iter().filter(|e| e.is_archive).count();
    if count > 0 {
        let first = entries.iter().find(|e| e.is_archive).map(|e| e.name.as_str());
        let text = if count == 1 {
            "is an archive itself; it was not opened".to_owned()
        } else {
            format!("and {} more are archives themselves; they were not opened", count - 1)
        };
        out.push(Finding::new(Level::Note, first, text));
    }
}

/// A name in quotes, with anything that could fool the terminal made visible.
pub fn quote(name: &str) -> String {
    let mut out = String::from("\"");
    for c in name.chars() {
        if is_hidden_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> Entry {
        Entry {
            name: name.into(),
            other_name: None,
            kind: Kind::File,
            mode: None,
            modified: None,
            size: Some(1),
            packed: 1,
            is_archive: false,
        }
    }

    fn link(name: &str, target: &str) -> Entry {
        Entry { kind: Kind::Link(target.into()), ..file(name) }
    }

    fn worst(entries: &[Entry]) -> Option<Level> {
        findings(entries, false).iter().map(|f| f.level).max()
    }

    #[test]
    fn ordinary_names_are_fine() {
        let e = [file("a.txt"), file("dir/b.txt"), file("dir/sub/c.tar.gz")];
        assert_eq!(worst(&e), None);
    }

    #[test]
    fn escapes() {
        for name in [
            "../x",
            "a/../../x",
            "a\\..\\..\\x",
            "/etc/passwd",
            "\\x",
            "C:\\x",
            "c:x",
            "//server/share/x",
            "file.txt:stream",
            "a/\0b",
            "",
            "/",
            "./",
        ] {
            assert_eq!(worst(&[file(name)]), Some(Level::Unsafe), "{name:?}");
        }
    }

    #[test]
    fn tricky_names() {
        for name in [
            "CON",
            "dir/nul.txt",
            "com1",
            "LPT9.log",
            "com\u{b9}",
            "a.",
            "b ",
            "a?b",
            "evil\u{202e}gpj.exe",
            "zero\u{200b}width",
            "photo.jpg.exe",
            "invoice.pdf      .exe",
        ] {
            assert_eq!(worst(&[file(name)]), Some(Level::LookFirst), "{name:?}");
        }
        for name in ["console.txt", "com10", "a.b.c", "setup.exe", "x.tar.gz", "a..b"] {
            assert_eq!(worst(&[file(name)]), None, "{name:?}");
        }
    }

    #[test]
    fn same_names_differ_only_in_case() {
        assert_eq!(worst(&[file("Readme.txt"), file("README.TXT")]), Some(Level::LookFirst));
        assert_eq!(worst(&[file("a/b"), file("a//b")]), Some(Level::LookFirst));
    }

    #[test]
    fn links_inside_and_outside() {
        assert_eq!(worst(&[link("a/l", "../b"), file("b")]), Some(Level::Note));
        assert_eq!(worst(&[link("l", "../b")]), Some(Level::Unsafe));
        assert_eq!(worst(&[link("l", "/etc")]), Some(Level::Unsafe));
        assert_eq!(worst(&[link("l", "C:\\Windows")]), Some(Level::Unsafe));
        // Each link stays inside alone, but together they lead out.
        assert_eq!(worst(&[link("a/up", ".."), link("b", "a/up/a/up/..")]), Some(Level::Unsafe));
        assert_eq!(worst(&[link("x", "y"), link("y", "x")]), Some(Level::LookFirst));
    }

    #[test]
    fn deep_paths_stay_fast() {
        let deep = "a/".repeat(30_000);
        let start = std::time::Instant::now();
        let mut entries = vec![link(&format!("{deep}l"), &"../".repeat(2_000))];
        for i in 0..200 {
            entries.push(file(&format!("{deep}{i}")));
            entries.push(link(&format!("x{i}"), &"b/".repeat(2_000)));
        }
        findings(&entries, false);
        // The old way took hours here; debug builds are about 20 times slower than release.
        let limit = if cfg!(debug_assertions) { 60 } else { 5 };
        assert!(start.elapsed().as_secs() < limit, "{:?}", start.elapsed());
    }

    #[test]
    fn top_folder_entry() {
        let mut d = file("/");
        d.kind = Kind::Folder;
        assert_eq!(worst(&[d]), Some(Level::LookFirst));
        assert_eq!(worst(&[file("/")]), Some(Level::Unsafe));
    }

    #[test]
    fn setuid_files_but_not_setgid_folders() {
        let mut f = file("run");
        f.mode = Some(0o104755);
        assert_eq!(worst(&[f]), Some(Level::LookFirst));
        let mut d = file("shared/");
        d.kind = Kind::Folder;
        d.mode = Some(0o42775);
        assert_eq!(worst(&[d]), None);
    }

    #[test]
    fn writing_through_a_link() {
        assert_eq!(worst(&[link("dir", "."), file("dir/x")]), Some(Level::Unsafe));
        assert_eq!(worst(&[link("Dir", "."), file("dir/x")]), Some(Level::Unsafe));
    }

    #[test]
    fn second_name() {
        let mut e = file("a.txt");
        e.other_name = Some("../a.txt".into());
        assert_eq!(worst(&[e]), Some(Level::Unsafe));
        // A non-ASCII name stored in an old code page, with the real name beside it, is normal.
        let mut e = file("caf\u{393}.txt");
        e.other_name = Some("café.txt".into());
        assert_eq!(worst(&[e]), None);
    }

    #[test]
    fn quote_shows_hidden() {
        assert_eq!(quote("a\u{202e}b\x1b"), "\"a\\u{202e}b\\u{1b}\"");
    }
}
