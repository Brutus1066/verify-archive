//! What the user sees.

use crate::Check;
use crate::entry::Kind;
use crate::finding::{Answer, Level};
use crate::names::{is_hidden_char, quote};
use crate::unpack::Unpacked;
use anstyle::{AnsiColor, Style};
use serde_json::{Value, json};
use std::fmt::Write;

/// Findings shown per level before "and N more".
const SHOWN: usize = 20;
const WIDTH: usize = 88;

pub fn text(check: &Check, file: &str, list: bool) -> String {
    let color = match check.answer {
        Answer::NothingWrongFound => AnsiColor::Green,
        Answer::LookFirst | Answer::CantTell => AnsiColor::Yellow,
        Answer::Damaged | Answer::UnsafeToUnpack => AnsiColor::Red,
    };
    let style = Style::new().bold().fg_color(Some(color.into()));
    let mut out = format!("{style}{}{style:#}  {}\n", check.answer.label(), clean(file));
    wrap(&mut out, 4, &summary(check));
    wrap(&mut out, 4, meaning(check));

    for level in [Level::Unsafe, Level::Damaged, Level::CantTell, Level::LookFirst, Level::Note] {
        let group: Vec<_> = check.findings.iter().filter(|f| f.level == level).collect();
        if group.is_empty() {
            continue;
        }
        let heading = match level {
            Level::Unsafe => "Unsafe",
            Level::Damaged => "Damaged",
            Level::CantTell => "Could not check",
            Level::LookFirst => "Look first",
            Level::Note => "Note",
        };
        let _ = writeln!(out, "\n{heading}:");
        for finding in group.iter().take(SHOWN) {
            let line = match &finding.entry {
                Some(name) => format!("{} {}", shown(name), finding.text),
                None => capital(&finding.text),
            };
            wrap(&mut out, 2, &line);
        }
        if group.len() > SHOWN {
            let _ = writeln!(out, "  ...and {} more (--json shows all)", group.len() - SHOWN);
        }
    }

    if list && !check.entries.is_empty() {
        let _ = writeln!(out, "\nEntries:");
        for e in &check.entries {
            let size = e.size.map_or_else(|| "?".to_owned(), bytes);
            let name = match &e.kind {
                Kind::Link(target) | Kind::HardLink(target) => format!("{} -> {}", shown(&e.name), shown(target)),
                _ => shown(&e.name),
            };
            let kind = match e.kind {
                Kind::File => "file",
                Kind::Folder => "folder",
                Kind::Link(_) => "link",
                Kind::HardLink(_) => "2nd name",
                Kind::Special => "special",
            };
            let _ = writeln!(out, "  {kind:<8} {size:>10}  {name}");
        }
    }
    out
}

fn summary(check: &Check) -> String {
    let count = |kind: fn(&Kind) -> bool| check.entries.iter().filter(|e| kind(&e.kind)).count();
    let files = count(|k| matches!(k, Kind::File));
    let folders = count(|k| matches!(k, Kind::Folder));
    let links = count(|k| matches!(k, Kind::Link(_) | Kind::HardLink(_)));
    let mut parts = vec![format!("{}, {}", check.format, plural(files, "file"))];
    if folders > 0 {
        parts.push(plural(folders, "folder"));
    }
    if links > 0 {
        parts.push(plural(links, "link"));
    }
    let unpacked: u64 = check.entries.iter().filter_map(|e| e.size).sum();
    let unmeasured = check.entries.iter().filter(|e| e.size.is_none()).count();
    let rest = if unmeasured > 0 {
        format!(" {} not measured.", if unmeasured == 1 { "1 entry was".to_owned() } else { format!("{unmeasured} entries were") })
    } else {
        String::new()
    };
    format!("{}; {} unpacked from {}.{rest}", parts.join(", "), bytes(unpacked), bytes(check.file_size))
}

fn meaning(check: &Check) -> &'static str {
    match check.answer {
        Answer::NothingWrongFound if !check.has_checksums => {
            "Nothing is hidden and nothing would land outside the folder. This format has no checksums, so damage inside a file would not show. This does not look for malware."
        }
        Answer::NothingWrongFound => {
            "Everything was unpacked in memory and matches its checksums. Nothing is hidden and nothing would land outside the folder. This does not look for malware."
        }
        Answer::LookFirst => "Nothing would land outside the folder, but read these before unpacking.",
        Answer::CantTell => "Part of the archive could not be checked.",
        Answer::Damaged => "Part of the archive is broken or missing.",
        Answer::UnsafeToUnpack => "Do not unpack this with ordinary tools.",
    }
}

/// What was unpacked, and what was not.
pub fn unpacked(done: &Unpacked, folder: &str) -> String {
    let mut parts = vec![plural(done.files as usize, "file")];
    if done.folders > 0 {
        parts.push(plural(done.folders as usize, "folder"));
    }
    if done.links > 0 {
        parts.push(plural(done.links as usize, "link"));
    }
    let mut out = String::from("\n");
    wrap(&mut out, 0, &format!("Unpacked {} ({}) into {folder}", parts.join(", "), bytes(done.bytes)));
    if !done.left_out.is_empty() {
        out.push_str("\nLeft out:\n");
        for (name, why) in done.left_out.iter().take(SHOWN) {
            wrap(&mut out, 2, &format!("{}: {why}", shown(name)));
        }
        if done.left_out.len() > SHOWN {
            let _ = writeln!(out, "  ...and {} more (--json shows all)", done.left_out.len() - SHOWN);
        }
    }
    out
}

pub fn json(check: &Check, file: &str, list: bool) -> Value {
    let unpacked: u64 = check.entries.iter().filter_map(|e| e.size).sum();
    let mut value = json!({
        "file": file,
        "format": check.format,
        "answer": check.answer,
        "exit_code": check.answer.exit_code(),
        "entries_count": check.entries.len(),
        "unpacked": unpacked,
        "size": check.file_size,
        "has_checksums": check.has_checksums,
        "findings": check.findings,
    });
    if list {
        value["entries"] = json!(check.entries);
    }
    value
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 { format!("1 {word}") } else { format!("{n} {word}s") }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A name as it is safe to print: quoted when it holds anything that could fool the terminal.
pub fn shown(name: &str) -> String {
    if name.is_empty() || name.chars().any(is_hidden_char) || name.starts_with(' ') || name.ends_with(' ') {
        quote(name)
    } else {
        name.to_owned()
    }
}

pub fn bytes(count: u64) -> String {
    if count == 1 {
        return "1 byte".into();
    }
    let mut value = count as f64;
    for unit in ["bytes", "KB", "MB", "GB"] {
        if value < 1024.0 {
            let digits = usize::from(unit != "bytes");
            return format!("{value:.digits$} {unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1} TB")
}

fn wrap(out: &mut String, indent: usize, text: &str) {
    let text = clean(text);
    let mut line = String::new();
    for word in text.split(' ') {
        let length = line.chars().count() + 1 + word.chars().count();
        if !line.is_empty() && indent + length > WIDTH {
            let _ = writeln!(out, "{:indent$}{line}", "");
            line.clear();
        } else if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    let _ = writeln!(out, "{:indent$}{line}", "");
}

pub fn clean(text: &str) -> String {
    text.chars().map(|c| if is_hidden_char(c) { '\u{fffd}' } else { c }).collect()
}
