use clap::Parser;
use serde_json::{Value, json};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verify_archive::report::{self, clean};
use verify_archive::unpack::unpack;
use verify_archive::{Limits, check};

/// Say whether a zip or tar is safe to unpack, including files hidden from normal tools, and
/// unpack it safely. Without --unpack nothing is written.
#[derive(Parser)]
#[command(
    version,
    after_help = "Answers and exit codes:
  0  NOTHING WRONG FOUND  everything read, checksums match, nothing found
  1  UNSAFE TO UNPACK     would write outside the folder, hidden or conflicting contents
  1  DAMAGED              broken or cut off
  2  CAN'T TELL           encrypted, unsupported, a limit was reached, or an error
  3  LOOK FIRST           allowed, but read the notes first

With several archives, the most serious one decides: 1, then 2, then 3.
It does not look for malware.

Examples:
  verify-archive download.zip
  verify-archive release.tar.gz --unpack release
  verify-archive --json *.zip"
)]
struct Cli {
    /// The archives to check: zip, tar, tar.gz, tar.bz2, tar.xz, tar.zst.
    #[arg(required = true, value_name = "ARCHIVE")]
    files: Vec<PathBuf>,
    /// Unpack into this new or empty folder, unless the answer is UNSAFE, DAMAGED or CAN'T TELL.
    #[arg(long, value_name = "FOLDER")]
    unpack: Option<PathBuf>,
    /// Most bytes to unpack in memory while checking, like 500M or 16G.
    #[arg(long, value_name = "SIZE", default_value = "16G", value_parser = parse_size)]
    max_size: u64,
    /// Most minutes to spend on one archive.
    #[arg(long, value_name = "MINUTES", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=10_000))]
    max_time: u64,
    /// Also list every entry.
    #[arg(long)]
    list: bool,
    /// Print JSON instead of text. Several archives give a list.
    #[arg(long)]
    json: bool,
}

fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text, ""),
    };
    let shift = match unit.trim().to_ascii_uppercase().trim_end_matches('B') {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err("use a number with K, M, G or T, like 500M".into()),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .filter(|&n| n > 0)
        .ok_or_else(|| "use a number with K, M, G or T, like 500M".into())
}

/// What one archive came to: text or JSON to print, and an exit code.
struct Outcome {
    text: String,
    json: Value,
    error: Option<String>,
    code: u8,
}

fn one(cli: &Cli, file: &Path, limits: &Limits) -> Outcome {
    let shown = file.display().to_string();
    let result = match check(file, limits) {
        Ok(result) => result,
        Err(e) => {
            let error = format!("{}: {e}", clean(&shown));
            return Outcome {
                text: String::new(),
                json: json!({ "file": shown, "error": e.to_string(), "exit_code": 2 }),
                error: Some(error),
                code: 2,
            };
        }
    };
    let mut out = Outcome {
        text: report::text(&result, &shown, cli.list),
        json: report::json(&result, &shown, cli.list),
        error: None,
        code: result.answer.exit_code(),
    };
    if let Some(folder) = &cli.unpack {
        let to = folder.display().to_string();
        match unpack(file, &result, limits, folder) {
            Ok(done) => {
                out.text += &report::unpacked(&done, &to);
                if !done.left_out.is_empty() {
                    out.code = 3;
                }
                out.json["unpacked_to"] = json!(to);
                out.json["unpacked_files"] = json!(done);
            }
            Err(failed) => {
                let mut why = clean(&failed.why);
                if failed.written > 0 {
                    why += &format!("; {} files are already in {}", failed.written, clean(&to));
                }
                // The answer itself may already say more than "could not".
                if matches!(out.code, 0 | 3) {
                    out.code = 2;
                }
                out.json["unpack_error"] = json!(why);
                out.error = Some(why);
            }
        }
    }
    out.json["exit_code"] = json!(out.code);
    out
}

fn main() -> ExitCode {
    // Windows leaves "*.zip" to the program.
    let cli = Cli::parse_from(wild::args_os());
    if cli.unpack.is_some() && cli.files.len() > 1 {
        let _ = writeln!(anstream::stderr(), "error: --unpack takes one archive at a time");
        return ExitCode::from(2);
    }
    let limits = Limits { max_size: cli.max_size, max_seconds: cli.max_time * 60, ..Limits::default() };
    let mut code = 0;
    let mut list = Vec::new();
    let mut out = anstream::stdout().lock();
    let mut written: io::Result<()> = Ok(());
    for (i, file) in cli.files.iter().enumerate() {
        let outcome = one(&cli, file, &limits);
        // 1 weighs more than 2, and 2 more than 3.
        code = match (code, outcome.code) {
            (0, new) => new,
            (old, 0) => old,
            (old, new) => old.min(new),
        };
        if cli.json {
            list.push(outcome.json);
        } else {
            let gap = if i > 0 && !outcome.text.is_empty() { "\n" } else { "" };
            written = written.and_then(|()| write!(out, "{gap}{}", outcome.text)).and_then(|()| out.flush());
            if let Some(error) = outcome.error {
                let _ = writeln!(anstream::stderr(), "error: {error}");
            }
        }
    }
    if cli.json {
        let value = if cli.files.len() == 1 { list.remove(0) } else { Value::Array(list) };
        written = writeln!(out, "{value:#}");
    }
    match written {
        // Nobody reads on, as with "| head". The answer stands.
        Err(e) if e.kind() != ErrorKind::BrokenPipe => ExitCode::from(2),
        _ => ExitCode::from(code),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size("500M"), Ok(500 << 20));
        assert_eq!(parse_size("16g"), Ok(16 << 30));
        assert_eq!(parse_size("2 GB"), Ok(2 << 30));
        assert!(parse_size("0").is_err());
        assert!(parse_size("lots").is_err());
        assert!(parse_size("99999999999T").is_err());
    }
}
