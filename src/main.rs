use clap::Parser;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use verify_archive::report::{self, clean};
use verify_archive::{Limits, check};

/// Say whether a zip is safe to unpack, including files hidden from normal tools.
/// Writes nothing.
#[derive(Parser)]
#[command(
    version,
    after_help = "Answers and exit codes:
  0  NOTHING WRONG FOUND  everything read, checksums match, nothing found
  1  UNSAFE TO UNPACK     would write outside the folder, hidden or conflicting contents
  1  DAMAGED              broken or cut off
  3  LOOK FIRST           allowed, but read the notes first
  4  CAN'T TELL           encrypted, unsupported, or a limit was reached
  2  error

It does not look for malware.

Examples:
  verify-archive download.zip
  verify-archive --list --json release.zip"
)]
struct Cli {
    /// The archive to check.
    file: PathBuf,
    /// Most bytes to unpack in memory while checking, like 500M or 16G.
    #[arg(long, value_name = "SIZE", default_value = "16G", value_parser = parse_size)]
    max_size: u64,
    /// Most minutes to spend checking.
    #[arg(long, value_name = "MINUTES", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=10_000))]
    max_time: u64,
    /// Also list every entry.
    #[arg(long)]
    list: bool,
    /// Print JSON instead of text.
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let limits = Limits {
        max_size: cli.max_size,
        max_seconds: cli.max_time * 60,
        ..Limits::default()
    };
    let shown = cli.file.display().to_string();
    let result = match check(&cli.file, &limits) {
        Ok(result) => result,
        Err(error) => {
            let _ = writeln!(anstream::stderr(), "error: {}: {}", clean(&shown), error);
            return ExitCode::from(2);
        }
    };
    let mut out = anstream::stdout().lock();
    let written = if cli.json {
        writeln!(out, "{:#}", report::json(&result, &shown, cli.list))
    } else {
        write!(out, "{}", report::text(&result, &shown, cli.list))
    };
    if written.is_err() {
        return ExitCode::from(2);
    }
    ExitCode::from(result.answer.exit_code())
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
