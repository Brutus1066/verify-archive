//! Random changes to real zips: the check must never panic, hang or run away.
//!
//! A short run is part of the tests. For a long one:
//! `FUZZ_ROUNDS=2000000 cargo test --release --test fuzz -- --nocapture`

use std::io::Cursor;
use std::time::{Duration, Instant};
use verify_archive::entry::{Kind, Nowhere};
use verify_archive::finding::Answer;
use verify_archive::{Limits, check_reader};

/// xorshift64*: small, and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut seeds: Vec<Vec<u8>> = std::fs::read_dir(dir).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap()).collect();
    // Changes inside a compressed tar only meet the checksum, so the tar itself comes too.
    for name in ["gnu.tar.gz", "python.tar.gz"] {
        let file = std::fs::File::open(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap();
        let mut tar = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(file), &mut tar).unwrap();
        tar.truncate(9 * 1024);
        seeds.push(tar);
    }
    seeds.sort();
    assert!(seeds.len() >= 4);
    seeds
}

const BOUNDARIES: &[u64] = &[0, 1, 0x7f, 0x80, 0xff, 0xffff, 0xffff_ffff, 0xffff_fffe, 30, 46];

fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>, seeds: &[Vec<u8>]) {
    for _ in 0..1 + rng.below(4) {
        let len = bytes.len();
        match rng.below(9) {
            0 if len > 0 => {
                let i = rng.below(len);
                bytes[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                bytes[i] = rng.next() as u8;
            }
            2 => {
                let i = rng.below(len + 1);
                let n = 1 + rng.below(16);
                let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                bytes.splice(i..i, junk);
            }
            3 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(64));
                bytes.drain(i..i + n);
            }
            4 if len > 0 => {
                // Copy a piece of the file elsewhere: duplicated headers and records.
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(128));
                let piece = bytes[i..i + n].to_vec();
                let at = rng.below(len + 1);
                bytes.splice(at..at, piece);
            }
            5 => bytes.truncate(rng.below(len + 1)),
            6 if len >= 4 => {
                // A boundary value in what may be a size, count or offset field.
                let i = rng.below(len - 1);
                let v = BOUNDARIES[rng.below(BOUNDARIES.len())];
                let width = if rng.below(2) == 0 || i + 4 > len { 2 } else { 4 };
                bytes[i..i + width].copy_from_slice(&v.to_le_bytes()[..width]);
            }
            7 if len >= 4 => {
                let i = rng.below(len - 3);
                let sig: &[u8] =
                    [&b"PK\x01\x02"[..], b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x06", b"PK\x06\x07", b"PK\x07\x08"][rng.below(6)];
                bytes[i..i + 4].copy_from_slice(sig);
            }
            _ => {
                // Join with another seed, before or after.
                let other = &seeds[rng.below(seeds.len())];
                if rng.below(2) == 0 {
                    bytes.extend_from_slice(other);
                } else {
                    bytes.splice(0..0, other.iter().copied());
                }
            }
        }
    }
}

/// Gives every tar header the sum that fits it, or no change to one would get past the first look.
fn repair(bytes: &mut [u8]) {
    for block in bytes.as_chunks_mut::<512>().0 {
        if &block[257..262] == b"ustar" {
            block[148..156].fill(b' ');
            let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
            block[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        }
    }
}

#[test]
fn random_changes() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(20_000);
    let seed: u64 = std::env::var("FUZZ_SEED").ok().and_then(|r| r.parse().ok()).unwrap_or(0x5eed);
    let keep = std::env::var_os("FUZZ_KEEP").map(std::path::PathBuf::from);
    let seeds = seeds();
    let limits = Limits { max_size: 64 << 20, max_entries: 100_000, max_seconds: 10 };
    let mut rng = Rng(seed | 1);
    let started = Instant::now();
    let mut slowest = Duration::ZERO;
    for round in 0..rounds {
        let mut bytes = seeds[rng.below(seeds.len())].clone();
        mutate(&mut rng, &mut bytes, &seeds);
        if rng.below(4) > 0 {
            repair(&mut bytes);
        }
        let one = Instant::now();
        let result = std::panic::catch_unwind(|| check_reader(Cursor::new(&bytes), "inner", &limits, &mut Nowhere));
        let took = one.elapsed();
        if result.is_err() || took > Duration::from_secs(2) {
            let path = std::env::temp_dir().join(format!("verify-archive-fuzz-{round}.zip"));
            std::fs::write(&path, &bytes).unwrap();
            panic!(
                "round {round} {} after {took:?}; input saved to {}",
                if result.is_err() { "panicked" } else { "was slow" },
                path.display()
            );
        }
        let found = result.unwrap().unwrap();
        // For tests/compare.py: changed archives that came out well, and what is in them.
        if let Some(dir) = &keep
            && found.answer == Answer::NothingWrongFound
            && !seeds.contains(&bytes)
        {
            let list: String = found
                .entries
                .iter()
                .map(|e| {
                    let kind = match e.kind {
                        Kind::File => "File",
                        Kind::Folder => "Folder",
                        Kind::Link(_) => "Link",
                        Kind::HardLink(_) => "HardLink",
                        Kind::Special => "Special",
                    };
                    let name: String = e.name.bytes().map(|b| format!("{b:02x}")).collect();
                    format!("{kind} {} {name}\n", e.size.unwrap_or(0))
                })
                .collect();
            std::fs::write(dir.join(format!("{round}.bin")), &bytes).unwrap();
            std::fs::write(dir.join(format!("{round}.txt")), list).unwrap();
        }
        slowest = slowest.max(took);
    }
    println!("{rounds} rounds in {:?}, slowest {slowest:?}", started.elapsed());
}
