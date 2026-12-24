//! Reads a compressed file as one stream, within the limits, and tells apart what went wrong:
//! damage, a limit, or a computer that could not read the file.

use crate::Limits;
use crate::report::bytes;
use crate::zstd::Zstd;
use std::cell::RefCell;
use std::io::{self, BufRead, BufReader, Read};
use std::rc::Rc;
use std::time::Instant;

/// Memory an xz file may ask for, in KiB. `xz -9` needs 65 MB, and 1 GB covers `--lzma2=dict=1GiB`.
const XZ_MEMORY: u32 = (1 << 20) + (1 << 16);

pub enum Stop {
    Damaged(String),
    Limit(String),
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

impl Packing {
    pub fn of(head: &[u8]) -> Self {
        if head.starts_with(b"\x1f\x8b") {
            Self::Gzip
        } else if head.starts_with(b"BZh") {
            Self::Bzip2
        } else if head.starts_with(b"\xfd7zXZ\x00") {
            Self::Xz
        } else if head.starts_with(b"\x28\xb5\x2f\xfd") {
            Self::Zstd
        } else {
            Self::None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }
}

/// What is known once a stream was read to its end.
#[derive(Clone, Copy, Default)]
pub struct End {
    /// The compression came with a checksum, and it matched.
    pub has_checksum: bool,
    /// Bytes after the compressed data that are not part of it.
    pub trailing: u64,
}

/// Remembers an error of the disk, which decoders would otherwise report as broken data.
struct Watched<R> {
    inner: R,
    failed: Rc<RefCell<Option<io::Error>>>,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let kind = e.kind();
                    *self.failed.borrow_mut() = Some(e);
                    return Err(kind.into());
                }
                ok => return ok,
            }
        }
    }
}

/// A decoder for one gzip or bzip2 member that gives its source back.
trait Member<R>: Read {
    fn open(source: R) -> Self;
    fn close(self) -> R;
}

impl<R: BufRead> Member<R> for flate2::bufread::GzDecoder<R> {
    fn open(source: R) -> Self {
        Self::new(source)
    }
    fn close(self) -> R {
        self.into_inner()
    }
}

impl<R: BufRead> Member<R> for bzip2::bufread::BzDecoder<R> {
    fn open(source: R) -> Self {
        Self::new(source)
    }
    fn close(self) -> R {
        self.into_inner()
    }
}

/// Several members after each other, and a count of what follows the last one.
struct Members<M> {
    now: Option<M>,
    /// First byte of a member of this kind.
    first: u8,
    end: Rc<RefCell<End>>,
}

impl<M> Members<M> {
    fn read_from<R: BufRead>(&mut self, buf: &mut [u8]) -> io::Result<usize>
    where
        M: Member<R>,
    {
        if buf.is_empty() {
            return Ok(0);
        }
        while let Some(member) = &mut self.now {
            let n = member.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let Some(member) = self.now.take() else { break };
            let mut source = member.close();
            if source.fill_buf()?.first() == Some(&self.first) {
                self.now = Some(M::open(source));
                continue;
            }
            // Zeros are padding, as tapes have it.
            let (mut count, mut only_zeros) = (0, true);
            loop {
                let rest = source.fill_buf()?;
                if rest.is_empty() {
                    break;
                }
                only_zeros &= rest.iter().all(|&b| b == 0);
                let n = rest.len();
                count += n as u64;
                source.consume(n);
            }
            if !only_zeros {
                self.end.borrow_mut().trailing = count;
            }
        }
        Ok(0)
    }
}

enum Decoder<R: BufRead> {
    Plain(R),
    Gzip(Box<Members<flate2::bufread::GzDecoder<R>>>),
    Bzip2(Members<bzip2::bufread::BzDecoder<R>>),
    Xz(Box<lzma_rust2::XzReader<R>>),
    Zstd(Box<Zstd<R>>),
}

impl<R: BufRead> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(m) => m.read_from(buf),
            Self::Bzip2(m) => m.read_from(buf),
            Self::Xz(r) => r.read(buf),
            Self::Zstd(r) => r.read(buf),
        }
    }
}

pub struct Stream<R: Read> {
    decoder: Decoder<BufReader<Watched<R>>>,
    pub packing: Packing,
    /// Bytes that were read to look at them, and come again.
    ahead: Vec<u8>,
    failed: Rc<RefCell<Option<io::Error>>>,
    end: Rc<RefCell<End>>,
    limits: Limits,
    started: Instant,
    made: u64,
}

impl<R: Read> Stream<R> {
    /// `head` is the start of the file, which `reader` gives again.
    pub fn new(reader: R, head: &[u8], limits: &Limits) -> Self {
        let failed = Rc::new(RefCell::new(None));
        let end = Rc::new(RefCell::new(End::default()));
        let source = BufReader::with_capacity(1 << 16, Watched { inner: reader, failed: failed.clone() });
        let packing = Packing::of(head);
        let decoder = match packing {
            Packing::None => Decoder::Plain(source),
            Packing::Gzip => Decoder::Gzip(Box::new(Members { now: Some(Member::open(source)), first: 0x1f, end: end.clone() })),
            Packing::Bzip2 => Decoder::Bzip2(Members { now: Some(Member::open(source)), first: b'B', end: end.clone() }),
            Packing::Xz => {
                // The kind of checksum is written in the header, and may be "none".
                end.borrow_mut().has_checksum = head.get(7).is_some_and(|kind| kind & 15 != 0);
                Decoder::Xz(Box::new(lzma_rust2::XzReader::new_mem_limit(source, true, XZ_MEMORY)))
            }
            Packing::Zstd => Decoder::Zstd(Box::new(Zstd::new(source))),
        };
        if matches!(packing, Packing::Gzip | Packing::Bzip2) {
            end.borrow_mut().has_checksum = true;
        }
        Self { decoder, packing, ahead: Vec::new(), failed, end, limits: *limits, started: Instant::now(), made: 0 }
    }

    /// The next bytes, without taking them.
    pub fn peek(&mut self, n: usize) -> Result<&[u8], Stop> {
        let mut head = vec![0; n];
        let got = self.fill(&mut head)?;
        head.truncate(got);
        head.append(&mut self.ahead);
        self.ahead = head;
        Ok(&self.ahead)
    }

    /// Fills the buffer, or less at the end.
    pub fn fill(&mut self, buf: &mut [u8]) -> Result<usize, Stop> {
        let mut done = self.ahead.len().min(buf.len());
        buf[..done].copy_from_slice(&self.ahead[..done]);
        self.ahead.drain(..done);
        while done < buf.len() {
            match self.decoder.read(&mut buf[done..]) {
                Ok(0) => break,
                Ok(n) => {
                    done += n;
                    self.made += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if let Some(real) = self.failed.borrow_mut().take() {
                        return Err(Stop::Io(real));
                    }
                    let name = self.packing.name();
                    return Err(match e.kind() {
                        io::ErrorKind::UnexpectedEof => Stop::Damaged(format!("the {name} data is cut off")),
                        io::ErrorKind::OutOfMemory => Stop::Limit(format!("the {name} data needs more than 1 GB of memory to unpack")),
                        _ => Stop::Damaged(format!("the {name} data is broken")),
                    });
                }
            }
            if self.made > self.limits.max_size {
                return Err(Stop::Limit(self.limits.size_text()));
            }
            if self.started.elapsed().as_secs() > self.limits.max_seconds {
                return Err(Stop::Limit(self.limits.time_text()));
            }
        }
        Ok(done)
    }

    /// Valid after the last byte was read.
    pub fn end(&self) -> End {
        let mut end = *self.end.borrow();
        if let Decoder::Zstd(z) = &self.decoder {
            end.has_checksum = z.has_checksums;
        }
        end
    }
}

impl Limits {
    pub fn size_text(&self) -> String {
        format!("stopped after unpacking {} in memory, the most allowed (see --max-size); the rest was not checked", bytes(self.max_size))
    }

    pub fn time_text(&self) -> String {
        format!("stopped after {} minutes, the most allowed (see --max-time); the rest was not checked", self.max_seconds / 60)
    }
}
