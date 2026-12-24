//! Reads zstd files. The library behind it decodes one frame, and works out its checksum
//! without comparing it. Files made of several frames are common (`pzstd`, joined files), and
//! a checksum that nobody looks at is worth nothing, so both are done here.

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use std::io::{self, BufRead, Read};

/// More memory than this is refused. `zstd` itself stops at 128 MB unless it is asked for more.
const LARGEST_WINDOW: u64 = 1 << 30;

pub struct Zstd<R> {
    source: R,
    frame: FrameDecoder,
    in_frame: bool,
    /// Bytes that came out of this frame.
    made: u64,
    /// Whether every frame so far had a checksum. They are optional.
    pub has_checksums: bool,
}

impl<R: BufRead> Zstd<R> {
    pub fn new(source: R) -> Self {
        let mut frame = FrameDecoder::new();
        frame.set_max_window_size(LARGEST_WINDOW);
        Zstd { source, frame, in_frame: false, made: 0, has_checksums: true }
    }

    pub fn source(&self) -> &R {
        &self.source
    }

    /// The library wraps every error, so ask the source whether it simply ended.
    fn error(&mut self, e: &FrameDecoderError) -> io::Error {
        if matches!(e, FrameDecoderError::WindowSizeTooBig { .. }) {
            return io::ErrorKind::OutOfMemory.into();
        }
        match self.source.fill_buf() {
            Ok([]) => io::ErrorKind::UnexpectedEof.into(),
            Ok(_) => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
            Err(e) => e,
        }
    }

    /// Goes to the next frame. False at the end of the file.
    fn next(&mut self) -> io::Result<bool> {
        while !self.source.fill_buf()?.is_empty() {
            match self.frame.reset(&mut self.source) {
                Ok(()) => {
                    self.in_frame = true;
                    self.made = 0;
                    return Ok(true);
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame { length, .. })) => {
                    let length = u64::from(length);
                    let skipped = io::copy(&mut (&mut self.source).take(length), &mut io::sink())?;
                    if skipped < length {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Err(e) => return Err(self.error(&e)),
            }
        }
        Ok(false)
    }

    fn finish(&mut self) -> io::Result<()> {
        self.in_frame = false;
        let wrong = |what| Err(io::Error::new(io::ErrorKind::InvalidData, what));
        match self.frame.get_checksum_from_data() {
            None => self.has_checksums = false,
            written if written != self.frame.get_calculated_checksum() => {
                return wrong("the checksum does not fit");
            }
            Some(_) => {}
        }
        // 0 also stands for "not written down".
        let size = self.frame.content_size();
        if size != 0 && size != self.made {
            return wrong("the size does not fit");
        }
        Ok(())
    }
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.in_frame || self.next()? {
            while self.frame.can_collect() == 0 && !self.frame.is_finished() {
                let one = BlockDecodingStrategy::UptoBlocks(1);
                if let Err(e) = self.frame.decode_blocks(&mut self.source, one) {
                    return Err(self.error(&e));
                }
            }
            let n = self.frame.read(buf)?;
            if n > 0 {
                self.made += n as u64;
                return Ok(n);
            }
            self.finish()?;
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack(bytes: &[u8]) -> io::Result<(Vec<u8>, bool)> {
        let mut z = Zstd::new(bytes);
        let mut out = Vec::new();
        z.read_to_end(&mut out)?;
        Ok((out, z.has_checksums))
    }

    #[test]
    fn a_frame_that_says_more_than_it_has() {
        // one raw block of three bytes, no checksum, content size 3
        let good = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 3, 0x19, 0, 0, b'a', b'b', b'c'];
        assert_eq!(unpack(&good).unwrap(), (b"abc".to_vec(), false));
        let mut two = good.to_vec();
        two.extend([0x50, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 9, 9]); // to be skipped
        two.extend(good);
        assert_eq!(unpack(&two).unwrap().0, b"abcabc");
        for end in 1..good.len() {
            let e = unpack(&good[..end]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{end}: {e}");
        }
        let mut wrong = good;
        wrong[5] = 4;
        assert!(unpack(&wrong).is_err());
    }
}
