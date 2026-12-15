// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Turning a transformer that is fed input into a [`Read`].
//!
//! Dot-stuffing, unescaping, picking a section out of a message: each takes
//! its input a block at a time and appends what it makes to a buffer, which
//! is the shape a push parser has. A [`FeedReader`] reads a block from a
//! source, feeds it to such a transformer and hands out what came back, so
//! the transformer can be read from as the peer takes the output (see
//! [`StorageExecutor::send_from`](crate::storage::StorageExecutor::send_from))
//! instead of running to the end of its input first.

use std::io::{self, Read};

/// How much input a [`FeedReader`] reads at a time.
const INPUT_BLOCK: usize = 32 * 1024;

/// A transformer that is given its input in blocks, wherever they break, and
/// appends its output to a buffer.
pub trait Feed: Send {
    /// Transform the next `input`, appending the result to `out`.
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>);

    /// The input has ended, or [`done`](Self::done) said no more is wanted:
    /// append whatever is still held. Called once.
    fn finish(&mut self, out: &mut Vec<u8>) {
        let _ = out;
    }

    /// Whether no more input is wanted, such as when the first lines of a
    /// message were asked for and have been given. It is asked before each
    /// block, so what is left of the source is not read.
    fn done(&self) -> bool {
        false
    }
}

/// A [`Read`] over the output of a [`Feed`] fed from another [`Read`].
pub struct FeedReader<R, F> {
    source: R,
    feed: F,
    input: Vec<u8>,
    out: Vec<u8>,
    taken: usize,
    finished: bool,
}

impl<R: Read, F: Feed> FeedReader<R, F> {
    /// Read `source` through `feed`.
    pub fn new(source: R, feed: F) -> Self {
        Self { source, feed, input: Vec::new(), out: Vec::new(), taken: 0, finished: false }
    }

    /// Make more output: feed a block, or finish. Leaves `out` empty only
    /// once everything has been made.
    fn refill(&mut self) -> io::Result<()> {
        self.out.clear();
        self.taken = 0;
        while self.out.is_empty() && !self.finished {
            if self.feed.done() {
                self.feed.finish(&mut self.out);
                self.finished = true;
                break;
            }
            if self.input.is_empty() {
                self.input = vec![0; INPUT_BLOCK];
            }
            let n = loop {
                match self.source.read(&mut self.input) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    result => break result?,
                }
            };
            if n == 0 {
                self.feed.finish(&mut self.out);
                self.finished = true;
            } else {
                self.feed.feed(&self.input[..n], &mut self.out);
            }
        }
        Ok(())
    }
}

impl<R: Read, F: Feed> Read for FeedReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.taken == self.out.len() {
            self.refill()?;
        }
        let n = buf.len().min(self.out.len() - self.taken);
        buf[..n].copy_from_slice(&self.out[self.taken..self.taken + n]);
        self.taken += n;
        Ok(n)
    }
}

/// A [`Read`] over output that is made as it is asked for: a list reply that
/// is written from the data it lists, a few items at a time, and not first
/// formatted whole.
///
/// `make` appends the next piece of output (some kilobytes at most is
/// kind) and says whether there is more to come; it may append and say there
/// is none in the same call.
pub struct GenReader<G> {
    make: G,
    out: Vec<u8>,
    taken: usize,
    finished: bool,
}

impl<G: FnMut(&mut Vec<u8>) -> bool> GenReader<G> {
    /// Read what `make` appends, until it says it has no more.
    pub fn new(make: G) -> Self {
        Self { make, out: Vec::new(), taken: 0, finished: false }
    }
}

impl<G: FnMut(&mut Vec<u8>) -> bool> Read for GenReader<G> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.taken == self.out.len() && !self.finished {
            self.out.clear();
            self.taken = 0;
            self.finished = !(self.make)(&mut self.out);
        }
        let n = buf.len().min(self.out.len() - self.taken);
        buf[..n].copy_from_slice(&self.out[self.taken..self.taken + n]);
        self.taken += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Doubles every `x` and ends with `!`.
    struct Doubler;
    impl Feed for Doubler {
        fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
            for &b in input {
                out.push(b);
                if b == b'x' {
                    out.push(b);
                }
            }
        }
        fn finish(&mut self, out: &mut Vec<u8>) {
            out.push(b'!');
        }
    }

    /// Passes `limit` bytes and then wants no more.
    struct Limit(usize, usize);
    impl Feed for Limit {
        fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
            let take = input.len().min(self.0 - self.1);
            out.extend_from_slice(&input[..take]);
            self.1 += take;
        }
        fn done(&self) -> bool {
            self.1 >= self.0
        }
    }

    fn read_all(mut r: impl Read, step: usize) -> Vec<u8> {
        let mut all = Vec::new();
        let mut buf = vec![0; step];
        loop {
            let n = r.read(&mut buf).unwrap();
            if n == 0 {
                return all;
            }
            all.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn the_output_is_the_same_however_it_is_read() {
        let input: Vec<u8> = (0..200_000u32).map(|i| if i % 7 == 0 { b'x' } else { b'a' }).collect();
        let want = read_all(FeedReader::new(Cursor::new(input.clone()), Doubler), 1 << 20);
        assert_eq!(want.len(), input.len() + input.iter().filter(|&&b| b == b'x').count() + 1);
        assert_eq!(want.last(), Some(&b'!'));
        for step in [1, 7, 4096, 65_536] {
            assert_eq!(read_all(FeedReader::new(Cursor::new(input.clone()), Doubler), step), want, "step {step}");
        }
    }

    #[test]
    fn an_empty_input_still_finishes() {
        assert_eq!(read_all(FeedReader::new(Cursor::new(Vec::new()), Doubler), 16), b"!");
    }

    #[test]
    fn a_transformer_that_is_done_leaves_the_rest_of_the_source_unread() {
        struct Counting(Cursor<Vec<u8>>, usize);
        impl Read for Counting {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1 += n;
                Ok(n)
            }
        }
        let mut source = Counting(Cursor::new(vec![b'a'; 10_000_000]), 0);
        let out = read_all(FeedReader::new(&mut source, Limit(100, 0)), 64);
        assert_eq!(out.len(), 100);
        assert!(source.1 <= 2 * INPUT_BLOCK, "{} bytes of the source were read", source.1);
    }

    #[test]
    fn a_read_error_is_passed_on() {
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("disk"))
            }
        }
        let mut r = FeedReader::new(Fails, Doubler);
        assert!(r.read(&mut [0; 8]).is_err());
    }

    #[test]
    fn a_gen_reader_gives_what_is_made_as_it_is_asked_for() {
        let mut made = 0;
        let mut reader = GenReader::new(move |out: &mut Vec<u8>| {
            made += 1;
            out.extend_from_slice(format!("[{made}]").as_bytes());
            made < 3
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 2];
        loop {
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"[1][2][3]");
    }

    #[test]
    fn a_gen_reader_skips_a_piece_that_is_empty() {
        let mut made = 0;
        let mut reader = GenReader::new(move |out: &mut Vec<u8>| {
            made += 1;
            if made == 2 {
                out.push(b'x');
            }
            made < 3
        });
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"x");
    }
}
