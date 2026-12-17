//! Buffered, deadline-aware socket I/O. A plain std::io::BufReader would
//! retain unwrapped DEKs in its private allocation with no way to wipe them.

use std::io::{self, IoSlice, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use super::{KmsError, io_err, proto_err, remaining};

pub(super) trait SocketIo: Read + Write {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
}

impl SocketIo for UnixStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_write_timeout(self, dur)
    }
}

/// As with BufReader, read ahead across frame boundaries, but wipe consumed
/// bytes immediately and the whole allocation on drop, including error paths.
pub(super) struct BufferedSocket<S = UnixStream> {
    socket: S,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    end: usize,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl BufferedSocket {
    pub(super) fn new(socket: UnixStream) -> Self {
        Self::with_socket(socket)
    }
}

impl<S: SocketIo> BufferedSocket<S> {
    fn with_socket(socket: S) -> Self {
        Self {
            socket,
            buf: Zeroizing::new(vec![0; 8192]),
            pos: 0,
            end: 0,
            read_timeout: Duration::ZERO,
            write_timeout: Duration::ZERO,
        }
    }

    pub(super) fn write(
        &mut self,
        mut parts: &mut [IoSlice<'_>],
        deadline: Instant,
    ) -> Result<(), KmsError> {
        IoSlice::advance_slices(&mut parts, 0);
        while !parts.is_empty() {
            arm(&mut self.write_timeout, deadline, |left| {
                self.socket.set_write_timeout(Some(left))
            })?;
            match self.socket.write_vectored(parts) {
                Ok(0) => return Err(proto_err("kms plugin stopped reading")),
                Ok(n) => IoSlice::advance_slices(&mut parts, n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_err(&e)),
            }
        }
        Ok(())
    }

    pub(super) fn read_exact(
        &mut self,
        mut dst: &mut [u8],
        deadline: Instant,
    ) -> Result<(), KmsError> {
        while !dst.is_empty() {
            if self.pos == self.end {
                arm(&mut self.read_timeout, deadline, |left| {
                    self.socket.set_read_timeout(Some(left))
                })?;
                match self.socket.read(&mut self.buf) {
                    Ok(0) => return Err(io_err(&io::ErrorKind::UnexpectedEof.into())),
                    Ok(n) => {
                        self.pos = 0;
                        self.end = n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(io_err(&e)),
                }
            }
            let n = dst.len().min(self.end - self.pos);
            let (head, tail) = dst.split_at_mut(n);
            let src = self
                .buf
                .get_mut(self.pos..self.pos + n)
                .ok_or_else(|| proto_err("invalid read buffer range"))?;
            head.copy_from_slice(src);
            src.zeroize();
            self.pos += n;
            dst = tail;
        }
        Ok(())
    }
}

fn should_rearm(previous: Duration, left: Duration) -> bool {
    previous < left || previous - left >= Duration::from_millis(1)
}

/// A socket timeout is relative to each syscall. Recheck the absolute
/// deadline before every syscall, coalescing changes below kernel granularity.
fn arm(
    previous: &mut Duration,
    deadline: Instant,
    set: impl FnOnce(Duration) -> io::Result<()>,
) -> Result<(), KmsError> {
    let left = remaining(deadline)?;
    if should_rearm(*previous, left) {
        set(left).map_err(|e| io_err(&e))?;
        *previous = left;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::KmsErrorKind;
    use std::collections::VecDeque;

    struct FakeSocket {
        reads: VecDeque<io::Result<Vec<u8>>>,
        writes: VecDeque<io::Result<usize>>,
        read_calls: usize,
        write_calls: usize,
    }

    impl FakeSocket {
        fn new(
            reads: impl IntoIterator<Item = io::Result<Vec<u8>>>,
            writes: impl IntoIterator<Item = io::Result<usize>>,
        ) -> Self {
            Self {
                reads: reads.into_iter().collect(),
                writes: writes.into_iter().collect(),
                read_calls: 0,
                write_calls: 0,
            }
        }
    }

    impl Read for FakeSocket {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_calls += 1;
            let chunk = self.reads.pop_front().unwrap_or_else(|| Ok(Vec::new()))?;
            let n = chunk.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..n), chunk.get(..n)) {
                dst.copy_from_slice(src);
            }
            Ok(n)
        }
    }

    impl Write for FakeSocket {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            self.writes.pop_front().unwrap_or(Ok(0))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SocketIo for FakeSocket {
        fn set_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_write_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_and_read_retry_only_interrupted() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut s = BufferedSocket::with_socket(FakeSocket::new(
            [],
            [Err(io::Error::from(io::ErrorKind::Interrupted)), Ok(2)],
        ));
        s.write(&mut [IoSlice::new(b"ok")], deadline).unwrap();
        assert_eq!(s.socket.write_calls, 2);

        let mut s = BufferedSocket::with_socket(FakeSocket::new(
            [],
            [Err(io::Error::from(io::ErrorKind::BrokenPipe))],
        ));
        let err = s.write(&mut [IoSlice::new(b"ok")], deadline).unwrap_err();
        assert_eq!(err.kind(), KmsErrorKind::ProviderUnavailable);
        assert_eq!(s.socket.write_calls, 1);

        let mut s = BufferedSocket::with_socket(FakeSocket::new([], [Ok(0)]));
        let err = s.write(&mut [IoSlice::new(b"ok")], deadline).unwrap_err();
        assert_eq!(err.kind(), KmsErrorKind::ProtocolError);

        let mut s = BufferedSocket::with_socket(FakeSocket::new(
            [
                Err(io::Error::from(io::ErrorKind::Interrupted)),
                Ok(vec![7, 8]),
            ],
            [],
        ));
        let mut out = [0u8; 2];
        s.read_exact(&mut out, deadline).unwrap();
        assert_eq!(out, [7, 8]);
        assert_eq!(s.socket.read_calls, 2);

        let mut s = BufferedSocket::with_socket(FakeSocket::new(
            [Err(io::Error::from(io::ErrorKind::BrokenPipe))],
            [],
        ));
        let err = s.read_exact(&mut out, deadline).unwrap_err();
        assert_eq!(err.kind(), KmsErrorKind::ProviderUnavailable);
        assert_eq!(s.socket.read_calls, 1);

        let mut s = BufferedSocket::with_socket(FakeSocket::new([Ok(Vec::new())], []));
        let err = s.read_exact(&mut out, deadline).unwrap_err();
        assert_eq!(err.kind(), KmsErrorKind::ProviderUnavailable);
    }

    #[test]
    fn should_rearm_respects_direction_and_granularity() {
        let base = Duration::from_millis(10);
        assert!(!should_rearm(base, base));
        assert!(!should_rearm(base, Duration::from_micros(9_500)));
        assert!(should_rearm(base, Duration::from_millis(9)));
        assert!(should_rearm(base, Duration::from_millis(5)));
        assert!(should_rearm(base, Duration::from_millis(11)));

        let mut prev = Duration::ZERO;
        let mut calls = 0usize;
        arm(&mut prev, Instant::now() + Duration::from_secs(5), |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert!(prev > Duration::ZERO);
    }

    #[test]
    fn unix_stream_socket_io_forwards_timeouts() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        assert_eq!(ours.read_timeout().unwrap(), None);
        assert_eq!(ours.write_timeout().unwrap(), None);
        let dur = Duration::from_millis(100);
        SocketIo::set_read_timeout(&ours, Some(dur)).unwrap();
        SocketIo::set_write_timeout(&ours, Some(dur)).unwrap();
        assert!(ours.read_timeout().unwrap().is_some_and(|d| d >= dur));
        assert!(ours.write_timeout().unwrap().is_some_and(|d| d >= dur));
    }
}
