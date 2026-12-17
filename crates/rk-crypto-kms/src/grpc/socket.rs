//! Buffered, deadline-aware socket I/O. A plain std::io::BufReader would
//! retain unwrapped DEKs in its private allocation with no way to wipe them.

use std::io::{self, IoSlice, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use super::{KmsError, io_err, proto_err, remaining};

/// As with BufReader, read ahead across frame boundaries, but wipe consumed
/// bytes immediately and the whole allocation on drop, including error paths.
pub(super) struct BufferedSocket {
    socket: UnixStream,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    end: usize,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl BufferedSocket {
    pub(super) fn new(socket: UnixStream) -> Self {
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

/// A socket timeout is relative to each syscall. Recheck the absolute
/// deadline before every syscall, coalescing changes below kernel granularity.
fn arm(
    previous: &mut Duration,
    deadline: Instant,
    set: impl FnOnce(Duration) -> io::Result<()>,
) -> Result<(), KmsError> {
    let left = remaining(deadline)?;
    if *previous < left || *previous - left >= Duration::from_millis(1) {
        set(left).map_err(|e| io_err(&e))?;
        *previous = left;
    }
    Ok(())
}
