//! Non-blocking async I/O over raw pipe / PTY-master file descriptors received from the
//! runtime (epoll readiness through [`tokio::io::unix::AsyncFd`], syscalls through
//! `rustix`). Shared by reference, so one PTY master can be read and written
//! concurrently.

use std::io;
use std::os::fd::OwnedFd;

use tokio::io::unix::AsyncFd;

/// An epoll-registered, `O_NONBLOCK` file descriptor.
#[derive(Debug)]
pub(crate) struct FdIo {
    fd: AsyncFd<OwnedFd>,
}

impl FdIo {
    /// Switch `fd` to non-blocking mode and register it with the reactor.
    pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
        rustix::io::ioctl_fionbio(&fd, true)?;
        // `OwnedFd` exclusively owns the descriptor for the lifetime of `AsyncFd` (safe under `#![forbid(unsafe_code)]`).
        #[allow(deprecated)]
        let fd = AsyncFd::new(fd)?;
        Ok(Self { fd })
    }

    /// The descriptor.
    pub(crate) fn fd(&self) -> &OwnedFd {
        self.fd.get_ref()
    }

    /// Read some bytes; `Ok(0)` at EOF. A PTY master reports the slave side closing as
    /// `EIO`, which is EOF here too.
    pub(crate) async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                rustix::io::read(inner.get_ref(), &mut *buf).map_err(io::Error::from)
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => {
                    return Ok(0);
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
    }

    /// Write all of `data`.
    pub(crate) async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = self.fd.writable().await?;
            match guard
                .try_io(|inner| rustix::io::write(inner.get_ref(), data).map_err(io::Error::from))
            {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(Ok(n)) => data = data.get(n..).unwrap_or_default(),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
        Ok(())
    }
}
