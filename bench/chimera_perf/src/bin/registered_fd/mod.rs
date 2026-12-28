use std::{io, os::fd::OwnedFd};

use tokio::io::unix::AsyncFd;

pub(super) fn register_owned_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: probes only borrow this OwnedFd through AsyncFd. They never replace
    // it or close its descriptor before AsyncFd deregisters it.
    Ok(unsafe { AsyncFd::register(fd) }?)
}
