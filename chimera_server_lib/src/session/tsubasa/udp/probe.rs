//! Check whether connected UDP sockets still have data while multiple
//! flows lend their reply buffers to the transport's existing send batch.
use std::{
    io,
    net::UdpSocket,
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::io::{
    Interest,
    unix::{AsyncFd, AsyncFdReadyGuard},
};

pub(in super::super) type Read<'a> = AsyncFdReadyGuard<'a, UdpSocket>;

pub(super) async fn recv<'a>(
    socket: &'a AsyncFd<UdpSocket>,
    response: &mut Vec<u8>,
) -> io::Result<Read<'a>> {
    loop {
        let mut guard = socket.ready(Interest::READABLE | Interest::ERROR).await?;
        if let Ok(result) = guard.try_io(|fd| append(fd.get_ref(), response)) {
            result?;
            return Ok(guard);
        }
    }
}

pub(super) fn append(socket: &UdpSocket, response: &mut Vec<u8>) -> io::Result<()> {
    let len = socket2::SockRef::from(socket).recv(response.spare_capacity_mut())?;
    // SAFETY: recv without MSG_TRUNC initializes exactly len spare bytes.
    unsafe {
        response.set_len(response.len() + len);
    }
    Ok(())
}

const LIMIT: usize = 32;
const PENDING: u8 = 0;
const EMPTY: u8 = 1;
const READY: u8 = 2;

#[derive(Default)]
struct Group {
    fds: Vec<libc::pollfd>,
    results: Vec<Arc<AtomicU8>>,
}
impl Group {
    fn flush(&mut self) {
        // SAFETY: poll only accesses this exclusive initialized slice. Every
        // descriptor stays borrowed by its ticket until flush or cancellation.
        // A single flow cannot amortize a syscall. Let the regular
        // receive path drain it, as for a failed or interrupted poll.
        let ok = self.fds.len() > 1
            && unsafe { libc::poll(self.fds.as_mut_ptr(), self.fds.len() as _, 0) }
                >= 0;
        for (fd, state) in self.fds.drain(..).zip(self.results.drain(..)) {
            state.store(
                if ok && fd.revents == 0 { EMPTY } else { READY },
                Ordering::Release,
            );
        }
    }
}

#[derive(Default, Clone)]
pub(in super::super) struct Batch(Arc<Mutex<Group>>);

#[derive(Default)]
pub(super) struct Slot(Arc<AtomicU8>);

pub(super) struct Ticket<'a> {
    batch: &'a Batch,
    slot: &'a mut Slot,
    guard: Read<'a>,
}

impl Batch {
    pub(super) fn join<'a>(
        &'a self,
        slot: &'a mut Slot,
        guard: Read<'a>,
    ) -> Option<Ticket<'a>> {
        // Never queue behind a busy worker to join a batch.
        let mut group = self.0.try_lock().ok()?;
        slot.0.store(PENDING, Ordering::Relaxed);
        group.fds.push(libc::pollfd {
            fd: guard.get_inner().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        group.results.push(slot.0.clone());
        if group.fds.len() == LIMIT {
            group.flush();
        }
        Some(Ticket {
            batch: self,
            slot,
            guard,
        })
    }
}
impl Ticket<'_> {
    pub(super) fn finish(mut self) -> bool {
        self.flush();
        if self.slot.0.load(Ordering::Acquire) == EMPTY {
            // Only clear the snapshot from before the poll. A racing new
            // arrival keeps its newer readiness even after an empty result.
            self.guard.clear_ready();
            false
        } else {
            true
        }
    }
    // No queueing delay. Whichever sender finishes or is cancelled
    // first resolves all outstanding checks before releasing its fd.
    fn flush(&self) {
        if self.slot.0.load(Ordering::Acquire) == PENDING {
            let mut group = self.batch.0.lock().unwrap();
            if self.slot.0.load(Ordering::Relaxed) == PENDING {
                group.flush()
            }
        }
    }
}
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests;
