//! An account instance owns revocation. Authenticated sessions only observe it.
//! No dependency on optional traffic counters, transport tasks, or gRPC.
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::sync::Notify;

/// Per-request metadata, independent of optional policy accounting.
/// The client selects the route. It cannot change the account owner.
#[derive(Debug, Clone, Default)]
pub(crate) struct SessionIdentity {
    pub(crate) lifetime: UserLifetime,
    pub(crate) vless_route: u32,
}

#[derive(Debug, Default)]
struct Revocation {
    revoked: AtomicBool,
    wake: Notify,
    #[cfg(feature = "vless-reverse")]
    reverse: Option<Box<crate::runtime::ReverseOwner>>,
}

/// Clones refer to the same login generation, even in an old handshake
/// snapshot. The default is for sessions without a revocable account.
#[derive(Clone, Debug, Default)]
pub(crate) struct UserLifetime(Option<Arc<Revocation>>);

impl UserLifetime {
    #[cfg(feature = "vless")]
    pub(crate) fn managed() -> Self {
        Self(Some(Arc::default()))
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn managed_reverse(tag: &str) -> Self {
        Self(Some(Arc::new(Revocation {
            reverse: Some(Box::new(crate::runtime::ReverseOwner::new(tag))),
            ..Default::default()
        })))
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn reverse_owner(&self) -> Option<&crate::runtime::ReverseOwner> {
        self.0.as_ref()?.reverse.as_deref()
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|state| state.revoked.load(Ordering::Acquire))
    }

    pub(crate) fn same_instance(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(left), Some(right)) => Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    }

    #[cfg(feature = "vless")]
    pub(crate) fn revoke(&self) {
        if let Some(state) = &self.0 {
            state.revoked.store(true, Ordering::Release);
            state.wake.notify_waiters();
            #[cfg(feature = "vless-reverse")]
            if let Some(owner) = &state.reverse {
                owner.release();
            }
        }
    }

    /// This waiter is sticky even when deletion preceded task registration.
    pub(crate) async fn cancelled(&self) {
        let Some(state) = &self.0 else {
            return std::future::pending().await;
        };
        let revoked = state.wake.notified();
        if !state.revoked.load(Ordering::Acquire) {
            revoked.await;
        }
    }

    /// Register once per logical session. Creating Notified before checking
    /// the flag also covers revocation between the check and the first poll.
    pub(crate) async fn until_revoked<F: Future>(
        &self,
        work: F,
    ) -> Option<F::Output> {
        if self.0.is_none() {
            return Some(work.await);
        }
        tokio::select! {
            biased;
            _ = self.cancelled() => None,
            result = work => Some(result),
        }
    }
}
