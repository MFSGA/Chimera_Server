//! Account-scoped ownership of dynamically published Reverse portals.
//! Lock order is account -> routing publication -> portal registry.
//! Publication and removal never wait for a physical connection.
use std::{
    io,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use super::{DataPlaneRuntime, OutboundSummary, data_plane::DataPlaneState};
use crate::{
    handler::vless_reverse::portal::PortalToken, session::user::UserLifetime,
};

#[derive(Debug)]
struct Registration {
    runtime: Weak<DataPlaneState>,
    token: PortalToken,
}

/// Allocated only for accounts explicitly authorized for Reverse. Multiple
/// physical workers, including reconnects, represent one account share.
#[derive(Debug)]
pub(crate) struct ReverseOwner {
    tag: String,
    registration: Mutex<Option<Registration>>,
}

impl ReverseOwner {
    pub(crate) fn new(tag: &str) -> Self {
        Self {
            tag: tag.to_owned(),
            registration: Mutex::new(None),
        }
    }

    pub(crate) fn release(&self) {
        let previous = self
            .registration
            .lock()
            .expect("Reverse account lock poisoned")
            .take();
        let Some(registration) = previous else { return };
        let Some(runtime) = registration.runtime.upgrade() else {
            return;
        };
        let routing = &runtime.outbound_routing;
        let _guard = routing.update_guard();
        if runtime
            .reverse_portals
            .release(&self.tag, &registration.token)
            && routing
                .outbound(&self.tag)
                .is_some_and(|out| out.protocol == "vless-reverse")
        {
            routing.remove_outbound_locked(&self.tag);
            tracing::debug!(event="vless_reverse_last_holder_released", reverse_tag=%self.tag);
        }
    }
}

impl Drop for ReverseOwner {
    fn drop(&mut self) {
        self.release();
    }
}

impl DataPlaneRuntime {
    /// An authenticated Bridge can arrive before the operator installs
    /// a default outbound. Observe an early disconnect while waiting and
    /// replay at most one byte to the Mux reader if data was sent first.
    pub(crate) async fn acquire_reverse_link(
        &self,
        tag: &str,
        account: &UserLifetime,
        mut stream: Box<dyn crate::async_stream::AsyncStream>,
        deadline: Duration,
    ) -> io::Result<(PortalToken, Box<dyn crate::async_stream::AsyncStream>)> {
        use tokio::io::AsyncReadExt;
        let mut next = std::pin::pin!(self.acquire_reverse_portal(tag, account));
        let mut first = [0; 1];
        let waiting = async {
            tokio::select! {
                biased;
                token = &mut next => Ok((token?,stream)),
                result = stream.read_exact(&mut first) => {
                    result?;
                    let token=next.await?;
                    let stream:Box<dyn crate::async_stream::AsyncStream> = Box::new(
                        crate::util::prefixed_stream::PrefixedStream::new(first.to_vec(),stream)
                    );
                    Ok((token,stream))
                }
            }
        };
        tokio::time::timeout(deadline, waiting).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "waiting for Reverse default outbound timed out",
            )
        })?
    }

    pub(crate) async fn acquire_reverse_portal(
        &self,
        tag: &str,
        account: &UserLifetime,
    ) -> io::Result<PortalToken> {
        let owner = account
            .reverse_owner()
            .filter(|owner| owner.tag == tag)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no VLESS Reverse account for this portal",
                )
            })?;
        loop {
            if let Some(token) = self.try_acquire_reverse(owner, account)? {
                return Ok(token);
            }
            // Match GetReverse: wait outside the locks until the outbound
            // manager can publish this endpoint without making it the default.
            if account
                .until_revoked(tokio::time::sleep(Duration::from_secs(1)))
                .await
                .is_none()
            {
                return Err(revoked());
            }
        }
    }

    fn try_acquire_reverse(
        &self,
        owner: &ReverseOwner,
        account: &UserLifetime,
    ) -> io::Result<Option<PortalToken>> {
        let mut slot = owner
            .registration
            .lock()
            .expect("Reverse account lock poisoned");
        if account.is_revoked() {
            return Err(revoked());
        }
        let tag = &owner.tag;
        let routing = &self.0.outbound_routing;
        let _guard = routing.update_guard();
        let existing = routing.outbound(tag);
        if let Some(outbound) = &existing {
            if outbound.protocol != "vless-reverse" {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "VLESS Reverse portal tag {tag} conflicts with another outbound"
                    ),
                ));
            }
        } else if routing.outbound_snapshot().is_empty() {
            return Ok(None);
        }
        let token = self
            .0
            .reverse_portals
            .retain(tag, slot.as_ref().map(|old| &old.token));
        if existing.is_none() {
            if let Err(reason) = routing.add_outbound_locked(OutboundSummary {
                tag: tag.clone(),
                protocol: "vless-reverse".to_owned(),
                proxy_settings_type: None,
                proxy_settings_value: None,
                sender_settings_type: None,
                sender_settings_value: None,
            }) {
                self.0.reverse_portals.release(tag, &token);
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, reason));
            }
            tracing::debug!(event="vless_reverse_first_holder",reverse_tag=%tag);
        }
        *slot = Some(Registration {
            runtime: Arc::downgrade(&self.0),
            token: token.clone(),
        });
        Ok(Some(token))
    }

    pub(crate) fn remove_routed_outbound(
        &self,
        tag: &str,
    ) -> Option<OutboundSummary> {
        let routing = &self.0.outbound_routing;
        let _guard = routing.update_guard();
        let removed = routing.remove_outbound_locked(tag)?;
        if removed.protocol == "vless-reverse" {
            self.0.reverse_portals.remove_tag(tag);
        }
        Some(removed)
    }
}

fn revoked() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "VLESS Reverse account was revoked",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::vless_reverse::session_stream::ReverseSessionStream;
    use crate::runtime::RuntimeState;
    use tokio::time::timeout;

    fn direct() -> OutboundSummary {
        OutboundSummary {
            tag: "direct".into(),
            protocol: "freedom".into(),
            proxy_settings_type: None,
            proxy_settings_value: None,
            sender_settings_type: None,
            sender_settings_value: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reverse_link_stops_on_eof_or_timeout_and_preserves_an_early_byte() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = RuntimeState::new(Vec::new(), Vec::new());
        let plane = state.data_plane();
        let account = UserLifetime::managed_reverse("portal");
        let pending = |socket| {
            plane.acquire_reverse_link(
                "portal",
                &account,
                Box::new(ReverseSessionStream::new(socket)),
                Duration::from_secs(3),
            )
        };
        let (socket, peer) = tokio::io::duplex(16);
        drop(peer);
        let error = timeout(Duration::from_millis(2), pending(socket))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let (socket, mut peer) = tokio::io::duplex(16);
        peer.write_all(b"pending").await.unwrap();
        assert_eq!(
            pending(socket).await.err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(state.outbounds().is_empty());

        let (socket, mut peer) = tokio::io::duplex(16);
        peer.write_all(b"early").await.unwrap();
        let mut link = std::pin::pin!(pending(socket));
        assert!(timeout(Duration::from_millis(10), &mut link).await.is_err());
        state.add_outbound(direct()).unwrap();
        let (_token, mut stream) = link.await.unwrap();
        let mut word = [0; 5];
        stream.read_exact(&mut word).await.unwrap();
        assert_eq!(&word, b"early");
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_a_default_is_cancellable_and_holds_no_locks() {
        let state = RuntimeState::new(Vec::new(), Vec::new());
        let plane = state.data_plane();
        let pending = UserLifetime::managed_reverse("portal");
        let mut first =
            std::pin::pin!(plane.acquire_reverse_portal("portal", &pending));
        assert!(timeout(Duration::from_secs(2), &mut first).await.is_err());
        assert!(state.outbounds().is_empty());
        pending.revoke();
        assert_eq!(
            timeout(Duration::from_millis(1), &mut first)
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let next = UserLifetime::managed_reverse("portal");
        let mut second =
            std::pin::pin!(plane.acquire_reverse_portal("portal", &next));
        assert!(
            timeout(Duration::from_millis(1), &mut second)
                .await
                .is_err()
        );
        state.add_outbound(direct()).unwrap();
        timeout(Duration::from_secs(2), &mut second)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.outbounds().len(), 2);
        next.revoke();
        assert_eq!(state.outbounds().len(), 1);
    }

    #[tokio::test]
    async fn revoked_or_replaced_endpoint_rejects_late_worker_registration() {
        let state = RuntimeState::new(Vec::new(), vec![direct()]);
        let plane = state.data_plane();
        let a = UserLifetime::managed_reverse("portal");
        let b = UserLifetime::managed_reverse("portal");
        let old = plane.acquire_reverse_portal("portal", &a).await.unwrap();
        let held = plane.acquire_reverse_portal("portal", &b).await.unwrap();
        let (socket, _peer) = tokio::io::duplex(2048);
        let live = plane
            .attach_reverse_worker(
                "portal",
                &old,
                Box::new(ReverseSessionStream::new(socket)),
                None,
            )
            .await
            .unwrap();
        a.revoke();
        // Hold on to the lease manually. Revocation must still wake it.
        timeout(Duration::from_millis(500), live.run())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.outbounds().len(), 2);
        let (socket, _peer) = tokio::io::duplex(2048);
        assert!(
            plane
                .attach_reverse_worker(
                    "portal",
                    &old,
                    Box::new(ReverseSessionStream::new(socket)),
                    None
                )
                .await
                .is_err()
        );
        assert!(state.remove_outbound("portal").is_some());
        let c = UserLifetime::managed_reverse("portal");
        let current = plane.acquire_reverse_portal("portal", &c).await.unwrap();
        let (socket, _peer) = tokio::io::duplex(2048);
        assert!(
            plane
                .attach_reverse_worker(
                    "portal",
                    &held,
                    Box::new(ReverseSessionStream::new(socket)),
                    None
                )
                .await
                .is_err()
        );
        b.revoke();
        assert_eq!(state.outbounds().len(), 2);
        let (socket, _peer) = tokio::io::duplex(2048);
        let live = plane
            .attach_reverse_worker(
                "portal",
                &current,
                Box::new(ReverseSessionStream::new(socket)),
                None,
            )
            .await
            .unwrap();
        assert!(state.remove_outbound("portal").is_some());
        timeout(Duration::from_millis(500), live.run())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.outbounds().len(), 1);
    }
}
