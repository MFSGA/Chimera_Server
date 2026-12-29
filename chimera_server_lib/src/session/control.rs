//! Only an authenticated logical stream can acquire a lease. No network address,
//! raw credential or telemetry state is retained in this index.
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
};

use tokio_util::sync::CancellationToken;

pub(crate) mod operations;

pub(crate) fn panel_id(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.starts_with('0')
        || value.len() > 16
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok().filter(|id| *id <= 9_007_199_254_740_991)
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(crate) struct Grant {
    pub user: u64,
    pub tag: Arc<str>,
    pub inbound: u64,
    pub revision: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Signal {
    pub grant: Grant,
    cancel: CancellationToken,
    pub exited: CancellationToken,
}

pub(crate) type Selection = Vec<Signal>;

pub(crate) fn interrupt(selected: &[Signal]) {
    for stream in selected {
        stream.cancel.cancel();
    }
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    streams: HashMap<u64, HashMap<u64, Signal>>,
    // The initial grants of an inbound have revision 0. Each successful
    // addition gets a new birth revision, even on identical re-authorization.
    grants: HashMap<u64, HashMap<u64, u64>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Index(Arc<Mutex<State>>);

#[derive(Clone, Debug)]
pub(crate) struct Scope {
    pub tag: Arc<str>,
    pub inbound: u64,
    pub protocol: &'static str,
    index: Index,
}

pub(crate) struct Ticket<'a> {
    scope: &'a Scope,
    observed: u64,
}

pub(crate) struct Lease {
    id: u64,
    signal: Signal,
    index: Index,
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "stale or unmanaged session grant",
    )
}

impl Index {
    pub fn attach(
        &self,
        tag: &str,
        inbound: u64,
        protocol: &'static str,
        users: HashSet<u64>,
    ) -> Scope {
        let grants = users.into_iter().map(|user| (user, 0)).collect();
        let mut state = self.0.lock().expect("session index poisoned");
        assert!(state.grants.insert(inbound, grants).is_none());
        Scope {
            tag: tag.into(),
            inbound,
            protocol,
            index: self.clone(),
        }
    }

    pub fn select(&self, users: &[u64]) -> Selection {
        let state = self.0.lock().expect("session index poisoned");
        users
            .iter()
            .filter_map(|user| state.streams.get(user))
            .flat_map(|streams| streams.values().cloned())
            .collect()
    }
}

impl Scope {
    /// Take before reading *any* authentication snapshot. No per-user copy.
    /// A change to an unrelated account does not invalidate this ticket.
    pub fn handshake(&self) -> Ticket<'_> {
        let observed = self.index.0.lock().expect("session index poisoned").next;
        Ticket {
            scope: self,
            observed,
        }
    }

    pub fn add(&self, user: u64) {
        let mut state = self.index.0.lock().expect("session index poisoned");
        state.next = state
            .next
            .checked_add(1)
            .expect("session sequence exhausted");
        let revision = state.next;
        if let Some(users) = state.grants.get_mut(&self.inbound) {
            users.entry(user).or_insert(revision);
        }
    }

    pub fn revoke(&self, user: u64) -> (Option<Grant>, Selection) {
        let mut state = self.index.0.lock().expect("session index poisoned");
        let grant = state
            .grants
            .get_mut(&self.inbound)
            .and_then(|users| users.remove(&user))
            .map(|rev| self.grant(user, rev));
        let selected: Selection = state
            .streams
            .get(&user)
            .into_iter()
            .flat_map(|streams| streams.values())
            .filter(|s| Some(&s.grant) == grant.as_ref())
            .cloned()
            .collect();
        drop(state);
        interrupt(&selected);
        (grant, selected)
    }

    pub fn retire(&self) {
        let mut state = self.index.0.lock().expect("session index poisoned");
        state.grants.remove(&self.inbound);
        let selected: Selection = state
            .streams
            .values()
            .flat_map(|s| s.values())
            .filter(|s| s.grant.inbound == self.inbound)
            .cloned()
            .collect();
        drop(state);
        interrupt(&selected);
    }

    fn grant(&self, user: u64, revision: u64) -> Grant {
        Grant {
            user,
            revision,
            inbound: self.inbound,
            tag: self.tag.clone(),
        }
    }
}

impl Ticket<'_> {
    pub fn register(
        self,
        tag: &str,
        protocol: &str,
        label: &str,
    ) -> io::Result<Lease> {
        let scope = self.scope;
        if scope.tag.as_ref() != tag || scope.protocol != protocol {
            return Err(denied());
        }
        let user = panel_id(label).ok_or_else(denied)?;
        let mut state = scope.index.0.lock().expect("session index poisoned");
        let revision = state
            .grants
            .get(&scope.inbound)
            .and_then(|users| users.get(&user).copied())
            .filter(|revision| *revision <= self.observed)
            .ok_or_else(denied)?;
        state.next = state.next.checked_add(1).ok_or_else(denied)?;
        let id = state.next;
        let signal = Signal {
            grant: scope.grant(user, revision),
            cancel: CancellationToken::new(),
            exited: CancellationToken::new(),
        };
        state
            .streams
            .entry(user)
            .or_default()
            .insert(id, signal.clone());
        Ok(Lease {
            id,
            signal,
            index: scope.index.clone(),
        })
    }
}

impl Lease {
    pub async fn interrupted(&self) {
        self.signal.cancel.cancelled().await;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.index.0.lock().expect("session index poisoned");
        let user = self.signal.grant.user;
        if let Some(streams) = state.streams.get_mut(&user) {
            streams.remove(&self.id);
            if streams.is_empty() {
                state.streams.remove(&user);
            }
        }
        drop(state);
        self.signal.exited.cancel();
    }
}

#[cfg(test)]
mod tests;
