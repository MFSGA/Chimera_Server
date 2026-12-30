//! Rust callers can bind several WS paths with separate account lists.
//! Publish an immutable tree per listener so a request never looks up
//! credentials on a sibling path or a subsequent incarnation of the tag.

use std::sync::Arc;

use super::{CompiledVlessUsers, VlessListener};
use crate::{
    config::server_config::{ServerProxyConfig, vless_inbound::leaf},
    util::option::OneOrSome,
};

#[derive(Debug)]
pub(crate) enum VlessTarget {
    Users(Arc<CompiledVlessUsers>),
    Targets(Vec<Arc<Self>>),
    Other,
}

impl VlessTarget {
    pub(super) fn compile(
        protocol: &ServerProxyConfig,
        previous: Option<&Self>,
    ) -> Arc<Self> {
        Arc::new(match leaf(protocol) {
            ServerProxyConfig::Vless { users, .. } => {
                let prior = previous.and_then(Self::users);
                Self::Users(Arc::new(CompiledVlessUsers::managed(
                    users,
                    prior.map(Arc::as_ref),
                )))
            }
            ServerProxyConfig::Websocket { targets } => {
                let children = match targets.as_ref() {
                    OneOrSome::One(target) => std::slice::from_ref(target),
                    OneOrSome::Some(targets) => targets.as_slice(),
                };
                Self::Targets(
                    children
                        .iter()
                        .enumerate()
                        .map(|(i, child)| {
                            Self::compile(
                                &child.protocol,
                                previous
                                    .and_then(|prior| prior.child(i))
                                    .map(Arc::as_ref),
                            )
                        })
                        .collect(),
                )
            }
            _ => Self::Other,
        })
    }

    fn users(&self) -> Option<&Arc<CompiledVlessUsers>> {
        if let Self::Users(users) = self {
            Some(users)
        } else {
            None
        }
    }

    fn child(&self, index: usize) -> Option<&Arc<Self>> {
        if let Self::Targets(children) = self {
            children.get(index)
        } else {
            None
        }
    }

    pub(crate) fn select(&self, index: usize) -> Arc<Self> {
        self.child(index)
            .cloned()
            .unwrap_or_else(|| Arc::new(Self::Other))
    }

    pub(crate) fn snapshot(
        &self,
        listener: &VlessListener,
        tag: &str,
    ) -> Arc<CompiledVlessUsers> {
        if tag != listener.tag || listener.lifetime.is_revoked() {
            return Arc::default();
        }
        self.users().cloned().unwrap_or_default()
    }

    pub(super) fn only_vless(&self) -> bool {
        match self {
            Self::Users(_) => true,
            Self::Other => false,
            Self::Targets(children) => {
                children.iter().all(|child| child.only_vless())
            }
        }
    }

    pub(super) fn revoke_replaced_by(&self, next: Option<&Self>) {
        match self {
            Self::Users(users) => match next.and_then(Self::users) {
                Some(new) => users.revoke_replaced_by(new),
                None => users.revoke_replaced_by(&CompiledVlessUsers::default()),
            },
            Self::Targets(children) => {
                for (index, child) in children.iter().enumerate() {
                    child.revoke_replaced_by(
                        next.and_then(|tree| tree.child(index)).map(Arc::as_ref),
                    );
                }
            }
            Self::Other => {}
        }
    }
}
