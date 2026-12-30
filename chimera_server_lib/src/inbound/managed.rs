//! Fixed panel boundary for the lifetime of a core. A tag alone must never
//! transfer access to a replacement listener. New scopes require a fresh plan.
use super::{InboundInstance, InboundManager};
use crate::session::control::{Index, Scope};
use std::collections::BTreeMap;
#[cfg(any(
    feature = "hysteria",
    feature = "shadowsocks",
    feature = "trojan",
    feature = "vless"
))]
use {crate::session::control::panel_id, std::collections::HashSet};

#[derive(Debug, Default)]
pub(crate) struct Panel {
    pub index: Index,
    pub history: crate::session::control::operations::History,
    pub scopes: BTreeMap<String, Option<Scope>>,
    pub writes: tokio::sync::Mutex<()>,
}

impl InboundManager {
    pub(crate) fn enable_panel(&self, tags: &[String]) -> Result<(), &'static str> {
        let mut panel = Panel::default();
        let state = self.state.read().expect("inbound manager lock poisoned");
        for tag in tags {
            let mut rows = state.configs.iter().filter(|i| &i.config.tag == tag);
            let entry = rows.next().ok_or("missing managed inbound")?;
            if tag.is_empty()
                || tag.len() > 256
                || rows.next().is_some()
                || panel.scopes.contains_key(tag)
            {
                return Err("ambiguous managed inbound");
            }
            let scope = entry.panel_scope(&panel.index);
            panel.scopes.insert(tag.clone(), scope);
        }
        self.panel
            .set(panel)
            .map_err(|_| "session control already configured")
    }

    pub(crate) fn scope(&self, tag: &str) -> Option<&Scope> {
        self.panel.get()?.scopes.get(tag)?.as_ref()
    }

    pub(crate) fn retire_scope(&self, tag: &str) {
        if let Some(scope) = self.scope(tag) {
            scope.retire();
        }
    }
}

impl InboundInstance {
    fn panel_scope(&self, index: &Index) -> Option<Scope> {
        #[cfg(not(any(
            feature = "hysteria",
            feature = "shadowsocks",
            feature = "trojan",
            feature = "vless"
        )))]
        let _ = index;
        #[cfg(any(
            feature = "hysteria",
            feature = "shadowsocks",
            feature = "trojan",
            feature = "vless"
        ))]
        let attach = |protocol, users| {
            index.attach(&self.config.tag, self.generation, protocol, users)
        };
        #[cfg(feature = "vless")]
        if let Some(store) = self.vless_users() {
            let users = store.snapshot();
            let mut credentials = HashSet::new();
            let mut ids = HashSet::new();
            for u in users {
                if u.reverse.is_some()
                    || u.user_id == u.user_label
                    || !credentials.insert(
                        crate::config::server_config::vless_inbound::lookup_key(
                            &u.user_id,
                        )
                        .ok()?,
                    )
                    || !ids.insert(panel_id(&u.user_label)?)
                {
                    return None;
                }
            }
            return Some(attach("vless", ids));
        }
        #[cfg(feature = "trojan")]
        if let Some(store) = &self.trojan_users {
            let users = store.snapshot();
            let ids = distinct(
                users
                    .iter()
                    .map(|u| (u.email.as_deref(), u.password.as_str())),
            )?;
            return Some(attach("trojan", ids));
        }
        #[cfg(feature = "shadowsocks")]
        if let Some(store) = &self.shadowsocks_users {
            let users = store.snapshot();
            let ids = distinct(
                users
                    .iter()
                    .map(|u| (Some(u.email.as_str()), u.password.as_str())),
            )?;
            return Some(attach("shadowsocks", ids));
        }
        #[cfg(feature = "hysteria")]
        if let crate::config::server_config::ServerProxyConfig::Hysteria2 {
            config,
        } = &self.config.protocol
        {
            let users = &config.clients;
            let mut masked = HashSet::new();
            if users.iter().any(|user| {
                !user.xray_uuid_route
                    || crate::handler::hysteria2::connection::xray_uuid_auth_key(
                        &user.password,
                    )
                    .is_some_and(|(key, _)| !masked.insert(key))
            }) {
                return None;
            }
            let ids = distinct(
                users
                    .iter()
                    .map(|u| (u.email.as_deref(), u.password.as_str())),
            )?;
            return Some(attach("hysteria2", ids));
        }
        None
    }
}

#[cfg(any(feature = "hysteria", feature = "shadowsocks", feature = "trojan"))]
fn distinct<'a>(
    users: impl Iterator<Item = (Option<&'a str>, &'a str)>,
) -> Option<HashSet<u64>> {
    let mut credentials = HashSet::new();
    let mut ids = HashSet::new();
    for (email, key) in users {
        if key.is_empty()
            || !credentials.insert(key)
            || !ids.insert(panel_id(email?)?)
        {
            return None;
        }
    }
    Some(ids)
}
