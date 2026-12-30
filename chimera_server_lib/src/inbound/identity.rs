use std::sync::Arc;
#[cfg(feature = "vless")]
use std::sync::{Mutex, RwLock};

use tokio::task::JoinHandle;

use super::{InboundInstance, InboundLifecycleState};
#[cfg(feature = "vless")]
use crate::config::server_config::VlessUser;
use crate::config::server_config::{ServerConfig, ServerProxyConfig};
#[cfg(feature = "hysteria")]
use crate::handler::hysteria2::connection::HysteriaUserStore;
#[cfg(feature = "shadowsocks")]
use crate::handler::shadowsocks::ShadowsocksUserStore;
#[cfg(feature = "vless")]
use crate::handler::vless_handler::CompiledVlessUsers;
#[cfg(all(feature = "vless", test))]
use crate::handler::vless_handler::parse_vless_users;
#[cfg(feature = "wireguard")]
use crate::wireguard::WireGuardPeerStore;
#[cfg(feature = "trojan")]
use crate::{config::server_config::TrojanUser, handler::trojan::TrojanUserStore};
#[cfg(feature = "vmess")]
use crate::{
    config::server_config::VmessUser, handler::vmess::vmess_handler::VmessUserStore,
};

#[cfg(feature = "vless")]
#[derive(Debug, Clone)]
pub(super) struct VlessUserStore {
    state: Arc<RwLock<VlessUserState>>,
    updates: Arc<Mutex<()>>,
}

#[cfg(feature = "vless")]
#[derive(Debug)]
struct VlessUserState {
    users: Vec<VlessUser>,
    compiled: Arc<CompiledVlessUsers>,
}

#[cfg(feature = "vless")]
impl VlessUserStore {
    pub(super) fn new(users: Vec<VlessUser>) -> Self {
        let compiled = Arc::new(CompiledVlessUsers::managed(&users, None));
        Self {
            state: Arc::new(RwLock::new(VlessUserState { users, compiled })),
            updates: Arc::new(Mutex::new(())),
        }
    }

    pub(super) fn snapshot(&self) -> Vec<VlessUser> {
        self.state
            .read()
            .expect("VLESS user store lock poisoned")
            .users
            .clone()
    }

    pub(super) fn compiled_snapshot(&self) -> Arc<CompiledVlessUsers> {
        Arc::clone(
            &self
                .state
                .read()
                .expect("VLESS user store lock poisoned")
                .compiled,
        )
    }

    pub(super) fn update<E, F>(&self, update: F) -> Result<bool, E>
    where
        F: FnOnce(&mut Vec<VlessUser>) -> Result<bool, E>,
    {
        let _updates = self
            .updates
            .lock()
            .expect("VLESS user update lock poisoned");
        let mut users = self.snapshot();
        let update_in_place = update(&mut users)?;
        if update_in_place {
            let previous = self.compiled_snapshot();
            let compiled =
                Arc::new(CompiledVlessUsers::managed(&users, Some(&previous)));
            // Compile outside the state lock so handshakes wait only for the
            // short publication step. Serialize writers separately so
            // concurrent updates cannot overwrite one another with snapshots
            // based on the same old generation.
            let old_users = {
                let mut state =
                    self.state.write().expect("VLESS user store lock poisoned");
                let old_users = std::mem::replace(&mut state.users, users);
                state.compiled = Arc::clone(&compiled);
                old_users
            };
            // Notify outside the reader lock, before the update returns.
            // The writer guard also prevents a same-name re-add racing this step.
            previous.revoke_replaced_by(&compiled);
            drop(old_users);
        }
        Ok(update_in_place)
    }
}

/// Bound before the listener starts. An accepted stream must never
/// authenticate against a replacement that reuses the same inbound tag.
#[cfg(feature = "vless")]
#[derive(Debug)]
pub(crate) struct VlessListener {
    pub(super) tag: String,
    users: Option<VlessUserStore>,
    #[cfg(feature = "ws")]
    pub(super) targets: Option<RwLock<Arc<super::VlessTarget>>>,
    pub(crate) lifetime: crate::session::user::UserLifetime,
}

#[cfg(feature = "vless")]
impl VlessListener {
    #[cfg(feature = "ws")]
    pub(crate) fn targets(&self) -> Option<Arc<super::VlessTarget>> {
        Some(Arc::clone(
            &self
                .targets
                .as_ref()?
                .read()
                .expect("VLESS target lock poisoned"),
        ))
    }

    pub(crate) fn snapshot(&self, tag: &str) -> Option<Arc<CompiledVlessUsers>> {
        if self.lifetime.is_revoked() || tag != self.tag {
            return Some(Arc::default());
        }
        // A multi-target listener requires an explicit WS selection.
        Some(
            self.users
                .as_ref()
                .map(VlessUserStore::compiled_snapshot)
                .unwrap_or_default(),
        )
    }
}

/// Only the manager owns this guard. Listener and connection tasks hold
/// observers, so even a pending handshake cannot keep the owner alive.
#[cfg(feature = "vless")]
#[derive(Debug)]
pub(super) struct VlessOwner(Arc<VlessListener>);

#[cfg(feature = "vless")]
impl Drop for VlessOwner {
    fn drop(&mut self) {
        self.0.lifetime.revoke();
        #[cfg(feature = "ws")]
        if let Some(tree) = self.0.targets() {
            tree.revoke_replaced_by(None);
        }
        if let Some(users) = &self.0.users {
            users
                .compiled_snapshot()
                .revoke_replaced_by(&CompiledVlessUsers::default());
        }
    }
}

impl InboundInstance {
    #[cfg(feature = "vless")]
    pub(super) fn vless_users(&self) -> Option<&VlessUserStore> {
        self.vless.as_ref()?.0.users.as_ref()
    }

    #[cfg(all(feature = "ws", feature = "vless"))]
    pub(super) fn multi_vless(&self) -> Option<&Arc<VlessListener>> {
        let listener = &self.vless.as_ref()?.0;
        listener.targets.as_ref()?;
        Some(listener)
    }

    pub(super) fn listener_runtime(
        &self,
        runtime: crate::runtime::DataPlaneRuntime,
    ) -> crate::runtime::DataPlaneRuntime {
        #[cfg(feature = "vless")]
        if let Some(owner) = &self.vless {
            return runtime.with_vless_listener(Arc::clone(&owner.0));
        }
        runtime
    }

    pub(super) fn new(generation: u64, config: ServerConfig) -> Self {
        Self {
            #[cfg(feature = "vless")]
            vless: crate::config::server_config::vless_inbound::has_vless_target(
                &config.protocol,
            )
            .then(|| {
                let users =
                    single_vless_users(&config.protocol).map(VlessUserStore::new);
                VlessOwner(Arc::new(VlessListener {
                    tag: config.tag.clone(),
                    #[cfg(feature = "ws")]
                    targets: users.is_none().then(|| {
                        RwLock::new(super::VlessTarget::compile(
                            &config.protocol,
                            None,
                        ))
                    }),
                    users,
                    lifetime: crate::session::user::UserLifetime::managed(),
                }))
            }),
            #[cfg(feature = "vmess")]
            vmess_users: single_vmess_users(&config.protocol)
                .map(VmessUserStore::new)
                .map(Arc::new),
            #[cfg(feature = "trojan")]
            trojan_users: single_trojan_users(&config.protocol)
                .map(TrojanUserStore::new)
                .map(Arc::new),
            #[cfg(feature = "hysteria")]
            hysteria_users: match &config.protocol {
                ServerProxyConfig::Hysteria2 { config } => {
                    Some(Arc::new(HysteriaUserStore::new(config.clients.clone())))
                }
                _ => None,
            },
            #[cfg(feature = "shadowsocks")]
            shadowsocks_users: single_shadowsocks_users(&config.protocol)
                .and_then(|(users, identity)| {
                    ShadowsocksUserStore::new(users, identity).ok()
                })
                .map(Arc::new),
            #[cfg(feature = "wireguard")]
            wireguard_peers: match &config.protocol {
                ServerProxyConfig::WireGuard { config } => {
                    Some(Arc::new(WireGuardPeerStore::new(config)))
                }
                _ => None,
            },
            generation,
            lifecycle: InboundLifecycleState::Prepared,
            tasks: None,
            config,
        }
    }

    pub(super) fn running_with_tasks(
        mut self,
        handles: Vec<JoinHandle<()>>,
    ) -> Self {
        self.lifecycle
            .transition_to(InboundLifecycleState::Running)
            .expect("new inbound instance must transition from prepared to running");
        self.tasks = Some(handles);
        self
    }

    pub(super) fn config_view(&self) -> ServerConfig {
        let mut config = self.config.clone();
        #[cfg(feature = "vless")]
        if let Some(store) = self.vless_users() {
            let users = store.snapshot();
            let _ = replace_single_vless_users(&mut config.protocol, &users);
        }
        #[cfg(feature = "vmess")]
        if let Some(store) = &self.vmess_users {
            let users = store.snapshot();
            let _ = replace_single_vmess_users(&mut config.protocol, &users);
        }
        #[cfg(feature = "trojan")]
        if let Some(store) = &self.trojan_users {
            let users = store.snapshot();
            let _ = replace_single_trojan_users(&mut config.protocol, &users);
        }
        #[cfg(feature = "hysteria")]
        if let Some(store) = &self.hysteria_users
            && let ServerProxyConfig::Hysteria2 { config: hysteria } =
                &mut config.protocol
        {
            hysteria.clients = store.snapshot();
        }
        #[cfg(feature = "shadowsocks")]
        if let Some(store) = &self.shadowsocks_users {
            let users = store.snapshot();
            let _ = replace_single_shadowsocks_users(&mut config.protocol, &users);
        }
        #[cfg(feature = "wireguard")]
        if let Some(store) = &self.wireguard_peers
            && let ServerProxyConfig::WireGuard { config: wireguard } =
                &mut config.protocol
        {
            wireguard.peers = store.config_snapshot();
        }
        config
    }
}

#[cfg(feature = "vless")]
fn single_vless_users(protocol: &ServerProxyConfig) -> Option<Vec<VlessUser>> {
    crate::config::server_config::vless_inbound::single_user_list(protocol)
        .map(<[VlessUser]>::to_vec)
}

#[cfg(feature = "vless")]
fn replace_single_vless_users(
    protocol: &mut ServerProxyConfig,
    users: &[VlessUser],
) -> bool {
    match protocol {
        ServerProxyConfig::Vless { users: current, .. } => {
            *current = users.to_vec();
            true
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
            crate::util::option::OneOrSome::One(target) => {
                replace_single_vless_users(&mut target.protocol, users)
            }
            crate::util::option::OneOrSome::Some(targets) => {
                let mut replaced = false;
                for target in targets {
                    replaced |=
                        replace_single_vless_users(&mut target.protocol, users);
                }
                replaced
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            replace_single_vless_users(&mut config.inner, users)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            replace_single_vless_users(&mut config.inner, users)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            replace_single_vless_users(inner, users)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            replace_single_vless_users(&mut config.inner, users)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            replace_single_vless_users(&mut config.inner, users)
        }
        _ => false,
    }
}

#[cfg(feature = "vmess")]
fn single_vmess_users(protocol: &ServerProxyConfig) -> Option<Vec<VmessUser>> {
    let mut matches = Vec::new();
    collect_vmess_users(protocol, &mut matches);
    (matches.len() == 1).then(|| matches.remove(0))
}

#[cfg(feature = "vmess")]
fn collect_vmess_users(
    protocol: &ServerProxyConfig,
    matches: &mut Vec<Vec<VmessUser>>,
) {
    match protocol {
        ServerProxyConfig::Vmess { users } => matches.push(users.clone()),
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_ref() {
            crate::util::option::OneOrSome::One(target) => {
                collect_vmess_users(&target.protocol, matches);
            }
            crate::util::option::OneOrSome::Some(targets) => {
                for target in targets {
                    collect_vmess_users(&target.protocol, matches);
                }
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            collect_vmess_users(&config.inner, matches)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            collect_vmess_users(&config.inner, matches)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            collect_vmess_users(inner, matches)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            collect_vmess_users(&config.inner, matches)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            collect_vmess_users(&config.inner, matches)
        }
        _ => {}
    }
}

#[cfg(feature = "vmess")]
fn replace_single_vmess_users(
    protocol: &mut ServerProxyConfig,
    users: &[VmessUser],
) -> bool {
    match protocol {
        ServerProxyConfig::Vmess { users: current } => {
            *current = users.to_vec();
            true
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
            crate::util::option::OneOrSome::One(target) => {
                replace_single_vmess_users(&mut target.protocol, users)
            }
            crate::util::option::OneOrSome::Some(targets) => {
                let mut replaced = false;
                for target in targets {
                    replaced |=
                        replace_single_vmess_users(&mut target.protocol, users);
                }
                replaced
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            replace_single_vmess_users(&mut config.inner, users)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            replace_single_vmess_users(&mut config.inner, users)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            replace_single_vmess_users(inner, users)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            replace_single_vmess_users(&mut config.inner, users)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            replace_single_vmess_users(&mut config.inner, users)
        }
        _ => false,
    }
}

#[cfg(feature = "trojan")]
fn single_trojan_users(protocol: &ServerProxyConfig) -> Option<Vec<TrojanUser>> {
    let mut matches = Vec::new();
    collect_trojan_users(protocol, &mut matches);
    (matches.len() == 1).then(|| matches.remove(0))
}

#[cfg(feature = "trojan")]
fn collect_trojan_users(
    protocol: &ServerProxyConfig,
    matches: &mut Vec<Vec<TrojanUser>>,
) {
    match protocol {
        ServerProxyConfig::Trojan { users, .. } => matches.push(users.clone()),
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_ref() {
            crate::util::option::OneOrSome::One(target) => {
                collect_trojan_users(&target.protocol, matches);
            }
            crate::util::option::OneOrSome::Some(targets) => {
                for target in targets {
                    collect_trojan_users(&target.protocol, matches);
                }
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            collect_trojan_users(&config.inner, matches)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            collect_trojan_users(&config.inner, matches)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            collect_trojan_users(inner, matches)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            collect_trojan_users(&config.inner, matches)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            collect_trojan_users(&config.inner, matches)
        }
        _ => {}
    }
}

#[cfg(feature = "trojan")]
fn replace_single_trojan_users(
    protocol: &mut ServerProxyConfig,
    users: &[TrojanUser],
) -> bool {
    match protocol {
        ServerProxyConfig::Trojan { users: current, .. } => {
            *current = users.to_vec();
            true
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
            crate::util::option::OneOrSome::One(target) => {
                replace_single_trojan_users(&mut target.protocol, users)
            }
            crate::util::option::OneOrSome::Some(targets) => {
                let mut replaced = false;
                for target in targets {
                    replaced |=
                        replace_single_trojan_users(&mut target.protocol, users);
                }
                replaced
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            replace_single_trojan_users(&mut config.inner, users)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            replace_single_trojan_users(&mut config.inner, users)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            replace_single_trojan_users(inner, users)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            replace_single_trojan_users(&mut config.inner, users)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            replace_single_trojan_users(&mut config.inner, users)
        }
        _ => false,
    }
}

#[cfg(feature = "shadowsocks")]
fn single_shadowsocks_users(
    protocol: &ServerProxyConfig,
) -> Option<(
    Vec<crate::config::server_config::ShadowsocksUser>,
    Option<crate::config::server_config::ShadowsocksServerIdentity>,
)> {
    let mut matches = Vec::new();
    collect_shadowsocks_users(protocol, &mut matches);
    (matches.len() == 1).then(|| matches.remove(0))
}

#[cfg(feature = "shadowsocks")]
fn collect_shadowsocks_users(
    protocol: &ServerProxyConfig,
    matches: &mut Vec<(
        Vec<crate::config::server_config::ShadowsocksUser>,
        Option<crate::config::server_config::ShadowsocksServerIdentity>,
    )>,
) {
    match protocol {
        ServerProxyConfig::Shadowsocks { users, identity } => {
            matches.push((users.clone(), identity.clone()));
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_ref() {
            crate::util::option::OneOrSome::One(target) => {
                collect_shadowsocks_users(&target.protocol, matches);
            }
            crate::util::option::OneOrSome::Some(targets) => {
                for target in targets {
                    collect_shadowsocks_users(&target.protocol, matches);
                }
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            collect_shadowsocks_users(&config.inner, matches);
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            collect_shadowsocks_users(&config.inner, matches);
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            collect_shadowsocks_users(inner, matches);
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            collect_shadowsocks_users(&config.inner, matches);
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            collect_shadowsocks_users(&config.inner, matches);
        }
        _ => {}
    }
}

#[cfg(feature = "shadowsocks")]
fn replace_single_shadowsocks_users(
    protocol: &mut ServerProxyConfig,
    users: &[crate::config::server_config::ShadowsocksUser],
) -> bool {
    match protocol {
        ServerProxyConfig::Shadowsocks { users: current, .. } => {
            *current = users.to_vec();
            true
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
            crate::util::option::OneOrSome::One(target) => {
                replace_single_shadowsocks_users(&mut target.protocol, users)
            }
            crate::util::option::OneOrSome::Some(targets) => {
                let mut replaced = false;
                for target in targets {
                    replaced |= replace_single_shadowsocks_users(
                        &mut target.protocol,
                        users,
                    );
                }
                replaced
            }
        },
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            replace_single_shadowsocks_users(&mut config.inner, users)
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            replace_single_shadowsocks_users(&mut config.inner, users)
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            replace_single_shadowsocks_users(inner, users)
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            replace_single_shadowsocks_users(&mut config.inner, users)
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            replace_single_shadowsocks_users(&mut config.inner, users)
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "vless"))]
mod vless_store_tests {
    use super::*;

    fn user(user_id: &str, user_label: &str) -> VlessUser {
        VlessUser {
            testseed: Vec::new(),
            user_id: user_id.into(),
            user_label: user_label.into(),
            user_level: 0,
            flow: String::new(),
            reverse: None,
        }
    }

    #[test]
    fn vless_store_publishes_only_successful_compiled_updates() {
        let store = VlessUserStore::new(vec![user(
            "e041e73e-a0a0-49f5-9754-6401aa621fb7",
            "initial",
        )]);
        let initial_snapshot = store.compiled_snapshot();

        let committed = store
            .update(|users| {
                users.clear();
                Ok::<_, ()>(false)
            })
            .expect("candidate update should be evaluated");
        assert!(!committed);
        assert!(Arc::ptr_eq(&initial_snapshot, &store.compiled_snapshot()));
        assert_eq!(store.snapshot()[0].user_label, "initial");

        let added_user = user("00000000-0000-4000-8000-000000000001", "added");
        let added_id = parse_vless_users(std::slice::from_ref(&added_user))
            .iter()
            .next()
            .expect("compiled test user")
            .user_id_bytes
            .clone();
        let committed = store
            .update(|users| {
                users.push(added_user);
                Ok::<_, ()>(true)
            })
            .expect("valid update should commit");

        assert!(committed);
        let updated_snapshot = store.compiled_snapshot();
        assert!(!Arc::ptr_eq(&initial_snapshot, &updated_snapshot));
        assert_eq!(
            updated_snapshot
                .find(&added_id)
                .map(|compiled| compiled.user_label.as_str()),
            Some("added")
        );
    }

    #[test]
    fn vless_store_discards_failed_update_candidates() {
        let store = VlessUserStore::new(vec![user(
            "e041e73e-a0a0-49f5-9754-6401aa621fb7",
            "initial",
        )]);
        let initial_snapshot = store.compiled_snapshot();

        let result = store.update(|users| {
            users.clear();
            Err::<bool, _>("reject update")
        });

        assert_eq!(result, Err("reject update"));
        assert!(Arc::ptr_eq(&initial_snapshot, &store.compiled_snapshot()));
        assert_eq!(store.snapshot()[0].user_label, "initial");
    }

    #[tokio::test]
    async fn old_handshake_snapshot_cannot_start_after_remove_and_readd() {
        let id = "00000000-0000-4000-8000-000000000001";
        let wire_id = crate::outbound::parse_xray_uuid(id).unwrap();
        let store = VlessUserStore::new(vec![user(id, "a")]);
        let stale = store.compiled_snapshot();
        let original = &stale.find(&wire_id).unwrap().lifetime;
        for result in [Ok(false), Err(())] {
            assert_eq!(
                store.update(|users| {
                    users.clear();
                    result
                }),
                result
            );
            assert_eq!(original.until_revoked(async { 1 }).await, Some(1));
        }
        store
            .update(|users| {
                users.clear();
                Ok::<_, ()>(true)
            })
            .unwrap();
        store
            .update(|users| {
                users.push(user(id, "a"));
                Ok::<_, ()>(true)
            })
            .unwrap();

        let fresh = store.compiled_snapshot();
        let replacement = &fresh.find(&wire_id).unwrap().lifetime;
        assert!(!original.same_instance(replacement));
        // A TLS or slow VLESS handshake may finish with an old snapshot.
        // It must neither trigger fallback nor poll the dial future once.
        assert_eq!(
            original.until_revoked(async { panic!("stale dial") }).await,
            None::<()>
        );
        assert_eq!(replacement.until_revoked(async { 2 }).await, Some(2));
    }

    #[tokio::test]
    async fn promotion_of_duplicate_id_does_not_inherit_old_sessions() {
        let id = "00000000-0000-4000-8000-000000000002";
        let wire_id = crate::outbound::parse_xray_uuid(id).unwrap();
        let store = VlessUserStore::new(vec![user(id, "first"), user(id, "second")]);
        let old = store.compiled_snapshot();
        let first = old.find(&wire_id).unwrap();
        assert_eq!(first.user_label, "first");
        store
            .update(|users| {
                users.remove(0);
                Ok::<_, ()>(true)
            })
            .unwrap();
        let new = store.compiled_snapshot();
        let second = new.find(&wire_id).unwrap();
        assert_eq!(second.user_label, "second");
        assert_eq!(first.lifetime.until_revoked(async {}).await, None);
        assert_eq!(second.lifetime.until_revoked(async {}).await, Some(()));
    }

    #[test]
    fn vless_store_serializes_concurrent_compiled_updates() {
        use std::sync::Barrier;

        let store = VlessUserStore::new(vec![user(
            "e041e73e-a0a0-49f5-9754-6401aa621fb7",
            "initial",
        )]);
        let barrier = Arc::new(Barrier::new(3));

        std::thread::scope(|scope| {
            for (id, label) in [
                ("00000000-0000-4000-8000-000000000001", "first"),
                ("00000000-0000-4000-8000-000000000002", "second"),
            ] {
                let store = store.clone();
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store
                        .update(|users| {
                            users.push(user(id, label));
                            Ok::<_, ()>(true)
                        })
                        .expect("concurrent update should commit");
                });
            }
            barrier.wait();
        });

        let users = store.snapshot();
        assert_eq!(users.len(), 3);
        assert!(users.iter().any(|user| user.user_label == "first"));
        assert!(users.iter().any(|user| user.user_label == "second"));
    }
}
