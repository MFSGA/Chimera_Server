use std::{
    collections::{HashMap, HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    io,
    sync::{Arc, RwLock},
};

use tokio::{sync::Mutex, task::JoinHandle};

#[cfg(feature = "vless")]
use crate::config::server_config::VlessUser;
#[cfg(feature = "hysteria")]
use crate::handler::hysteria2::connection::HysteriaUserStore;
#[cfg(feature = "shadowsocks")]
use crate::handler::shadowsocks::ShadowsocksUserStore;
#[cfg(feature = "trojan")]
use crate::handler::trojan::TrojanUserStore;
#[cfg(feature = "vless")]
use crate::handler::vless_handler::CompiledVlessUsers;
#[cfg(feature = "wireguard")]
use crate::wireguard::WireGuardPeerStore;
use crate::{
    beginning::start_bound_servers, config::server_config::ServerConfig,
    runtime::DataPlaneRuntime,
};
#[cfg(feature = "vmess")]
use crate::{
    config::server_config::VmessUser, handler::vmess::vmess_handler::VmessUserStore,
};

const OPERATION_LOCK_SHARDS: usize = 64;

/// Owns mutable inbound runtime state and lifecycle serialization.
///
/// Tags are external addresses, while `generation` identifies one concrete
/// incarnation of a tag. Generation-aware task operations prevent delayed
/// cleanup from an older incarnation from affecting a replacement instance.
#[derive(Debug)]
pub(crate) struct InboundManager {
    #[cfg(feature = "api")]
    pub(crate) panel: std::sync::OnceLock<managed::Panel>,
    state: RwLock<InboundState>,
    operation_locks: [Mutex<()>; OPERATION_LOCK_SHARDS],
}

#[derive(Debug)]
struct InboundState {
    configs: Vec<InboundInstance>,
    pending: HashMap<String, PendingInboundLifecycle>,
    next_generation: u64,
}

#[derive(Debug)]
struct InboundInstance {
    generation: u64,
    lifecycle: InboundLifecycleState,
    tasks: Option<Vec<JoinHandle<()>>>,
    config: ServerConfig,
    #[cfg(feature = "vless")]
    vless: Option<identity::VlessOwner>,
    #[cfg(feature = "vmess")]
    vmess_users: Option<Arc<VmessUserStore>>,
    #[cfg(feature = "trojan")]
    trojan_users: Option<Arc<TrojanUserStore>>,
    #[cfg(feature = "hysteria")]
    hysteria_users: Option<Arc<HysteriaUserStore>>,
    #[cfg(feature = "shadowsocks")]
    shadowsocks_users: Option<Arc<ShadowsocksUserStore>>,
    #[cfg(feature = "wireguard")]
    wireguard_peers: Option<Arc<WireGuardPeerStore>>,
}

mod identity;
#[cfg(all(feature = "ws", feature = "vless"))]
mod targets;
#[cfg(all(feature = "ws", feature = "vless"))]
pub(crate) use targets::VlessTarget;
#[cfg(feature = "api")]
pub(crate) mod managed;

#[cfg(feature = "vless")]
pub(crate) use identity::VlessListener;

mod state;
use state::{InboundLifecycleState, PendingInboundLifecycle};

mod lifecycle;
use lifecycle::{
    AlterRecoveryGuard, ConfiguredStartGuard, ConfiguredStartingGuard,
    InboundTaskSet, PendingAddGuard, PendingTasks, RemoveCleanupGuard, abort_tasks,
    stop_task_set,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InboundFailure {
    pub(crate) tag: String,
    pub(crate) generation: u64,
}

#[derive(Debug)]
#[allow(dead_code)] // Dynamic inbound mutation is provided by the optional API.
pub(crate) enum AddInboundError {
    AlreadyExists(String),
    Start(io::Error),
    State(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Dynamic inbound mutation is provided by the optional API.
pub(crate) enum RemoveInboundError {
    NotFound,
}

#[derive(Debug)]
#[allow(dead_code)] // Dynamic inbound mutation is provided by the optional API.
pub(crate) enum AlterInboundError<E> {
    NotFound,
    NotRunning,
    Update(E),
    State(&'static str),
    Restart {
        start_error: io::Error,
        rollback_error: Option<io::Error>,
    },
}

/// The public standalone TCP helper has a single private manager. Keep the
/// owner separate from observers held by accepted connections, even before
/// the first poll of the public JoinHandle.
pub(crate) fn standalone_listener(
    config: ServerConfig,
) -> (DataPlaneRuntime, impl Drop + Send + 'static) {
    struct Owner {
        manager: Arc<InboundManager>,
        tag: String,
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            self.manager.remove_config(&self.tag);
        }
    }
    let tag = config.tag.clone();
    let runtime = crate::runtime::RuntimeState::new(vec![config], vec![]);
    let manager = runtime.inbound_manager();
    let listener = manager
        .state
        .read()
        .expect("inbound manager lock poisoned")
        .configs[0]
        .listener_runtime(runtime.data_plane());
    (listener, Owner { manager, tag })
}

#[allow(dead_code)] // Lifecycle/mutation edges are selected by startup and API paths.
impl InboundManager {
    pub(crate) fn new(configs: Vec<ServerConfig>) -> Self {
        let next_generation = u64::try_from(configs.len()).unwrap_or(u64::MAX);
        let configs = configs
            .into_iter()
            .enumerate()
            .map(|(index, config)| {
                InboundInstance::new(
                    u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1),
                    config,
                )
            })
            .collect();
        Self {
            #[cfg(feature = "api")]
            panel: std::sync::OnceLock::new(),
            state: RwLock::new(InboundState {
                configs,
                pending: HashMap::new(),
                next_generation,
            }),
            operation_locks: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    fn operation_lock(&self, tag: &str) -> &Mutex<()> {
        let mut hasher = DefaultHasher::new();
        tag.hash(&mut hasher);
        &self.operation_locks[(hasher.finish() as usize) % OPERATION_LOCK_SHARDS]
    }

    #[cfg(feature = "api")]
    pub(crate) fn tags(&self) -> Vec<String> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .map(|entry| entry.config.tag.clone())
            .collect()
    }

    pub(crate) fn configs(&self) -> Vec<ServerConfig> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .map(InboundInstance::config_view)
            .collect()
    }

    pub(crate) fn config_by_tag(&self, tag: &str) -> Option<ServerConfig> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .map(InboundInstance::config_view)
    }

    #[cfg(any(test, feature = "api"))]
    pub(crate) fn generation(&self, tag: &str) -> Option<u64> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .map(|entry| entry.generation)
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless_users_snapshot(
        &self,
        tag: &str,
    ) -> Option<Arc<CompiledVlessUsers>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(InboundInstance::vless_users)
            .map(identity::VlessUserStore::compiled_snapshot)
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess_user_store(&self, tag: &str) -> Option<Arc<VmessUserStore>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(|entry| entry.vmess_users.as_ref())
            .cloned()
    }

    #[cfg(feature = "trojan")]
    pub(crate) fn trojan_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<TrojanUserStore>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(|entry| entry.trojan_users.as_ref())
            .cloned()
    }

    #[cfg(feature = "hysteria")]
    pub(crate) fn hysteria_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<HysteriaUserStore>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(|entry| entry.hysteria_users.as_ref())
            .cloned()
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<ShadowsocksUserStore>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(|entry| entry.shadowsocks_users.as_ref())
            .cloned()
    }

    #[cfg(feature = "wireguard")]
    pub(crate) fn wireguard_peer_store(
        &self,
        tag: &str,
    ) -> Option<Arc<WireGuardPeerStore>> {
        self.state
            .read()
            .expect("inbound manager lock poisoned")
            .configs
            .iter()
            .find(|entry| entry.config.tag == tag)
            .and_then(|entry| entry.wireguard_peers.as_ref())
            .cloned()
    }

    pub(crate) fn with_config_mut<R, F>(&self, tag: &str, mutator: F) -> Option<R>
    where
        F: FnOnce(&mut ServerConfig) -> R,
    {
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        let config = state
            .configs
            .iter_mut()
            .find(|entry| entry.config.tag == tag)?;
        Some(mutator(&mut config.config))
    }

    pub(crate) fn remove_config(&self, tag: &str) -> Option<ServerConfig> {
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        let index = state
            .configs
            .iter()
            .position(|entry| entry.config.tag == tag)?;
        let removed = state.configs.remove(index);
        #[cfg(feature = "api")]
        self.retire_scope(tag);
        drop(state);
        if let Some(handles) = removed.tasks {
            abort_tasks(&handles);
        }
        Some(removed.config)
    }

    pub(crate) fn add_config(&self, config: ServerConfig) -> Result<(), String> {
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        if (!config.tag.is_empty()
            && state
                .configs
                .iter()
                .any(|current| current.config.tag == config.tag))
            || state.pending.contains_key(&config.tag)
        {
            return Err(format!("inbound {} already exists", config.tag));
        }
        let generation =
            allocate_generation(&mut state).map_err(ToString::to_string)?;
        state.configs.push(InboundInstance::new(generation, config));
        Ok(())
    }

    pub(crate) async fn add_started(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        config: ServerConfig,
    ) -> Result<(), AddInboundError> {
        let tag = config.tag.clone();
        #[cfg(feature = "api")]
        if self
            .panel
            .get()
            .is_some_and(|p| p.scopes.contains_key(&tag))
        {
            return Err(AddInboundError::State(
                "managed tag requires full synchronization",
            ));
        }
        let _operation_guard = self.operation_lock(&tag).lock().await;
        let generation = {
            let mut state =
                self.state.write().expect("inbound manager lock poisoned");
            if (!tag.is_empty()
                && state.configs.iter().any(|entry| entry.config.tag == tag))
                || state.pending.contains_key(&tag)
            {
                return Err(AddInboundError::AlreadyExists(format!(
                    "inbound {tag} already exists"
                )));
            }
            let generation =
                allocate_generation(&mut state).map_err(AddInboundError::State)?;
            state.pending.insert(
                tag.clone(),
                PendingInboundLifecycle {
                    generation,
                    lifecycle: InboundLifecycleState::Starting,
                },
            );
            generation
        };
        let mut add_guard =
            PendingAddGuard::new(Arc::clone(self), tag.clone(), generation);

        let instance = InboundInstance::new(generation, config);
        let pending = PendingTasks::new(
            start_bound_servers(
                instance.config.clone(),
                instance.listener_runtime(runtime),
            )
            .await
            .map_err(AddInboundError::Start)?
            .into_handles(),
        );
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        if !tag.is_empty()
            && state.configs.iter().any(|entry| entry.config.tag == tag)
        {
            return Err(AddInboundError::AlreadyExists(format!(
                "inbound {tag} already exists"
            )));
        }
        if state.pending.get(&tag).copied()
            != Some(PendingInboundLifecycle {
                generation,
                lifecycle: InboundLifecycleState::Starting,
            })
        {
            return Err(AddInboundError::State(
                "inbound starting reservation changed before publish",
            ));
        }
        state.pending.remove(&tag);
        state
            .configs
            .push(instance.running_with_tasks(pending.commit()));
        add_guard.disarm();
        Ok(())
    }

    pub(crate) async fn start_configured_inbounds(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        skip_tag: Option<&str>,
    ) -> io::Result<usize> {
        let manager = Arc::clone(self);
        let identities = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let mut tagged = HashSet::new();
            for entry in &state.configs {
                let tag = entry.config.tag.as_str();
                if !tag.is_empty() && !tagged.insert(tag) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("inbound {tag} already exists"),
                    ));
                }
            }
            state
                .configs
                .iter()
                .map(|entry| (entry.config.tag.clone(), entry.generation))
                .collect::<Vec<_>>()
        };
        let mut rollback = ConfiguredStartGuard::new(Arc::clone(&manager));
        let mut started = 0usize;

        for (tag, expected_generation) in identities {
            if skip_tag == Some(tag.as_str()) {
                continue;
            }
            let _operation_guard = self.operation_lock(&tag).lock().await;
            let prepared = {
                let mut state =
                    self.state.write().expect("inbound manager lock poisoned");
                match state.configs.iter().position(|entry| {
                    entry.config.tag == tag
                        && entry.generation == expected_generation
                }) {
                    None => Err(io::Error::other(format!(
                        "configured inbound {tag} disappeared during startup"
                    ))),
                    Some(index)
                        if state.configs[index].tasks.is_some()
                            || state.configs[index].lifecycle
                                != InboundLifecycleState::Prepared =>
                    {
                        Err(io::Error::other(format!(
                            "configured inbound {tag} is not prepared for startup"
                        )))
                    }
                    Some(index) => {
                        state.configs[index]
                            .lifecycle
                            .transition_to(InboundLifecycleState::Starting)
                            .map_err(io::Error::other)?;
                        Ok((
                            state.configs[index].generation,
                            state.configs[index].config_view(),
                            state.configs[index].listener_runtime(runtime.clone()),
                        ))
                    }
                }
            };
            let (generation, config, listener_runtime) = match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    rollback.rollback().await;
                    return Err(error);
                }
            };

            let mut starting = ConfiguredStartingGuard::new(
                Arc::clone(&manager),
                tag.clone(),
                generation,
            );
            #[cfg(feature = "api")]
            let listener_runtime =
                listener_runtime.with_session_scope(self.scope(&tag).cloned());
            let handles = match start_bound_servers(config, listener_runtime).await {
                Ok(bound) => bound.into_handles(),
                Err(error) => {
                    drop(starting);
                    rollback.rollback().await;
                    return Err(error);
                }
            };
            let pending = PendingTasks::new(handles);
            let published = self.register_tasks_for_generation(
                &tag,
                generation,
                pending.commit(),
            );
            if !published {
                drop(starting);
                rollback.rollback().await;
                return Err(io::Error::other(format!(
                    "configured inbound {tag} changed during startup"
                )));
            }
            starting.disarm();
            rollback.record(tag, generation);
            started += 1;
        }

        rollback.disarm();
        Ok(started)
    }

    pub(crate) async fn remove_started(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), RemoveInboundError> {
        if tag.is_empty() {
            return Err(RemoveInboundError::NotFound);
        }
        let _operation_guard = self.operation_lock(tag).lock().await;
        let (generation, task_set, removed) = {
            let mut state =
                self.state.write().expect("inbound manager lock poisoned");
            let Some(index) = state
                .configs
                .iter()
                .position(|entry| entry.config.tag == tag)
            else {
                return Err(RemoveInboundError::NotFound);
            };
            let mut removed = state.configs.remove(index);
            #[cfg(feature = "api")]
            self.retire_scope(tag);
            let generation = removed.generation;
            let task_set = removed.tasks.take().map(|handles| InboundTaskSet {
                generation,
                handles,
            });
            state.pending.insert(
                tag.to_string(),
                PendingInboundLifecycle {
                    generation,
                    lifecycle: InboundLifecycleState::Stopping,
                },
            );
            (generation, task_set, removed)
        };
        drop(removed);
        let mut cleanup = RemoveCleanupGuard::new(
            Arc::clone(self),
            tag.to_string(),
            generation,
            task_set,
        );
        cleanup.finish().await;
        Ok(())
    }

    #[cfg(not(feature = "vless"))]
    pub(crate) async fn alter_started<E, F>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update: F,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        self.alter_started_locked(runtime, tag, update).await
    }

    #[cfg(feature = "vless")]
    pub(crate) async fn alter_users<E, F, U>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update_config: F,
        update_vless_users: U,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&mut Vec<VlessUser>, bool) -> Result<bool, E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let (vless_store, supports_vision) = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            // Take the capability and store from the same generation under the
            // operation guard. A separate lookup can race with replacement.
            (
                entry.vless_users().cloned(),
                crate::config::server_config::vless_inbound::supports_vision(
                    &entry.config,
                ),
            )
        };

        if let Some(store) = vless_store {
            let update_in_place = store
                .update(|users| update_vless_users(users, supports_vision))
                .map_err(AlterInboundError::Update)?;
            if update_in_place {
                return Ok(());
            }
        }

        #[cfg(feature = "ws")]
        {
            let multiple = {
                let state =
                    self.state.read().expect("inbound manager lock poisoned");
                state
                    .configs
                    .iter()
                    .find(|entry| entry.config.tag == tag)
                    .and_then(|entry| {
                        let listener = entry.multi_vless()?;
                        let tree = listener.targets()?;
                        tree.only_vless().then(|| {
                            (
                                entry.generation,
                                Arc::clone(listener),
                                tree,
                                entry.config_view(),
                            )
                        })
                    })
            };
            if let Some((generation, listener, previous, config)) = multiple {
                // HandlerService applies a user operation to all WS targets.
                // Validate the complete candidate before changing any path.
                let updated =
                    update_config(&config).map_err(AlterInboundError::Update)?;
                let next = VlessTarget::compile(&updated.protocol, Some(&previous));
                {
                    let mut state =
                        self.state.write().expect("inbound manager lock poisoned");
                    let Some(entry) = state.configs.iter_mut().find(|entry| {
                        entry.generation == generation && entry.config.tag == tag
                    }) else {
                        return Err(AlterInboundError::State(
                            "inbound generation changed during user update",
                        ));
                    };
                    let Some(targets) = listener.targets.as_ref() else {
                        return Err(AlterInboundError::State(
                            "missing VLESS target snapshot",
                        ));
                    };
                    *targets.write().expect("VLESS target lock poisoned") =
                        Arc::clone(&next);
                    entry.config = updated;
                }
                previous.revoke_replaced_by(Some(&next));
                return Ok(());
            }
        }
        self.alter_started_locked(runtime, tag, update_config).await
    }

    #[cfg(feature = "vmess")]
    pub(crate) async fn alter_vmess_users<E, F, U>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update_config: F,
        update_vmess_users: U,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&mut Vec<VmessUser>) -> Result<(), E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let vmess_store = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            entry.vmess_users.clone()
        };

        if let Some(store) = vmess_store {
            store
                .update(update_vmess_users)
                .map_err(AlterInboundError::Update)?;
            return Ok(());
        }

        self.alter_started_locked(runtime, tag, update_config).await
    }

    #[cfg(feature = "trojan")]
    pub(crate) async fn alter_trojan_users<E, F, U>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update_config: F,
        update_trojan_users: U,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&TrojanUserStore) -> Result<(), E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let trojan_store = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            entry.trojan_users.clone()
        };

        if let Some(store) = trojan_store {
            update_trojan_users(store.as_ref())
                .map_err(AlterInboundError::Update)?;
            return Ok(());
        }

        self.alter_started_locked(runtime, tag, update_config).await
    }

    #[cfg(feature = "hysteria")]
    pub(crate) async fn alter_hysteria_users<E, F, U>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update_config: F,
        update_hysteria_users: U,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&HysteriaUserStore) -> Result<(), E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let hysteria_store = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            entry.hysteria_users.clone()
        };

        if let Some(store) = hysteria_store {
            update_hysteria_users(store.as_ref())
                .map_err(AlterInboundError::Update)?;
            return Ok(());
        }

        self.alter_started_locked(runtime, tag, update_config).await
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) async fn alter_shadowsocks_users<E, F, U>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update_config: F,
        update_shadowsocks_users: U,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&ShadowsocksUserStore) -> Result<(), E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let shadowsocks_store = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            entry.shadowsocks_users.clone()
        };

        if let Some(store) = shadowsocks_store {
            update_shadowsocks_users(store.as_ref())
                .map_err(AlterInboundError::Update)?;
            return Ok(());
        }

        self.alter_started_locked(runtime, tag, update_config).await
    }

    #[cfg(feature = "wireguard")]
    pub(crate) async fn alter_wireguard_peers<E, F>(
        &self,
        tag: &str,
        update_peers: F,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&WireGuardPeerStore) -> Result<(), E> + Send,
    {
        let _operation_guard = self.operation_lock(tag).lock().await;
        let store = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            if entry.lifecycle != InboundLifecycleState::Running
                || entry
                    .tasks
                    .as_ref()
                    .is_none_or(|tasks| tasks.iter().any(JoinHandle::is_finished))
            {
                return Err(AlterInboundError::NotRunning);
            }
            entry.wireguard_peers.clone()
        }
        .ok_or(AlterInboundError::NotFound)?;

        update_peers(store.as_ref()).map_err(AlterInboundError::Update)
    }

    async fn alter_started_locked<E, F>(
        self: &Arc<Self>,
        runtime: DataPlaneRuntime,
        tag: &str,
        update: F,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
    {
        let (generation, original) = {
            let state = self.state.read().expect("inbound manager lock poisoned");
            let Some(entry) =
                state.configs.iter().find(|entry| entry.config.tag == tag)
            else {
                return Err(AlterInboundError::NotFound);
            };
            (entry.generation, entry.config_view())
        };
        let updated = update(&original).map_err(AlterInboundError::Update)?;

        let task_set = {
            let mut state =
                self.state.write().expect("inbound manager lock poisoned");
            let Some(entry) = state.configs.iter_mut().find(|entry| {
                entry.config.tag == tag && entry.generation == generation
            }) else {
                return Err(AlterInboundError::State(
                    "inbound generation changed during alter",
                ));
            };
            entry.tasks.take().map(|handles| {
                entry
                    .lifecycle
                    .transition_to(InboundLifecycleState::Stopping)
                    .expect("running inbound with tasks must be stoppable");
                InboundTaskSet {
                    generation,
                    handles,
                }
            })
        };

        let Some(task_set) = task_set else {
            self.replace_config_generation(tag, generation, updated)
                .map_err(AlterInboundError::State)?;
            return Ok(());
        };

        let mut recovery = AlterRecoveryGuard::new(
            Arc::clone(self),
            runtime.clone(),
            tag.to_string(),
            generation,
            original.clone(),
        );
        stop_task_set(task_set).await;
        if !self.set_lifecycle_for_generation(
            tag,
            generation,
            InboundLifecycleState::Starting,
        ) {
            return Err(AlterInboundError::State(
                "inbound generation changed before restart",
            ));
        }

        let candidate = InboundInstance::new(generation, updated);
        match start_bound_servers(
            candidate.config.clone(),
            candidate.listener_runtime(runtime.clone()),
        )
        .await
        {
            Ok(bound) => {
                let handles = bound.into_handles();
                let pending = PendingTasks::new(handles);
                self.replace_running_generation(
                    tag,
                    generation,
                    candidate,
                    pending.commit(),
                )
                .map_err(AlterInboundError::State)?;
                recovery.disarm();
                Ok(())
            }
            Err(start_error) => {
                self.set_lifecycle_for_generation(
                    tag,
                    generation,
                    InboundLifecycleState::Recovering,
                );
                tokio::task::yield_now().await;
                let rollback = InboundInstance::new(generation, original);
                match start_bound_servers(
                    rollback.config.clone(),
                    rollback.listener_runtime(runtime),
                )
                .await
                {
                    Ok(bound) => {
                        let handles = bound.into_handles();
                        let pending = PendingTasks::new(handles);
                        self.replace_running_generation(
                            tag,
                            generation,
                            rollback,
                            pending.commit(),
                        )
                        .map_err(AlterInboundError::State)?;
                        recovery.disarm();
                        Err(AlterInboundError::Restart {
                            start_error,
                            rollback_error: None,
                        })
                    }
                    Err(rollback_error) => {
                        self.set_lifecycle_for_generation(
                            tag,
                            generation,
                            InboundLifecycleState::Prepared,
                        );
                        recovery.disarm();
                        Err(AlterInboundError::Restart {
                            start_error,
                            rollback_error: Some(rollback_error),
                        })
                    }
                }
            }
        }
    }

    fn replace_config_generation(
        &self,
        tag: &str,
        expected_generation: u64,
        config: ServerConfig,
    ) -> Result<(), &'static str> {
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        let Some(index) = state.configs.iter().position(|entry| {
            entry.config.tag == tag && entry.generation == expected_generation
        }) else {
            return Err("inbound generation changed during update");
        };
        let generation = allocate_generation(&mut state)?;
        let old = std::mem::replace(
            &mut state.configs[index],
            InboundInstance::new(generation, config),
        );
        drop(state);
        drop(old);
        Ok(())
    }

    fn replace_running_generation(
        &self,
        tag: &str,
        expected_generation: u64,
        mut instance: InboundInstance,
        handles: Vec<JoinHandle<()>>,
    ) -> Result<(), &'static str> {
        let mut state = self.state.write().expect("inbound manager lock poisoned");
        let Some(index) = state.configs.iter().position(|entry| {
            entry.config.tag == tag && entry.generation == expected_generation
        }) else {
            abort_tasks(&handles);
            return Err("inbound generation changed during restart");
        };
        let generation = match allocate_generation(&mut state) {
            Ok(generation) => generation,
            Err(error) => {
                abort_tasks(&handles);
                return Err(error);
            }
        };
        instance.generation = generation;
        let old = std::mem::replace(
            &mut state.configs[index],
            instance.running_with_tasks(handles),
        );
        drop(state);
        drop(old);
        Ok(())
    }
}

fn allocate_generation(state: &mut InboundState) -> Result<u64, &'static str> {
    state.next_generation = state
        .next_generation
        .checked_add(1)
        .ok_or("inbound generation counter exhausted")?;
    Ok(state.next_generation)
}

#[cfg(test)]
mod tests;
