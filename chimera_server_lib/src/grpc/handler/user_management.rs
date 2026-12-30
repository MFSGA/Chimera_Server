use super::*;
#[cfg(feature = "vless")]
use crate::config::server_config::vless_inbound;
#[cfg(feature = "wireguard")]
use crate::{
    config::server_config::{
        WireGuardAllowedIp, WireGuardPeerConfig, decode_wireguard_key,
    },
    wireguard::{WireGuardPeerStore, WireGuardPeerStoreError},
};

mod query;

impl HandlerServiceImpl {
    pub(super) fn parse_alter_inbound_operation(
        &self,
        operation: Option<proto::xray::common::serial::TypedMessage>,
    ) -> Result<AlterInboundOperation, Status> {
        let Some(operation) = operation else {
            // Keep compatibility with existing clients that send an empty operation.
            return Ok(AlterInboundOperation::Noop);
        };

        let op_type = operation.r#type.trim_start_matches('.');
        match op_type {
            TYPE_ADD_USER_OPERATION | TYPE_ADD_USER_OPERATION_V2RAY => {
                let decoded =
                    proto::xray::app::proxyman::command::AddUserOperation::decode(
                        operation.value.as_slice(),
                    )
                    .map_err(|err| {
                        Status::invalid_argument(format!(
                            "invalid AddUserOperation payload: {err}"
                        ))
                    })?;
                Ok(AlterInboundOperation::AddUser(decoded))
            }
            TYPE_REMOVE_USER_OPERATION | TYPE_REMOVE_USER_OPERATION_V2RAY => {
                let decoded = proto::xray::app::proxyman::command::RemoveUserOperation::decode(
                    operation.value.as_slice(),
                )
                .map_err(|err| {
                    Status::invalid_argument(format!("invalid RemoveUserOperation payload: {err}"))
                })?;
                Ok(AlterInboundOperation::RemoveUser(decoded))
            }
            other => Err(Status::invalid_argument(format!(
                "unsupported inbound operation type: {other}"
            ))),
        }
    }

    #[cfg(feature = "wireguard")]
    pub(super) fn parse_wireguard_peer_user(
        &self,
        user: &proto::xray::common::protocol::User,
    ) -> Result<WireGuardPeerConfig, Status> {
        let account = user.account.as_ref().ok_or_else(|| {
            Status::invalid_argument(
                "AddUserOperation.user.account is required for WireGuard",
            )
        })?;
        if Self::parse_typed_message_type(account)
            != TYPE_PROXY_WIREGUARD_PEER_CONFIG
        {
            return Err(Status::invalid_argument(
                "unsupported WireGuard account type",
            ));
        }
        let payload = WireGuardPeerAccountPayload::decode(account.value.as_slice())
            .map_err(|_| {
                Status::invalid_argument("invalid WireGuard peer account payload")
            })?;
        let public_key = decode_wireguard_key(&payload.public_key, "peer.publicKey")
            .map_err(|_| {
                Status::invalid_argument("invalid WireGuard peer public key")
            })?;
        let pre_shared_key = if payload.pre_shared_key.is_empty() {
            None
        } else {
            Some(
                decode_wireguard_key(&payload.pre_shared_key, "peer.preSharedKey")
                    .map_err(|_| {
                    Status::invalid_argument("invalid WireGuard peer pre-shared key")
                })?,
            )
        };
        let keep_alive = if payload.keep_alive.is_empty() {
            0
        } else {
            payload.keep_alive.parse::<u16>().map_err(|_| {
                Status::invalid_argument("invalid WireGuard peer keep_alive")
            })?
        };
        let allowed_ips = payload
            .allowed_ips
            .iter()
            .map(|allowed_ip| Self::parse_wireguard_account_allowed_ip(allowed_ip))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(WireGuardPeerConfig {
            public_key,
            pre_shared_key,
            // Xray's server-side AsAccount conversion does not retain endpoint.
            endpoint: None,
            keep_alive,
            allowed_ips,
            level: user.level,
            email: user.email.clone(),
        })
    }

    #[cfg(feature = "wireguard")]
    fn parse_wireguard_account_allowed_ip(
        value: &str,
    ) -> Result<WireGuardAllowedIp, Status> {
        let (address, prefix_len) = value.split_once('/').ok_or_else(|| {
            Status::invalid_argument("invalid WireGuard peer allowed_ips")
        })?;
        let address = address.parse::<std::net::IpAddr>().map_err(|_| {
            Status::invalid_argument("invalid WireGuard peer allowed_ips")
        })?;
        let prefix_len = prefix_len.parse::<u8>().map_err(|_| {
            Status::invalid_argument("invalid WireGuard peer allowed_ips")
        })?;
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        if prefix_len > max_prefix {
            return Err(Status::invalid_argument(
                "invalid WireGuard peer allowed_ips",
            ));
        }
        // Xray's MemoryAccount retains netip.Prefix host bits in ToProto.
        // Matching masks them when evaluating packet source/destination.
        Ok(WireGuardAllowedIp {
            address,
            prefix_len,
        })
    }

    #[cfg(feature = "wireguard")]
    fn map_wireguard_peer_store_error(error: WireGuardPeerStoreError) -> Status {
        match error {
            WireGuardPeerStoreError::NotRunning => {
                Status::unknown("WireGuard inbound is not running")
            }
            WireGuardPeerStoreError::InvalidPeer(message) => {
                Status::invalid_argument(format!(
                    "invalid WireGuard peer: {message}"
                ))
            }
        }
    }

    #[cfg(feature = "wireguard")]
    pub(super) fn apply_wireguard_runtime_operation(
        &self,
        store: &WireGuardPeerStore,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                let peer = self.parse_wireguard_peer_user(user)?;
                store
                    .add_peer(peer)
                    .map_err(Self::map_wireguard_peer_store_error)?;
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
                Ok(())
            }
            AlterInboundOperation::RemoveUser(operation) => store
                .remove_user(&operation.email)
                .map_err(Self::map_wireguard_peer_store_error),
        }
    }

    #[cfg(feature = "vless")]
    pub(super) fn add_vless_user(
        &self,
        users: &mut Vec<VlessUser>,
        user: &proto::xray::common::protocol::User,
    ) -> Result<(), Status> {
        let has_email = !user.email.trim().is_empty();
        let user = self.parse_vless_user(user)?;
        if has_email
            && users.iter().any(|existing| {
                existing.user_label.eq_ignore_ascii_case(&user.user_label)
            })
        {
            return Err(Status::already_exists(format!(
                "VLESS user {} already exists",
                user.user_label
            )));
        }
        let key = vless_inbound::lookup_key(&user.user_id)
            .map_err(Status::invalid_argument)?;
        if users
            .iter()
            .any(|existing| vless_inbound::lookup_key(&existing.user_id) == Ok(key))
        {
            return Err(Status::already_exists(vless_inbound::DUPLICATE_KEY));
        }
        users.push(user);
        Ok(())
    }

    #[cfg(feature = "vless")]
    pub(super) fn remove_vless_user(
        &self,
        users: &mut Vec<VlessUser>,
        email: &str,
    ) -> Result<(), Status> {
        let Some(index) = users
            .iter()
            .position(|user| user.user_label.eq_ignore_ascii_case(email))
        else {
            return Err(Status::not_found(format!("VLESS user {email} not found")));
        };
        users.remove(index);
        Ok(())
    }

    #[cfg(feature = "vless")]
    pub(super) fn apply_vless_runtime_operation(
        &self,
        users: &mut Vec<VlessUser>,
        operation: AlterInboundOperation,
        supports_vision: bool,
    ) -> Result<bool, Status> {
        match operation {
            AlterInboundOperation::Noop => return Ok(true),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                // The store owns this detached candidate. Reject it before
                // registering statistics or publishing a new compiled snapshot.
                self.add_vless_user(users, user)?;
                if !supports_vision
                    && users
                        .last()
                        .is_some_and(|user| user.flow == "xtls-rprx-vision")
                {
                    return Err(Status::invalid_argument(
                        vless_inbound::VISION_TRANSPORT_ERROR,
                    ));
                }
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
            }
            AlterInboundOperation::RemoveUser(operation) => {
                let email = operation.email.trim();
                if email.is_empty() {
                    return Err(Status::invalid_argument(
                        "RemoveUserOperation.email is required",
                    ));
                }
                self.remove_vless_user(users, email)?;
            }
        }
        Ok(true)
    }

    #[cfg(feature = "vmess")]
    pub(super) fn add_vmess_user(
        &self,
        users: &mut Vec<VmessUser>,
        user: &proto::xray::common::protocol::User,
    ) -> Result<(), Status> {
        let parsed = self.parse_vmess_user(user)?;
        let email = user.email.trim();
        if !email.is_empty()
            && users
                .iter()
                .any(|existing| existing.user_label.eq_ignore_ascii_case(email))
        {
            return Err(Status::already_exists(format!(
                "VMess user {email} already exists"
            )));
        }
        users.push(parsed);
        Ok(())
    }

    #[cfg(feature = "vmess")]
    pub(super) fn remove_vmess_user(
        &self,
        users: &mut Vec<VmessUser>,
        email: &str,
    ) -> Result<(), Status> {
        let Some(index) = users
            .iter()
            .position(|user| user.user_label.eq_ignore_ascii_case(email))
        else {
            return Err(Status::not_found(format!("VMess user {email} not found")));
        };
        users.swap_remove(index);
        Ok(())
    }

    #[cfg(feature = "vmess")]
    pub(super) fn apply_vmess_runtime_operation(
        &self,
        users: &mut Vec<VmessUser>,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                self.add_vmess_user(users, user)?;
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
                Ok(())
            }
            AlterInboundOperation::RemoveUser(operation) => {
                let email = operation.email.trim();
                if email.is_empty() {
                    return Err(Status::invalid_argument(
                        "RemoveUserOperation.email is required",
                    ));
                }
                self.remove_vmess_user(users, email)
            }
        }
    }

    #[cfg(feature = "shadowsocks")]
    pub(super) fn map_shadowsocks_store_error(
        error: ShadowsocksUserStoreError,
    ) -> Status {
        match error {
            ShadowsocksUserStoreError::EmptyEmail => {
                Status::invalid_argument("RemoveUserOperation.email is required")
            }
            ShadowsocksUserStoreError::DuplicateEmail(email) => {
                Status::already_exists(format!(
                    "Shadowsocks user {email} already exists"
                ))
            }
            ShadowsocksUserStoreError::NotFound(email) => {
                Status::not_found(format!("Shadowsocks user {email} not found"))
            }
            ShadowsocksUserStoreError::InvalidUser(error) => {
                Status::invalid_argument(format!(
                    "invalid shadowsocks user: {error}"
                ))
            }
        }
    }

    #[cfg(feature = "shadowsocks")]
    pub(super) fn apply_shadowsocks_runtime_operation(
        &self,
        store: &ShadowsocksUserStore,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                let parsed = self.parse_shadowsocks_user_with_identity_method(
                    store.identity_method(),
                    user,
                )?;
                store
                    .add_user(parsed)
                    .map_err(Self::map_shadowsocks_store_error)?;
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
                Ok(())
            }
            AlterInboundOperation::RemoveUser(operation) => {
                let email = operation.email.trim();
                if email.is_empty() {
                    return Err(Status::invalid_argument(
                        "RemoveUserOperation.email is required",
                    ));
                }
                store
                    .remove_user_by_email(email)
                    .map_err(Self::map_shadowsocks_store_error)
            }
        }
    }

    #[cfg(feature = "trojan")]
    pub(super) fn parse_trojan_password(
        &self,
        user: &proto::xray::common::protocol::User,
    ) -> Result<String, Status> {
        let account = user.account.as_ref().ok_or_else(|| {
            Status::invalid_argument(
                "AddUserOperation.user.account is required for trojan",
            )
        })?;
        let account_type = Self::parse_typed_message_type(account);
        if account_type != TYPE_PROXY_TROJAN_ACCOUNT
            && account_type != TYPE_PROXY_TROJAN_ACCOUNT_V2RAY
        {
            return Err(Status::invalid_argument(format!(
                "unsupported trojan account type: {account_type}"
            )));
        }

        let payload = TrojanAccountPayload::decode(account.value.as_slice())
            .map_err(|err| {
                Status::invalid_argument(format!(
                    "invalid trojan account payload: {err}"
                ))
            })?;
        Ok(payload.password)
    }

    #[cfg(feature = "trojan")]
    pub(super) fn map_trojan_user_store_error(
        error: TrojanUserStoreError,
    ) -> Status {
        match error {
            TrojanUserStoreError::EmptyEmail => {
                Status::invalid_argument("RemoveUserOperation.email is required")
            }
            TrojanUserStoreError::DuplicateEmail(email) => {
                Status::already_exists(format!("Trojan user {email} already exists"))
            }
            TrojanUserStoreError::NotFound(email) => {
                Status::not_found(format!("Trojan user {email} not found"))
            }
        }
    }

    #[cfg(feature = "trojan")]
    pub(super) fn apply_trojan_runtime_operation(
        &self,
        store: &TrojanUserStore,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                let parsed = self.parse_trojan_user(user)?;
                store
                    .add_user(parsed)
                    .map_err(Self::map_trojan_user_store_error)?;
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
                Ok(())
            }
            AlterInboundOperation::RemoveUser(operation) => store
                .remove_user_by_email(&operation.email)
                .map_err(Self::map_trojan_user_store_error),
        }
    }

    #[cfg(feature = "hysteria")]
    pub(super) fn apply_hysteria_runtime_operation(
        &self,
        store: &HysteriaUserStore,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(operation) => {
                let user = operation.user.as_ref().ok_or_else(|| {
                    Status::invalid_argument("AddUserOperation.user is required")
                })?;
                store.add_user(self.parse_hysteria_client(user)?);
                let stats = self.runtime.policy_user_stats(user.level);
                if stats.uplink || stats.downlink {
                    register_identity(user.email.clone());
                }
                Ok(())
            }
            AlterInboundOperation::RemoveUser(operation) => {
                store.remove_user_by_email(&operation.email);
                Ok(())
            }
        }
    }

    pub(super) fn apply_add_user_to_protocol(
        &self,
        protocol: &mut ServerProxyConfig,
        user: &proto::xray::common::protocol::User,
    ) -> Result<bool, Status> {
        match protocol {
            #[cfg(feature = "vless")]
            ServerProxyConfig::Vless { users, .. } => {
                self.add_vless_user(users, user)?;
                Ok(true)
            }
            #[cfg(feature = "vmess")]
            ServerProxyConfig::Vmess { users } => {
                self.add_vmess_user(users, user)?;
                Ok(true)
            }
            #[cfg(feature = "trojan")]
            ServerProxyConfig::Trojan { users, .. } => {
                let parsed = self.parse_trojan_user(user)?;
                if let Some(email) = parsed.email.as_deref()
                    && users.iter().any(|existing| {
                        existing.email.as_deref().is_some_and(|current| {
                            current.eq_ignore_ascii_case(email)
                        })
                    })
                {
                    return Err(Status::already_exists(format!(
                        "Trojan user {email} already exists"
                    )));
                }
                users.push(parsed);
                Ok(true)
            }
            #[cfg(feature = "hysteria")]
            ServerProxyConfig::Hysteria2 { config } => {
                let client = self.parse_hysteria_client(user)?;
                // Xray's Hysteria validator is keyed by raw auth, not email.
                // Re-adding the same auth replaces that entry, while multiple
                // auth values with the same email are allowed to coexist. Move
                // replacements to the end so UUID masked-ID lookup remains
                // last-write-wins like Xray's secondary ID map.
                config.clients.retain(|existing| {
                    existing.xray_transport_auth_fallback
                        || existing.password != client.password
                });
                config.clients.push(client);
                Ok(true)
            }
            #[cfg(feature = "shadowsocks")]
            ServerProxyConfig::Shadowsocks { users, identity } => {
                let current = ServerProxyConfig::Shadowsocks {
                    users: users.clone(),
                    identity: identity.clone(),
                };
                let parsed = self.parse_shadowsocks_user(&current, user)?;
                if identity.is_some()
                    && !parsed.email.is_empty()
                    && users.iter().any(|existing| existing.email == parsed.email)
                {
                    return Err(Status::already_exists(format!(
                        "Shadowsocks user {} already exists",
                        parsed.email
                    )));
                }
                users.push(parsed);
                Ok(true)
            }
            #[cfg(feature = "wireguard")]
            ServerProxyConfig::WireGuard { config } => {
                let peer = self.parse_wireguard_peer_user(user)?;
                if let Some(existing) = config
                    .peers
                    .iter_mut()
                    .find(|existing| existing.public_key == peer.public_key)
                {
                    *existing = peer;
                } else {
                    config.peers.push(peer);
                }
                Ok(true)
            }
            #[cfg(feature = "ws")]
            ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
                crate::util::option::OneOrSome::One(target) => {
                    self.apply_add_user_to_protocol(&mut target.protocol, user)
                }
                crate::util::option::OneOrSome::Some(target_list) => {
                    let mut handled = false;
                    for target in target_list.iter_mut() {
                        handled |= self.apply_add_user_to_protocol(
                            &mut target.protocol,
                            user,
                        )?;
                    }
                    Ok(handled)
                }
            },
            #[cfg(feature = "tls")]
            ServerProxyConfig::Tls(tls) => {
                self.apply_add_user_to_protocol(tls.inner.as_mut(), user)
            }
            #[cfg(feature = "reality")]
            ServerProxyConfig::Reality(reality) => {
                self.apply_add_user_to_protocol(reality.inner.as_mut(), user)
            }
            ServerProxyConfig::Xhttp { inner, .. } => {
                self.apply_add_user_to_protocol(inner.as_mut(), user)
            }
            #[cfg(feature = "httpupgrade")]
            ServerProxyConfig::HttpUpgrade(config) => {
                self.apply_add_user_to_protocol(config.inner.as_mut(), user)
            }
            #[cfg(feature = "grpc_transport")]
            ServerProxyConfig::Grpc(config) => {
                self.apply_add_user_to_protocol(config.inner.as_mut(), user)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn apply_add_user_operation(
        &self,
        inbound: &mut ServerConfig,
        operation: proto::xray::app::proxyman::command::AddUserOperation,
    ) -> Result<(), Status> {
        let user = operation.user.ok_or_else(|| {
            Status::invalid_argument("AddUserOperation.user is required")
        })?;
        if self.apply_add_user_to_protocol(&mut inbound.protocol, &user)? {
            #[cfg(feature = "vless")]
            vless_inbound::validate_transport(inbound)
                .map_err(Status::invalid_argument)?;
            let stats = self.runtime.policy_user_stats(user.level);
            if stats.uplink || stats.downlink {
                register_identity(user.email.clone());
            }
            return Ok(());
        }

        Err(Status::unknown(ERR_PROXY_NOT_USER_MANAGER))
    }

    pub(super) fn apply_remove_user_from_protocol(
        &self,
        protocol: &mut ServerProxyConfig,
        email: &str,
    ) -> Result<bool, Status> {
        match protocol {
            #[cfg(feature = "vless")]
            ServerProxyConfig::Vless { users, .. } => {
                self.remove_vless_user(users, email)?;
                Ok(true)
            }
            #[cfg(feature = "vmess")]
            ServerProxyConfig::Vmess { users } => {
                self.remove_vmess_user(users, email)?;
                Ok(true)
            }
            #[cfg(feature = "trojan")]
            ServerProxyConfig::Trojan { users, .. } => {
                let Some(index) = users.iter().position(|user| {
                    user.email
                        .as_deref()
                        .is_some_and(|current| current.eq_ignore_ascii_case(email))
                }) else {
                    return Err(Status::not_found(format!(
                        "Trojan user {email} not found"
                    )));
                };
                users.swap_remove(index);
                Ok(true)
            }
            #[cfg(feature = "hysteria")]
            ServerProxyConfig::Hysteria2 { config } => {
                if let Some(index) = config
                    .clients
                    .iter()
                    .position(|client| client.email.as_deref() == Some(email))
                {
                    // Xray DelByEmail resolves one matching user and deletes only
                    // that user's auth key; duplicate emails are not bulk-removed.
                    config.clients.remove(index);
                }
                // Xray's Hysteria DelByEmail is idempotent and returns nil even
                // when no matching email exists. `true` means this protocol did
                // handle the user-manager operation, not that a user was found.
                Ok(true)
            }
            #[cfg(feature = "shadowsocks")]
            ServerProxyConfig::Shadowsocks { users, .. } => {
                let Some(index) = users
                    .iter()
                    .position(|user| user.email.eq_ignore_ascii_case(email))
                else {
                    return Err(Status::not_found(format!(
                        "Shadowsocks user {email} not found"
                    )));
                };
                users.swap_remove(index);
                Ok(true)
            }
            #[cfg(feature = "wireguard")]
            ServerProxyConfig::WireGuard { config } => {
                if let Some(index) =
                    config.peers.iter().position(|peer| peer.email == email)
                {
                    config.peers.remove(index);
                }
                Ok(true)
            }
            #[cfg(feature = "ws")]
            ServerProxyConfig::Websocket { targets } => match targets.as_mut() {
                crate::util::option::OneOrSome::One(target) => {
                    self.apply_remove_user_from_protocol(&mut target.protocol, email)
                }
                crate::util::option::OneOrSome::Some(target_list) => {
                    let mut handled = false;
                    for target in target_list.iter_mut() {
                        handled |= self.apply_remove_user_from_protocol(
                            &mut target.protocol,
                            email,
                        )?;
                    }
                    Ok(handled)
                }
            },
            #[cfg(feature = "tls")]
            ServerProxyConfig::Tls(tls) => {
                self.apply_remove_user_from_protocol(tls.inner.as_mut(), email)
            }
            #[cfg(feature = "reality")]
            ServerProxyConfig::Reality(reality) => {
                self.apply_remove_user_from_protocol(reality.inner.as_mut(), email)
            }
            ServerProxyConfig::Xhttp { inner, .. } => {
                self.apply_remove_user_from_protocol(inner.as_mut(), email)
            }
            #[cfg(feature = "httpupgrade")]
            ServerProxyConfig::HttpUpgrade(config) => {
                self.apply_remove_user_from_protocol(config.inner.as_mut(), email)
            }
            #[cfg(feature = "grpc_transport")]
            ServerProxyConfig::Grpc(config) => {
                self.apply_remove_user_from_protocol(config.inner.as_mut(), email)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn detached_inbound(inbound: &ServerConfig) -> ServerConfig {
        inbound.clone()
    }

    pub(super) fn apply_remove_user_operation(
        &self,
        protocol: &mut ServerProxyConfig,
        operation: proto::xray::app::proxyman::command::RemoveUserOperation,
    ) -> Result<(), Status> {
        #[cfg(feature = "wireguard")]
        let wireguard = matches!(protocol, ServerProxyConfig::WireGuard { .. });
        #[cfg(not(feature = "wireguard"))]
        let wireguard = false;
        let email = if wireguard {
            operation.email.as_str()
        } else {
            operation.email.trim()
        };
        if email.is_empty() && !wireguard {
            return Err(Status::invalid_argument(
                "RemoveUserOperation.email is required",
            ));
        }

        if self.apply_remove_user_from_protocol(protocol, email)? {
            Ok(())
        } else {
            Err(Status::unknown(ERR_PROXY_NOT_USER_MANAGER))
        }
    }

    pub(super) fn apply_alter_inbound_operation(
        &self,
        inbound: &mut crate::config::server_config::ServerConfig,
        operation: AlterInboundOperation,
    ) -> Result<(), Status> {
        match operation {
            AlterInboundOperation::Noop => Ok(()),
            AlterInboundOperation::AddUser(op) => {
                self.apply_add_user_operation(inbound, op)
            }
            AlterInboundOperation::RemoveUser(op) => {
                self.apply_remove_user_operation(&mut inbound.protocol, op)
            }
        }
    }
}
