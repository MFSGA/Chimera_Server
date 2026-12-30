//! Shared validation before file or HandlerService inputs become runtime users.
//! All errors here are literals. A decryption string or account ID can be secret.
use serde::Deserialize;

use super::{
    ServerConfig, ServerProxyConfig, VlessDecryption, VlessReverseConfig, VlessUser,
};
use crate::config::Transport;

/// File inputs are the complete decryption expression. Xray's protobuf
/// passes its decoded parameters and only the key segments in decryption.
pub(crate) fn compile_decryption(
    decryption: Option<&str>,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding: &str,
    wire: bool,
) -> Result<VlessDecryption, &'static str> {
    let text = match decryption {
        None | Some("") => {
            return Err(
                "decryption must be explicitly set to none or an encryption scheme",
            );
        }
        Some(text) => text,
    };
    if wire && text != "none" && !text.starts_with("mlkem768x25519plus.") {
        #[cfg(feature = "vless-encryption")]
        return chimera_vless_wire::encryption::Config::from_wire(
            text,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
        )
        .map(VlessDecryption::Encrypted);
        #[cfg(not(feature = "vless-encryption"))]
        return Err("decryption requires the vless-encryption feature");
    }
    if xor_mode != 0 {
        return Err("decryption parameter xorMode is unsupported");
    }
    if seconds_from != 0 {
        return Err("decryption parameter secondsFrom is unsupported");
    }
    if seconds_to != 0 {
        return Err("decryption parameter secondsTo is unsupported");
    }
    if !padding.is_empty() {
        return Err("decryption parameter padding is unsupported");
    }
    if text == "none" {
        return Ok(VlessDecryption::None);
    }
    if !text.starts_with("mlkem768x25519plus.") {
        return Err("decryption must be none or mlkem768x25519plus");
    }
    #[cfg(feature = "vless-encryption")]
    return chimera_vless_wire::encryption::Config::parse(text)
        .map(VlessDecryption::Encrypted);
    #[cfg(not(feature = "vless-encryption"))]
    Err("decryption requires the vless-encryption feature")
}

pub(crate) fn deserialize_testseed<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<u32>, D::Error> {
    let seed = Option::<Vec<u32>>::deserialize(d)?.unwrap_or_default();
    Ok(seed)
}

pub(crate) fn validate_testseed(seed: &[u32]) -> Result<(), &'static str> {
    // A setting is copied to each inheriting account and also returned
    // by GetInboundUsers. Bound the unused tail before that expansion.
    if seed.len() > 64 {
        return Err("testseed exceeds 64 entries");
    }
    // Xray's Vision writer only consults the seed when four values exist.
    if let &[threshold, long, base, short, ..] = seed {
        // Xray casts its padding arithmetic to int32. Reject ranges
        // that can yield negative lengths or an invalid random bound.
        if long == 0
            || short == 0
            || threshold.saturating_sub(1) > base
            || threshold > i32::MAX as u32
            || short - 1 > i32::MAX as u32
            || base.saturating_add(long - 1) > i32::MAX as u32
        {
            return Err("testseed padding ranges are invalid");
        }
    }
    Ok(())
}

/// Xray uses the middle UUID word as client-selected routing data.
/// Never let two configured identities authorize the same wire credential.
pub(crate) fn lookup_key(id: &str) -> Result<[u8; 16], &'static str> {
    crate::outbound::parse_xray_uuid(id)
        .map(|id| chimera_vless_wire::split_id(id).0)
        .map_err(|_| "VLESS account ID is invalid")
}

pub(crate) const DUPLICATE_KEY: &str =
    "VLESS account IDs must be unique after excluding the two vlessRoute bytes";

pub(crate) fn validate_lookup_keys(users: &[VlessUser]) -> Result<(), &'static str> {
    let mut keys = std::collections::HashSet::with_capacity(users.len());
    for user in users {
        if !keys.insert(lookup_key(&user.user_id)?) {
            return Err(DUPLICATE_KEY);
        }
    }
    Ok(())
}

pub(crate) fn validate_flow(flow: &str) -> Result<(), &'static str> {
    match flow {
        "" | "xtls-rprx-vision" => Ok(()),
        _ => Err("flow must be empty or xtls-rprx-vision"),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Account {
    pub id: String,
    pub email: String,
    pub level: u32,
    pub flow: String,
    #[serde(deserialize_with = "deserialize_testseed")]
    pub testseed: Vec<u32>,
    pub encryption: Option<String>,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding: String,
    pub reverse: Option<Reverse>,
}

#[derive(Deserialize)]
pub(crate) struct Reverse {
    #[serde(default)]
    pub tag: String,
    #[serde(default, deserialize_with = "field_present")]
    pub sniffing: bool,
}

// Any non-null sniffing object is forbidden on an inbound reverse account.
fn field_present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<serde::de::IgnoredAny>::deserialize(d)?.is_some())
}

impl Account {
    pub(crate) fn compile(
        self,
        default_flow: &str,
    ) -> Result<VlessUser, &'static str> {
        if self
            .encryption
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        {
            return Err("encryption is not permitted for inbound users");
        }
        if self.xor_mode != 0 {
            return Err("encryption parameter xorMode is unsupported");
        }
        if self.seconds != 0 {
            return Err("encryption parameter seconds is unsupported");
        }
        if !self.padding.is_empty() {
            return Err("encryption parameter padding is unsupported");
        }
        if self.id.trim().is_empty() {
            return Err("id is required");
        }
        crate::outbound::parse_xray_uuid(&self.id).map_err(|_| "id is invalid")?;
        let flow = if self.flow.is_empty() {
            default_flow.to_owned()
        } else {
            self.flow
        };
        validate_flow(&flow)?;
        validate_testseed(&self.testseed)?;
        let reverse = self
            .reverse
            .map(|reverse| {
                if !cfg!(feature = "vless-reverse") {
                    return Err("reverse requires the vless-reverse feature");
                }
                if reverse.tag.is_empty() {
                    return Err("reverse.tag cannot be empty");
                }
                if reverse.sniffing {
                    return Err("reverse cannot have sniffing");
                }
                Ok(VlessReverseConfig { tag: reverse.tag })
            })
            .transpose()?;
        Ok(VlessUser {
            user_label: if self.email.trim().is_empty() {
                self.id.clone()
            } else {
                self.email
            },
            user_id: self.id,
            user_level: self.level,
            flow,
            testseed: self.testseed,
            reverse,
        })
    }
}

// A VLESS encryption layer owns its own records, including on a wrapped
// transport. Otherwise switching to Direct requires direct TLS or REALITY.
pub(crate) fn supports_vision(config: &ServerConfig) -> bool {
    let mut selected = false;
    let mut all_encrypted = true;
    visit_users(&config.protocol, &mut |_, encrypted| {
        selected = true;
        all_encrypted &= encrypted;
    });
    if selected && all_encrypted {
        return true;
    }
    if !matches!(config.transport, Transport::Tcp) {
        return false;
    }
    match &config.protocol {
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(tls) => {
            matches!(*tls.inner, ServerProxyConfig::Vless { .. })
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(reality) => {
            matches!(*reality.inner, ServerProxyConfig::Vless { .. })
        }
        _ => false,
    }
}

pub(crate) const VISION_TRANSPORT_ERROR: &str = "xtls-rprx-vision requires direct VLESS over TCP with TLS or REALITY, or VLESS Encryption";

pub(crate) fn validate_transport(config: &ServerConfig) -> Result<(), &'static str> {
    if supports_vision(config) {
        return Ok(());
    }
    let mut uses_vision = false;
    visit_users(&config.protocol, &mut |users, encrypted| {
        uses_vision |=
            !encrypted && users.iter().any(|user| user.flow == "xtls-rprx-vision");
    });
    if uses_vision {
        return Err(VISION_TRANSPORT_ERROR);
    }
    Ok(())
}

// Keep the store's single-target selection and plan validation on the same
// traversal, including multi-target WebSocket configurations.
pub(crate) fn single_user_list(
    protocol: &ServerProxyConfig,
) -> Option<&[VlessUser]> {
    let mut first = None;
    let mut multiple = false;
    visit_users(protocol, &mut |users, _| {
        multiple |= first.replace(users).is_some();
    });
    first.filter(|_| !multiple)
}

pub(crate) fn has_vless_target(protocol: &ServerProxyConfig) -> bool {
    let mut found = false;
    visit_users(protocol, &mut |_, _| found = true);
    found
}

/// Resolve wrappers which do not choose between multiple protocol targets.
pub(crate) fn leaf(protocol: &ServerProxyConfig) -> &ServerProxyConfig {
    match protocol {
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => leaf(&config.inner),
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => leaf(&config.inner),
        ServerProxyConfig::Xhttp { inner, .. } => leaf(inner),
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => leaf(&config.inner),
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => leaf(&config.inner),
        _ => protocol,
    }
}

fn visit_users<'a>(
    protocol: &'a ServerProxyConfig,
    visit: &mut impl FnMut(&'a [VlessUser], bool),
) {
    match leaf(protocol) {
        ServerProxyConfig::Vless {
            users, decryption, ..
        } => visit(users, decryption.is_encrypted()),
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_ref() {
            crate::util::option::OneOrSome::One(target) => {
                visit_users(&target.protocol, visit);
            }
            crate::util::option::OneOrSome::Some(targets) => {
                for target in targets {
                    visit_users(&target.protocol, visit);
                }
            }
        },
        _ => {}
    }
}
