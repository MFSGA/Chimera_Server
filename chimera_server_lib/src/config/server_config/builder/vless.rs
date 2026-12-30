use super::*;
use crate::config::server_config::vless_inbound;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessInboundSettings {
    #[serde(default)]
    decryption: Option<serde_json::Value>,
    #[serde(default)]
    xor_mode: u32,
    #[serde(default, alias = "seconds_from")]
    seconds_from: i64,
    #[serde(default, alias = "seconds_to")]
    seconds_to: i64,
    #[serde(default)]
    padding: String,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default, deserialize_with = "vless_inbound::deserialize_testseed")]
    testseed: Vec<u32>,
    #[serde(default)]
    clients: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    users: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    fallbacks: Option<Vec<serde_json::Value>>,
}

fn collect_vless_fallbacks(
    values: Vec<serde_json::Value>,
) -> Result<Vec<crate::config::server_config::VlessFallback>, Error> {
    values
        .into_iter()
        .map(|value| {
            crate::config::server_config::VlessFallback::from_json(value)
                .map_err(Error::InvalidConfig)
        })
        .collect()
}

fn has_vless_vision_flow(users: &[crate::config::server_config::VlessUser]) -> bool {
    users.iter().any(|user| user.flow == "xtls-rprx-vision")
}

fn plan_vless_core(
    settings: Option<crate::config::SettingObject>,
    tag: &str,
) -> Result<ServerProxyConfig, Error> {
    let mut raw = settings.unwrap_or_default().0;
    crate::config::normalize_xray_fields(
        &mut raw,
        &[
            "clients",
            "users",
            "decryption",
            "xorMode",
            "secondsFrom",
            "secondsTo",
            "padding",
            "flow",
            "testseed",
            "fallbacks",
        ],
    )
    .map_err(|field| {
        Error::InvalidConfig(format!(
            "inbound {tag} vless settings.{field} is duplicated"
        ))
    })?;
    let vless_settings = if raw.is_null() {
        VlessInboundSettings::default()
    } else if raw.is_object() {
        serde_json::from_value(raw).map_err(|_| {
            Error::InvalidConfig(format!("inbound {tag} has invalid vless settings"))
        })?
    } else {
        return Err(Error::InvalidConfig(format!(
            "inbound {tag} vless settings must be an object"
        )));
    };
    let decryption = vless_inbound::compile_decryption(
        vless_settings
            .decryption
            .as_ref()
            .and_then(serde_json::Value::as_str),
        vless_settings.xor_mode,
        vless_settings.seconds_from,
        vless_settings.seconds_to,
        &vless_settings.padding,
        false,
    )
    .map_err(|reason| {
        Error::InvalidConfig(format!("inbound {tag} vless settings.{reason}"))
    })?;

    vless_inbound::validate_testseed(&vless_settings.testseed).map_err(
        |reason| {
            Error::InvalidConfig(format!("inbound {tag} vless settings.{reason}"))
        },
    )?;
    let settings_flow = vless_settings.flow.as_deref().unwrap_or_default();
    vless_inbound::validate_flow(settings_flow).map_err(|reason| {
        Error::InvalidConfig(format!("inbound {tag} vless settings.{reason}"))
    })?;
    // Like Xray, decode only the selected list. An explicit clients: []
    // clears users, while clients: null leaves users in effect.
    let (field, entries) = match vless_settings.clients {
        Some(clients) => ("clients", clients),
        None => ("users", vless_settings.users.unwrap_or_default()),
    };
    let users = entries
        .into_iter()
        .enumerate()
        .map(|(index, mut entry)| {
            let error = |reason: &str| {
                Error::InvalidConfig(format!(
                    "inbound {tag} vless settings.{field}[{index}]{reason}"
                ))
            };
            if !entry.is_object() {
                return Err(error(" must be a user object"));
            }
            crate::config::normalize_xray_fields(
                &mut entry,
                &[
                    "id",
                    "email",
                    "level",
                    "flow",
                    "testseed",
                    "encryption",
                    "xorMode",
                    "seconds",
                    "padding",
                    "reverse",
                ],
            )
            .map_err(|key| error(&format!(".{key} is duplicated")))?;
            if let Some(reverse) = entry.get_mut("reverse") {
                crate::config::normalize_xray_fields(reverse, &["tag", "sniffing"])
                    .map_err(|key| {
                        error(&format!(".reverse.{key} is duplicated"))
                    })?;
            }
            let mut client: vless_inbound::Account =
                serde_json::from_value(entry).map_err(|_| error(" is invalid"))?;
            if client.testseed.len() < 4 {
                client.testseed.clone_from(&vless_settings.testseed);
            }
            client
                .compile(settings_flow)
                .map_err(|reason| error(&format!(".{reason}")))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    vless_inbound::validate_lookup_keys(&users).map_err(|reason| {
        Error::InvalidConfig(format!(
            "inbound {tag} vless settings.{field}: {reason}"
        ))
    })?;
    if decryption.is_encrypted() && vless_settings.fallbacks.is_some() {
        return Err(Error::InvalidConfig(format!(
            "inbound {tag} vless settings.fallbacks cannot be used with decryption"
        )));
    }
    let fallbacks =
        collect_vless_fallbacks(vless_settings.fallbacks.unwrap_or_default())?;

    Ok(ServerProxyConfig::Vless {
        users,
        fallbacks,
        decryption,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VlessTransportKind {
    Xhttp,
    Standard,
}

struct VlessTransportPlan {
    kind: VlessTransportKind,
    security: String,
}

fn plan_vless_transport(
    stream_settings: Option<&crate::config::StreamSettings>,
    uses_vision: bool,
) -> Result<VlessTransportPlan, Error> {
    let uses_xhttp = stream_settings
        .map(|settings| {
            let network = settings.network.trim();
            network.eq_ignore_ascii_case("xhttp")
                || network.eq_ignore_ascii_case("splithttp")
        })
        .unwrap_or(false);
    let security = stream_settings
        .and_then(|settings| settings.security.as_deref())
        .unwrap_or("none")
        .to_ascii_lowercase();

    if uses_vision {
        if uses_xhttp {
            return Err(Error::InvalidConfig(
                "xtls-rprx-vision does not support xhttp transport".into(),
            ));
        }
        if security != "tls" && security != "reality" {
            return Err(Error::InvalidConfig(
                "xtls-rprx-vision requires streamSettings.security=tls or reality"
                    .into(),
            ));
        }
        #[cfg(feature = "ws")]
        if stream_settings.is_some_and(|settings| {
            let network = settings.network.trim();
            network.eq_ignore_ascii_case("ws")
                || network.eq_ignore_ascii_case("websocket")
        }) {
            return Err(Error::InvalidConfig(
                "xtls-rprx-vision does not support websocket transport".into(),
            ));
        }
        if stream_settings.is_some_and(|settings| {
            matches!(
                settings.network.to_ascii_lowercase().as_str(),
                "httpupgrade" | "grpc"
            )
        }) {
            return Err(Error::InvalidConfig(
                "xtls-rprx-vision does not support httpupgrade or grpc transport"
                    .into(),
            ));
        }
    }

    Ok(VlessTransportPlan {
        kind: if uses_xhttp {
            VlessTransportKind::Xhttp
        } else {
            VlessTransportKind::Standard
        },
        security,
    })
}

fn apply_vless_transport_plan(
    protocol: ServerProxyConfig,
    stream_settings: Option<&crate::config::StreamSettings>,
    plan: &VlessTransportPlan,
) -> Result<ServerProxyConfig, Error> {
    let Some(stream_settings) = stream_settings else {
        return Ok(protocol);
    };
    match plan.kind {
        VlessTransportKind::Xhttp => {
            apply_xhttp_transport(protocol, stream_settings, &plan.security)
        }
        VlessTransportKind::Standard => {
            validate_standard_tcp_network(Some(stream_settings), "vless")?;
            let protocol = apply_websocket_layer(protocol, stream_settings)?;
            let protocol = apply_httpupgrade_layer(protocol, stream_settings)?;
            let protocol = apply_grpc_layer(protocol, stream_settings)?;
            apply_security_layers(protocol, stream_settings)
        }
    }
}

pub(super) fn build_vless_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let protocol = plan_vless_core(settings, &context.tag)?;
    build_vless_layers(context, protocol)
}

/// Both literal configuration and HandlerService arrive with compiled
/// users. Apply the same Vision prerequisites, wrappers and socket policy.
pub(super) fn build_vless_layers(
    context: InboundBuildContext,
    protocol: ServerProxyConfig,
) -> Result<ServerConfig, Error> {
    if context
        .bind_location
        .single()
        .is_ok_and(|addr| addr.port() == 0)
    {
        return Err(Error::InvalidConfig(
            "VLESS requires a nonzero listener port".into(),
        ));
    }
    // Keep the original localhost domain for HandlerService readback.
    if matches!(context.bind_location.address(), Address::Hostname(name) if name!="localhost")
    {
        return Err(Error::InvalidConfig(
            "VLESS listen must be an IP address or localhost".into(),
        ));
    }
    let uses_vision = matches!(&protocol, ServerProxyConfig::Vless { decryption,users,.. }
        if !decryption.is_encrypted() && has_vless_vision_flow(users));
    let transport_plan =
        plan_vless_transport(context.stream_settings(), uses_vision)?;
    let protocol = apply_vless_transport_plan(
        protocol,
        context.stream_settings(),
        &transport_plan,
    )?;
    Ok(context.finish_tcp(protocol))
}

/// File address parsing follows infra/conf/common.go. Do not include the
/// resolved value in diagnostics, in particular for env: inputs.
pub(super) fn file_listen(value: &str) -> Result<Address, Error> {
    let raw =
        crate::config::def::expand_listener_address(value).ok_or_else(|| {
            Error::InvalidConfig(
                "missing or empty VLESS listener address variable".into(),
            )
        })?;
    let addr = raw
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(&raw)
        .trim();
    match addr {
        "" if !value.starts_with("env:") => Ok(Address::UNSPECIFIED),
        "localhost" => Ok(Address::Hostname(addr.to_owned())),
        _ => match addr.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
            Ok(std::net::IpAddr::V4(addr)) => Ok(Address::Ipv4(addr)),
            Ok(std::net::IpAddr::V6(addr)) => Ok(Address::Ipv6(addr)),
            Err(_) => Err(Error::InvalidConfig(
                "VLESS listen must be an IP address or localhost".into(),
            )),
        },
    }
}
