use super::super::*;
use super::*;
#[cfg(feature = "vless-reverse")]
use crate::handler::vless_reverse::site_policy::{
    SiteToSiteConfig, SiteToSitePolicy,
};
use crate::{address::Address, config::def::OutboundItem, runtime::OutboundSummary};
use base64::Engine as _;
use prost::Message;

pub(crate) fn compile_static_outbound(
    item: &OutboundItem,
) -> Result<OutboundSummary, String> {
    let protocol = item.protocol.trim().to_ascii_lowercase();
    let sender_settings = match item
        .stream_settings
        .as_ref()
        .filter(|settings| !settings.is_null())
    {
        None => None,
        Some(settings)
            if protocol == "trojan"
                || (protocol == "vless" && static_vless_reverse_requested(item)) =>
        {
            Some(encode_static_sender_settings(settings, &item.tag)?)
        }
        Some(settings)
            if protocol == "vless" && static_vless_tcp_tls_requested(settings) =>
        {
            if !cfg!(feature = "tls") {
                return Err(format!(
                    "VLESS outbound {} TCP/TLS requires the tls feature",
                    item.tag
                ));
            }
            if let Some(field) = static_vless_tls_unsupported_field(settings) {
                return Err(format!(
                    "VLESS outbound {} streamSettings field {field} is recognized but not implemented",
                    item.tag
                ));
            }
            Some(encode_static_sender_settings(settings, &item.tag)?)
        }
        Some(settings)
            if protocol == "vless"
                && static_vless_tcp_reality_requested(settings) =>
        {
            if !cfg!(feature = "reality") {
                return Err(format!(
                    "VLESS outbound {} TCP/REALITY requires the reality feature",
                    item.tag
                ));
            }
            if let Some(field) = static_vless_tls_unsupported_field(settings) {
                return Err(format!(
                    "VLESS outbound {} streamSettings field {field} is recognized but not implemented",
                    item.tag
                ));
            }
            Some(encode_static_sender_settings(settings, &item.tag)?)
        }
        Some(settings)
            if protocol == "vless"
                && static_vless_websocket_tls_requested(settings) =>
        {
            if !cfg!(feature = "tls") {
                return Err(format!(
                    "VLESS outbound {} WebSocket/TLS requires the tls feature",
                    item.tag
                ));
            }
            if !cfg!(feature = "ws") {
                return Err(format!(
                    "VLESS outbound {} WebSocket/TLS requires the ws feature",
                    item.tag
                ));
            }
            if let Some(field) = static_vless_tls_unsupported_field(settings) {
                return Err(format!(
                    "VLESS outbound {} streamSettings field {field} is recognized but not implemented",
                    item.tag
                ));
            }
            Some(encode_static_sender_settings(settings, &item.tag)?)
        }
        Some(settings)
            if protocol == "vless" && static_vless_xhttp_tls_requested(settings) =>
        {
            if !cfg!(feature = "tls") {
                return Err(format!(
                    "VLESS outbound {} XHTTP/TLS requires the tls feature",
                    item.tag
                ));
            }
            if let Some(field) = static_vless_xhttp_tls_unsupported_field(settings) {
                return Err(format!(
                    "VLESS outbound {} streamSettings field {field} is recognized but not implemented",
                    item.tag
                ));
            }
            Some(encode_static_sender_settings(settings, &item.tag)?)
        }
        Some(_) if matches!(protocol.as_str(), "socks" | "vless") => {
            return Err(format!(
                "{} outbound {} streamSettings are not implemented yet; refusing to downgrade transport security",
                protocol, item.tag
            ));
        }
        Some(_) if protocol == "freedom" => {
            return Err(format!(
                "freedom outbound {} streamSettings are not implemented; refusing to ignore dialer and socket settings",
                item.tag
            ));
        }
        Some(_) => None,
    };
    let (proxy_settings_type, proxy_settings_value) = match protocol.as_str() {
        "freedom" => {
            let config = match item.settings.as_ref() {
                Some(settings) => {
                    let mut value = settings.0.clone();
                    crate::config::normalize_xray_fields(
                        &mut value,
                        &["firewall", "finalRules"],
                    )
                    .map_err(|field| {
                        format!(
                            "freedom outbound {} has duplicate {field}",
                            item.tag
                        )
                    })?;
                    serde_json::from_value(value).map_err(|_| {
                        format!("invalid freedom outbound {} settings", item.tag)
                    })?
                }
                None => StaticFreedomConfig::default(),
            };
            for (field, value) in &config.other_settings {
                let has_unsupported_value = match field.as_str() {
                    "targetStrategy" | "domainStrategy" => {
                        value.as_str().is_none_or(|strategy| {
                            !strategy.is_empty()
                                && !strategy.eq_ignore_ascii_case("asis")
                        })
                    }
                    "redirect" => {
                        value.as_str().is_none_or(|redirect| !redirect.is_empty())
                    }
                    "userLevel" => value.as_u64() != Some(0),
                    "noises" => {
                        value.as_array().is_none_or(|noises| !noises.is_empty())
                    }
                    "fragment" | "noise" | "ipsBlocked" => !value.is_null(),
                    _ => false,
                };
                if has_unsupported_value {
                    return Err(format!(
                        "freedom outbound {} settings field {field} is recognized but not implemented",
                        item.tag
                    ));
                }
            }
            if config.proxy_protocol > 2 {
                return Err(format!(
                    "freedom outbound {} proxyProtocol must be 0, 1, or 2",
                    item.tag
                ));
            }
            #[cfg(not(feature = "freedom-firewall"))]
            if config.firewall.is_some() || config.final_rules.is_some() {
                return Err(format!(
                    "freedom outbound {} firewall/finalRules requires the freedom-firewall feature",
                    item.tag
                ));
            }
            // Xray falls back to finalRules only for a nil firewall, never for [].
            #[cfg(feature = "freedom-firewall")]
            let (field, rules) = match config.firewall {
                Some(rules) => ("firewall", rules),
                None => ("finalRules", config.final_rules.unwrap_or_default()),
            };
            let payload = FreedomConfigPayload {
                domain_strategy: 0,
                destination_override: None,
                user_level: 0,
                fragment: None,
                proxy_protocol: config.proxy_protocol,
                noises: Vec::new(),
                #[cfg(not(feature = "freedom-firewall"))]
                final_rules: Vec::new(),
                #[cfg(feature = "freedom-firewall")]
                final_rules:
                    super::super::freedom_rules::compile_static_final_rules(
                        rules, &item.tag, field,
                    )?,
            };
            (
                Some(TYPE_PROXY_FREEDOM_CONFIG.to_string()),
                Some(payload.encode_to_vec()),
            )
        }
        "socks" => {
            let settings = item.settings.as_ref().ok_or_else(|| {
                format!("socks outbound {} requires settings", item.tag)
            })?;
            let config: StaticSocksClientConfig =
                settings.deserialize().map_err(|error| {
                    format!("invalid socks outbound {} settings: {error}", item.tag)
                })?;
            let payload = encode_static_socks_config(config)?;
            (
                Some(TYPE_PROXY_SOCKS_CLIENT_CONFIG.to_string()),
                Some(payload.encode_to_vec()),
            )
        }
        "vless" => {
            let settings = item.settings.as_ref().ok_or_else(|| {
                format!("vless outbound {} requires settings", item.tag)
            })?;
            let config: StaticVlessClientConfig =
                settings.deserialize().map_err(|error| {
                    format!("invalid vless outbound {} settings: {error}", item.tag)
                })?;
            let payload = encode_static_vless_config(config)?;
            (
                Some(TYPE_PROXY_VLESS_CLIENT_CONFIG.to_string()),
                Some(payload.encode_to_vec()),
            )
        }
        "trojan" => {
            let settings = item.settings.as_ref().ok_or_else(|| {
                format!("trojan outbound {} requires settings", item.tag)
            })?;
            let config: StaticTrojanClientConfig =
                settings.deserialize().map_err(|error| {
                    format!("invalid trojan outbound {} settings: {error}", item.tag)
                })?;
            let payload = encode_static_trojan_config(config)?;
            (
                Some(TYPE_PROXY_TROJAN_CLIENT_CONFIG.to_string()),
                Some(payload.encode_to_vec()),
            )
        }
        _ => (None, None),
    };
    Ok(OutboundSummary {
        tag: item.tag.clone(),
        protocol: item.protocol.clone(),
        proxy_settings_type,
        proxy_settings_value,
        sender_settings_type: sender_settings
            .as_ref()
            .map(|_| TYPE_APP_SENDER_CONFIG.to_string()),
        sender_settings_value: sender_settings
            .map(|settings| settings.encode_to_vec()),
    })
}

fn static_vless_reverse_requested(item: &OutboundItem) -> bool {
    #[cfg(feature = "vless-reverse")]
    {
        item.settings
            .as_ref()
            .and_then(|settings| settings.0.get("reverse"))
            .is_some_and(|reverse| !reverse.is_null())
    }

    #[cfg(not(feature = "vless-reverse"))]
    {
        let _ = item;
        false
    }
}

fn static_vless_tcp_tls_requested(settings: &serde_json::Value) -> bool {
    let network = settings
        .get("network")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    let security = settings
        .get("security")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    matches!(network.to_ascii_lowercase().as_str(), "" | "raw" | "tcp")
        && security.eq_ignore_ascii_case("tls")
}

fn static_vless_tcp_reality_requested(settings: &serde_json::Value) -> bool {
    let network = settings
        .get("network")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    let security = settings
        .get("security")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    matches!(network.to_ascii_lowercase().as_str(), "" | "raw" | "tcp")
        && security.eq_ignore_ascii_case("reality")
}

fn static_vless_websocket_tls_requested(settings: &serde_json::Value) -> bool {
    let network = settings
        .get("network")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    let security = settings
        .get("security")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    matches!(network.to_ascii_lowercase().as_str(), "ws" | "websocket")
        && security.eq_ignore_ascii_case("tls")
}

fn static_vless_xhttp_tls_requested(settings: &serde_json::Value) -> bool {
    let network = settings
        .get("network")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    let security = settings
        .get("security")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim();
    matches!(network.to_ascii_lowercase().as_str(), "xhttp" | "splithttp")
        && security.eq_ignore_ascii_case("tls")
}

fn static_vless_tls_unsupported_field(
    settings: &serde_json::Value,
) -> Option<&'static str> {
    ["tcpSettings", "sockopt"].into_iter().find(|field| {
        settings.get(field).is_some_and(|value| {
            !value.is_null()
                && value
                    .as_object()
                    .is_none_or(|settings| !settings.is_empty())
        })
    })
}

fn static_vless_xhttp_tls_unsupported_field(
    settings: &serde_json::Value,
) -> Option<&'static str> {
    static_vless_tls_unsupported_field(settings).or_else(|| {
        settings
            .get("finalmask")
            .filter(|value| !value.is_null())
            .map(|_| "finalmask")
    })
}

fn encode_static_sender_settings(
    value: &serde_json::Value,
    outbound_tag: &str,
) -> Result<SenderConfigPayload, String> {
    let settings: StaticOutboundStreamSettings =
        serde_json::from_value(value.clone()).map_err(|error| {
            format!("invalid outbound {outbound_tag} streamSettings: {error}")
        })?;
    let (protocol_name, transport_settings) = match settings
        .network
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "raw" | "tcp" => ("tcp".to_string(), Vec::new()),
        "ws" | "websocket" => {
            let websocket = encode_static_websocket_config(
                settings.ws_settings.unwrap_or_default(),
            )?;
            (
                "websocket".to_string(),
                vec![OutboundTransportConfigPayload {
                    protocol_name: "websocket".to_string(),
                    settings: Some(TypedMessagePayload {
                        r#type: TYPE_TRANSPORT_WEBSOCKET_CONFIG.to_string(),
                        value: websocket.encode_to_vec(),
                    }),
                }],
            )
        }
        "httpupgrade" | "http-upgrade" => {
            let http_upgrade = encode_static_httpupgrade_config(
                settings.http_upgrade_settings.unwrap_or_default(),
            )?;
            (
                "httpupgrade".to_string(),
                vec![OutboundTransportConfigPayload {
                    protocol_name: "httpupgrade".to_string(),
                    settings: Some(TypedMessagePayload {
                        r#type: TYPE_TRANSPORT_HTTPUPGRADE_CONFIG.to_string(),
                        value: http_upgrade.encode_to_vec(),
                    }),
                }],
            )
        }
        "xhttp" | "splithttp" => {
            let xhttp = encode_static_xhttp_config(
                settings.xhttp_settings.unwrap_or_default(),
            )?;
            (
                "splithttp".to_string(),
                vec![OutboundTransportConfigPayload {
                    protocol_name: "splithttp".to_string(),
                    settings: Some(TypedMessagePayload {
                        r#type: TYPE_TRANSPORT_XHTTP_CONFIG.to_string(),
                        value: xhttp.encode_to_vec(),
                    }),
                }],
            )
        }
        #[cfg(feature = "grpc_transport")]
        "grpc" => {
            let grpc = encode_static_grpc_config(
                settings.grpc_settings.unwrap_or_default(),
            )?;
            (
                "grpc".to_string(),
                vec![OutboundTransportConfigPayload {
                    protocol_name: "grpc".to_string(),
                    settings: Some(TypedMessagePayload {
                        r#type: TYPE_TRANSPORT_GRPC_CONFIG.to_string(),
                        value: grpc.encode_to_vec(),
                    }),
                }],
            )
        }
        network => {
            return Err(format!(
                "outbound {outbound_tag} transport {network} is not implemented yet"
            ));
        }
    };
    let security = settings.security.trim().to_ascii_lowercase();
    let (security_type, security_settings) = match security.as_str() {
        "" | "none" => (String::new(), Vec::new()),
        "tls" => {
            let tls =
                encode_static_tls_config(settings.tls_settings.unwrap_or_default())?;
            (
                TYPE_TRANSPORT_TLS_CONFIG.to_string(),
                vec![TypedMessagePayload {
                    r#type: TYPE_TRANSPORT_TLS_CONFIG.to_string(),
                    value: tls.encode_to_vec(),
                }],
            )
        }
        "reality" => {
            let reality = encode_static_reality_config(
                settings.reality_settings.unwrap_or_default(),
            )?;
            (
                TYPE_TRANSPORT_REALITY_CONFIG.to_string(),
                vec![TypedMessagePayload {
                    r#type: TYPE_TRANSPORT_REALITY_CONFIG.to_string(),
                    value: reality.encode_to_vec(),
                }],
            )
        }
        security => {
            return Err(format!(
                "outbound {outbound_tag} security {security} is not implemented yet"
            ));
        }
    };
    Ok(SenderConfigPayload {
        stream_settings: Some(OutboundStreamConfigPayload {
            transport_settings,
            protocol_name,
            security_type,
            security_settings,
        }),
    })
}

fn encode_static_websocket_config(
    mut config: StaticOutboundWebsocketSettings,
) -> Result<WebsocketConfigPayload, String> {
    let mut host_header_key = None;
    for key in config.headers.keys() {
        if key.eq_ignore_ascii_case("host") {
            host_header_key = Some(key.clone());
            break;
        }
    }
    if let Some(key) = host_header_key {
        if config.host.is_empty()
            && let Some(host) = config.headers.get(&key)
        {
            config.host = host.clone();
        }
        config.headers.remove(&key);
    }

    let (path, ed) = normalize_websocket_path(&config.path)?;
    Ok(WebsocketConfigPayload {
        host: config.host,
        path,
        header: config.headers,
        accept_proxy_protocol: config.accept_proxy_protocol,
        ed,
        heartbeat_period: config.heartbeat_period,
    })
}

#[cfg(feature = "grpc_transport")]
pub(crate) fn encode_static_grpc_config(
    mut config: StaticOutboundGrpcSettings,
) -> Result<GrpcConfigPayload, String> {
    if config.idle_timeout <= 0 {
        config.idle_timeout = 0;
    }
    if config.health_check_timeout <= 0 {
        config.health_check_timeout = 0;
    }
    if config.initial_windows_size < 0 {
        config.initial_windows_size = 0;
    }
    Ok(GrpcConfigPayload {
        authority: config.authority,
        service_name: config.service_name,
        multi_mode: config.multi_mode,
        idle_timeout: config.idle_timeout,
        health_check_timeout: config.health_check_timeout,
        permit_without_stream: config.permit_without_stream,
        initial_windows_size: config.initial_windows_size,
        user_agent: config.user_agent,
    })
}

fn encode_static_xhttp_config(
    config: StaticOutboundXhttpSettings,
) -> Result<XhttpConfigPayload, String> {
    let mode = if config.mode.trim().is_empty() {
        "auto".to_string()
    } else {
        config.mode.trim().to_ascii_lowercase()
    };
    if !matches!(mode.as_str(), "auto" | "packet-up" | "stream-up") {
        return Err(format!(
            "XHTTP outbound mode {mode:?} is not implemented yet; supported modes are auto, packet-up, and stream-up"
        ));
    }
    let packet_up = mode != "stream-up";
    let packet_up_explicit = mode == "packet-up";
    if config.download_settings.is_some() {
        return Err("XHTTP outbound downloadSettings is not implemented yet".into());
    }
    if config.xmux.is_some() {
        return Err("XHTTP outbound xmux is not implemented yet".into());
    }
    let x_padding_key = if config.x_padding_key.is_empty() {
        "x_padding".to_string()
    } else {
        config.x_padding_key.clone()
    };
    let x_padding_header = if config.x_padding_header.is_empty() {
        "X-Padding".to_string()
    } else {
        config.x_padding_header.clone()
    };
    let x_padding_placement = match config.x_padding_placement.as_str() {
        "" => "queryInHeader",
        "cookie" => "cookie",
        "header" => "header",
        "query" => "query",
        "queryInHeader" => "queryInHeader",
        placement => {
            return Err(format!(
                "unsupported XHTTP outbound xPaddingPlacement {placement:?}"
            ));
        }
    };
    let x_padding_method = match config.x_padding_method.as_str() {
        "" => "repeat-x",
        "repeat-x" => "repeat-x",
        "tokenish" => "tokenish",
        method => {
            return Err(format!(
                "unsupported XHTTP outbound xPaddingMethod {method:?}"
            ));
        }
    };
    if matches!(x_padding_placement, "header" | "queryInHeader")
        && http::header::HeaderName::from_bytes(x_padding_header.as_bytes()).is_err()
    {
        return Err(format!(
            "invalid XHTTP outbound xPaddingHeader {x_padding_header:?}"
        ));
    }
    if !packet_up
        && (!config.seq_placement.trim().is_empty()
            || !config.seq_key.trim().is_empty()
            || !config.uplink_data_placement.trim().is_empty()
            || !config.uplink_data_key.trim().is_empty())
    {
        return Err(
            "XHTTP stream-up outbound does not accept packet-up sequence/data placement settings yet"
                .into(),
        );
    }
    let session_placement = match config.session_id_placement.as_str() {
        "" | "path" => "path",
        "query" => "query",
        "header" => "header",
        "cookie" => "cookie",
        placement => {
            return Err(format!(
                "unsupported XHTTP outbound sessionIDPlacement {placement:?}"
            ));
        }
    };
    let session_key = if config.session_id_key.is_empty() {
        match session_placement {
            "query" | "cookie" => "x_session".to_string(),
            "header" => "X-Session".to_string(),
            _ => String::new(),
        }
    } else {
        config.session_id_key.clone()
    };
    let seq_placement = if packet_up {
        match config.seq_placement.as_str() {
            "" | "path" => "path",
            "query" => "query",
            "header" => "header",
            "cookie" => "cookie",
            placement => {
                return Err(format!(
                    "unsupported XHTTP outbound seqPlacement {placement:?}"
                ));
            }
        }
    } else {
        ""
    };
    let seq_key = if !packet_up || seq_placement == "path" {
        String::new()
    } else if config.seq_key.is_empty() {
        match seq_placement {
            "query" | "cookie" => "x_seq".to_string(),
            "header" => "X-Seq".to_string(),
            _ => String::new(),
        }
    } else {
        config.seq_key.clone()
    };
    let uplink_data_placement = if packet_up {
        match config.uplink_data_placement.as_str() {
            "" | "body" => "body",
            "auto" => "auto",
            "header" => "header",
            "cookie" => "cookie",
            placement => {
                return Err(format!(
                    "unsupported XHTTP outbound uplinkDataPlacement {placement:?}"
                ));
            }
        }
    } else {
        ""
    };
    if !packet_up_explicit && matches!(uplink_data_placement, "header" | "cookie") {
        return Err(
            "XHTTP uplinkDataPlacement header/cookie is supported only with explicit packet-up mode"
                .into(),
        );
    }
    let uplink_data_key = if !packet_up || uplink_data_placement == "body" {
        String::new()
    } else if config.uplink_data_key.is_empty() {
        match uplink_data_placement {
            "cookie" => "x_data".to_string(),
            "auto" | "header" => "X-Data".to_string(),
            _ => String::new(),
        }
    } else {
        config.uplink_data_key.clone()
    };
    if !config.session_id_table.trim().is_empty()
        || config.session_id_length.is_some()
    {
        return Err(
            "XHTTP outbound custom session ID generator is not implemented yet"
                .into(),
        );
    }
    if config
        .headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("host"))
    {
        return Err(
            "XHTTP outbound headers can't contain Host; use host instead".into(),
        );
    }
    let padding = config.x_padding_bytes.unwrap_or(StaticOutboundXhttpRange {
        from: 100,
        to: 1000,
    });
    if padding.from <= 0 || padding.to <= 0 {
        return Err(
            "XHTTP outbound xPaddingBytes must be positive for stream-up".into(),
        );
    }
    let method = if config.uplink_http_method.trim().is_empty() {
        "POST".to_string()
    } else {
        config.uplink_http_method.trim().to_ascii_uppercase()
    };
    if method == "GET" && !packet_up_explicit {
        return Err("XHTTP uplinkHTTPMethod GET is supported only with explicit packet-up mode".into());
    }
    if config
        .sc_max_each_post_bytes
        .is_some_and(|range| range.to != 0 && (range.from <= 0 || range.to <= 0))
    {
        return Err("XHTTP outbound scMaxEachPostBytes must be positive".into());
    }
    let path = if config.path.trim().is_empty() {
        "/".to_string()
    } else if config.path.starts_with('/') {
        config.path
    } else {
        format!("/{}", config.path)
    };
    Ok(XhttpConfigPayload {
        host: config.host,
        path,
        mode,
        headers: config.headers,
        x_padding_bytes: Some(XhttpRangePayload {
            from: padding.from,
            to: padding.to,
        }),
        no_grpc_header: config.no_grpc_header,
        no_sse_header: config.no_sse_header,
        sc_max_each_post_bytes: config.sc_max_each_post_bytes.map(|range| {
            XhttpRangePayload {
                from: range.from,
                to: range.to,
            }
        }),
        sc_min_posts_interval_ms: config.sc_min_posts_interval_ms.map(|range| {
            XhttpRangePayload {
                from: range.from,
                to: range.to,
            }
        }),
        sc_max_buffered_posts: 0,
        sc_stream_up_server_secs: None,
        xmux: None,
        download_settings: None,
        x_padding_obfs_mode: config.x_padding_obfs_mode,
        x_padding_key,
        x_padding_header,
        x_padding_placement: x_padding_placement.to_string(),
        x_padding_method: x_padding_method.to_string(),
        uplink_http_method: method,
        session_id_placement: session_placement.to_string(),
        session_id_key: session_key,
        seq_placement: seq_placement.to_string(),
        seq_key,
        uplink_data_placement: uplink_data_placement.to_string(),
        uplink_data_key,
        uplink_chunk_size: config.uplink_chunk_size.map(|range| XhttpRangePayload {
            from: range.from,
            to: range.to,
        }),
        server_max_header_bytes: 0,
        session_id_table: String::new(),
        session_id_length: None,
    })
}

fn encode_static_httpupgrade_config(
    mut config: StaticOutboundHttpUpgradeSettings,
) -> Result<HttpUpgradeConfigPayload, String> {
    for key in config.headers.keys() {
        if key.eq_ignore_ascii_case("host") {
            return Err(
                "HTTPUpgrade outbound headers can't contain Host; use host instead"
                    .into(),
            );
        }
    }
    let (path, ed) = normalize_websocket_path(&config.path)?;
    Ok(HttpUpgradeConfigPayload {
        host: config.host,
        path,
        header: std::mem::take(&mut config.headers),
        accept_proxy_protocol: config.accept_proxy_protocol,
        ed,
    })
}

fn normalize_websocket_path(path: &str) -> Result<(String, u32), String> {
    let path = if path.is_empty() { "/" } else { path };
    let Some((base, query)) = path.split_once('?') else {
        return Ok((path.to_string(), 0));
    };
    let mut ed = 0u32;
    let mut kept = Vec::new();
    for part in query.split('&') {
        if let Some((key, value)) = part.split_once('=')
            && key == "ed"
        {
            ed = value.parse::<u32>().unwrap_or_default();
            continue;
        }
        if !part.is_empty() {
            kept.push(part);
        }
    }
    let normalized = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    Ok((
        if normalized.is_empty() {
            "/".to_string()
        } else {
            normalized
        },
        ed,
    ))
}

fn encode_static_reality_config(
    config: StaticOutboundRealitySettings,
) -> Result<RealityConfigPayload, String> {
    let fingerprint = config.fingerprint.trim().to_ascii_lowercase();
    if !matches!(fingerprint.as_str(), "" | "chrome") {
        return Err(format!(
            "REALITY outbound fingerprint {} is not implemented; only chrome is supported",
            config.fingerprint
        ));
    }
    if !config.mldsa65_verify.trim().is_empty() {
        return Err(
            "REALITY outbound ML-DSA verification is not implemented yet".into(),
        );
    }
    if !config.master_key_log.trim().is_empty() {
        return Err("REALITY outbound masterKeyLog is not implemented yet".into());
    }
    if !config.spider_x.trim().is_empty() && config.spider_x.trim() != "/" {
        return Err(
            "REALITY outbound spiderX fallback crawling is not implemented; only '/' is accepted"
                .into(),
        );
    }
    let public_key_text = if config.public_key.trim().is_empty() {
        config.password.trim()
    } else {
        config.public_key.trim()
    };
    if public_key_text.is_empty() {
        return Err(
            "REALITY outbound requires publicKey (or legacy password)".into()
        );
    }
    let public_key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(public_key_text)
        .map_err(|error| format!("invalid REALITY outbound publicKey: {error}"))?;
    let public_key: [u8; 32] = public_key_bytes.try_into().map_err(|_| {
        "invalid REALITY outbound publicKey: decoded key must contain exactly 32 bytes"
            .to_string()
    })?;
    let short_id_text = config.short_id.trim();
    if short_id_text.len() > 16 || !short_id_text.len().is_multiple_of(2) {
        return Err("invalid REALITY outbound shortId length".into());
    }
    let mut short_id = [0u8; 8];
    for (index, chunk) in short_id_text.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk)
            .map_err(|_| "invalid REALITY outbound shortId".to_string())?;
        short_id[index] = u8::from_str_radix(text, 16)
            .map_err(|_| "invalid REALITY outbound shortId".to_string())?;
    }
    Ok(RealityConfigPayload {
        show: config.show,
        dest: String::new(),
        r#type: String::new(),
        xver: 0,
        server_names: Vec::new(),
        private_key: Vec::new(),
        min_client_ver: Vec::new(),
        max_client_ver: Vec::new(),
        max_time_diff: 0,
        short_ids: Vec::new(),
        mldsa65_seed: Vec::new(),
        fingerprint: if fingerprint.is_empty() {
            "chrome".to_string()
        } else {
            fingerprint
        },
        server_name: config.server_name,
        public_key: public_key.to_vec(),
        short_id: short_id.to_vec(),
        mldsa65_verify: Vec::new(),
        spider_x: if config.spider_x.trim().is_empty() {
            "/".to_string()
        } else {
            config.spider_x
        },
        spider_y: Vec::new(),
        master_key_log: String::new(),
    })
}

fn encode_static_tls_config(
    config: StaticOutboundTlsSettings,
) -> Result<TlsConfigPayload, String> {
    if config.allow_insecure {
        return Err(
            "TLS allowInsecure is removed by current Xray and is not accepted"
                .into(),
        );
    }
    let certificates = config
        .certificates
        .into_iter()
        .map(encode_static_tls_certificate)
        .collect::<Result<Vec<_>, _>>()?;
    if config.enable_session_resumption {
        return Err(
            "TLS enableSessionResumption is not implemented for outbound yet".into(),
        );
    }
    if !config.min_version.is_empty() || !config.max_version.is_empty() {
        return Err(
            "TLS minVersion/maxVersion are not implemented for outbound yet".into(),
        );
    }
    if !config.cipher_suites.is_empty() {
        return Err("TLS cipherSuites are not implemented for outbound yet".into());
    }
    if !config.fingerprint.is_empty() {
        return Err(
            "TLS fingerprint/uTLS is not implemented for outbound yet".into()
        );
    }
    if config.reject_unknown_sni {
        return Err(
            "TLS rejectUnknownSni is a server-side option and is not accepted here"
                .into(),
        );
    }
    if !config.master_key_log.is_empty()
        || !config.curve_preferences.is_empty()
        || !config.verify_peer_cert_by_name.is_empty()
        || !config.pinned_peer_cert_sha256.is_empty()
        || !config.ech_server_keys.is_empty()
        || !config.ech_config_list.is_empty()
    {
        return Err(
            "advanced TLS verification/fingerprint/ECH settings are not implemented for outbound yet"
                .into(),
        );
    }
    Ok(TlsConfigPayload {
        certificate: certificates,
        server_name: config.server_name,
        next_protocol: config.alpn,
        enable_session_resumption: false,
        disable_system_root: config.disable_system_root,
        min_version: String::new(),
        max_version: String::new(),
        cipher_suites: String::new(),
        fingerprint: String::new(),
        reject_unknown_sni: false,
        master_key_log: String::new(),
        curve_preferences: Vec::new(),
        verify_peer_cert_by_name: Vec::new(),
        ech_server_keys: Vec::new(),
        ech_config_list: String::new(),
        pinned_peer_cert_sha256: Vec::new(),
    })
}

fn encode_static_tls_certificate(
    certificate: StaticOutboundTlsCertificate,
) -> Result<TlsCertificatePayload, String> {
    if !certificate.key_file.trim().is_empty() || !certificate.key.is_empty() {
        return Err(
            "TLS outbound client certificates are not implemented; only usage=verify trust roots are supported"
                .into(),
        );
    }
    let usage = certificate.usage.trim().to_ascii_lowercase();
    if usage != "verify" {
        return Err(format!(
            "TLS outbound certificate usage {} is not implemented; only verify is supported",
            if usage.is_empty() {
                "encipherment"
            } else {
                usage.as_str()
            }
        ));
    }
    let certificate_bytes = if !certificate.certificate_file.trim().is_empty() {
        std::fs::read(certificate.certificate_file.trim()).map_err(|error| {
            format!(
                "failed to read outbound TLS certificate {}: {error}",
                certificate.certificate_file
            )
        })?
    } else if !certificate.certificate.is_empty() {
        certificate.certificate.join("\n").into_bytes()
    } else {
        return Err("TLS outbound verify certificate requires certificate or certificateFile".into());
    };
    Ok(TlsCertificatePayload {
        certificate: certificate_bytes,
        key: Vec::new(),
        usage: 1,
        certificate_path: String::new(),
        key_path: String::new(),
    })
}

fn encode_static_socks_config(
    mut config: StaticSocksClientConfig,
) -> Result<SocksClientConfigPayload, String> {
    let (server, user) = if let Some(address) = config.address.take() {
        if config.port == 0 {
            return Err("SOCKS outbound port must be between 1 and 65535".into());
        }
        let user = (!config.user.is_empty()).then_some(StaticSocksUserConfig {
            level: config.level,
            email: config.email,
            user: config.user,
            pass: config.pass,
        });
        (
            StaticSocksServerConfig {
                address,
                port: config.port,
                users: Vec::new(),
            },
            user,
        )
    } else {
        if config.servers.len() != 1 {
            return Err(
                "SOCKS settings servers must contain exactly one endpoint".into()
            );
        }
        let mut server = config.servers.remove(0);
        if server.port == 0 {
            return Err("SOCKS outbound port must be between 1 and 65535".into());
        }
        if server.users.len() > 1 {
            return Err(
                "SOCKS outbound server users must contain at most one member".into(),
            );
        }
        let user = server.users.pop();
        (server, user)
    };

    let address = encode_ip_or_domain(&server.address)?;
    let user = user.map(encode_static_socks_user);
    Ok(SocksClientConfigPayload {
        server: Some(SocksServerEndpointPayload {
            address: Some(address),
            port: u32::from(server.port),
            user,
        }),
    })
}

fn encode_static_vless_config(
    mut config: StaticVlessClientConfig,
) -> Result<VlessClientConfigPayload, String> {
    #[cfg(feature = "vless-reverse")]
    let reverse = if let Some(reverse) = config.reverse.take() {
        if config.address.is_none() {
            return Err(
                "VLESS outbound reverse requires simplified settings with address/port/id"
                    .into(),
            );
        }
        if reverse.tag.is_empty() {
            return Err("VLESS reverse tag cannot be empty".into());
        }
        let sniffing = reverse
            .sniffing
            .map(encode_static_reverse_sniffing)
            .transpose()?;
        let site_to_site_json = reverse
            .site_to_site
            .map(|config| {
                let config: SiteToSiteConfig = serde_json::from_value(config)
                    .map_err(|error| {
                        format!("invalid VLESS Reverse siteToSite config: {error}")
                    })?;
                SiteToSitePolicy::compile(&config).map_err(|error| {
                    format!("invalid VLESS Reverse siteToSite: {error}")
                })?;
                serde_json::to_string(&config).map_err(|error| {
                    format!("failed to encode VLESS Reverse siteToSite: {error}")
                })
            })
            .transpose()?
            .unwrap_or_default();
        if reverse.max_active_sessions == Some(0) {
            return Err(
                "VLESS Reverse maxActiveSessions must be greater than zero".into()
            );
        }
        if reverse
            .max_active_sessions
            .is_some_and(|limit| limit > tokio::sync::Semaphore::MAX_PERMITS)
        {
            return Err(format!(
                "VLESS Reverse maxActiveSessions cannot exceed {}",
                tokio::sync::Semaphore::MAX_PERMITS
            ));
        }
        Some(VlessReversePayload {
            tag: reverse.tag,
            sniffing,
            site_to_site_json,
            max_active_sessions: reverse
                .max_active_sessions
                .map(|limit| {
                    u64::try_from(limit).map_err(|_| {
                        "VLESS Reverse maxActiveSessions is out of range".to_string()
                    })
                })
                .transpose()?,
        })
    } else {
        None
    };

    #[cfg(not(feature = "vless-reverse"))]
    if let Some(reverse) = config.reverse.as_ref() {
        let _ = (
            &reverse.tag,
            &reverse.sniffing,
            &reverse.site_to_site,
            &reverse.max_active_sessions,
        );
        return Err(
            "VLESS outbound reverse requires the vless-reverse feature".into()
        );
    }

    let (server, user) = if let Some(address) = config.address.take() {
        if config.port == 0 {
            return Err("VLESS outbound port must be between 1 and 65535".into());
        }
        (
            StaticVlessServerConfig {
                address,
                port: config.port,
                users: Vec::new(),
            },
            StaticVlessUserConfig {
                level: config.level,
                email: config.email,
                id: config.id,
                flow: config.flow,
                encryption: config.encryption,
                reverse: None,
            },
        )
    } else {
        if config.vnext.len() != 1 {
            return Err(
                "VLESS settings vnext must contain exactly one endpoint".into()
            );
        }
        let mut server = config.vnext.remove(0);
        if server.port == 0 {
            return Err("VLESS outbound port must be between 1 and 65535".into());
        }
        if server.users.len() != 1 {
            return Err(
                "VLESS outbound vnext users must contain exactly one member".into(),
            );
        }
        let user = server.users.remove(0);
        (server, user)
    };

    if user.reverse.is_some() {
        return Err(
            "VLESS users: please use simplified outbound settings to use reverse"
                .into(),
        );
    }

    if !user.flow.trim().is_empty() {
        return Err(format!(
            "VLESS outbound flow {} is not implemented yet; only empty flow is supported",
            user.flow
        ));
    }
    if !user.encryption.trim().eq_ignore_ascii_case("none") {
        return Err(format!(
            "VLESS outbound encryption must be none, got {}",
            user.encryption
        ));
    }
    parse_xray_uuid(&user.id)?;

    let account = VlessAccountPayload {
        id: user.id,
        flow: user.flow,
        encryption: user.encryption,
        #[cfg(feature = "vless-reverse")]
        reverse,
        #[cfg(not(feature = "vless-reverse"))]
        reverse: None,
    };
    Ok(VlessClientConfigPayload {
        vnext: Some(SocksServerEndpointPayload {
            address: Some(encode_ip_or_domain(&server.address)?),
            port: u32::from(server.port),
            user: Some(OutboundUserPayload {
                level: user.level,
                email: user.email,
                account: Some(TypedMessagePayload {
                    r#type: TYPE_PROXY_VLESS_ACCOUNT.to_string(),
                    value: account.encode_to_vec(),
                }),
            }),
        }),
    })
}

#[cfg(feature = "vless-reverse")]
fn encode_static_reverse_sniffing(
    config: StaticVlessReverseSniffingConfig,
) -> Result<VlessReverseSniffingPayload, String> {
    if config.metadata_only {
        return Err(
            "VLESS outbound reverse sniffing metadataOnly is not implemented yet"
                .into(),
        );
    }

    let destination_override = config
        .dest_override
        .into_iter()
        .map(|protocol| match protocol.trim().to_ascii_lowercase().as_str() {
            "http" => Ok("http".to_string()),
            "tls" | "https" | "ssl" => Ok("tls".to_string()),
            "quic" => Ok("quic".to_string()),
            "fakedns" | "fakedns+others" => Err(
                "VLESS outbound reverse sniffing FakeDNS override is not implemented yet"
                    .to_string(),
            ),
            _ => Err(format!(
                "VLESS outbound reverse sniffing has unknown destOverride protocol {protocol:?}"
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;

    let domains_excluded = config
        .domains_excluded
        .into_iter()
        .map(encode_reverse_domain_rule)
        .collect::<Result<Vec<_>, _>>()?;
    let ips_excluded = config
        .ips_excluded
        .into_iter()
        .map(encode_reverse_ip_rule)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(VlessReverseSniffingPayload {
        enabled: config.enabled,
        destination_override,
        domains_excluded,
        metadata_only: false,
        route_only: config.route_only,
        ips_excluded,
    })
}

#[cfg(feature = "vless-reverse")]
fn encode_reverse_domain_rule(
    mut rule: String,
) -> Result<crate::geodata::proto::DomainRule, String> {
    use crate::geodata::proto::{
        Domain, DomainRule, GeoSiteRule, domain, domain_rule,
    };

    if let Some(rest) = rule.strip_prefix("geosite:") {
        rule = format!("ext:geosite.dat:{rest}");
    }
    for prefix in ["ext:", "ext-domain:", "ext-site:"] {
        if let Some(rest) = rule.strip_prefix(prefix) {
            let (file, code_attrs) = rest.split_once(':').ok_or_else(|| {
                format!(
                    "illegal reverse sniffing domain rule {rule:?}: syntax error"
                )
            })?;
            if file.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty file"
                ));
            }
            if code_attrs.ends_with('@') || code_attrs.contains("@@") {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty attr"
                ));
            }
            let (code, attrs) =
                code_attrs.split_once('@').unwrap_or((code_attrs, ""));
            if code.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty code"
                ));
            }
            return Ok(DomainRule {
                value: Some(domain_rule::Value::Geosite(GeoSiteRule {
                    file: file.to_string(),
                    code: code.to_ascii_uppercase(),
                    attrs: attrs.to_ascii_lowercase(),
                })),
            });
        }
    }

    let (rule_type, value) = if let Some(value) = rule.strip_prefix("regexp:") {
        (domain::Type::Regex, value.to_string())
    } else if let Some(value) = rule.strip_prefix("domain:") {
        (domain::Type::Domain, value.to_string())
    } else if let Some(value) = rule.strip_prefix("full:") {
        (domain::Type::Full, value.to_string())
    } else if let Some(value) = rule.strip_prefix("keyword:") {
        (domain::Type::Substr, value.to_string())
    } else if let Some(value) = rule.strip_prefix("dotless:") {
        if value.contains('.') {
            return Err(format!(
                "illegal reverse sniffing domain rule {rule:?}: dotless substring contains a dot"
            ));
        }
        (
            domain::Type::Regex,
            if value.is_empty() {
                "^[^.]*$".to_string()
            } else {
                format!("^[^.]*{value}[^.]*$")
            },
        )
    } else {
        (domain::Type::Substr, rule)
    };

    Ok(DomainRule {
        value: Some(domain_rule::Value::Custom(Domain {
            r#type: rule_type as i32,
            value,
            attribute: Vec::new(),
        })),
    })
}

#[cfg(feature = "vless-reverse")]
fn encode_reverse_ip_rule(
    mut rule: String,
) -> Result<crate::geodata::proto::IpRule, String> {
    use crate::geodata::proto::{Cidr, CidrRule, GeoIpRule, IpRule, ip_rule};

    let mut reverse_match = false;
    while let Some(rest) = rule.strip_prefix('!') {
        reverse_match = !reverse_match;
        rule = rest.to_string();
    }
    if let Some(rest) = rule.strip_prefix("geoip:") {
        rule = format!("ext:geoip.dat:{rest}");
    }
    for prefix in ["ext:", "ext-ip:"] {
        if let Some(rest) = rule.strip_prefix(prefix) {
            let (file, mut code) = rest.split_once(':').ok_or_else(|| {
                format!("illegal reverse sniffing IP rule {rule:?}: syntax error")
            })?;
            if file.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing IP rule {rule:?}: empty file"
                ));
            }
            while let Some(rest) = code.strip_prefix('!') {
                reverse_match = !reverse_match;
                code = rest;
            }
            if code.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing IP rule {rule:?}: empty code"
                ));
            }
            return Ok(IpRule {
                value: Some(ip_rule::Value::Geoip(GeoIpRule {
                    file: file.to_string(),
                    code: code.to_ascii_uppercase(),
                    reverse_match,
                })),
            });
        }
    }

    let (ip_text, prefix_text) = rule
        .split_once('/')
        .map_or((rule.as_str(), None), |(ip, prefix)| (ip, Some(prefix)));
    let ip = ip_text.parse::<std::net::IpAddr>().map_err(|_| {
        format!("illegal reverse sniffing IP rule {rule:?}: invalid IP address")
    })?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        Some(prefix) => prefix.parse::<u32>().map_err(|_| {
            format!("illegal reverse sniffing IP rule {rule:?}: invalid CIDR prefix")
        })?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(format!(
            "illegal reverse sniffing IP rule {rule:?}: CIDR prefix {prefix} exceeds {max_prefix}"
        ));
    }
    let ip = match ip {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Ok(IpRule {
        value: Some(ip_rule::Value::Custom(CidrRule {
            cidr: Some(Cidr { ip, prefix }),
            reverse_match,
        })),
    })
}

fn encode_static_trojan_config(
    mut config: StaticTrojanClientConfig,
) -> Result<TrojanClientConfigPayload, String> {
    let server = if let Some(address) = config.address.take() {
        StaticTrojanServerConfig {
            address,
            port: config.port,
            level: config.level,
            email: config.email,
            password: config.password,
            flow: config.flow,
        }
    } else {
        if config.servers.len() != 1 {
            return Err(
                "Trojan settings servers must contain exactly one endpoint".into()
            );
        }
        config.servers.remove(0)
    };
    if server.port == 0 {
        return Err("Trojan outbound port must be between 1 and 65535".into());
    }
    if server.password.is_empty() {
        return Err("Trojan outbound password is required".into());
    }
    if !server.flow.is_empty() {
        return Err(
            "Trojan outbound flow is removed by current Xray and must be empty"
                .into(),
        );
    }
    Ok(TrojanClientConfigPayload {
        server: Some(SocksServerEndpointPayload {
            address: Some(encode_ip_or_domain(&server.address)?),
            port: u32::from(server.port),
            user: Some(OutboundUserPayload {
                level: server.level,
                email: server.email,
                account: Some(TypedMessagePayload {
                    r#type: TYPE_PROXY_TROJAN_ACCOUNT.to_string(),
                    value: TrojanAccountPayload {
                        password: server.password,
                    }
                    .encode_to_vec(),
                }),
            }),
        }),
    })
}

fn encode_ip_or_domain(value: &str) -> Result<IpOrDomainPayload, String> {
    let address = Address::from(value)
        .map_err(|error| format!("invalid outbound address {value}: {error}"))?;
    let address = match address {
        Address::Ipv4(ip) => ip_or_domain_payload::Address::Ip(ip.octets().to_vec()),
        Address::Ipv6(ip) => ip_or_domain_payload::Address::Ip(ip.octets().to_vec()),
        Address::Hostname(domain) => ip_or_domain_payload::Address::Domain(domain),
    };
    Ok(IpOrDomainPayload {
        address: Some(address),
    })
}

pub(crate) fn parse_xray_uuid(value: &str) -> Result<[u8; 16], String> {
    let text = value.as_bytes();
    if text.len() < 32 || text.len() > 36 {
        if text.is_empty() || text.len() > 30 {
            return Err("invalid VLESS UUID".to_string());
        }
        let mut input = [0u8; 16].to_vec();
        input.extend_from_slice(text);
        let digest = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            &input,
        );
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&digest.as_ref()[..16]);
        uuid[6] = (uuid[6] & 0x0f) | (5 << 4);
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        return Ok(uuid);
    }

    let mut uuid = [0u8; 16];
    let mut source = text;
    let mut offset = 0usize;
    for group_len in [8usize, 4, 4, 4, 12] {
        if source.first() == Some(&b'-') {
            source = &source[1..];
        }
        // from_str_radix also accepts a leading '+', unlike Go's hex.Decode.
        if source.len() < group_len
            || !source[..group_len].iter().all(u8::is_ascii_hexdigit)
        {
            return Err("invalid VLESS UUID".to_string());
        }
        for pair in source[..group_len].as_chunks::<2>().0 {
            let encoded = std::str::from_utf8(pair)
                .map_err(|_| "invalid VLESS UUID".to_string())?;
            uuid[offset] = u8::from_str_radix(encoded, 16)
                .map_err(|_| "invalid VLESS UUID".to_string())?;
            offset += 1;
        }
        source = &source[group_len..];
    }
    Ok(uuid)
}

fn encode_static_socks_user(user: StaticSocksUserConfig) -> OutboundUserPayload {
    let account = SocksAccountPayload {
        username: user.user,
        password: user.pass,
    };
    OutboundUserPayload {
        level: user.level,
        email: user.email,
        account: Some(TypedMessagePayload {
            r#type: TYPE_PROXY_SOCKS_ACCOUNT.to_string(),
            value: account.encode_to_vec(),
        }),
    }
}
