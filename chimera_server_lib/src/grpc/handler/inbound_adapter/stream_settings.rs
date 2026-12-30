use super::*;

impl HandlerServiceImpl {
    pub(in crate::grpc::handler) fn xhttp_settings_json(
        config: XhttpConfigPayload,
    ) -> serde_json::Value {
        fn range_value(range: XhttpRangePayload) -> serde_json::Value {
            serde_json::json!({ "from": range.from, "to": range.to })
        }

        let mut settings = serde_json::Map::new();
        if !config.host.is_empty() {
            settings.insert("host".to_string(), config.host.into());
        }
        if !config.path.is_empty() {
            settings.insert("path".to_string(), config.path.into());
        }
        if !config.mode.is_empty() {
            settings.insert("mode".to_string(), config.mode.into());
        }
        if !config.headers.is_empty() {
            settings
                .insert("headers".to_string(), serde_json::json!(config.headers));
        }
        if let Some(range) = config.x_padding_bytes {
            settings.insert("xPaddingBytes".to_string(), range_value(range));
        }
        if config.no_grpc_header {
            settings.insert("noGRPCHeader".to_string(), true.into());
        }
        if config.no_sse_header {
            settings.insert("noSSEHeader".to_string(), true.into());
        }
        if let Some(range) = config.sc_max_each_post_bytes {
            settings.insert("scMaxEachPostBytes".to_string(), range_value(range));
        }
        if let Some(range) = config.sc_min_posts_interval_ms {
            settings.insert("scMinPostsIntervalMs".to_string(), range_value(range));
        }
        if config.sc_max_buffered_posts != 0 {
            settings.insert(
                "scMaxBufferedPosts".to_string(),
                config.sc_max_buffered_posts.into(),
            );
        }
        if let Some(range) = config.sc_stream_up_server_secs {
            settings.insert("scStreamUpServerSecs".to_string(), range_value(range));
        }
        if let Some(xmux) = config.xmux {
            let mut xmux_settings = serde_json::Map::new();
            if let Some(range) = xmux.max_concurrency {
                xmux_settings
                    .insert("maxConcurrency".to_string(), range_value(range));
            }
            if let Some(range) = xmux.max_connections {
                xmux_settings
                    .insert("maxConnections".to_string(), range_value(range));
            }
            if !xmux_settings.is_empty() {
                settings.insert("xmux".to_string(), xmux_settings.into());
            }
        }
        if config.download_settings.is_some() {
            settings.insert("downloadSettings".to_string(), serde_json::json!({}));
        }
        if config.x_padding_obfs_mode {
            settings.insert("xPaddingObfsMode".to_string(), true.into());
        }
        for (key, value) in [
            ("xPaddingKey", config.x_padding_key),
            ("xPaddingHeader", config.x_padding_header),
            ("xPaddingPlacement", config.x_padding_placement),
            ("xPaddingMethod", config.x_padding_method),
            ("uplinkHTTPMethod", config.uplink_http_method),
            ("sessionIDPlacement", config.session_id_placement),
            ("sessionIDKey", config.session_id_key),
            ("seqPlacement", config.seq_placement),
            ("seqKey", config.seq_key),
            ("uplinkDataPlacement", config.uplink_data_placement),
            ("uplinkDataKey", config.uplink_data_key),
            ("sessionIDTable", config.session_id_table),
        ] {
            if !value.is_empty() {
                settings.insert(key.to_string(), value.into());
            }
        }
        if let Some(range) = config.uplink_chunk_size {
            settings.insert("uplinkChunkSize".to_string(), range_value(range));
        }
        if config.server_max_header_bytes != 0 {
            settings.insert(
                "serverMaxHeaderBytes".to_string(),
                config.server_max_header_bytes.into(),
            );
        }
        if let Some(range) = config.session_id_length {
            settings.insert("sessionIDLength".to_string(), range_value(range));
        }
        serde_json::Value::Object(settings)
    }

    /// Translate the selected protobuf transport into the same literal model
    /// as file configuration. The common builder owns all runtime wrappers.
    pub(super) fn receiver_stream(
        &self,
        wire: Option<StreamConfigPayload>,
        receive_original: bool,
    ) -> Result<Option<crate::config::StreamSettings>, Status> {
        if wire.is_none() && !receive_original {
            return Ok(None);
        }
        let wire = wire.unwrap_or_default();
        if !wire.tcp_masks.is_empty() || !wire.udp_masks.is_empty() {
            return Err(Status::invalid_argument(
                "AddInbound finalmask chains are unsupported",
            ));
        }
        let network = canonical_network(&wire.protocol_name);
        let mut stream = crate::config::StreamSettings {
            network: network.to_owned(),
            sockopt: socket_settings(wire.socket_settings, receive_original)?,
            ..Default::default()
        };
        let selected = wire
            .transport_settings
            .iter()
            .find(|item| canonical_network(&item.protocol_name) == network);
        let settings = selected
            .map(|item| {
                item.settings.as_ref().ok_or_else(|| {
                    Status::invalid_argument(
                        "missing selected transport settings payload",
                    )
                })
            })
            .transpose()?;
        match network {
            "tcp" => {
                let raw: RawConfigPayload = self.transport_or_default(
                    settings,
                    &[
                        "xray.transport.internet.raw.Config",
                        "xray.transport.internet.tcp.Config",
                        "v2ray.core.transport.internet.tcp.Config",
                    ],
                    "raw",
                )?;
                if raw.header_settings.as_ref().is_some_and(|item| {
                    !matches!(
                        Self::parse_typed_message_type(item),
                        "xray.transport.internet.headers.noop.ConnectionConfig"
                            | "xray.transport.internet.headers.noop.Config"
                    )
                }) {
                    return Err(Status::invalid_argument(
                        "AddInbound raw header settings are unsupported",
                    ));
                }
                stream.raw_settings = Some(crate::config::RawSettings {
                    accept_proxy_protocol: raw.accept_proxy_protocol,
                    header: None,
                });
            }
            "kcp" => {
                if let Some(value) = settings {
                    let kcp: KcpConfigPayload = self.decode_typed_message(
                        value,
                        &["xray.transport.internet.kcp.Config"],
                        "kcp",
                    )?;
                    stream.kcp_settings = Some(crate::config::KcpSettings {
                        mtu: Some(kcp.mtu),
                        tti: Some(kcp.tti),
                        uplink_capacity: Some(kcp.uplink_capacity),
                        downlink_capacity: Some(kcp.downlink_capacity),
                        cwnd_multiplier: Some(kcp.cwnd_multiplier),
                        max_sending_window: Some(kcp.max_sending_window),
                        ..Default::default()
                    });
                }
            }
            #[cfg(feature = "ws")]
            "ws" => {
                let ws: WebsocketConfigPayload = self.transport_or_default(
                    settings,
                    &[
                        TYPE_TRANSPORT_WEBSOCKET_CONFIG,
                        TYPE_TRANSPORT_WEBSOCKET_CONFIG_V2RAY,
                    ],
                    "websocket",
                )?;
                stream.ws_settings = Some(crate::config::WsSettings {
                    host: nonempty(ws.host),
                    path: nonempty(ws.path),
                    headers: ws.header,
                    heartbeat_period: ws.heartbeat_period,
                    accept_proxy_protocol: ws.accept_proxy_protocol,
                });
            }
            #[cfg(feature = "httpupgrade")]
            "httpupgrade" => {
                let upgrade: HttpUpgradeConfigPayload = self.transport_or_default(
                    settings,
                    &[
                        TYPE_TRANSPORT_HTTPUPGRADE_CONFIG,
                        TYPE_TRANSPORT_HTTPUPGRADE_CONFIG_V2RAY,
                    ],
                    "httpupgrade",
                )?;
                stream.httpupgrade_settings =
                    Some(crate::config::HttpUpgradeSettings {
                        host: nonempty(upgrade.host),
                        path: nonempty(upgrade.path),
                        header: upgrade.header,
                        ed: upgrade.ed,
                        accept_proxy_protocol: upgrade.accept_proxy_protocol,
                    });
            }
            #[cfg(feature = "grpc_transport")]
            "grpc" => {
                let grpc: GrpcConfigPayload = self.transport_or_default(
                    settings,
                    &[TYPE_TRANSPORT_GRPC_CONFIG, TYPE_TRANSPORT_GRPC_CONFIG_V2RAY],
                    "grpc",
                )?;
                stream.grpc_settings = Some(crate::config::GrpcSettings {
                    service_name: nonempty(grpc.service_name),
                    multi_mode: grpc.multi_mode,
                    authority: nonempty(grpc.authority),
                    idle_timeout: grpc.idle_timeout.max(0) as u32,
                    health_check_timeout: grpc.health_check_timeout.max(0) as u32,
                    initial_windows_size: grpc.initial_windows_size.max(0) as u32,
                    permit_without_stream: grpc.permit_without_stream,
                });
            }
            "xhttp" => {
                let config: XhttpConfigPayload = self.transport_or_default(
                    settings,
                    &[
                        TYPE_TRANSPORT_XHTTP_CONFIG,
                        TYPE_TRANSPORT_XHTTP_CONFIG_V2RAY,
                    ],
                    "xhttp",
                )?;
                stream.xhttp_settings = Some(
                    serde_json::from_value(Self::xhttp_settings_json(config))
                        .map_err(|_| {
                            Status::invalid_argument(
                                "invalid xhttp transport settings",
                            )
                        })?,
                );
                stream.final_mask =
                    wire.quic_params.map(quic_settings).transpose()?;
            }
            _ => {
                return Err(Status::invalid_argument(
                    "unsupported network or missing compiled transport for AddInbound",
                ));
            }
        }
        // The official CLI writes a case-sensitive protobuf type name.
        // Legacy panels also send the short names tls/reality.
        let selected = wire.security_type.trim().trim_start_matches('.');
        if (selected.is_empty() || selected.eq_ignore_ascii_case("none"))
            && !wire.security_settings.is_empty()
        {
            return Err(Status::invalid_argument(
                "security settings require an explicit security type",
            ));
        }
        match selected {
            "" | "none" => {}
            #[cfg(feature = "tls")]
            name if name.eq_ignore_ascii_case("tls")
                || matches!(
                    name,
                    TYPE_TRANSPORT_TLS_CONFIG | TYPE_TRANSPORT_TLS_CONFIG_V2RAY
                ) =>
            {
                let kinds =
                    [TYPE_TRANSPORT_TLS_CONFIG, TYPE_TRANSPORT_TLS_CONFIG_V2RAY];
                let tls: TlsConfigPayload = self.selected_security(
                    &wire.security_settings,
                    selected,
                    &kinds,
                )?;
                stream.security = Some("tls".into());
                stream.tls_settings = Some(tls_settings(tls)?);
            }
            #[cfg(feature = "reality")]
            name if name.eq_ignore_ascii_case("reality")
                || name == TYPE_TRANSPORT_REALITY_CONFIG =>
            {
                let reality: RealityConfigPayload = self.selected_security(
                    &wire.security_settings,
                    selected,
                    &[TYPE_TRANSPORT_REALITY_CONFIG],
                )?;
                stream.security = Some("reality".into());
                stream.reality_settings = Some(reality_settings(reality)?);
            }
            _ if selected.eq_ignore_ascii_case("none") => {}
            _ => {
                return Err(Status::invalid_argument(
                    "unsupported inbound security or missing security feature for AddInbound",
                ));
            }
        }
        Ok(Some(stream))
    }

    fn transport_or_default<T: Message + Default>(
        &self,
        item: Option<&proto::xray::common::serial::TypedMessage>,
        kinds: &[&str],
        label: &str,
    ) -> Result<T, Status> {
        item.map(|value| self.decode_typed_message(value, kinds, label))
            .unwrap_or_else(|| Ok(T::default()))
    }

    #[cfg(any(feature = "tls", feature = "reality"))]
    fn selected_security<T: Message + Default>(
        &self,
        values: &[proto::xray::common::serial::TypedMessage],
        requested: &str,
        kinds: &[&str],
    ) -> Result<T, Status> {
        let item = values
            .iter()
            .find(|item| {
                let name = Self::parse_typed_message_type(item);
                if kinds.contains(&requested) {
                    name == requested
                } else {
                    kinds.contains(&name)
                }
            })
            .ok_or_else(|| {
                Status::invalid_argument("selected security settings are missing")
            })?;
        self.decode_typed_message(item, kinds, "inbound security")
    }
}

fn canonical_network(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "grpc" => "grpc",
        "httpupgrade" => "httpupgrade",
        "splithttp" | "xhttp" => "xhttp",
        "kcp" | "mkcp" => "kcp",
        _ => "unsupported",
    }
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn quic_settings(
    value: QuicParamsPayload,
) -> Result<crate::config::FinalMaskSettings, Status> {
    use crate::config::{FinalMaskQuicParams, FinalMaskSettings};
    if value.disable_gso
        || value.disable_stateless_reset
        || value.disable_chrome_parrot
        || value.brutal_disable_loss_compensation
    {
        return Err(Status::invalid_argument(
            "unavailable XHTTP QUIC transport option",
        ));
    }
    let rate = |bytes: u64| {
        if bytes == 0 {
            return Ok(String::new());
        }
        bytes
            .checked_mul(8)
            .map(|n| format!("{n}bps"))
            .ok_or_else(|| Status::invalid_argument("QUIC bandwidth out of range"))
    };
    Ok(FinalMaskSettings {
        quic_params: Some(FinalMaskQuicParams {
            congestion: value.congestion,
            bbr_profile: value.bbr_profile,
            brutal_up: rate(value.brutal_up)?,
            brutal_down: rate(value.brutal_down)?,
            init_stream_receive_window: value.init_stream_receive_window,
            max_stream_receive_window: value.max_stream_receive_window,
            init_connection_receive_window: value.init_connection_receive_window,
            max_connection_receive_window: value.max_connection_receive_window,
            max_idle_timeout: value.max_idle_timeout,
            keep_alive_period: value.keep_alive_period,
            max_incoming_streams: value.max_incoming_streams,
            disable_path_mtu_discovery: value.disable_path_mtu_discovery,
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn socket_settings(
    wire: Option<SocketConfigPayload>,
    original: bool,
) -> Result<Option<crate::config::SocketSettings>, Status> {
    use crate::config::{CustomSockoptConfig, SocketSettings, TcpFastOpenValue};
    if wire.is_none() && !original {
        return Ok(None);
    }
    let wire = wire.unwrap_or_default();
    if wire.penetrate {
        return Err(Status::invalid_argument(
            "sockopt.penetrate is unsupported for AddInbound",
        ));
    }
    let tproxy = match wire.tproxy {
        0 if !original => "",
        0 | 2 => "redirect",
        1 => "tproxy",
        _ => return Err(Status::invalid_argument("invalid sockopt.tproxy")),
    };
    Ok(Some(SocketSettings {
        accept_proxy_protocol: wire.accept_proxy_protocol,
        trusted_x_forwarded_for: wire.trusted_x_forwarded_for,
        tcp_fast_open: (wire.tfo != 0)
            .then_some(TcpFastOpenValue::Number(wire.tfo.into())),
        tproxy: tproxy.to_owned(),
        receive_original_dest_address: original
            || wire.receive_original_dest_address,
        tcp_keep_alive_interval: wire.tcp_keep_alive_interval,
        tcp_keep_alive_idle: wire.tcp_keep_alive_idle,
        tcp_user_timeout: wire.tcp_user_timeout,
        tcp_congestion: nonempty(wire.tcp_congestion),
        tcp_window_clamp: wire.tcp_window_clamp,
        tcp_max_seg: wire.tcp_max_seg,
        tcp_mptcp: wire.tcp_mptcp,
        v6only: wire.v6only,
        interface: wire.interface,
        mark: wire.mark,
        custom_sockopt: wire
            .custom_sockopt
            .into_iter()
            .map(|entry| CustomSockoptConfig {
                system: entry.system,
                network: entry.network,
                level: entry.level,
                opt: entry.opt,
                value: entry.value,
                value_type: entry.value_type,
            })
            .collect(),
        ..Default::default()
    }))
}

#[cfg(feature = "tls")]
fn tls_settings(
    wire: TlsConfigPayload,
) -> Result<crate::config::TlsSettings, Status> {
    use crate::config::{Certificate, TlsSettings};
    if !wire.master_key_log.is_empty()
        || !wire.ech_server_keys.is_empty()
        || !wire.curve_preferences.is_empty()
        || !wire.cipher_suites.is_empty()
        || !wire.verify_peer_cert_by_name.is_empty()
        || !wire.pinned_peer_cert_sha256.is_empty()
        || wire.use_system_ca
        || wire.disable_system_root
    {
        return Err(Status::invalid_argument(
            "unsupported TLS key logging, ECH, verification or cipher settings for AddInbound",
        ));
    }
    fn pem(bytes: Vec<u8>) -> Result<Vec<String>, Status> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| Status::invalid_argument("invalid TLS PEM encoding"))?;
        Ok(vec![text])
    }
    let certificates = wire
        .certificate
        .into_iter()
        .map(|entry| {
            let usage = match entry.usage {
                0 => "encipherment",
                1 => "verify",
                2 => "issue",
                _ => {
                    return Err(Status::invalid_argument(
                        "unrecognized TLS certificate usage",
                    ));
                }
            };
            if entry.ocsp_stapling != 0 || entry.build_chain {
                return Err(Status::invalid_argument(
                    "unsupported TLS OCSP or chain construction for AddInbound",
                ));
            }
            Ok(Certificate {
                // xray api adi reads PEM on the control host before sending it.
                // Its original paths may be absent or unrelated on the server.
                // Legacy panels can still submit paths without inline bytes.
                certificate_file: if entry.certificate.is_empty() {
                    nonempty(entry.certificate_path)
                } else {
                    None
                },
                key_file: if entry.key.is_empty() {
                    nonempty(entry.key_path)
                } else {
                    None
                },
                certificate: pem(entry.certificate)?,
                key: pem(entry.key)?,
                usage: Some(usage.into()),
                one_time_loading: Some(entry.one_time_loading),
                ocsp_stapling: None,
                build_chain: None,
            })
        })
        .collect::<Result<Vec<_>, Status>>()?;
    Ok(TlsSettings {
        certificates,
        alpn: wire.next_protocol,
        enable_session_resumption: Some(wire.enable_session_resumption),
        reject_unknown_sni: Some(wire.reject_unknown_sni),
        min_version: nonempty(wire.min_version),
        max_version: nonempty(wire.max_version),
        server_name: nonempty(wire.server_name),
        disable_system_root: None,
        ..Default::default()
    })
}

#[cfg(feature = "reality")]
fn reality_settings(
    wire: RealityConfigPayload,
) -> Result<crate::config::RealitySettings, Status> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    if !matches!(wire.r#type.as_str(), "" | "tcp") || wire.xver != 0 {
        return Err(Status::invalid_argument(
            "REALITY AddInbound requires a TCP target and xver=0",
        ));
    }
    if !wire.master_key_log.is_empty()
        || !wire.mldsa65_seed.is_empty()
        || [wire.limit_fallback_upload, wire.limit_fallback_download]
            .into_iter()
            .flatten()
            .any(|v| v != FallbackLimitPayload::default())
    {
        return Err(Status::invalid_argument(
            "unsupported REALITY mldsa65Seed, fallback limit or key logging",
        ));
    }
    if !wire.fingerprint.is_empty()
        || !wire.server_name.is_empty()
        || !wire.public_key.is_empty()
        || !wire.short_id.is_empty()
        || !wire.mldsa65_verify.is_empty()
        || !wire.spider_x.is_empty()
        || !wire.spider_y.is_empty()
    {
        return Err(Status::invalid_argument(
            "REALITY client settings are invalid for AddInbound",
        ));
    }
    if wire.private_key.len() != 32 {
        return Err(Status::invalid_argument(
            "invalid REALITY private key or short ID length",
        ));
    }
    fn version(bytes: &[u8]) -> Result<Option<String>, Status> {
        match bytes {
            [] => Ok(None),
            [a, b, c] => Ok(Some(format!("{a}.{b}.{c}"))),
            _ => Err(Status::invalid_argument(
                "REALITY version requires 3 components",
            )),
        }
    }
    Ok(crate::config::RealitySettings {
        server_names: wire.server_names,
        private_key: URL_SAFE_NO_PAD.encode(wire.private_key),
        short_ids: wire
            .short_ids
            .into_iter()
            .map(|id| {
                let bytes = id.try_into().map_err(|_| {
                    Status::invalid_argument("invalid REALITY short ID length")
                })?;
                Ok(format!("{:016x}", u64::from_be_bytes(bytes)))
            })
            .collect::<Result<_, Status>>()?,
        dest: wire.dest,
        cipher_suites: Vec::new(),
        max_time_diff: Some(wire.max_time_diff),
        min_client_ver: version(&wire.min_client_ver)?,
        max_client_ver: version(&wire.max_client_ver)?,
        fingerprint: None,
        public_key: None,
        spider_x: None,
        show: Some(wire.show),
        ..Default::default()
    })
}
