use super::*;

impl HandlerServiceImpl {
    pub(super) fn parse_add_outbound(
        &self,
        outbound: proto::xray::core::OutboundHandlerConfig,
    ) -> Result<OutboundSummary, Status> {
        if !outbound.tag.is_empty() && outbound.tag.trim().is_empty() {
            return Err(Status::invalid_argument(
                "outbound tag cannot be whitespace",
            ));
        }
        let proxy_settings = outbound.proxy_settings.as_ref().ok_or_else(|| {
            Status::invalid_argument("outbound.proxy_settings is required")
        })?;
        let protocol = match Self::parse_typed_message_type(proxy_settings) {
            TYPE_PROXY_FREEDOM_CONFIG | TYPE_PROXY_FREEDOM_CONFIG_V2RAY => {
                let config = self.decode_typed_message::<FreedomConfigPayload>(
                    proxy_settings,
                    &[TYPE_PROXY_FREEDOM_CONFIG, TYPE_PROXY_FREEDOM_CONFIG_V2RAY],
                    "outbound proxy settings",
                )?;
                if config.proxy_protocol > 2 {
                    return Err(Status::invalid_argument(
                        "freedom outbound proxyProtocol must be 0, 1, or 2",
                    ));
                }
                "freedom"
            }
            TYPE_PROXY_SOCKS_CLIENT_CONFIG
            | TYPE_PROXY_SOCKS_CLIENT_CONFIG_V2RAY => {
                let config = self.decode_typed_message::<SocksClientConfigPayload>(
                    proxy_settings,
                    &[
                        TYPE_PROXY_SOCKS_CLIENT_CONFIG,
                        TYPE_PROXY_SOCKS_CLIENT_CONFIG_V2RAY,
                    ],
                    "socks outbound proxy settings",
                )?;
                let server = config.server.ok_or_else(|| {
                    Status::invalid_argument(
                        "socks outbound requires a server endpoint",
                    )
                })?;
                let _ = self.parse_address(server.address)?;
                if !(1..=u32::from(u16::MAX)).contains(&server.port) {
                    return Err(Status::invalid_argument(
                        "socks outbound server port must be between 1 and 65535",
                    ));
                }
                "socks"
            }
            #[cfg(feature = "vless")]
            TYPE_PROXY_VLESS_OUTBOUND_CONFIG
            | TYPE_PROXY_VLESS_OUTBOUND_CONFIG_V2RAY => {
                if outbound.sender_settings.is_some() {
                    return Err(Status::unimplemented(
                        "dynamic VLESS outbound senderSettings/transport are not implemented yet",
                    ));
                }
                let config = self
                    .decode_typed_message::<VlessOutboundConfigPayload>(
                        proxy_settings,
                        &[
                            TYPE_PROXY_VLESS_OUTBOUND_CONFIG,
                            TYPE_PROXY_VLESS_OUTBOUND_CONFIG_V2RAY,
                        ],
                        "vless outbound proxy settings",
                    )?;
                let server = config.vnext.ok_or_else(|| {
                    Status::invalid_argument(
                        "vless outbound requires a vnext endpoint",
                    )
                })?;
                let _ = self.parse_address(server.address)?;
                if !(1..=u32::from(u16::MAX)).contains(&server.port) {
                    return Err(Status::invalid_argument(
                        "vless outbound server port must be between 1 and 65535",
                    ));
                }
                let account =
                    server.user.and_then(|user| user.account).ok_or_else(|| {
                        Status::invalid_argument(
                            "vless outbound requires exactly one user",
                        )
                    })?;
                let account_type = Self::parse_typed_message_type(&account);
                if account_type != TYPE_PROXY_VLESS_ACCOUNT
                    && account_type != TYPE_PROXY_VLESS_ACCOUNT_V2RAY
                {
                    return Err(Status::invalid_argument(format!(
                        "unsupported vless outbound account type: {account_type}"
                    )));
                }
                let account =
                    VlessOutboundAccountPayload::decode(account.value.as_slice())
                        .map_err(|error| {
                            Status::invalid_argument(format!(
                                "invalid vless outbound account payload: {error}"
                            ))
                        })?;

                if let Some(reverse) = account.reverse.as_ref() {
                    #[cfg(not(feature = "vless-reverse"))]
                    {
                        let _ = (&reverse.tag, &reverse.sniffing);
                        return Err(Status::invalid_argument(
                            "vless outbound reverse requires the vless-reverse feature",
                        ));
                    }

                    #[cfg(feature = "vless-reverse")]
                    {
                        if reverse.tag.is_empty() {
                            return Err(Status::invalid_argument(
                                "vless outbound reverse.tag cannot be empty",
                            ));
                        }
                        return Err(Status::unimplemented(
                            "Chimera VLESS Reverse Bridge role is not implemented yet",
                        ));
                    }
                }

                crate::outbound::parse_xray_uuid(&account.id)
                    .map_err(Status::invalid_argument)?;
                if !account.flow.trim().is_empty() {
                    return Err(Status::unimplemented(format!(
                        "dynamic VLESS outbound flow {} is not implemented yet",
                        account.flow
                    )));
                }
                if !account.encryption.trim().eq_ignore_ascii_case("none") {
                    return Err(Status::unimplemented(format!(
                        "dynamic VLESS outbound encryption {} is not implemented",
                        account.encryption
                    )));
                }
                "vless"
            }
            #[cfg(feature = "trojan")]
            TYPE_PROXY_TROJAN_CLIENT_CONFIG
            | TYPE_PROXY_TROJAN_CLIENT_CONFIG_V2RAY => {
                if let Some(sender_settings) = outbound.sender_settings.as_ref() {
                    crate::outbound::validate_outbound_sender_settings(
                        Some(sender_settings.r#type.as_str()),
                        Some(sender_settings.value.as_slice()),
                    )
                    .map_err(|error| match error.kind() {
                        std::io::ErrorKind::Unsupported => {
                            Status::unimplemented(error.to_string())
                        }
                        _ => Status::invalid_argument(error.to_string()),
                    })?;
                }
                let config = self
                    .decode_typed_message::<TrojanClientConfigPayload>(
                        proxy_settings,
                        &[
                            TYPE_PROXY_TROJAN_CLIENT_CONFIG,
                            TYPE_PROXY_TROJAN_CLIENT_CONFIG_V2RAY,
                        ],
                        "trojan outbound proxy settings",
                    )?;
                let server = config.server.ok_or_else(|| {
                    Status::invalid_argument(
                        "trojan outbound requires a server endpoint",
                    )
                })?;
                let _ = self.parse_address(server.address)?;
                if !(1..=u32::from(u16::MAX)).contains(&server.port) {
                    return Err(Status::invalid_argument(
                        "trojan outbound server port must be between 1 and 65535",
                    ));
                }
                let account =
                    server.user.and_then(|user| user.account).ok_or_else(|| {
                        Status::invalid_argument(
                            "trojan outbound requires exactly one user",
                        )
                    })?;
                let account_type = Self::parse_typed_message_type(&account);
                if account_type != TYPE_PROXY_TROJAN_ACCOUNT
                    && account_type != TYPE_PROXY_TROJAN_ACCOUNT_V2RAY
                {
                    return Err(Status::invalid_argument(format!(
                        "unsupported trojan outbound account type: {account_type}"
                    )));
                }
                let account = TrojanAccountPayload::decode(account.value.as_slice())
                    .map_err(|error| {
                        Status::invalid_argument(format!(
                            "invalid trojan outbound account payload: {error}"
                        ))
                    })?;
                if account.password.is_empty() {
                    return Err(Status::invalid_argument(
                        "trojan outbound password is required",
                    ));
                }
                "trojan"
            }
            TYPE_PROXY_BLACKHOLE_CONFIG => {
                let _ = self.decode_typed_message::<BlackholeConfigPayload>(
                    proxy_settings,
                    &[TYPE_PROXY_BLACKHOLE_CONFIG],
                    "outbound proxy settings",
                )?;
                "blackhole"
            }
            other => {
                return Err(Status::invalid_argument(format!(
                    "unsupported outbound proxy settings type: {other}"
                )));
            }
        };
        if protocol == "freedom" {
            if let Some(sender) = &outbound.sender_settings {
                // Xray's JSON builder emits a typed empty SenderConfig for
                // plain Freedom. Comparing the bytes prevents prost from
                // discarding unknown options and silently accepting them.
                if !matches!(
                    Self::parse_typed_message_type(sender),
                    TYPE_APP_SENDER_CONFIG | TYPE_APP_SENDER_CONFIG_V2RAY
                ) {
                    return Err(Status::invalid_argument(
                        "freedom outbound requires SenderConfig",
                    ));
                }
                if !sender.value.is_empty() {
                    return Err(Status::unimplemented(
                        "non-default freedom sender settings are not implemented",
                    ));
                }
            }
            crate::outbound::validate_freedom_outbound_settings(&OutboundSummary {
                tag: outbound.tag.clone(),
                protocol: protocol.to_string(),
                proxy_settings_type: Some(proxy_settings.r#type.clone()),
                proxy_settings_value: Some(proxy_settings.value.clone()),
                sender_settings_type: None,
                sender_settings_value: None,
            })
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        }
        Ok(OutboundSummary {
            tag: outbound.tag,
            protocol: protocol.to_string(),
            proxy_settings_type: Some(proxy_settings.r#type.clone()),
            proxy_settings_value: Some(proxy_settings.value.clone()),
            sender_settings_type: outbound
                .sender_settings
                .as_ref()
                .map(|settings| settings.r#type.clone()),
            sender_settings_value: outbound
                .sender_settings
                .as_ref()
                .map(|settings| settings.value.clone()),
        })
    }

    pub(super) fn typed_message<T: Message>(
        message_type: &str,
        payload: T,
    ) -> proto::xray::common::serial::TypedMessage {
        proto::xray::common::serial::TypedMessage {
            r#type: message_type.to_string(),
            value: payload.encode_to_vec(),
        }
    }

    fn encode_address(address: &Address) -> Option<IpOrDomainPayload> {
        let address = match address {
            Address::Ipv4(addr) => {
                Some(ip_or_domain_payload::Address::Ip(addr.octets().to_vec()))
            }
            Address::Ipv6(addr) => {
                Some(ip_or_domain_payload::Address::Ip(addr.octets().to_vec()))
            }
            Address::Hostname(hostname) if !hostname.is_empty() => {
                Some(ip_or_domain_payload::Address::Domain(hostname.clone()))
            }
            Address::Hostname(_) => None,
        }?;
        Some(IpOrDomainPayload {
            address: Some(address),
        })
    }

    fn encode_receiver_settings(
        &self,
        inbound: &ServerConfig,
        mut stream_settings: Option<StreamConfigPayload>,
    ) -> Result<proto::xray::common::serial::TypedMessage, Status> {
        let address = inbound.bind_location.address();
        if let crate::config::Transport::Mkcp(config) = &inbound.transport {
            stream_settings.get_or_insert_default().set_transport(
                "mkcp",
                Self::typed_message(
                    "xray.transport.internet.kcp.Config",
                    KcpConfigPayload {
                        mtu: config.mtu,
                        tti: config.tti,
                        uplink_capacity: config.uplink_capacity,
                        downlink_capacity: config.downlink_capacity,
                        cwnd_multiplier: config.cwnd_multiplier,
                        max_sending_window: config.max_sending_window,
                    },
                ),
                &[],
            );
        }
        if let Some(policy) = &inbound.tcp_socket_policy {
            let stream =
                stream_settings.get_or_insert_with(StreamConfigPayload::raw);
            let socket = stream.socket_settings.get_or_insert_default();
            socket.tfo = match policy.fast_open {
                Some(0) => -1,
                other => other.unwrap_or_default(),
            };
            socket.tcp_keep_alive_idle = policy.keep_alive_idle;
            socket.tcp_keep_alive_interval = policy.keep_alive_interval;
            socket.tcp_user_timeout = policy.user_timeout_ms.unwrap_or_default();
            socket.tcp_congestion = policy.congestion.clone();
            socket.tcp_window_clamp = policy.window_clamp.unwrap_or_default();
            socket.tcp_max_seg = policy.max_seg.unwrap_or_default();
            socket.tcp_mptcp = policy.multipath;
            socket.v6only = policy.ipv6_only;
            socket.interface = policy.bind_interface.clone().unwrap_or_default();
            socket.mark = policy.mark.unwrap_or_default();
            use crate::config::server_config::TProxyMode;
            socket.tproxy = match policy.tproxy {
                TProxyMode::Off => 0,
                TProxyMode::TProxy => 1,
                TProxyMode::Redirect => 2,
            };
            socket.accept_proxy_protocol = policy.accept_proxy_protocol;
            socket.receive_original_dest_address =
                policy.receive_original_destination;
            socket.custom_sockopt = policy
                .custom_sockopt
                .iter()
                .map(|opt| CustomSockoptPayload {
                    system: opt.system.clone(),
                    network: opt.network.clone(),
                    level: opt.level.clone(),
                    opt: opt.opt.clone(),
                    value: opt.value.clone(),
                    value_type: opt.value_type.clone(),
                })
                .collect();
        }
        let sniffing = inbound.sniffing.as_ref()
            .map(crate::config::server_config::sniffing_wire::SniffingPayload::from_compiled)
            .transpose().map_err(|_|Status::failed_precondition("cannot encode sniffing exclusions"))?;
        Ok(Self::typed_message(
            TYPE_APP_RECEIVER_CONFIG,
            ReceiverConfigPayload {
                port_list: Some(PortListPayload {
                    range: inbound
                        .bind_location
                        .port_ranges()
                        .map(|(from, to)| PortRangePayload {
                            from: u32::from(from),
                            to: u32::from(to),
                        })
                        .collect(),
                }),
                listen: Self::encode_address(address),
                stream_settings,
                sniffing,
                ..Default::default()
            },
        ))
    }

    fn encode_user_manager_protocol(
        &self,
        protocol: &ServerProxyConfig,
    ) -> Option<proto::xray::common::serial::TypedMessage> {
        match protocol {
            #[cfg(feature = "vless")]
            ServerProxyConfig::Vless {
                users,
                fallbacks,
                decryption,
            } => {
                use crate::config::server_config::VlessFallbackTarget;
                let fallbacks = fallbacks
                    .iter()
                    .map(|f| VlessFallbackPayload {
                        name: f.name.clone(),
                        alpn: f.alpn.clone(),
                        path: f.path.clone(),
                        kind: match &f.dest {
                            VlessFallbackTarget::Tcp(_) => "tcp",
                            #[cfg(unix)]
                            VlessFallbackTarget::Unix { .. } => "unix",
                        }
                        .into(),
                        dest: f.dest.to_string(),
                        xver: u64::from(f.xver),
                    })
                    .collect();
                let clients = users
                    .iter()
                    .map(|user| proto::xray::common::protocol::User {
                        level: user.user_level,
                        email: user.user_label.clone(),
                        account: Some(Self::typed_message(
                            TYPE_PROXY_VLESS_ACCOUNT,
                            VlessAccountWirePayload {
                                id: user.user_id.clone(),
                                testseed: user.testseed.clone(),
                                flow: user.flow.clone(),
                                reverse: user.reverse.as_ref().map(|reverse| {
                                    VlessReversePayload {
                                        tag: reverse.tag.clone(),
                                        sniffing: None,
                                    }
                                }),
                                ..Default::default()
                            },
                        )),
                    })
                    .collect();
                Some(Self::typed_message(
                    TYPE_PROXY_VLESS_INBOUND_CONFIG,
                    VlessInboundConfigPayload {
                        clients,
                        fallbacks,
                        // An omitted string means plain VLESS for older panels.
                        // A redacted secret must fail closed if resubmitted.
                        decryption: if decryption.is_encrypted() {
                            "[redacted]".into()
                        } else {
                            "none".into()
                        },
                        ..Default::default()
                    },
                ))
            }
            #[cfg(feature = "vmess")]
            ServerProxyConfig::Vmess { users } => {
                let users = users
                    .iter()
                    .map(|user| {
                        let security_type = match user.cipher.as_str() {
                            "aes-128-gcm" => 3,
                            "chacha20-poly1305" | "chacha20-ietf-poly1305" => 4,
                            _ => 2,
                        };
                        proto::xray::common::protocol::User {
                            level: 0,
                            email: user.user_label.clone(),
                            account: Some(Self::typed_message(
                                TYPE_PROXY_VMESS_ACCOUNT,
                                VmessAccountPayload {
                                    id: user.user_id.clone(),
                                    security_settings: Some(
                                        VmessSecurityConfigPayload {
                                            r#type: security_type,
                                        },
                                    ),
                                    tests_enabled: String::new(),
                                },
                            )),
                        }
                    })
                    .collect();
                Some(Self::typed_message(
                    TYPE_PROXY_VMESS_INBOUND_CONFIG,
                    VmessInboundConfigPayload { users },
                ))
            }
            #[cfg(feature = "trojan")]
            ServerProxyConfig::Trojan { users, fallbacks } => {
                let users = users
                    .iter()
                    .map(|user| proto::xray::common::protocol::User {
                        level: 0,
                        email: user.email.clone().unwrap_or_default(),
                        account: Some(Self::typed_message(
                            TYPE_PROXY_TROJAN_ACCOUNT,
                            TrojanAccountPayload {
                                password: user.password.clone(),
                            },
                        )),
                    })
                    .collect();
                let fallbacks = fallbacks
                    .iter()
                    .map(|fallback| TrojanFallbackPayload {
                        dest: fallback.dest.to_string(),
                    })
                    .collect();
                Some(Self::typed_message(
                    TYPE_PROXY_TROJAN_SERVER_CONFIG,
                    TrojanServerConfigPayload { users, fallbacks },
                ))
            }
            ServerProxyConfig::Socks {
                accounts,
                udp_enabled,
                udp_response_ip,
                user_level,
            } => {
                let auth_type = i32::from(accounts.auth_required());
                let account_map = accounts
                    .snapshot()
                    .iter()
                    .map(|account| {
                        (account.username.clone(), account.password.clone())
                    })
                    .collect();
                Some(Self::typed_message(
                    TYPE_PROXY_SOCKS_SERVER_CONFIG,
                    SocksServerConfigPayload {
                        auth_type,
                        accounts: account_map,
                        address: udp_response_ip.as_deref().and_then(|address| {
                            Address::from(address)
                                .ok()
                                .and_then(|address| Self::encode_address(&address))
                        }),
                        udp_enabled: *udp_enabled,
                        user_level: *user_level,
                    },
                ))
            }
            ServerProxyConfig::DokodemoDoor { config } => {
                let (address, port) = config.target.components();
                Some(Self::typed_message(
                    TYPE_PROXY_DOKODEMO_CONFIG,
                    DokodemoConfigPayload {
                        address: Self::encode_address(address),
                        port: u32::from(port),
                        port_map: std::collections::HashMap::new(),
                        networks: vec![
                            proto::xray::common::net::Network::Tcp as i32,
                        ],
                        follow_redirect: config.follow_redirect,
                        user_level: 0,
                    },
                ))
            }
            _ => None,
        }
    }

    pub(super) fn encode_inbound_config(
        &self,
        inbound: &ServerConfig,
    ) -> Result<proto::xray::core::InboundHandlerConfig, Status> {
        let (stream_settings, proxy_settings) =
            self.encode_inbound_protocol_layers(&inbound.protocol);
        Ok(proto::xray::core::InboundHandlerConfig {
            tag: inbound.tag.clone(),
            receiver_settings: Some(
                self.encode_receiver_settings(inbound, stream_settings)?,
            ),
            proxy_settings,
        })
    }

    fn encode_xhttp_config(
        config: &crate::config::server_config::XhttpServerConfig,
    ) -> XhttpConfigPayload {
        fn range(from: usize, to: usize) -> XhttpRangePayload {
            XhttpRangePayload {
                from: from.min(i32::MAX as usize) as i32,
                to: to.min(i32::MAX as usize) as i32,
            }
        }

        let xhttp_mode = match config.mode {
            crate::config::server_config::XhttpMode::Auto => "auto",
            crate::config::server_config::XhttpMode::PacketUp => "packet-up",
            crate::config::server_config::XhttpMode::StreamUp => "stream-up",
            crate::config::server_config::XhttpMode::StreamOne => "stream-one",
        };
        let padding_placement = match config.padding_placement {
            crate::config::server_config::XhttpPaddingPlacement::Cookie => "cookie",
            crate::config::server_config::XhttpPaddingPlacement::Header => "header",
            crate::config::server_config::XhttpPaddingPlacement::Query => "query",
            crate::config::server_config::XhttpPaddingPlacement::QueryInHeader => {
                "queryInHeader"
            }
        };
        let padding_method = match config.padding_method {
            crate::config::server_config::XhttpPaddingMethod::RepeatX => "repeat-x",
            crate::config::server_config::XhttpPaddingMethod::Tokenish => "tokenish",
        };
        let session_placement = match config.session_placement {
            crate::config::server_config::XhttpPlacement::Path => "path",
            crate::config::server_config::XhttpPlacement::Query => "query",
            crate::config::server_config::XhttpPlacement::Header => "header",
            crate::config::server_config::XhttpPlacement::Cookie => "cookie",
        };
        let seq_placement = match config.seq_placement {
            crate::config::server_config::XhttpPlacement::Path => "path",
            crate::config::server_config::XhttpPlacement::Query => "query",
            crate::config::server_config::XhttpPlacement::Header => "header",
            crate::config::server_config::XhttpPlacement::Cookie => "cookie",
        };
        let uplink_data_placement = match config.uplink_data_placement {
            crate::config::server_config::XhttpDataPlacement::Auto => "auto",
            crate::config::server_config::XhttpDataPlacement::Body => "body",
            crate::config::server_config::XhttpDataPlacement::Header => "header",
            crate::config::server_config::XhttpDataPlacement::Cookie => "cookie",
        };

        XhttpConfigPayload {
            host: config.host.clone().unwrap_or_default(),
            path: config.path.clone(),
            mode: xhttp_mode.to_string(),
            headers: std::collections::HashMap::new(),
            x_padding_bytes: Some(range(config.min_padding, config.max_padding)),
            no_grpc_header: config.no_grpc_header,
            no_sse_header: config.no_sse_header,
            sc_max_each_post_bytes: Some(XhttpRangePayload {
                from: config
                    .max_each_post_bytes
                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                    as i32,
                to: config
                    .max_each_post_bytes
                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                    as i32,
            }),
            sc_min_posts_interval_ms: Some(range(
                config.min_posts_interval_ms.0,
                config.min_posts_interval_ms.1,
            )),
            sc_max_buffered_posts: config.max_buffered_posts.min(i64::MAX as usize)
                as i64,
            sc_stream_up_server_secs: Some(range(
                config.stream_up_server_secs.0,
                config.stream_up_server_secs.1,
            )),
            xmux: None,
            download_settings: None,
            x_padding_obfs_mode: config.padding_obfs_mode,
            x_padding_key: config.padding_key.clone(),
            x_padding_header: config.padding_header.clone(),
            x_padding_placement: padding_placement.to_string(),
            x_padding_method: padding_method.to_string(),
            uplink_http_method: config.uplink_http_method.clone(),
            session_id_placement: session_placement.to_string(),
            session_id_key: config.session_key.clone(),
            seq_placement: seq_placement.to_string(),
            seq_key: config.seq_key.clone(),
            uplink_data_placement: uplink_data_placement.to_string(),
            uplink_data_key: config.uplink_data_key.clone(),
            uplink_chunk_size: None,
            server_max_header_bytes: config
                .server_max_header_bytes
                .min(i32::MAX as usize) as i32,
            session_id_table: String::new(),
            session_id_length: None,
        }
    }

    pub(super) fn encode_inbound_protocol_layers(
        &self,
        protocol: &ServerProxyConfig,
    ) -> (
        Option<StreamConfigPayload>,
        Option<proto::xray::common::serial::TypedMessage>,
    ) {
        match protocol {
            #[cfg(feature = "ws")]
            ServerProxyConfig::Websocket { targets } => {
                let target = match targets.as_ref() {
                    crate::util::option::OneOrSome::One(target) => target,
                    crate::util::option::OneOrSome::Some(targets) => {
                        let Some(target) = targets.first() else {
                            return (None, None);
                        };
                        target
                    }
                };
                let mut headers =
                    target.matching_headers.clone().unwrap_or_default();
                let host = headers
                    .remove("Host")
                    .or_else(|| headers.remove("host"))
                    .unwrap_or_default();
                let websocket = Self::typed_message(
                    TYPE_TRANSPORT_WEBSOCKET_CONFIG,
                    WebsocketConfigPayload {
                        host,
                        path: target.matching_path.clone().unwrap_or_default(),
                        header: headers,
                        accept_proxy_protocol: target.accept_proxy_protocol,
                        ed: 0,
                        heartbeat_period: target.heartbeat_period,
                    },
                );
                let (mut stream_settings, proxy_settings) =
                    self.encode_inbound_protocol_layers(&target.protocol);
                stream_settings.get_or_insert_default().set_transport(
                    "websocket",
                    websocket,
                    &target.trusted_x_forwarded_for,
                );
                (stream_settings, proxy_settings)
            }
            #[cfg(feature = "grpc_transport")]
            ServerProxyConfig::Grpc(config) => {
                let (mut stream, proxy) =
                    self.encode_inbound_protocol_layers(&config.inner);
                stream.get_or_insert_default().set_transport(
                    "grpc",
                    Self::typed_message(
                        TYPE_TRANSPORT_GRPC_CONFIG,
                        GrpcConfigPayload {
                            service_name: config.service_name.clone(),
                            multi_mode: config.multi_mode,
                            idle_timeout: config.idle_timeout.min(i32::MAX as u32)
                                as i32,
                            health_check_timeout: config
                                .health_check_timeout
                                .min(i32::MAX as u32)
                                as i32,
                            ..Default::default()
                        },
                    ),
                    &config.trusted_x_forwarded_for,
                );
                (stream, proxy)
            }
            #[cfg(feature = "httpupgrade")]
            ServerProxyConfig::HttpUpgrade(config) => {
                let (mut stream, proxy) =
                    self.encode_inbound_protocol_layers(&config.inner);
                stream.get_or_insert_default().set_transport(
                    "httpupgrade",
                    Self::typed_message(
                        TYPE_TRANSPORT_HTTPUPGRADE_CONFIG,
                        HttpUpgradeConfigPayload {
                            host: config.host.clone().unwrap_or_default(),
                            path: config.path.clone(),
                            accept_proxy_protocol: config.accept_proxy_protocol,
                            ..Default::default()
                        },
                    ),
                    &config.trusted_x_forwarded_for,
                );
                (stream, proxy)
            }
            #[cfg(feature = "tls")]
            ServerProxyConfig::Tls(tls) => {
                let (mut stream_settings, proxy_settings) =
                    self.encode_inbound_protocol_layers(&tls.inner);
                let settings =
                    stream_settings.get_or_insert_with(StreamConfigPayload::raw);
                settings.security_type = TYPE_TRANSPORT_TLS_CONFIG.to_string();
                // Return certificate metadata only. A combined PEM might also
                // contain private material, so omit the original PEM and paths.
                let certificate = tls
                    .certificates
                    .iter()
                    .map(|certificate| {
                        use crate::config::server_config::TlsCertificateUsage;
                        TlsCertificatePayload {
                            usage: match certificate.usage {
                                TlsCertificateUsage::Encipherment => 0,
                                TlsCertificateUsage::Verify => 1,
                                TlsCertificateUsage::Issue => 2,
                            },
                            one_time_loading: true,
                            ..Default::default()
                        }
                    })
                    .collect();
                settings.security_settings.push(Self::typed_message(
                    TYPE_TRANSPORT_TLS_CONFIG,
                    TlsConfigPayload {
                        certificate,
                        server_name: tls.server_name.clone().unwrap_or_default(),
                        next_protocol: tls.alpn_protocols.clone(),
                        enable_session_resumption: tls.enable_session_resumption,
                        reject_unknown_sni: tls.reject_unknown_sni,
                        min_version: tls.min_version.clone().unwrap_or_default(),
                        max_version: tls.max_version.clone().unwrap_or_default(),
                        ..Default::default()
                    },
                ));
                (stream_settings, proxy_settings)
            }
            #[cfg(feature = "reality")]
            ServerProxyConfig::Reality(reality) => {
                let (mut stream_settings, proxy_settings) =
                    self.encode_inbound_protocol_layers(&reality.inner);
                let settings =
                    stream_settings.get_or_insert_with(StreamConfigPayload::raw);
                settings.security_type = TYPE_TRANSPORT_REALITY_CONFIG.to_string();
                settings.security_settings.push(Self::typed_message(
                    TYPE_TRANSPORT_REALITY_CONFIG,
                    RealityConfigPayload {
                        dest: reality.dest.to_string(),
                        server_names: reality.server_names.clone(),
                        r#type: "tcp".into(),
                        min_client_ver: reality
                            .min_client_version
                            .map(|version| version.to_vec())
                            .unwrap_or_default(),
                        max_client_ver: reality
                            .max_client_version
                            .map(|version| version.to_vec())
                            .unwrap_or_default(),
                        max_time_diff: reality.max_time_diff.unwrap_or_default(),
                        short_ids: reality
                            .short_ids
                            .iter()
                            .map(|short_id| short_id.to_vec())
                            .collect(),
                        ..RealityConfigPayload::default()
                    },
                ));
                (stream_settings, proxy_settings)
            }
            ServerProxyConfig::Xhttp { config, inner } => {
                let (mut stream_settings, proxy_settings) =
                    self.encode_inbound_protocol_layers(inner);
                let settings = stream_settings.get_or_insert_default();
                settings.set_transport(
                    "xhttp",
                    Self::typed_message(
                        TYPE_TRANSPORT_XHTTP_CONFIG,
                        Self::encode_xhttp_config(config),
                    ),
                    &config.trusted_x_forwarded_for,
                );
                if config.xray_congestion.is_some()
                    || config.xray_max_idle_timeout_secs.is_some()
                    || config.xray_max_incoming_streams.is_some()
                    || config.xray_init_stream_receive_window.is_some()
                    || config.xray_init_connection_receive_window.is_some()
                    || config.xray_max_stream_receive_window.is_some()
                    || config.xray_max_connection_receive_window.is_some()
                    || config.xray_disable_path_mtu_discovery.is_some()
                    || config.xray_brutal_up.is_some()
                {
                    settings.quic_params = Some(QuicParamsPayload {
                        congestion: config
                            .xray_congestion
                            .clone()
                            .unwrap_or_default(),
                        brutal_up: config.xray_brutal_up.unwrap_or_default(),
                        init_stream_receive_window: config
                            .xray_init_stream_receive_window
                            .unwrap_or_default(),
                        max_stream_receive_window: config
                            .xray_max_stream_receive_window
                            .unwrap_or_default(),
                        init_connection_receive_window: config
                            .xray_init_connection_receive_window
                            .unwrap_or_default(),
                        max_connection_receive_window: config
                            .xray_max_connection_receive_window
                            .unwrap_or_default(),
                        max_idle_timeout: config
                            .xray_max_idle_timeout_secs
                            .unwrap_or_default()
                            as i64,
                        keep_alive_period: 0,
                        disable_path_mtu_discovery: config
                            .xray_disable_path_mtu_discovery
                            .unwrap_or(false),
                        max_incoming_streams: config
                            .xray_max_incoming_streams
                            .unwrap_or_default()
                            as i64,
                        ..Default::default()
                    });
                }
                (stream_settings, proxy_settings)
            }
            protocol => (None, self.encode_user_manager_protocol(protocol)),
        }
    }

    pub(super) fn encode_outbound_config(
        &self,
        outbound: &OutboundSummary,
    ) -> proto::xray::core::OutboundHandlerConfig {
        let proxy_settings = match (
            outbound.proxy_settings_type.as_ref(),
            outbound.proxy_settings_value.as_ref(),
        ) {
            (Some(r#type), Some(value)) => {
                Some(proto::xray::common::serial::TypedMessage {
                    r#type: r#type.clone(),
                    value: value.clone(),
                })
            }
            _ => match outbound.protocol.as_str() {
                "freedom" => Some(Self::typed_message(
                    TYPE_PROXY_FREEDOM_CONFIG,
                    FreedomConfigPayload { proxy_protocol: 0 },
                )),
                "blackhole" => Some(Self::typed_message(
                    TYPE_PROXY_BLACKHOLE_CONFIG,
                    BlackholeConfigPayload {},
                )),
                _ => None,
            },
        };
        proto::xray::core::OutboundHandlerConfig {
            tag: outbound.tag.clone(),
            sender_settings: (matches!(
                outbound.protocol.as_str(),
                "freedom" | "blackhole"
            ) && outbound
                .sender_settings_value
                .as_ref()
                .is_none_or(Vec::is_empty))
            .then(|| proto::xray::common::serial::TypedMessage {
                r#type: TYPE_APP_SENDER_CONFIG.to_string(),
                value: Vec::new(),
            }),
            proxy_settings,
            expire: 0,
            comment: String::new(),
        }
    }
}

impl StreamConfigPayload {
    fn raw() -> Self {
        Self {
            protocol_name: "raw".into(),
            ..Default::default()
        }
    }
    fn set_transport(
        &mut self,
        name: &str,
        payload: proto::xray::common::serial::TypedMessage,
        trusted: &[String],
    ) {
        self.protocol_name = name.to_owned();
        self.transport_settings.push(TransportConfigPayload {
            protocol_name: name.to_owned(),
            settings: Some(payload),
        });
        if !trusted.is_empty() {
            self.socket_settings
                .get_or_insert_default()
                .trusted_x_forwarded_for = trusted.to_vec();
        }
    }
}
