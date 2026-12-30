use super::*;

#[cfg(test)]
pub(crate) async fn run_session_based_udp(
    stream: Box<dyn AsyncSessionMessageStream>,
    runtime: DataPlaneRuntime,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    traffic: Option<TrafficContext>,
) -> std::io::Result<()> {
    run_mux_carrier(
        stream,
        runtime,
        peer,
        local,
        traffic,
        None,
        Default::default(),
    )
    .await
}

pub(crate) async fn run_mux_carrier(
    server_stream: Box<dyn AsyncSessionMessageStream>,
    runtime: DataPlaneRuntime,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    traffic_context: Option<TrafficContext>,
    sniffing: Option<crate::config::server_config::InboundSniffingConfig>,
    identity: crate::session::user::SessionIdentity,
) -> std::io::Result<()> {
    let mut carrier = Carrier {
        server_stream,
        sessions: HashMap::new(),
        parked: FixedTargets::default(),
        #[cfg(feature = "vless")]
        tcp: crate::session::mux::TcpChildren::default(),
    };
    let result = run(
        &mut carrier,
        runtime,
        peer_addr,
        local_addr,
        traffic_context,
        sniffing,
        Arc::new(CarrierControl::new(identity)),
    )
    .await;
    #[cfg(feature = "vless")]
    carrier.tcp.shutdown().await;
    for (_, worker) in carrier.sessions.drain() {
        detach_session_udp_worker(worker).await;
    }
    let _ = shutdown_session_message(&mut *carrier.server_stream).await;
    result
}

async fn run(
    carrier: &mut Carrier,
    runtime: DataPlaneRuntime,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    traffic_context: Option<TrafficContext>,
    sniffing: Option<crate::config::server_config::InboundSniffingConfig>,
    carrier_control: Arc<CarrierControl>,
) -> std::io::Result<()> {
    let traffic_context =
        traffic_context.map(|context| context.with_client_ip(peer_addr.ip()));
    let inbound_tag = traffic_context
        .as_ref()
        .and_then(|context| context.inbound_tag.as_deref())
        .unwrap_or_default()
        .to_string();
    let identity = traffic_context
        .as_ref()
        .and_then(|context| context.identity.as_deref())
        .unwrap_or_default()
        .to_string();
    let policy_identities = traffic_context
        .as_ref()
        .map(|context| context.policy_identities.as_slice())
        .unwrap_or_default();
    // TCP children own individual MeteredConnections. A carrier that never
    // forwards UDP must not create an extra online entry.
    let vless = traffic_context
        .as_ref()
        .is_some_and(|ctx| ctx.protocol == "vless");
    let mut udp_guard =
        (!vless).then(|| register_connection(traffic_context.as_ref()));
    #[cfg(not(feature = "vless"))]
    let _ = sniffing;
    let resolver = runtime.resolver();
    let outbound_routing = runtime.outbound_routing();
    #[cfg(feature = "trojan")]
    let trojan_resolver = resolver.clone();
    let (response_sender, mut response_receiver) =
        mpsc::channel::<SessionUdpEvent>(UDP_SESSION_CHANNEL_CAPACITY);
    let mut next_generation = 1u64;
    let mut last_idle = true;
    let mut idle_check = Instant::now() + UDP_SESSION_IDLE_TIMEOUT;
    loop {
        let request = tokio::select! {
            _ = tokio::time::sleep_until(idle_check), if vless => {
                let empty = carrier.is_empty();
                if last_idle && empty { break Ok(()); }
                last_idle = empty;
                idle_check = Instant::now() + UDP_SESSION_IDLE_TIMEOUT;
                continue;
            }
            request = async {
                #[cfg(feature = "vless")]
                carrier.tcp.ready().await;
                read_session_message(&mut *carrier.server_stream).await
            } => request,
            retired=carrier_control.next() => {
                for (session_id,generation) in retired {
                    carrier.respond(SessionUdpEvent::End{session_id,generation,has_error:false}).await?;
                }
                continue;
            }
            event = response_receiver.recv() => {
                let Some(event) = event else { break Ok(()) };
                carrier.respond(event).await?;
                continue;
            }
        };
        let (session_id, target_location, global_id, is_new, payload) = match request
        {
            #[cfg(feature = "vless")]
            Ok(SessionMessage::Tcp {
                session_id,
                target,
                payload,
            }) => {
                if target.is_some() {
                    last_idle = false;
                    carrier.parked.clear(session_id);
                    expire_session_udp_worker(&mut carrier.sessions, session_id)
                        .await;
                }
                let route = crate::session::mux::Route {
                    vless_route: carrier_control.identity.vless_route,
                    runtime: &runtime,
                    traffic: &traffic_context,
                    peer: peer_addr,
                    local: local_addr,
                    sniffing: &sniffing,
                };
                if !carrier.tcp.receive(
                    session_id,
                    target,
                    payload,
                    route,
                    &response_sender,
                ) {
                    carrier.tcp.close(session_id);
                    write_session_end(&mut *carrier.server_stream, session_id, true)
                        .await?;
                    flush_session_message(&mut *carrier.server_stream).await?;
                }
                continue;
            }
            Ok(SessionMessage::Data {
                session_id,
                target,
                payload,
                global_id,
                is_new,
            }) => (session_id, target, global_id, is_new, payload),
            Ok(SessionMessage::End { session_id }) => {
                #[cfg(feature = "vless")]
                carrier.tcp.seal(session_id);
                carrier.parked.clear(session_id);
                expire_session_udp_worker(&mut carrier.sessions, session_id).await;
                debug!("session udp {} ended by peer", session_id);
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                break Ok(());
            }
            Err(error) => break Err(error),
        };
        #[cfg(feature = "vless")]
        if is_new {
            carrier.tcp.close(session_id);
        }
        if is_new {
            last_idle = false;
        }
        udp_guard
            .get_or_insert_with(|| register_connection(traffic_context.as_ref()));
        // Cross-carrier GlobalID adoption is not an authenticated
        // ownership boundary. Managed XUDP keeps the wire format but
        // binds the socket strictly to this authenticated carrier.
        let wire_global_id = global_id;
        #[cfg(feature = "api")]
        let global_id = global_id.filter(|_| runtime.session_scope().is_none());
        // Metadata alone (an empty or blackholed NEW) never grants the
        // right to claim a global flow. Only a live binding may send KEEP.
        if !is_new
            && global_id.is_some()
            && !carrier.sessions.get(&session_id).is_some_and(|worker| {
                worker.global_id == global_id
                    && matches!(worker.sender, SessionUdpSender::Global { .. })
            })
        {
            write_session_end(&mut *carrier.server_stream, session_id, false)
                .await?;
            flush_session_message(&mut *carrier.server_stream).await?;
            continue;
        }
        // Decoder admits a repeated NEW only for the same non-empty
        // GlobalID. Preserve queued packets on this same carrier.
        let repeated_local = wire_global_id.is_some() && global_id.is_none();
        let payload_length = payload.len();
        if is_new && !repeated_local && carrier.sessions.contains_key(&session_id) {
            carrier.parked.clear(session_id);
            expire_session_udp_worker(&mut carrier.sessions, session_id).await;
        }
        let mut payload = payload;
        if !is_new {
            let existing_worker = carrier
                .sessions
                .get(&session_id)
                .filter(|worker| {
                    can_reuse_existing_session_target(
                        worker,
                        global_id,
                        &target_location,
                    )
                })
                .map(|worker| (worker.sender.clone(), worker.key.target_addr));
            if let Some((sender, target_addr)) = existing_worker {
                match carrier
                    .send_to(
                        session_id,
                        &sender,
                        payload,
                        target_addr,
                        &mut response_receiver,
                    )
                    .await?
                {
                    Ok(()) => continue,
                    Err(retry_payload) => payload = retry_payload,
                }
            }
        }
        let (action, routed_target_addr) = match select_direct_outbound_for_location(
            &resolver,
            &target_location,
            &outbound_routing,
            OutboundRoutingContext::new(
                &inbound_tag,
                &identity,
                peer_addr,
                3,
                "udp",
                InboundRoutingMetadata {
                    vless_route: carrier_control.identity.vless_route,
                    local_addr,
                    inbound_protocol: traffic_context
                        .as_ref()
                        .map(|context| context.protocol.to_string()),
                    ..InboundRoutingMetadata::default()
                },
            )
            .with_policy_identities(policy_identities),
        )
        .await
        {
            Ok(result) => result,
            Err(error) => break Err(error),
        };

        if !matches!(&action, DirectOutboundAction::Vless { .. }) {
            carrier.parked.clear(session_id);
        }
        match action {
            DirectOutboundAction::Blackhole { tag } => {
                let packet_context = traffic_context
                    .clone()
                    .map(|context| context.with_outbound_tag(tag.clone()));
                record_transfer(packet_context, payload_length as u64, 0);
                debug!(
                    "session udp packet {} to {} dropped by blackhole outbound {}",
                    session_id, target_location, tag
                );
            }
            DirectOutboundAction::Freedom { tag, .. } => {
                let target_addr = match routed_target_addr {
                    Some(target_addr) => target_addr,
                    None => {
                        break Err(std::io::Error::other(
                            "session UDP freedom route did not resolve target",
                        ));
                    }
                };
                let packet_context = match &tag {
                    Some(tag) => traffic_context
                        .clone()
                        .map(|context| context.with_outbound_tag(tag.clone())),
                    None => traffic_context.clone(),
                };
                let key = TargetedUdpSessionKey {
                    target_addr,
                    outbound_tag: tag,
                };
                let sender = match plan_session_udp_worker(
                    carrier.sessions.get(&session_id),
                    &key,
                    global_id,
                ) {
                    SessionUdpWorkerPlan::Reuse(sender) => sender,
                    SessionUdpWorkerPlan::Replace => {
                        match replace_session_udp_worker(
                            &mut carrier.sessions,
                            session_id,
                            &mut next_generation,
                            SessionUdpWorkerStart {
                                carrier_control: Arc::clone(&carrier_control),
                                key: key.clone(),
                                route_target: target_location.clone(),
                                response_sender: response_sender.clone(),
                                traffic_context: packet_context.clone(),
                                global_id,
                                idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                            },
                        )
                        .await
                        {
                            Ok(sender) => sender,
                            Err(error) => {
                                carrier
                                    .replacement_failed(session_id, error)
                                    .await?;
                                continue;
                            }
                        }
                    }
                };

                if let Err(retry_payload) = carrier
                    .send_to(
                        session_id,
                        &sender,
                        payload,
                        target_addr,
                        &mut response_receiver,
                    )
                    .await?
                {
                    let retry_sender = match replace_session_udp_worker(
                        &mut carrier.sessions,
                        session_id,
                        &mut next_generation,
                        SessionUdpWorkerStart {
                            carrier_control: Arc::clone(&carrier_control),
                            key,
                            route_target: target_location.clone(),
                            response_sender: response_sender.clone(),
                            traffic_context: packet_context,
                            global_id,
                            idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                        },
                    )
                    .await
                    {
                        Ok(sender) => sender,
                        Err(error) => {
                            carrier.replacement_failed(session_id, error).await?;
                            continue;
                        }
                    };
                    if carrier
                        .send_to(
                            session_id,
                            &retry_sender,
                            retry_payload,
                            target_addr,
                            &mut response_receiver,
                        )
                        .await?
                        .is_err()
                    {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "session udp socket closed before payload was sent",
                        ));
                    }
                }
            }
            DirectOutboundAction::Trojan { outbound } => {
                #[cfg(feature = "trojan")]
                {
                    if wire_global_id.is_some() {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "Trojan outbound for GlobalID XUDP is not implemented yet",
                        ));
                    }
                    let target_addr = match target_location
                        .to_socket_addr_nonblocking()
                    {
                        Some(target_addr) => target_addr,
                        None => match resolver
                            .resolve_location(&target_location)
                            .await
                        {
                            Ok(addresses) => match addresses.into_iter().next() {
                                Some(target_addr) => target_addr,
                                None => {
                                    runtime.record_user_domain_dns_failure();
                                    break Err(std::io::Error::other(format!(
                                        "DNS lookup returned no addresses for {target_location}"
                                    )));
                                }
                            },
                            Err(error) => {
                                runtime.record_user_domain_dns_failure();
                                break Err(error);
                            }
                        },
                    };
                    let packet_context = traffic_context.clone().map(|context| {
                        context.with_outbound_tag(outbound.tag.clone())
                    });
                    let key = TargetedUdpSessionKey {
                        target_addr,
                        outbound_tag: Some(outbound.tag.clone()),
                    };
                    let sender = match plan_session_udp_worker(
                        carrier.sessions.get(&session_id),
                        &key,
                        None,
                    ) {
                        SessionUdpWorkerPlan::Reuse(sender) => sender,
                        SessionUdpWorkerPlan::Replace => {
                            match replace_trojan_session_udp_worker(
                                &mut carrier.sessions,
                                session_id,
                                &mut next_generation,
                                TrojanSessionUdpWorkerStart {
                                    key: key.clone(),
                                    route_target: target_location.clone(),
                                    response_sender: response_sender.clone(),
                                    traffic_context: packet_context.clone(),
                                    resolver: trojan_resolver.clone(),
                                    runtime: runtime.clone(),
                                    outbound: outbound.clone(),
                                    global_id: None,
                                    idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                                },
                            )
                            .await
                            {
                                Ok(sender) => sender,
                                Err(error) => break Err(error),
                            }
                        }
                    };

                    if let Err(retry_payload) = carrier
                        .send_to(
                            session_id,
                            &sender,
                            payload,
                            target_addr,
                            &mut response_receiver,
                        )
                        .await?
                    {
                        let retry_sender = match replace_trojan_session_udp_worker(
                            &mut carrier.sessions,
                            session_id,
                            &mut next_generation,
                            TrojanSessionUdpWorkerStart {
                                key,
                                route_target: target_location.clone(),
                                response_sender: response_sender.clone(),
                                traffic_context: packet_context,
                                resolver: trojan_resolver.clone(),
                                runtime: runtime.clone(),
                                outbound,
                                global_id: None,
                                idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                            },
                        )
                        .await
                        {
                            Ok(sender) => sender,
                            Err(error) => break Err(error),
                        };
                        if carrier
                            .send_to(
                                session_id,
                                &retry_sender,
                                retry_payload,
                                target_addr,
                                &mut response_receiver,
                            )
                            .await?
                            .is_err()
                        {
                            break Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "Trojan session UDP tunnel closed before payload was sent",
                            ));
                        }
                    }
                }
                #[cfg(not(feature = "trojan"))]
                {
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        format!(
                            "Trojan outbound {} requires the trojan feature",
                            outbound.tag
                        ),
                    ));
                }
            }
            DirectOutboundAction::Vless { outbound } => {
                if wire_global_id.is_some() {
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "VLESS outbound for GlobalID XUDP is not implemented yet",
                    ));
                }
                let target_addr = match resolve_session_udp_location(
                    &resolver,
                    &runtime,
                    &target_location,
                )
                .await
                {
                    Ok(target_addr) => target_addr,
                    Err(error) => break Err(error),
                };
                let packet_context = traffic_context
                    .clone()
                    .map(|context| context.with_outbound_tag(outbound.tag.clone()));
                let key = TargetedUdpSessionKey {
                    target_addr,
                    outbound_tag: Some(outbound.tag.clone()),
                };
                if carrier
                    .parked
                    .switch(
                        &mut carrier.sessions,
                        session_id,
                        &key,
                        &target_location,
                    )
                    .is_err()
                {
                    // Bound one logical session without closing the carrier.
                    carrier.parked.clear(session_id);
                    expire_session_udp_worker(&mut carrier.sessions, session_id)
                        .await;
                    if let Err(error) = write_session_end(
                        &mut *carrier.server_stream,
                        session_id,
                        true,
                    )
                    .await
                    {
                        break Err(error);
                    }
                    if let Err(error) =
                        flush_session_message(&mut *carrier.server_stream).await
                    {
                        break Err(error);
                    }
                    continue;
                }
                let sender = match plan_session_udp_worker(
                    carrier.sessions.get(&session_id).filter(|worker| {
                        same_session_udp_target(
                            &worker.route_target,
                            &target_location,
                        )
                    }),
                    &key,
                    None,
                ) {
                    SessionUdpWorkerPlan::Reuse(sender) => sender,
                    SessionUdpWorkerPlan::Replace => {
                        match replace_vless_session_udp_worker(
                            &mut carrier.sessions,
                            session_id,
                            &mut next_generation,
                            VlessSessionUdpWorkerStart {
                                key: key.clone(),
                                response_sender: response_sender.clone(),
                                traffic_context: packet_context.clone(),
                                resolver: resolver.clone(),
                                runtime: runtime.clone(),
                                outbound: outbound.clone(),
                                target: target_location.clone(),
                                idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                            },
                        )
                        .await
                        {
                            Ok(sender) => sender,
                            Err(error) => break Err(error),
                        }
                    }
                };

                if let Err(retry_payload) = carrier
                    .send_to(
                        session_id,
                        &sender,
                        payload,
                        target_addr,
                        &mut response_receiver,
                    )
                    .await?
                {
                    let retry_sender = match replace_vless_session_udp_worker(
                        &mut carrier.sessions,
                        session_id,
                        &mut next_generation,
                        VlessSessionUdpWorkerStart {
                            key,
                            response_sender: response_sender.clone(),
                            traffic_context: packet_context,
                            resolver: resolver.clone(),
                            runtime: runtime.clone(),
                            outbound,
                            target: target_location,
                            idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                        },
                    )
                    .await
                    {
                        Ok(sender) => sender,
                        Err(error) => break Err(error),
                    };
                    if carrier
                        .send_to(
                            session_id,
                            &retry_sender,
                            retry_payload,
                            target_addr,
                            &mut response_receiver,
                        )
                        .await?
                        .is_err()
                    {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "VLESS session UDP tunnel closed before payload was sent",
                        ));
                    }
                }
            }
            DirectOutboundAction::Socks { outbound } => {
                break Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "SOCKS outbound {} is not supported for session-based UDP",
                        outbound.tag
                    ),
                ));
            }
            #[cfg(feature = "vless-reverse")]
            DirectOutboundAction::VlessReverse { tag } => {
                let target_addr = match resolve_session_udp_location(
                    &resolver,
                    &runtime,
                    &target_location,
                )
                .await
                {
                    Ok(target_addr) => target_addr,
                    Err(error) => break Err(error),
                };
                let packet_context = traffic_context
                    .clone()
                    .map(|context| context.with_outbound_tag(tag.clone()));
                let key = TargetedUdpSessionKey {
                    target_addr,
                    outbound_tag: Some(tag.clone()),
                };
                let global_backend_key = global_id
                    .map(|_| GlobalUdpWorkerKey::Reverse { tag: tag.clone() });
                let sender = match carrier
                    .sessions
                    .get(&session_id)
                    .filter(|worker| {
                        session_udp_worker_matches_backend(
                            worker,
                            &key,
                            global_id,
                            global_backend_key.as_ref(),
                        )
                    })
                    .map(|worker| worker.sender.clone())
                {
                    Some(sender) => sender,
                    None => {
                        match replace_reverse_session_udp_worker(
                            &mut carrier.sessions,
                            session_id,
                            &mut next_generation,
                            ReverseSessionUdpWorkerStart {
                                carrier_control: Arc::clone(&carrier_control),
                                key: key.clone(),
                                response_sender: response_sender.clone(),
                                traffic_context: packet_context.clone(),
                                resolver: resolver.clone(),
                                runtime: runtime.clone(),
                                tag: tag.clone(),
                                target: target_location.clone(),
                                source: peer_addr,
                                local: local_addr,
                                global_id,
                                idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                            },
                        )
                        .await
                        {
                            Ok(sender) => sender,
                            Err(error) => {
                                carrier
                                    .replacement_failed(session_id, error)
                                    .await?;
                                continue;
                            }
                        }
                    }
                };

                if let Err(retry_payload) = carrier
                    .send_to(
                        session_id,
                        &sender,
                        payload,
                        target_addr,
                        &mut response_receiver,
                    )
                    .await?
                {
                    let retry_sender = match replace_reverse_session_udp_worker(
                        &mut carrier.sessions,
                        session_id,
                        &mut next_generation,
                        ReverseSessionUdpWorkerStart {
                            carrier_control: Arc::clone(&carrier_control),
                            key,
                            response_sender: response_sender.clone(),
                            traffic_context: packet_context,
                            resolver: resolver.clone(),
                            runtime: runtime.clone(),
                            tag,
                            target: target_location,
                            source: peer_addr,
                            local: local_addr,
                            global_id,
                            idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
                        },
                    )
                    .await
                    {
                        Ok(sender) => sender,
                        Err(error) => {
                            carrier.replacement_failed(session_id, error).await?;
                            continue;
                        }
                    };
                    if carrier
                        .send_to(
                            session_id,
                            &retry_sender,
                            retry_payload,
                            target_addr,
                            &mut response_receiver,
                        )
                        .await?
                        .is_err()
                    {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "Reverse session UDP tunnel closed before payload was sent",
                        ));
                    }
                }
            }
        }
    }
}

struct Carrier {
    server_stream: Box<dyn AsyncSessionMessageStream>,
    sessions: HashMap<u16, SessionUdpWorker>,
    parked: FixedTargets,
    #[cfg(feature = "vless")]
    tcp: crate::session::mux::TcpChildren,
}

impl Carrier {
    fn is_empty(&self) -> bool {
        #[cfg(feature = "vless")]
        if self.tcp.active() != 0 {
            return false;
        }
        self.sessions.is_empty() && self.parked.0.is_empty()
    }

    async fn replacement_failed(
        &mut self,
        id: u16,
        error: std::io::Error,
    ) -> std::io::Result<()> {
        if !error
            .get_ref()
            .is_some_and(|cause| cause.is::<RetiredBinding>())
        {
            return Err(error);
        }
        if let Some(worker) = self.sessions.get(&id) {
            self.respond(SessionUdpEvent::End {
                session_id: id,
                generation: worker.generation,
                has_error: false,
            })
            .await?;
        } else {
            // The decoder has already admitted this NEW. A different
            // account owns its GlobalID, so release just this wire ID.
            self.parked.clear(id);
            write_session_end(&mut *self.server_stream, id, false).await?;
            flush_session_message(&mut *self.server_stream).await?;
        }
        Ok(())
    }

    // A UDP worker may need to enqueue a reply before it can accept our
    // request (or acknowledge GlobalID delivery). Drain the shared output
    // queue while waiting so full channels cannot form a cycle.
    async fn send_to(
        &mut self,
        id: u16,
        sender: &SessionUdpSender,
        payload: Vec<u8>,
        target: SocketAddr,
        responses: &mut mpsc::Receiver<SessionUdpEvent>,
    ) -> std::io::Result<Result<(), Vec<u8>>> {
        let generation = self.sessions.get(&id).map(|s| s.generation);
        let send = sender.send_to(payload, target);
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                result=&mut send=>{
                    if result.is_err() && let Some(generation)=generation {
                        if !is_current_session_udp_generation(&self.sessions,id,generation) {
                            // A terminal event already retired this exact binding.
                            return Ok(Ok(()));
                        }
                        if matches!(sender,SessionUdpSender::Global{retry_first:false,..}) {
                            // A stale token must never be retried as a fresh attach.
                            // First-payload retries use a guarded replacement.
                            self.respond(SessionUdpEvent::End{session_id:id,generation,has_error:true}).await?;
                            return Ok(Ok(()));
                        }
                    }
                    return Ok(result);
                },
                Some(event)=responses.recv()=>self.respond(event).await?,
            }
        }
    }

    async fn respond(&mut self, event: SessionUdpEvent) -> std::io::Result<()> {
        match event {
            #[cfg(feature = "vless")]
            SessionUdpEvent::Tcp(response) => {
                return self.tcp.respond(&mut *self.server_stream, response).await;
            }
            SessionUdpEvent::Data(response) => {
                if !is_current_session_udp_response(&self.sessions, &response)
                    && !self
                        .parked
                        .0
                        .contains_key(&(response.session_id, response.generation))
                {
                    return Ok(());
                }
                write_session_message(
                    &mut *self.server_stream,
                    response.session_id,
                    &response.payload,
                    &response.source,
                )
                .await?;
                flush_session_message(&mut *self.server_stream).await?;
                record_transfer(
                    response.traffic_context,
                    0,
                    response.payload.len() as u64,
                );
            }
            SessionUdpEvent::End {
                session_id,
                generation,
                has_error,
            } => {
                if self.parked.0.remove(&(session_id, generation)).is_some()
                    || !is_current_session_udp_generation(
                        &self.sessions,
                        session_id,
                        generation,
                    )
                {
                    return Ok(());
                }
                expire_session_udp_worker(&mut self.sessions, session_id).await;
                if let Some(worker) = self.parked.next(session_id) {
                    self.sessions.insert(session_id, worker);
                    return Ok(());
                }
                write_session_end(&mut *self.server_stream, session_id, has_error)
                    .await?;
                flush_session_message(&mut *self.server_stream).await?;
            }
        }
        Ok(())
    }
}

// VLESS UDP binds each upstream stream to exactly one destination. Keep
// recent targets alive until their own idle timeout so in-flight replies
// are not discarded when KEEP changes target. Never cross a logical END,
// a new session, an outbound change or an authenticated carrier boundary.
#[derive(Default)]
struct FixedTargets(HashMap<(u16, u64), SessionUdpWorker>);

impl FixedTargets {
    fn clear(&mut self, id: u16) {
        self.0.retain(|(session, _), _| *session != id);
    }

    fn next(&mut self, id: u16) -> Option<SessionUdpWorker> {
        let key = self.0.keys().find(|(session, _)| *session == id).copied()?;
        self.0.remove(&key)
    }

    fn switch(
        &mut self,
        current: &mut HashMap<u16, SessionUdpWorker>,
        id: u16,
        key: &TargetedUdpSessionKey,
        target: &NetLocation,
    ) -> std::io::Result<()> {
        let Some(active) = current.get(&id) else {
            return Ok(());
        };
        if !matches!(active.sender, SessionUdpSender::Vless(_))
            || active.key.outbound_tag != key.outbound_tag
        {
            self.clear(id);
            return Ok(());
        }
        let matches = |w: &SessionUdpWorker| {
            &w.key == key
                && same_session_udp_target(&w.route_target, target)
                && !w.sender.is_closed()
        };
        if matches(active) {
            return Ok(());
        }
        let saved = self
            .0
            .iter()
            .find_map(|(k, w)| (k.0 == id && matches(w)).then_some(*k));
        if saved.is_none()
            && (self.0.len() >= 64
                || self.0.keys().filter(|k| k.0 == id).count() >= 7)
        {
            return Err(std::io::Error::other(
                "XUDP fixed destination limit reached",
            ));
        }
        if let Some(old) = current.remove(&id) {
            self.0.insert((id, old.generation), old);
        }
        if let Some(next) = saved.and_then(|k| self.0.remove(&k)) {
            current.insert(id, next);
        }
        Ok(())
    }
}

fn can_reuse_existing_session_target(
    worker: &SessionUdpWorker,
    global_id: Option<[u8; 8]>,
    target: &NetLocation,
) -> bool {
    worker.global_id == global_id
        && !worker.sender.is_closed()
        && same_session_udp_target(&worker.route_target, target)
}

fn same_session_udp_target(left: &NetLocation, right: &NetLocation) -> bool {
    if left.port() != right.port() {
        return false;
    }
    match (left.address(), right.address()) {
        (
            crate::address::Address::Hostname(left),
            crate::address::Address::Hostname(right),
        ) => left.eq_ignore_ascii_case(right),
        _ => left == right,
    }
}

async fn read_session_message(
    stream: &mut dyn AsyncSessionMessageStream,
) -> std::io::Result<SessionMessage> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx)).await
}

async fn write_session_message(
    stream: &mut dyn AsyncSessionMessageStream,
    session_id: u16,
    payload: &[u8],
    source: &SocketAddr,
) -> std::io::Result<()> {
    poll_fn(|cx| {
        Pin::new(&mut *stream)
            .poll_write_session_message(cx, session_id, payload, source)
    })
    .await
}

async fn write_session_end(
    stream: &mut dyn AsyncSessionMessageStream,
    session_id: u16,
    has_error: bool,
) -> std::io::Result<()> {
    poll_fn(|cx| {
        Pin::new(&mut *stream).poll_write_session_end(cx, session_id, has_error)
    })
    .await
}

async fn flush_session_message(
    stream: &mut dyn AsyncSessionMessageStream,
) -> std::io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await
}

async fn shutdown_session_message(
    stream: &mut dyn AsyncSessionMessageStream,
) -> std::io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown_message(cx)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "vless")]
    #[tokio::test]
    async fn full_queue_takeover_cannot_deadlock_or_reclaim_a_retired_id() {
        let (mut client, server) = crate::async_stream::test_support::duplex(64);
        let mut carrier = Carrier {
            server_stream: Box::new(
                crate::handler::xudp::message_stream::XudpMessageStream::new(
                    Box::new(server),
                ),
            ),
            sessions: HashMap::new(),
            parked: FixedTargets::default(),
            tcp: Default::default(),
        };
        let target = "127.0.0.1:9".parse::<SocketAddr>().unwrap();
        let mut next = 1;
        let (replies, mut rx) = mpsc::channel(1);
        let carrier_control = Arc::new(CarrierControl::default());
        let global_id = [211, 212, 213, 214, 215, 216, 217, 218];
        let start = || SessionUdpWorkerStart {
            key: TargetedUdpSessionKey {
                target_addr: target,
                outbound_tag: None,
            },
            route_target: NetLocation::from_ip_addr(target.ip(), target.port()),
            response_sender: replies.clone(),
            carrier_control: carrier_control.clone(),
            traffic_context: None,
            global_id: Some(global_id),
            idle_timeout: Duration::from_secs(30),
        };
        let old =
            replace_session_udp_worker(&mut carrier.sessions, 1, &mut next, start())
                .await
                .unwrap();
        replies
            .send(SessionUdpEvent::End {
                session_id: 99,
                generation: 99,
                has_error: false,
            })
            .await
            .unwrap();
        let new = tokio::time::timeout(
            Duration::from_secs(2),
            replace_session_udp_worker(&mut carrier.sessions, 2, &mut next, start()),
        )
        .await
        .expect("full response queue must not block takeover")
        .unwrap();
        let pending =
            tokio::time::timeout(Duration::from_secs(1), carrier_control.next())
                .await
                .unwrap();
        assert_eq!(pending.get(&1), Some(&1));
        // A delayed payload from the old carrier gets an END, never a new attach.
        assert_eq!(
            carrier
                .send_to(1, &old, vec![0], target, &mut rx)
                .await
                .unwrap(),
            Ok(())
        );
        assert!(!carrier.sessions.contains_key(&1));
        assert!(carrier.sessions.contains_key(&2));
        use tokio::io::AsyncReadExt;
        let mut end = [0; 6];
        client.read_exact(&mut end).await.unwrap();
        assert_eq!(&end[..5], &[0, 4, 0, 1, 3]);
        assert!(new.send_to(vec![1], target).await.is_ok());
        terminate_session_udp_worker(&mut carrier.sessions, 2).await;
    }

    #[cfg(feature = "vless")]
    #[tokio::test]
    async fn global_backend_switch_retires_previous_owner_and_rejects_late_keep() {
        let target = "127.0.0.1:9".parse::<SocketAddr>().unwrap();
        let mut sessions = HashMap::new();
        let mut next = 1;
        let (replies, mut rx) = mpsc::channel(4);
        let start = |tag: &str| SessionUdpWorkerStart {
            key: TargetedUdpSessionKey {
                target_addr: target,
                outbound_tag: Some(tag.to_string()),
            },
            route_target: NetLocation::from_ip_addr(target.ip(), target.port()),
            response_sender: replies.clone(),
            carrier_control: Default::default(),
            traffic_context: None,
            global_id: Some([211, 212, 213, 214, 215, 216, 217, 219]),
            idle_timeout: Duration::from_secs(30),
        };
        let old =
            replace_session_udp_worker(&mut sessions, 1, &mut next, start("first"))
                .await
                .unwrap();
        let new =
            replace_session_udp_worker(&mut sessions, 2, &mut next, start("second"))
                .await
                .unwrap();
        assert!(old.is_closed());
        // KEEP on the old carrier may win select! before its END event.
        assert!(
            replace_session_udp_worker(&mut sessions, 1, &mut next, start("first"))
                .await
                .is_err()
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(SessionUdpEvent::End {
                session_id: 1,
                generation: 1,
                has_error: false
            })
        ));
        assert!(new.send_to(vec![1], target).await.is_ok());
        terminate_session_udp_worker(&mut sessions, 1).await;
        terminate_session_udp_worker(&mut sessions, 2).await;
    }

    #[cfg(feature = "vless")]
    #[tokio::test]
    async fn reused_backend_can_retry_first_payload_once_if_still_current() {
        let (_client, server) = crate::async_stream::test_support::duplex(64);
        let mut carrier = Carrier {
            server_stream: Box::new(
                crate::handler::xudp::message_stream::XudpMessageStream::new(
                    Box::new(server),
                ),
            ),
            sessions: HashMap::new(),
            parked: FixedTargets::default(),
            tcp: Default::default(),
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = socket.local_addr().unwrap();
        let mut next = 1;
        let (replies, mut rx) = mpsc::channel(4);
        let global_id = [211, 212, 213, 214, 215, 216, 217, 220];
        let start = || SessionUdpWorkerStart {
            key: TargetedUdpSessionKey {
                target_addr: target,
                outbound_tag: None,
            },
            route_target: NetLocation::from_ip_addr(target.ip(), target.port()),
            response_sender: replies.clone(),
            carrier_control: Default::default(),
            traffic_context: None,
            global_id: Some(global_id),
            idle_timeout: Duration::from_secs(30),
        };
        replace_session_udp_worker(&mut carrier.sessions, 1, &mut next, start())
            .await
            .unwrap();
        expire_session_udp_worker(&mut carrier.sessions, 1).await;
        let resumed =
            replace_session_udp_worker(&mut carrier.sessions, 2, &mut next, start())
                .await
                .unwrap();
        assert!(matches!(
            resumed,
            SessionUdpSender::Global {
                retry_first: true,
                ..
            }
        ));
        assert!(matches!(
            carrier.sessions[&2].sender,
            SessionUdpSender::Global {
                retry_first: false,
                ..
            }
        ));
        // The socket died between adoption and the first send.
        global_xudp_workers().lock().await.workers[&global_id]
            .task
            .abort();
        let payload = carrier
            .send_to(2, &resumed, vec![42], target, &mut rx)
            .await
            .unwrap()
            .unwrap_err();
        let replacement =
            replace_session_udp_worker(&mut carrier.sessions, 2, &mut next, start())
                .await
                .unwrap();
        assert!(matches!(
            replacement,
            SessionUdpSender::Global {
                retry_first: false,
                ..
            }
        ));
        carrier
            .send_to(2, &replacement, payload, target, &mut rx)
            .await
            .unwrap()
            .unwrap();
        let mut payload = [0; 4];
        let (n, _) = tokio::time::timeout(
            Duration::from_secs(1),
            socket.recv_from(&mut payload),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&payload[..n], &[42]);
        assert!(rx.try_recv().is_err());
        terminate_session_udp_worker(&mut carrier.sessions, 2).await;
    }

    #[cfg(feature = "vless")]
    #[tokio::test]
    async fn terminal_event_during_send_forbids_an_old_generation_retry() {
        let (_client, server) = crate::async_stream::test_support::duplex(64);
        let mut carrier = Carrier {
            server_stream: Box::new(
                crate::handler::xudp::message_stream::XudpMessageStream::new(
                    Box::new(server),
                ),
            ),
            sessions: HashMap::new(),
            parked: FixedTargets::default(),
            tcp: Default::default(),
        };
        let target = "127.0.0.1:9".parse::<SocketAddr>().unwrap();
        let (send, mut receive) = mpsc::channel(1);
        let sender = SessionUdpSender::Global {
            sender: send,
            attachment_token: 17,
            retry_first: false,
        };
        let (replies, mut rx) = mpsc::channel(1);
        carrier.sessions.insert(
            2,
            SessionUdpWorker {
                binding: None,
                key: TargetedUdpSessionKey {
                    target_addr: target,
                    outbound_tag: None,
                },
                route_target: NetLocation::from_ip_addr(target.ip(), target.port()),
                global_id: None,
                global_backend_key: None,
                generation: 19,
                sender: sender.clone(),
                task: None,
            },
        );
        let worker = async {
            let packet = receive.recv().await.unwrap();
            replies
                .send(SessionUdpEvent::End {
                    session_id: 2,
                    generation: 19,
                    has_error: false,
                })
                .await
                .unwrap();
            tokio::task::yield_now().await;
            let _ = packet
                .completion
                .send(Err(std::io::ErrorKind::BrokenPipe.into()));
        };
        let (result, ()) = tokio::join!(
            carrier.send_to(2, &sender, vec![0], target, &mut rx),
            worker
        );
        assert_eq!(result.unwrap(), Ok(()));
        assert!(!carrier.sessions.contains_key(&2));
    }

    #[cfg(feature = "vless")]
    #[tokio::test]
    async fn full_request_and_response_channels_make_progress() {
        let (client, server) = crate::async_stream::test_support::duplex(32);
        let mut carrier = Carrier {
            server_stream: Box::new(
                crate::handler::xudp::message_stream::XudpMessageStream::new(
                    Box::new(server),
                ),
            ),
            sessions: HashMap::new(),
            parked: FixedTargets::default(),
            tcp: Default::default(),
        };
        let (up, mut receive) = mpsc::channel(1);
        let (out, mut replies) = mpsc::channel(1);
        let sender = SessionUdpSender::Local(up);
        let target = "127.0.0.1:1234".parse().unwrap();
        sender.send_to(vec![1], target).await.unwrap();
        let event = || SessionUdpEvent::End {
            session_id: 9,
            generation: 3,
            has_error: false,
        };
        out.send(event()).await.unwrap();
        let worker = async move {
            out.send(event()).await.unwrap();
            assert_eq!(receive.recv().await.unwrap().payload, [1]);
            assert_eq!(receive.recv().await.unwrap().payload, [2]);
        };
        let send = carrier.send_to(9, &sender, vec![2], target, &mut replies);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(send, worker)
        })
        .await
        .unwrap();
        result.unwrap().unwrap();
        drop(client);
    }

    #[tokio::test]
    async fn local_tunnels_respect_destination_changes() {
        let (sender, _receiver) = mpsc::channel(1);
        let worker = SessionUdpWorker {
            binding: None,
            key: TargetedUdpSessionKey {
                target_addr: SocketAddr::from(([192, 0, 2, 1], 53)),
                outbound_tag: Some("test".into()),
            },
            route_target: NetLocation::from_ip_addr([192, 0, 2, 1].into(), 53),
            global_id: None,
            global_backend_key: None,
            generation: 1,
            sender: SessionUdpSender::Vless(sender),
            task: None,
        };
        let mut next = worker.key.clone();
        next.target_addr.set_port(54);
        assert!(session_udp_worker_matches(&worker, &worker.key, None));
        assert!(!session_udp_worker_matches(&worker, &next, None));
        #[cfg(feature = "vless-reverse")]
        {
            let (tx, mut rx) = mpsc::channel(1);
            let worker = SessionUdpWorker {
                binding: None,
                sender: SessionUdpSender::Reverse(tx),
                ..worker
            };
            assert!(session_udp_worker_matches(&worker, &next, None));
            worker
                .sender
                .send_to(vec![1], next.target_addr)
                .await
                .unwrap();
            assert_eq!(rx.recv().await.unwrap().target_addr, next.target_addr);
        }
    }

    #[test]
    fn active_udp_route_reuse_requires_the_same_logical_domain_target() {
        let (sender, _receiver) = mpsc::channel(1);
        let global_id = Some([4, 3, 2, 1, 8, 7, 6, 5]);
        let route_target = NetLocation::new(
            crate::address::Address::Hostname("allowed.example".to_string()),
            53,
        );
        let worker = SessionUdpWorker {
            binding: None,
            key: TargetedUdpSessionKey {
                target_addr: SocketAddr::from(([192, 0, 2, 53], 53)),
                outbound_tag: Some("site-a".to_string()),
            },
            route_target: route_target.clone(),
            global_id,
            global_backend_key: None,
            generation: 1,
            sender: SessionUdpSender::Local(sender),
            task: None,
        };

        assert!(can_reuse_existing_session_target(
            &worker,
            global_id,
            &route_target
        ));
        assert!(can_reuse_existing_session_target(
            &worker,
            global_id,
            &NetLocation::new(
                crate::address::Address::Hostname("ALLOWED.example".to_string()),
                53,
            )
        ));
        assert!(!can_reuse_existing_session_target(
            &worker,
            global_id,
            &NetLocation::new(
                crate::address::Address::Hostname("denied.example".to_string()),
                53,
            )
        ));
        assert!(!can_reuse_existing_session_target(
            &worker,
            global_id,
            &NetLocation::new(
                crate::address::Address::Hostname("allowed.example".to_string()),
                5353,
            )
        ));
    }
}
