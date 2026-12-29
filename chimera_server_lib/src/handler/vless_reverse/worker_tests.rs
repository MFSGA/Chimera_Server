use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::timeout,
};

use crate::{
    address::{Address, NetLocation},
    handler::vless_reverse::{
        mux_frame::{
            Destination, FrameMetadata, FrameOption, SessionStatus, TargetNetwork,
        },
        mux_io::{
            MuxFrame, encode_frame, read_frame, read_frame_with_source_and_local,
        },
        session_core::{SessionLimits, WorkerPhase},
        session_stream::ReverseSessionStream,
    },
};

use super::{MuxClientPicker, MuxClientWorker};

fn target(port: u16) -> Destination {
    Destination {
        network: TargetNetwork::Tcp,
        location: NetLocation::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port),
    }
}

fn udp_target(address: Ipv4Addr, port: u16) -> Destination {
    Destination {
        network: TargetNetwork::Udp,
        location: NetLocation::new(Address::Ipv4(address), port),
    }
}

fn worker_with_peer(
    id: u64,
    physical_capacity: usize,
    limits: SessionLimits,
) -> (MuxClientWorker, DuplexStream) {
    let (physical, peer) = duplex(physical_capacity);
    (
        MuxClientWorker::new(
            id,
            Box::new(ReverseSessionStream::new(physical)),
            limits,
        ),
        peer,
    )
}

async fn write_remote_frame(peer: &mut DuplexStream, frame: MuxFrame) {
    let encoded = encode_frame(&frame).expect("encode remote Mux frame");
    peer.write_all(&encoded)
        .await
        .expect("write remote Mux frame");
}

#[tokio::test]
async fn worker_requires_active_control_and_drain_stops_new_sessions() {
    let (worker, _peer) = worker_with_peer(1, 4096, SessionLimits::default());

    let error = worker
        .open_tcp_session(target(80), None, None)
        .expect_err("pending worker must reject public sessions");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);

    worker
        .control_session_became_active()
        .expect("control session activates worker");
    let _session = worker
        .open_tcp_session(target(80), None, None)
        .expect("ACTIVE worker accepts a session");
    assert_eq!(worker.active_connections(), 1);

    worker.begin_drain().expect("begin worker drain");
    assert_eq!(worker.phase(), WorkerPhase::Draining);
    let error = worker
        .open_tcp_session(target(81), None, None)
        .expect_err("DRAIN worker must reject new sessions");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn tcp_session_round_trips_payload_and_xray_end_closes_both_halves() {
    let (worker, mut peer) = worker_with_peer(2, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");

    let source = Destination {
        network: TargetNetwork::Tcp,
        location: NetLocation::new(
            Address::Ipv4(Ipv4Addr::new(192, 0, 2, 10)),
            50_000,
        ),
    };
    let local = Destination {
        network: TargetNetwork::Tcp,
        location: NetLocation::new(
            Address::Ipv4(Ipv4Addr::new(203, 0, 113, 5)),
            8443,
        ),
    };

    let mut session = worker
        .open_tcp_session(target(8080), Some(source.clone()), Some(local.clone()))
        .expect("open public Reverse session");
    session
        .write_all(b"hello")
        .await
        .expect("write session uplink");

    let first = read_frame_with_source_and_local(&mut peer, true)
        .await
        .expect("read first Reverse Mux frame");
    assert_eq!(first.metadata.status, SessionStatus::New);
    assert_eq!(first.metadata.source, Some(source));
    assert_eq!(first.metadata.local, Some(local));
    assert_eq!(first.payload.as_ref(), b"hello");
    let session_id = first.metadata.session_id;

    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::from_static(b"world"),
        },
    )
    .await;

    let mut response = [0u8; 5];
    session
        .read_exact(&mut response)
        .await
        .expect("read session downlink");
    assert_eq!(&response, b"world");

    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id,
                status: SessionStatus::End,
                option: FrameOption::default(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::new(),
        },
    )
    .await;

    let mut one = [0u8; 1];
    let read = timeout(Duration::from_secs(1), session.read(&mut one))
        .await
        .expect("logical session close must propagate")
        .expect("read logical EOF");
    assert_eq!(read, 0, "Xray Mux END closes the logical session");
    assert_eq!(worker.active_connections(), 0);
}

#[tokio::test]
async fn tcp_session_half_close_keeps_downlink_open_for_final_response() {
    let (worker, mut peer) = worker_with_peer(21, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");
    let mut session = worker
        .open_tcp_session(target(8080), None, None)
        .expect("open public Reverse session");
    session
        .write_all(b"request")
        .await
        .expect("write session uplink");

    let first = read_frame(&mut peer).await.expect("read Reverse NEW frame");
    let session_id = first.metadata.session_id;
    assert_eq!(first.metadata.status, SessionStatus::New);
    assert_eq!(first.payload, Bytes::from_static(b"request"));

    session.shutdown().await.expect("half-close session uplink");
    let half_close = read_frame(&mut peer)
        .await
        .expect("read directional Reverse END");
    assert_eq!(half_close.metadata.session_id, session_id);
    assert_eq!(half_close.metadata.status, SessionStatus::End);
    assert!(half_close.metadata.option.has_half_close());

    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::from_static(b"final-response"),
        },
    )
    .await;
    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id,
                status: SessionStatus::End,
                option: FrameOption::default().with_half_close(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::new(),
        },
    )
    .await;

    let mut response = Vec::new();
    timeout(Duration::from_secs(1), session.read_to_end(&mut response))
        .await
        .expect("read final response and remote FIN")
        .expect("read Reverse response");
    assert_eq!(response, b"final-response");

    timeout(Duration::from_secs(1), async {
        while worker.active_connections() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session resources are released after both halves close");
}

#[tokio::test]
async fn udp_packet_session_matches_xray_reverse_mux_packet_frames() {
    let (worker, mut peer) = worker_with_peer(6, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");
    let original = udp_target(Ipv4Addr::new(192, 0, 2, 53), 53);
    let source = udp_target(Ipv4Addr::new(198, 51, 100, 7), 40_000);
    let local = udp_target(Ipv4Addr::new(203, 0, 113, 8), 5353);
    let mut session = worker
        .open_packet_session(
            original.clone(),
            Some(source.clone()),
            Some(local.clone()),
        )
        .expect("open Reverse UDP packet session");

    session
        .send(Bytes::from_static(b"query"), None)
        .await
        .expect("send first UDP packet");
    let first = read_frame_with_source_and_local(&mut peer, true)
        .await
        .expect("read UDP NEW frame");
    assert_eq!(first.metadata.status, SessionStatus::New);
    assert_eq!(first.metadata.target, Some(original));
    assert_eq!(first.metadata.source, Some(source));
    assert_eq!(first.metadata.local, Some(local));
    assert_eq!(first.metadata.global_id, None);
    assert_eq!(first.payload.as_ref(), b"query");
    let session_id = first.metadata.session_id;

    let override_target = udp_target(Ipv4Addr::new(192, 0, 2, 54), 5353);
    session
        .send(
            Bytes::from_static(b"query-2"),
            Some(override_target.clone()),
        )
        .await
        .expect("send UDP packet with target override");
    let keep = read_frame(&mut peer).await.expect("read UDP KEEP frame");
    assert_eq!(keep.metadata.status, SessionStatus::Keep);
    assert_eq!(keep.metadata.target, Some(override_target));
    assert_eq!(keep.payload.as_ref(), b"query-2");

    let response_target = udp_target(Ipv4Addr::new(192, 0, 2, 99), 53);
    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: Some(response_target.clone()),
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::from_static(b"answer"),
        },
    )
    .await;
    let (payload, target) = session
        .recv()
        .await
        .expect("receive UDP response")
        .expect("UDP response event");
    assert_eq!(payload.as_ref(), b"answer");
    assert_eq!(target, Some(response_target));

    session.close().await.expect("close UDP packet session");
    let end = read_frame(&mut peer).await.expect("read UDP END frame");
    assert_eq!(end.metadata.session_id, session_id);
    assert_eq!(end.metadata.status, SessionStatus::End);
    assert!(!end.metadata.option.has_error());
    assert!(end.payload.is_empty());
}

#[tokio::test]
async fn closed_worker_rejects_udp_packets_for_recovery() {
    let (worker, _peer) = worker_with_peer(22, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");
    let mut session = worker
        .open_packet_session(
            udp_target(Ipv4Addr::new(192, 0, 2, 53), 53),
            None,
            None,
        )
        .expect("open Reverse UDP packet session");

    worker.close();

    let error = session
        .send(Bytes::from_static(b"retry-me"), None)
        .await
        .expect_err("a closed worker must reject stale UDP packets");
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn orphan_keep_gets_end_reply_like_xray_client_worker() {
    let (worker, mut peer) = worker_with_peer(3, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");

    write_remote_frame(
        &mut peer,
        MuxFrame {
            metadata: FrameMetadata {
                session_id: 77,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::from_static(b"orphan"),
        },
    )
    .await;

    let reply = read_frame(&mut peer).await.expect("read orphan END reply");
    assert_eq!(reply.metadata.session_id, 77);
    assert_eq!(reply.metadata.status, SessionStatus::End);
    assert!(reply.payload.is_empty());
}

#[tokio::test]
async fn physical_close_propagates_to_worker_and_logical_sessions() {
    let (worker, peer) = worker_with_peer(4, 4096, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");
    let mut session = worker
        .open_tcp_session(target(8081), None, None)
        .expect("open logical session");

    drop(peer);

    timeout(Duration::from_secs(1), worker.wait_closed())
        .await
        .expect("physical EOF must close worker");
    assert_eq!(worker.phase(), WorkerPhase::Closed);

    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_secs(1), session.read(&mut byte))
        .await
        .expect("worker close must wake logical reader")
        .expect("logical reader closes cleanly");
    assert_eq!(read, 0);
}

#[tokio::test]
async fn bounded_mux_queues_backpressure_application_writes() {
    let (worker, _peer) = worker_with_peer(5, 1, SessionLimits::default());
    worker
        .control_session_became_active()
        .expect("activate worker");
    let mut session = worker
        .open_tcp_session(target(8082), None, None)
        .expect("open logical session");

    let payload = vec![0x5a; 512 * 1024];
    let write =
        timeout(Duration::from_millis(200), session.write_all(&payload)).await;
    assert!(
        write.is_err(),
        "bounded physical/session queues must apply backpressure"
    );

    worker.close();
}

#[tokio::test]
async fn picker_observation_tracks_live_workers_and_mux_sessions() {
    let (first, _first_peer) = worker_with_peer(20, 4096, SessionLimits::default());
    let (second, _second_peer) =
        worker_with_peer(21, 4096, SessionLimits::default());
    first
        .control_session_became_active()
        .expect("activate first worker");
    let first = Arc::new(first);
    let second = Arc::new(second);
    let picker = MuxClientPicker::default();

    assert_eq!(picker.add(first.clone()), 1);
    assert_eq!(picker.add(second.clone()), 2);
    assert_eq!(picker.observation(), (2, 1, 0));

    let _session = first
        .open_tcp_session(target(9100), None, None)
        .expect("open observed Mux session");
    assert_eq!(picker.observation(), (2, 1, 1));

    second
        .control_session_became_active()
        .expect("activate second worker");
    assert_eq!(picker.observation(), (2, 2, 1));

    first.close();
    assert_eq!(picker.observation(), (1, 1, 0));
}

#[tokio::test]
async fn runtime_picker_uses_least_loaded_active_worker_only() {
    let (first, _first_peer) = worker_with_peer(10, 4096, SessionLimits::default());
    let (second, _second_peer) =
        worker_with_peer(11, 4096, SessionLimits::default());
    first
        .control_session_became_active()
        .expect("activate first");
    second
        .control_session_became_active()
        .expect("activate second");

    let first = Arc::new(first);
    let second = Arc::new(second);
    let picker = MuxClientPicker::default();
    picker.add(first.clone());
    picker.add(second.clone());

    let _busy_session = first
        .open_tcp_session(target(9000), None, None)
        .expect("make first worker busier");

    assert_eq!(
        picker.pick_available().expect("pick idle worker").id(),
        second.id()
    );

    second.begin_drain().expect("drain second worker");
    assert_eq!(
        picker
            .pick_available()
            .expect("pick remaining ACTIVE worker")
            .id(),
        first.id()
    );

    first.close();
    let error = picker
        .pick_available()
        .expect_err("DRAIN/CLOSED workers must not be selected");
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn saturated_route_dropped_during_keep_preserves_second_session() {
    let (worker, mut peer) = worker_with_peer(11, 8192, SessionLimits::default());
    worker.control_session_became_active().unwrap();
    let open = || {
        worker
            .open_packet_session(udp_target(Ipv4Addr::LOCALHOST, 53), None, None)
            .unwrap()
    };
    let mut a = open();
    let mut b = open();
    let frame = |id| MuxFrame {
        metadata: FrameMetadata {
            session_id: id,
            status: SessionStatus::Keep,
            option: FrameOption::default().with_data(),
            target: None,
            source: None,
            local: None,
            global_id: None,
        },
        payload: Bytes::from_static(b"echo"),
    };
    timeout(Duration::from_secs(2), async {
        a.send(Bytes::from_static(b"a"), None).await.unwrap();
        b.send(Bytes::from_static(b"b"), None).await.unwrap();
        let aid = read_frame(&mut peer).await.unwrap().metadata.session_id;
        let bid = read_frame(&mut peer).await.unwrap().metadata.session_id;
        for _ in 0..=super::INBOUND_FRAME_CAPACITY {
            write_remote_frame(&mut peer, frame(aid)).await;
        }
        // The reader holds the second sender while waiting on the full route.
        while a.inbound.len() != super::INBOUND_FRAME_CAPACITY
            || a.inbound.sender_strong_count() < 2
        {
            tokio::task::yield_now().await;
        }
        drop(a);
        let end = read_frame(&mut peer).await.unwrap();
        assert_eq!(end.metadata.session_id, aid);
        assert!(end.metadata.option.has_error());
        assert_eq!(end.metadata.status, SessionStatus::End);
        write_remote_frame(&mut peer, frame(bid)).await;
        assert_eq!(b.recv().await.unwrap().unwrap().0, b"echo".as_slice());
        assert_eq!(worker.active_connections(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_packet_queues_one_end_even_with_no_data_permits() {
    let (queue, mut rx) = super::FrameQueue::new();
    let mut end = queue.reserve_end().unwrap();
    for _ in 0..super::OUTBOUND_FRAME_CAPACITY {
        queue.send(Bytes::from_static(b"queued")).await.unwrap();
    }
    assert_eq!(queue.data.available_permits(), 0);
    end.close(3, true).unwrap();
    end.close(3, true).unwrap();
    for _ in 0..super::OUTBOUND_FRAME_CAPACITY {
        drop(rx.try_recv().unwrap());
    }
    let bytes = rx.try_recv().unwrap().0;
    let frame = read_frame(&mut bytes.as_ref()).await.unwrap();
    assert_eq!(frame.metadata.session_id, 3);
    assert_eq!(frame.metadata.status, SessionStatus::End);
    assert!(rx.try_recv().is_err());
}

#[cfg(feature = "api")]
#[tokio::test]
async fn revocation_releases_blocked_tcp_route_without_shared_mux_shutdown() {
    use crate::session::{control::Index, udp::OWNER};
    let (worker, mut peer) = worker_with_peer(12, 65536, SessionLimits::default());
    worker.control_session_became_active().unwrap();
    let index = Index::default();
    let scope =
        index.attach("panel", 1, "vless", std::collections::HashSet::from([1]));
    let owner = Arc::new(scope.handshake().register("panel", "vless", "1").unwrap());
    let mut a = OWNER
        .scope(owner, async {
            worker.open_tcp_session(target(80), None, None).unwrap()
        })
        .await;
    let mut b = worker.open_tcp_session(target(81), None, None).unwrap();
    timeout(Duration::from_secs(2), async {
        a.write_all(b"first").await.unwrap();
        let id = read_frame(&mut peer).await.unwrap().metadata.session_id;
        let frame = |id| MuxFrame {
            metadata: FrameMetadata {
                session_id: id,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: None,
                source: None,
                local: None,
                global_id: None,
            },
            payload: Bytes::from(vec![0x55; 4096]),
        };
        for _ in 0..6 {
            write_remote_frame(&mut peer, frame(id)).await;
        }
        tokio::task::yield_now().await;
        let (_, selected) = scope.revoke(1);
        assert_eq!(selected.len(), 1);
        let end = read_frame(&mut peer).await.unwrap();
        assert_eq!(end.metadata.session_id, id);
        assert_eq!(end.metadata.status, SessionStatus::End);
        assert!(!end.metadata.option.has_half_close());
        assert!(end.metadata.option.has_error());
        while !index.select(&[1]).is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(worker.active_connections(), 1);
        b.write_all(b"remaining").await.unwrap();
        let next = read_frame(&mut peer).await.unwrap();
        assert_ne!(next.metadata.session_id, id);
        write_remote_frame(&mut peer, frame(next.metadata.session_id)).await;
        assert_eq!(b.read_u8().await.unwrap(), 0x55);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn peer_fin_then_local_shutdown_and_immediate_drop_drains_every_byte() {
    let (worker, mut peer) = worker_with_peer(13, 8192, SessionLimits::default());
    worker.control_session_became_active().unwrap();
    timeout(Duration::from_secs(2), async {
        let mut stream = worker.open_tcp_session(target(81), None, None).unwrap();
        stream.write_all(b"start").await.unwrap();
        let first = read_frame(&mut peer).await.unwrap();
        let id = first.metadata.session_id;
        write_remote_frame(
            &mut peer,
            MuxFrame {
                metadata: FrameMetadata {
                    session_id: id,
                    status: SessionStatus::End,
                    option: FrameOption::default().with_half_close(),
                    target: None,
                    source: None,
                    local: None,
                    global_id: None,
                },
                payload: Bytes::new(),
            },
        )
        .await;
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        let message = vec![0x51; 12000];
        stream.write_all(&message).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        let mut received = vec![];
        loop {
            let next = read_frame(&mut peer).await.unwrap();
            assert_eq!(next.metadata.session_id, id);
            if next.metadata.status == SessionStatus::End {
                assert!(next.metadata.option.has_half_close());
                break;
            }
            received.extend_from_slice(&next.payload);
        }
        assert_eq!(received, message);
        assert_eq!(worker.active_connections(), 0);
    })
    .await
    .unwrap();
}
