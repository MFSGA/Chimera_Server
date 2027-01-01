use super::*;
use std::{cell::Cell, time::Duration};
use tokio::time::timeout;
use tsubasa_wire::transport::{Client, Flow, Listener, User};

fn forward(address: SocketAddr, tag: &str) -> UdpRoute {
    UdpRoute::Forward {
        address,
        tag: Some(tag.into()),
    }
}

#[tokio::test]
async fn tsubasa_udp_alternates_ready_directions_without_waiting_for_a_peer() {
    use std::future::{pending, ready};

    let timer = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(timer);
    let mut turns = Turns::after_upload();
    for i in 0..64 {
        let next = turns
            .wait(timer.as_mut(), ready(Ok(BURST)), ready(Ok(())))
            .await
            .unwrap();
        assert_eq!(
            next,
            if i % 2 == 0 {
                Event::Reply(())
            } else {
                Event::Upload
            }
        );
    }
    for _ in 0..2 {
        assert_eq!(
            turns
                .wait(timer.as_mut(), pending(), ready(Ok(())))
                .await
                .unwrap(),
            Event::Reply(())
        );
    }
    for _ in 0..2 {
        assert_eq!(
            turns
                .wait(timer.as_mut(), ready(Ok(1)), pending::<io::Result<()>>())
                .await
                .unwrap(),
            Event::Upload
        );
    }
}

#[tokio::test]
async fn tsubasa_udp_errors_and_deadlines_do_not_consume_a_turn() {
    use std::future::{pending, ready};

    let timer = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(timer);
    let mut turns = Turns::after_upload();
    let error = turns
        .wait(
            timer.as_mut(),
            ready(Err(io::ErrorKind::BrokenPipe.into())),
            pending::<io::Result<()>>(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        turns
            .wait(timer.as_mut(), ready(Ok(1)), pending::<io::Result<()>>())
            .await
            .unwrap(),
        Event::Upload
    );

    // Dropping a pending wait must preserve the preferred direction.
    {
        let next =
            turns.wait(timer.as_mut(), pending(), pending::<io::Result<()>>());
        tokio::pin!(next);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(next.as_mut().poll(&mut cx).is_pending());
    }

    let error = turns
        .wait(
            timer.as_mut(),
            ready(Ok(1)),
            ready(Err::<(), _>(io::ErrorKind::ConnectionRefused.into())),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);

    // An expired watchdog must run even under uninterrupted traffic.
    timer.as_mut().reset(tokio::time::Instant::now());
    timer.as_mut().await;
    assert_eq!(
        turns
            .wait(timer.as_mut(), ready(Ok(1)), ready(Ok(())))
            .await
            .unwrap(),
        Event::Idle
    );
    timer
        .as_mut()
        .reset(tokio::time::Instant::now() + Duration::from_secs(10));
    assert_eq!(
        turns
            .wait(timer.as_mut(), ready(Ok(BURST)), ready(Ok(())))
            .await
            .unwrap(),
        Event::Reply(())
    );
}

mod writes;

#[tokio::test]
async fn tsubasa_udp_upload_observes_each_decision_and_keeps_boundaries() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let mut upstream = None;
    let mut traffic = TrafficContext::new("tsubasa");
    let calls = Cell::new(0);
    let route = |_| {
        let index = calls.get();
        calls.set(index + 1);
        Ok(match index {
            0 | 1 | 6 => forward(address, "batch-up-a"),
            2 => UdpRoute::Blackhole {
                tag: "batch-up-drop".into(),
            },
            3..=5 => forward(address, "batch-up-b"),
            7 => return Err(io::ErrorKind::PermissionDenied.into()),
            _ => panic!("routed past error"),
        })
    };
    let mut messages = (0..9).map(|i| vec![i; 1200]).collect::<Vec<_>>();
    messages[5].clear();
    let error = upload(&mut upstream, &messages, &route, &mut traffic)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.get(), 8);
    let mut buf = [0u8; 4096];
    let mut from = None;
    for i in [0, 1, 3, 4, 5, 6] {
        let (n, peer) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from.get_or_insert(peer), &peer);
        assert_eq!(&buf[..n], &messages[i]);
    }
    assert_eq!(
        target.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    #[cfg(feature = "traffic")]
    {
        use crate::traffic::outbound_traffic;
        assert_eq!(outbound_traffic("batch-up-a"), Some((3600, 0)));
        assert_eq!(outbound_traffic("batch-up-b"), Some((2400, 0)));
        assert_eq!(outbound_traffic("batch-up-drop"), Some((1200, 0)));
    }
}

#[tokio::test]
async fn tsubasa_udp_reply_batch_accounts_only_accepted_messages_by_tag() {
    let mut listener = Listener::bind(
        "127.0.0.1:0".parse().unwrap(),
        vec![User {
            name: "batch".into(),
            key: [31; 32].into(),
        }],
        Default::default(),
    )
    .unwrap();
    let address = listener.local_addr();
    let client = Client::connect(address, [31; 32].into(), Default::default())
        .await
        .unwrap();
    let mut peer = client.open_udp("echo.test:53").unwrap();
    peer.send(b"start").unwrap();
    let incoming = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let Flow::Udp(mut packets) = incoming.flow else {
        panic!("expected UDP")
    };
    assert_eq!(packets.recv().await.unwrap(), b"start");
    let mut response = Vec::new();
    let mut ends = Vec::new();
    for packet in [
        b"one".as_slice(),
        b"",
        &[0x40; 4096],
        b"blocked",
        b"last",
        b"error",
        b"after",
    ] {
        response.extend_from_slice(packet);
        ends.push(response.len());
    }
    let mut traffic = TrafficContext::new("tsubasa");
    let calls = Cell::new(0);
    let result = send_replies(
        &packets,
        &response,
        &ends,
        &|_| {
            let i = calls.get();
            calls.set(i + 1);
            Ok(match i {
                0..=2 => forward(address, "batch-down-a"),
                3 => UdpRoute::Blackhole {
                    tag: "batch-down-drop".into(),
                },
                4 => forward(address, "batch-down-b"),
                5 => return Err(io::ErrorKind::PermissionDenied.into()),
                _ => panic!("routed past error"),
            })
        },
        &mut traffic,
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.get(), 6);
    let mut got = Vec::new();
    for _ in 0..3 {
        got.push(
            timeout(Duration::from_secs(2), peer.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    got.sort();
    assert_eq!(got, [Vec::new(), b"last".to_vec(), b"one".to_vec()]);
    #[cfg(feature = "traffic")]
    {
        use crate::traffic::outbound_traffic;
        assert_eq!(outbound_traffic("batch-down-a"), Some((0, 3)));
        assert_eq!(outbound_traffic("batch-down-b"), Some((0, 4)));
        assert_eq!(outbound_traffic("batch-down-drop"), None);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tsubasa_udp_shared_replies_keep_each_flow_and_charge_only_after_dispatch() {
    check_shared_replies([1200, 1100], ["shared-down-a", "shared-down-b"]).await;
    check_shared_replies([128, 128], ["short-down-a", "short-down-b"]).await;
}

#[cfg(target_os = "linux")]
async fn check_shared_replies(
    [len_a, len_b]: [usize; 2],
    [tag_a, tag_b]: [&str; 2],
) {
    use std::task::{Context, Waker};

    timeout(Duration::from_secs(5), async {
        let mut listener = Listener::bind(
            "127.0.0.1:0".parse().unwrap(),
            vec![User {
                name: "shared".into(),
                key: [23; 32].into(),
            }],
            Default::default(),
        )
        .unwrap();
        let address = listener.local_addr();
        let client = Client::connect(address, [23; 32].into(), Default::default())
            .await
            .unwrap();
        let mut flows = Vec::new();
        for i in 0..4u8 {
            let peer = client.open_udp("echo.test:53").unwrap();
            peer.send(&[i]).unwrap();
            let Flow::Udp(mut flow) = listener.accept().await.unwrap().flow else {
                panic!("expected UDP")
            };
            assert_eq!(flow.recv().await.unwrap(), [i]);
            flows.push((peer, flow, TrafficContext::new("tsubasa")));
        }
        let [(_, a, ta), (_, b, tb), (_, c, tc), (_, d, td)] = &mut flows[..] else {
            unreachable!()
        };
        let upstream = Upstream::connect(address).await.unwrap();
        let mut first = vec![1; len_a];
        let mut second = vec![2; len_b];
        let mut third = vec![3; len_b];
        let buffers = [first.as_ptr(), second.as_ptr(), third.as_ptr()];
        ta.outbound_tag = Some("previous".into());
        let route_a = |old: Option<String>| {
            assert_eq!(old.as_deref(), Some("previous"));
            Ok(forward(address, tag_a))
        };
        let route_b = |_| Ok(forward(address, tag_b));
        let route_c = |_| Ok(forward(address, "shared-down-cancel"));
        let mut sent = Box::pin(upstream.reply(&mut first, a, &route_a, ta, true));
        let mut cancelled =
            Box::pin(upstream.reply(&mut third, c, &route_c, tc, true));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sent.as_mut().poll(&mut cx).is_pending());
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
        drop(cancelled);
        let deny = |_| {
            Ok(UdpRoute::Blackhole {
                tag: "shared-down-drop".into(),
            })
        };
        upstream
            .reply(&mut vec![4; 32], d, &deny, td, true)
            .await
            .unwrap();
        upstream
            .reply(&mut second, b, &route_b, tb, true)
            .await
            .unwrap();
        // The second flow flushed both allowed packets. Stop the first
        // task before it can poll its receipt.
        drop(sent);
        // Cancellation on either side of dispatch must leave the original
        // socket buffers reusable. A cancelled packet is never mutated.
        assert_eq!(buffers, [first.as_ptr(), second.as_ptr(), third.as_ptr()]);
        assert_eq!(third, vec![3; len_b]);
        for (i, (peer, flow, _)) in flows.iter_mut().enumerate() {
            flow.send(b"end").unwrap();
            match i {
                0 => assert_eq!(peer.recv().await.unwrap(), first),
                1 => assert_eq!(peer.recv().await.unwrap(), second),
                _ => {}
            }
            assert_eq!(peer.recv().await.unwrap(), b"end");
        }
        #[cfg(feature = "traffic")]
        {
            use crate::traffic::outbound_traffic;
            assert_eq!(outbound_traffic(tag_a), Some((0, len_a as u64)));
            assert_eq!(outbound_traffic(tag_b), Some((0, len_b as u64)));
            assert_eq!(outbound_traffic("shared-down-cancel"), None);
            assert_eq!(outbound_traffic("shared-down-drop"), None);
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn tsubasa_udp_segmentation_falls_back_only_before_acceptance() {
    use nix::errno::Errno;
    let mut enabled = true;
    assert!(segment_result(Ok(2400), 2400, &mut enabled).unwrap());
    assert_eq!(
        segment_result(Ok(1200), 2400, &mut enabled)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WriteZero
    );
    for err in [Errno::EAGAIN, Errno::EMSGSIZE, Errno::ENOBUFS] {
        assert!(!segment_result(Err(err), 2400, &mut enabled).unwrap());
        assert!(enabled);
    }
    assert_eq!(
        segment_result(Err(Errno::ECONNREFUSED), 2400, &mut enabled)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert!(!segment_result(Err(Errno::EOPNOTSUPP), 2400, &mut enabled).unwrap());
    assert!(!enabled);
}

#[cfg(target_os = "linux")]
#[test]
fn tsubasa_udp_segment_limit_preserves_empty_and_mixed_sizes() {
    let address = "127.0.0.1:53".parse().unwrap();
    let mut next = None;
    for (sizes, expected) in [
        ([0, 0, 0], 1),
        ([1200, 1200, 700], 3),
        ([1200, 700, 700], 2),
        ([1200, 700, 1200], 2),
        ([1200, 700, 0], 2),
        ([1200, 1, 1], 2),
        ([1200, 0, 1200], 1),
        ([700, 1200, 1200], 1),
        ([33000, 32507, 1], 2),
        ([33000, 32508, 1], 1),
        ([33000, 33000, 33000], 1),
    ] {
        let messages = sizes.map(|len| vec![0; len]);
        let lookups = Cell::new(0);
        let count = segment_count(
            &messages,
            address,
            &None,
            &|old| {
                assert!(old.is_none(), "the first tag still belongs to this write");
                lookups.set(lookups.get() + 1);
                Ok(UdpRoute::Forward { address, tag: None })
            },
            &mut next,
        );
        assert_eq!(count, expected);
        assert_eq!(lookups.get(), expected - 1);
        assert!(next.is_none());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tsubasa_udp_disabled_segmentation_keeps_writes_separate() {
    use nix::errno::Errno;
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let target = match UdpSocket::bind(bind).await {
            Ok(socket) => socket,
            Err(error)
                if bind.starts_with('[')
                    && (error.kind() == io::ErrorKind::AddrNotAvailable
                        || error.raw_os_error()
                            == Some(Errno::EAFNOSUPPORT as i32)) =>
            {
                continue;
            }
            Err(error) => panic!("failed to bind {bind}: {error}"),
        };
        let address = target.local_addr().unwrap();
        let mut socket = Upstream::connect(address).await.unwrap();
        let source = socket.socket.get_ref().local_addr().unwrap();
        let mut traffic = TrafficContext::new("tsubasa");
        for disable in [false, true] {
            if disable {
                assert!(
                    !segment_result(
                        Err(Errno::ENOPROTOOPT),
                        2400,
                        &mut socket.segmentation
                    )
                    .unwrap()
                );
                assert!(!socket.segmentation);
            }
            let mut flow = Some(socket);
            let messages = [vec![1; 1200], vec![2; 1200], vec![3; 117]];
            let calls = Cell::new(0);
            upload(
                &mut flow,
                &messages,
                &|old: Option<String>| {
                    // Once segmentation is disabled every lookup follows
                    // an accepted message, including across upload batches.
                    if disable {
                        assert_eq!(old.as_deref(), Some("udp-disabled-segments"));
                    }
                    calls.set(calls.get() + 1);
                    Ok(forward(address, "udp-disabled-segments"))
                },
                &mut traffic,
            )
            .await
            .unwrap();
            assert_eq!(calls.get(), messages.len());
            let mut buf = [0; 4096];
            for expected in &messages {
                let (len, from) =
                    timeout(Duration::from_secs(1), target.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(source, from);
                assert_eq!(&buf[..len], expected);
            }
            socket = flow.unwrap();
        }
    }
}
