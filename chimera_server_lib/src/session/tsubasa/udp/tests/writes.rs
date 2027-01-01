//! Connected UDP writes, including backpressure and cancellation.
use super::*;

async fn pair() -> (UdpSocket, Upstream) {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let connected = Upstream::connect(address).await.unwrap();
    // With a rate-limited loopback qdisc this forces a real WouldBlock,
    // followed by a writable notification. Never synthesize readiness.
    #[cfg(target_os = "linux")]
    nix::sys::socket::setsockopt(
        &connected.socket,
        nix::sys::socket::sockopt::SndBuf,
        &4096,
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    connected.socket.writable().await.unwrap().retain_ready();
    #[cfg(not(target_os = "linux"))]
    connected.socket.writable().await.unwrap();
    (target, connected)
}

#[tokio::test]
async fn tsubasa_udp_individual_sends_preserve_decisions_under_backpressure() {
    let (target, connected) = pair().await;
    let address = target.local_addr().unwrap();
    #[cfg(target_os = "linux")]
    let source = connected.socket.get_ref().local_addr().unwrap();
    #[cfg(not(target_os = "linux"))]
    let source = connected.socket.local_addr().unwrap();
    let mut upstream = Some(connected);
    let mut traffic = TrafficContext::new("tsubasa");
    let calls = Cell::new(0_usize);
    let route = |_| {
        let i = calls.get();
        calls.set(i + 1);
        // Different tags prevent segmentation even when payloads match.
        let tag = if i.is_multiple_of(2) {
            "ready-even"
        } else {
            "ready-odd"
        };
        Ok(forward(address, tag))
    };
    let mut messages: Vec<_> = (0..BURST).map(|i| vec![i as u8; 1200]).collect();
    messages[1].clear();
    timeout(
        Duration::from_secs(3),
        upload(&mut upstream, &messages, &route, &mut traffic),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(calls.get(), BURST);
    let mut dst = [0u8; 1201];
    for message in &messages {
        let (n, peer) = timeout(Duration::from_secs(1), target.recv_from(&mut dst))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, source);
        assert_eq!(&dst[..n], message);
    }
    assert_eq!(
        target.try_recv(&mut dst).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    #[cfg(feature = "traffic")]
    {
        use crate::traffic::outbound_traffic;
        let even = BURST.div_ceil(2) as u64 * 1200;
        let odd = (BURST / 2 - 1) as u64 * 1200;
        assert_eq!(outbound_traffic("ready-even"), Some((even, 0)));
        assert_eq!(outbound_traffic("ready-odd"), Some((odd, 0)));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tsubasa_udp_cancelled_upload_charges_only_the_accepted_prefix() {
    let (target, connected) = pair().await;
    let address = target.local_addr().unwrap();
    let mut upstream = Some(connected);
    let mut traffic = TrafficContext::new("tsubasa");
    let mut messages: Vec<_> = (0..BURST).map(|i| vec![i as u8; 1200]).collect();
    messages[BURST - 1].truncate(127);
    let calls = Cell::new(0_usize);
    let route = |_| {
        calls.set(calls.get() + 1);
        Ok(forward(address, "ready-prefix"))
    };
    // The segmented write checks the entire run. If it falls back and
    // blocks, cancel at the first wait and use a marker to find the
    // accepted prefix. A writable socket may accept the whole run.
    let finished = {
        let send = upload(&mut upstream, &messages, &route, &mut traffic);
        tokio::pin!(send);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match send.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(result) => {
                result.unwrap();
                true
            }
            std::task::Poll::Pending => false,
        }
    };
    let mark = b"marker";
    timeout(
        Duration::from_secs(2),
        upload(
            &mut upstream,
            &[mark.to_vec()],
            &|_| Ok(forward(address, "ready-marker")),
            &mut traffic,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let mut buf = [0u8; 1201];
    let mut count = 0;
    loop {
        let n = timeout(Duration::from_secs(1), target.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        if &buf[..n] == mark {
            break;
        }
        assert_eq!(&buf[..n], messages[count]);
        count += 1;
    }
    assert_eq!(finished, count == BURST);
    assert_eq!(calls.get(), BURST);
    #[cfg(feature = "traffic")]
    {
        use crate::traffic::outbound_traffic;
        let accepted = messages[..count].iter().map(|m| m.len() as u64).sum();
        assert_eq!(
            outbound_traffic("ready-prefix"),
            (count > 0).then_some((accepted, 0))
        );
        assert_eq!(outbound_traffic("ready-marker"), Some((6, 0)));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tsubasa_udp_failed_single_write_never_charges_or_replays_the_tail() {
    let (target, mut connected) = pair().await;
    let address = target.local_addr().unwrap();
    connected.segmentation = false;
    let mut upstream = Some(connected);
    let mut traffic = TrafficContext::new("tsubasa");
    let calls = Cell::new(0_usize);
    let route = |_| {
        calls.set(calls.get() + 1);
        Ok(forward(address, "ready-failed"))
    };
    let messages = [b"first".to_vec(), vec![0; FULL_DATAGRAM], b"skip".to_vec()];
    let error = upload(&mut upstream, &messages, &route, &mut traffic)
        .await
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EMSGSIZE));
    assert_eq!(calls.get(), 2);
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(1), target.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"first");
    assert_eq!(
        target.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    #[cfg(feature = "traffic")]
    assert_eq!(
        crate::traffic::outbound_traffic("ready-failed"),
        Some((5, 0))
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tsubasa_udp_short_tails_end_runs_without_crossing_policy_boundaries() {
    let (target, connected) = pair().await;
    let address = target.local_addr().unwrap();
    let mut upstream = Some(connected);
    let mut traffic = TrafficContext::new("tsubasa");
    let calls = Cell::new(0);
    let route = |_| {
        let index = calls.get();
        calls.set(index + 1);
        Ok(match index {
            0..=2 => forward(address, "tail-a"),
            3..=5 => forward(address, "tail-b"),
            6 => UdpRoute::Blackhole {
                tag: "tail-drop".into(),
            },
            7 => forward(address, "tail-a"),
            8 => return Err(io::ErrorKind::PermissionDenied.into()),
            _ => panic!("routed past error"),
        })
    };
    let messages: Vec<_> = [1200, 1200, 127, 500, 0, 1200, 64, 700, 12, 1]
        .into_iter()
        .enumerate()
        .map(|(i, len)| vec![i as u8; len])
        .collect();
    let error = timeout(
        Duration::from_secs(3),
        upload(&mut upstream, &messages, &route, &mut traffic),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.get(), 9);
    let mut buf = [0; 1201];
    for i in [0, 1, 2, 3, 4, 5, 7] {
        let n = timeout(Duration::from_secs(1), target.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &messages[i]);
    }
    assert_eq!(
        target.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    #[cfg(feature = "traffic")]
    {
        use crate::traffic::outbound_traffic;
        assert_eq!(outbound_traffic("tail-a"), Some((3227, 0)));
        assert_eq!(outbound_traffic("tail-b"), Some((1700, 0)));
        assert_eq!(outbound_traffic("tail-drop"), Some((64, 0)));
    }
}
