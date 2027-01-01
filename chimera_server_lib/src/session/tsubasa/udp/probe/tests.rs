use super::*;
use crate::session::tsubasa::udp::Upstream;
use std::time::Duration;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(2);

async fn pair() -> (UdpSocket, Upstream) {
    let target = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = Upstream::connect(target.local_addr().unwrap())
        .await
        .unwrap();
    target
        .connect(peer.socket.get_ref().local_addr().unwrap())
        .unwrap();
    (target, peer)
}

async fn read<'a>(peer: &'a Upstream, expected: &[u8]) -> Read<'a> {
    let mut data = Vec::with_capacity(64);
    let guard = timeout(DEADLINE, recv(&peer.socket, &mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, expected);
    guard
}

#[tokio::test]
async fn tsubasa_udp_empty_snapshot_preserves_a_later_edge() {
    let batch = Batch::default();
    let (mut left, mut right) = (Slot::default(), Slot::default());
    let (a, first) = pair().await;
    let (b, second) = pair().await;
    a.send(b"one").unwrap();
    b.send(b"two").unwrap();
    let pending = batch.join(&mut left, read(&first, b"one").await).unwrap();
    let other = batch.join(&mut right, read(&second, b"two").await).unwrap();
    assert!(!other.finish());

    // Let the reactor see the new datagram before clearing the old edge.
    a.send(b"").unwrap();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!pending.finish());
    drop(read(&first, b"").await);
    b.send(b"three").unwrap();
    drop(read(&second, b"three").await);
}

#[tokio::test]
async fn tsubasa_udp_cancelled_probe_flushes_peers_and_releases_its_slot() {
    let batch = Batch::default();
    let (mut left, mut right) = (Slot::default(), Slot::default());
    let (a, first) = pair().await;
    let (b, second) = pair().await;
    a.send(b"a").unwrap();
    a.send(b"").unwrap();
    b.send(b"b").unwrap();
    let pending = batch.join(&mut left, read(&first, b"a").await).unwrap();
    let cancelled = batch.join(&mut right, read(&second, b"b").await).unwrap();
    drop(cancelled);
    assert!(batch.0.lock().unwrap().fds.is_empty());
    assert!(pending.finish());
    drop(second);

    let (c, third) = pair().await;
    c.send(b"new").unwrap();
    let empty = batch.join(&mut left, read(&first, b"").await).unwrap();
    let reused = batch.join(&mut right, read(&third, b"new").await).unwrap();
    assert!(!reused.finish());
    assert!(!empty.finish());
}

#[tokio::test]
async fn tsubasa_udp_connected_error_survives_a_group_check() {
    let batch = Batch::default();
    let (mut left, mut right) = (Slot::default(), Slot::default());
    let (a, first) = pair().await;
    let (b, second) = pair().await;
    a.send(b"a").unwrap();
    b.send(b"b").unwrap();
    let pending = batch.join(&mut left, read(&first, b"a").await).unwrap();
    let other = batch.join(&mut right, read(&second, b"b").await).unwrap();
    drop(a);
    first.socket.get_ref().send(b"closed").unwrap();
    // Wait until the kernel has signalled a connected UDP error.
    timeout(DEADLINE, first.socket.ready(Interest::ERROR))
        .await
        .unwrap()
        .unwrap()
        .retain_ready();
    assert!(!other.finish());
    assert!(pending.finish());
    let mut data = Vec::with_capacity(64);
    let result = timeout(DEADLINE, recv(&first.socket, &mut data))
        .await
        .unwrap();
    assert!(
        matches!(result, Err(err) if err.kind() == io::ErrorKind::ConnectionRefused)
    );
}

#[tokio::test]
async fn tsubasa_udp_probe_bound_is_independent_of_ticket_lifetime() {
    let batch = Batch::default();
    let mut peers = Vec::new();
    for _ in 0..=LIMIT {
        let (socket, peer) = pair().await;
        socket.send(b"x").unwrap();
        peers.push((socket, peer, Slot::default()));
    }
    let mut tickets = Vec::new();
    for (_, peer, slot) in &mut peers {
        tickets.push(batch.join(slot, read(peer, b"x").await).unwrap());
    }
    assert_eq!(batch.0.lock().unwrap().fds.len(), 1);
    // No syscall for a single socket. Use the normal bounded drain.
    assert!(tickets.pop().unwrap().finish());
    assert!(tickets.into_iter().all(|t| !t.finish()));
}

#[tokio::test]
async fn tsubasa_udp_busy_batch_preserves_socket_readiness() {
    let batch = Batch::default();
    let mut slot = Slot::default();
    let (target, peer) = pair().await;
    target.send(b"one").unwrap();
    target.send(b"two").unwrap();
    let guard = read(&peer, b"one").await;
    {
        let _busy = batch.0.lock().unwrap();
        assert!(batch.join(&mut slot, guard).is_none());
    }
    drop(read(&peer, b"two").await);
}
