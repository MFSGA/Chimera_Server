use super::*;

#[test]
fn snapshot_is_exact_and_grants_fence_stale_handshakes() {
    let index = Index::default();
    let x = index.attach("x", 1, "vless", HashSet::from([1, 2]));
    let y = index.attach("y", 2, "vless", HashSet::from([1]));
    let open = |s: &Scope, id| s.handshake().register(&s.tag, "vless", id).unwrap();
    let a = open(&x, "1");
    let b = open(&x, "2");
    let second = open(&y, "1");
    let pending = x.handshake();
    let unrelated = x.handshake();
    let first = index.select(&[1]);
    assert_eq!(first.len(), 2);
    let (_, old) = x.revoke(1);
    assert_eq!(old.len(), 1);
    assert!(a.signal.cancel.is_cancelled());
    assert!(!second.signal.cancel.is_cancelled());
    assert!(!b.signal.cancel.is_cancelled());
    assert!(!old[0].exited.is_cancelled());
    drop(a);
    assert!(old[0].exited.is_cancelled());
    x.add(1);
    assert!(pending.register("x", "vless", "1").is_err());
    assert!(unrelated.register("x", "vless", "2").is_ok());
    let new = open(&x, "1");
    interrupt(&first);
    assert!(second.signal.cancel.is_cancelled());
    assert!(!new.signal.cancel.is_cancelled());
    x.retire();
    assert!(new.signal.cancel.is_cancelled());
    assert!(x.handshake().register("x", "vless", "1").is_err());
    drop((b, second, new));
    assert!(index.0.lock().unwrap().streams.is_empty());
}

#[test]
fn rejects_aliases_and_foreign_bindings() {
    for invalid in [
        "",
        "-1",
        "+1",
        " 1",
        "1 ",
        "0",
        "01",
        "1.0",
        "1e0",
        "9007199254740992",
        "９",
    ] {
        assert_eq!(panel_id(invalid), None);
    }
    assert_eq!(panel_id("9007199254740991"), Some(9_007_199_254_740_991));
    let index = Index::default();
    let scope = index.attach("a", 7, "vless", HashSet::from([1]));
    for (tag, protocol, user) in [
        ("a", "trojan", "1"),
        ("b", "vless", "1"),
        ("a", "vless", "2"),
    ] {
        assert!(scope.handshake().register(tag, protocol, user).is_err());
    }
    assert!(index.select(&[1, 2]).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn racing_retirement_never_leaves_an_old_relay_or_touches_a_fresh_one() {
    let index = Index::default();
    let scope = index.attach("x", 7, "vless", HashSet::from([1, 2]));
    let other = scope.handshake().register("x", "vless", "2").unwrap();
    for _ in 0..128 {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let joining = tokio::spawn({
            let scope = scope.clone();
            let barrier = barrier.clone();
            async move {
                let ticket = scope.handshake();
                barrier.wait().await;
                ticket.register("x", "vless", "1")
            }
        });
        barrier.wait().await;
        let (_, cleanup) = scope.revoke(1);
        scope.add(1);
        let fresh = scope.handshake().register("x", "vless", "1").unwrap();
        if let Ok(old) = joining.await.unwrap() {
            assert!(old.signal.cancel.is_cancelled());
            assert_eq!(cleanup.len(), 1);
        }
        interrupt(&cleanup);
        assert!(!fresh.signal.cancel.is_cancelled());
        assert!(!other.signal.cancel.is_cancelled());
    }
    assert!(index.select(&[1]).is_empty());
    assert_eq!(index.select(&[2]).len(), 1);
}
