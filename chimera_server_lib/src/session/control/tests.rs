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
