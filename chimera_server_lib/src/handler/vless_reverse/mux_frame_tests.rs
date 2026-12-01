use super::*;

use crate::address::{Address, NetLocation};

fn destination(network: TargetNetwork, address: Address, port: u16) -> Destination {
    Destination {
        network,
        location: NetLocation::new(address, port),
    }
}

#[test]
fn duplicate_session_id_fails_closed_until_end() {
    let new = FrameMetadata {
        session_id: 42,
        status: SessionStatus::New,
        option: FrameOption::default(),
        target: Some(destination(
            TargetNetwork::Tcp,
            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            80,
        )),
        source: None,
        local: None,
        global_id: None,
    };
    let mut tracker = SessionIdTracker::default();
    tracker
        .observe(&new)
        .expect("first session id is available");

    let error = tracker
        .observe(&new)
        .expect_err("duplicate New session id must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    tracker
        .observe(&FrameMetadata {
            session_id: 42,
            status: SessionStatus::End,
            option: FrameOption::default(),
            target: None,
            source: None,
            local: None,
            global_id: None,
        })
        .expect("end releases the session id");
    tracker
        .observe(&new)
        .expect("session id can be reused after End");
}
