use std::{collections::HashMap, future::poll_fn, net::Ipv4Addr, sync::Arc};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf, duplex},
    net::UdpSocket,
    time::{Duration, timeout},
};

use crate::{
    address::Address,
    async_stream::{AsyncReadSessionMessage, AsyncWriteSessionMessage},
    resolver::NativeResolver,
    runtime::RuntimeState,
    session::udp::run_session_based_udp,
};

use super::*;

fn encode_data_frame(
    status: SessionStatus,
    session_id: u16,
    target: Option<NetLocation>,
    payload: &[u8],
) -> BytesMut {
    encode_data_frame_with_global_id(status, session_id, target, payload, None)
}

fn encode_data_frame_with_global_id(
    status: SessionStatus,
    session_id: u16,
    target: Option<NetLocation>,
    payload: &[u8],
    global_id: Option<[u8; 8]>,
) -> BytesMut {
    let mut frame = BytesMut::new();
    FrameMetadata {
        session_id,
        status,
        option: FrameOption::default().with_data(),
        network: target.as_ref().map(|_| TargetNetwork::Udp),
        target,
        global_id,
    }
    .encode(&mut frame)
    .expect("encode XUDP metadata");
    frame.put_u16(payload.len() as u16);
    frame.extend_from_slice(payload);
    frame
}

async fn read_response_frame(
    client: &mut tokio::io::DuplexStream,
) -> (FrameMetadata, Vec<u8>) {
    let mut length_bytes = [0u8; 2];
    timeout(Duration::from_secs(5), client.read_exact(&mut length_bytes))
        .await
        .expect("XUDP response metadata timeout")
        .expect("read XUDP response metadata length");
    let metadata_length = u16::from_be_bytes(length_bytes) as usize;
    let mut metadata_bytes = BytesMut::from(&length_bytes[..]);
    metadata_bytes.resize(2 + metadata_length, 0);
    client
        .read_exact(&mut metadata_bytes[2..])
        .await
        .expect("read XUDP response metadata");
    let metadata = FrameMetadata::decode(&mut metadata_bytes)
        .expect("decode XUDP response metadata")
        .expect("complete XUDP response metadata");
    assert!(metadata_bytes.is_empty());

    let payload = if metadata.option.has_data() {
        let mut payload_length = [0u8; 2];
        client
            .read_exact(&mut payload_length)
            .await
            .expect("read XUDP response payload length");
        let mut payload = vec![0u8; u16::from_be_bytes(payload_length) as usize];
        client
            .read_exact(&mut payload)
            .await
            .expect("read XUDP response payload");
        payload
    } else {
        Vec::new()
    };
    (metadata, payload)
}

fn encode_control_frame(status: SessionStatus, session_id: u16) -> BytesMut {
    let mut frame = BytesMut::new();
    FrameMetadata {
        session_id,
        status,
        option: FrameOption::default(),
        network: None,
        target: None,
        global_id: None,
    }
    .encode(&mut frame)
    .expect("encode XUDP control metadata");
    frame
}

fn encode_error_frame(session_id: u16, payload: &[u8]) -> BytesMut {
    let mut frame = BytesMut::new();
    FrameMetadata {
        session_id,
        status: SessionStatus::End,
        option: FrameOption::from(FrameOption::ERROR).with_data(),
        network: None,
        target: None,
        global_id: None,
    }
    .encode(&mut frame)
    .expect("encode XUDP error metadata");
    frame.put_u16(payload.len() as u16);
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn metadata_only_new_initializes_target_for_following_keep() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut input = BytesMut::new();
    FrameMetadata {
        session_id: 39,
        status: SessionStatus::New,
        option: FrameOption::default(),
        network: Some(TargetNetwork::Udp),
        target: Some(target.clone()),
        global_id: None,
    }
    .encode(&mut input)
    .expect("encode metadata-only XUDP New frame");
    input.extend_from_slice(&encode_data_frame(
        SessionStatus::Keep,
        39,
        None,
        b"payload",
    ));
    let mut sessions = HashMap::new();

    let DecodedFrame::Data {
        session_id,
        payload,
        target: decoded_target,
        global_id,
        is_new,
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode metadata-only New and following Keep")
        .expect("following Keep must produce data")
    else {
        panic!("following Keep decoded as End");
    };

    assert_eq!(session_id, 39);
    assert_eq!(payload.as_ref(), b"payload");
    assert_eq!(decoded_target, target);
    assert_eq!(global_id, None);
    assert!(!is_new);
    assert_eq!(sessions.get(&39).unwrap().target, target);
    assert!(input.is_empty());
}

#[test]
fn keep_reuses_hostname_target_and_global_id_without_inline_metadata() {
    let target = NetLocation::from_str("benchmark.example.invalid:5353", None)
        .expect("valid hostname target");
    let global_id = [1, 3, 5, 7, 9, 11, 13, 15];
    let mut sessions = HashMap::new();
    let mut first = encode_data_frame_with_global_id(
        SessionStatus::New,
        44,
        Some(target.clone()),
        b"first",
        Some(global_id),
    );
    decode_frame(&mut first, &mut sessions)
        .expect("decode initial XUDP New")
        .expect("initial XUDP New data");

    let mut keep = encode_data_frame(SessionStatus::Keep, 44, None, b"next");
    let DecodedFrame::Data {
        payload,
        target: decoded_target,
        global_id: decoded_global_id,
        is_new,
        ..
    } = decode_frame(&mut keep, &mut sessions)
        .expect("decode XUDP Keep")
        .expect("XUDP Keep data")
    else {
        panic!("XUDP Keep decoded as End");
    };

    assert_eq!(payload.as_ref(), b"next");
    assert_eq!(decoded_target, target);
    assert_eq!(decoded_global_id, Some(global_id));
    assert!(!is_new);
    assert_eq!(sessions.get(&44).unwrap().target, target);
    assert_eq!(sessions.get(&44).unwrap().global_id, Some(global_id));
}

#[test]
fn zero_global_id_is_normalized_to_none() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut input = encode_data_frame_with_global_id(
        SessionStatus::New,
        40,
        Some(target),
        b"payload",
        Some([0; 8]),
    );
    let mut sessions = HashMap::new();

    let DecodedFrame::Data { global_id, .. } =
        decode_frame(&mut input, &mut sessions)
            .expect("decode zero GlobalID XUDP frame")
            .expect("zero GlobalID XUDP data frame")
    else {
        panic!("zero GlobalID XUDP frame decoded as End");
    };
    assert_eq!(global_id, None);
    assert_eq!(sessions.get(&40).unwrap().global_id, None);
}

#[test]
fn duplicate_new_without_global_id_is_rejected() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut first =
        encode_data_frame(SessionStatus::New, 41, Some(target.clone()), b"first");
    let mut sessions = HashMap::new();
    let decoded = decode_frame(&mut first, &mut sessions)
        .expect("decode initial XUDP New")
        .expect("initial XUDP New data");
    assert!(matches!(decoded, DecodedFrame::Data { is_new: true, .. }));

    let mut duplicate =
        encode_data_frame(SessionStatus::New, 41, Some(target), b"duplicate");
    let error = decode_frame(&mut duplicate, &mut sessions)
        .expect_err("duplicate XUDP New without GlobalID must fail");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("duplicate XUDP session ID: 41"));
    assert!(sessions.contains_key(&41));
}

#[test]
fn duplicate_new_with_different_global_id_is_rejected() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let first_global_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let second_global_id = [8, 7, 6, 5, 4, 3, 2, 1];
    let mut first = encode_data_frame_with_global_id(
        SessionStatus::New,
        42,
        Some(target.clone()),
        b"first",
        Some(first_global_id),
    );
    let mut sessions = HashMap::new();
    decode_frame(&mut first, &mut sessions)
        .expect("decode initial GlobalID XUDP New")
        .expect("initial GlobalID XUDP New data");

    let mut duplicate = encode_data_frame_with_global_id(
        SessionStatus::New,
        42,
        Some(target),
        b"duplicate",
        Some(second_global_id),
    );
    let error = decode_frame(&mut duplicate, &mut sessions)
        .expect_err("duplicate XUDP New with a different GlobalID must fail");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("duplicate XUDP session ID: 42"));
    assert_eq!(sessions.get(&42).unwrap().global_id, Some(first_global_id));
}

#[test]
fn duplicate_new_with_same_global_id_is_a_new_attachment() {
    let first_target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let second_target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 5353);
    let global_id = [9, 10, 11, 12, 13, 14, 15, 16];
    let mut sessions = HashMap::new();
    let mut first = encode_data_frame_with_global_id(
        SessionStatus::New,
        43,
        Some(first_target),
        b"first",
        Some(global_id),
    );
    decode_frame(&mut first, &mut sessions)
        .expect("decode first GlobalID XUDP New")
        .expect("first GlobalID XUDP New data");

    let mut duplicate = encode_data_frame_with_global_id(
        SessionStatus::New,
        43,
        Some(second_target.clone()),
        b"reattach",
        Some(global_id),
    );
    let DecodedFrame::Data {
        session_id,
        payload,
        target,
        global_id: decoded_global_id,
        is_new,
    } = decode_frame(&mut duplicate, &mut sessions)
        .expect("decode repeated GlobalID XUDP New")
        .expect("repeated GlobalID XUDP New data")
    else {
        panic!("repeated GlobalID XUDP New decoded as End");
    };

    assert_eq!(session_id, 43);
    assert_eq!(payload.as_ref(), b"reattach");
    assert_eq!(target, second_target);
    assert_eq!(decoded_global_id, Some(global_id));
    assert!(is_new);
    assert_eq!(sessions.get(&43).unwrap().target, second_target);
    assert_eq!(sessions.get(&43).unwrap().global_id, Some(global_id));
}

#[test]
fn peer_error_ends_only_its_session_and_consumes_payload() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut input = encode_error_frame(41, b"ignored error details");
    input.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        42,
        Some(target.clone()),
        b"next",
    ));
    let mut sessions = HashMap::from([(
        41,
        XudpSessionState {
            network: TargetNetwork::Udp,
            target,
            global_id: None,
        },
    )]);

    assert_eq!(
        decode_frame(&mut input, &mut sessions).expect("decode XUDP peer error"),
        Some(DecodedFrame::End {
            session_id: 41,
            reply: false,
        })
    );
    assert!(!sessions.contains_key(&41));

    let DecodedFrame::Data {
        session_id,
        payload,
        target,
        ..
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode frame after XUDP peer error")
        .expect("frame after XUDP peer error should remain readable")
    else {
        panic!("frame after XUDP peer error decoded as End");
    };
    assert_eq!(session_id, 42);
    assert_eq!(payload.as_ref(), b"next");
    assert_eq!(target.port(), 53);
    assert!(input.is_empty());
}

#[test]
fn unknown_keep_requests_end_without_creating_session() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut input =
        encode_data_frame(SessionStatus::Keep, 51, Some(target.clone()), b"orphan");
    input.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        52,
        Some(target),
        b"next",
    ));
    let mut sessions = HashMap::new();

    assert_eq!(
        decode_frame(&mut input, &mut sessions).expect("decode unknown XUDP Keep"),
        Some(DecodedFrame::End {
            session_id: 51,
            reply: true,
        })
    );
    assert!(!sessions.contains_key(&51));

    let DecodedFrame::Data {
        session_id,
        payload,
        ..
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode frame after unknown XUDP Keep")
        .expect("frame after unknown XUDP Keep should remain readable")
    else {
        panic!("frame after unknown XUDP Keep decoded as End");
    };
    assert_eq!(session_id, 52);
    assert_eq!(payload.as_ref(), b"next");
    assert!(input.is_empty());
}

#[test]
fn keepalive_payload_is_discarded_before_next_data_frame() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut input = encode_data_frame(
        SessionStatus::KeepAlive,
        61,
        None,
        b"ignored heartbeat payload",
    );
    input.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        62,
        Some(target),
        b"next",
    ));
    let mut sessions = HashMap::new();

    let DecodedFrame::Data {
        session_id,
        payload,
        ..
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode XUDP KeepAlive followed by data")
        .expect("data after XUDP KeepAlive should remain readable")
    else {
        panic!("data after XUDP KeepAlive decoded as End");
    };
    assert_eq!(session_id, 62);
    assert_eq!(payload.as_ref(), b"next");
    assert!(input.is_empty());
}

#[tokio::test]
async fn local_end_invalidates_buffered_keep_and_permits_a_fresh_new() {
    let (mut client, server) = duplex(2048);
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut frames =
        encode_data_frame(SessionStatus::New, 61, Some(target.clone()), b"first");
    frames.extend_from_slice(&encode_data_frame(
        SessionStatus::Keep,
        61,
        None,
        b"late",
    ));
    frames.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        61,
        Some(target),
        b"fresh",
    ));
    client.write_all(&frames).await.unwrap();
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let first = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .unwrap();
    assert!(
        matches!(first, SessionMessage::Data {is_new:true,payload,..} if payload == b"first")
    );
    poll_fn(|cx| Pin::new(&mut stream).poll_write_session_end(cx, 61, true))
        .await
        .unwrap();
    let late = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .unwrap();
    assert_eq!(late, SessionMessage::End { session_id: 61 });
    let fresh = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .unwrap();
    assert!(
        matches!(fresh, SessionMessage::Data {is_new:true,payload,..} if payload == b"fresh")
    );
}

#[tokio::test]
async fn unknown_keep_writes_end_reply_and_keeps_stream_open() {
    let (mut client, server) = duplex(2048);
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut frames = encode_data_frame(SessionStatus::Keep, 71, None, b"orphan");
    frames.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        72,
        Some(target),
        b"next",
    ));
    client
        .write_all(&frames)
        .await
        .expect("write unknown Keep and following New frame");

    let mut stream = XudpMessageStream::with_write_prefix(
        Box::new(TestStream(server)),
        vec![0, 0],
    );
    let end = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read local End event for unknown Keep");
    assert_eq!(end, SessionMessage::End { session_id: 71 });

    let mut response_prefix = [0u8; 2];
    client
        .read_exact(&mut response_prefix)
        .await
        .expect("read VLESS response prefix before XUDP End reply");
    assert_eq!(response_prefix, [0, 0]);

    let mut length_bytes = [0u8; 2];
    client
        .read_exact(&mut length_bytes)
        .await
        .expect("read XUDP End reply metadata length");
    let metadata_length = u16::from_be_bytes(length_bytes) as usize;
    let mut raw = BytesMut::from(&length_bytes[..]);
    raw.resize(2 + metadata_length, 0);
    client
        .read_exact(&mut raw[2..])
        .await
        .expect("read XUDP End reply metadata");
    let metadata = FrameMetadata::decode(&mut raw)
        .expect("decode XUDP End reply")
        .expect("complete XUDP End reply");
    assert_eq!(metadata.session_id, 71);
    assert_eq!(metadata.status, SessionStatus::End);
    assert!(!metadata.option.has_data());
    assert!(!metadata.option.has_error());
    assert!(raw.is_empty());

    let next = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read data after unknown Keep");
    assert!(matches!(
        next,
        SessionMessage::Data {
            session_id: 72,
            payload,
            ..
        } if payload.as_slice() == b"next"
    ));
}

#[test]
fn iterative_decoder_skips_control_frames_before_data() {
    let mut input = BytesMut::new();
    for session_id in 0..64 {
        input.extend_from_slice(&encode_control_frame(
            SessionStatus::KeepAlive,
            session_id,
        ));
    }
    input.extend_from_slice(&encode_data_frame(
        SessionStatus::New,
        91,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        b"payload",
    ));
    let mut sessions = HashMap::new();

    let DecodedFrame::Data {
        session_id,
        payload,
        target,
        ..
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode XUDP controls and data")
        .expect("XUDP data frame should exist")
    else {
        panic!("XUDP data frame decoded as a control event");
    };

    assert_eq!(session_id, 91);
    assert_eq!(payload.as_ref(), b"payload");
    assert_eq!(target.port(), 53);
    assert!(input.is_empty());
}

#[test]
fn truncated_data_frame_prefixes_do_not_consume_or_mutate_state() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let frame =
        encode_data_frame(SessionStatus::New, 90, Some(target), b"complete-payload");

    for prefix_length in 0..frame.len() {
        let mut input = BytesMut::from(&frame[..prefix_length]);
        let original = input.clone();
        let mut sessions = HashMap::new();

        let decoded = decode_frame(&mut input, &mut sessions)
            .expect("truncated XUDP prefix must remain a partial frame");

        assert_eq!(decoded, None, "prefix length {prefix_length}");
        assert_eq!(input, original, "prefix length {prefix_length}");
        assert!(sessions.is_empty(), "prefix length {prefix_length}");
    }
}

#[tokio::test]
async fn session_message_owns_payload_without_a_caller_buffer() {
    let (mut client, server) = duplex(2048);
    let frame = encode_data_frame(
        SessionStatus::New,
        89,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        b"payload-too-large",
    );
    client
        .write_all(&frame)
        .await
        .expect("write oversized-for-caller XUDP frame");
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));

    let message = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read XUDP payload without caller buffer");
    let SessionMessage::Data { payload, .. } = message else {
        panic!("XUDP data frame decoded as End");
    };
    assert_eq!(payload.as_slice(), b"payload-too-large");
}

#[tokio::test]
async fn maximum_udp_payload_survives_session_message_handoff() {
    let payload = vec![0xa5; u16::MAX as usize];
    let (mut client, server) = duplex(70 * 1024);
    let frame = encode_data_frame(
        SessionStatus::New,
        90,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        &payload,
    );
    client
        .write_all(&frame)
        .await
        .expect("write maximum-size XUDP frame");
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));

    let message = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read maximum-size XUDP session message");
    let SessionMessage::Data {
        session_id,
        payload: received,
        ..
    } = message
    else {
        panic!("maximum-size XUDP data frame decoded as End");
    };

    assert_eq!(session_id, 90);
    assert_eq!(received.len(), u16::MAX as usize);
    assert_eq!(received, payload);
}

#[test]
fn maximum_udp_payload_decodes_without_truncation() {
    let payload = vec![0x5a; u16::MAX as usize];
    let mut input = encode_data_frame(
        SessionStatus::New,
        88,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        &payload,
    );
    let mut sessions = HashMap::new();

    let DecodedFrame::Data {
        session_id,
        payload: decoded_payload,
        ..
    } = decode_frame(&mut input, &mut sessions)
        .expect("decode maximum-size XUDP payload")
        .expect("maximum-size XUDP payload must produce data")
    else {
        panic!("maximum-size XUDP payload decoded as End");
    };

    assert_eq!(session_id, 88);
    assert_eq!(decoded_payload.len(), u16::MAX as usize);
    assert_eq!(decoded_payload, payload);
    assert!(input.is_empty());
}

#[test]
fn rejects_excessive_consecutive_control_frames() {
    let mut input = BytesMut::new();
    for session_id in 0..=MAX_CONSECUTIVE_CONTROL_FRAMES {
        input.extend_from_slice(&encode_control_frame(
            SessionStatus::KeepAlive,
            session_id as u16,
        ));
    }
    let mut sessions = HashMap::new();

    let error = decode_frame(&mut input, &mut sessions)
        .expect_err("excessive XUDP control frames must be rejected");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("consecutive control frames"));
}

#[test]
fn rejects_excessive_control_frames_split_across_decode_calls() {
    let mut sessions = HashMap::new();
    let mut consecutive_control_frames = 0usize;

    for session_id in 0..MAX_CONSECUTIVE_CONTROL_FRAMES {
        let mut input =
            encode_control_frame(SessionStatus::KeepAlive, session_id as u16);
        assert_eq!(
            decode_frame_with_control_count(
                &mut input,
                &mut sessions,
                &mut consecutive_control_frames,
            )
            .expect("control frame below the limit must decode"),
            None
        );
        assert!(input.is_empty());
    }
    assert_eq!(consecutive_control_frames, MAX_CONSECUTIVE_CONTROL_FRAMES);

    let mut input = encode_control_frame(
        SessionStatus::KeepAlive,
        MAX_CONSECUTIVE_CONTROL_FRAMES as u16,
    );
    let error = decode_frame_with_control_count(
        &mut input,
        &mut sessions,
        &mut consecutive_control_frames,
    )
    .expect_err("split control frames above the limit must be rejected");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("consecutive control frames"));
}

#[test]
fn data_resets_split_control_frame_limit() {
    let mut sessions = HashMap::new();
    let mut consecutive_control_frames = 0usize;
    for session_id in 0..MAX_CONSECUTIVE_CONTROL_FRAMES {
        let mut input =
            encode_control_frame(SessionStatus::KeepAlive, session_id as u16);
        decode_frame_with_control_count(
            &mut input,
            &mut sessions,
            &mut consecutive_control_frames,
        )
        .expect("control frame below the limit must decode");
    }

    let mut data = encode_data_frame(
        SessionStatus::New,
        77,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        b"reset",
    );
    assert!(matches!(
        decode_frame_with_control_count(
            &mut data,
            &mut sessions,
            &mut consecutive_control_frames,
        )
        .expect("data after controls must decode"),
        Some(DecodedFrame::Data { session_id: 77, .. })
    ));
    assert_eq!(consecutive_control_frames, 0);

    let mut next_control = encode_control_frame(SessionStatus::KeepAlive, 78);
    assert_eq!(
        decode_frame_with_control_count(
            &mut next_control,
            &mut sessions,
            &mut consecutive_control_frames,
        )
        .expect("control frame after data must start a new sequence"),
        None
    );
    assert_eq!(consecutive_control_frames, 1);
}

#[tokio::test]
async fn fragmented_frame_is_reassembled_across_single_byte_reads() {
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let frame =
        encode_data_frame(SessionStatus::New, 94, Some(target), b"fragmented");
    let (mut client, server) = duplex(2048);
    let writer = tokio::spawn(async move {
        for byte in frame {
            client
                .write_all(&[byte])
                .await
                .expect("write fragmented XUDP byte");
            tokio::task::yield_now().await;
        }
    });
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let message = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx)),
    )
    .await
    .expect("fragmented XUDP frame timeout")
    .expect("read fragmented XUDP frame");

    assert!(matches!(
        message,
        SessionMessage::Data {
            session_id: 94,
            payload,
            is_new: true,
            ..
        } if payload.as_slice() == b"fragmented"
    ));
    writer.await.expect("fragmented XUDP writer task");
}

#[tokio::test]
async fn coalesced_frames_preserve_order_across_channel_backpressure() {
    const FRAME_COUNT: u16 = CHANNEL_CAPACITY as u16 + 5;
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut frames = encode_data_frame(SessionStatus::New, 95, Some(target), &[0]);
    for sequence in 1..FRAME_COUNT {
        frames.extend_from_slice(&encode_data_frame(
            SessionStatus::Keep,
            95,
            None,
            &[sequence as u8],
        ));
    }

    let (mut client, server) = duplex(4096);
    client
        .write_all(&frames)
        .await
        .expect("write coalesced XUDP frames");
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));

    for expected in 0..FRAME_COUNT {
        let message = timeout(
            Duration::from_secs(1),
            poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx)),
        )
        .await
        .expect("coalesced XUDP frame timeout")
        .expect("read coalesced XUDP frame");
        assert!(matches!(
            message,
            SessionMessage::Data {
                session_id: 95,
                payload,
                is_new,
                ..
            } if is_new == (expected == 0) && payload.as_slice() == [expected as u8]
        ));
    }
}

#[tokio::test]
async fn partial_frame_eof_is_reported_without_hanging() {
    let frame = encode_data_frame(
        SessionStatus::New,
        96,
        Some(NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53)),
        b"incomplete",
    );
    let (mut client, server) = duplex(2048);
    client
        .write_all(&frame[..frame.len() - 1])
        .await
        .expect("write partial XUDP frame");
    client
        .shutdown()
        .await
        .expect("shutdown partial XUDP writer");
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let error = timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx)),
    )
    .await
    .expect("partial XUDP EOF must not hang")
    .expect_err("partial XUDP frame at EOF must fail");

    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn reads_new_and_keep_frames_for_same_session() {
    let (mut client, server) = duplex(2048);
    let target = NetLocation::new(Address::from("example.test").unwrap(), 53);
    let global_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut frames = encode_data_frame_with_global_id(
        SessionStatus::New,
        17,
        Some(target),
        b"first",
        Some(global_id),
    );
    frames.extend_from_slice(&encode_data_frame(
        SessionStatus::Keep,
        17,
        None,
        b"second",
    ));
    client.write_all(&frames).await.expect("write XUDP frames");

    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    for (expected, expected_is_new) in
        [(b"first".as_slice(), true), (b"second".as_slice(), false)]
    {
        let (payload, session_id, target, actual_global_id, is_new) =
            poll_fn(|cx| {
                match Pin::new(&mut stream).poll_read_session_message(cx) {
                    Poll::Ready(Ok(SessionMessage::Data {
                        session_id,
                        target,
                        payload,
                        global_id,
                        is_new,
                    })) => Poll::Ready(Ok((
                        payload, session_id, target, global_id, is_new,
                    ))),
                    Poll::Ready(Ok(_)) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected XUDP End while reading data",
                    ))),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
            .expect("read XUDP message");
        assert_eq!(payload.as_slice(), expected);
        assert_eq!(session_id, 17);
        assert_eq!(
            target,
            NetLocation::new(Address::from("example.test").unwrap(), 53)
        );
        assert_eq!(actual_global_id, Some(global_id));
        assert_eq!(is_new, expected_is_new);
    }
}

#[tokio::test]
async fn repeated_global_new_preserves_queued_payload_and_udp_socket() {
    check_repeated_new(false).await;
}

#[cfg(feature = "api")]
#[tokio::test]
async fn managed_repeated_new_keeps_queued_payload_and_socket() {
    check_repeated_new(true).await;
}

async fn check_repeated_new(managed: bool) {
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind repeated GlobalID echo socket");
    let echo_address = echo_socket
        .local_addr()
        .expect("repeated GlobalID echo address");
    let (peer_sender, mut peer_receiver) = mpsc::channel(2);
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        for expected in [b"first".as_slice(), b"second".as_slice()] {
            let (length, peer) =
                timeout(Duration::from_secs(5), echo_socket.recv_from(&mut buffer))
                    .await
                    .expect("repeated GlobalID UDP request timeout")
                    .expect("receive repeated GlobalID UDP request");
            assert_eq!(&buffer[..length], expected);
            peer_sender
                .send(peer)
                .await
                .expect("record repeated GlobalID UDP peer");
            echo_socket
                .send_to(&buffer[..length], peer)
                .await
                .expect("echo repeated GlobalID UDP response");
        }
    });

    let target = NetLocation::from_ip_addr(echo_address.ip(), echo_address.port());
    let global_id = [21, 22, 23, 24, 25, 26, 27, 28];
    let mut frames = encode_data_frame_with_global_id(
        SessionStatus::New,
        24,
        Some(target.clone()),
        b"first",
        Some(global_id),
    );
    frames.extend_from_slice(&encode_data_frame_with_global_id(
        SessionStatus::New,
        24,
        Some(target),
        b"second",
        Some(global_id),
    ));

    let (mut client, server) = duplex(4096);
    client
        .write_all(&frames)
        .await
        .expect("write repeated GlobalID New frames");
    let stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let runtime = RuntimeState::new(Vec::new(), Vec::new()).data_plane();
    #[cfg(feature = "api")]
    let runtime = runtime.with_session_scope(managed.then(|| {
        crate::session::control::Index::default().attach(
            "panel",
            1,
            "vless",
            std::collections::HashSet::from([1]),
        )
    }));
    #[cfg(not(feature = "api"))]
    assert!(!managed);
    let relay_task = tokio::spawn(run_session_based_udp(
        Box::new(stream),
        runtime,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 43024)),
        None,
        None,
    ));

    for expected in [b"first".as_slice(), b"second".as_slice()] {
        let (metadata, payload) = read_response_frame(&mut client).await;
        assert_eq!(metadata.session_id, 24);
        assert_eq!(metadata.status, SessionStatus::Keep);
        assert_eq!(metadata.network, Some(TargetNetwork::Udp));
        assert_eq!(payload, expected);
    }

    let first_peer = peer_receiver
        .recv()
        .await
        .expect("first repeated GlobalID UDP peer");
    let second_peer = peer_receiver
        .recv()
        .await
        .expect("second repeated GlobalID UDP peer");
    assert_eq!(first_peer, second_peer);

    echo_task.await.expect("repeated GlobalID echo task");
    relay_task.abort();
}

#[tokio::test]
async fn global_id_takeover_across_session_ids_rebinds_responses() {
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind cross-session GlobalID echo socket");
    let echo_address = echo_socket
        .local_addr()
        .expect("cross-session GlobalID echo address");
    let (peer_sender, mut peer_receiver) = mpsc::channel(2);
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        for expected in [b"first".as_slice(), b"second".as_slice()] {
            let (length, peer) =
                timeout(Duration::from_secs(5), echo_socket.recv_from(&mut buffer))
                    .await
                    .expect("cross-session GlobalID UDP request timeout")
                    .expect("receive cross-session GlobalID UDP request");
            assert_eq!(&buffer[..length], expected);
            peer_sender
                .send(peer)
                .await
                .expect("record cross-session GlobalID UDP peer");
            echo_socket
                .send_to(&buffer[..length], peer)
                .await
                .expect("echo cross-session GlobalID UDP response");
        }
    });

    let target = NetLocation::from_ip_addr(echo_address.ip(), echo_address.port());
    let global_id = [31, 32, 33, 34, 35, 36, 37, 38];
    let mut frames = encode_data_frame_with_global_id(
        SessionStatus::New,
        24,
        Some(target.clone()),
        b"first",
        Some(global_id),
    );
    frames.extend_from_slice(&encode_data_frame_with_global_id(
        SessionStatus::New,
        25,
        Some(target),
        b"second",
        Some(global_id),
    ));

    let (mut client, server) = duplex(4096);
    client
        .write_all(&frames)
        .await
        .expect("write cross-session GlobalID New frames");
    let stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let relay_task = tokio::spawn(run_session_based_udp(
        Box::new(stream),
        RuntimeState::new(Vec::new(), Vec::new()).data_plane(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 43025)),
        None,
        None,
    ));

    let mut end_count = 0;
    let mut payloads = Vec::new();
    for _ in 0..3 {
        let (metadata, payload) = read_response_frame(&mut client).await;
        match metadata.status {
            SessionStatus::End => {
                assert_eq!(metadata.session_id, 24);
                assert!(!metadata.option.has_data());
                assert!(payload.is_empty());
                end_count += 1;
            }
            SessionStatus::Keep => {
                assert_eq!(metadata.session_id, 25);
                assert!(metadata.option.has_data());
                assert_eq!(metadata.network, Some(TargetNetwork::Udp));
                payloads.push(payload);
            }
            status => {
                panic!("unexpected cross-session response status: {status:?}")
            }
        }
    }
    assert_eq!(end_count, 1);
    assert_eq!(payloads, [b"first".to_vec(), b"second".to_vec()]);

    let first_peer = peer_receiver
        .recv()
        .await
        .expect("first cross-session GlobalID UDP peer");
    let second_peer = peer_receiver
        .recv()
        .await
        .expect("second cross-session GlobalID UDP peer");
    assert_eq!(first_peer, second_peer);

    echo_task.await.expect("cross-session GlobalID echo task");
    relay_task.abort();
}

#[tokio::test]
async fn end_frame_is_forwarded_and_clears_codec_session() {
    let (mut client, server) = duplex(2048);
    let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), 53);
    let mut frames =
        encode_data_frame(SessionStatus::New, 31, Some(target), b"first");
    frames.extend_from_slice(&encode_control_frame(SessionStatus::End, 31));
    client
        .write_all(&frames)
        .await
        .expect("write XUDP session frames");

    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let first = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read XUDP data event");
    assert!(matches!(first, SessionMessage::Data { session_id: 31, .. }));

    let end = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .expect("read XUDP End event");
    assert_eq!(end, SessionMessage::End { session_id: 31 });
}

#[tokio::test]
async fn session_runtime_roundtrips_udp_payload() {
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind XUDP echo socket");
    let echo_address = echo_socket.local_addr().expect("XUDP echo address");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (length, peer) = echo_socket
            .recv_from(&mut buffer)
            .await
            .expect("receive XUDP echo request");
        echo_socket
            .send_to(&buffer[..length], peer)
            .await
            .expect("send XUDP echo response");
    });

    let (mut client, server) = duplex(2048);
    let frame = encode_data_frame(
        SessionStatus::New,
        23,
        Some(NetLocation::from_ip_addr(
            echo_address.ip(),
            echo_address.port(),
        )),
        b"ping",
    );
    client.write_all(&frame).await.expect("write XUDP request");
    let stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let relay_task = tokio::spawn(run_session_based_udp(
        Box::new(stream),
        RuntimeState::new(Vec::new(), Vec::new()).data_plane(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 43023)),
        None,
        None,
    ));

    let mut length_bytes = [0u8; 2];
    timeout(Duration::from_secs(5), client.read_exact(&mut length_bytes))
        .await
        .expect("XUDP response metadata timeout")
        .expect("read XUDP response metadata length");
    let metadata_length = u16::from_be_bytes(length_bytes) as usize;
    let mut response = BytesMut::from(&length_bytes[..]);
    response.resize(2 + metadata_length + 2 + 4, 0);
    client
        .read_exact(&mut response[2..])
        .await
        .expect("read XUDP response frame");

    let metadata = FrameMetadata::decode(&mut response)
        .expect("decode XUDP runtime response")
        .expect("complete XUDP runtime response");
    assert_eq!(metadata.session_id, 23);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert_eq!(metadata.network, Some(TargetNetwork::Udp));
    assert_eq!(
        metadata.target,
        Some(NetLocation::from_ip_addr(
            echo_address.ip(),
            echo_address.port(),
        ))
    );
    assert_eq!(response.get_u16(), 4);
    assert_eq!(&response[..], b"ping");

    echo_task.await.expect("XUDP echo task should finish");
    relay_task.abort();
}

#[tokio::test]
async fn session_runtime_uses_updated_user_domain_policy_for_new_session() {
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind dynamic XUDP echo socket");
    let echo_address = echo_socket.local_addr().expect("dynamic XUDP echo address");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (length, peer) = echo_socket
            .recv_from(&mut buffer)
            .await
            .expect("receive pre-update XUDP echo request");
        assert_eq!(&buffer[..length], b"before policy update");
        echo_socket
            .send_to(&buffer[..length], peer)
            .await
            .expect("send pre-update XUDP echo response");
    });

    let mut hosts = HashMap::new();
    hosts.insert("allowed.example".to_string(), vec![echo_address.ip()]);
    hosts.insert("blocked.example".to_string(), vec![echo_address.ip()]);
    let runtime = RuntimeState::new_with_resolver(
        Vec::new(),
        Vec::new(),
        Arc::new(NativeResolver::with_hosts(hosts)),
    );

    let (mut client, server) = duplex(4096);
    let allowed_target = NetLocation::new(
        Address::from("allowed.example").expect("allowed XUDP hostname"),
        echo_address.port(),
    );
    client
        .write_all(&encode_data_frame(
            SessionStatus::New,
            41,
            Some(allowed_target),
            b"before policy update",
        ))
        .await
        .expect("write pre-update XUDP request");

    let stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let relay_task = tokio::spawn(run_session_based_udp(
        Box::new(stream),
        runtime.clone().data_plane(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 43041)),
        None,
        None,
    ));

    let (metadata, payload) = read_response_frame(&mut client).await;
    assert_eq!(metadata.session_id, 41);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert_eq!(payload, b"before policy update");

    runtime
        .apply_user_domain_policy(
            "{\"version\":1,\"generatedAt\":\"2026-01-01T00:00:00.000Z\",\"sourceBackendVersion\":\"test\",\"targetNodeUuid\":\"node-1\",\"defaultAction\":\"reject\",\"users\":[],\"checksum\":\"sha256:5dbfd6c39173b845c52cf308e01156f5fbd6011600118d0fc6adc410217b871a\"}",
        )
        .expect("apply dynamic XUDP policy");

    let blocked_target = NetLocation::new(
        Address::from("blocked.example").expect("blocked XUDP hostname"),
        echo_address.port(),
    );
    client
        .write_all(&encode_data_frame(
            SessionStatus::New,
            42,
            Some(blocked_target),
            b"after policy update",
        ))
        .await
        .expect("write post-update XUDP request");
    let response = timeout(Duration::from_millis(500), client.read_u8()).await;
    assert!(
        response.is_err(),
        "a new XUDP session must observe the updated reject policy: {response:?}"
    );

    echo_task
        .await
        .expect("pre-update XUDP echo task should finish");
    relay_task.abort();
}

#[tokio::test]
async fn partial_writes_preserve_prefix_data_and_end_frames() {
    let source = SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53));
    let mut expected = BytesMut::from(&[0, 0][..]);
    FrameMetadata {
        session_id: 9,
        status: SessionStatus::Keep,
        option: FrameOption::default().with_data(),
        target: Some(NetLocation::from_ip_addr(source.ip(), source.port())),
        network: Some(TargetNetwork::Udp),
        global_id: None,
    }
    .encode(&mut expected)
    .expect("encode expected XUDP data metadata");
    expected.put_u16(4);
    expected.extend_from_slice(b"pong");
    for (session_id, has_error) in [(9, false), (10, true)] {
        FrameMetadata {
            session_id,
            status: SessionStatus::End,
            option: if has_error {
                FrameOption::default().with_error()
            } else {
                FrameOption::default()
            },
            target: None,
            network: None,
            global_id: None,
        }
        .encode(&mut expected)
        .expect("encode expected XUDP End metadata");
    }

    let (mut client, server) = duplex(1);
    let writer_task = tokio::spawn(async move {
        let mut stream = XudpMessageStream::with_write_prefix(
            Box::new(TestStream(server)),
            vec![0, 0],
        );
        poll_fn(|cx| {
            Pin::new(&mut stream).poll_write_session_message(cx, 9, b"pong", &source)
        })
        .await
        .expect("write XUDP data through one-byte transport");
        for (session_id, has_error) in [(9, false), (10, true)] {
            poll_fn(|cx| {
                Pin::new(&mut stream)
                    .poll_write_session_end(cx, session_id, has_error)
            })
            .await
            .expect("write XUDP End through one-byte transport");
        }
        poll_fn(|cx| Pin::new(&mut stream).poll_shutdown_message(cx))
            .await
            .expect("shutdown XUDP one-byte transport");
        assert!(
            stream.reader_task.is_none(),
            "explicit XUDP shutdown must await the reader task"
        );
    });

    let mut actual = Vec::new();
    client
        .read_to_end(&mut actual)
        .await
        .expect("read XUDP one-byte transport frames");
    writer_task.await.expect("XUDP partial writer task");

    assert_eq!(actual, expected.to_vec());
}

#[tokio::test]
async fn oversized_write_does_not_consume_or_emit_prefix() {
    let (mut client, server) = duplex(128);
    let mut stream = XudpMessageStream::with_write_prefix(
        Box::new(TestStream(server)),
        vec![0, 0],
    );
    let payload = vec![0u8; u16::MAX as usize + 1];
    let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

    let error = poll_fn(|cx| {
        Pin::new(&mut stream).poll_write_session_message(cx, 11, &payload, &source)
    })
    .await
    .expect_err("oversized XUDP payload must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        timeout(Duration::from_millis(20), client.read_u8())
            .await
            .is_err(),
        "oversized XUDP payload must not emit its write prefix"
    );

    poll_fn(|cx| Pin::new(&mut stream).poll_write_session_end(cx, 11, false))
        .await
        .expect("write XUDP End after oversized payload");
    let mut prefix = [0u8; 2];
    client
        .read_exact(&mut prefix)
        .await
        .expect("read preserved XUDP write prefix");
    assert_eq!(prefix, [0, 0]);
    let mut metadata_length = [0u8; 2];
    client
        .read_exact(&mut metadata_length)
        .await
        .expect("read XUDP End metadata length");
    let mut raw = BytesMut::from(&metadata_length[..]);
    raw.resize(2 + u16::from_be_bytes(metadata_length) as usize, 0);
    client
        .read_exact(&mut raw[2..])
        .await
        .expect("read XUDP End metadata");
    let metadata = FrameMetadata::decode(&mut raw)
        .expect("decode XUDP End after oversized payload")
        .expect("complete XUDP End after oversized payload");
    assert_eq!(metadata.session_id, 11);
    assert_eq!(metadata.status, SessionStatus::End);
}

#[tokio::test]
async fn writes_session_end_with_optional_error_flag() {
    for (session_id, has_error) in [(81, false), (82, true)] {
        let (mut client, server) = duplex(2048);
        let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));

        poll_fn(|cx| {
            Pin::new(&mut stream).poll_write_session_end(cx, session_id, has_error)
        })
        .await
        .expect("write XUDP session End");

        let mut length_bytes = [0u8; 2];
        client
            .read_exact(&mut length_bytes)
            .await
            .expect("read XUDP End metadata length");
        let metadata_length = u16::from_be_bytes(length_bytes) as usize;
        let mut raw = BytesMut::from(&length_bytes[..]);
        raw.resize(2 + metadata_length, 0);
        client
            .read_exact(&mut raw[2..])
            .await
            .expect("read XUDP End metadata");
        let metadata = FrameMetadata::decode(&mut raw)
            .expect("decode XUDP End metadata")
            .expect("complete XUDP End metadata");
        assert_eq!(metadata.session_id, session_id);
        assert_eq!(metadata.status, SessionStatus::End);
        assert_eq!(metadata.option.has_error(), has_error);
        assert!(!metadata.option.has_data());
        assert!(raw.is_empty());
    }
}

#[tokio::test]
async fn writes_keep_udp_response_frame() {
    let (mut client, server) = duplex(2048);
    let mut stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let source = SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53));

    poll_fn(|cx| {
        Pin::new(&mut stream).poll_write_session_message(cx, 9, b"pong", &source)
    })
    .await
    .expect("write XUDP response");

    let mut raw = BytesMut::new();
    let mut temporary = [0u8; 64];
    let length = client
        .read(&mut temporary)
        .await
        .expect("read XUDP response");
    raw.extend_from_slice(&temporary[..length]);
    let metadata = FrameMetadata::decode(&mut raw)
        .expect("decode XUDP response metadata")
        .expect("complete XUDP response metadata");
    assert_eq!(metadata.session_id, 9);
    assert_eq!(metadata.status, SessionStatus::Keep);
    assert_eq!(metadata.network, Some(TargetNetwork::Udp));
    assert_eq!(metadata.target.unwrap().port(), 53);
    assert_eq!(raw.get_u16(), 4);
    assert_eq!(&raw[..], b"pong");
}

struct TestStream<T = tokio::io::DuplexStream>(T);

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TestStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TestStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<T> AsyncPing for TestStream<T> {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl<T: tokio::io::AsyncRead + AsyncWrite + Unpin + Send> AsyncStream
    for TestStream<T>
{
}

#[tokio::test]
async fn unknown_keep_flushes_its_end_without_waiting_for_more_frames() {
    let (mut client, server) = duplex(256);
    let mut stream = XudpMessageStream::new(Box::new(TestStream(
        tokio::io::BufWriter::new(server),
    )));
    client
        .write_all(&encode_data_frame(SessionStatus::Keep, 9, None, b"late"))
        .await
        .unwrap();
    let end = poll_fn(|cx| Pin::new(&mut stream).poll_read_session_message(cx))
        .await
        .unwrap();
    assert_eq!(end, SessionMessage::End { session_id: 9 });
    let (meta, _) = read_response_frame(&mut client).await;
    assert_eq!((meta.session_id, meta.status), (9, SessionStatus::End));
}

#[cfg(feature = "api")]
#[tokio::test]
async fn managed_global_ids_are_local_to_the_authenticated_carrier() {
    use crate::session::{
        control::Index,
        udp::{OWNER, global_xudp::global_xudp_workers},
    };
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = echo.local_addr().unwrap();
    let target = NetLocation::from_ip_addr(addr.ip(), addr.port());
    let global = [95, 13, 95, 13, 95, 13, 95, 13];
    let index = Index::default();
    let scope =
        index.attach("panel", 1, "vless", std::collections::HashSet::from([1, 2]));
    let open = |user: &str| {
        let lease =
            Arc::new(scope.handshake().register("panel", "vless", user).unwrap());
        let (client, server) = duplex(4096);
        let stream = XudpMessageStream::new(Box::new(TestStream(server)));
        let relay = run_session_based_udp(
            Box::new(stream),
            RuntimeState::new(Vec::new(), Vec::new())
                .data_plane()
                .with_session_scope(Some(scope.clone())),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 43025)),
            None,
            None,
        );
        let join = tokio::spawn(async move {
            tokio::select! {
                _ = OWNER.scope(lease.clone(),relay)=> {}
                _ = lease.interrupted()=> {}
            }
        });
        (client, join)
    };
    let (mut a, task_a) = open("1");
    let (mut b, task_b) = open("2");
    let mut buf = [0u8; 64];
    let mut peers = vec![];
    for stream in [&mut a, &mut b] {
        stream
            .write_all(&encode_data_frame_with_global_id(
                SessionStatus::New,
                24,
                Some(target.clone()),
                b"start",
                Some(global),
            ))
            .await
            .unwrap();
        let (n, from) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        echo.send_to(&buf[..n], from).await.unwrap();
        peers.push(from);
        assert_eq!(read_response_frame(stream).await.1, b"start");
    }
    assert_ne!(peers[0], peers[1]);
    assert!(
        !global_xudp_workers()
            .lock()
            .await
            .workers
            .contains_key(&global)
    );
    let (_, old) = scope.revoke(1);
    timeout(Duration::from_secs(2), old[0].exited.cancelled())
        .await
        .unwrap();
    task_a.await.unwrap();
    assert_eq!(a.read(&mut buf).await.unwrap(), 0);
    echo.send_to(b"still open", peers[1]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), read_response_frame(&mut b))
            .await
            .unwrap()
            .1,
        b"still open"
    );
    scope.revoke(2);
    task_b.await.unwrap();
}

#[tokio::test]
async fn fixed_vless_targets_preserve_replies_across_keep_switches() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound=crate::outbound::compile_static_outbound(
        &serde_json::from_value(serde_json::json!({
            "protocol":"vless","tag":"vless-udp",
            "settings":{"address":"127.0.0.1","port":listener.local_addr().unwrap().port(),
            "id":"3ac9b383-75a1-431c-8184-106c80eb2273","encryption":"none"}
        })).unwrap()
    ).unwrap();
    let (mut client, server) = duplex(4096);
    let stream = XudpMessageStream::new(Box::new(TestStream(server)));
    let relay = tokio::spawn(run_session_based_udp(
        Box::new(stream),
        RuntimeState::new(Vec::new(), vec![outbound]).data_plane(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 43026)),
        None,
        None,
    ));
    timeout(Duration::from_secs(5), async {
        for (status, port, byte) in [
            (SessionStatus::New, 53, 1),
            (SessionStatus::Keep, 54, 2),
            (SessionStatus::Keep, 53, 3),
        ] {
            let target = NetLocation::from_ip_addr(Ipv4Addr::LOCALHOST.into(), port);
            client
                .write_all(&encode_data_frame(status, 31, Some(target), &[byte]))
                .await
                .unwrap();
        }
        let mut tunnels = HashMap::new();
        for _ in 0..2 {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut header = [0; 26];
            s.read_exact(&mut header).await.unwrap();
            assert_eq!(header[18], 2);
            let port = u16::from_be_bytes([header[19], header[20]]);
            assert_eq!(s.read_u16().await.unwrap(), 1);
            assert_eq!(s.read_u8().await.unwrap(), if port == 53 { 1 } else { 2 });
            s.write_all(&[0, 0]).await.unwrap();
            tunnels.insert(port, s);
        }
        let first = tunnels.get_mut(&53).unwrap();
        assert_eq!(first.read_u16().await.unwrap(), 1);
        assert_eq!(first.read_u8().await.unwrap(), 3);
        for (port, byte) in [(54, 2), (53, 1), (53, 3)] {
            tunnels
                .get_mut(&port)
                .unwrap()
                .write_all(&[0, 1, byte])
                .await
                .unwrap();
            let (meta, body) = read_response_frame(&mut client).await;
            assert_eq!(meta.session_id, 31);
            assert_eq!(meta.target.unwrap().port(), port);
            assert_eq!(body, [byte]);
        }
        drop(client);
        relay.await.unwrap().unwrap();
    })
    .await
    .expect("two delayed VLESS replies must share the XUDP carrier");
}

#[cfg(feature = "vless")]
mod multiplex {
    use super::*;
    use tokio::net::TcpListener;

    fn open(id: u16, addr: SocketAddr) -> BytesMut {
        let mut frame = BytesMut::new();
        FrameMetadata {
            session_id: id,
            status: SessionStatus::New,
            option: FrameOption::default(),
            target: Some(NetLocation::from_ip_addr(addr.ip(), addr.port())),
            network: Some(TargetNetwork::Tcp),
            global_id: None,
        }
        .encode(&mut frame)
        .unwrap();
        frame
    }

    #[tokio::test(start_paused = true)]
    async fn idle_vless_carrier_expires_in_the_absence_of_children() {
        let (_client, server) = duplex(128);
        let stream =
            XudpMessageStream::new(Box::new(TestStream(server))).allow_tcp(true);
        let relay = tokio::spawn(run_session_based_udp(
            Box::new(stream),
            RuntimeState::new(Vec::new(), Vec::new()).data_plane(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 43026)),
            None,
            Some(crate::traffic::TrafficContext::new("vless")),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn tcp_and_udp_share_one_carrier_and_child_end_is_local() {
        timeout(Duration::from_secs(10), async {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let udp_addr = udp.local_addr().unwrap();
            let (mut client, server) = duplex(2048);
            let stream =
                XudpMessageStream::new(Box::new(TestStream(server))).allow_tcp(true);
            let relay = tokio::spawn(run_session_based_udp(
                Box::new(stream),
                RuntimeState::new(Vec::new(), Vec::new()).data_plane(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 43025)),
                None,
                None,
            ));
            let mut request = open(1, tcp.local_addr().unwrap());
            request.extend_from_slice(&open(2, tcp.local_addr().unwrap()));
            client.write_all(&request).await.unwrap();
            let (mut a, _) = tcp.accept().await.unwrap();
            let (mut b, _) = tcp.accept().await.unwrap();
            // Send data only after both metadata-only NEW frames are routed.
            for id in [1, 2] {
                client
                    .write_all(&encode_data_frame(
                        SessionStatus::Keep,
                        id,
                        None,
                        &[id as u8],
                    ))
                    .await
                    .unwrap();
            }
            let first = a.read_u8().await.unwrap();
            let second = b.read_u8().await.unwrap();
            assert_eq!(first + second, 3);
            assert_ne!(first, second);
            a.write_all(b"first").await.unwrap();
            let (meta, data) = read_response_frame(&mut client).await;
            assert_eq!(
                (meta.session_id, meta.status, meta.network),
                (first as u16, SessionStatus::Keep, None)
            );
            assert_eq!(data, b"first");
            client
                .write_all(&encode_control_frame(SessionStatus::End, first.into()))
                .await
                .unwrap();
            assert_eq!(a.read(&mut [0]).await.unwrap(), 0);
            // Reuse the old TCP ID for an XUDP worker without confusing the
            // TCP stream whose original logical ID is still active.
            client
                .write_all(&encode_data_frame(
                    SessionStatus::New,
                    first.into(),
                    Some(NetLocation::from_ip_addr(udp_addr.ip(), udp_addr.port())),
                    b"udp",
                ))
                .await
                .unwrap();
            let mut packet = [0; 3];
            let (_, peer) = udp.recv_from(&mut packet).await.unwrap();
            udp.send_to(&packet, peer).await.unwrap();
            let (meta, data) = read_response_frame(&mut client).await;
            assert_eq!(
                (meta.session_id, meta.network),
                (first.into(), Some(TargetNetwork::Udp))
            );
            assert_eq!(data, b"udp");
            b.write_all(b"second").await.unwrap();
            let (meta, data) = read_response_frame(&mut client).await;
            assert_eq!(meta.session_id, u16::from(second));
            assert_eq!(data, b"second");
            b.shutdown().await.unwrap();
            let (end, _) = read_response_frame(&mut client).await;
            assert_eq!(
                (end.session_id, end.status),
                (second.into(), SessionStatus::End)
            );
            assert!(!end.option.has_error());
            drop(client);
            relay.await.unwrap().unwrap();
        })
        .await
        .expect("Mux flow teardown or echo timed out");
    }

    #[tokio::test]
    async fn new_id_cancels_prior_backend_and_unknown_keep_returns_end() {
        timeout(Duration::from_secs(10), async {
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (mut client, server) = duplex(128);
            let stream =
                XudpMessageStream::new(Box::new(TestStream(server))).allow_tcp(true);
            let relay = tokio::spawn(run_session_based_udp(
                Box::new(stream),
                RuntimeState::new(Vec::new(), Vec::new()).data_plane(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 43026)),
                None,
                None,
            ));
            let frame = open(3, listener.local_addr().unwrap());
            client.write_all(&frame).await.unwrap();
            let (mut old, _) = listener.accept().await.unwrap();
            client.write_all(&frame).await.unwrap();
            let (mut fresh, _) = listener.accept().await.unwrap();
            assert_eq!(old.read(&mut [0]).await.unwrap(), 0);
            client
                .write_all(&encode_data_frame(
                    SessionStatus::Keep,
                    9,
                    None,
                    b"unknown",
                ))
                .await
                .unwrap();
            let (end, _) = read_response_frame(&mut client).await;
            assert_eq!((end.session_id, end.status), (9, SessionStatus::End));
            fresh.write_all(b"fresh").await.unwrap();
            let (meta, data) = read_response_frame(&mut client).await;
            assert_eq!(meta.session_id, 3);
            assert_eq!(data, b"fresh");
            drop(client);
            relay.await.unwrap().unwrap();
            assert_eq!(fresh.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("Mux ID replacement timed out");
    }
}
