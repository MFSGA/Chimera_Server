use bytes::BytesMut;

use super::{decode_grpc_message, decode_grpc_message_view, encode_grpc_message};

#[test]
fn hunk_round_trip_handles_large_payload() {
    let payload = (0..70_000).map(|value| value as u8).collect::<Vec<_>>();
    let encoded = encode_grpc_message(&payload, false);
    let mut buffer = BytesMut::from(encoded.as_ref());
    let decoded = decode_grpc_message(&mut buffer, false)
        .expect("decode Hunk")
        .expect("complete Hunk");
    assert_eq!(decoded, vec![payload]);
    assert!(buffer.is_empty());
}

#[test]
fn grpc_message_view_reuses_frame_backing_memory() {
    let protobuf = [0x0a, 0x05, b'h', b'e', b'l', b'l', b'o'];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let message_ptr = buffer[5..].as_ptr();

    let decoded = decode_grpc_message_view(&mut buffer, false)
        .expect("decode Hunk view")
        .expect("complete Hunk view");

    assert_eq!(decoded.data.as_ptr(), message_ptr);
    assert_eq!(decoded.payloads, vec![2..7]);
    assert_eq!(&decoded.data[decoded.payloads[0].clone()], b"hello");
    assert!(buffer.is_empty());
}

#[test]
fn multi_hunk_decodes_repeated_data_fields_in_order() {
    let protobuf = [
        0x0a, 0x05, b'h', b'e', b'l', b'l', b'o', 0x0a, 0x05, b'w', b'o', b'r',
        b'l', b'd',
    ];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let decoded = decode_grpc_message(&mut buffer, true)
        .expect("decode MultiHunk")
        .expect("complete MultiHunk");
    assert_eq!(decoded, vec![b"hello".to_vec(), b"world".to_vec()]);
    assert!(buffer.is_empty());
}

#[test]
fn hunk_decoder_matches_protobuf_unknown_and_duplicate_field_semantics() {
    let protobuf = [
        0x10, 0x01, // unknown varint field 2
        0x0a, 0x05, b'f', b'i', b'r', b's', b't', 0x1a, 0x03, b'x', b'y',
        b'z', // unknown bytes field 3
        0x0a, 0x04, b'l', b'a', b's', b't',
    ];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let decoded = decode_grpc_message(&mut buffer, false)
        .expect("decode Hunk with protobuf-compatible unknown fields")
        .expect("complete Hunk");
    assert_eq!(decoded, vec![b"last".to_vec()]);
    assert!(buffer.is_empty());
}

#[test]
fn hunk_skips_unknown_group_fields_like_xray_v26_2_6() {
    let protobuf = [
        0x13, // unknown field 2, start group
        0x18, 0x01, // nested unknown varint field 3
        0x14, // field 2, end group
        0x0a, 0x02, b'o', b'k',
    ];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let decoded = decode_grpc_message(&mut buffer, false)
        .expect("unknown protobuf group is skipped by generated decoder")
        .expect("complete Hunk");
    assert_eq!(decoded, vec![b"ok".to_vec()]);
    assert!(buffer.is_empty());
}

#[test]
fn hunk_ignores_known_data_field_with_wrong_wire_type_like_xray_v26_2_6() {
    let protobuf = [0x08_u8, 0x01];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let decoded = decode_grpc_message(&mut buffer, false)
        .expect("wrong-wire data field is skipped by generated protobuf decoder")
        .expect("complete Hunk");
    assert_eq!(decoded, vec![Vec::<u8>::new()]);
    assert!(buffer.is_empty());
}

#[test]
fn multi_hunk_ignores_unknown_fields_and_keeps_all_data_fields() {
    let protobuf = [
        0x0a, 0x03, b'o', b'n', b'e', 0x2d, 0x01, 0x02, 0x03,
        0x04, // unknown fixed32 field 5
        0x0a, 0x03, b't', b'w', b'o',
    ];
    let mut frame = vec![0];
    frame.extend_from_slice(&(protobuf.len() as u32).to_be_bytes());
    frame.extend_from_slice(&protobuf);
    let mut buffer = BytesMut::from(frame.as_slice());
    let decoded = decode_grpc_message(&mut buffer, true)
        .expect("decode MultiHunk with protobuf-compatible unknown fields")
        .expect("complete MultiHunk");
    assert_eq!(decoded, vec![b"one".to_vec(), b"two".to_vec()]);
    assert!(buffer.is_empty());
}

#[test]
fn hunk_decoder_waits_for_complete_frame() {
    let encoded = encode_grpc_message(b"hello", false);
    let mut buffer = BytesMut::from(&encoded[..4]);
    assert!(decode_grpc_message(&mut buffer, false).unwrap().is_none());
}
