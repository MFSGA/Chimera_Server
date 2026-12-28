use std::{io, time::Duration};

use bytes::Bytes;
use h2::{RecvStream, SendStream, server::SendResponse};
use hyper::{Method, Response, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

use super::{
    NetLocation, XHTTP_PIPE_CAPACITY, XhttpOutboundStream, connect_xhttp_h2,
    tests::settings,
};

const LIMIT: Duration = Duration::from_secs(5);

struct Portal {
    download: SendStream<Bytes>,
    upload: RecvStream,
    response: SendResponse<Bytes>,
    driver: JoinHandle<()>,
}

async fn pair() -> (TcpStream, TcpStream, NetLocation) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    (
        client,
        peer,
        NetLocation::from_ip_addr(addr.ip(), addr.port()),
    )
}

async fn open_stream() -> (XhttpOutboundStream, Portal) {
    let (client, peer, server) = pair().await;
    let settings = settings();
    let open = connect_xhttp_h2(Box::new(client), &settings, &server, None);
    let accept = async {
        let mut conn = h2::server::handshake(peer).await.unwrap();
        let (get, mut down) = conn.accept().await.unwrap().unwrap();
        assert_eq!(get.method(), Method::GET);
        let download = down.send_response(Response::new(()), false).unwrap();
        let (post, response) = conn.accept().await.unwrap().unwrap();
        assert_eq!(post.method(), Method::POST);
        assert_eq!(get.uri().path(), post.uri().path());
        let driver = tokio::spawn(async move {
            // Drive the connection while the test controls both response streams.
            let _ = conn.accept().await;
        });
        Portal {
            download,
            upload: post.into_body(),
            response,
            driver,
        }
    };

    // Deliberately withhold the POST response until the client has a stream.
    let (stream, portal) = timeout(LIMIT, async { tokio::join!(open, accept) })
        .await
        .expect("stream-up must not wait for POST response headers");
    (stream.unwrap(), portal)
}

#[tokio::test]
async fn sends_first_data_before_post_response_and_keeps_downlink_after_fin() {
    let (mut stream, mut portal) = open_stream().await;
    timeout(LIMIT, async {
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let first = portal.upload.data().await.unwrap().unwrap();
        assert_eq!(first, &b"hello"[..]);

        let mut response = portal
            .response
            .send_response(Response::new(()), false)
            .unwrap();
        response
            .send_data(Bytes::from_static(b"padding"), false)
            .unwrap();
        stream.write_all(b"world").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        while let Some(data) = portal.upload.data().await {
            rest.extend_from_slice(&data.unwrap());
        }
        assert_eq!(rest, b"world");
        response.send_data(Bytes::new(), true).unwrap();
        portal
            .download
            .send_data(Bytes::from_static(b"reply"), true)
            .unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
    })
    .await
    .expect("upload FIN must not close the download");
}

#[tokio::test]
async fn post_rejection_wakes_pending_read_and_backpressured_write() {
    let (stream, mut portal) = open_stream().await;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = [0u8; 1];
    let payload = vec![0; 4 * XHTTP_PIPE_CAPACITY];
    let mut read = std::pin::pin!(reader.read(&mut buf));
    let mut write = std::pin::pin!(writer.write_all(&payload));
    assert!(futures::poll!(&mut read).is_pending());
    assert!(futures::poll!(&mut write).is_pending());
    // Keep GET open and never release the POST receive window.
    let denied = Response::builder()
        .status(StatusCode::FORBIDDEN)
        .body(())
        .unwrap();
    let _response = portal.response.send_response(denied, false).unwrap();
    let (read, write) = timeout(LIMIT, async { tokio::join!(read, write) })
        .await
        .expect("POST rejection left a blocked stream");
    let error = read.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(error.to_string().contains("403"));
    write.expect_err("refused upload completed");
}

#[tokio::test]
async fn reset_after_successful_headers_fails_pending_download() {
    let (mut stream, mut portal) = open_stream().await;
    let mut response = portal
        .response
        .send_response(Response::new(()), false)
        .unwrap();
    response
        .send_data(Bytes::from_static(b"padding"), false)
        .unwrap();
    // h2 discards queued frames on reset. First observe a later frame on
    // this connection so we exercise the response body, not a failed POST.
    portal
        .download
        .send_data(Bytes::from_static(b"x"), false)
        .unwrap();
    assert_eq!(
        timeout(LIMIT, stream.read_u8()).await.unwrap().unwrap(),
        b'x'
    );
    response.send_reset(h2::Reason::INTERNAL_ERROR);
    let error = timeout(LIMIT, stream.read_u8()).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(error.to_string().contains("XHTTP uplink response failed"));
}

#[tokio::test]
async fn dropping_stream_cancels_outstanding_requests() {
    let (stream, portal) = open_stream().await;
    drop(stream);
    timeout(LIMIT, portal.driver)
        .await
        .expect("HTTP/2 driver retained the socket")
        .unwrap();
}

#[tokio::test]
async fn rejected_get_never_starts_upload() {
    let (client, peer, server) = pair().await;
    let settings = settings();
    let open = connect_xhttp_h2(Box::new(client), &settings, &server, None);
    let reject = async {
        let mut conn = h2::server::handshake(peer).await.unwrap();
        let (request, mut down) = conn.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), Method::GET);
        let denied = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(())
            .unwrap();
        down.send_response(denied, true).unwrap();
        assert!(!matches!(conn.accept().await, Some(Ok(_))));
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(open, reject) })
        .await
        .unwrap();
    let error = result.err().expect("GET rejection must fail connect");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}
