use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, sleep},
};

use crate::{
    async_stream::{AsyncPing, AsyncStream, RawTcpRelayState},
    runtime::PolicyRelayTimeouts,
};

use super::tcp_relay::{
    self, RelayDirection, RelayProgressReporter, TcpRelayResult,
};

/// When a relay direction reaches EOF, propagate the half-close or
/// leave both streams open until the owning dispatcher finalizes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayShutdown {
    Propagate,
    DeferUntilSessionEnd,
}

struct ActivityStream<'a, S: ?Sized> {
    inner: &'a mut S,
    progress: &'a RelayProgressReporter,
    read_direction: RelayDirection,
    shutdown_reported: bool,
    shutdown_policy: RelayShutdown,
}

impl<'a, S: ?Sized> ActivityStream<'a, S> {
    fn new(
        inner: &'a mut S,
        progress: &'a RelayProgressReporter,
        read_direction: RelayDirection,
        shutdown_policy: RelayShutdown,
    ) -> Self {
        Self {
            inner,
            progress,
            read_direction,
            shutdown_reported: false,
            shutdown_policy,
        }
    }

    fn notify_activity(&self) {
        self.progress.activity();
    }
}

impl<S> AsyncRead for ActivityStream<'_, S>
where
    S: AsyncRead + Unpin + ?Sized,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut *self.inner).poll_read(cx, buffer);
        if matches!(&result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            self.progress
                .bytes(self.read_direction, buffer.filled().len() - before);
        }
        result
    }
}

impl<S> AsyncWrite for ActivityStream<'_, S>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, buffer);
        if matches!(&result, Poll::Ready(Ok(written)) if *written > 0) {
            self.notify_activity();
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // In stream-one, a FIN must not finish the response and cancel
        // the pending upload. Likewise, request EOF must not send a FIN
        // to a target that is still producing a response. Flush both
        // directions here and let the dispatcher do final shutdown.
        let result = if self.shutdown_policy == RelayShutdown::DeferUntilSessionEnd {
            Pin::new(&mut *self.inner).poll_flush(cx)
        } else {
            Pin::new(&mut *self.inner).poll_shutdown(cx)
        };
        if matches!(&result, Poll::Ready(Ok(()))) && !self.shutdown_reported {
            self.shutdown_reported = true;
            self.progress.direction_done(match self.read_direction {
                RelayDirection::LeftToRight => RelayDirection::RightToLeft,
                RelayDirection::RightToLeft => RelayDirection::LeftToRight,
            });
        }
        result
    }
}

impl<S> AsyncPing for ActivityStream<'_, S>
where
    S: AsyncPing + Unpin + ?Sized,
{
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        let result = Pin::new(&mut *self.inner).poll_write_ping(cx);
        if matches!(&result, Poll::Ready(Ok(true))) {
            self.notify_activity();
        }
        result
    }
}

// Keep the accounting wrapper transparent so eligible TCP streams still reach
// the raw relay path while policy timers observe userspace and splice progress.
impl<S> AsyncStream for ActivityStream<'_, S>
where
    S: AsyncStream + ?Sized,
{
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        if self.shutdown_policy == RelayShutdown::DeferUntilSessionEnd {
            return RawTcpRelayState::Unavailable;
        }
        self.inner.raw_tcp_relay_state()
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<std::os::fd::RawFd> {
        if self.shutdown_policy == RelayShutdown::DeferUntilSessionEnd {
            return None;
        }
        self.inner.raw_tcp_fd()
    }
}

#[cfg(test)]
async fn copy_bidirectional_with_timeouts<A, B>(
    left: &mut A,
    right: &mut B,
    timeouts: PolicyRelayTimeouts,
) -> io::Result<TcpRelayResult>
where
    A: AsyncStream + ?Sized,
    B: AsyncStream + ?Sized,
{
    copy_bidirectional_with_timeouts_and_accounting(
        left,
        right,
        timeouts,
        &RelayProgressReporter::new(crate::traffic::MeteredConnection::new(
            None, None,
        )),
        RelayShutdown::Propagate,
    )
    .await
}

pub(crate) async fn copy_bidirectional_with_timeouts_and_accounting<A, B>(
    left: &mut A,
    right: &mut B,
    timeouts: PolicyRelayTimeouts,
    progress: &RelayProgressReporter,
    shutdown_policy: RelayShutdown,
) -> io::Result<TcpRelayResult>
where
    A: AsyncStream + ?Sized,
    B: AsyncStream + ?Sized,
{
    relay_with_activity(
        left,
        right,
        timeouts,
        progress,
        shutdown_policy,
        tcp_relay::configured_relay_backend(),
    )
    .await
}

async fn relay_with_activity<A, B>(
    left: &mut A,
    right: &mut B,
    timeouts: PolicyRelayTimeouts,
    progress: &RelayProgressReporter,
    shutdown_policy: RelayShutdown,
    backend: tcp_relay::RelayBackend,
) -> io::Result<TcpRelayResult>
where
    A: AsyncStream + ?Sized,
    B: AsyncStream + ?Sized,
{
    let mut activity_receiver = progress.subscribe();
    let mut left = ActivityStream::new(
        left,
        progress,
        RelayDirection::LeftToRight,
        shutdown_policy,
    );
    let mut right = ActivityStream::new(
        right,
        progress,
        RelayDirection::RightToLeft,
        shutdown_policy,
    );
    let relay = tcp_relay::copy_bidirectional_with_backend(
        &mut left,
        &mut right,
        Some(progress),
        timeouts.buffer_size,
        backend,
    );
    tokio::pin!(relay);

    let mut last_activity = 0;
    let mut grace = None;
    let timer = sleep(timeouts.connection_idle);
    tokio::pin!(timer);

    let result = loop {
        let expired = tokio::select! {
            result = &mut relay => break result,
            activity = activity_receiver.changed() => {
                if activity.is_err() {
                    break relay.await;
                }
                false
            }
            _ = &mut timer => true,
        };

        // Read on timer ticks too: watch may already hold newer progress
        // even when select! picked the timer first.
        let progress = *activity_receiver.borrow_and_update();
        if progress.left_to_right_done && progress.right_to_left_done {
            break relay.await;
        }
        if let Some(duration) = grace {
            // Xray's ActivityTimer samples activity at fixed intervals.
            // No per-packet timer resets once only one direction remains.
            if expired {
                if last_activity == progress.activity_generation {
                    return Ok(TcpRelayResult::partial(progress));
                }
                last_activity = progress.activity_generation;
                timer.as_mut().reset(Instant::now() + duration);
            }
            continue;
        }

        let remaining = if progress.left_to_right_done {
            Some(timeouts.downlink_only)
        } else if progress.right_to_left_done {
            Some(timeouts.uplink_only)
        } else {
            None
        };
        if let Some(duration) = remaining {
            if duration.is_zero() {
                return Ok(TcpRelayResult::partial(progress));
            }
            grace = Some(duration);
            last_activity = progress.half_close_generation;
            timer.as_mut().reset(Instant::now() + duration);
        } else if progress.activity_generation != last_activity {
            last_activity = progress.activity_generation;
            timer
                .as_mut()
                .reset(Instant::now() + timeouts.connection_idle);
        } else if expired {
            let error = io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "TCP relay was idle for {} seconds",
                    timeouts.connection_idle.as_secs()
                ),
            );
            return Err(tcp_relay::error_with_partial_result(error, progress));
        }
    };

    result.map_err(|error| {
        tcp_relay::error_with_partial_result(error, *activity_receiver.borrow())
    })
}

#[cfg(all(test, target_os = "linux"))]
async fn copy_bidirectional_with_downlink_splice_and_timeouts<A, B>(
    left: &mut A,
    right: &mut B,
    timeouts: PolicyRelayTimeouts,
) -> io::Result<TcpRelayResult>
where
    A: AsyncStream + ?Sized,
    B: AsyncStream + ?Sized,
{
    relay_with_activity(
        left,
        right,
        timeouts,
        &RelayProgressReporter::new(crate::traffic::MeteredConnection::new(
            None, None,
        )),
        RelayShutdown::Propagate,
        tcp_relay::RelayBackend::SpliceDownlink,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        io::ErrorKind,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use tokio::{
        io::{
            AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
            duplex as tokio_duplex,
        },
        sync::Notify,
        time::{advance, sleep, timeout},
    };

    #[cfg(target_os = "linux")]
    use tokio::{net::TcpListener, net::TcpStream};

    use crate::async_stream::test_support::duplex;
    use crate::runtime::PolicyRelayTimeouts;

    #[cfg(target_os = "linux")]
    use super::copy_bidirectional_with_downlink_splice_and_timeouts;
    use super::copy_bidirectional_with_timeouts;

    struct WriteObservedStream {
        inner: tokio::io::DuplexStream,
        writes: Arc<AtomicUsize>,
        writes_changed: Arc<Notify>,
    }

    impl AsyncRead for WriteObservedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buffer)
        }
    }

    impl AsyncWrite for WriteObservedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let result = Pin::new(&mut self.inner).poll_write(cx, buffer);
            if let Poll::Ready(Ok(written)) = &result
                && *written > 0
            {
                self.writes.fetch_add(*written, Ordering::Release);
                self.writes_changed.notify_one();
            }
            result
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl crate::async_stream::AsyncPing for WriteObservedStream {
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

    impl crate::async_stream::AsyncStream for WriteObservedStream {}

    async fn wait_for_writes(
        writes: &AtomicUsize,
        writes_changed: &Notify,
        expected: usize,
    ) {
        loop {
            let notified = writes_changed.notified();
            tokio::pin!(notified);
            if writes.load(Ordering::Acquire) >= expected {
                return;
            }
            notified.await;
        }
    }

    #[tokio::test]
    async fn relay_times_out_after_configured_inactivity() {
        let (mut left, _left_peer) = duplex(64);
        let (mut right, _right_peer) = duplex(64);

        let error = copy_bidirectional_with_timeouts(
            &mut left,
            &mut right,
            PolicyRelayTimeouts {
                connection_idle: Duration::from_millis(20),
                ..PolicyRelayTimeouts::default()
            },
        )
        .await
        .expect_err("idle relay must time out");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn relay_activity_resets_the_idle_deadline() {
        let (mut left, mut left_peer) = duplex(64);
        let (mut right, mut right_peer) = duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    connection_idle: Duration::from_millis(100),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        for payload in [b"one".as_slice(), b"two".as_slice()] {
            left_peer.write_all(payload).await.expect("write activity");
            let mut received = vec![0_u8; payload.len()];
            right_peer
                .read_exact(&mut received)
                .await
                .expect("read relayed activity");
            assert_eq!(received, payload);
            sleep(Duration::from_millis(45)).await;
            assert!(!relay.is_finished());
        }

        drop(left_peer);
        drop(right_peer);
        timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should finish after both peers close")
            .expect("relay task should not panic")
            .expect("relay should close cleanly");
    }

    #[tokio::test(start_paused = true)]
    async fn successful_writes_reset_idle_deadline_without_new_reads() {
        let (mut left, mut left_peer) = duplex(64);
        let (right, mut right_peer) = tokio_duplex(1);
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_changed = Arc::new(Notify::new());
        let mut right = WriteObservedStream {
            inner: right,
            writes: Arc::clone(&writes),
            writes_changed: Arc::clone(&writes_changed),
        };
        left_peer
            .write_all(b"abc")
            .await
            .expect("queue source bytes");

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    connection_idle: Duration::from_secs(1),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        wait_for_writes(&writes, &writes_changed, 1).await;
        let mut first = [0_u8; 1];
        right_peer
            .read_exact(&mut first)
            .await
            .expect("read first byte");
        assert_eq!(first, *b"a");
        wait_for_writes(&writes, &writes_changed, 2).await;

        advance(Duration::from_millis(900)).await;
        let mut second = [0_u8; 1];
        right_peer
            .read_exact(&mut second)
            .await
            .expect("read second byte");
        assert_eq!(second, *b"b");
        wait_for_writes(&writes, &writes_changed, 3).await;

        advance(Duration::from_millis(900)).await;
        assert!(
            !relay.is_finished(),
            "successful writes must reset idle time"
        );
        let mut third = [0_u8; 1];
        right_peer
            .read_exact(&mut third)
            .await
            .expect("read third byte");
        assert_eq!(third, *b"c");

        drop(left_peer);
        drop(right_peer);
        timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should finish after both peers close")
            .expect("relay task should not panic")
            .expect("relay should close cleanly");
    }

    #[tokio::test(start_paused = true)]
    async fn both_half_close_timers_observe_activity_at_fixed_intervals() {
        for upload_ended in [true, false] {
            let (mut left, left_peer) = duplex(64);
            let (mut right, right_peer) = duplex(64);
            let relay = tokio::spawn(async move {
                copy_bidirectional_with_timeouts(
                    &mut left,
                    &mut right,
                    PolicyRelayTimeouts {
                        connection_idle: Duration::from_millis(10),
                        downlink_only: Duration::from_millis(if upload_ended {
                            100
                        } else {
                            5
                        }),
                        uplink_only: Duration::from_millis(if upload_ended {
                            5
                        } else {
                            100
                        }),
                        ..PolicyRelayTimeouts::default()
                    },
                )
                .await
            });
            let (mut receiver, mut sender) = if upload_ended {
                (left_peer, right_peer)
            } else {
                (right_peer, left_peer)
            };
            receiver.shutdown().await.unwrap();
            assert_eq!(sender.read(&mut [0]).await.unwrap(), 0);
            // The first write comes after connectionIdle. The second is more
            // than one interval later, but the first tick saw activity.
            for gap in [20, 130] {
                sleep(Duration::from_millis(gap)).await;
                sender.write_all(b"x").await.unwrap();
                assert_eq!(receiver.read_u8().await.unwrap(), b'x');
            }
            sleep(Duration::from_millis(75)).await;
            assert!(!relay.is_finished());
            let result = timeout(Duration::from_millis(100), relay)
                .await
                .expect("one quiet interval must end the relay")
                .unwrap()
                .unwrap();
            let expected = if upload_ended { (0, 2) } else { (2, 0) };
            assert_eq!((result.left_to_right, result.right_to_left), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn zero_downlink_timeout_does_not_wait_for_another_tick() {
        let (mut left, mut client) = duplex(64);
        let (mut right, _target) = duplex(64);
        client.shutdown().await.unwrap();
        let before = tokio::time::Instant::now();
        let result = copy_bidirectional_with_timeouts(
            &mut left,
            &mut right,
            PolicyRelayTimeouts {
                downlink_only: Duration::ZERO,
                ..PolicyRelayTimeouts::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(result.left_to_right, 0);
        assert_eq!(tokio::time::Instant::now(), before);
    }

    #[test]
    fn coalesced_eof_and_activity_preserve_the_half_close_boundary() {
        use super::{RelayDirection, RelayProgressReporter};
        let reporter = RelayProgressReporter::new(
            crate::traffic::MeteredConnection::new(None, None),
        );
        let mut receiver = reporter.subscribe();
        reporter.bytes(RelayDirection::LeftToRight, 4);
        reporter.direction_done(RelayDirection::LeftToRight);
        reporter.bytes(RelayDirection::RightToLeft, 1);
        let progress = *receiver.borrow_and_update();
        assert_eq!(progress.half_close_generation, 1);
        assert_eq!(progress.activity_generation, 2);
    }

    #[tokio::test]
    async fn uplink_eof_starts_the_downlink_only_grace_period() {
        let (mut left, mut left_peer) = duplex(64);
        let (mut right, mut right_peer) = duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    downlink_only: Duration::from_millis(30),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        left_peer.write_all(b"hello").await.expect("write uplink");
        left_peer.shutdown().await.expect("close uplink");
        let mut received = [0_u8; 5];
        right_peer
            .read_exact(&mut received)
            .await
            .expect("read uplink");
        assert_eq!(&received, b"hello");

        let result = timeout(Duration::from_millis(200), relay)
            .await
            .expect("downlink-only grace should expire")
            .expect("relay task should not panic")
            .expect("relay should close cleanly");
        assert_eq!(result.left_to_right, 5);
    }

    #[tokio::test]
    async fn downlink_eof_starts_the_uplink_only_grace_period() {
        let (mut left, mut left_peer) = duplex(64);
        let (mut right, mut right_peer) = duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    uplink_only: Duration::from_millis(30),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        right_peer
            .write_all(b"hello")
            .await
            .expect("write downlink");
        right_peer.shutdown().await.expect("close downlink");
        let mut received = [0_u8; 5];
        left_peer
            .read_exact(&mut received)
            .await
            .expect("read downlink");
        assert_eq!(&received, b"hello");

        let result = timeout(Duration::from_millis(200), relay)
            .await
            .expect("uplink-only grace should expire")
            .expect("relay task should not panic")
            .expect("relay should close cleanly");
        assert_eq!(result.right_to_left, 5);
    }

    #[cfg(target_os = "linux")]
    async fn tcp_pair() -> std::io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let client = TcpStream::connect(address);
        let ((server, _), client) = tokio::try_join!(listener.accept(), client)?;
        Ok((server, client))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_ready_policy_relay_keeps_half_close_with_splice() {
        let (mut left_peer, left_relay) = tcp_pair().await.expect("left TCP pair");
        let (mut right_peer, right_relay) =
            tcp_pair().await.expect("right TCP pair");
        let relay = tokio::spawn(async move {
            let mut left = left_relay;
            let mut right = right_relay;
            copy_bidirectional_with_downlink_splice_and_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    connection_idle: Duration::from_secs(2),
                    uplink_only: Duration::from_millis(250),
                    downlink_only: Duration::from_millis(250),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        left_peer
            .write_all(b"request")
            .await
            .expect("write request");
        left_peer.shutdown().await.expect("half-close request");
        let mut request = [0_u8; 7];
        right_peer
            .read_exact(&mut request)
            .await
            .expect("read request");
        assert_eq!(&request, b"request");
        right_peer
            .write_all(b"response")
            .await
            .expect("write response");
        right_peer.shutdown().await.expect("half-close response");
        let mut response = [0_u8; 8];
        left_peer
            .read_exact(&mut response)
            .await
            .expect("read response");
        assert_eq!(&response, b"response");
        let mut eof = [0_u8; 1];
        assert_eq!(left_peer.read(&mut eof).await.expect("read EOF"), 0);

        let result = timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should finish after both half-closes")
            .expect("relay task should not panic")
            .expect("relay should close cleanly");
        assert_eq!(result.effective_path(), "splice-downlink");
        assert_eq!(result.bypassed_right_to_left, 8);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn idle_timeout_preserves_partial_splice_accounting() {
        let (mut left_peer, left_relay) = tcp_pair().await.expect("left TCP pair");
        let (mut right_peer, right_relay) =
            tcp_pair().await.expect("right TCP pair");
        let relay = tokio::spawn(async move {
            let mut left = left_relay;
            let mut right = right_relay;
            copy_bidirectional_with_downlink_splice_and_timeouts(
                &mut left,
                &mut right,
                PolicyRelayTimeouts {
                    connection_idle: Duration::from_millis(150),
                    ..PolicyRelayTimeouts::default()
                },
            )
            .await
        });

        right_peer
            .write_all(b"downlink")
            .await
            .expect("write payload");
        let mut payload = [0_u8; 8];
        left_peer
            .read_exact(&mut payload)
            .await
            .expect("read relayed payload");
        assert_eq!(&payload, b"downlink");

        let error = timeout(Duration::from_secs(1), relay)
            .await
            .expect("idle connection should time out")
            .expect("relay task should not panic")
            .expect_err("idle relay must return a timeout");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        let partial = crate::session::tcp_relay::partial_result_from_error(&error)
            .expect("timeout should include partial relay accounting");
        assert_eq!(partial.effective_path(), "splice-downlink");
        assert_eq!(partial.bypassed_right_to_left, 8);
    }
}
