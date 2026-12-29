"""Shared SOCKS5 and byte-checked transfer protocol for the two Python probes."""

import socket
import time

SYNC_BYTE = b"\xac"
DOWNLOAD_GO = b"\xad"


def read_exact(sock: socket.socket, size: int) -> bytearray:
    """Read one field without consuming bytes belonging to the next one."""
    data = bytearray(size)
    view = memoryview(data)
    while view:
        n = sock.recv_into(view)
        if not n:
            raise EOFError(f"connection closed after {size - len(view)}/{size} bytes")
        view = view[n:]
    return data


def connect_echo(sock: socket.socket, echo_port: int) -> None:
    """Request the loopback target and consume the complete SOCKS5 reply."""
    sock.sendall(b"\x05\x01\x00")
    if read_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 no-auth negotiation failed")
    sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big"))
    reply = read_exact(sock, 4)
    if reply[:3] != b"\x05\x00\x00":
        raise RuntimeError(f"SOCKS5 CONNECT failed (status {reply[1]})")
    if reply[3] == 3:
        length = read_exact(sock, 1)[0]
    else:
        length = {1: 4, 4: 16}.get(reply[3])
    if not length:
        raise RuntimeError("invalid SOCKS5 bound address")
    read_exact(sock, length + 2)


def echo_once(conn: socket.socket, size: int) -> None:
    data = read_exact(conn, size)
    conn.sendall(SYNC_BYTE)
    if read_exact(conn, 1) != DOWNLOAD_GO:
        raise RuntimeError("missing download start signal")
    conn.sendall(data)


def measure_throughput(sock: socket.socket, payload: bytes) -> tuple[float, float]:
    """Count a sample only after the full, matching echo arrives."""
    upload_start = time.perf_counter()
    sock.sendall(payload)
    if read_exact(sock, 1) != SYNC_BYTE:
        raise RuntimeError("missing upload acknowledgement")
    upload_end = time.perf_counter()

    # Both directions include one control message. No download bytes can arrive
    # before the timer starts, even when TCP coalesces adjacent writes.
    download_start = time.perf_counter()
    sock.sendall(DOWNLOAD_GO)
    received = read_exact(sock, len(payload))
    download_end = time.perf_counter()
    if received != payload:
        raise RuntimeError("echo payload mismatch")
    megabits = len(payload) * 8 / 1_000_000
    return (
        megabits / max(upload_end - upload_start, 1e-9),
        megabits / max(download_end - download_start, 1e-9),
    )
