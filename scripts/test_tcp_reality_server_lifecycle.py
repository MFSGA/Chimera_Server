#!/usr/bin/env python3
"""Linux-only process smoke for the dedicated TCP REALITY server lifecycle."""

import json
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def reality_inbound(tag: str, port: int) -> dict:
    return {
        "tag": tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": {
            "clients": [
                {
                    "id": "3ac9b383-75a1-431c-8184-106c80eb2273",
                    "flow": "xtls-rprx-vision",
                }
            ],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "www.apple.com:443",
                "serverNames": ["www.apple.com"],
                "privateKey": "dnprBfWdJgo5yaGClSaZ12TZW-SiD988YmjDKOhXLKI",
                "shortIds": ["4ac97aaf8b9b0356"],
            },
        },
    }


def write_config(directory: Path, name: str, ports: list[int]) -> Path:
    config = {
        "inbounds": [
            reality_inbound(f"reality-{index}", port)
            for index, port in enumerate(ports)
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "shutdown": {"gracePeriodSeconds": 1},
    }
    path = directory / f"{name}.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def connect_result(port: int) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(0.2)
        return client.connect_ex(("127.0.0.1", port))


def wait_for_listener(process: subprocess.Popen[str], port: int) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(
                f"server exited before listener readiness ({process.returncode})\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
        if connect_result(port) == 0:
            return
        time.sleep(0.05)
    raise TimeoutError(f"TCP REALITY listener did not become ready on {port}")


def require_port_closed(port: int, description: str) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if connect_result(port) != 0:
            return
        time.sleep(0.05)
    raise RuntimeError(f"{description}: TCP port {port} still accepts connections")


def ensure_reaped(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()


def run(binary: Path) -> None:
    if sys.platform != "linux":
        raise RuntimeError(
            "this smoke currently verifies Linux only; port the process and signal "
            "checks before claiming other-platform coverage"
        )
    if not binary.is_file():
        raise FileNotFoundError(
            f"server binary not found: {binary}; build it with "
            "`cargo build --locked -p chimera_tcp_reality_server`"
        )

    with tempfile.TemporaryDirectory(prefix="chimera-tcp-reality-lifecycle-") as tmp:
        directory = Path(tmp)

        ready_port = free_port()
        ready_config = write_config(directory, "ready", [ready_port])
        check = subprocess.run(
            [str(binary), "--config", str(ready_config), "--check"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if check.returncode != 0:
            raise RuntimeError(
                f"configuration check failed ({check.returncode})\n"
                f"stdout:\n{check.stdout}\nstderr:\n{check.stderr}"
            )

        server = subprocess.Popen(
            [str(binary), "--config", str(ready_config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_listener(server, ready_port)
            server.send_signal(signal.SIGTERM)
            stdout, stderr = server.communicate(timeout=10)
            if server.returncode != 0:
                raise RuntimeError(
                    f"SIGTERM shutdown failed ({server.returncode})\n"
                    f"stdout:\n{stdout}\nstderr:\n{stderr}"
                )
            require_port_closed(ready_port, "after SIGTERM shutdown")
        finally:
            if server.poll() is None:
                ensure_reaped(server)

        first_port = free_port()
        second_port = free_port()
        while second_port == first_port:
            second_port = free_port()
        conflict_config = write_config(
            directory, "conflict", [first_port, second_port]
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", second_port))
            blocker.listen()
            failed_start = subprocess.Popen(
                [str(binary), "--config", str(conflict_config)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                stdout, stderr = failed_start.communicate(timeout=10)
            except subprocess.TimeoutExpired as error:
                ensure_reaped(failed_start)
                raise TimeoutError(
                    "startup with a conflicting listener did not fail within 10 seconds"
                ) from error
            finally:
                if failed_start.poll() is None:
                    ensure_reaped(failed_start)
            if failed_start.returncode == 0:
                raise RuntimeError(
                    "server unexpectedly started with a conflicting second listener"
                )
            if "Address already in use" not in stderr:
                raise RuntimeError(
                    "conflicting listener did not report address-in-use\n"
                    f"stdout:\n{stdout}\nstderr:\n{stderr}"
                )
        require_port_closed(first_port, "after second-listener startup rollback")

    print(
        "TCP REALITY config check, listener readiness, SIGTERM drain/port release, "
        "and second-listener startup rollback passed."
    )


if __name__ == "__main__":
    executable = Path(
        sys.argv[1] if len(sys.argv) > 1 else "target/debug/chimera_tcp_reality_server"
    ).resolve()
    run(executable)
