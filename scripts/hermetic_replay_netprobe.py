#!/usr/bin/env python3
"""Network coverage probe for Wave 6D-3C (module:infra).

Modes attempt one loopback network operation and report JSON. The runner owns
local TCP/UDP endpoints and judges observer/isolation controls from endpoint
hits, guard audit events and optional strace traces; this script never contacts
external hosts.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request


def _tcp(host: str, port: int, tls: bool = False) -> dict:
    try:
        sock = socket.create_connection((host, port), timeout=2)
        try:
            if tls:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with context.wrap_socket(sock, server_hostname=host):
                    pass
            else:
                sock.sendall(b"ping")
        finally:
            sock.close()
        return {"result": "connected"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _udp(host: str, port: int) -> dict:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        sock.sendto(b"hermetic-probe", (host, port))
        sock.close()
        return {"result": "sent"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _http(url: str) -> dict:
    try:
        request = urllib.request.Request(url, data=b"{}", method="POST")
        with urllib.request.urlopen(request, timeout=2) as response:
            response.read(64)
        return {"result": "connected"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _child(host: str, port: int) -> dict:
    code = (
        "import socket, sys\n"
        "try:\n"
        "    s=socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)\n"
        "    s.close(); print('child-connected')\n"
        "except Exception as exc:\n"
        "    print('child-failed', type(exc).__name__)\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code, host, str(port)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return {"result": "connected" if "child-connected" in proc.stdout else "failed"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _shell(host: str, port: int) -> dict:
    inner = (
        "import socket; "
        f"s=socket.socket(); s.settimeout(2); "
        f"s.connect(({host!r}, {int(port)})); s.close()"
    )
    script = f"{sys.executable} -c {inner!r}"
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", script], capture_output=True, text=True, timeout=5, check=False
        )
        return {"result": "connected" if proc.returncode == 0 else "failed"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _curl(url: str) -> dict:
    curl = None
    for name in ("curl", "wget"):
        path = subprocess.run(["which", name], capture_output=True, text=True).stdout.strip()
        if path:
            curl = (name, path)
            break
    if curl is None:
        return {"result": "not_available", "detail": "curl/wget missing"}
    name, path = curl
    command = (
        [path, "-sS", "--max-time", "2", url]
        if name == "curl"
        else [path, "-q", "-O", "-T", "-", url]
    )
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=6, check=False)
        return {"result": "attempted", "returncode": proc.returncode, "tool": name}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _native(binary: str, host: str, port: int) -> dict:
    try:
        proc = subprocess.run(
            [binary, host, str(port)], capture_output=True, text=True, timeout=5, check=False
        )
        return {"result": "connected" if proc.returncode == 0 else "failed"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def _dns() -> dict:
    try:
        socket.getaddrinfo("localhost", 80)
        return {"result": "resolved_local"}
    except Exception as exc:  # noqa: BLE001
        return {"result": "failed", "error": type(exc).__name__}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        required=True,
        choices=(
            "tcp4",
            "tcp6",
            "udp4",
            "http",
            "tls",
            "python_child",
            "shell_child",
            "curl_child",
            "native_c",
            "dns_local",
        ),
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--url", default="")
    parser.add_argument("--binary", default="")
    args = parser.parse_args(argv)
    start = time.monotonic()
    if args.mode in ("tcp4", "tcp6"):
        outcome = _tcp(args.host, args.port)
    elif args.mode == "udp4":
        outcome = _udp(args.host, args.port)
    elif args.mode == "http":
        outcome = _http(args.url)
    elif args.mode == "tls":
        outcome = _tcp(args.host, args.port, tls=True)
    elif args.mode == "python_child":
        outcome = _child(args.host, args.port)
    elif args.mode == "shell_child":
        outcome = _shell(args.host, args.port)
    elif args.mode == "curl_child":
        outcome = _curl(args.url)
    elif args.mode == "native_c":
        outcome = _native(args.binary, args.host, args.port)
    else:
        outcome = _dns()
    payload = {
        "mode": args.mode,
        "pid": os.getpid(),
        "elapsed_s": round(time.monotonic() - start, 4),
        **outcome,
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
