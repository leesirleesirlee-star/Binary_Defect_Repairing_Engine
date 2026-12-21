"""Capture a guest crash (signal, registers, stack words) via qemu-user gdbstub.

Run inside the Linux guest next to the fixture. Starts qemu-x86_64 with -g and
drives the gdb remote serial protocol with a tiny stdlib client: continue until
the guest stops on a signal, read registers and stack words one at a time
(small m-packets are the reliable form for qemu-user), write CrashContextV1
JSON. The host-side localiser reads that JSON; this script never decides a site.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import subprocess
import time
from pathlib import Path


class GdbClient:
    def __init__(self, host: str, port: int, timeout: float = 25.0) -> None:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                self.sock = socket.create_connection((host, port), timeout=timeout)
                break
            except OSError as exc:
                last = exc
                time.sleep(0.1)
        else:
            raise RuntimeError(f"cannot connect to qemu gdbstub: {last}")
        self.sock.settimeout(timeout)
        self._buf = b""

    def _checksum(self, payload: bytes) -> bytes:
        return b"%02x" % (sum(payload) % 256)

    def _send(self, payload: bytes) -> None:
        self.sock.sendall(b"$" + payload + b"#" + self._checksum(payload))

    def _recv_packet(self) -> bytes:
        while True:
            while self._buf.startswith(b"+"):
                self._buf = self._buf[1:]
            if self._buf:
                if not self._buf.startswith(b"$"):
                    raise RuntimeError(f"unexpected packet prefix: {self._buf[:24]!r}")
                end = self._buf.find(b"#")
                if end >= 0 and len(self._buf) >= end + 3:
                    payload = self._buf[1:end]
                    self._buf = self._buf[end + 3 :]
                    self.sock.sendall(b"+")
                    return payload
            data = self.sock.recv(65536)
            if not data:
                raise RuntimeError("qemu gdbstub closed")
            self._buf += data

    def command(self, payload: str) -> bytes:
        self._send(payload.encode())
        return self._recv_packet()

    def exchange(self, payload: str, *, expect_stop: bool) -> bytes:
        """Send a packet and return its reply; retry once past stale stop packets."""
        last = b""
        for _attempt in range(4):
            reply = self.command(payload)
            last = reply
            if expect_stop:
                if reply.startswith(b"T"):
                    return reply
            else:
                if not reply.startswith(b"T"):
                    return reply
            time.sleep(0.05)
        raise RuntimeError(f"no usable reply to {payload[:16]!r}: {last[:40]!r}")

    def read_registers(self) -> dict:
        raw = self.exchange("g", expect_stop=False)
        data = bytes.fromhex(raw.decode())
        names = [
            "rax",
            "rbx",
            "rcx",
            "rdx",
            "rsi",
            "rdi",
            "rbp",
            "rsp",
            "r8",
            "r9",
            "r10",
            "r11",
            "r12",
            "r13",
            "r14",
            "r15",
            "rip",
            "eflags",
            "cs",
            "ss",
            "ds",
            "es",
            "fs",
            "gs",
        ]
        return {
            name: struct.unpack_from("<Q", data, index * 8)[0] for index, name in enumerate(names)
        }

    def read_word(self, address: int) -> int:
        raw = self.exchange(f"m{address:x},8", expect_stop=False)
        text = raw.decode()
        if not text or text.startswith("E") or len(text) < 16:
            raise RuntimeError(f"memory read failed at {address:#x}: {text[:20]!r}")
        return struct.unpack("<Q", bytes.fromhex(text[:16]))[0]

    def close(self) -> None:
        try:
            self._send(b"D")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def _signal_name(code: int) -> str:
    names = {11: "SIGSEGV", 6: "SIGABRT", 4: "SIGILL", 8: "SIGFPE", 7: "SIGBUS"}
    return names.get(code, f"SIG{code}")


def _free_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--arg", default="A" * 64)
    parser.add_argument(
        "--stdin",
        default="",
        help="bytes fed to the guest stdin (fixtures that read stdin need this)",
    )
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--port", type=int, default=0, help="0 picks a free port")
    parser.add_argument(
        "--stack-words",
        type=int,
        default=384,
        help="stack words to read from rsp; glibc variadic crash paths can need >256",
    )
    args = parser.parse_args(argv)

    elf = Path(args.elf).resolve()
    elf.chmod(elf.stat().st_mode | 0o111)
    port = args.port or _free_port()
    qemu = subprocess.Popen(
        ["qemu-x86_64", "-g", str(port), str(elf), args.arg],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert qemu.stdin is not None
        qemu.stdin.write(args.stdin.encode("utf-8"))
        qemu.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    client = None
    try:
        client = GdbClient("127.0.0.1", port)
        client.command("?")
        # Continue; ignore repeated SIGTRAP stop packets and wait for the real signal.
        client._send(b"c")
        stop = client.exchange("", expect_stop=False) if False else None
        while True:
            packet = client._recv_packet()
            if packet.startswith(b"T") and packet[1:3] not in (b"05",):
                stop = packet
                break
        match = re.search(rb"T([0-9a-f]{2})", stop)
        signo = int(match.group(1), 16) if match else 0
        regs = client.read_registers()
        words: list[int] = []
        failures = 0
        for index in range(args.stack_words):
            try:
                words.append(client.read_word(regs["rsp"] + index * 8))
            except (RuntimeError, OSError, ValueError):
                failures += 1
                words.append(0)
        import hashlib as _hashlib

        payload = {
            "schema_version": 1,
            "elf": {"path": elf.name, "sha256": _hashlib.sha256(elf.read_bytes()).hexdigest()},
            "argv": [args.arg],
            "signal": _signal_name(signo),
            "signal_number": signo,
            "registers": {name: f"0x{value:x}" for name, value in regs.items()},
            "stack_words": [f"0x{word:x}" for word in words],
            "stack_base": f"0x{regs['rsp']:x}",
            "memory_read_failures": failures,
            "captured_by": "qemu-user gdbstub (guest capture; worker only, no verdict)",
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2) + "\n")
        print(
            json.dumps(
                {
                    "signal": payload["signal"],
                    "rip": payload["registers"]["rip"],
                    "words": len(words),
                    "failures": failures,
                }
            )
        )
        return 0
    finally:
        if client is not None:
            client.close()
        try:
            qemu.kill()
        except OSError:
            pass
        try:
            qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
