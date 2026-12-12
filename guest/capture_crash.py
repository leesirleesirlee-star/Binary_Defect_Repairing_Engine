"""Capture a guest crash (signal, registers, stack words) via qemu-user gdbstub.

Run inside the Linux guest next to the fixture. Starts qemu-x86_64 with -g, drives
the gdb remote serial protocol with a tiny stdlib client, continues until the
guest stops on a signal, reads registers plus the stack, and writes JSON. The
host-side localiser reads that JSON; this script never decides a site.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path


class GdbClient:
    def __init__(self, host: str, port: int, timeout: float = 20.0) -> None:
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

    @staticmethod
    def _checksum(payload: bytes) -> bytes:
        return b"%02x" % (sum(payload) % 256)

    def _send(self, payload: bytes) -> None:
        self.sock.sendall(b"$" + payload + b"#" + self._checksum(payload))

    def _recv_packet(self) -> bytes:
        while True:
            data = self.sock.recv(65536)
            if not data:
                raise RuntimeError("qemu gdbstub closed")
            self._buf += data
            if self._buf.startswith(b"+"):
                self._buf = self._buf[1:]
                continue
            if not self._buf.startswith(b"$"):
                raise RuntimeError(f"unexpected packet prefix: {self._buf[:20]!r}")
            end = self._buf.find(b"#")
            if end < 0 or len(self._buf) < end + 3:
                continue
            payload = self._buf[1:end]
            self._buf = self._buf[end + 3:]
            self.sock.sendall(b"+")
            return payload

    def command(self, payload: str) -> bytes:
        self._send(payload.encode())
        return self._recv_packet()

    def drain(self, wait: float = 0.5) -> None:
        """Discard unsolicited/duplicate stop packets before the next command."""
        self.sock.settimeout(wait)
        try:
            while True:
                self._recv_packet()
        except (TimeoutError, OSError):
            pass
        finally:
            self.sock.settimeout(20.0)

    def wait_for_stop(self) -> bytes:
        """Wait for a real stop reply (ignore repeated SIGTRAP stops)."""
        while True:
            packet = self._recv_packet()
            if packet.startswith(b"T") and packet[1:3] not in (b"05",):
                return packet

    def read_registers(self) -> dict:
        raw = self.command("g")
        data = bytes.fromhex(raw.decode())
        names = [
            "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
            "r8","r9","r10","r11","r12","r13","r14","r15",
            "rip","eflags","cs","ss","ds","es","fs","gs",
        ]
        regs = {}
        for index, name in enumerate(names):
            value = struct.unpack_from("<Q", data, index * 8)[0]
            regs[name] = value
        return regs

    def read_memory(self, address: int, size: int, chunk: int = 256) -> bytes:
        """Read guest memory; qemu-user rejects oversized m-packets (E22).

        A failed chunk ends the read: the caller keeps the bytes already read
        (the first stack words carry the return addresses we need).
        """
        out = bytearray()
        while len(out) < size:
            take = min(chunk, size - len(out))
            try:
                raw = self.command(f"m{address + len(out):x},{take:x}")
            except (TimeoutError, OSError):
                break
            text = raw.decode()
            if not text or text.startswith("E"):
                break
            out.extend(bytes.fromhex(text))
        return bytes(out)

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
    return {11: "SIGSEGV", 6: "SIGABRT", 4: "SIGILL", 8: "SIGFPE", 7: "SIGBUS"}.get(code, f"SIG{code}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--arg", default="A" * 64)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--port", type=int, default=0, help="0 picks a free port")
    parser.add_argument("--stack-bytes", type=int, default=512)
    args = parser.parse_args(argv)

    elf = Path(args.elf).resolve()
    elf.chmod(elf.stat().st_mode | 0o111)
    port = args.port
    if port == 0:
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
    qemu = subprocess.Popen(
        ["qemu-x86_64", "-g", str(port), str(elf), args.arg],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    client = None
    try:
        client = GdbClient("127.0.0.1", port)
        client.command("?")
        client.drain()
        client._send(b"c")
        stop = client.wait_for_stop()
        match = re.search(rb"T([0-9a-f]{2})", stop)
        signo = int(match.group(1), 16) if match else 0
        regs = client.read_registers()
        stack = client.read_memory(regs["rsp"], args.stack_bytes)
        words = list(struct.unpack(f"<{len(stack)//8}Q", stack[: len(stack) // 8 * 8]))
        payload = {
            "schema_version": 1,
            "elf": {"path": elf.name, "sha256": __import__("hashlib").sha256(elf.read_bytes()).hexdigest()},
            "argv": [args.arg],
            "signal": _signal_name(signo),
            "signal_number": signo,
            "registers": {name: f"0x{value:x}" for name, value in regs.items()},
            "stack_words": [f"0x{word:x}" for word in words],
            "stack_base": f"0x{regs['rsp']:x}",
            "captured_by": "qemu-user gdbstub (guest capture; worker only, no verdict)",
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2) + "\n")
        print(json.dumps({"signal": payload["signal"], "rip": payload["registers"]["rip"], "words": len(words)}))
        return 0
    finally:
        if client is not None:
            client.close()
        try:
            qemu.kill()
        except OSError:
            pass
        qemu.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())