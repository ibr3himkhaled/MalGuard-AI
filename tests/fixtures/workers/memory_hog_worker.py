"""Test worker that allocates memory until the supervisor stops it."""

from __future__ import annotations

import json
import os
import struct
import sys
import time

BLOCK = 32 * 1024 * 1024


def send(payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(struct.pack(">I", len(body)))
    sys.stdout.buffer.write(body)
    sys.stdout.buffer.flush()


def read() -> dict | None:
    header = sys.stdin.buffer.read(4)
    if len(header) < 4:
        return None
    (length,) = struct.unpack(">I", header)
    body = sys.stdin.buffer.read(length)
    if len(body) < length:
        return None
    return json.loads(body.decode("utf-8"))


def main() -> int:
    send({"type": "ready", "pid": os.getpid(), "protocol": 1})
    while True:
        frame = read()
        if frame is None:
            return 0
        op = frame.get("op")
        if op == "shutdown":
            return 0
        if op == "run":
            held: list[bytearray] = []
            for _ in range(16):
                held.append(bytearray(BLOCK))
                time.sleep(0.05)
            time.sleep(3600)
    return 0


if __name__ == "__main__":
    sys.exit(main())
