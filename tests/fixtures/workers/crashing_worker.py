"""Test worker that dies as soon as it is given a job.

Used to prove that an unexpected worker exit becomes a terminal ``failed``
analysis instead of a hung queue or a dead API process.
"""

from __future__ import annotations

import json
import os
import struct
import sys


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
        if op == "ping":
            send({"type": "pong", "pid": os.getpid()})
            continue
        if op == "run":
            sys.stdout.buffer.flush()
            os._exit(3)
    return 0


if __name__ == "__main__":
    sys.exit(main())
