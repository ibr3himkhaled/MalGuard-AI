from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import AsyncGenerator


class EventBus:
    """Lightweight in-process SSE event bus."""

    def __init__(self) -> None:
        self._queues: dict[str, list[asyncio.Queue]] = defaultdict(list)

    def subscribe(self, topic: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self._queues[topic].append(q)
        return q

    def unsubscribe(self, topic: str, queue: asyncio.Queue) -> None:
        if topic in self._queues:
            self._queues[topic] = [q for q in self._queues[topic] if q is not queue]

    async def publish(self, topic: str, data: dict) -> None:
        dead: list[asyncio.Queue] = []
        for q in self._queues.get(topic, []):
            try:
                q.put_nowait(data)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self._queues[topic].remove(q)

    async def stream(
        self, topic: str, timeout: float = 30.0
    ) -> AsyncGenerator[dict, None]:
        q = self.subscribe(topic)
        try:
            while True:
                try:
                    data = await asyncio.wait_for(q.get(), timeout=timeout)
                    yield data
                    if data.get("event") == "done":
                        break
                except asyncio.TimeoutError:
                    yield {"event": "heartbeat"}
        finally:
            self.unsubscribe(topic, q)

    def cleanup(self) -> None:
        self._queues.clear()


event_bus = EventBus()
