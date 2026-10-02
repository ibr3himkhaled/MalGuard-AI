from __future__ import annotations

import asyncio
import uuid
from enum import Enum

from malguard.common.utils.logger import get_logger

logger = get_logger("task_queue")


class AnalysisStatus(str, Enum):
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class TaskQueue:
    def __init__(self) -> None:
        self._tasks: dict[str, AnalysisStatus] = {}
        self._lock = asyncio.Lock()

    async def create_task(self, task_id: str | None = None) -> str:
        task_id = task_id or str(uuid.uuid4())
        async with self._lock:
            self._tasks[task_id] = AnalysisStatus.QUEUED
        return task_id

    async def start_task(self, task_id: str) -> None:
        async with self._lock:
            self._tasks[task_id] = AnalysisStatus.PROCESSING
        logger.info(f"Task {task_id} started")

    async def complete_task(self, task_id: str) -> None:
        async with self._lock:
            self._tasks[task_id] = AnalysisStatus.COMPLETED
        logger.info(f"Task {task_id} completed")

    async def fail_task(self, task_id: str) -> None:
        async with self._lock:
            self._tasks[task_id] = AnalysisStatus.FAILED
        logger.info(f"Task {task_id} failed")

    async def get_status(self, task_id: str) -> AnalysisStatus | None:
        async with self._lock:
            return self._tasks.get(task_id)


task_queue = TaskQueue()
