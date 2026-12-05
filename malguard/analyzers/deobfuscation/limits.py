from __future__ import annotations

import time
from dataclasses import dataclass

from .models import DeobfuscationLimits, DeobfuscationStatus


@dataclass
class LimitState:
    attempts: int = 0
    extracted_strings: int = 0
    started_at: float = 0.0
    limit_reached: str | None = None

    @property
    def timed_out(self) -> bool:
        return self.limit_reached == "time"


class LimitGuard:
    def __init__(self, limits: DeobfuscationLimits | None = None):
        self.limits = (limits or DeobfuscationLimits()).clamp()
        self.state = LimitState(started_at=time.monotonic())

    def check_time(self) -> bool:
        if self.state.limit_reached:
            return False
        if (time.monotonic() - self.state.started_at) > self.limits.max_processing_seconds:
            self.state.limit_reached = "time"
            return False
        return True

    def can_attempt(self) -> bool:
        if not self.check_time():
            return False
        if self.state.attempts >= self.limits.max_decode_attempts:
            self.state.limit_reached = self.state.limit_reached or "decode_attempts"
            return False
        self.state.attempts += 1
        return True

    def can_add_string(self) -> bool:
        if self.state.extracted_strings >= self.limits.max_extracted_strings:
            self.state.limit_reached = self.state.limit_reached or "extracted_strings"
            return False
        self.state.extracted_strings += 1
        return True

    def input_too_large(self, size: int) -> bool:
        if size > self.limits.max_input_bytes:
            self.state.limit_reached = "input_size"
            return True
        return False

    def output_too_large(self, size: int) -> bool:
        if size > self.limits.max_decoded_bytes:
            self.state.limit_reached = "decoded_size"
            return True
        return False

    def depth_reached(self, depth: int) -> bool:
        if depth > self.limits.max_depth:
            self.state.limit_reached = self.state.limit_reached or "depth"
            return True
        return False

    def status_for_limit(self) -> DeobfuscationStatus:
        return DeobfuscationStatus.LIMIT_REACHED if self.state.limit_reached else DeobfuscationStatus.PARTIAL
