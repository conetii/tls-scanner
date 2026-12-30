from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from typing import TextIO


@dataclass
class _TaskState:
    label: str
    total: int
    completed: int = 0
    started_at: float = 0.0
    last_emit_at: float = 0.0


class ProgressReporter:
    def __init__(
        self,
        enabled: bool = True,
        stream: TextIO | None = None,
        min_interval: float = 0.8,
    ) -> None:
        self.enabled = enabled
        self.stream = stream or sys.stderr
        self.min_interval = min_interval
        self._lock = threading.Lock()
        self._tasks: dict[str, _TaskState] = {}

    def stage(self, message: str) -> None:
        if not self.enabled:
            return
        self._emit(f"[progress] {message}")

    def note(self, message: str) -> None:
        self.stage(message)

    def start_task(self, key: str, label: str, total: int) -> None:
        if not self.enabled:
            return
        now = time.monotonic()
        with self._lock:
            self._tasks[key] = _TaskState(label=label, total=max(1, total), started_at=now)
        self._emit(f"[progress] {label}: 0/{max(1, total)} (0.0%)")

    def advance(self, key: str, step: int = 1, detail: str | None = None, force: bool = False) -> None:
        if not self.enabled:
            return
        with self._lock:
            task = self._tasks.get(key)
            if task is None:
                return
            task.completed = min(task.total, task.completed + step)
            now = time.monotonic()
            should_emit = force or task.completed >= task.total or task.completed == 1
            if not should_emit and now - task.last_emit_at < self.min_interval:
                return
            task.last_emit_at = now
            elapsed = now - task.started_at
            message = self._format_task(task, detail, elapsed)
        self._emit(message)

    def done(self, key: str, detail: str | None = None) -> None:
        if not self.enabled:
            return
        with self._lock:
            task = self._tasks.pop(key, None)
            if task is None:
                return
            task.completed = task.total
            now = time.monotonic()
            elapsed = now - task.started_at
            message = self._format_task(task, detail, elapsed, done=True)
        self._emit(message)

    def _format_task(
        self,
        task: _TaskState,
        detail: str | None,
        elapsed: float,
        done: bool = False,
    ) -> str:
        percent = (task.completed / task.total) * 100 if task.total else 100.0
        suffix = " done" if done else ""
        detail_suffix = f" | {detail}" if detail else ""
        return (
            f"[progress] {task.label}:{suffix} "
            f"{task.completed}/{task.total} ({percent:.1f}%) | {elapsed:.1f}s{detail_suffix}"
        )

    def _emit(self, message: str) -> None:
        with self._lock:
            self.stream.write(message.rstrip() + "\n")
            self.stream.flush()
