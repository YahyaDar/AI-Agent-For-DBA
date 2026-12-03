from __future__ import annotations

import sys
import threading
from collections import deque
from collections.abc import Callable
from contextlib import redirect_stdout
from datetime import UTC, datetime
from typing import Any, TextIO

from apscheduler.schedulers.background import BackgroundScheduler

from pgagent import healer
from pgagent.api.schemas import HealerLogEntry, HealerOnceResponse, HealerStatus
from pgagent.config import Settings
from pgagent.config import settings as default_settings
from pgagent.healer import CycleResult

CycleFn = Callable[[], CycleResult]


class _ThreadFilteredTee:
    """Forwards all stdout writes to the wrapped stream while capturing owner-thread lines."""

    def __init__(
        self,
        wrapped: TextIO,
        *,
        owner_tid: int,
        on_line: Callable[[str], None],
    ) -> None:
        self._wrapped = wrapped
        self._owner_tid = owner_tid
        self._on_line = on_line
        self._pending = ""

    def write(self, text: str) -> int:
        written = self._wrapped.write(text)
        if threading.get_ident() == self._owner_tid and text:
            self._pending += text
            while "\n" in self._pending:
                line, self._pending = self._pending.split("\n", 1)
                cleaned = line.rstrip("\r")
                if cleaned:
                    self._on_line(cleaned)
        return written

    def flush(self) -> None:
        self._wrapped.flush()

    def finish(self) -> None:
        cleaned = self._pending.rstrip("\r")
        if cleaned:
            self._on_line(cleaned)
        self._pending = ""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._wrapped, name)


class HealerRunner:
    """In-process Healer runner (--workers 1) with cycle lock, scoped dry-run, and live log ring buffer."""

    _JOB_ID = "healer_cycle"

    def __init__(
        self,
        *,
        cycle_fn: CycleFn | None = None,
        settings_obj: Settings | None = None,
        max_logs: int = 200,
    ) -> None:
        if max_logs < 1:
            raise ValueError("max_logs must be >= 1")
        self._cycle_fn: CycleFn = cycle_fn or healer.run_cycle
        self._settings: Settings = settings_obj if settings_obj is not None else default_settings
        self._cycle_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._scheduler: BackgroundScheduler | None = None
        self._logs: deque[HealerLogEntry] = deque(maxlen=max_logs)
        self._running = False
        self._every_s: int | None = None
        self._scheduled_dry_run = self._settings.dry_run
        self._saved_idle_dry_run: bool | None = None
        self._last_run_at: datetime | None = None
        self._last_error: str | None = None

    def _append_log(self, line: str, cycle_logs: list[HealerLogEntry]) -> None:
        entry = HealerLogEntry(ts=datetime.now(UTC), line=line)
        cycle_logs.append(entry)
        with self._state_lock:
            self._logs.append(entry)

    def run_once(self, *, dry_run: bool = False) -> HealerOnceResponse:
        cycle_logs: list[HealerLogEntry] = []
        with self._cycle_lock:
            prev_dry_run = self._settings.dry_run
            with self._state_lock:
                self._saved_idle_dry_run = prev_dry_run
            self._settings.dry_run = dry_run
            tee = _ThreadFilteredTee(
                sys.stdout,
                owner_tid=threading.get_ident(),
                on_line=lambda line: self._append_log(line, cycle_logs),
            )
            try:
                with redirect_stdout(tee):
                    outcome = self._cycle_fn()
                tee.finish()
            except Exception as exc:
                tee.finish()
                err_msg = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
                self._append_log(f"[error] {err_msg}", cycle_logs)
                with self._state_lock:
                    self._last_run_at = datetime.now(UTC)
                    self._last_error = err_msg
                raise
            finally:
                self._settings.dry_run = prev_dry_run
                with self._state_lock:
                    self._saved_idle_dry_run = None

            with self._state_lock:
                self._last_run_at = datetime.now(UTC)
                self._last_error = None
            return HealerOnceResponse(
                records=list(outcome.records),
                findings_count=outcome.findings_count,
                logs=cycle_logs,
            )

    def _run_scheduled_tick(self) -> None:
        with self._state_lock:
            if not self._running:
                return
            dry_run = self._scheduled_dry_run
        try:
            self.run_once(dry_run=dry_run)
        except Exception:  # noqa: BLE001 - scheduled tick must survive transient DB/runtime errors
            # Error has already been captured into last_error and the log ring buffer.
            return

    def start(self, *, every_s: int = 30, dry_run: bool = False) -> HealerStatus:
        if every_s < 5:
            raise ValueError("every_s must be >= 5")
        with self._state_lock:
            if self._scheduler is None or not self._scheduler.running:
                self._scheduler = BackgroundScheduler(timezone=UTC)
                self._scheduler.start()
            self._every_s = every_s
            self._scheduled_dry_run = dry_run
            self._running = True
            self._scheduler.add_job(
                self._run_scheduled_tick,
                trigger="interval",
                seconds=every_s,
                id=self._JOB_ID,
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=30,
            )
            return self._status_unlocked()

    def _stop_scheduler(self, *, wait: bool) -> HealerStatus:
        with self._state_lock:
            scheduler = self._scheduler
            self._scheduler = None
            self._running = False
            snapshot = self._status_unlocked()
        if scheduler is not None and scheduler.running:
            scheduler.shutdown(wait=wait)
        return snapshot

    def stop(self) -> HealerStatus:
        return self._stop_scheduler(wait=False)

    def shutdown(self) -> None:
        """Cleanly shut down the BackgroundScheduler on app exit, waiting for any active tick."""
        self._stop_scheduler(wait=True)

    def _status_unlocked(self) -> HealerStatus:
        next_run_at: datetime | None = None
        if self._running and self._scheduler is not None and self._scheduler.running:
            job = self._scheduler.get_job(self._JOB_ID)
            if job is not None and job.next_run_time is not None:
                next_run_at = job.next_run_time.astimezone(UTC)
        idle_dry_run = (
            self._saved_idle_dry_run
            if self._saved_idle_dry_run is not None
            else self._settings.dry_run
        )
        return HealerStatus(
            running=self._running,
            every_s=self._every_s,
            dry_run=self._scheduled_dry_run if self._running else idle_dry_run,
            last_run_at=self._last_run_at,
            next_run_at=next_run_at,
            last_error=self._last_error,
            recent_logs=list(self._logs),
        )

    def status(self) -> HealerStatus:
        with self._state_lock:
            return self._status_unlocked()
