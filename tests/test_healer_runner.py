import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC

import pytest

from pgagent.api.healer_runner import HealerRunner
from pgagent.api.schemas import HealerOnceResponse
from pgagent.config import Settings
from pgagent.healer import CycleResult
from pgagent.schemas import (
    ActionId,
    AuditRecord,
    ExecutionResult,
    Finding,
    FindingType,
    PolicyDecision,
    ProposedAction,
    RiskTier,
    Verdict,
)

pytestmark = pytest.mark.pure


def _sample_record(target: str = "public.orders") -> AuditRecord:
    finding = Finding(
        type=FindingType.TABLE_BLOAT,
        severity="warning",
        target=target,
        evidence={"dead_tup": 20_000},
    )
    return AuditRecord(
        finding=finding,
        action=ProposedAction(
            finding_id=finding.id,
            action_id=ActionId.VACUUM_TABLE,
            params={"schema_name": "public", "table": "orders"},
            rationale="reclaim dead tuples",
            proposed_by="rules",
        ),
        decision=PolicyDecision(verdict=Verdict.ALLOW, tier=RiskTier.LOW, reasons=["safe"]),
        result=ExecutionResult(status="skipped", sql_executed="VACUUM public.orders"),
    )


def test_run_once_scopes_dry_run_restores_in_finally_and_returns_summary():
    cfg = Settings(_env_file=None, dry_run=False)
    observed_dry_runs: list[bool] = []
    rec = _sample_record()

    def ok_cycle() -> CycleResult:
        observed_dry_runs.append(cfg.dry_run)
        print("[cycle] 1 finding(s)")
        print("[allow] vacuum_table public.orders -> skipped")
        return CycleResult(findings_count=1, records=[rec])

    runner = HealerRunner(cycle_fn=ok_cycle, settings_obj=cfg)
    result = runner.run_once(dry_run=True)

    assert isinstance(result, HealerOnceResponse)
    assert observed_dry_runs == [True]
    assert cfg.dry_run is False
    assert result.findings_count == 1
    assert [r.id for r in result.records] == [rec.id]
    assert [entry.line for entry in result.logs] == [
        "[cycle] 1 finding(s)",
        "[allow] vacuum_table public.orders -> skipped",
    ]
    assert all(entry.ts.tzinfo == UTC for entry in result.logs)

    # Also restores settings.dry_run when cycle raises an exception
    cfg_err = Settings(_env_file=None, dry_run=True)
    observed_err_dry_runs: list[bool] = []

    def failing_cycle() -> CycleResult:
        observed_err_dry_runs.append(cfg_err.dry_run)
        print("[cycle] 1 finding(s)")
        raise RuntimeError("bluebox connection dropped")

    err_runner = HealerRunner(cycle_fn=failing_cycle, settings_obj=cfg_err)
    with pytest.raises(RuntimeError, match="bluebox connection dropped"):
        err_runner.run_once(dry_run=False)

    assert observed_err_dry_runs == [False]
    assert cfg_err.dry_run is True
    status = err_runner.status()
    assert status.last_error == "bluebox connection dropped"
    assert any("bluebox connection dropped" in entry.line for entry in status.recent_logs)


def test_ring_buffer_bounds_logs_and_captures_all_healer_line_types():
    cfg = Settings(_env_file=None, dry_run=False)
    cycle_num = 0

    def multi_line_cycle() -> CycleResult:
        nonlocal cycle_num
        cycle_num += 1
        print(f"[cycle] cycle={cycle_num} 3 finding(s)")
        print(f"[allow] vacuum_table public.t{cycle_num} -> success (12ms)")
        print(f"[deny] terminate_backend pid:{cycle_num}: protected role")
        print(f"[ESCALATE ALERT] finding_type=lock_wait target=pid:{cycle_num}")
        print(f"[error] stale_stats public.t{cycle_num}: timeout")
        return CycleResult(findings_count=3, records=[])

    runner = HealerRunner(cycle_fn=multi_line_cycle, settings_obj=cfg, max_logs=6)
    first = runner.run_once(dry_run=False)
    assert len(first.logs) == 5

    second = runner.run_once(dry_run=False)
    assert len(second.logs) == 5

    recent = runner.status().recent_logs
    assert len(recent) == 6
    assert recent[0].line == "[error] stale_stats public.t1: timeout"
    assert [e.line for e in recent[1:]] == [e.line for e in second.logs]
    assert any("[ESCALATE ALERT]" in e.line for e in recent)
    assert any("[deny]" in e.line for e in recent)
    assert any("[allow]" in e.line for e in recent)


def test_start_update_stop_restart_and_interval_validation():
    cfg = Settings(_env_file=None, dry_run=False)
    runner = HealerRunner(cycle_fn=lambda: CycleResult(), settings_obj=cfg)
    try:
        initial = runner.status()
        assert initial.running is False
        assert initial.every_s is None
        assert initial.next_run_at is None

        with pytest.raises(ValueError, match="every_s"):
            runner.start(every_s=4, dry_run=True)

        started = runner.start(every_s=30, dry_run=True)
        assert started.running is True
        assert started.every_s == 30
        assert started.dry_run is True
        assert started.next_run_at is not None

        updated = runner.start(every_s=10, dry_run=False)
        assert updated.running is True
        assert updated.every_s == 10
        assert updated.dry_run is False
        assert updated.next_run_at is not None

        stopped = runner.stop()
        assert stopped.running is False
        assert stopped.next_run_at is None

        # Idempotent stop
        stopped_again = runner.stop()
        assert stopped_again.running is False

        # Can restart cleanly after stop
        restarted = runner.start(every_s=15, dry_run=True)
        assert restarted.running is True
        assert restarted.every_s == 15
        assert restarted.dry_run is True
        assert restarted.next_run_at is not None
    finally:
        runner.shutdown()
        assert runner.status().running is False


def test_lock_serializes_concurrent_cycles_and_hides_transient_dry_run_in_status():
    cfg = Settings(_env_file=None, dry_run=False)
    first_entered = threading.Event()
    release_first = threading.Event()
    second_done = threading.Event()
    active_count = 0
    max_concurrent = 0
    observed_runs: list[bool] = []
    guard = threading.Lock()

    def slow_cycle() -> CycleResult:
        nonlocal active_count, max_concurrent
        with guard:
            active_count += 1
            max_concurrent = max(max_concurrent, active_count)
            run_index = len(observed_runs)
            observed_runs.append(cfg.dry_run)
        try:
            if run_index == 0:
                first_entered.set()
                assert release_first.wait(timeout=5.0), "timed out waiting to release first cycle"
            print(f"[cycle] run={run_index} dry_run={cfg.dry_run}")
            return CycleResult(findings_count=run_index, records=[])
        finally:
            with guard:
                active_count -= 1
                if run_index == 1:
                    second_done.set()

    runner = HealerRunner(cycle_fn=slow_cycle, settings_obj=cfg)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(runner.run_once, dry_run=True)
        try:
            assert first_entered.wait(timeout=5.0), "first run_once did not enter cycle"

            # Idle status() must NOT block AND must NOT leak the transient run_once(dry_run=True) override.
            idle_snap = runner.status()
            assert idle_snap.running is False
            assert idle_snap.dry_run is False

            # Queue a second concurrent run_once(dry_run=False); it must wait on the cycle lock.
            second_future = pool.submit(runner.run_once, dry_run=False)
            assert not second_done.wait(timeout=0.05)

            release_first.set()
            first_future.result(timeout=5.0)
            second_future.result(timeout=5.0)

            assert max_concurrent == 1
            assert observed_runs == [True, False]
            assert cfg.dry_run is False

            final_status = runner.status()
            assert final_status.last_run_at is not None
            assert final_status.last_error is None
            lines = [entry.line for entry in final_status.recent_logs]
            assert "[cycle] run=0 dry_run=True" in lines
            assert "[cycle] run=1 dry_run=False" in lines
        finally:
            release_first.set()
            runner.shutdown()


def test_scheduled_tick_serializes_with_run_once_survives_errors_and_shutdown_waits():
    cfg = Settings(_env_file=None, dry_run=False)
    tick_entered = threading.Event()
    release_tick = threading.Event()
    tick_finished = threading.Event()
    active_count = 0
    max_concurrent = 0
    observed_dry_runs: list[bool] = []
    guard = threading.Lock()

    def cycle_fn() -> CycleResult:
        nonlocal active_count, max_concurrent
        with guard:
            active_count += 1
            max_concurrent = max(max_concurrent, active_count)
            call_num = len(observed_dry_runs)
            observed_dry_runs.append(cfg.dry_run)
        try:
            if call_num == 0:
                # Scheduled tick enters first, holds lock briefly while shutdown() waits, then fails.
                tick_entered.set()
                assert release_tick.wait(timeout=5.0)
                raise RuntimeError("transient appdb timeout")
            print(f"[cycle] call={call_num} dry_run={cfg.dry_run}")
            return CycleResult(findings_count=0, records=[])
        finally:
            with guard:
                active_count -= 1
            if call_num == 0:
                tick_finished.set()

    runner = HealerRunner(cycle_fn=cycle_fn, settings_obj=cfg)
    try:
        started = runner.start(every_s=5, dry_run=True)
        assert started.running is True
        assert started.next_run_at is not None

        # Wait for the real 5s BackgroundScheduler tick to fire and enter cycle_fn.
        assert tick_entered.wait(timeout=8.0), "scheduled tick did not fire within 8s"

        with ThreadPoolExecutor(max_workers=2) as pool:
            # Concurrent run_once(dry_run=False) must wait behind the active scheduled tick.
            once_future = pool.submit(runner.run_once, dry_run=False)
            # shutdown() must wait for the active scheduled tick to finish cleanly.
            shutdown_future = pool.submit(runner.shutdown)
            assert not shutdown_future.done()

            release_tick.set()
            shutdown_future.result(timeout=5.0)
            assert tick_finished.is_set()
            once_future.result(timeout=5.0)

        assert max_concurrent == 1
        assert observed_dry_runs == [True, False]
        assert cfg.dry_run is False

        st = runner.status()
        assert st.running is False
        assert st.last_run_at is not None
        assert any("transient appdb timeout" in e.line for e in st.recent_logs)
        assert any("[cycle] call=1 dry_run=False" in e.line for e in st.recent_logs)
    finally:
        release_tick.set()
        runner.shutdown()
