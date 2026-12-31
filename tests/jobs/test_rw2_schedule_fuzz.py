"""Deterministic property-style schedule tests for R-W2 reference model (mock only)."""

from __future__ import annotations

import itertools
import random

import pytest

from pipeline.jobs import rw2_claim_model as rw2
from tests.jobs import rw2_test_support as support


def _start_claimed(tmp_path, job_id: str, clock):
    store = support.InMemoryClaimStore()
    binding = support.make_binding(job_id=job_id)
    coord = support.coordinator(
        store,
        support.AllowAuth(),
        support.ObservingExecutor(),
        clock,
        crash_hook=support.CrashOnce(rw2.AFTER_CLAIM),
    )
    with pytest.raises(support.SimulatedCrash):
        coord.submit(binding, {"approval_id": "test-only"}, "worker-1")
    return store, binding


@pytest.mark.parametrize("seed", list(range(20)))
def test_seeded_schedule_properties(tmp_path, seed: int) -> None:
    rng = random.Random(seed)
    clock = support.FixedClock(1000)
    store, binding = _start_claimed(tmp_path, f"tsk_sched{seed:02d}0000000000", clock)
    auth, executor = support.AllowAuth(), support.ObservingExecutor()
    a = support.coordinator(store, auth, executor, clock)
    b = support.coordinator(store, auth, executor, clock)
    actions = ["advance", "recover", "submit_a", "submit_b", "recover", "submit_a", "submit_b"]
    for _ in range(rng.randint(4, 12)):
        action = rng.choice(actions)
        if action == "advance":
            clock.value += rng.choice([10, 60, 1000])
        elif action == "recover":
            a.recover(binding.job_id)
        elif action == "submit_a":
            a.submit(binding, {"approval_id": "test-only"}, "worker-a")
        elif action == "submit_b":
            b.submit(binding, {"approval_id": "test-only"}, "worker-b")
        record = store.load(binding.job_id)
        if record is not None:
            rw2.validate_record(record)
            assert rw2.deserialize_record(rw2.serialize_record(record)) == record
        assert len(executor.calls) <= 1
    if executor.calls:
        assert len(executor.calls) == 1
        record = store.load(binding.job_id)
        assert record is not None
        assert record.state in (
            rw2.ClaimState.TERMINAL,
            rw2.ClaimState.QUARANTINED,
            rw2.ClaimState.OUTCOME_UNKNOWN,
            rw2.ClaimState.OUTCOME_RECORDED,
        )


def test_exhaustive_short_schedules_never_replay_or_lose_durability(tmp_path) -> None:
    # Enumerate all short action schedules after a claim; verify invariants and at-most-one Apply.
    actions = ("advance", "recover", "submit_a", "submit_b")
    for index, schedule in enumerate(itertools.product(actions, repeat=3)):
        clock = support.FixedClock(1000)
        store, binding = _start_claimed(tmp_path, f"tsk_exh{index:04d}000000", clock)
        auth, executor = support.AllowAuth(), support.ObservingExecutor()
        a = support.coordinator(store, auth, executor, clock)
        b = support.coordinator(store, auth, executor, clock)
        for action in schedule:
            if action == "advance":
                clock.value += 1000
            elif action == "recover":
                a.recover(binding.job_id)
            elif action == "submit_a":
                a.submit(binding, {"approval_id": "test-only"}, "worker-a")
            else:
                b.submit(binding, {"approval_id": "test-only"}, "worker-b")
            record = store.load(binding.job_id)
            if record is not None:
                rw2.validate_record(record)
            assert len(executor.calls) <= 1
        record = store.load(binding.job_id)
        assert record is not None
        assert rw2.deserialize_record(rw2.serialize_record(record)) == record
        # after a new owner executes, no schedule can add a second Apply; a single Apply is the max.
        assert len(executor.calls) in (0, 1)


def test_multiple_jobs_have_independent_single_executor() -> None:
    store, auth, executor, clock = (
        support.InMemoryClaimStore(),
        support.AllowAuth(),
        support.ObservingExecutor(),
        support.FixedClock(1000),
    )
    bindings = [support.make_binding(job_id=f"tsk_multijob{i:05d}") for i in range(4)]
    for binding in bindings:
        result = support.coordinator(store, auth, executor, clock).submit(
            binding, {"approval_id": "test-only"}, "worker-1"
        )
        assert result.ok is True and result.state == "TERMINAL"
    assert len(executor.calls) == 4
    for binding in bindings:
        record = store.load(binding.job_id)
        assert record is not None and record.state == rw2.ClaimState.TERMINAL
        rw2.validate_record(record)
