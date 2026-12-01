"""Tests for CVaR-QAOA, Warm-Start QAOA, Sub-QUBO Decomposer, and SQLite parameter cache."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaegis.core.bus import EventBus
from qaegis.core.config import QuantumDreamerConfig
from qaegis.core.lifecycle import LifecycleManager
from qaegis.core.storage import StorageEngine
from qaegis.modules.quantum_dreamer.service import QuantumDreamerService
from qaegis.modules.quantum_dreamer.solvers import (
    AerNoisyBackend,
    AerStatevectorBackend,
    QaoaSolver,
    compute_cvar_energy,
)
from qaegis.modules.qubit_compiler.qubo_mapper import build_maxcut_qubo, evaluate_qubo


@pytest.mark.quantum
def test_cvar_and_warm_start_qaoa_convergence() -> None:
    """Verify CVaR-QAOA tail objective and Warm-Start QAOA on weighted Max-Cut."""
    dist = {"0101": 0.2, "1010": 0.2, "0000": 0.6}
    qubo = build_maxcut_qubo(4, [(0, 1, 1.5), (1, 2, 1.5), (2, 3, 1.5), (3, 0, 1.5)])
    cvar_low = compute_cvar_energy(dist, lambda bs: evaluate_qubo(qubo, bs), alpha=0.25)
    full_exp = compute_cvar_energy(dist, lambda bs: evaluate_qubo(qubo, bs), alpha=1.0)
    assert cvar_low < full_exp

    # CVaR-QAOA on noisy Aer
    cvar_cfg = QuantumDreamerConfig(
        backend_type="aer_noisy",
        qaoa_reps=1,
        qaoa_shots=256,
        max_optimizer_iters=12,
        cvar_alpha=0.25,
    )
    sol_cvar = QaoaSolver(config=cvar_cfg, backend=AerNoisyBackend(seed=7)).solve(qubo)
    assert sol_cvar.approximation_ratio is not None and sol_cvar.approximation_ratio >= 0.99
    assert len(sol_cvar.convergence_history) == sol_cvar.optimizer_iters

    # Warm-Start QAOA
    ws_cfg = QuantumDreamerConfig(
        backend_type="aer_statevector",
        qaoa_reps=1,
        qaoa_shots=256,
        max_optimizer_iters=10,
        warm_start=True,
    )
    sol_ws = QaoaSolver(config=ws_cfg, backend=AerStatevectorBackend()).solve(qubo)
    assert sol_ws.approximation_ratio is not None and sol_ws.approximation_ratio >= 0.99
    assert "OPENQASM 3.0" in sol_ws.openqasm3


@pytest.mark.quantum
def test_subqubo_decomposer_solves_20_node_graph() -> None:
    """Verify automatic Sub-QUBO decomposition solves a 20-node graph via 5-qubit QAOA."""
    n = 20
    edges = [(i, (i + 1) % n, 1.5) for i in range(n)] + [(i, (i + 3) % n, 0.8) for i in range(n)]
    large_qubo = build_maxcut_qubo(n, edges)

    cfg = QuantumDreamerConfig(
        backend_type="aer_statevector",
        qaoa_reps=1,
        qaoa_shots=128,
        max_optimizer_iters=8,
        max_direct_qubits=8,
        subproblem_size=5,
    )
    sol = QaoaSolver(config=cfg, backend=AerStatevectorBackend()).solve(large_qubo)
    assert sol.decomposed is True
    assert len(sol.optimal_bitstring) == n
    assert sol.optimal_energy < -15.0  # strong cut across 20-node weighted ring+chord graph
    assert len(sol.convergence_history) >= 2


@pytest.mark.integration
async def test_persistent_qaoa_parameter_transfer_cache(tmp_path: Path) -> None:
    """Verify Night-Mode QuantumDreamerService persists and reuses QAOA (gamma, beta) params."""
    bus = EventBus()
    storage = StorageEngine(tmp_path / "dream_cache.db")
    lifecycle = LifecycleManager(bus=bus)
    await bus.start()
    await storage.initialize()
    try:
        cfg = QuantumDreamerConfig(
            backend_type="aer_statevector",
            qaoa_reps=1,
            qaoa_shots=128,
            max_optimizer_iters=10,
        )
        svc = QuantumDreamerService(bus=bus, storage=storage, lifecycle=lifecycle, config=cfg)
        await svc.start()
        q1 = build_maxcut_qubo(4, [(0, 1, 1.0), (1, 2, 1.0), (2, 3, 1.0), (3, 0, 1.0)])
        q2 = build_maxcut_qubo(4, [(0, 1, 1.2), (1, 2, 1.2), (2, 3, 1.2), (3, 0, 1.2)])
        await svc.enqueue_day_problem(q1, priority=90, policy_name="cache_test")
        await svc.run_night_cycle(max_problems=1)

        cached = await storage.load_qaoa_params(f"{q1.problem_type}:n4:d2:p1")
        assert cached is not None
        assert len(cached[0]) == 1 and len(cached[1]) == 1

        # Second similar graph automatically warm-starts from cached (gamma, beta)
        await svc.enqueue_day_problem(q2, priority=90, policy_name="cache_test")
        rep2 = await svc.run_night_cycle(max_problems=1)
        assert len(rep2.solutions) == 1
        assert rep2.solutions[0].approximation_ratio == 1.0
    finally:
        await storage.close()
        await bus.stop()


@pytest.mark.unit
def test_cvar_and_warmstart_edge_cases() -> None:
    """Verify CVaR alpha bounds, full expectation (alpha=1.0), and warm-start relaxation."""
    from qaegis.modules.quantum_dreamer.solvers import (
        build_parameterized_qaoa_circuit,
        build_qaoa_circuit,
        compute_cvar_energy,
        compute_warm_start_relaxation,
    )
    from qaegis.modules.qubit_compiler.qubo_mapper import qubo_to_ising

    q = build_maxcut_qubo(3, [(0, 1, 1.0), (1, 2, 1.0), (0, 2, 1.0)])
    ham = qubo_to_ising(q)

    def _energy(bs: str) -> float:
        return -2.0 if bs == "101" else 0.0

    full_e = compute_cvar_energy({"101": 0.5, "000": 0.5}, _energy, alpha=1.0)
    tail_e = compute_cvar_energy({"101": 0.5, "000": 0.5}, _energy, alpha=0.25)
    assert tail_e <= full_e
    assert compute_cvar_energy({}, _energy, alpha=0.5) == 0.0
    assert compute_cvar_energy({"101": 0.5}, _energy, alpha=0.0) == 0.0

    relaxed = compute_warm_start_relaxation(q)
    assert len(relaxed) == 3
    assert all(0.0 <= p <= 1.0 for p in relaxed)
    with pytest.raises(ValueError, match="non-empty"):
        build_qaoa_circuit(ham, [], [])
    with pytest.raises(ValueError, match="reps"):
        build_parameterized_qaoa_circuit(ham, reps=0)
