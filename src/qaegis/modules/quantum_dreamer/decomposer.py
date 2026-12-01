"""Hybrid QBSolv-style Tabu + QAOA Sub-QUBO Decomposer for large-scale graphs (12-200+ nodes)."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

import numpy as np

from qaegis.modules.qubit_compiler.qubo_mapper import QuboProblem, evaluate_qubo

if TYPE_CHECKING:
    from qaegis.modules.quantum_dreamer.solvers import QaoaSolution, QaoaSolver


def _symmetrized_qubo(problem: QuboProblem) -> np.ndarray:
    """Return symmetric QUBO weight matrix where diagonal is linear and off-diag is symmetric."""
    n = problem.num_variables
    raw = np.asarray(problem.matrix, dtype=np.float64)
    sym = np.zeros((n, n), dtype=np.float64)
    for i in range(n):
        sym[i, i] = raw[i, i]
        for j in range(i + 1, n):
            w = raw[i, j] + raw[j, i]
            sym[i, j] = w
            sym[j, i] = w
    return sym


def _flip_deltas(sym: np.ndarray, bits: list[int]) -> list[float]:
    """Compute exact QUBO energy change DeltaE_i if bit i is flipped."""
    n = len(bits)
    deltas: list[float] = []
    for i in range(n):
        cur = bits[i]
        nxt = 1 - cur
        sign = nxt - cur  # +1 if 0->1, -1 if 1->0
        linear_term = float(sym[i, i])
        coupling_term = sum(float(sym[i, j]) * bits[j] for j in range(n) if j != i)
        deltas.append(sign * (linear_term + coupling_term))
    return deltas


def classical_tabu_init(problem: QuboProblem, max_steps: int = 64) -> tuple[list[int], float]:
    """Run fast deterministic greedy 1-flip local search to produce an initial bitstring."""
    n = problem.num_variables
    sym = _symmetrized_qubo(problem)
    bits = [i % 2 for i in range(n)]
    best_e = evaluate_qubo(problem, "".join(str(b) for b in bits))

    for _ in range(max_steps):
        deltas = _flip_deltas(sym, bits)
        best_idx = int(np.argmin(deltas))
        if deltas[best_idx] >= -1e-9:
            break
        bits[best_idx] = 1 - bits[best_idx]
        best_e += deltas[best_idx]

    return bits, float(best_e)


def clamp_subqubo(
    problem: QuboProblem,
    incumbent: list[int],
    active_indices: list[int],
) -> QuboProblem:
    """Construct exact clamped sub-QUBO over `active_indices` with all other variables fixed."""
    n = problem.num_variables
    k = len(active_indices)
    active_set = set(active_indices)
    sym = _symmetrized_qubo(problem)

    # Constant offset from all fixed variables + original constant_offset
    const = float(problem.constant_offset)
    fixed_indices = [i for i in range(n) if i not in active_set]
    for idx_a, i in enumerate(fixed_indices):
        if incumbent[i] == 1:
            const += float(sym[i, i])
            for j in fixed_indices[idx_a + 1 :]:
                if incumbent[j] == 1:
                    const += float(sym[i, j])

    sub_matrix = [[0.0 for _ in range(k)] for _ in range(k)]
    for loc_a, orig_a in enumerate(active_indices):
        diag = float(sym[orig_a, orig_a])
        for f_idx in fixed_indices:
            if incumbent[f_idx] == 1:
                diag += float(sym[orig_a, f_idx])
        sub_matrix[loc_a][loc_a] = diag
        for loc_b in range(loc_a + 1, k):
            orig_b = active_indices[loc_b]
            sub_matrix[loc_a][loc_b] = float(sym[orig_a, orig_b])

    return QuboProblem(
        problem_id=f"{problem.problem_id}-sub-{k}",
        problem_type=problem.problem_type,
        num_variables=k,
        matrix=sub_matrix,
        constant_offset=const,
        variable_names=[f"v_{idx}" for idx in active_indices],
    )


class SubQuboDecomposer:
    """Iteratively decomposes large QUBOs into NISQ-sized sub-QUBOs solved by QaoaSolver."""

    def __init__(
        self,
        solver: QaoaSolver,
        subproblem_size: int = 6,
        max_outer_iters: int = 4,
    ) -> None:
        self._solver = solver
        self._subproblem_size = max(3, subproblem_size)
        self._max_outer_iters = max(1, max_outer_iters)

    def solve(self, problem: QuboProblem) -> QaoaSolution:
        """Partition `problem` into overlapping sub-QUBOs, solve via QAOA, and stitch."""
        from qaegis.modules.quantum_dreamer.solvers import QaoaSolution

        t0 = time.perf_counter()
        n = problem.num_variables
        k = min(self._subproblem_size, n)
        sym = _symmetrized_qubo(problem)

        incumbent, best_energy = classical_tabu_init(problem)
        convergence: list[float] = [best_energy]
        last_qasm = ""
        last_gammas: list[float] = []
        last_betas: list[float] = []
        total_iters = 0

        for outer in range(self._max_outer_iters):
            deltas = _flip_deltas(sym, incumbent)
            # Rotate offset across outer iterations to guarantee full-graph variable coverage
            scored = sorted(
                range(n),
                key=lambda i: (deltas[i], ((i + outer * k) % n)),
            )
            active = sorted(scored[:k])
            sub_qubo = clamp_subqubo(problem, incumbent, active)
            sub_sol = self._solver._solve_direct(sub_qubo)
            total_iters += sub_sol.optimizer_iters
            last_qasm = sub_sol.openqasm3
            last_gammas = sub_sol.optimal_gammas
            last_betas = sub_sol.optimal_betas

            candidate = list(incumbent)
            for loc_idx, orig_idx in enumerate(active):
                candidate[orig_idx] = int(sub_sol.optimal_bitstring[loc_idx])
            cand_bs = "".join(str(b) for b in candidate)
            cand_energy = evaluate_qubo(problem, cand_bs)
            if cand_energy < best_energy - 1e-9:
                incumbent = candidate
                best_energy = cand_energy
            convergence.append(best_energy)

        best_bs = "".join(str(b) for b in incumbent)
        return QaoaSolution(
            problem_id=problem.problem_id,
            backend_name=f"{self._solver.backend.name}:decomposed({k}q)",
            optimal_bitstring=best_bs,
            optimal_energy=best_energy,
            exact_ground_energy=None,
            expected_energy=best_energy,
            approximation_ratio=None,
            optimal_gammas=last_gammas,
            optimal_betas=last_betas,
            shots=self._solver._config.qaoa_shots,
            optimizer_iters=total_iters,
            top_probabilities={best_bs: 1.0},
            openqasm3=last_qasm,
            solve_time_s=time.perf_counter() - t0,
            mitigation_mode=self._solver._config.mitigation_mode,
            mitigated_expected_energy=None,
            convergence_history=convergence,
            decomposed=True,
        )
