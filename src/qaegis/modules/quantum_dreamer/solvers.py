"""Real Qiskit QAOA solvers with pluggable Aer Statevector, Aer Noisy, and IBM Runtime backends."""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from collections.abc import Callable

import numpy as np
from pydantic import BaseModel, Field
from qiskit import QuantumCircuit, qasm3, transpile
from qiskit.circuit import ParameterVector
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, ReadoutError, depolarizing_error
from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
from scipy.optimize import minimize

from qaegis.core.config import QuantumDreamerConfig
from qaegis.core.telemetry import get_logger
from qaegis.modules.qubit_compiler.qubo_mapper import (
    IsingHamiltonian,
    QuboProblem,
    evaluate_qubo,
    qubo_to_ising,
)

logger = get_logger(__name__)


class QaoaSolution(BaseModel):
    """Result of executing QAOA on a local simulator or remote IBM Quantum QPU."""

    problem_id: str
    backend_name: str
    optimal_bitstring: str
    optimal_energy: float
    exact_ground_energy: float | None = None
    expected_energy: float
    approximation_ratio: float | None = None
    optimal_gammas: list[float]
    optimal_betas: list[float]
    shots: int
    optimizer_iters: int
    top_probabilities: dict[str, float] = Field(default_factory=dict)
    openqasm3: str
    solve_time_s: float
    mitigation_mode: str = "none"
    mitigated_expected_energy: float | None = None
    convergence_history: list[float] = Field(default_factory=list)
    decomposed: bool = False


def compute_cvar_energy(
    distribution: dict[str, float],
    energy_fn: Callable[[str], float],
    alpha: float = 1.0,
) -> float:
    """Compute Conditional Value-at-Risk (CVaR) expected energy over lowest `alpha` tail."""
    if not distribution:
        return 0.0
    if alpha >= 0.9999:
        return float(sum(prob * energy_fn(bs) for bs, prob in distribution.items()))

    ranked = sorted(
        ((energy_fn(bs), prob) for bs, prob in distribution.items() if prob > 0.0),
        key=lambda item: item[0],
    )
    accum_prob = 0.0
    weighted_sum = 0.0
    for energy, prob in ranked:
        take = min(prob, alpha - accum_prob)
        if take <= 0.0:
            break
        weighted_sum += take * energy
        accum_prob += take
        if accum_prob >= alpha - 1e-12:
            break
    return float(weighted_sum / max(accum_prob, 1e-12))


def compute_warm_start_relaxation(
    problem: QuboProblem,
    epsilon: float = 0.20,
) -> list[float]:
    """Compute bounded continuous probabilities c_i in [epsilon, 1-epsilon] for Warm-Start QAOA."""
    from qaegis.modules.quantum_dreamer.decomposer import classical_tabu_init

    bits, _energy = classical_tabu_init(problem, max_steps=32)
    return [1.0 - epsilon if b == 1 else epsilon for b in bits]


def build_warm_start_qaoa_circuit(
    hamiltonian: IsingHamiltonian,
    gammas: list[float],
    betas: list[float],
    initial_probs: list[float],
    measure: bool = True,
) -> QuantumCircuit:
    """Build a Warm-Start QAOA circuit initialized at Ry(2*arcsin(sqrt(c_i))) with adapted mixer."""
    if len(gammas) != len(betas) or not gammas:
        raise ValueError("gammas and betas must be non-empty lists of equal length")
    n = hamiltonian.num_qubits
    thetas = [float(2.0 * np.arcsin(np.sqrt(np.clip(c, 0.01, 0.99)))) for c in initial_probs]
    qc = QuantumCircuit(n, n if measure else 0)
    for q in range(n):
        qc.ry(thetas[q], q)

    for gamma, beta in zip(gammas, betas, strict=True):
        for q, h_i in enumerate(hamiltonian.linear_h):
            if abs(h_i) > 1e-12:
                qc.rz(2.0 * gamma * h_i, q)
        for c in hamiltonian.couplings:
            if abs(c.weight) > 1e-12:
                qc.rzz(2.0 * gamma * c.weight, c.i, c.j)
        for q in range(n):
            qc.ry(-thetas[q], q)
            qc.rz(-2.0 * beta, q)
            qc.ry(thetas[q], q)

    if measure:
        qc.measure(range(n), range(n))
    return qc


def build_qaoa_circuit(
    hamiltonian: IsingHamiltonian,
    gammas: list[float],
    betas: list[float],
    measure: bool = True,
) -> QuantumCircuit:
    """Construct an exact QAOA QuantumCircuit for an Ising Hamiltonian."""
    if len(gammas) != len(betas) or not gammas:
        raise ValueError("gammas and betas must be non-empty lists of equal length")
    n = hamiltonian.num_qubits
    qc = QuantumCircuit(n, n if measure else 0)

    # Initial uniform superposition |+>^n
    for q in range(n):
        qc.h(q)

    for gamma, beta in zip(gammas, betas, strict=True):
        # Cost unitary exp(-i * gamma * H_C)
        for q, h_i in enumerate(hamiltonian.linear_h):
            if abs(h_i) > 1e-12:
                qc.rz(2.0 * gamma * h_i, q)
        for c in hamiltonian.couplings:
            if abs(c.weight) > 1e-12:
                qc.rzz(2.0 * gamma * c.weight, c.i, c.j)
        # Mixer unitary exp(-i * beta * sum X_i)
        for q in range(n):
            qc.rx(2.0 * beta, q)

    if measure:
        qc.measure(range(n), range(n))
    return qc


def build_parameterized_qaoa_circuit(
    hamiltonian: IsingHamiltonian,
    reps: int,
    measure: bool = True,
) -> tuple[QuantumCircuit, ParameterVector, ParameterVector]:
    """Construct a reusable parameterized QAOA circuit to avoid repeated transpilation."""
    if reps < 1:
        raise ValueError("QAOA reps must be >= 1")
    n = hamiltonian.num_qubits
    gammas = ParameterVector("gamma", reps)
    betas = ParameterVector("beta", reps)
    qc = QuantumCircuit(n, n if measure else 0)

    for q in range(n):
        qc.h(q)

    for layer in range(reps):
        gamma = gammas[layer]
        beta = betas[layer]
        for q, h_i in enumerate(hamiltonian.linear_h):
            if abs(h_i) > 1e-12:
                qc.rz(2.0 * h_i * gamma, q)
        for c in hamiltonian.couplings:
            if abs(c.weight) > 1e-12:
                qc.rzz(2.0 * c.weight * gamma, c.i, c.j)
        for q in range(n):
            qc.rx(2.0 * beta, q)

    if measure:
        qc.measure(range(n), range(n))
    return qc, gammas, betas


def _hamiltonian_cache_key(
    hamiltonian: IsingHamiltonian,
    reps: int,
) -> tuple[int, int, tuple[float, ...], tuple[tuple[int, int, float], ...]]:
    return (
        hamiltonian.num_qubits,
        reps,
        tuple(round(h, 12) for h in hamiltonian.linear_h),
        tuple((c.i, c.j, round(c.weight, 12)) for c in hamiltonian.couplings),
    )


def _exact_qubo_ground_energy(problem: QuboProblem) -> tuple[float, float] | None:
    """Compute exact (min_energy, max_energy) by brute force for small verification instances."""
    n = problem.num_variables
    if n > 12:
        return None
    min_e = float("inf")
    max_e = float("-inf")
    for idx in range(1 << n):
        bs = format(idx, f"0{n}b")
        e = evaluate_qubo(problem, bs)
        if e < min_e:
            min_e = e
        if e > max_e:
            max_e = e
    return (min_e, max_e)


class QuantumBackend(ABC):
    """Pluggable execution backend evaluating QAOA probability distributions."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable identifier of the execution backend."""

    @abstractmethod
    def sample_distribution(
        self,
        hamiltonian: IsingHamiltonian,
        gammas: list[float],
        betas: list[float],
        shots: int,
    ) -> dict[str, float]:
        """Execute the QAOA circuit and return {bitstring (x_0..x_{n-1}): probability}."""


class AerStatevectorBackend(QuantumBackend):
    """Exact noiseless Qiskit Aer statevector backend with parameterized circuit caching."""

    def __init__(self) -> None:
        self._sim = AerSimulator(method="statevector")
        self._compiled_cache: dict[
            tuple[int, int, tuple[float, ...], tuple[tuple[int, int, float], ...]],
            tuple[QuantumCircuit, ParameterVector, ParameterVector],
        ] = {}

    @property
    def name(self) -> str:
        return "aer_statevector"

    def _get_compiled(
        self,
        hamiltonian: IsingHamiltonian,
        reps: int,
    ) -> tuple[QuantumCircuit, ParameterVector, ParameterVector]:
        key = _hamiltonian_cache_key(hamiltonian, reps)
        cached = self._compiled_cache.get(key)
        if cached is None:
            qc, g_vec, b_vec = build_parameterized_qaoa_circuit(hamiltonian, reps, measure=False)
            qc.save_statevector()
            tqc = transpile(qc, self._sim)
            if len(self._compiled_cache) >= 64:
                self._compiled_cache.pop(next(iter(self._compiled_cache)))
            cached = (tqc, g_vec, b_vec)
            self._compiled_cache[key] = cached
        return cached

    def sample_distribution(
        self,
        hamiltonian: IsingHamiltonian,
        gammas: list[float],
        betas: list[float],
        shots: int,
    ) -> dict[str, float]:
        del shots  # Statevector yields exact analytical probabilities
        if len(gammas) != len(betas) or not gammas:
            raise ValueError("gammas and betas must be non-empty lists of equal length")
        n = hamiltonian.num_qubits
        tqc, g_vec, b_vec = self._get_compiled(hamiltonian, len(gammas))
        bound = tqc.assign_parameters({g_vec: gammas, b_vec: betas}, inplace=False)
        result = self._sim.run(bound).result()
        sv = np.asarray(result.get_statevector(bound), dtype=np.complex128)
        probs = np.abs(sv) ** 2

        dist: dict[str, float] = {}
        for idx, prob in enumerate(probs):
            p_val = float(prob)
            if p_val > 1e-9:
                # Convert Qiskit little-endian state index to x_0..x_{n-1} order
                bitstring = "".join(str((idx >> q) & 1) for q in range(n))
                dist[bitstring] = p_val
        return dist


class AerNoisyBackend(QuantumBackend):
    """Realistic noisy Qiskit Aer simulator with depolarizing gate errors and readout noise."""

    def __init__(
        self,
        single_qubit_error: float = 0.002,
        two_qubit_error: float = 0.015,
        readout_error: float = 0.02,
        seed: int = 42,
    ) -> None:
        noise_model = NoiseModel()
        err_1q = depolarizing_error(single_qubit_error, 1)
        err_2q = depolarizing_error(two_qubit_error, 2)
        ro_err = ReadoutError(
            [[1.0 - readout_error, readout_error], [readout_error, 1.0 - readout_error]]
        )
        noise_model.add_all_qubit_quantum_error(err_1q, ["h", "rx", "ry", "rz"])
        noise_model.add_all_qubit_quantum_error(err_2q, ["cx", "rzz"])
        noise_model.add_all_qubit_readout_error(ro_err)

        self._sim = AerSimulator(noise_model=noise_model)
        self._seed = seed
        self._compiled_cache: dict[
            tuple[int, int, tuple[float, ...], tuple[tuple[int, int, float], ...]],
            tuple[QuantumCircuit, ParameterVector, ParameterVector],
        ] = {}

    @property
    def name(self) -> str:
        return "aer_noisy"

    @property
    def simulator(self) -> AerSimulator:
        """Expose underlying noisy AerSimulator for ZNE/TREX error mitigation pipelines."""
        return self._sim

    def _get_compiled(
        self,
        hamiltonian: IsingHamiltonian,
        reps: int,
    ) -> tuple[QuantumCircuit, ParameterVector, ParameterVector]:
        key = _hamiltonian_cache_key(hamiltonian, reps)
        cached = self._compiled_cache.get(key)
        if cached is None:
            qc, g_vec, b_vec = build_parameterized_qaoa_circuit(hamiltonian, reps, measure=True)
            tqc = transpile(qc, self._sim, optimization_level=1)
            if len(self._compiled_cache) >= 64:
                self._compiled_cache.pop(next(iter(self._compiled_cache)))
            cached = (tqc, g_vec, b_vec)
            self._compiled_cache[key] = cached
        return cached

    def sample_distribution(
        self,
        hamiltonian: IsingHamiltonian,
        gammas: list[float],
        betas: list[float],
        shots: int,
    ) -> dict[str, float]:
        if len(gammas) != len(betas) or not gammas:
            raise ValueError("gammas and betas must be non-empty lists of equal length")
        tqc, g_vec, b_vec = self._get_compiled(hamiltonian, len(gammas))
        bound = tqc.assign_parameters({g_vec: gammas, b_vec: betas}, inplace=False)
        counts: dict[str, int] = dict(
            self._sim.run(bound, shots=shots, seed_simulator=self._seed).result().get_counts()
        )
        total = float(sum(counts.values()))
        if total <= 0.0:
            raise RuntimeError("AerNoisyBackend returned empty measurement counts")
        # Reverse Qiskit little-endian count key to x_0..x_{n-1} order
        return {key[::-1]: float(cnt) / total for key, cnt in counts.items()}


class IbmRuntimeBackend(QuantumBackend):
    """Production IBM Quantum Runtime (SamplerV2) backend with honest local noisy fallback."""

    def __init__(
        self,
        backend_name: str = "ibm_brisbane",
        channel: str = "ibm_quantum",
        token: str | None = None,
    ) -> None:
        self._requested_backend = backend_name
        self._channel = channel
        self._token = (
            token or os.environ.get("IBM_QUANTUM_TOKEN") or os.environ.get("QISKIT_IBM_TOKEN")
        )
        self._fallback = AerNoisyBackend()
        self._service: QiskitRuntimeService | None = None
        self._remote_backend_obj: object | None = None

        if self._token:
            self._service = QiskitRuntimeService(channel=self._channel, token=self._token)
            self._remote_backend_obj = self._service.backend(self._requested_backend)
        else:
            logger.info(
                "ibm_runtime_token_not_configured_using_local_noisy_aer",
                requested_backend=self._requested_backend,
            )

    @property
    def name(self) -> str:
        if self._remote_backend_obj is not None:
            return f"ibm_runtime:{self._requested_backend}"
        return "aer_noisy_fallback"

    @property
    def simulator(self) -> AerSimulator:
        """Expose fallback noisy AerSimulator for local error mitigation calibration."""
        return self._fallback.simulator

    def sample_distribution(
        self,
        hamiltonian: IsingHamiltonian,
        gammas: list[float],
        betas: list[float],
        shots: int,
    ) -> dict[str, float]:
        if self._remote_backend_obj is None:
            return self._fallback.sample_distribution(hamiltonian, gammas, betas, shots)

        qc = build_qaoa_circuit(hamiltonian, gammas, betas, measure=True)
        tqc = transpile(qc, backend=self._remote_backend_obj, optimization_level=2)
        sampler = SamplerV2(mode=self._remote_backend_obj)
        job = sampler.run([tqc], shots=shots)
        pub_result = job.result()[0]
        counts: dict[str, int] = dict(pub_result.data.c.get_counts())
        total = float(sum(counts.values()))
        return {key[::-1]: float(cnt) / total for key, cnt in counts.items()}


BackendFactory = Callable[[QuantumDreamerConfig], QuantumBackend]


class QuantumBackendRegistry:
    """Plugin registry mapping backend identifiers to real QuantumBackend factories."""

    def __init__(self) -> None:
        self._factories: dict[str, BackendFactory] = {}

    def register(self, name: str, factory: BackendFactory) -> None:
        """Register a quantum backend plugin factory under `name`."""
        self._factories[name] = factory

    def available_backends(self) -> list[str]:
        """Return sorted names of all registered quantum execution backends."""
        return sorted(self._factories.keys())

    def create(self, name: str, config: QuantumDreamerConfig) -> QuantumBackend:
        """Instantiate a registered backend plugin by name."""
        factory = self._factories.get(name)
        if factory is None:
            available = ", ".join(self.available_backends())
            raise KeyError(f"Unknown quantum backend '{name}'. Available: {available}")
        return factory(config)


def _create_default_registry() -> QuantumBackendRegistry:
    from qaegis.modules.quantum_dreamer.backends.braket_backend import AwsBraketBackend
    from qaegis.modules.quantum_dreamer.backends.ionq_backend import IonQBackend

    reg = QuantumBackendRegistry()
    reg.register("aer_statevector", lambda _cfg: AerStatevectorBackend())
    reg.register("aer_noisy", lambda _cfg: AerNoisyBackend())
    reg.register(
        "ibm_runtime",
        lambda cfg: IbmRuntimeBackend(
            backend_name=cfg.ibm_backend_name,
            channel=cfg.ibm_channel,
        ),
    )
    reg.register(
        "aws_braket",
        lambda cfg: AwsBraketBackend(device_arn=cfg.braket_device_arn),
    )
    reg.register(
        "ionq",
        lambda cfg: IonQBackend(
            target=cfg.ionq_target,
            api_url=cfg.ionq_api_url,
        ),
    )
    return reg


_DEFAULT_REGISTRY: QuantumBackendRegistry | None = None


def get_backend_registry() -> QuantumBackendRegistry:
    """Return the global QuantumBackendRegistry pre-populated with built-in backends."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = _create_default_registry()
    return _DEFAULT_REGISTRY


def create_quantum_backend(config: QuantumDreamerConfig) -> QuantumBackend:
    """Instantiate the configured real quantum execution backend from the registry."""
    return get_backend_registry().create(config.backend_type, config)


class QaoaSolver:
    """Variational QAOA optimizer minimizing QUBO/Ising Hamiltonians via COBYLA."""

    def __init__(
        self,
        config: QuantumDreamerConfig | None = None,
        backend: QuantumBackend | None = None,
    ) -> None:
        self._config = config or QuantumDreamerConfig()
        self._backend = backend or create_quantum_backend(self._config)
        self._mitigation_pipeline: object | None = None

    @property
    def backend(self) -> QuantumBackend:
        return self._backend

    def solve(
        self,
        problem: QuboProblem,
        initial_params: tuple[list[float], list[float]] | None = None,
    ) -> QaoaSolution:
        """Optimize QAOA angles (gamma, beta) for `problem`, decomposing large graphs if needed."""
        if problem.num_variables > self._config.max_direct_qubits:
            from qaegis.modules.quantum_dreamer.decomposer import SubQuboDecomposer

            decomposer = SubQuboDecomposer(
                solver=self,
                subproblem_size=self._config.subproblem_size,
            )
            return decomposer.solve(problem)
        return self._solve_direct(problem, initial_params=initial_params)

    def _solve_direct(
        self,
        problem: QuboProblem,
        initial_params: tuple[list[float], list[float]] | None = None,
    ) -> QaoaSolution:
        """Direct variational QAOA solve with optional CVaR objective and Warm-Start mixer."""
        t0 = time.perf_counter()
        hamiltonian = qubo_to_ising(problem)
        p = self._config.qaoa_reps
        shots = self._config.qaoa_shots
        cvar_alpha = self._config.cvar_alpha
        warm_probs = compute_warm_start_relaxation(problem) if self._config.warm_start else None

        # Precompute energy cache for fast classical expectation evaluation
        energy_cache: dict[str, float] = {}

        def _energy(bs: str) -> float:
            val = energy_cache.get(bs)
            if val is None:
                val = evaluate_qubo(problem, bs)
                energy_cache[bs] = val
            return val

        def _sample(gammas: list[float], betas: list[float]) -> dict[str, float]:
            if warm_probs is not None:
                ws_qc = build_warm_start_qaoa_circuit(
                    hamiltonian, gammas, betas, warm_probs, measure=True
                )
                sim = (
                    self._backend.simulator
                    if isinstance(self._backend, AerNoisyBackend)
                    else AerSimulator()
                )
                t_qc = transpile(ws_qc, sim, optimization_level=1)
                counts = sim.run(t_qc, shots=shots).result().get_counts()
                total = float(sum(counts.values()))
                return {str(bs)[::-1]: float(cnt) / total for bs, cnt in counts.items()}
            return self._backend.sample_distribution(hamiltonian, gammas, betas, shots)

        eval_count = 0
        convergence_history: list[float] = []

        def _objective(params: np.ndarray) -> float:
            nonlocal eval_count
            eval_count += 1
            gammas = [float(x) for x in params[:p]]
            betas = [float(x) for x in params[p:]]
            dist = _sample(gammas, betas)
            obj = compute_cvar_energy(dist, _energy, alpha=cvar_alpha)
            convergence_history.append(round(obj, 6))
            return obj

        if (
            initial_params is not None
            and len(initial_params[0]) == p
            and len(initial_params[1]) == p
        ):
            x0 = np.concatenate(
                [
                    np.asarray(initial_params[0], dtype=np.float64),
                    np.asarray(initial_params[1], dtype=np.float64),
                ]
            )
        else:
            # Physically motivated linear adiabatic ramp initialization
            init_gammas = np.linspace(0.25, 0.75, p, dtype=np.float64)
            init_betas = np.linspace(0.60, 0.20, p, dtype=np.float64)
            x0 = np.concatenate([init_gammas, init_betas])

        opt_result = minimize(
            _objective,
            x0,
            method="COBYLA",
            options={"maxiter": self._config.max_optimizer_iters},
        )
        best_params = np.asarray(opt_result.x, dtype=np.float64)
        opt_gammas = [float(x) for x in best_params[:p]]
        opt_betas = [float(x) for x in best_params[p:]]

        final_dist = _sample(opt_gammas, opt_betas)
        expected_energy = float(sum(prob * _energy(bs) for bs, prob in final_dist.items()))

        # Select lowest-energy bitstring observed with meaningful probability
        sorted_by_energy = sorted(final_dist.items(), key=lambda kv: (_energy(kv[0]), -kv[1]))
        best_bitstring = sorted_by_energy[0][0]
        best_energy = _energy(best_bitstring)

        exact_bounds = _exact_qubo_ground_energy(problem)
        exact_min: float | None = None
        approx_ratio: float | None = None
        if exact_bounds is not None:
            exact_min, exact_max = exact_bounds
            span = exact_max - exact_min
            if span > 1e-9:
                # 1.0 = exact ground state, 0.0 = worst possible state
                approx_ratio = float(np.clip((exact_max - best_energy) / span, 0.0, 1.0))
            else:
                approx_ratio = 1.0

        top_probs = dict(sorted(final_dist.items(), key=lambda kv: -kv[1])[:8])
        final_qc = (
            build_warm_start_qaoa_circuit(
                hamiltonian, opt_gammas, opt_betas, warm_probs, measure=True
            )
            if warm_probs is not None
            else build_qaoa_circuit(hamiltonian, opt_gammas, opt_betas, measure=True)
        )
        qasm3_str = str(qasm3.dumps(final_qc))

        mitigated_energy: float | None = None
        if self._config.mitigation_mode != "none":
            from qaegis.modules.quantum_dreamer.mitigation import ErrorMitigationPipeline

            if not isinstance(self._mitigation_pipeline, ErrorMitigationPipeline):
                sim = (
                    self._backend.simulator
                    if isinstance(self._backend, (AerNoisyBackend, IbmRuntimeBackend))
                    else AerNoisyBackend().simulator
                )
                self._mitigation_pipeline = ErrorMitigationPipeline(
                    simulator=sim,
                    mode=self._config.mitigation_mode,
                    scale_factors=self._config.zne_scale_factors,
                    extrapolation=self._config.zne_extrapolation,
                )
            mit_res = self._mitigation_pipeline.evaluate_expectation(
                final_qc,
                hamiltonian=hamiltonian,
                shots=shots,
            )
            mitigated_energy = mit_res.mitigated_energy

        return QaoaSolution(
            problem_id=problem.problem_id,
            backend_name=self._backend.name,
            optimal_bitstring=best_bitstring,
            optimal_energy=best_energy,
            exact_ground_energy=exact_min,
            expected_energy=expected_energy,
            approximation_ratio=approx_ratio,
            optimal_gammas=opt_gammas,
            optimal_betas=opt_betas,
            shots=shots,
            optimizer_iters=eval_count,
            top_probabilities=top_probs,
            openqasm3=qasm3_str,
            solve_time_s=time.perf_counter() - t0,
            mitigation_mode=self._config.mitigation_mode,
            mitigated_expected_energy=mitigated_energy,
            convergence_history=convergence_history,
            decomposed=False,
        )
