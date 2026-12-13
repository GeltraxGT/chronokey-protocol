"""ChronoKey Protocol core.

RESEARCH TOY -- do not use in production.  Simulation of time-window
keys, not audited cryptography.  See ``chronokey.core`` for the model,
the policies/scenarios, and the honest tensions they expose.

Public API (slices B/C may rely on these names):

- ``run_simulation(policy, scenario, seed=...) -> dict``
  JSON-serialisable, deterministic per seed, identical seeded traces
  across policies.
- ``run_all(...)``, ``POLICIES``, ``SCENARIOS``, ``POLICY_INFO``,
  ``SCENARIO_INFO``, ``trace_fingerprint``, ``overhead_bytes``,
  ``can_seal_to_future``
- Window maths: ``window_index``, ``window_bounds``, ``window_start``,
  ``window_end``, ``is_in_window``, ``offset_in_window``,
  ``seconds_until_window``, ``seconds_since_window_end``,
  ``distance_to_window``
- Hash chain: ``HashChain`` (``commitment``, ``reveal``, ``verify``),
  ``verify_reveal``, ``derive_earlier_key``
- Toy seal/open: ``seal``, ``open_sealed`` (alias ``unseal``),
  ``sealed_window``, ``SealError``, ``SEAL_OVERHEAD_BYTES``
"""

from .core import (
    POLICIES,
    POLICY_INFO,
    SCENARIOS,
    SCENARIO_INFO,
    SEAL_OVERHEAD_BYTES,
    TOY_WARNING,
    HashChain,
    SealError,
    can_seal_to_future,
    derive_earlier_key,
    distance_to_window,
    is_in_window,
    offset_in_window,
    open_sealed,
    overhead_bytes,
    run_all,
    run_simulation,
    seal,
    sealed_window,
    seconds_since_window_end,
    seconds_until_window,
    trace_fingerprint,
    unseal,
    verify_reveal,
    window_bounds,
    window_end,
    window_index,
    window_start,
)

__all__ = [
    "POLICIES",
    "POLICY_INFO",
    "SCENARIOS",
    "SCENARIO_INFO",
    "SEAL_OVERHEAD_BYTES",
    "TOY_WARNING",
    "HashChain",
    "SealError",
    "can_seal_to_future",
    "derive_earlier_key",
    "distance_to_window",
    "is_in_window",
    "offset_in_window",
    "open_sealed",
    "overhead_bytes",
    "run_all",
    "run_simulation",
    "seal",
    "sealed_window",
    "seconds_since_window_end",
    "seconds_until_window",
    "trace_fingerprint",
    "unseal",
    "verify_reveal",
    "window_bounds",
    "window_end",
    "window_index",
    "window_start",
]
