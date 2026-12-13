# ChronoKey Protocol — binding contract

> **RESEARCH TOY — do not use in production.** Simulation of time-window keys,
> not audited cryptography. No real secrets, ever.

## Idea
Keys valid only in time windows. A hash chain `K_i = H(K_{i+1})` with published
commitment `K_0`: revealing `K_i` at window *i* lets anyone verify it (hash
forward to `K_0`) but not derive future `K_{i+1}` (preimage resistance).
Expiry/delay by mathematics and release schedule, not server trust — with the
honest tension that encrypting to a *future* window needs the chain holder,
an escrow, or a time-lock puzzle, because the future key is exactly what
nobody may know early.

## Slices
- **A core** (`chronokey/` package + `tests/test_core.py`): window maths,
  hash-chain generation/reveal/verify, toy seal/open (HMAC keystream + tag,
  labelled toy), policies `chronokey` / `server_expiry` / `static_key`,
  scenarios `on_time`, `early_attack`, `clock_skew_fast`, `clock_skew_slow`,
  `escrow_leak`, `future_message`, `after_expiry`; identical seeded traces;
  metrics: early-open rate, on-time open rate, late/never rate, window
  precision error, overhead bytes, hash ops. API:
  `run_simulation(policy, scenario, seed=...) -> dict` JSON-serialisable,
  plus primitives workers B/C may rely on. Deterministic per seed.
- **B spec/bench/CLI** (`SPEC.md`, `THREAT_MODEL.md`, `WHY_NOT_YET.md`,
  `bench/bench.py`, `bin/chronokey`, `tests/test_cli.py`): RFC-style SPEC
  (explicitly not IETF), threat model (clock manipulation, early decryption,
  key escrow, chain-holder trust, replay across windows), why-not-yet
  (trusted time, drand/time-lock research, years of standardisation),
  CLI `demo|bench|sim` exit 0/2/1, bench refuses without core, writes
  `bench/results.json` only on real run.
- **C demo** (`web/`, root `index.html` redirect): key windows opening/closing
  on a timeline, clock-skew slider, early-attack attempt, counters in words,
  labelled simulation, keyboard + reduced-motion, zero external resources.

## Rules
Python stdlib only. Real PRs/issues, merge only after green CI (3.10+3.12).
Honest losses in README. No backdating, no credentials. GeltraxGT only.
