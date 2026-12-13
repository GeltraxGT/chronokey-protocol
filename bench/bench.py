#!/usr/bin/env python3
"""Benchmark harness for ChronoKey Protocol.

Runs every policy x scenario combination from CONTRACT.md across
several seeds via ``chronokey.run_simulation(policy, scenario, seed)``
(Slice A), aggregates per-combination means, and writes
``bench/results.json``. Per-seed raw results are retained so every
mean can be audited.

If the simulation core (Slice A, the ``chronokey/`` package) is absent
or incomplete, this harness REFUSES: it prints a clear error and exits
2 without writing any results file. It never fabricates numbers.
Malformed results from a present core are a failure (exit 1), also
without writing a results file.

Exit codes: 0 success / 2 usage-or-missing-core / 1 failure.
Python stdlib only. RESEARCH TOY -- do not use in production.
"""

import argparse
import importlib
import importlib.util
import json
import math
import pathlib
import sys

POLICIES = ("chronokey", "server_expiry", "static_key")
SCENARIOS = (
    "on_time",
    "early_attack",
    "clock_skew_fast",
    "clock_skew_slow",
    "escrow_leak",
    "future_message",
    "after_expiry",
)
DEFAULT_SEEDS = (1, 2, 3, 4, 5)

# Canonical metric names from CONTRACT.md (Slice A), with the aliases a
# core might reasonably spell them by. Validation accepts any alias;
# aggregation averages every numeric field the core reports, so extra
# metrics are preserved rather than silently dropped.
METRIC_ALIASES = {
    "early_open_rate": ("early_open_rate", "early-open_rate", "early_rate"),
    "on_time_open_rate": (
        "on_time_open_rate",
        "on-time-open-rate",
        "on_time_rate",
    ),
    "late_never_rate": (
        "late_never_rate",
        "late_or_never_rate",
        "late-never-rate",
        "late_rate",
    ),
    "window_precision_error": (
        "window_precision_error",
        "window_precision_error_seconds",
        "precision_error",
    ),
    "overhead_bytes": ("overhead_bytes", "overhead"),
    "hash_ops": ("hash_ops", "hash_operations"),
}
RECOGNISED_METRICS = tuple(
    alias for aliases in METRIC_ALIASES.values() for alias in aliases
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "bench" / "results.json"


class MissingCoreError(Exception):
    """The chronokey/ simulation core is absent or incomplete (exit 2)."""


class BenchError(Exception):
    """The core ran but produced unusable results (exit 1)."""


def load_run_simulation():
    """Return ``chronokey.run_simulation`` or raise MissingCoreError.

    A core that exists but fails to import for its own reasons is a
    failure, not "missing": that exception propagates to the caller.
    """
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    try:
        spec = importlib.util.find_spec("chronokey")
    except (ImportError, ValueError):
        spec = None
    if spec is None:
        raise MissingCoreError(
            "simulation core not found: chronokey/ package (Slice A) has "
            "not landed yet; refusing to fabricate output"
        )
    module = importlib.import_module("chronokey")
    run_simulation = getattr(module, "run_simulation", None)
    if not callable(run_simulation):
        raise MissingCoreError(
            "simulation core incomplete: chronokey.run_simulation is "
            "missing; refusing to fabricate output"
        )
    return run_simulation


def core_present():
    """True if a usable chronokey.run_simulation can be loaded."""
    try:
        load_run_simulation()
    except MissingCoreError:
        return False
    return True


def _is_number(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _flat(result):
    """Core nests metrics under result['metrics']; flatten for bench use."""
    flat = dict(result)
    nested = result.get("metrics")
    if isinstance(nested, dict):
        for key, value in nested.items():
            flat.setdefault(key, value)
    return flat


def numeric_metrics(result):
    """Numeric fields of a result dict, excluding identity fields."""
    return {
        key: value
        for key, value in _flat(result).items()
        if key not in ("policy", "scenario", "seed") and _is_number(value)
    }


def validate_result(result, policy, scenario, seed):
    """Check one run_simulation return value against the contract.

    The contract requires a JSON-serialisable dict. Identity fields,
    when present, must match the request; at least one recognised
    metric must be present and numeric; every numeric value must be
    finite. Raises BenchError on violation, returns result unchanged.
    """
    where = "run_simulation(%r, %r, seed=%r)" % (policy, scenario, seed)
    if not isinstance(result, dict):
        raise BenchError(
            "%s returned %s, expected dict" % (where, type(result).__name__)
        )
    try:
        json.dumps(result)
    except (TypeError, ValueError) as exc:
        raise BenchError("%s returned non-JSON-serialisable data: %s"
                         % (where, exc))
    for field, expected in (("policy", policy), ("scenario", scenario),
                            ("seed", seed)):
        if field in result and result[field] != expected:
            raise BenchError(
                "%s reported %s=%r, expected %r"
                % (where, field, result[field], expected)
            )
    result = _flat(result)
    recognised = [k for k in RECOGNISED_METRICS if k in result]
    if not recognised:
        raise BenchError(
            "%s reported none of the contract metrics (%s)"
            % (where, ", ".join(METRIC_ALIASES))
        )
    for key in recognised:
        if not _is_number(result[key]):
            raise BenchError(
                "%s metric %r is not a finite number: %r"
                % (where, key, result[key])
            )
        if key.endswith("_rate") and not 0.0 <= result[key] <= 1.0:
            raise BenchError(
                "%s rate %r outside [0, 1]: %r" % (where, key, result[key])
            )
        if result[key] < 0:
            raise BenchError(
                "%s metric %r is negative: %r" % (where, key, result[key])
            )
    return result


def aggregate(runs):
    """Mean of every numeric metric across runs for one combination."""
    if not runs:
        raise BenchError("cannot aggregate zero runs")
    keys = []
    for run in runs:
        for key in numeric_metrics(run):
            if key not in keys:
                keys.append(key)
    means = {}
    for key in keys:
        values = [run[key] for run in runs if _is_number(run.get(key))]
        means[key] = round(sum(values) / len(values), 6)
    means["runs"] = len(runs)
    return means


def run_benchmark(run_simulation, policies=POLICIES,
                  scenarios=SCENARIOS, seeds=DEFAULT_SEEDS):
    """Run all policies x scenarios x seeds; build the results document.

    Pure with respect to the filesystem: writes nothing. Raises
    BenchError on malformed core output; exceptions raised by the core
    itself propagate. Identical seeded traces across policies are the
    core's contract obligation; this harness passes the same seed list
    to every policy so the comparison is paired.
    """
    policies = tuple(policies)
    scenarios = tuple(scenarios)
    seeds = tuple(seeds)
    if not policies:
        raise BenchError("no policies to run")
    if not scenarios:
        raise BenchError("no scenarios to run")
    if not seeds:
        raise BenchError("no seeds to run")
    document = {
        "generated_by": "bench/bench.py",
        "simulation": True,
        "research_toy": True,
        "note": (
            "Simulation results from chronokey.run_simulation(policy, "
            "scenario, seed) on the seeds listed. Rates are fractions "
            "in [0, 1]. Per-seed raw results retained under 'raw' so "
            "every mean can be audited. Not a security measurement."
        ),
        "policies": list(policies),
        "scenarios": {},
    }
    for scenario in scenarios:
        per_policy = {}
        for policy in policies:
            runs = []
            for seed in seeds:
                result = run_simulation(policy, scenario, seed)
                runs.append(validate_result(result, policy, scenario, seed))
            per_policy[policy] = {
                "seeds": list(seeds),
                "means": aggregate(runs),
                "raw": runs,
            }
        document["scenarios"][scenario] = per_policy
    return document


def _metric(means, canonical):
    for alias in METRIC_ALIASES[canonical]:
        if _is_number(means.get(alias)):
            return means[alias]
    return float("nan")


def format_summary(document):
    """Human-readable table of aggregated means (words + numbers)."""
    lines = [
        "ChronoKey Protocol benchmark (simulation, research toy; "
        "rates are fractions)",
        "early = opened before its window (lower is better); "
        "on-time = opened in its window (higher is better);",
        "late/never = opened late or not at all (lower is better).",
    ]
    header = "%-18s %-16s %8s %8s %10s %10s %9s %9s" % (
        "scenario", "policy", "early", "on-time", "late/never",
        "prec_err", "overhead", "hash_ops",
    )
    for scenario, per_policy in document["scenarios"].items():
        lines.append("")
        first = next(iter(per_policy.values()))
        lines.append("%s (seeds %s, means over %d runs per policy)"
                     % (scenario, first["seeds"], len(first["raw"])))
        lines.append(header)
        for policy in document["policies"]:
            means = per_policy[policy]["means"]
            lines.append(
                "%-18s %-16s %8.3f %8.3f %10.3f %10.3f %9.1f %9.1f"
                % (
                    scenario,
                    policy,
                    _metric(means, "early_open_rate"),
                    _metric(means, "on_time_open_rate"),
                    _metric(means, "late_never_rate"),
                    _metric(means, "window_precision_error"),
                    _metric(means, "overhead_bytes"),
                    _metric(means, "hash_ops"),
                )
            )
    lines.append("")
    lines.append(
        "A revealed window key stays known: chronokey delays opening, "
        "it does not expire copies. See THREAT_MODEL.md."
    )
    return "\n".join(lines)


def parse_seeds(text):
    """Parse '1,2,3' into a tuple of ints; ValueError on bad input."""
    seeds = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty seed in %r" % text)
        seeds.append(int(part))  # int() raises ValueError itself
    if not seeds:
        raise ValueError("no seeds given")
    return tuple(seeds)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="bench",
        description="Run the ChronoKey Protocol benchmark (simulation). "
        "Refuses (exit 2) if the chronokey/ core is absent.",
    )
    parser.add_argument(
        "--seeds",
        default=",".join(str(s) for s in DEFAULT_SEEDS),
        help="comma-separated seeds (default: %(default)s)",
    )
    parser.add_argument(
        "--policy",
        action="append",
        choices=list(POLICIES),
        dest="policies",
        help="policy to run; repeatable (default: all three)",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        choices=list(SCENARIOS),
        dest="scenarios",
        help="scenario to run; repeatable (default: all seven)",
    )
    parser.add_argument(
        "--out",
        default=str(DEFAULT_OUT),
        help="results file to write (default: bench/results.json)",
    )
    return parser


def main(argv=None, run_simulation=None, loader=None):
    """Benchmark entry point. Returns an exit code (0/2/1).

    ``run_simulation`` / ``loader`` are injectable for tests; by default
    the real core is loaded and its absence is a refusal (exit 2).
    ``bench/results.json`` is written only after a complete real run.
    """
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage error / --help
        return 0 if exc.code == 0 else 2
    try:
        seeds = parse_seeds(args.seeds)
    except ValueError as exc:
        print("error: bad --seeds: %s" % exc, file=sys.stderr)
        return 2
    policies = tuple(args.policies) if args.policies else POLICIES
    scenarios = tuple(args.scenarios) if args.scenarios else SCENARIOS

    if run_simulation is None:
        try:
            run_simulation = (loader or load_run_simulation)()
        except MissingCoreError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        except Exception as exc:  # core present but broken
            print("error: failed to load simulation core: %s" % exc,
                  file=sys.stderr)
            return 1

    try:
        document = run_benchmark(run_simulation, policies, scenarios, seeds)
    except BenchError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except Exception as exc:  # core raised mid-run
        print("error: benchmark run failed: %s" % exc, file=sys.stderr)
        return 1

    out_path = pathlib.Path(args.out)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(document, indent=2) + "\n",
                            encoding="utf-8")
    except OSError as exc:
        print("error: cannot write %s: %s" % (out_path, exc),
              file=sys.stderr)
        return 1
    print(format_summary(document))
    print("\nwrote %s" % out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
