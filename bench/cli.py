"""Command-line interface for ChronoKey Protocol (Slice B).

``bin/chronokey demo|bench|sim``:

- ``demo``  prints a small real run (all policies, one scenario/seed).
- ``bench`` runs the full benchmark and writes bench/results.json.
- ``sim``   runs one policy/scenario/seed and prints metrics as JSON.

Exit codes: 0 success / 2 usage-or-missing-core / 1 failure.
When the simulation core (``chronokey/``, Slice A) is absent, every
subcommand refuses with exit 2 rather than fabricating output.
Python stdlib only. RESEARCH TOY -- do not use in production.
"""

import json
import sys

from bench import bench as bench_mod

USAGE = """\
usage: chronokey <command> [options]

Time-window keys simulation (research toy, not production crypto):
hash-chain keys revealed window by window, compared against server
expiry and a static key on identical seeded traces.

commands:
  demo [--scenario NAME] [--seed N]
      print all three policies for one scenario as a table
      (default scenario: on_time, default seed: 1)
  bench [--seeds 1,2,3] [--policy NAME]... [--scenario NAME]...
        [--out PATH]
      run all policies x scenarios across seeds,
      write bench/results.json (only on a complete real run)
  sim [POLICY] [SCENARIO] [SEED]
      [--policy NAME] [--scenario NAME] [--seed N]
      run one policy/scenario, print metrics as JSON
      (defaults: chronokey, on_time, seed 1)

policies: chronokey, server_expiry, static_key
scenarios: on_time, early_attack, clock_skew_fast, clock_skew_slow,
  escrow_leak, future_message, after_expiry
exit codes: 0 success / 2 usage-or-missing-core / 1 failure
"""


class UsageError(Exception):
    """Bad command line (exit 2)."""


def _parse_seed(text):
    try:
        return int(text)
    except ValueError:
        raise UsageError("seed must be an integer, got %r" % text)


def _parse_options(args, allow_positional):
    """Parse [--policy P] [--scenario S] [--seed N] plus positionals."""
    policy = "chronokey"
    scenario = "on_time"
    seed = 1
    positional = []
    i = 0
    while i < len(args):
        arg = args[i]
        matched = False
        for name in ("policy", "scenario", "seed"):
            if arg == "--" + name:
                i += 1
                if i >= len(args):
                    raise UsageError("--%s needs a value" % name)
                value = args[i]
                matched = True
            elif arg.startswith("--" + name + "="):
                value = arg.split("=", 1)[1]
                matched = True
            else:
                continue
            if name == "policy":
                policy = value
            elif name == "scenario":
                scenario = value
            else:
                seed = _parse_seed(value)
            break
        if matched:
            i += 1
            continue
        if arg.startswith("-"):
            raise UsageError("unknown option: %s" % arg)
        positional.append(arg)
        i += 1
    if positional:
        if not allow_positional:
            raise UsageError("unexpected argument: %s" % positional[0])
        if len(positional) > 3:
            raise UsageError(
                "too many arguments: %s" % " ".join(positional))
        policy = positional[0]
        if len(positional) >= 2:
            scenario = positional[1]
        if len(positional) == 3:
            seed = _parse_seed(positional[2])
    if policy not in bench_mod.POLICIES:
        raise UsageError(
            "unknown policy %r (choose from: %s)"
            % (policy, ", ".join(bench_mod.POLICIES)))
    if scenario not in bench_mod.SCENARIOS:
        raise UsageError(
            "unknown scenario %r (choose from: %s)"
            % (scenario, ", ".join(bench_mod.SCENARIOS)))
    return policy, scenario, seed


def format_demo(scenario, seed, results):
    """Table for one scenario/seed across policies.

    ``results`` maps policy -> validated run_simulation dict.
    """
    lines = [
        "ChronoKey Protocol demo (simulation, research toy; "
        "rates are fractions)",
        "scenario: %s   seed: %s" % (scenario, seed),
        "",
        "%-16s %8s %8s %10s %10s %9s %9s" % (
            "policy", "early", "on-time", "late/never",
            "prec_err", "overhead", "hash_ops"),
    ]
    for policy in bench_mod.POLICIES:
        if policy not in results:
            continue
        m = results[policy]
        lines.append(
            "%-16s %8.3f %8.3f %10.3f %10.3f %9.1f %9.1f" % (
                policy,
                bench_mod._metric(m, "early_open_rate"),
                bench_mod._metric(m, "on_time_open_rate"),
                bench_mod._metric(m, "late_never_rate"),
                bench_mod._metric(m, "window_precision_error"),
                bench_mod._metric(m, "overhead_bytes"),
                bench_mod._metric(m, "hash_ops"),
            ))
    lines.append("")
    lines.append(
        "Early opening is the failure chronokey exists to prevent; "
        "a revealed key")
    lines.append(
        "stays known afterwards, so late opening is not prevented. "
        "See THREAT_MODEL.md.")
    return "\n".join(lines)


def _load_core(loader):
    return (loader or bench_mod.load_run_simulation)()


def main(argv=None, run_simulation=None, loader=None):
    """CLI entry point. Returns an exit code (0/2/1).

    ``run_simulation`` / ``loader`` are injectable for tests.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(USAGE, file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    if command in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if command not in ("demo", "bench", "sim"):
        print("error: unknown command %r\n" % command, file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    if rest and rest[0] in ("-h", "--help"):
        print(USAGE)
        return 0

    if command == "bench":
        # bench has its own argument parsing and refusal handling.
        return bench_mod.main(rest, run_simulation=run_simulation,
                              loader=loader)

    try:
        policy, scenario, seed = _parse_options(
            rest, allow_positional=(command == "sim"))
    except UsageError as exc:
        print("error: %s\n" % exc, file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2

    if run_simulation is None:
        try:
            run_simulation = _load_core(loader)
        except bench_mod.MissingCoreError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        except Exception as exc:  # core present but broken
            print("error: failed to load simulation core: %s" % exc,
                  file=sys.stderr)
            return 1

    try:
        if command == "demo":
            results = {}
            for name in bench_mod.POLICIES:
                result = run_simulation(name, scenario, seed)
                results[name] = bench_mod.validate_result(
                    result, name, scenario, seed)
            print(format_demo(scenario, seed, results))
        else:  # sim
            result = run_simulation(policy, scenario, seed)
            bench_mod.validate_result(result, policy, scenario, seed)
            print(json.dumps(result, indent=2, sort_keys=True))
    except bench_mod.BenchError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except Exception as exc:  # core raised mid-run
        print("error: simulation run failed: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
