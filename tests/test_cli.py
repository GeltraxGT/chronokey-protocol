"""Tests for Slice B: bench harness and bin/chronokey CLI.

The simulation core (Slice A, chronokey/) is not on this branch, so
these tests use an injected fake core for success paths and assert
that every entry point REFUSES (exit 2, no results file) without one.
No benchmark numbers are fabricated anywhere in this file: the fake
core returns obviously synthetic values used only to check plumbing.
"""

import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench import bench as bench_mod  # noqa: E402
from bench import cli as cli_mod  # noqa: E402


def fake_core(policy, scenario, seed=1):
    """Synthetic stand-in with the contract's shape. Test plumbing only."""
    base = {"chronokey": 0.0, "server_expiry": 0.1, "static_key": 1.0}
    return {
        "policy": policy,
        "scenario": scenario,
        "seed": seed,
        "early_open_rate": base[policy],
        "on_time_open_rate": 0.9,
        "late_never_rate": 0.1,
        "window_precision_error": 0.5,
        "overhead_bytes": 64,
        "hash_ops": 12,
    }


def missing_loader():
    raise bench_mod.MissingCoreError(
        "core absent (test); refusing to fabricate output")


def run_cli(argv, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_mod.main(argv, **kwargs)
    return code, out.getvalue(), err.getvalue()


class RefusalWithoutCore(unittest.TestCase):
    def test_demo_bench_sim_refuse_exit_2(self):
        for argv in (["demo"], ["sim"], ["sim", "chronokey", "on_time", "1"],
                     ["bench"]):
            code, out, err = run_cli(argv, loader=missing_loader)
            self.assertEqual(code, 2, argv)
            self.assertIn("refusing", err.lower(), argv)

    def test_bench_refusal_writes_no_results_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "results.json"
            code, _, _ = run_cli(
                ["bench", "--out", str(out_path)], loader=missing_loader)
            self.assertEqual(code, 2)
            self.assertFalse(out_path.exists())

    def test_bench_refusal_leaves_existing_file_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "results.json"
            out_path.write_text("previous real run\n")
            code, _, _ = run_cli(
                ["bench", "--out", str(out_path)], loader=missing_loader)
            self.assertEqual(code, 2)
            self.assertEqual(out_path.read_text(), "previous real run\n")

    def test_real_loader_refuses_or_loads_honestly(self):
        # On this branch the core is absent and must refuse; after
        # Slice A lands the same call must return a callable. Either
        # way it must not fabricate one.
        try:
            fn = bench_mod.load_run_simulation()
        except bench_mod.MissingCoreError:
            self.assertFalse(bench_mod.core_present())
        else:
            self.assertTrue(callable(fn))


class UsageErrors(unittest.TestCase):
    def test_no_command_and_unknown_command(self):
        self.assertEqual(run_cli([])[0], 2)
        self.assertEqual(run_cli(["frobnicate"])[0], 2)

    def test_help_is_zero(self):
        code, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        for command in ("demo", "bench", "sim"):
            self.assertIn(command, out)
        self.assertEqual(run_cli(["sim", "--help"])[0], 0)

    def test_unknown_policy_scenario_seed(self):
        for argv in (["sim", "nope"], ["sim", "chronokey", "nope"],
                     ["sim", "chronokey", "on_time", "x"],
                     ["demo", "--scenario", "nope"],
                     ["demo", "--bogus"], ["bench", "--seeds", "a,b"],
                     ["bench", "--scenario", "nope"]):
            code, _, _ = run_cli(argv, run_simulation=fake_core)
            self.assertEqual(code, 2, argv)


class SuccessPaths(unittest.TestCase):
    def test_sim_prints_json(self):
        code, out, _ = run_cli(
            ["sim", "chronokey", "early_attack", "7"],
            run_simulation=fake_core)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["policy"], "chronokey")
        self.assertEqual(data["scenario"], "early_attack")
        self.assertEqual(data["seed"], 7)

    def test_sim_named_options(self):
        code, out, _ = run_cli(
            ["sim", "--policy=static_key", "--scenario=after_expiry",
             "--seed", "3"],
            run_simulation=fake_core)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["policy"], "static_key")

    def test_demo_prints_all_policies(self):
        code, out, _ = run_cli(["demo"], run_simulation=fake_core)
        self.assertEqual(code, 0)
        for policy in bench_mod.POLICIES:
            self.assertIn(policy, out)
        self.assertIn("research toy", out)

    def test_bench_writes_results_only_on_real_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "results.json"
            code, out, _ = run_cli(
                ["bench", "--seeds", "1,2", "--out", str(out_path)],
                run_simulation=fake_core)
            self.assertEqual(code, 0)
            document = json.loads(out_path.read_text())
            self.assertTrue(document["simulation"])
            self.assertEqual(
                sorted(document["scenarios"]),
                sorted(bench_mod.SCENARIOS))
            entry = document["scenarios"]["on_time"]["chronokey"]
            self.assertEqual(entry["seeds"], [1, 2])
            self.assertEqual(len(entry["raw"]), 2)
            self.assertEqual(entry["means"]["runs"], 2)
            self.assertEqual(entry["means"]["early_open_rate"], 0.0)
            self.assertIn("wrote", out)

    def test_bench_subset_selection(self):
        document = bench_mod.run_benchmark(
            fake_core, policies=("chronokey",),
            scenarios=("on_time",), seeds=(5,))
        self.assertEqual(list(document["scenarios"]), ["on_time"])
        self.assertEqual(
            document["scenarios"]["on_time"]["chronokey"]["seeds"], [5])


class FailurePaths(unittest.TestCase):
    def test_core_raising_is_exit_1(self):
        def boom(policy, scenario, seed=1):
            raise RuntimeError("core exploded")
        self.assertEqual(run_cli(["sim"], run_simulation=boom)[0], 1)
        self.assertEqual(run_cli(["demo"], run_simulation=boom)[0], 1)
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "results.json"
            code, _, _ = run_cli(
                ["bench", "--out", str(out_path)], run_simulation=boom)
            self.assertEqual(code, 1)
            self.assertFalse(out_path.exists())

    def test_malformed_core_output_is_exit_1(self):
        bad_cores = [
            lambda p, s, seed=1: "not a dict",
            lambda p, s, seed=1: {"policy": p, "scenario": s, "seed": seed},
            lambda p, s, seed=1: dict(fake_core(p, s, seed),
                                      early_open_rate=1.5),
            lambda p, s, seed=1: dict(fake_core(p, s, seed),
                                      policy="static_key"),
            lambda p, s, seed=1: dict(fake_core(p, s, seed),
                                      hash_ops=float("inf")),
        ]
        for bad in bad_cores:
            self.assertEqual(run_cli(["sim"], run_simulation=bad)[0], 1)

    def test_broken_core_import_is_exit_1_not_2(self):
        def broken_loader():
            raise ImportError("core present but broken")
        self.assertEqual(run_cli(["sim"], loader=broken_loader)[0], 1)


class BinScript(unittest.TestCase):
    def test_bin_chronokey_is_executable_and_honest(self):
        script = ROOT / "bin" / "chronokey"
        self.assertTrue(script.exists())
        # Executable bit must survive the push (git mode 100755).
        self.assertTrue(script.stat().st_mode & 0o111)
        proc = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("exit codes", proc.stdout)

    def test_bin_sim_refuses_without_core_on_this_branch(self):
        if bench_mod.core_present():
            self.skipTest("core landed; refusal path covered by injection")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "chronokey"), "sim"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refusing", proc.stderr)


class SpecDocs(unittest.TestCase):
    def test_docs_exist_with_research_toy_banner(self):
        for name in ("SPEC.md", "THREAT_MODEL.md", "WHY_NOT_YET.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("RESEARCH TOY", text, name)
            self.assertGreater(len(text), 2000, name)

    def test_spec_is_explicitly_not_ietf(self):
        text = (ROOT / "SPEC.md").read_text(encoding="utf-8")
        self.assertIn("not an IETF", text)
        for token in ("chronokey", "server_expiry", "static_key",
                      "run_simulation", "early_attack", "after_expiry"):
            self.assertIn(token, text)

    def test_no_fabricated_results_file_on_this_branch(self):
        # bench/results.json may only appear after a real core run.
        # If the core is absent, it must not exist in the repo.
        if not bench_mod.core_present():
            self.assertFalse((ROOT / "bench" / "results.json").exists())


if __name__ == "__main__":
    unittest.main()
