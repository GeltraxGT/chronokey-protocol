"""Core tests for ChronoKey Protocol slice A.

RESEARCH TOY -- simulation only, not audited cryptography.
"""

import hashlib
import json
import unittest

from chronokey import (
    POLICIES,
    SCENARIOS,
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

KEY = hashlib.sha256(b"test-key").digest()
OTHER_KEY = hashlib.sha256(b"other-key").digest()


class WindowMaths(unittest.TestCase):
    def test_index_boundaries_half_open(self):
        self.assertEqual(window_index(0, 60), 0)
        self.assertEqual(window_index(59.999, 60), 0)
        self.assertEqual(window_index(60, 60), 1)
        self.assertEqual(window_index(119, 60), 1)
        self.assertEqual(window_index(120, 60), 2)

    def test_index_before_epoch_is_negative_floor(self):
        self.assertEqual(window_index(-1, 60), -1)
        self.assertEqual(window_index(-60, 60), -1)
        self.assertEqual(window_index(-61, 60), -2)

    def test_bounds_round_trip(self):
        for index in (-3, 0, 1, 17, 1000):
            start, end = window_bounds(index, 60)
            self.assertEqual(end - start, 60)
            self.assertEqual(window_index(start, 60), index)
            self.assertEqual(window_index(end - 0.001, 60), index)
            self.assertEqual(window_start(index, 60), start)
            self.assertEqual(window_end(index, 60), end)

    def test_epoch_shift(self):
        self.assertEqual(window_index(1000, 60, epoch=1000), 0)
        self.assertEqual(window_bounds(2, 60, epoch=1000), (1120, 1180))
        self.assertTrue(is_in_window(1120, 2, 60, epoch=1000))
        self.assertFalse(is_in_window(1180, 2, 60, epoch=1000))

    def test_is_in_window_edges(self):
        self.assertTrue(is_in_window(60, 1, 60))
        self.assertTrue(is_in_window(119.999, 1, 60))
        self.assertFalse(is_in_window(59.999, 1, 60))
        self.assertFalse(is_in_window(120, 1, 60))

    def test_offset_and_distances(self):
        self.assertEqual(offset_in_window(75, 60), 15)
        self.assertEqual(seconds_until_window(30, 1, 60), 30)
        self.assertLessEqual(seconds_until_window(90, 1, 60), 0)
        self.assertEqual(seconds_since_window_end(150, 1, 60), 30)
        self.assertLessEqual(seconds_since_window_end(90, 1, 60), 0)
        self.assertEqual(distance_to_window(90, 1, 60), 0)
        self.assertEqual(distance_to_window(30, 1, 60), 30)
        self.assertEqual(distance_to_window(150, 1, 60), 30)

    def test_invalid_window_seconds(self):
        for bad in (0, -60, float("inf"), float("nan"), "60", True):
            with self.assertRaises(ValueError):
                window_index(0, bad)


class HashChainTests(unittest.TestCase):
    def setUp(self):
        self.chain = HashChain(b"unit-test-secret", length=16)

    def test_commitment_is_k0_and_chain_relation_holds(self):
        self.assertEqual(self.chain.commitment, self.chain.reveal(0))
        for i in range(16):
            self.assertEqual(
                hashlib.sha256(self.chain.reveal(i + 1)).digest(),
                self.chain.reveal(i),
                f"K_{i} must equal H(K_{i + 1})")

    def test_every_reveal_verifies_against_commitment(self):
        for i in range(17):
            self.assertTrue(self.chain.verify(self.chain.reveal(i), i))
            self.assertTrue(verify_reveal(
                self.chain.reveal(i), i, self.chain.commitment))

    def test_wrong_index_fails_verification(self):
        for i in range(1, 16):
            self.assertFalse(verify_reveal(
                self.chain.reveal(i), i - 1, self.chain.commitment))
            self.assertFalse(verify_reveal(
                self.chain.reveal(i), i + 1, self.chain.commitment))

    def test_tampered_key_and_commitment_fail(self):
        key = bytearray(self.chain.reveal(5))
        key[0] ^= 1
        self.assertFalse(verify_reveal(
            bytes(key), 5, self.chain.commitment))
        commitment = bytearray(self.chain.commitment)
        commitment[-1] ^= 1
        self.assertFalse(verify_reveal(
            self.chain.reveal(5), 5, bytes(commitment)))

    def test_malformed_inputs_fail_closed(self):
        self.assertFalse(verify_reveal(b"short", 1, self.chain.commitment))
        self.assertFalse(verify_reveal(self.chain.reveal(1), 1, b"short"))
        self.assertFalse(verify_reveal(self.chain.reveal(1), -1,
                                       self.chain.commitment))
        self.assertFalse(verify_reveal(None, 1, self.chain.commitment))

    def test_deterministic_per_secret_distinct_across_secrets(self):
        again = HashChain(b"unit-test-secret", length=16)
        other = HashChain(b"different-secret", length=16)
        self.assertEqual(again.commitment, self.chain.commitment)
        self.assertNotEqual(other.commitment, self.chain.commitment)
        self.assertFalse(verify_reveal(
            other.reveal(5), 5, self.chain.commitment))

    def test_reveal_out_of_range(self):
        with self.assertRaises(ValueError):
            self.chain.reveal(-1)
        with self.assertRaises(ValueError):
            self.chain.reveal(17)

    def test_invalid_construction(self):
        with self.assertRaises(ValueError):
            HashChain(b"", length=4)
        with self.assertRaises(ValueError):
            HashChain(b"x", length=0)

    def test_hashing_revealed_key_walks_backwards_only(self):
        revealed = self.chain.reveal(10)
        self.assertEqual(derive_earlier_key(revealed, 10, 10), revealed)
        self.assertEqual(derive_earlier_key(revealed, 10, 7),
                         self.chain.reveal(7))
        self.assertEqual(derive_earlier_key(revealed, 10, 0),
                         self.chain.commitment)
        with self.assertRaises(ValueError):
            derive_earlier_key(revealed, 10, 11)

    def test_future_key_is_underivable_from_revealed_key(self):
        # Everything an attacker can compute from K_i by hashing is
        # an earlier key; none of it opens a message sealed to the
        # future window i+1, and none of it equals K_{i+1}.
        i = 8
        blob = seal(self.chain.reveal(i + 1), b"future secret", i + 1)
        candidate = self.chain.reveal(i)
        for _ in range(i + 1):
            self.assertNotEqual(candidate, self.chain.reveal(i + 1))
            with self.assertRaises(SealError):
                open_sealed(candidate, blob, expected_window=i + 1)
            candidate = hashlib.sha256(candidate).digest()


class ToySealTests(unittest.TestCase):
    def test_round_trip(self):
        for plaintext in (b"", b"a", b"hello chronokey", bytes(range(256)),
                          b"x" * 5000):
            blob = seal(KEY, plaintext, window=3)
            self.assertEqual(len(blob),
                             SEAL_OVERHEAD_BYTES + len(plaintext))
            self.assertEqual(sealed_window(blob), 3)
            self.assertEqual(open_sealed(KEY, blob, expected_window=3),
                             plaintext)
            self.assertEqual(unseal(KEY, blob), plaintext)

    def test_explicit_nonce_and_determinism(self):
        nonce = bytes(range(16))
        a = seal(KEY, b"data", window=1, nonce=nonce)
        b = seal(KEY, b"data", window=1, nonce=nonce)
        self.assertEqual(a, b)
        self.assertEqual(open_sealed(KEY, a), b"data")
        # Default nonce derivation is deterministic for simulation.
        self.assertEqual(seal(KEY, b"data", 1), seal(KEY, b"data", 1))
        self.assertNotEqual(seal(KEY, b"data", 1), seal(KEY, b"data", 2))

    def test_wrong_key_fails(self):
        blob = seal(KEY, b"data", window=1)
        with self.assertRaises(SealError):
            open_sealed(OTHER_KEY, blob)

    def test_wrong_window_key_and_expected_window_fail(self):
        chain = HashChain(b"window-secret", length=8)
        blob = seal(chain.reveal(4), b"window four", window=4)
        # Earlier and later window keys both fail.
        for wrong in (3, 5):
            with self.assertRaises(SealError):
                open_sealed(chain.reveal(wrong), blob)
        # Right key, wrong expected window: replay across windows.
        with self.assertRaises(SealError):
            open_sealed(chain.reveal(4), blob, expected_window=5)
        self.assertEqual(
            open_sealed(chain.reveal(4), blob, expected_window=4),
            b"window four")

    def test_tampering_anywhere_fails(self):
        blob = seal(KEY, b"tamper-evident", window=2)
        for position in range(len(blob)):
            mutated = bytearray(blob)
            mutated[position] ^= 1
            with self.assertRaises(SealError, msg=f"byte {position}"):
                open_sealed(KEY, bytes(mutated))

    def test_truncation_and_garbage_fail(self):
        blob = seal(KEY, b"data", window=1)
        for bad in (blob[:-1], blob[:10], b"", b"not a seal at all......"):
            with self.assertRaises(SealError):
                open_sealed(KEY, bad)
        with self.assertRaises(SealError):
            sealed_window(b"short")

    def test_invalid_seal_inputs(self):
        with self.assertRaises(ValueError):
            seal(b"short", b"data", window=1)
        with self.assertRaises(ValueError):
            seal(KEY, b"data", window=-1)
        with self.assertRaises(ValueError):
            seal(KEY, b"data", window=1, nonce=b"short")

    def test_toy_labelling_present(self):
        self.assertIn("RESEARCH TOY", TOY_WARNING)
        self.assertIn("do not use in production", TOY_WARNING)


class SimulationTests(unittest.TestCase):
    def test_result_shape_and_json_serialisable(self):
        result = run_simulation("chronokey", "on_time", seed=1)
        json.dumps(result)  # must not raise
        self.assertEqual(result["policy"], "chronokey")
        self.assertEqual(result["scenario"], "on_time")
        self.assertEqual(result["seed"], 1)
        self.assertIn("RESEARCH TOY", result["toy_warning"])
        for field in ("early_open_rate", "on_time_open_rate",
                      "late_open_rate", "never_rate",
                      "late_or_never_rate",
                      "window_precision_error_seconds",
                      "overhead_bytes", "hash_ops",
                      "hash_ops_per_message"):
            self.assertIn(field, result["metrics"])

    def test_deterministic_per_seed(self):
        a = run_simulation("chronokey", "clock_skew_fast", seed=42)
        b = run_simulation("chronokey", "clock_skew_fast", seed=42)
        self.assertEqual(a, b)
        c = run_simulation("chronokey", "clock_skew_fast", seed=43)
        self.assertNotEqual(a["trace_fingerprint"],
                            c["trace_fingerprint"])

    def test_identical_trace_across_policies(self):
        for scenario in SCENARIOS:
            fingerprints = {
                run_simulation(policy, scenario, seed=9)[
                    "trace_fingerprint"]
                for policy in POLICIES
            }
            self.assertEqual(len(fingerprints), 1, scenario)
            self.assertEqual(fingerprints.pop(),
                             trace_fingerprint(scenario, seed=9))

    def test_rates_sum_to_one_and_counts_match(self):
        for policy in POLICIES:
            for scenario in SCENARIOS:
                r = run_simulation(policy, scenario, seed=3,
                                   n_messages=120)
                m, counts = r["metrics"], r["counts"]
                self.assertEqual(sum(counts.values()), 120)
                self.assertAlmostEqual(
                    m["early_open_rate"] + m["on_time_open_rate"]
                    + m["late_open_rate"] + m["never_rate"], 1.0)
                self.assertAlmostEqual(
                    m["late_or_never_rate"],
                    m["late_open_rate"] + m["never_rate"])
                self.assertEqual(m["opened_count"],
                                 counts["early"] + counts["on_time"]
                                 + counts["late"])

    def test_on_time_all_policies_mostly_open(self):
        for policy in POLICIES:
            m = run_simulation(policy, "on_time", seed=5)["metrics"]
            self.assertEqual(m["early_open_rate"], 0.0)
            self.assertEqual(m["late_open_rate"], 0.0)
            self.assertGreater(m["on_time_open_rate"], 0.9)
            self.assertEqual(m["window_precision_error_seconds"], 0.0)
        # Reveal propagation costs chronokey a little, honestly.
        chrono = run_simulation("chronokey", "on_time", seed=5)["metrics"]
        static = run_simulation("static_key", "on_time", seed=5)["metrics"]
        self.assertLessEqual(chrono["on_time_open_rate"],
                             static["on_time_open_rate"])

    def test_early_attack(self):
        chrono = run_simulation("chronokey", "early_attack", seed=5)
        server = run_simulation("server_expiry", "early_attack", seed=5)
        static = run_simulation("static_key", "early_attack", seed=5)
        self.assertEqual(chrono["metrics"]["early_open_rate"], 0.0)
        self.assertEqual(chrono["metrics"]["never_rate"], 1.0)
        self.assertEqual(server["metrics"]["early_open_rate"], 0.0)
        # Static key: any recipient opens early, every time.
        self.assertEqual(static["metrics"]["early_open_rate"], 1.0)
        for r in (chrono, server, static):
            self.assertGreater(
                r["metrics"]["window_precision_error_seconds"], 0)

    def test_escrow_leak_breaks_every_policy(self):
        for policy in POLICIES:
            m = run_simulation(policy, "escrow_leak", seed=5)["metrics"]
            self.assertEqual(m["early_open_rate"], 1.0, policy)

    def test_after_expiry_revealed_key_opens_forever(self):
        chrono = run_simulation("chronokey", "after_expiry",
                                seed=5)["metrics"]
        static = run_simulation("static_key", "after_expiry",
                                seed=5)["metrics"]
        server = run_simulation("server_expiry", "after_expiry",
                                seed=5)["metrics"]
        # The honest chronokey loss: post-reveal expiry is unenforceable.
        self.assertEqual(chrono["late_open_rate"], 1.0)
        self.assertEqual(static["late_open_rate"], 1.0)
        # Server wins this row only by trusted refusal/deletion.
        self.assertEqual(server["late_open_rate"], 0.0)
        self.assertEqual(server["never_rate"], 1.0)

    def test_future_message_needs_holder_or_escrow(self):
        self.assertFalse(can_seal_to_future("chronokey"))
        self.assertTrue(can_seal_to_future("server_expiry"))
        self.assertTrue(can_seal_to_future("static_key"))
        chrono = run_simulation("chronokey", "future_message", seed=5)
        self.assertEqual(chrono["metrics"]["sealed_count"], 0)
        self.assertEqual(chrono["metrics"]["never_rate"], 1.0)
        self.assertEqual(chrono["metrics"]["on_time_open_rate"], 0.0)
        for policy in ("server_expiry", "static_key"):
            m = run_simulation(policy, "future_message",
                               seed=5)["metrics"]
            self.assertEqual(m["on_time_open_rate"], 1.0)

    def test_clock_skew_fast(self):
        chrono = run_simulation("chronokey", "clock_skew_fast",
                                seed=5)["metrics"]
        static = run_simulation("static_key", "clock_skew_fast",
                                seed=5)["metrics"]
        server = run_simulation("server_expiry", "clock_skew_fast",
                                seed=5)["metrics"]
        self.assertEqual(chrono["early_open_rate"], 0.0)
        self.assertEqual(server["early_open_rate"], 0.0)
        self.assertGreater(static["early_open_rate"], 0.4)
        # Some skewed attempts still land inside the window.
        self.assertGreater(chrono["on_time_open_rate"], 0.0)
        self.assertGreater(chrono["never_rate"], 0.4)
        self.assertGreater(chrono["window_precision_error_seconds"], 0)
        self.assertLess(chrono["mean_attempt_offset_seconds"], 30)

    def test_clock_skew_slow(self):
        chrono = run_simulation("chronokey", "clock_skew_slow",
                                seed=5)["metrics"]
        server = run_simulation("server_expiry", "clock_skew_slow",
                                seed=5)["metrics"]
        # Late attempts open under chronokey (key already public)...
        self.assertGreater(chrono["late_open_rate"], 0.4)
        self.assertEqual(chrono["never_rate"], 0.0)
        # ...and are refused as expired by the server.
        self.assertEqual(server["late_open_rate"], 0.0)
        self.assertGreater(server["never_rate"], 0.4)
        self.assertGreater(chrono["window_precision_error_seconds"], 0)

    def test_overhead_and_hash_ops_ordering(self):
        self.assertLess(overhead_bytes("static_key"),
                        overhead_bytes("server_expiry"))
        self.assertLess(overhead_bytes("server_expiry"),
                        overhead_bytes("chronokey"))
        self.assertEqual(overhead_bytes("static_key"),
                         SEAL_OVERHEAD_BYTES)
        chrono = run_simulation("chronokey", "on_time", seed=5)["metrics"]
        static = run_simulation("static_key", "on_time", seed=5)["metrics"]
        self.assertGreater(chrono["hash_ops"], static["hash_ops"])
        self.assertGreater(chrono["hash_ops_per_message"], 10)
        self.assertEqual(chrono["overhead_bytes"],
                         overhead_bytes("chronokey"))

    def test_precision_error_identical_across_policies(self):
        # Same trace => same attempt placement error; policies differ
        # in outcomes, not in the trace they were measured on.
        for scenario in SCENARIOS:
            errors = {
                run_simulation(policy, scenario, seed=11)["metrics"][
                    "window_precision_error_seconds"]
                for policy in POLICIES
            }
            self.assertEqual(len(errors), 1, scenario)

    def test_run_all_covers_every_cell(self):
        results = run_all(seed=2, n_messages=50)
        self.assertEqual(set(results), set(POLICIES))
        for policy in POLICIES:
            self.assertEqual(set(results[policy]), set(SCENARIOS))
        json.dumps(results)

    def test_custom_parameters(self):
        r = run_simulation("chronokey", "on_time", seed=0,
                           n_messages=10, window_seconds=10,
                           chain_length=16)
        self.assertEqual(r["n_messages"], 10)
        self.assertEqual(r["window_seconds"], 10)
        self.assertIsNotNone(r["commitment"])
        r2 = run_simulation("static_key", "on_time", seed=0)
        self.assertIsNone(r2["commitment"])

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            run_simulation("nope", "on_time")
        with self.assertRaises(ValueError):
            run_simulation("chronokey", "nope")
        with self.assertRaises(ValueError):
            run_simulation("chronokey", "on_time", seed="x")
        with self.assertRaises(ValueError):
            run_simulation("chronokey", "on_time", n_messages=0)
        with self.assertRaises(ValueError):
            run_simulation("chronokey", "on_time", window_seconds=0)
        with self.assertRaises(ValueError):
            run_simulation("chronokey", "on_time", chain_length=4)
        with self.assertRaises(ValueError):
            can_seal_to_future("nope")
        with self.assertRaises(ValueError):
            overhead_bytes("nope")


if __name__ == "__main__":
    unittest.main()
