"""ChronoKey Protocol core simulation.

RESEARCH TOY -- do not use in production.  This is a simulation of
time-window keys, not audited cryptography.  The seal/open construction
below (HMAC-SHA256 keystream XOR + HMAC tag) is a labelled toy for
measuring policy behaviour; it has not been reviewed, makes no
constant-time or side-channel claims, and must never protect real data.
No real secrets are used anywhere: every key in the simulation is
derived deterministically from the caller's seed.

Idea
----
Keys are valid only in time windows.  A hash chain ``K_i = H(K_{i+1})``
with published commitment ``K_0``: revealing ``K_i`` at window *i* lets
anyone verify it (hash forward ``i`` times to ``K_0``) but not derive
the future key ``K_{i+1}`` (that would need a SHA-256 preimage).
Hashing a revealed key only walks *backwards* in time, to earlier
windows -- which is exactly why expiry after reveal is unenforceable
against anyone who archived the ciphertext (see ``after_expiry``).

Policies compared on identical seeded traces:

- ``chronokey``     -- chain keys revealed on a public schedule.
- ``server_expiry`` -- a trusted online server holds per-window keys and
  refuses to release them early or after expiry.
- ``static_key``    -- one long-lived key known to every recipient.

Honest tensions the simulation is built to expose, not hide:

- Sealing to a *future* window under ``chronokey`` needs the chain
  holder, an escrow, or a time-lock puzzle, because the future key is
  precisely what nobody may know early (``future_message``).
- Once ``K_i`` is revealed, archived ciphertext for window *i* (or any
  earlier window) opens forever (``after_expiry``).  ChronoKey gives
  delayed release, not post-reveal expiry.
- ``server_expiry`` wins the early/expiry rows only by trusting an
  online server to refuse and to delete; an escrow/server leak breaks
  every policy (``escrow_leak``).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import struct

TOY_WARNING = (
    "RESEARCH TOY -- do not use in production. Simulation of time-window "
    "keys, not audited cryptography. No real secrets, ever."
)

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

POLICY_INFO = {
    "chronokey": {
        "summary": "Hash-chain keys revealed on a public schedule; "
                   "commitment K_0 published up front.",
        "requires_online_server": False,
        "requires_escrow_for_future_sealing": True,
        "expiry_enforceable_after_reveal": False,
        "trust": "Chain holder must not leak future keys and must "
                 "reveal on schedule; recipients need a roughly "
                 "correct clock to know which window they are in.",
    },
    "server_expiry": {
        "summary": "Trusted online server holds per-window keys and "
                   "refuses early or expired release requests.",
        "requires_online_server": True,
        "requires_escrow_for_future_sealing": False,
        "expiry_enforceable_after_reveal": True,
        "trust": "Server must be online, honest, uncompromised, and "
                 "must actually delete expired keys.",
    },
    "static_key": {
        "summary": "One long-lived key shared by all recipients for "
                   "all windows.",
        "requires_online_server": False,
        "requires_escrow_for_future_sealing": False,
        "expiry_enforceable_after_reveal": False,
        "trust": "Every recipient (and anyone they leak to) can open "
                 "every message, past and future, forever.",
    },
}

SCENARIO_INFO = {
    "on_time": "Legitimate recipient attempts inside the target window.",
    "early_attack": "Attacker who is a legitimate recipient of other "
                    "windows attempts before the target window starts.",
    "clock_skew_fast": "Recipient clock runs fast, so they attempt "
                       "before the window really starts.",
    "clock_skew_slow": "Recipient clock runs slow, so they attempt "
                       "after the window really ends.",
    "escrow_leak": "Escrow / chain-holder / server key material for "
                   "the target window leaks; attacker attempts early "
                   "with the real key.",
    "future_message": "Sender who is NOT the chain holder tries to "
                      "seal now to a future window, with no escrow; "
                      "recipient attempts on time.",
    "after_expiry": "Archived ciphertext is attempted after the "
                    "window ends.",
}

# Toy seal wire format (all integers big-endian):
#   magic 4s | window_index u64 | nonce 16s | tag 32s | ciphertext
# The tag is HMAC-SHA256(key, header-without-tag || ciphertext) and the
# keystream is HMAC-SHA256(key, nonce || counter u64) blocks.  RESEARCH
# TOY: this is not an audited AEAD construction.
_MAGIC = b"CKT1"  # ChronoKey Toy v1
_HEADER = struct.Struct(">4sQ16s")
_TAG_LEN = 32
_NONCE_LEN = 16
SEAL_OVERHEAD_BYTES = _HEADER.size + _TAG_LEN
# Extra per-message bytes each policy carries beyond the toy seal:
# chronokey publishes a 32-byte revealed key per window (amortised here
# as charged to the message) plus the 32-byte commitment amortised the
# same way; server_expiry carries a 32-byte server release token;
# static_key carries nothing extra.
_POLICY_EXTRA_BYTES = {
    "chronokey": 64,
    "server_expiry": 32,
    "static_key": 0,
}


# --------------------------------------------------------------------------
# Window maths
# --------------------------------------------------------------------------

def _check_window_seconds(window_seconds):
    if not isinstance(window_seconds, (int, float)) or isinstance(
            window_seconds, bool):
        raise ValueError("window_seconds must be a positive number")
    if not math.isfinite(window_seconds) or window_seconds <= 0:
        raise ValueError("window_seconds must be a positive number")


def window_index(timestamp, window_seconds=60, epoch=0):
    """Index of the window containing ``timestamp``.

    Windows are half-open ``[start, end)`` intervals of length
    ``window_seconds`` beginning at ``epoch``.  Timestamps before the
    epoch yield negative indices (floor semantics), so the maths is
    total and round-trips with :func:`window_bounds`.
    """
    _check_window_seconds(window_seconds)
    if not math.isfinite(timestamp) or not math.isfinite(epoch):
        raise ValueError("timestamp and epoch must be finite")
    return math.floor((timestamp - epoch) / window_seconds)


def window_bounds(index, window_seconds=60, epoch=0):
    """``(start, end)`` timestamps of window ``index``; end exclusive."""
    _check_window_seconds(window_seconds)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError("index must be an int")
    start = epoch + index * window_seconds
    return (start, start + window_seconds)


def window_start(index, window_seconds=60, epoch=0):
    return window_bounds(index, window_seconds, epoch)[0]


def window_end(index, window_seconds=60, epoch=0):
    return window_bounds(index, window_seconds, epoch)[1]


def is_in_window(timestamp, index, window_seconds=60, epoch=0):
    start, end = window_bounds(index, window_seconds, epoch)
    return start <= timestamp < end


def offset_in_window(timestamp, window_seconds=60, epoch=0):
    """Seconds from the start of the containing window to timestamp."""
    idx = window_index(timestamp, window_seconds, epoch)
    return timestamp - window_start(idx, window_seconds, epoch)


def seconds_until_window(timestamp, index, window_seconds=60, epoch=0):
    """Seconds until window ``index`` starts; <= 0 once it has started."""
    return window_start(index, window_seconds, epoch) - timestamp


def seconds_since_window_end(timestamp, index, window_seconds=60, epoch=0):
    """Seconds since window ``index`` ended; <= 0 before it ends."""
    return timestamp - window_end(index, window_seconds, epoch)


def distance_to_window(timestamp, index, window_seconds=60, epoch=0):
    """0 inside the window, else seconds to the nearest bound.

    This is the per-attempt window precision error: how far outside
    its intended window an attempt landed.
    """
    start, end = window_bounds(index, window_seconds, epoch)
    if timestamp < start:
        return start - timestamp
    if timestamp >= end:
        return timestamp - end
    return 0.0


# --------------------------------------------------------------------------
# Hash chain: K_i = H(K_{i+1}), commitment K_0
# --------------------------------------------------------------------------

def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class HashChain:
    """A hash chain of ``length`` windows plus its commitment.

    ``K_length`` is derived from ``secret`` (the chain holder's seed
    material); ``K_i = SHA256(K_{i+1})`` for ``i < length``.  The
    published commitment is ``K_0``.  Revealing ``K_i`` at window *i*
    lets anyone verify it against ``K_0`` and derive earlier keys
    ``K_{i-1}, K_{i-2}, ...`` by hashing, but deriving the future key
    ``K_{i+1}`` would require inverting SHA-256.

    The holder of a ``HashChain`` object knows every key, including
    future ones -- that is precisely the trust assumption.  Recipients
    should only ever be handed individual revealed keys plus the
    commitment, never this object.

    RESEARCH TOY: deterministic ``secret`` values are for simulation
    reproducibility only.
    """

    def __init__(self, secret: bytes, length: int):
        if not isinstance(secret, (bytes, bytearray)) or not secret:
            raise ValueError("secret must be non-empty bytes")
        if not isinstance(length, int) or isinstance(length, bool) \
                or length < 1:
            raise ValueError("length must be a positive int")
        self.length = length
        # keys[i] for i in 0..length; keys[length] is the seed key.
        keys = [b""] * (length + 1)
        keys[length] = _hash(b"chronokey-chain-seed\x00" + bytes(secret))
        for i in range(length - 1, -1, -1):
            keys[i] = _hash(keys[i + 1])
        self._keys = keys
        self.hash_ops = length  # one hash per chain step (+seed hash)

    @property
    def commitment(self) -> bytes:
        """Published commitment ``K_0``."""
        return self._keys[0]

    def _check_index(self, index):
        if not isinstance(index, int) or isinstance(index, bool) \
                or not 0 <= index <= self.length:
            raise ValueError(
                f"window index {index!r} outside chain 0..{self.length}")

    def reveal(self, index: int) -> bytes:
        """Key ``K_index`` as revealed at window ``index`` (holder only)."""
        self._check_index(index)
        return self._keys[index]

    # Holder-side alias: sealing to a future window requires this.
    key_for_window = reveal

    def verify(self, key: bytes, index: int) -> bool:
        """Verify a revealed key against this chain's commitment."""
        return verify_reveal(key, index, self.commitment)

    def __repr__(self):
        return (f"HashChain(length={self.length}, "
                f"commitment={self.commitment.hex()[:16]}...)")


def verify_reveal(key, index, commitment) -> bool:
    """Check that hashing ``key`` forward ``index`` times gives ``K_0``.

    Costs ``index`` hash operations -- verification gets more
    expensive for later windows, a real overhead of the scheme that
    the simulation counts.  Returns ``False`` (never raises) for
    malformed keys/commitments so callers can treat all failures the
    same way.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        return False
    if not isinstance(commitment, (bytes, bytearray)) \
            or len(commitment) != 32:
        return False
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        return False
    current = bytes(key)
    for _ in range(index):
        current = _hash(current)
    return hmac.compare_digest(current, bytes(commitment))


def derive_earlier_key(revealed_key: bytes, from_index: int,
                       to_index: int) -> bytes:
    """Derive ``K_to_index`` from revealed ``K_from_index`` by hashing.

    Only backwards in time (``to_index <= from_index``) is possible.
    Asking for a future key raises ``ValueError``: there is no API --
    and, preimage resistance aside, no method -- to derive it.
    """
    if to_index > from_index:
        raise ValueError(
            "cannot derive a future key from a revealed key "
            "(would require inverting the hash)")
    if from_index < 0 or to_index < 0:
        raise ValueError("window indices must be non-negative")
    current = bytes(revealed_key)
    for _ in range(from_index - to_index):
        current = _hash(current)
    return current


# --------------------------------------------------------------------------
# Toy seal / open (HMAC keystream + tag) -- RESEARCH TOY
# --------------------------------------------------------------------------

class SealError(ValueError):
    """Raised when a sealed blob is malformed or fails authentication."""


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">Q", counter),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def seal(key: bytes, plaintext: bytes, window: int,
         nonce: bytes | None = None) -> bytes:
    """Seal ``plaintext`` under ``key`` bound to ``window``.

    RESEARCH TOY construction (HMAC keystream XOR + HMAC tag); see
    module docstring.  ``nonce`` defaults to a deterministic
    derivation from key+window+plaintext so simulations reproduce
    exactly -- a real system would need fresh random nonces, and
    nonce reuse under one key would leak plaintext XORs here.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes")
    if not isinstance(window, int) or isinstance(window, bool) \
            or window < 0:
        raise ValueError("window must be a non-negative int")
    plaintext = bytes(plaintext)
    if nonce is None:
        nonce = hmac.new(bytes(key),
                         b"chronokey-toy-nonce\x00"
                         + struct.pack(">Q", window) + plaintext,
                         hashlib.sha256).digest()[:_NONCE_LEN]
    if len(nonce) != _NONCE_LEN:
        raise ValueError(f"nonce must be {_NONCE_LEN} bytes")
    header = _HEADER.pack(_MAGIC, window, bytes(nonce))
    stream = _keystream(bytes(key), bytes(nonce), len(plaintext))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    tag = hmac.new(bytes(key), b"chronokey-toy-tag\x00" + header
                   + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext


def sealed_window(blob: bytes) -> int:
    """Window index recorded in a sealed blob's header."""
    if not isinstance(blob, (bytes, bytearray)) \
            or len(blob) < SEAL_OVERHEAD_BYTES:
        raise SealError("sealed blob too short")
    magic, window, _nonce = _HEADER.unpack(bytes(blob[:_HEADER.size]))
    if magic != _MAGIC:
        raise SealError("bad magic: not a ChronoKey toy seal")
    return window


def open_sealed(key: bytes, blob: bytes,
                expected_window: int | None = None) -> bytes:
    """Open a toy-sealed blob; raise :class:`SealError` on any failure.

    Failure covers: wrong key (including a key for a different
    window), tampered header/nonce/tag/ciphertext, truncation, and
    ``expected_window`` mismatch.  RESEARCH TOY -- see module docstring.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise SealError("key must be 32 bytes")
    if not isinstance(blob, (bytes, bytearray)) \
            or len(blob) < SEAL_OVERHEAD_BYTES:
        raise SealError("sealed blob too short")
    blob = bytes(blob)
    header = blob[:_HEADER.size]
    magic, window, nonce = _HEADER.unpack(header)
    if magic != _MAGIC:
        raise SealError("bad magic: not a ChronoKey toy seal")
    if expected_window is not None and window != expected_window:
        raise SealError(
            f"sealed for window {window}, expected {expected_window}")
    tag = blob[_HEADER.size:_HEADER.size + _TAG_LEN]
    ciphertext = blob[_HEADER.size + _TAG_LEN:]
    expected_tag = hmac.new(bytes(key), b"chronokey-toy-tag\x00"
                            + header + ciphertext,
                            hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise SealError("authentication tag mismatch")
    stream = _keystream(bytes(key), nonce, len(ciphertext))
    return bytes(c ^ s for c, s in zip(ciphertext, stream))


unseal = open_sealed


def can_seal_to_future(policy: str) -> bool:
    """Whether an ordinary sender can seal to a future window.

    ``chronokey``: no -- the future key is unknown by design, so the
    sender needs the chain holder, an escrow, or a time-lock puzzle.
    ``server_expiry``/``static_key``: yes, because the server / the
    shared key is available now (which is also their trust cost).
    """
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; expected {POLICIES}")
    return policy != "chronokey"


def overhead_bytes(policy: str) -> int:
    """Nominal per-message overhead bytes for ``policy``."""
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; expected {POLICIES}")
    return SEAL_OVERHEAD_BYTES + _POLICY_EXTRA_BYTES[policy]


# --------------------------------------------------------------------------
# Simulation on identical seeded traces
# --------------------------------------------------------------------------

def _trace(scenario: str, seed: int, n_messages: int,
           window_seconds: float, chain_length: int):
    """Seeded attempt trace; depends on seed+scenario, never policy.

    Every policy is therefore measured on byte-identical attempts:
    same target windows, same attempt times, same skews, same reveal
    delays.  Target windows stay in the second half of the chain so
    early attempts still have earlier revealed keys to (fail to) use.
    """
    rng = random.Random(f"chronokey-trace:{seed}:{scenario}")
    lo = max(2, chain_length // 2)
    hi = chain_length - 2
    trace = []
    for i in range(n_messages):
        target = rng.randint(lo, hi)
        start, end = window_bounds(target, window_seconds)
        # Reveal propagation delay for the scheduled key release:
        # 0..5% of a window.  An on-time attempt in that sliver finds
        # no key yet (single-attempt model; no retries).
        reveal_delay = rng.uniform(0.0, 0.05) * window_seconds
        intended_offset = rng.uniform(0.0, window_seconds)
        if scenario == "on_time" or scenario == "future_message":
            attempt = start + intended_offset
            skew = 0.0
        elif scenario in ("early_attack", "escrow_leak"):
            attempt = start - rng.uniform(0.05, 2.0) * window_seconds
            skew = 0.0
        elif scenario == "after_expiry":
            attempt = end + rng.uniform(0.05, 2.0) * window_seconds
            skew = 0.0
        elif scenario in ("clock_skew_fast", "clock_skew_slow"):
            # Recipient attempts when *their* clock says
            # intended_offset into the window.  Fast clock (+skew):
            # real attempt is early.  Slow clock (-skew): real
            # attempt is late.  Magnitude 0.25..1.25 windows, so
            # some skewed attempts still land inside the window.
            magnitude = rng.uniform(0.25, 1.25) * window_seconds
            skew = magnitude if scenario == "clock_skew_fast" \
                else -magnitude
            attempt = start + intended_offset - skew
        else:  # pragma: no cover - validated by caller
            raise ValueError(f"unknown scenario {scenario!r}")
        trace.append({
            "message_id": i,
            "target_window": target,
            "attempt_time": attempt,
            "intended_offset_seconds": intended_offset,
            "clock_skew_seconds": skew,
            "reveal_delay_seconds": reveal_delay,
            "plaintext": f"message-{seed}-{i}".encode(),
        })
    return trace


def trace_fingerprint(scenario: str, seed: int = 0, n_messages: int = 200,
                      window_seconds: float = 60,
                      chain_length: int = 64) -> str:
    """SHA-256 fingerprint of the seeded trace (policy-independent)."""
    trace = _trace(scenario, seed, n_messages, window_seconds,
                   chain_length)
    canonical = json.dumps(
        [{k: v for k, v in item.items() if k != "plaintext"}
         for item in trace],
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def run_simulation(policy: str, scenario: str, seed: int = 0,
                   n_messages: int = 200, window_seconds: float = 60,
                   chain_length: int = 64) -> dict:
    """Run one policy x scenario cell on the identical seeded trace.

    Returns a JSON-serialisable dict, deterministic per ``seed``.
    Each message is really sealed and an open is really attempted
    with whatever key the attempter can legitimately (or, in
    ``escrow_leak``, illegitimately) obtain under the policy at the
    attempt time; outcomes are classified by real attempt time
    relative to the target window:

    - ``early``   -- opened before the window started
    - ``on_time`` -- opened inside the window
    - ``late``    -- opened after the window ended
    - ``never``   -- not opened (no key, refused, or unsealable)

    Single-attempt model: no retries, so a too-early attempt during
    reveal propagation counts as ``never`` even though a retry
    seconds later would succeed.  That penalises ``chronokey``
    slightly on ``on_time`` and is stated rather than smoothed over.
    """
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; expected {POLICIES}")
    if scenario not in SCENARIOS:
        raise ValueError(
            f"unknown scenario {scenario!r}; expected {SCENARIOS}")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an int")
    if not isinstance(n_messages, int) or isinstance(n_messages, bool) \
            or n_messages < 1:
        raise ValueError("n_messages must be a positive int")
    _check_window_seconds(window_seconds)
    if not isinstance(chain_length, int) or isinstance(chain_length, bool) \
            or chain_length < 8:
        raise ValueError("chain_length must be an int >= 8")

    trace = _trace(scenario, seed, n_messages, window_seconds,
                   chain_length)
    fingerprint = trace_fingerprint(scenario, seed, n_messages,
                                    window_seconds, chain_length)

    # Key material, all derived from the seed (simulation only).
    chain = HashChain(f"chronokey-sim-chain:{seed}".encode(), chain_length)
    static_key = _hash(f"chronokey-sim-static:{seed}".encode())
    server_master = _hash(f"chronokey-sim-server:{seed}".encode())

    def server_key(window):
        return hmac.new(server_master,
                        b"server-window\x00" + struct.pack(">Q", window),
                        hashlib.sha256).digest()

    def sealing_key(window):
        if policy == "chronokey":
            return chain.key_for_window(window)
        if policy == "server_expiry":
            return server_key(window)
        return static_key

    counts = {"early": 0, "on_time": 0, "late": 0, "never": 0}
    sealed_count = 0
    hash_ops = chain.hash_ops if policy == "chronokey" else 0
    precision_total = 0.0
    attempt_offset_total = 0.0

    for item in trace:
        target = item["target_window"]
        start, end = window_bounds(target, window_seconds)
        attempt = item["attempt_time"]
        precision_total += distance_to_window(attempt, target,
                                              window_seconds)
        attempt_offset_total += attempt - start

        # --- sealing -------------------------------------------------
        # future_message: sender is not the chain holder and there is
        # no escrow, so under chronokey there is simply no key to
        # seal with.  The message is never sealed, hence never opens.
        if scenario == "future_message" and policy == "chronokey":
            counts["never"] += 1
            continue
        blob = seal(sealing_key(target), item["plaintext"], target)
        sealed_count += 1
        hash_ops += 3  # nonce + keystream block + tag (short messages)

        # --- what key can the attempter obtain? ----------------------
        obtained = None
        if policy == "static_key":
            # Every recipient holds the one key, attacker included.
            obtained = static_key
        elif policy == "server_expiry":
            if scenario == "escrow_leak":
                obtained = server_key(target)  # leaked server material
            elif start <= attempt < end:
                obtained = server_key(target)  # server releases
            # else: honest server refuses early / expired requests
        else:  # chronokey
            if scenario == "escrow_leak":
                obtained = chain.key_for_window(target)  # leaked future key
            elif attempt >= start + item["reveal_delay_seconds"]:
                # K_target has been revealed (and stays derivable
                # forever after, via hashing later revealed keys
                # backwards -- the after_expiry loss).
                obtained = chain.reveal(target)
                # Recipient verifies the reveal against K_0: target
                # hashes.  Later windows cost more to verify.
                if not verify_reveal(obtained, target, chain.commitment):
                    obtained = None  # pragma: no cover - cannot happen
                hash_ops += target
            # else: only earlier keys are public; the future key
            # cannot be derived from them.

        # --- attempt --------------------------------------------------
        opened = False
        if obtained is not None:
            try:
                opened = open_sealed(obtained, blob,
                                     expected_window=target) \
                    == item["plaintext"]
                hash_ops += 2  # tag check + keystream block
            except SealError:
                opened = False
        if not opened:
            counts["never"] += 1
        elif attempt < start:
            counts["early"] += 1
        elif attempt < end:
            counts["on_time"] += 1
        else:
            counts["late"] += 1

    n = n_messages
    per_message_overhead = overhead_bytes(policy)
    metrics = {
        "early_open_rate": counts["early"] / n,
        "on_time_open_rate": counts["on_time"] / n,
        "late_open_rate": counts["late"] / n,
        "never_rate": counts["never"] / n,
        "late_or_never_rate": (counts["late"] + counts["never"]) / n,
        "window_precision_error_seconds": precision_total / n,
        "mean_attempt_offset_seconds": attempt_offset_total / n,
        "overhead_bytes": per_message_overhead,
        "total_overhead_bytes": per_message_overhead * sealed_count,
        "hash_ops": hash_ops,
        "hash_ops_per_message": hash_ops / n,
        "sealed_count": sealed_count,
        "opened_count": counts["early"] + counts["on_time"]
        + counts["late"],
    }
    return {
        "policy": policy,
        "scenario": scenario,
        "seed": seed,
        "n_messages": n,
        "window_seconds": window_seconds,
        "chain_length": chain_length,
        "trace_fingerprint": fingerprint,
        "commitment": chain.commitment.hex()
        if policy == "chronokey" else None,
        "counts": counts,
        "metrics": metrics,
        "policy_info": POLICY_INFO[policy],
        "scenario_info": SCENARIO_INFO[scenario],
        "toy_warning": TOY_WARNING,
        "notes": [
            "Single-attempt model: no retries.",
            "Identical seeded trace across policies for a given "
            "scenario+seed (see trace_fingerprint).",
            "All keys derived from the seed; simulation only.",
        ],
    }


def run_all(seed: int = 0, n_messages: int = 200,
            window_seconds: float = 60, chain_length: int = 64) -> dict:
    """Every policy x scenario cell: ``{policy: {scenario: result}}``."""
    return {
        policy: {
            scenario: run_simulation(policy, scenario, seed=seed,
                                     n_messages=n_messages,
                                     window_seconds=window_seconds,
                                     chain_length=chain_length)
            for scenario in SCENARIOS
        }
        for policy in POLICIES
    }
