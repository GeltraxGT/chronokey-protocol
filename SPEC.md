# ChronoKey Protocol — Specification

> **RESEARCH TOY — do not use in production.** This document specifies a
> simulation of time-window keys. It is not audited cryptography, it has
> no interoperable wire format worth the name, and no real secret should
> ever be sealed with it. See `THREAT_MODEL.md` for what it does not
> protect against and `WHY_NOT_YET.md` for why nothing like this is
> deployed.

```
ChronoKey Protocol (research toy)          GeltraxGT, 2026
Category: Experimental, in the loosest possible sense
Status:   A simulation specification for one repository.
          This is not an IETF document, not an RFC, not a standard,
          not a draft of one, and not on any path to becoming one.
          The RFC-style layout is borrowed for readability only.
```

## Abstract

ChronoKey explores one idea: a key that is only usable inside a time
window, where the window is enforced by a hash chain and a public
release schedule rather than by asking a server "is it time yet?".

A chain holder picks a secret end-of-chain value and hashes backwards
to a published commitment. Revealing each window's key in order lets
anyone verify the reveal against the commitment, while preimage
resistance is what (in the model) keeps future windows closed early.

The honest tension, stated up front because it shapes everything
below: encrypting *to* a future window requires knowing that window's
key early, and the future key is exactly what nobody may know early.
So somebody — the sender, the chain holder, an escrow, a threshold
beacon, or a time-lock puzzle — always holds early-decryption power.
ChronoKey moves trust around; it does not abolish it. It also delays
opening but does not expire copies: a revealed key stays known.

This repository simulates the idea and benchmarks it against two
baselines (`server_expiry`, `static_key`) on identical seeded traces.
The numbers measure the simulation's rules, not real-world security.

## 1. Introduction

### 1.1 Problem

Two everyday wishes pull in opposite directions:

- **Delayed release.** "Nobody can read this until Tuesday" — embargoed
  disclosures, sealed bids, exam papers, dead-man's switches.
- **Expiry.** "Nobody can read this after Friday" — ephemeral messages,
  short-lived credentials, licences that lapse.

Today both are usually implemented by trusting a server: it holds the
key (or the plaintext), checks its own clock, and politely refuses
early or late requests. That works until the server is compromised,
coerced, buggy, offline, or simply curious — at which point the time
rule was only ever a policy check in someone else's code.

### 1.2 Approach

Replace the policy check, where possible, with a schedule of key
reveals that anyone can verify and nobody can accelerate:

- Time is divided into numbered **windows**.
- Each window has a key `K_i` from a hash chain (Section 4).
- The chain's commitment `K_0` is published before window 1 opens.
- At the start of window *i*, the holder reveals `K_i`. Anyone can
  hash it forward to check it against `K_0` (or against `K_{i-1}`).
- Content sealed to window *i* becomes openable exactly when `K_i` is
  revealed — not before, unless someone who already knew `K_i` leaks
  or uses it early (Section 5.3, `THREAT_MODEL.md`).

### 1.3 What this is not

- Not encryption you should use. The seal/open construction in
  Section 5.1 is a labelled toy (HMAC keystream plus tag).
- Not expiry. Once `K_i` is public it is public forever, and earlier
  keys are derivable from it (Section 4.4). "After expiry" opening is
  an expected, measured loss, not a bug to be patched later.
- Not trusted time. The schedule is only as honest as the holder's
  release timing and each verifier's clock (Section 3.3).
- Not a standard. No IETF, no working group, no code points, no IANA
  registry (Section 11). Interoperability between independent
  implementations is explicitly out of scope.

### 1.4 Requirements language

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** in this
document are used in the RFC 2119 sense, but only as rules for this
repository's simulation and its workers. They bind no one else.

## 2. Terminology

- **Window**: a half-open time interval `[start, end)` with an index.
- **Chain**: values `K_N, K_{N-1}, ..., K_0` with `K_i = H(K_{i+1})`.
- **Commitment**: `K_0`, published before the first reveal.
- **Chain holder**: whoever generated the chain and therefore knows
  every `K_i` from the start. The most trusted role in the system.
- **Sealer**: whoever seals content to a window. To seal to a future
  window the sealer must know that window's key early (Section 5.3),
  which makes the sealer trusted for that window too.
- **Opener**: whoever holds sealed content and opens it once the
  window key is revealed. Needs no trust and no account.
- **Escrow**: any third party holding future keys (or shares of them)
  for later release. Trusted exactly as much as the holder.
- **Policy**: one of the three compared strategies (Section 7):
  `chronokey`, `server_expiry`, `static_key`.
- **Scenario**: one simulated trace shape (Section 8).

## 3. Time and windows

### 3.1 Window maths

A deployment (here: a simulation run) fixes:

- `T0` — epoch start, the instant window 1 begins;
- `Δ` — window width (all windows equal width in this toy);
- `N` — number of windows, hence chain length.

Window *i* (1 ≤ i ≤ N) is the half-open interval

```
window(i) = [ T0 + (i-1)·Δ ,  T0 + i·Δ )
index(t)  = floor((t - T0) / Δ) + 1        for T0 ≤ t < T0 + N·Δ
```

Times before `T0` belong to no window (nothing may open); times at or
after `T0 + N·Δ` are past the end of the chain (no new reveals; every
key is already public). Half-open intervals matter: an instant belongs
to exactly one window, so "opened at the boundary" is never ambiguous
in the model — real clocks will supply enough ambiguity of their own.

### 3.2 Precision

Window precision is bounded below by `Δ`: a reveal cannot express
"Tuesday 09:00" more precisely than the window containing it. It is
bounded in practice by reveal jitter (the holder publishes late),
propagation delay (the opener sees the reveal late), and clock skew
(Section 3.3). The simulation reports this as
`window_precision_error` rather than pretending reveals are punctual.

Smaller `Δ` buys precision at linear cost: chain length, reveal
traffic, and verification hashes all grow as `N = horizon / Δ`.
There is no free parameter regime; the benchmark's `overhead_bytes`
and `hash_ops` exist to make the trade visible.

### 3.3 Clocks

Every participant has a clock, and clocks disagree. The model treats
three readings separately:

- the holder's clock decides when `K_i` is actually revealed;
- the opener's clock decides whether they *believe* window *i* has
  started (it cannot stop them opening once `K_i` is public);
- true time, which the simulation knows and no participant does.

A fast opener clock causes futile early attempts, not early opening:
without `K_i` there is nothing to open with. A fast *holder* clock is
far worse — it reveals early, and the reveal is valid. Clock
manipulation is therefore a holder-side and infrastructure-side
threat, analysed in `THREAT_MODEL.md`. ChronoKey provides no trusted
time source; it assumes one and measures skew scenarios against it.

## 4. The hash chain

### 4.1 Generation

The holder draws a secret `K_N` uniformly at random (in the simulation,
deterministically from the seed) and computes backwards:

```
K_{N-1} = H(K_N)
K_{N-2} = H(K_{N-1})
   ...
K_0     = H(K_1)
```

`H` is a preimage-resistant hash with domain separation from every
other use in the system, e.g. `H(x) = SHA-256("chronokey-chain-v1" ‖ x)`
in a real sketch. The simulation's exact hash choice belongs to the
core (Slice A); this specification requires only preimage resistance,
domain separation, and that the choice be labelled a toy.

### 4.2 Commitment

Before window 1, the holder publishes `(K_0, T0, Δ, N)` through a
channel openers trust for authenticity (the simulation assumes this
channel exists; building one is the usual PKI problem, unsolved here).
Substituting a different `K_0` substitutes the whole schedule, so
commitment authenticity is load-bearing — see `THREAT_MODEL.md`.

### 4.3 Reveal and verify

At the start of window *i* the holder reveals `K_i`. A verifier who
last saw an authentic `K_j` (j < i, initially `K_0`) checks:

```
H^(i-j) (K_i)  ==  K_j
```

i.e. hash the revealed value forward `i-j` times. Verification is
public, offline, and needs no secret. A missed reveal is recoverable:
the next reveal hashes forward past the gap, and the skipped key is
derivable from it (`K_{i} = H(K_{i+1})`), so a late holder delays
opening but cannot permanently lock a window whose successor is
revealed.

### 4.4 Direction of secrecy — read this twice

The chain protects the **future** and exposes the **past**:

- From `K_i`, deriving `K_{i+1}` requires inverting `H`. Future
  windows stay closed. This is the entire security claim.
- From `K_i`, deriving every earlier key is trivial:
  `K_{i-1} = H(K_i)`, `K_{i-2} = H(K_{i-1})`, and so on. Past windows
  are open to anyone, forever, once any later key is revealed.

Consequences that the simulation MUST model honestly:

1. ChronoKey is a **delay** mechanism, not an expiry mechanism.
2. Content sealed to window *i* can be opened at any time ≥ reveal
   of `K_i`, by anyone who kept a copy. `after_expiry` openings under
   `chronokey` are expected to succeed; if a run shows otherwise, the
   run is wrong.
3. Genuine expiry needs a different primitive (forward-secure
   encryption with key erasure, trusted deletion, or a server that
   really does refuse) — which is why `server_expiry` is a baseline
   and not a straw man.

## 5. Sealing to a window

### 5.1 Toy seal/open

Sealing content `M` to window *i* under key `K_i` uses the toy
construction from `CONTRACT.md`: an HMAC-derived keystream XORed with
the plaintext, plus an HMAC tag over the ciphertext bound to the
window index, policy, and context string. Opening reverses it after
verifying the tag. Nonces MUST be unique per (key, message); the tag
MUST cover the window index so a ciphertext cannot be replayed into a
different window (Section 9.3). This is labelled a toy because it is
not a reviewed AEAD, has no misuse resistance, and exists only so the
simulation has something to open early, on time, or late.

### 5.2 Who can open, when

| Moment | Holder | Sealer of window *i* | Anyone else |
|---|---|---|---|
| Before reveal of `K_i` | yes | yes | no (model) |
| After reveal of `K_i` | yes | yes | yes |
| After any later reveal | yes | yes | yes |

### 5.3 The future-message problem

To seal to a future window, the sealer needs `K_i` **now**. Every way
of arranging that creates an early-decryption capability:

- **Sealer is the holder.** Simple; the sealer can open everything
  early. Fine for self-embargo, meaningless against the sealer.
- **Holder gives `K_i` to the sealer.** The sealer can open (and leak)
  that window early. Trust is per-window but absolute within it.
- **Escrow / threshold release.** Future keys sit with one escrow or
  are shared among several parties who release on schedule. Early
  opening now requires escrow misbehaviour or collusion — better, but
  it is trust with extra steps, and `escrow_leak` measures its failure.
- **Time-lock puzzle / beacon encryption.** Seal to a puzzle that
  takes until Tuesday to solve, or to a threshold beacon's future
  output (e.g. drand-style `tlock`). This is the research direction
  that actually removes the trusted holder; it is also slower,
  heavier, and not what this toy implements. See `WHY_NOT_YET.md`.

The `future_message` scenario exists to force this accounting: a
design that claims "nobody can open early" while quietly handing the
sealer the future key MUST be scored as trusting the sealer.

## 6. Roles and trust summary

- **Holder**: trusted for early secrecy of *all* windows and for
  revealing on time. Compromise of `K_N` (or any unrevealed suffix)
  compromises every future window at once.
- **Sealer**: trusted for early secrecy of the windows they sealed to.
- **Escrow** (if any): trusted like the holder, for the keys it holds.
- **Opener / verifier**: untrusted; verification is public.
- **Clock infrastructure**: trusted to the extent reveal timing and
  window beliefs must track true time.
- **Commitment channel**: trusted for authenticity of `K_0`.

No role is trusted for expiry, because expiry is not provided.

## 7. Policies under comparison

All three policies face identical seeded traces (same messages,
windows, attack timings, skews); only the mechanism differs.

### 7.1 `chronokey`

Hash-chain reveals as specified above. Expected profile: early opening
prevented (absent holder/sealer/escrow misbehaviour), on-time opening
good, late opening unprevented, overhead = reveals + commitment,
hash ops = chain generation + verification.

### 7.2 `server_expiry`

A server holds keys and releases/refuses by its clock, including
refusing after expiry. Expected profile: the only policy that can
actually expire access, and the only one whose every guarantee
evaporates if the server is compromised, coerced, or offline. Early
opening is a policy check, not a mathematical barrier.

### 7.3 `static_key`

One long-lived key for everything, distributed to authorised openers.
Expected profile: no time semantics at all — whoever has the key opens
early, on time, and late. Included as the floor: any policy that
cannot beat `static_key` on early opening is not a time mechanism.

## 8. Scenarios

| Scenario | Trace shape | What it probes |
|---|---|---|
| `on_time` | Honest holder, honest clocks, openers arrive in-window | Baseline on-time rate and precision |
| `early_attack` | Attacker tries to open before the window | The core claim: early-open rate |
| `clock_skew_fast` | Participant clocks run fast | Futile attempts vs early reveals |
| `clock_skew_slow` | Participant clocks run slow | Late opening, missed windows |
| `escrow_leak` | Escrow/holder key material leaks early | Blast radius of trusted roles |
| `future_message` | Sealing to a future window (Section 5.3) | Who holds early-decryption power |
| `after_expiry` | Opening attempted after the window closes | The honest loss: no expiry |

## 9. Security considerations

Summary only; `THREAT_MODEL.md` is normative for this repository.

### 9.1 Early decryption

Prevented, in the model, by preimage resistance — for everyone except
the holder, the sealer, and any escrow. Any of those parties, or
anyone they leak to, opens early. There is no detection: early opening
with a leaked key is indistinguishable from on-time opening.

### 9.2 Clock manipulation

Moving an opener's clock gains nothing without the key. Moving the
holder's clock (or the infrastructure it syncs from) moves the reveal,
and a valid early reveal is valid. Trusted time is assumed, not
provided.

### 9.3 Replay across windows

A ciphertext, tag, or reveal replayed into another window MUST fail:
tags bind the window index and context, and a reveal `K_i` verifies
only for its own index (hashing it forward lands on `K_{i-1}`, not on
a later commitment point). Replay *within* the same window after
reveal is not an attack; it is the design. Copies persist.

### 9.4 Withholding

A holder who never reveals locks every unrevealed window (until a
later reveal exposes earlier keys by hashing forward). Availability
is trusted, not guaranteed. Threshold holders mitigate and complicate.

## 10. Simulation API and CLI

### 10.1 Core API (Slice A, per `CONTRACT.md`)

```python
run_simulation(policy, scenario, seed=...) -> dict
```

- `policy` ∈ {`chronokey`, `server_expiry`, `static_key`}
- `scenario` ∈ the seven names in Section 8
- Deterministic per seed; identical seeded traces across policies.
- Returns a JSON-serialisable dict of metrics (Section 10.2).

### 10.2 Metrics

| Metric | Meaning | Better |
|---|---|---|
| `early_open_rate` | Fraction opened before their window | lower |
| `on_time_open_rate` | Fraction opened inside their window | higher |
| `late_never_rate` | Fraction opened late or never | lower |
| `window_precision_error` | Reveal/open timing error vs window edge | lower |
| `overhead_bytes` | Commitment + reveal/key-distribution bytes | lower |
| `hash_ops` | Hash evaluations attributable to the mechanism | lower |

Rates are fractions in [0, 1]. These measure the simulation's rules
under its stated trust assumptions — not the security of any real
deployment, of which there must be none.

### 10.3 CLI (Slice B)

```
bin/chronokey demo [--scenario NAME] [--seed N]
bin/chronokey bench [--seeds 1,2,3] [--policy NAME]... [--scenario NAME]...
bin/chronokey sim [POLICY] [SCENARIO] [SEED]
```

Exit codes: **0** success, **2** usage error or missing simulation
core, **1** failure (core raised or returned malformed results).
`bench` writes `bench/results.json` only after a complete real run;
without the core it refuses (exit 2) and writes nothing. Fabricated
or placeholder results MUST NOT be committed.

## 11. IANA considerations

None. This is not an IETF document and requests no registry, code
point, or allocation of any kind.

## 12. References

Informative only; nothing here is implemented faithfully.

- Lamport, L., "Password Authentication with Insecure Communication",
  *Communications of the ACM*, 1981. Hash chains for one-time values.
- Perrig, A., et al., "The TESLA Broadcast Authentication Protocol",
  RFC 4082, 2005. Delayed key disclosure from a hash chain — the
  respectable ancestor of this toy's reveal schedule. (That RFC is a
  real IETF document; this file is not.)
- Rivest, R., Shamir, A., Wagner, D., "Time-lock Puzzles and Timed-release
  Crypto", 1996. Delay by sequential computation instead of trust.
- Boneh, D., Franklin, M., "Identity-Based Encryption from the Weil
  Pairing", 2001. Encrypting to a future time-as-identity, with a
  private-key generator as escrow.
- drand / League of Entropy: threshold randomness beacon; `tlock`
  timelock encryption built on it. The deployed-research direction
  for holder-free delayed release.
- `CONTRACT.md` in this repository: the binding slice contract.
- `THREAT_MODEL.md`, `WHY_NOT_YET.md` in this repository.
