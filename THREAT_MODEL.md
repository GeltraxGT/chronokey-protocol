# ChronoKey Protocol — Threat Model

> **RESEARCH TOY — do not use in production.** This threat model exists
> to keep the simulation honest: every guarantee below is stated with
> the trust it rests on, and every known failure is named before the
> benchmark gets a chance to hide it. No real secrets, ever.

## 1. What is being protected, and from whom

**Asset.** The *timing* of access to sealed content: specifically,
that content sealed to window *i* is not opened before window *i*.
Confidentiality after the reveal, expiry after the window, and
availability of the reveal are explicitly weaker or absent (below).

**Security claim (the only one).** In the model, an attacker who is
not the chain holder, not the sealer of that window, and not an
escrow for that window cannot open window-*i* content before `K_i` is
revealed, assuming preimage resistance of `H`, an authentic commitment
`K_0`, and a holder who reveals on schedule.

Everything else in this document is the list of ways reality declines
to cooperate with that sentence.

## 2. Actors

| Actor | Knows | Trusted for |
|---|---|---|
| Chain holder | Every `K_i` from generation | Not opening/leaking early; revealing on time |
| Sealer (per window) | `K_i` for windows they sealed to | Not opening/leaking that window early |
| Escrow (if used) | Future keys or shares it holds | Same as holder, for what it holds |
| Opener | Commitment, sealed content, revealed keys | Nothing |
| Early attacker | Everything public, plus copies of ciphertext | Nothing |
| Clock infrastructure | — | Holder/verifier clocks tracking true time |
| Commitment channel | `K_0, T0, Δ, N` | Authenticity of the schedule |

The uncomfortable row is the first: the holder is not a minor
operational role, it is a party who can decrypt everything early,
undetectably. ChronoKey's claim is never "nobody can open early"; it
is "nobody *else* can".

## 3. Threats

### 3.1 Clock manipulation

**Fast opener clock.** The opener believes window *i* has started and
tries to open. Without `K_i` the attempt fails; skew here costs
futility, not secrecy. Modelled by `clock_skew_fast` (opener side).

**Fast holder clock.** The holder believes window *i* has started and
reveals `K_i` early. The reveal verifies perfectly — hash chains
authenticate *which* key this is, not *when* it was released. Early
opening succeeds for everyone, and no verifier can distinguish "holder
clock was fast" from "it is actually Tuesday" without an independent
trusted time source. This is the sharpest clock threat and it is
entirely outside the cryptography.

**Slow clocks.** A slow holder reveals late; a slow opener arrives
after the window. Both inflate `late_never_rate` and
`window_precision_error` (`clock_skew_slow`). Delay is recoverable in
principle (the next reveal exposes earlier keys by hashing forward);
a missed deadline in the real world often is not.

**Deliberate manipulation.** NTP spoofing, VM time control, GPS
spoofing, or simply an administrator setting the holder's clock: all
reduce to the fast/slow cases above with an adversary choosing the
offset. Mitigations (authenticated time, multiple independent time
sources, reveal-time witnesses, threshold holders with independent
clocks) are operational, partial, and not implemented in this toy.
ChronoKey assumes trusted time; it does not provide it.

### 3.2 Early decryption

**By outsiders.** Requires inverting `H` to derive `K_{i+1}` from
`K_i`, breaking the toy seal, or obtaining key material. In the model
this is the `early_attack` scenario and the expected early-open rate
for `chronokey` is ~0. In reality the toy seal is unaudited, so the
real-world rate is "unknown, do not test with real secrets".

**By insiders.** Holder, sealer, and escrow can all open early by
construction (SPEC Section 5.2). This is not an attack on the scheme;
it is the scheme. Any presentation of ChronoKey that omits this row
is mis-selling it.

**Undetectability.** Early opening with a legitimately held or leaked
key leaves no trace in the protocol. There is no audit log to check,
no alarm to raise. If early access must be *detected*, a server with
logging (the `server_expiry` baseline) is strictly better, and the
benchmark's rates do not capture that difference — a known blind spot
of the metrics, recorded here so it is not forgotten.

**Quantum note.** Grover-style search would halve the effective
preimage security of `H` in the usual hand-waving sense. A toy with
unaudited everything has more urgent problems; noted for completeness,
modelled not at all.

### 3.3 Key escrow

Escrow appears the moment the sealer is not the holder: someone must
hold future keys and release them on schedule. Failure modes:

- **Leak** (`escrow_leak`): escrowed keys escape early. Blast radius
  is every window whose key was escrowed — potentially the whole
  remaining chain, because one leaked `K_j` exposes all earlier keys
  and a leaked chain suffix exposes all future ones.
- **Compulsion**: an escrow can be ordered, bribed, or hacked into
  early release. The protocol cannot tell a compelled reveal from an
  honest one (same problem as the fast holder clock).
- **Single point of availability**: escrow offline at reveal time
  means windows do not open. Threshold escrow (k-of-n shares,
  independent operators) trades this against collusion risk and
  operational complexity; the toy models the failure, not the fix.

Escrow does not remove trust; it relocates and sometimes splits it.
The honest comparison is against `server_expiry`, which is escrow
with an API and a clock — ChronoKey's advantage is only that
*outsiders* are kept out mathematically and reveals are publicly
verifiable, not that insiders are constrained.

### 3.4 Chain-holder trust

The holder concentrates every risk:

- **Early use/leak**: undetectable, total for all windows.
- **Seed compromise**: `K_N` (or any unrevealed suffix value) is a
  master key for the future. Its storage is the system's crown-jewel
  problem, and this toy specifies no storage at all.
- **Withholding / late reveal**: availability rests on one party's
  liveness and goodwill. A holder who disappears locks all unrevealed
  windows; there is no recovery path in the protocol.
- **Schedule substitution**: a holder (or attacker) who can replace
  the published commitment `K_0` replaces the schedule itself.
  Openers verifying against a substituted commitment verify the
  attacker's chain flawlessly. Commitment authenticity is assumed,
  via a channel this toy does not build.
- **Equivocation**: showing different commitments/reveals to different
  openers. Without a public, append-only place where reveals are
  witnessed, split views are possible. (A transparency log would
  help; it would also be another trusted system to run.)

Threshold holders and beacon-based designs exist precisely because
this section is so long. See `WHY_NOT_YET.md`.

### 3.5 Replay across windows

- **Ciphertext replay**: sealed content for window *i* presented as
  window *j* content. Defeated in the model by binding the window
  index (and policy/context) into the seal's tag; opening under the
  wrong window fails tag verification. If an implementation omits the
  binding, replay succeeds — the binding is a MUST in SPEC 5.1 for
  exactly this reason.
- **Reveal replay**: an old reveal `K_i` re-presented later, or as a
  different window's key. `K_i` hashes forward to `K_{i-1}` and
  eventually `K_0`; it cannot verify as `K_j` for j > i, because that
  would require a preimage. Re-presenting it *as* `K_i` after the
  window is not an attack — it is the design (see 3.6).
- **Cross-chain / cross-context replay**: content sealed under one
  chain, policy, or context opened under another. Domain separation
  in `H` and context binding in the tag are the model defences;
  omitting either reopens the hole.
- **Nonce reuse** in the toy seal: reusing a (key, nonce) pair leaks
  plaintext XORs in any keystream construction. Modelled as an
  implementation MUST NOT, not as a scenario.

### 3.6 After expiry — the designed-in loss

Once `K_i` is revealed it is known forever, copies of ciphertext
persist, and every earlier key is derivable by hashing forward.
Opening after the window (`after_expiry`) therefore **succeeds** under
`chronokey` for anyone who kept the ciphertext. This is the mirror
image of the early-opening claim and it is not fixable within the
hash-chain design: delay and expiry pull the chain in opposite
directions.

Only `server_expiry` can refuse late opening, and only while the
server is honest, uncompelled, and in sole possession of the keys.
`static_key` never refuses anyone holding the key. A benchmark run in
which `chronokey` beats `server_expiry` on late opening should be
treated as a modelling bug until proven otherwise.

### 3.7 Remaining threats, briefly

- **Metadata**: window indices, reveal timing, and ciphertext sizes
  leak schedule and volume even when content is protected.
- **Denial of service**: flooding verifiers with bogus reveals costs
  them hash operations (`hash_ops` is partly a DoS meter); flooding
  the reveal channel delays opening.
- **Length / implementation flaws in the toy seal**: unaudited HMAC
  keystream code is where real systems bleed. Labelled toy, stdlib
  only, no real secrets — that is the whole mitigation.
- **Social layer**: "the holder would never" is a trust assumption,
  not a control. The scenarios `escrow_leak` and `future_message`
  exist to price it.

## 4. Scenario-to-threat map

| Scenario | Threat exercised | Honest expectation for `chronokey` |
|---|---|---|
| `on_time` | None (baseline) | High on-time rate, precision ≈ window width |
| `early_attack` | 3.2 outsider early decryption | Early-open ≈ 0 in the model |
| `clock_skew_fast` | 3.1 fast clocks | Opener skew harmless; holder skew = early reveal |
| `clock_skew_slow` | 3.1 slow clocks | Late/never rises; secrecy intact |
| `escrow_leak` | 3.3 / 3.4 insider leak | Early opening succeeds; blast radius is the point |
| `future_message` | 3.3 sealer needs future key | Early power sits with sealer/holder/escrow, named |
| `after_expiry` | 3.6 no expiry | Late opening succeeds; `server_expiry` wins here |

## 5. Residual risk statement

Even if every simulation number comes out exactly as hoped, the
residual position is: a delay mechanism whose early-secrecy rests on
one holder (plus sealers/escrows), whose timing rests on trusted
clocks, whose commitment rests on an unspecified authentic channel,
which provides no expiry, no detection of insider misuse, and no
availability guarantee — implemented as an unaudited toy. That is a
fine thing to simulate and benchmark. It is not a thing to deploy,
which is the subject of `WHY_NOT_YET.md`.
