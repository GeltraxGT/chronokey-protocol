# ChronoKey Protocol — Why Not Yet

> **RESEARCH TOY — do not use in production.** This document explains
> why time-window keys of the kind simulated here are not deployed,
> what the serious research directions look like, and what would have
> to change — over years, not weekends — before anything like this
> belonged near real secrets.

## 1. The short answer

The cryptography-shaped part (hash chains, delayed disclosure) has
been understood since Lamport and TESLA. The parts that block
deployment are everything around it: **trusted time**, **who holds
future keys**, **key management at scale**, and the absence of any
**standard** that independent implementations could interoperate
through. Meanwhile, the incumbent — a server that holds keys and
checks its clock — is good enough for almost everyone, almost all of
the time, and comes with logging, revocation, and support contracts.

ChronoKey therefore sits in the honest-research-toy category: useful
for measuring the shape of the trade-off, not a product candidate.

## 2. Trusted time is the unsolved substrate

Every time-window scheme needs participants to agree on what time it
is, and the holder (or beacon, or puzzle difficulty) to track true
time. In practice:

- Consumer and server clocks drift, get misconfigured, and sync from
  infrastructure (NTP) that was not designed as a security boundary.
  Authenticated time (NTS) exists but is far from universal.
- Virtualised and sandboxed environments routinely have manipulated
  or frozen clocks — by accident and by design.
- A holder whose clock runs fast reveals early, validly and
  undetectably (`THREAT_MODEL.md` Section 3.1). No amount of hash-chain
  cleverness distinguishes "early reveal" from "it is Tuesday".

Until reveal timing is witnessed by parties with independent clocks —
a transparency-log-like infrastructure for time itself — precision
claims are bounded by clock hygiene, not by window maths. Building
and operating that infrastructure is an institutional project, not a
library release.

## 3. The future-key problem has research answers, not products

Sealing to a future window needs early-decryption power somewhere
(SPEC Section 5.3). The research directions for removing the trusted
holder are real, active, and not yet boring — and "boring" is what
deployment requires.

### 3.1 Threshold beacons and timelock encryption (drand / tlock)

A threshold network (drand, run by the League of Entropy) publishes
unpredictable randomness on a schedule; no single operator can predict
or withhold output if the threshold holds. Timelock encryption
(`tlock`) seals content to a future beacon round: it becomes openable
when that round's value is published, and nobody — including the
sealer — can open it early, assuming the threshold is honest.

This is the closest thing to "ChronoKey without the trusted holder".
Why it is still research-grade for most users: you inherit trust in
the beacon network's threshold and liveness, round timing is the
beacon's schedule rather than yours, the pairing-based cryptography
needs specialist review, and operational maturity (key rotation of
the network itself, incident response, long-horizon guarantees that
the beacon still exists on your reveal date) is measured in years of
track record that are still accumulating.

### 3.2 Time-lock puzzles

Rivest–Shamir–Wagner puzzles delay opening by sequential computation:
sealing is fast, opening requires a calibrated amount of inherently
serial work. No trusted holder at all — and no precise release time
either. Hardware speedups, parallelism tricks, and calibration error
turn "opens Tuesday" into "opens sometime around Tuesday, earlier for
a well-funded attacker". Puzzles also cannot be *stopped*: anyone can
start solving early. As a component (e.g. combined with a beacon) they
remain interesting; as a deployment primitive for deadlines, the
precision and asymmetry problems are fundamental, not incidental.

### 3.3 Identity-based and witness encryption

Encrypt to "Tuesday" as an identity (Boneh–Franklin style) and let a
private-key generator issue Tuesday's key on Tuesday. Elegant — and
the generator is an escrow with total early-decryption power, i.e.
the chain holder wearing a nicer suit. Witness encryption and related
primitives aim to remove that escrow in theory; they remain far from
practical, reviewed, interoperable implementations.

### 3.4 Forward-secure and puncturable encryption (the expiry side)

Expiry — the direction hash chains cannot do — has its own research
line: keys evolve and old key material is erased so later compromise
does not expose the past. The blocker is erasure itself: proving that
every copy of an old key is gone, across backups, snapshots, and
compromised endpoints, is an operational claim cryptography cannot
make for you. Server-side refusal (`server_expiry`) remains the only
expiry that works in practice, precisely because one party controls
the only copy — and can be compelled, which is the same fact viewed
from the other side.

## 4. Standardisation takes years, and has not started

There is no IETF working group, no RFC, no NIST process, and no
de-facto wire format for time-window key release. SPEC.md in this
repository is explicitly not an IETF document; its RFC costume is for
readability.

A real standard would need, at minimum: a threat model the community
agrees on (including the insider rows people prefer to omit),
algorithm agility, test vectors, reference implementations in several
languages, interoperability events, formal analysis of the composition
with AEAD and key management, and deployment experience feeding back
into revisions. TESLA's path from paper to RFC 4082 took years for a
far narrower problem, and TESLA still saw limited deployment. A
general time-window-key standard is a multi-year programme that
nobody has chartered, because the demand signal (Section 5) is weak.

## 5. The incumbent is good enough, which is the real blocker

For embargoes, sealed bids, expiring links, and short-lived
credentials, a server or KMS that holds keys, checks its clock,
logs access, supports revocation, and can be phoned when it breaks
satisfies nearly every real requirement. Its failures — compromise,
coercion, curiosity, downtime — are real but rare, legible, and
insurable. The ChronoKey family trades those for: a holder who can
decrypt everything early undetectably, no expiry, no detection, no
revocation story, no recovery if the holder vanishes, and precision
bounded by clock hygiene.

That trade only wins where the server itself is the adversary in the
threat model *and* a threshold beacon's assumptions are acceptable
*and* deadlines are soft enough for beacon schedules. That niche is
genuine (public-interest embargoes, some auction and disclosure
workflows) and small. Small niches get research toys and prototypes
first; standards and products follow if the niche grows.

## 6. What would have to change

1. **Witnessed time**: widely deployed authenticated time plus public
   witnessing of reveals, so early/late release is detectable.
2. **Mature threshold beacons**: years of incident-free operation,
   credible operator diversity, and long-horizon liveness commitments
   — or a practical breakthrough in witness/timelock cryptography
   with reviewed implementations.
3. **Key-management story**: holder seed protection, rotation,
   revocation, recovery, and multi-device support that ordinary teams
   can operate. (This is where most clever schemes actually die.)
4. **Standardisation**: chartered work, test vectors, interop, formal
   analysis — years, assuming someone funds it.
5. **Demand**: enough deployments hurt by server-trust failures, in
   ways the above actually fixes, to pull 1–4 into existence.

Until then, the correct engineering answer to "keys valid only in
time windows" is a server/KMS with good logging — and the correct
research answer is a labelled simulation that measures exactly what
the mathematical version would and would not buy. Which is this
repository.

## 7. Honest losses, restated

- `chronokey` is expected to **lose** `after_expiry` to
  `server_expiry`: revealed keys stay known. By design.
- `chronokey` is expected to **lose or tie** on availability whenever
  the holder is late, slow-clocked, or gone; servers have uptime
  engineering, holders have intentions.
- `chronokey` wins, in the model, exactly one thing: outsiders cannot
  open early even with full copies of everything public. If that one
  property is not your problem, this protocol is not your solution.
