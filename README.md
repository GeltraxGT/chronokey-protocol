# ChronoKey Protocol

> **RESEARCH TOY — do not use in production.** A simulation of time-window
> keys, not audited cryptography. No real secrets, ever.

Keys that only exist inside their window. A hash chain `K_i = H(K_{i+1})`
with published commitment `K_0`: revealing `K_i` when window *i* opens lets
anyone verify it (hash forward to `K_0`), but nobody can derive a future
`K_{i+1}` early (preimage resistance). Delayed decryption and expiry by
mathematics and release schedule, not server trust.

**Live demo:** https://geltraxgt.github.io/chronokey-protocol/
**Spec:** [SPEC.md](SPEC.md) · **Threat model:** [THREAT_MODEL.md](THREAT_MODEL.md)
· **Why not yet:** [WHY_NOT_YET.md](WHY_NOT_YET.md)

![Demo](docs/screenshots/demo.png)
![Windows opening, attack, escrow leak](docs/screenshots/windows.gif)

## Benchmark (real run, `bench/results.json`, seeds 1–5, 200 messages/run)

Early-open rate / on-time rate, means:

| scenario | chronokey | server expiry | static key |
|---|---|---|---|
| on_time | 0.000 / 0.979 | 0.000 / **1.000** | 0.000 / **1.000** |
| early_attack | **0.000** / 0.000 | 0.000 / 0.000 | 1.000 / 0.000 |
| clock_skew_fast | **0.000** / 0.275 | 0.000 / 0.289 | 0.711 / 0.289 |
| clock_skew_slow | 0.000 / 0.310 | 0.000 / 0.310 | 0.000 / 0.310 |
| escrow_leak | 1.000 / 0.000 | 1.000 / 0.000 | 1.000 / 0.000 |
| future_message | 0.000 / **0.000** | 0.000 / 1.000 | 0.000 / 1.000 |
| after_expiry | late **1.000** | never 1.000 | late 1.000 |

Overhead 124 B/message vs 92 B server vs 60 B static; verify hash ops grow
with window index (~10,314 per 200-message on-time run vs 1,000 baselines).

## Honest reading

- **Early opening is genuinely prevented** — 0% under attack and fast-clock
  skew, where a static key opens 100% / 71% early. Server expiry matches it,
  but only by trusting the server to refuse; chronokey's refusal is maths.
- **It does not expire copies.** After the window, a revealed key plus an
  archived ciphertext opens late 100% of the time; the server policy never
  opens because a trusted party says no. Chronokey delays, it does not delete.
- **Future-dated messages are the hole:** sealing to a future window needs
  the chain holder, an escrow, or a time-lock puzzle — the future key is
  exactly what nobody may know early. Modelled as never-sealed (0% on-time).
- **Escrow leak is total** for every policy (100% early). Whoever holds the
  chain tail holds every future window; that trust is moved, not removed.
- Clock skew mostly costs availability (on-time ~0.28–0.31 for everyone),
  and on-time chronokey loses ~2% to reveal propagation in a
  single-attempt/no-retry model.
- Trusted time is the unsolved core: a fast holder clock is a valid early
  reveal. See WHY_NOT_YET.md — drand/tlock-style threshold beacons are the
  research direction, years from standardisation.

## Run it

```sh
python3 -m unittest discover -s tests -v
./bin/chronokey demo
./bin/chronokey bench
./bin/chronokey sim chronokey early_attack
```

Python standard library only. MIT licence.
