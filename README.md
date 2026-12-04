# Centaur Toolkit

> 1. **The first filter is the psyop** — narratives, incentives, and flattering proxies that fool you before you touch the data (*"the first principle is that you must not fool yourself — and you are the easiest person to fool,"* Richard Feynman, 1974).
> 2. **The second filter is your ego** — wanting your own hypothesis to pass badly enough to rationalize noise or shift the bar after seeing the result.
> 3. **If you can deal with the first two, these tools may help with the rest.**

Centaur Toolkit (`v0.2.0`) is a zero-dependency pure-Python (`>= 3.10`, standard library only) package and deterministic non-interactive CLI (`centaur-kit`) bundling eight falsification, verification, circuit-breaker, and decision-costing tools. Every command reads JSON from a file or stdin (`--input -`), emits JSON to stdout, requires zero interactive prompts, and exits `0` on certified pass or `2` on fail-closed violation, ambiguity, or halted loop.

For complete mathematical derivations, phase-boundary equations, and the dense question/answer/energy/accuracy costing spine, see [docs/COSTING_AND_FALSIFICATION_HANDBOOK.md](docs/COSTING_AND_FALSIFICATION_HANDBOOK.md). For autonomous agent integration and machine-readable schemas, see [AGENTS.md](AGENTS.md) and [TOOLS.json](TOOLS.json).

---

## 1. The Eight Core Tools: What Each Does and Why It Is Vital

| # | Module | What It Does | Why It Is Vital (Real Audited Failure Modes Caught) |
| :--- | :--- | :--- | :--- |
| 1 | `seal_prereg.py` | Seals protocol text and code SHA-256 digests with a UTC lock timestamp before execution, then verifies untouched files and monotonic lock-to-result chronology. | Prevents silent post-hoc threshold edits and unreported code patches after inspecting data. Enforces honest locked verdicts even when one underpowered sub-gate fails (`p = 0.0699` vs. `0.01`). |
| 2 | `scalpel_4cut.py` | Runs exact paired sign-flip permutation and binomial McNemar tests, Cut-4a adversarial and matched-budget random decoy gates, Cut-4b Toggle-OFF identity and weight SHA-256 checks, and `OPS_CENSORED` separation. | Kills false-positive mirages. On blind `AA-Omniscience-Public-v1.1` (`300` items), comparing learned abstainers against stock `Qwen3.5-0.8B/4B` suggested a `+82` to `+91` Net Score gain, while a matched-rate random abstainer decoy killed both learned heads (`p = 1.000`). Separates OOM/infrastructure aborts (`OPS_CENSORED`) from scientific refutations. |
| 3 | `radar_wrapper.py` | Runs Layer-2 Bubble-Edge Radar tripwires `TW1` (Good-Turing missing mass + Chao1), `TW2` (Neptune residual covariates + Bonferroni), `TW3` (same-input bit-parity / variance excess), and `TW4` (proxy vs. downstream disagreement, false-green rate, Cohen's `kappa`, Spearman `rho`). | Exposes out-of-model blindspots that pass unit tests. `TW4` caught `71.19%` (`42/59`, `< 80%`) and `84.75%` (`50/59`, `< 90%`) false-green rates for `0.10 nat` single-step KLD gates across `111` cross-family operating points, plus `76.04%` false-greens for naive deferral heuristics. Hard-codes `certifies_zero_unknowns = false`. |
| 4 | `pke_costing_gate.py` | Solves 5-action Bellman optimal stopping (`ANSWER`, `ABSTAIN`, `ASK_NOW`, `HOLD_UNTIL(trigger)`, `LOOP_STEP`), closed-form Prior-Knowledge Epistemic (`PKE`) traffic-light bounds (`GREEN` / `BLUE` / `ORANGE`), kink-aware Foveated Sensitivity Beam, `q/c` convex Top-`K*` batching, Minimal Viable Question (`MVQ`) entropy bounds, accuracy costing (`dC/da = L_err`), and quantization Pareto knees. | Preserves exact stopping, question-value, and precision cutoffs so agents neither spam human operators nor procrastinate into silent rot. Kills `100%` (`60/60`) of zero-signal deferral, pins blocked-agent cutoff `N_hold* = 8.0` and untriggered rot cliff `lambda_rot* = 18.67%`, and exposes the `58.0%` Orange Ambiguity Zone at `+/-50%` priors where targeted probing is mandatory. |
| 5 | `verified_ledger_core.py` | Provides a fail-closed SQLite content-addressed blob store, SHA-256 hash-chained audit log, full audit-chain replay verifying `heads` and `wake_queue`, monotonic commit-or-keep gate, and triggered `HOLD_UNTIL` wake queue. | Stops retry loops from overwriting verified working artifacts with truncated or degraded proposals, blocks direct SQLite tombstone-head swaps and out-of-band wake-queue edits, and rejects empty untriggered deferral before it converts into failure-omission harm. |
| 6 | `audit_hygiene.py` | Runs `tokenize`-based zero-pragma scanning, strict AST + `trace` line coverage (`>= 90%`), multi-surface leak scanning (code, Markdown, JSON, JSONL, logs, and PNG `tEXt`/`zTXt`/compressed `iTXt` chunks), clutter checks, and anti-slop Markdown linting. | Prevents coverage gaming, leaked private paths/Tailscale domains/RFC1918 IPs/internal ticket handles across text, logs, or PNG metadata chunks, and promotional filler in technical reports. |
| 7 | `standard_candle_energy.py` | Integrates wall-to-wall power traces into `Joules / Verified Net-Correct` under `+1/-1/0` scoring, models the Thinking-Token Double Tax (including `0%` draft acceptance), provides Landauer/HBM context, and enforces the `0.000685 nats` cross-family Safe-KLD ceiling via the absorbing Markov cascade. | Stops false-savings compression claims and misleading single-step proxy gates. Over `n = 88` live `Qwen3.5-0.8B/4B` points, the zero-parameter absorbing cascade achieves `RMSE = 0.0438` (`R^2 = 0.9827`, `9.04x` lower RMSE than naive `1 - p_err`); across `n = 111` cross-family points (including `luka0x12/Lyra-326M`), Spearman `rho = 0.97081` and strict `>= 90%` live parity requires `<= 0.000685 nats`. Hard-codes `calibrated_reference_artifact_not_cosmic_law = true`. |
| 8 | `circuit_breaker.py` | Detects repeated state-hash cycles (`CYCLE_DETECTED`), stagnation streaks (`STAGNATION_ESCALATE`), the **Self-Copy Confidence Trap** (`SELF_COPY_CONFIDENCE_TRAP`: rising confidence with non-improving external score), and enforces monotonic `commit_or_keep`. | Halts runaway multi-turn agent loops before they burn compute or talk themselves into higher confidence by echoing their own unverified text without external evidence. |

---

## 2. Installation and Quick Start

Zero external dependencies. Requires only Python `3.10+`:

```bash
# Install locally with zero third-party dependencies
pip install --no-deps --no-build-isolation .

# Run end-to-end zero-mock self-verification across all 8 tools
centaur-kit demo

# Or run directly without installing
python3 -B -m centaur_toolkit.cli demo
```

### Representative CLI Invocations

```bash
# 1. Seal protocol + code before running an experiment, then verify post-run
centaur-kit seal create --root . --protocol protocol.md --code worker.py --seal-json seal.json
centaur-kit seal verify --root . --seal-json seal.json --results out.json

# 2. Run 4-Cut Falsification Scalpel checks (supports file path or '-' stdin)
centaur-kit scalpel mcnemar --input paired_outcomes.json
centaur-kit scalpel cut4a --input decoy_check.json

# 3. Run Layer-2 Bubble-Edge Radar (tw1, tw2, tw3, tw4, selftest)
centaur-kit radar selftest
centaur-kit radar tw4 --input proxy_vs_live.json

# 4. Evaluate 5-action DP, PKE interval gate, Kink-Aware Foveation, MVQ, accuracy, or quantization knee
centaur-kit pke foveate --input orange_interval_box.json
centaur-kit pke mvq --input action_entropy_input.json
centaur-kit pke quant-knee --input precision_sweep.json

# 5. Monotonic SQLite Verified Ledger + hash-chained wake queue
centaur-kit ledger commit --db ledger.sqlite --input proposal.json
centaur-kit ledger verify --db ledger.sqlite

# 6. Audit workspace hygiene (text/logs/PNG leaks, clutter, zero pragma) & lint Markdown
centaur-kit hygiene scan --target .
centaur-kit hygiene lint --target README.md

# 7. Standard-Candle energy & 0.000685 nats Safe-KLD check
centaur-kit energy candle --input power_and_scores.json
centaur-kit energy safe-kld --input kld_sample.json

# 8. Bad-Loop Circuit Breaker & Monotonic Commit-or-Keep
centaur-kit breaker check --input attempt_trace.json
centaur-kit breaker commit-or-keep --input proposal_pair.json
```

---

## 3. Epistemic Invariants and Open-Science Credits

1. **Non-certification of unknowns:** Every Radar output hard-codes `certifies_zero_unknowns = false` and `absence_of_alarm_is_not_proof_of_completeness = true`. Passing all eight checks verifies internal consistency and tested failure boundaries only; unmodeled failure modes remain possible.
2. **Calibrated artifact, not cosmic law:** `Joules / Verified Net-Correct` hard-codes `calibrated_reference_artifact_not_cosmic_law = true`. It applies strictly to blind or procedural, net-scored (`+1/-1/0`), wall-to-wall power-integrated workloads.
3. **Small-team open-science anchor:** Cross-family Safe-KLD validation incorporates independent open-weights work from `luka0x12/Lyra-326M` (Base and Instruct, CC-BY-NC-4.0), showing that small open teams publishing honest negative findings cut redundant search burn across the broader community.

---

*Never forget you are still human — eat, sleep, have fun, and touch grass.*
