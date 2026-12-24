# Centaur Toolkit

> **Status: Superseded by [Atlas3DSS/frm-tools](https://github.com/Atlas3DSS/frm-tools).**

- **Who** - Researchers and engineers reviewing experiments or automated retries.
- **What** - Eight command-line tools check whether files changed, compare
  paired outcomes, flag suspicious results and decide when to stop a retry.
- **Where** - Run `centaur-kit` in a local shell or a CI job. It writes JSON
  reports to standard output.
- **When** - Record the protocol and code before a run, check each retry,
  then verify the files and results before reporting a finding.
- **Why** - A higher score can hide a regression. For example, a system
  that skips hard questions may do no better than one that skips the same
  number at random.
- **What not to infer** - Passing a check only establishes what it tested.
  Audits found gaps in this version's error handling, statistics and hygiene
  checks. A quiet report cannot rule out other failures.

## Engineering specification

### Target system and hardware

Version `0.2.0` requires Python 3.10+ with SQLite and zlib. The
[CI workflow](.github/workflows/ci.yml) targets Ubuntu with Python 3.10,
3.11 and 3.12. A CPU and writable temporary storage suffice for the tests
and demo. They use the standard library and require no GPU or model weights.
[pyproject.toml](pyproject.toml) declares the build backend
(`setuptools>=61.0`) and [requirements.txt](requirements.txt) records
the empty runtime dependency list.

### Data provenance and known limitations

The toolkit trains no model. The [tests](tests/test_centaur_toolkit.py)
and [demo](centaur_toolkit/cli.py) construct sample scores, repeated
measurements, power readings and retry histories in code. They create
temporary files and SQLite ledgers to test both successful checks and
deliberate failures. The statistical tests use seeded resampling.

The historical results below come from separate evaluations. They cover
300 blind `AA-Omniscience-Public-v1.1` items, 180 disjoint items per
Lyra-326M checkpoint (`bfloat16`) on an RTX 4090, and 111 operating points for
24-token greedy decoding (88 Qwen3.5 and 23 Lyra). The reported
`0.000685`-nat threshold is specific to that 24-token calibration
(`evaluate_safe_kld_gate` rejects `horizon != 24` fail-closed). This checkout
includes the [summary figure](docs/assets/lyra_326m_dogfood_rtx4090.png),
reported metrics, and a root [SHA256SUMS.txt](SHA256SUMS.txt) manifest. It
lacks the original item lists, model weights, inference scripts, and raw power
and evaluation logs needed to replay those runs; wall-clock runtimes and peak
RAM/VRAM footprints for the external `Qwen3.5-0.8B/4B` and `Lyra-326M` GPU
dogfood runs are `[00]` unlogged in this pure-Python checkout.

### Step-by-step installation and reproduction

Start at the checkout root in a POSIX shell with a Python 3.10+ virtual
environment active outside the checkout. The hygiene scan includes
subdirectories and flags bytecode caches.

```bash
# 1. Install the local package and keep the checkout free of bytecode.
export PYTHONDONTWRITEBYTECODE=1
python -m pip install --no-deps .

# 2. Run the unit tests and the eight-tool demo.
python -B -m unittest discover -s tests -v
centaur-kit demo

# 3. Check the workspace and the same documents as CI.
centaur-kit hygiene scan --target .
centaur-kit hygiene lint --target README.md
centaur-kit hygiene lint --target AGENTS.md
centaur-kit hygiene lint --target docs/COSTING_AND_FALSIFICATION_HANDBOOK.md
```

Expect `OK` from the tests, `"demo_passed": true` in the demo report and
exit code `0` from each command. The demo deliberately triggers a retry
halt to check that the breaker works. To try it without installing,
run `python3 -B -m centaur_toolkit.cli demo`.

## Technical reference and reported results

See the [costing and falsification handbook](docs/COSTING_AND_FALSIFICATION_HANDBOOK.md)
for the derivations, [TOOLS.json](TOOLS.json) for input schemas and
[LICENSE](LICENSE) for the complete terms and exclusions.

<details>
<summary>Project status and license notice</summary>

> Active development of the domain-agnostic falsification tools moved to `Atlas3DSS/frm-tools` after independent blind audits identified fail-closed, statistical, and hygiene seams in these eight v0.2.0 modules (archived with audit summaries under `context_failed_1x/` in `frm-tools`). This repository remains public intentionally so researchers starting from this initial commit can inspect its assumptions or explore paths we may have missed.

<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice - NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

</details>

<details>
<summary>Limits of the checks</summary>

## What We Cannot Say

- **Unseen unknowns (`certifies_zero_unknowns: false`):** Passing all eight CLI tools (`seal`, `scalpel`, `radar`, `pke`, `ledger`, `hygiene`, `energy`, `breaker`) and `centaur-kit demo` verifies only the encoded predicates and four Layer-2 Radar tripwires (`TW1`-`TW4`). Every Radar output hard-codes `certifies_zero_unknowns: false` and `absence_of_alarm_is_not_proof_of_completeness: true`; unmodeled failure modes, covert leaks outside configured regex patterns, and unsealed external state remain outside this event horizon.
- **No unconditional truth or model-free optimality:** Exit `0` never proves unconditional correctness. `pke_costing_gate.py` bounds hold only inside the user-supplied 5-action DP cost parameters and prior intervals. `seal_prereg.py` and `verified_ledger_core.py` detect mutations within a sealed manifest or SQLite audit chain at verification time; they do not prevent out-of-band re-sealing or compromised host writes.
- **Calibrated reference thresholds, not universal laws:** `standard_candle_energy.py` hard-codes `calibrated_reference_artifact_not_cosmic_law: true`. The `<= 0.000685 nats` Safe-KLD ceiling and `Joules / Verified Net-Correct` metric are calibrated on the audited `n = 111` cross-family 24-token greedy parity points (`Qwen3.5-0.8B/4B` and `luka0x12/Lyra-326M`) and `+1/-1/0` net-scored workloads. Generalization to other architectures, sampling regimes, horizons, or non-verifiable tasks is unverified.
- **External GPU dogfood and benchmark traces are not shipped here:** This repository ships the pure-Python `centaur_toolkit` package, unit tests (`tests/test_centaur_toolkit.py`), `TOOLS.json`, `docs/COSTING_AND_FALSIFICATION_HANDBOOK.md`, and the summary figure `docs/assets/lyra_326m_dogfood_rtx4090.png`. It does not ship model weights, GPU inference runners, or raw RTX 4090 power/evaluation JSON logs needed to re-execute Section 3 or the cited `Qwen3.5-0.8B/4B` and `AA-Omniscience-Public-v1.1` benchmarks from this repository alone.

</details>

<details>
<summary>Falsifiable claims, failure criteria and verdicts</summary>

## What We Can Falsify

| # | Falsifiable Claim | Binary Kill Condition | Status |
| :--- | :--- | :--- | :--- |
| 1 | `centaur-toolkit` (`v0.2.0`) installs via `pip install --no-deps .` on Python `3.10`-`3.12` with zero external runtime dependencies and passes `tests/test_centaur_toolkit.py`, `centaur-kit demo`, `centaur-kit hygiene scan --target .`, and `centaur-kit hygiene lint` on repo docs (`.github/workflows/ci.yml`). | Any non-empty requirement in `importlib.metadata.requires("centaur-toolkit")`, any interactive prompt, any unit-test failure, or any non-zero exit from `centaur-kit demo` or CI hygiene gates. | `not yet falsified` |
| 2 | `seal_prereg.py`, `scalpel_4cut.py`, `verified_ledger_core.py`, and `audit_hygiene.py` exit `2` on tested sealed-file mutations/backdating, accepted decoys, Toggle-OFF drift above `max_abs_tol`, direct SQLite tombstone-head swaps or out-of-band `wake_queue` edits on replay, `# pragma: no cover`, and configured text/PNG-chunk leaks. | Any crafted test case in those classes returning exit `0` (`SEAL_VERIFIED`, `FAIL_CLOSED` on an accepted decoy, `INTEGRITY_OK`, or `HYGIENE_OK`). | `not yet falsified` |
| 3 | `centaur-kit radar selftest` triggers all four tripwires (`TW1`-`TW4`) on synthetic injections while emitting `certifies_zero_unknowns: false`, and `centaur-kit energy safe-kld` exits `2` for every input `kld_nats > 0.000685`. | Any tripwire failing to fire in `radar selftest`, any output emitting `certifies_zero_unknowns: true`, or `energy safe-kld` exiting `0` for `kld_nats > 0.000685`. | `not yet falsified` |
| 4 | In the reported RTX 4090 dogfood on `luka0x12/Lyra-326M` (`180` disjoint items/checkpoint), `circuit_breaker.py` caught `100.0%` of runaway wrong loops with `0` false kills on valid recoveries, cutting retry tokens by `48.67%` (Base) and `59.39%` (Instruct), while monotonic `commit_or_keep` blocked `95` Base and `9` Instruct regressions. | A replay on the same protocol and traces showing `< 100%` runaway capture, `>= 1` false kill on a valid recovery, or an accepted regression under `commit_or_keep`. | `not yet falsified` (reported dogfood; raw traces external) |
| 5 | Under locked costing parameters (`d_total = 0.14`, `eta = 0.65`, requiring `p > 0.7846` for `BLUE`), `pke_costing_gate.py` beats a matched-budget Cut-4a random abstainer on closed-book `luka0x12/Lyra-326M` Base/Instruct (`180` items each). | Routing `180/180` items to `HOLD_UNTIL_LEDGER` (`0.0000` net score, tying the matched-budget random abstainer at `p = 1.000`) and suppressing `10/10` accurate Base items in `(0.50, 0.695]`. | `falsified` (Section 3) |
| 6 | A naive `0.10 nat` single-step KLD gate preserves `>= 90%` (or `>= 80%`) live 24-token parity across the audited `n = 111` cross-family operating points, or naive `conf >= 0.65` avoids high false-green rates on `Lyra-326M`. | Positive false-green rate among proxy-passing points (observed: `84.75%` [`50/59`] for `< 90%` and `71.19%` [`42/59`] for `< 80%` at `0.10 nat`; `60.71%` [`34/56`, `kappa = 0.146`] at `conf >= 0.65`). | `falsified` (Sections 1 & 3) |

</details>

<details>
<summary>Design commitments and interpretation</summary>

## What We Cannot Falsify

The items below are chosen human, design, and licensing commitments. They carry zero evidential weight inside formal checks, statistical gates, or empirical verdicts:

- **Package design & scope choices:** Restricting `centaur-toolkit` to pure Python `>= 3.10` standard library with zero external runtime dependencies, non-interactive JSON-to-stdout CLI conventions (`0` `input()` prompts), and exit code `2` fail-closed semantics are engineering preferences chosen for portability and auditability.
- **Licensing & redistribution boundaries:** Releasing this codebase under `LicenseRef-Apache-2.0-WITH-MITNC-1.0` (`Apache-2.0` with the `MITNC-1.0` Section 2 exclusion in [`LICENSE`](LICENSE)) while evaluating external open weights licensed under `CC-BY-NC-4.0` (`luka0x12/Lyra-326M`) is a legal and governance commitment.
- **Open-science ethos & personal reminders:** The self-deception framing (*Richard Feynman, 1974*), the practice of publishing negative findings openly, the call for prior art or counterexamples (`nulspec.com/questions`), and the closing reminder to step away from the screen are personal and cultural commitments rather than empirical claims.

---

> 1. **The first filter is the psyop** - narratives, incentives, and flattering proxies that fool you before you touch the data (*"the first principle is that you must not fool yourself - and you are the easiest person to fool,"* Richard Feynman, 1974).
> 2. **The second filter is your ego** - wanting your own hypothesis to pass badly enough to rationalize noise or shift the bar after seeing the result.
> 3. **If you can deal with the first two, these tools may help with the rest.**

Centaur Toolkit (`v0.2.0`) is a zero-dependency pure-Python (`>= 3.10`, standard library only) package and deterministic non-interactive CLI (`centaur-kit`) bundling eight falsification, verification, circuit-breaker, and decision-costing tools. JSON-input subcommands read from a file or stdin (`--input -`), every command emits JSON to stdout with zero interactive prompts, and each exits `0` on a passing gate (or bounded `GREEN`/`BLUE` interval decision) or `2` on a fail-closed violation, ambiguity, or halted loop.

For complete mathematical derivations, phase-boundary equations, and the dense question/answer/energy/accuracy costing spine, see [docs/COSTING_AND_FALSIFICATION_HANDBOOK.md](docs/COSTING_AND_FALSIFICATION_HANDBOOK.md). For autonomous agent integration and machine-readable schemas, see [AGENTS.md](AGENTS.md) and [TOOLS.json](TOOLS.json).

</details>

<details>
<summary>1. Eight tools and audited failure modes</summary>

## 1. The Eight Core Tools: Scope and Audited Failure Modes

| # | Module | What It Does | Audited Failure Modes Caught |
| :--- | :--- | :--- | :--- |
| 1 | `seal_prereg.py` | Seals protocol text and code SHA-256 digests with a UTC lock timestamp before execution, then verifies untouched files and monotonic lock-to-result chronology. | Detects post-seal threshold edits, mutated code files, and backdated results within the sealed manifest. Preserves locked gate verdicts after data inspection even when one underpowered sub-gate fails (`p = 0.0699` vs. `0.01`). |
| 2 | `scalpel_4cut.py` | Runs exact paired sign-flip permutation and binomial McNemar tests, Cut-4a adversarial and matched-budget random decoy gates, Cut-4b Toggle-OFF identity and weight SHA-256 checks, and `OPS_CENSORED` separation. | Flags false positives that fail matched-budget decoy or Toggle-OFF controls. On blind `AA-Omniscience-Public-v1.1` (`300` items), comparing learned abstainers against stock `Qwen3.5-0.8B/4B` suggested a `+82` to `+91` Net Score gain, while a matched-rate random abstainer decoy killed both learned heads (`p = 1.000`). Separates OOM/infrastructure aborts (`OPS_CENSORED`) from scientific refutations. |
| 3 | `radar_wrapper.py` | Runs Layer-2 Bubble-Edge Radar tripwires `TW1` (Good-Turing missing mass + Chao1), `TW2` (Neptune residual covariates + Bonferroni), `TW3` (same-input bit-parity / variance excess), and `TW4` (proxy vs. downstream disagreement, false-green rate, Cohen's `kappa`, Spearman `rho`). | Flags tested out-of-model blindspots (`TW1`-`TW4`) that pass unit tests. `TW4` caught `71.19%` (`42/59`, `< 80%`) and `84.75%` (`50/59`, `< 90%`) false-green rates for `0.10 nat` single-step KLD gates across `111` cross-family operating points, plus `76.04%` false-greens for naive deferral heuristics. Hard-codes `certifies_zero_unknowns = false`. |
| 4 | `pke_costing_gate.py` | Solves 5-action Bellman optimal stopping (`ANSWER`, `ABSTAIN`, `ASK_NOW`, `HOLD_UNTIL(trigger)`, `LOOP_STEP`), closed-form Prior-Knowledge Epistemic (`PKE`) traffic-light bounds (`GREEN` / `BLUE` / `ORANGE`), kink-aware Foveated Sensitivity Beam, `q/c` convex Top-`K*` batching, Minimal Viable Question (`MVQ`) entropy bounds, accuracy costing (`dC/da = L_err`), and quantization Pareto knees. | Computes exact stopping, question-value, and precision cutoffs under the supplied cost model and prior intervals. Rejects `100%` (`60/60`) of zero-signal deferral, pins blocked-agent cutoff `N_hold* = 8.0` and untriggered rot cliff `lambda_rot* = 18.67%`, and exposes the `58.0%` Orange Ambiguity Zone at `+/-50%` priors where targeted probing is required. |
| 5 | `verified_ledger_core.py` | Provides a fail-closed SQLite content-addressed blob store, SHA-256 hash-chained audit log, full audit-chain replay verifying `heads` and `wake_queue`, monotonic commit-or-keep gate, and triggered `HOLD_UNTIL` wake queue. | Prevents retry loops routed through the ledger from overwriting verified artifacts with truncated or degraded proposals, detects direct SQLite tombstone-head swaps and out-of-band wake-queue edits during audit-chain replay, and rejects empty untriggered deferral. |
| 6 | `audit_hygiene.py` | Runs `tokenize`-based zero-pragma scanning, strict AST + `trace` line coverage (`>= 90%`), multi-surface leak scanning (code, Markdown, JSON, JSONL, logs, and PNG `tEXt`/`zTXt`/compressed `iTXt` chunks), clutter checks, and anti-slop Markdown linting. | Flags `# pragma: no cover` exclusions, configured leak patterns (private paths, Tailscale domains, RFC1918 IPs, and internal ticket handles) across text, logs, or PNG metadata chunks, and listed promotional filler in technical reports. |
| 7 | `standard_candle_energy.py` | Integrates wall-to-wall power traces into `Joules / Verified Net-Correct` under `+1/-1/0` scoring, models the Thinking-Token Double Tax (including `0%` draft acceptance), provides Landauer/HBM context, and evaluates the `0.000685 nats` cross-family Safe-KLD ceiling via the absorbing Markov cascade. | Flags false-savings compression regimes and unsafe single-step proxy gates under calibrated reference thresholds. Over `n = 88` live `Qwen3.5-0.8B/4B` points, the zero-parameter absorbing cascade achieves `RMSE = 0.0438` (`R^2 = 0.9827`, `9.04x` lower RMSE than naive `1 - p_err`); across `n = 111` cross-family points (including `luka0x12/Lyra-326M`), Spearman `rho = 0.97081`, and within that audited corpus maintaining `>= 90%` live 24-token parity corresponded to `<= 0.000685 nats`. Hard-codes `calibrated_reference_artifact_not_cosmic_law = true`. |
| 8 | `circuit_breaker.py` | Detects repeated state-hash cycles (`CYCLE_DETECTED`), stagnation streaks (`STAGNATION_ESCALATE`), the **Self-Copy Confidence Trap** (`SELF_COPY_CONFIDENCE_TRAP`: rising confidence with non-improving external score), and enforces monotonic `commit_or_keep`. | Halts multi-turn agent loops on repeated state-hash cycles, stagnation streaks, or rising confidence without improving external score. |

</details>

<details>
<summary>2. Quick start and CLI examples</summary>

## 2. Installation and Quick Start

Zero external dependencies. Requires only Python `3.10+`:

```bash
# Install locally with zero third-party runtime dependencies
pip install --no-deps .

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

</details>

<details>
<summary>3. Lyra-326M results on the RTX 4090</summary>

## 3. Live Hardware Dogfood (`luka0x12/Lyra-326M` on RTX 4090)

This section summarizes an external RTX 4090 GPU dogfood evaluating every tool in `centaur-toolkit` (`v0.2.0`) against an independent small open model family - `luka0x12/Lyra-326M-base` and `luka0x12/Lyra-326M-Instruct` (Apache-2.0 code, CC-BY-NC-4.0 weights; `326,160,384` parameters, `219/219` tensors pre/post SHA-256 identical, Cut-4b Toggle-OFF `0.0` KLD and `0` `uint16` diffs across `180` disjoint evaluation items per checkpoint; raw GPU inference scripts and power/evaluation JSON logs are external to this pure-Python package repository; peak RAM/VRAM footprints and per-arm wall-clock runtimes for these external dogfood runs are `[00]` unlogged here):

![Live RTX 4090 dogfood of Centaur Toolkit on luka0x12/Lyra-326M](docs/assets/lyra_326m_dogfood_rtx4090.png)

- **Self-copy confidence trap & Tool `#8` Circuit Breaker (`NOT YET FALSIFIED` on tested `Lyra-326M` runs):** Multi-turn retries echoing the model's own wrong answer inflated wrong-answer confidence by `+27.19 pp` on Base (`50.94% -> 78.13%`, `100.0%` persistence, accuracy falling `23.89% -> 5.56%` at `7.84x` tokens) and `+34.83 pp` on Instruct (`54.91% -> 89.74%`, `99.26%` persistence at `11.07x` tokens, `p = 0.000999`). `circuit_breaker.py` caught `100.0%` of runaway wrong loops with `0` false kills on valid recoveries in both verifier-backed and zero-oracle blind modes, cutting retry tokens by `48.67%` (Base) and `59.39%` (Instruct) while monotonic `commit_or_keep` blocked `95` Base and `9` Instruct regressions.
- **Wall-to-wall Standard Candle (`18.8-19.5 Hz` RTX 4090 power):** All six closed-book arms finished with net score `<= 0` (`NET_COLLAPSE`, infinite energy per net-correct answer). Pairing `Lyra-326M-Instruct` with `verified_ledger_core.py` (`closed_book_conflation = false`, `663` hash-chained audit entries, `INTEGRITY_OK`) flipped net score positive (`+26` net correct, `30` clean abstentions) at `97.00 J/net` gross (`87.53 J/net` above `4.92 W` cold idle; `71.94 J/net` above `13.03 W` warm post-run idle).
- **Honest `PKE` negative finding & threshold audit (`FALSIFIED`):** Direct closed-book accuracy was `23.89%` (Base) and `24.44%` (Instruct). Under the locked costing parameters (`d_total = 0.14`, `eta = 0.65`), the `BLUE` direct-answer ceiling required `p > 0.7846`, routing `180/180` items on both models to `HOLD_UNTIL_LEDGER` (`0.0000` net score, tying the matched-budget Cut-4a random abstainer, `p = 1.000`) - including `10/180` Base items in `(0.50, 0.695]` that were `10/10` accurate. Bubble-Edge Radar `TW4` independently confirmed a `60.71%` (`34/56`) false-green rate for naive confidence thresholding (`conf >= 0.65`, `kappa = 0.146`, `certifies_zero_unknowns = false`).

</details>

<details>
<summary>4. Invariants, license, credits and open questions</summary>

## 4. Epistemic Invariants, License, and Open-Science Credits

1. **Non-certification of unknowns:** Every Radar output hard-codes `certifies_zero_unknowns = false` and `absence_of_alarm_is_not_proof_of_completeness = true`. Passing all eight checks verifies internal consistency and tested failure boundaries only; unmodeled failure modes remain possible.
2. **Calibrated artifact, not cosmic law:** `Joules / Verified Net-Correct` hard-codes `calibrated_reference_artifact_not_cosmic_law = true`. It applies strictly to blind or procedural, net-scored (`+1/-1/0`), wall-to-wall power-integrated workloads.
3. **Small-team open-science anchor:** Cross-family Safe-KLD validation and the Section 3 hardware dogfood incorporate independent open-weights checkpoints from `luka0x12/Lyra-326M` (`Lyra-326M-base` and `Lyra-326M-Instruct`; Apache-2.0 code, CC-BY-NC-4.0 weights).
4. **License:** `centaur-toolkit` is released under `LicenseRef-Apache-2.0-WITH-MITNC-1.0` (`Apache-2.0` with `MITNC-1.0` Section 2 exclusion; see [LICENSE](LICENSE)).

---

*Never forget you are still human - eat, sleep, have fun, and touch grass.*

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) - pointers to earlier work or concrete counterexamples are welcome.*

</details>
