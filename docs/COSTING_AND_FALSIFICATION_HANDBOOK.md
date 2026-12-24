# Centaur Toolkit v0.2 — Costing and Falsification Handbook

This handbook preserves the complete verified equations, phase boundaries, failure-mode catches, and operational guardrails implemented in Centaur Toolkit v0.2. Every boundary below is grounded in external machine-checked Lean 4.36.0 proofs (archived separately; `.lean` sources are not bundled in this pure-Python checkout) or audited empirical benchmarks, with scope limitations stated explicitly.

---

## 1. The 4-Cut Falsification Scalpel and Pre-Registration Seals

Verification fails whenever the test apparatus can be gamed by a weak proxy or edited after inspecting results. Tools `seal_prereg.py` and `scalpel_4cut.py` enforce four structural cuts ahead of any costly claim:

1. **Pre-Execution Cryptographic Seal (`seal_prereg.py`):** Freeze protocol thresholds and source files with SHA-256 digests and an explicit UTC lock timestamp before launching compute. Post-run verification fails closed on any byte mutation, missing locked file, tampered manifest digest, or result timestamp predating the seal.
2. **Cut 1 — Exact Paired Non-Parametric Tests:** Replace Gaussian normality assumptions with exact two-sided paired sign-flip permutations (`B >= 1,000` plus bootstrap 95% CI) for continuous metrics and exact two-sided binomial McNemar tests (`math.comb` over discordant pairs) for binary pass/fail outcomes.
3. **Cut 4a — Adversarial & Matched-Budget Decoys:** Before trusting a verifier or learned controller, require it to reject planted proxy-gaming decoys (`FAIL_CLOSED`) and beat a matched-rate / matched-budget random decoy.
   - *Audited catch (Abstention Mirage):* On blind `AA-Omniscience-Public-v1.1` (`300` items under `+1/-1/0` scoring), comparing learned abstention heads against stock `Qwen3.5-0.8B` (`3.33%` acc, `-91.33` Net Score) and `Qwen3.5-4B` (`6.67%` acc, `-82.33` Net Score) created an apparent `+82` to `+91` gain. A matched-rate random abstainer decoy matched both heads identically (`p = 1.000`), falsifying both controllers because abstaining on every item is Bayes-optimal whenever `P(correct) < 0.50`.
   - *Audited catch (Norm-Preserving Subspace Reflection):* A norm-preserving orthogonal reflection tricked scalar norm monitors (`drift < 6e-5`) while collapsing live generation (`KLD > 10.6 nats`); Cut-4a caught it fail-closed.
4. **Cut 4b — Toggle-OFF Identity, Weight SHA-256, and `OPS_CENSORED` Hygiene:** Verify exact zero-drift (`max_abs_diff == 0.0`, zero `uint16` logit or weight diffs) when an intervention is switched off, and isolate hardware/OOM/timeout/cavitation aborts into `OPS_CENSORED` instead of contaminating `SCIENTIFIC_FALSIFIED`.

---

## 2. Layer-2 Bubble-Edge Radar (`TW1`–`TW4`)

Unit tests check known hypotheses inside the model's assumptions. Tool `radar_wrapper.py` runs four orthogonal outside-bubble anomaly tripwires, each hard-coding `certifies_zero_unknowns = false` and `absence_of_alarm_is_not_proof_of_completeness = true`:

| Tripwire | Mathematical Estimator | Alarm Condition | What Hidden Failure It Exposes |
| :--- | :--- | :--- | :--- |
| `TW1` Good-Turing | Missing mass `M_0 = N_1 / N`, Wilson & bootstrap 95% CI, bias-corrected Chao1 `S_obs + N_1(N_1 - 1) / (2(N_2 + 1))` | `M_0 > threshold` (`0.05` default) | Unseen tail failure archetypes still arriving; sampling has not closed the open frontier. |
| `TW2` Neptune Residuals | Lag-1 autocorrelation + per-covariate Spearman `rho` + nonlinear Kruskal-Wallis `H` & binned MI | Any test `p < alpha_fwer / n_tests` (Bonferroni) | Systematic unmodeled bias hiding in residuals against length, batch order, domain, or scale. |
| `TW3` Variance Excess | Bit-parity (`sigma_0 = 0`), chi-square (`df * s^2 / sigma_0^2`), or baseline `F`-ratio | Non-zero bit mismatch or excess variance (`p < 0.01`) | Non-determinism, multi-thread race conditions, or hidden stateful cache contamination. |
| `TW4` Instrument Disagreement | Binary disagreement rate, false-green rate `P(B = 0 | A = 1)`, Cohen's `kappa`, continuous Spearman `rho` | Disagreement `> 5%`, `kappa < 0.60`, or `rho < 0.50` | Fast proxy metrics giving green lights while real downstream tasks fail (`76.04%` naive deferral false-green; `84.75%` `0.10 nat` KLD false-green). |

---

## 3. Unified 5-Action Optimal Stopping and the PKE Decision Gate

Every epistemic decision with belief `p in [0, 1]`, correct reward `R > 0`, wrong-answer loss `L > 0`, abstention threshold `p* = L / (R + L)`, and `EVPI(p) = min(p * R, (1 - p) * L)` selects among five actions (`pke_costing_gate.py`):

1. **`ANSWER`:** Immediate expected payoff `p * R - (1 - p) * L`.
2. **`ABSTAIN`:** Immediate payoff `0` (strictly beats `ANSWER` whenever `p < p*`).
3. **`ASK_NOW`:** Pay immediate interruption cost `c_ask(0)` to resolve truth externally, earning `p * R - c_ask(0)` (`EVPI(p) - c_ask(0)` above `max(0, U_ans)`).
4. **`HOLD_UNTIL(trigger)` (External Deferral):** Wait for an external free signal arriving at rate `eta in [0, 1]` and/or lower future ask cost `c_ask(1) < c_ask(0)` while paying per-step delay cost:

```text
D_total = d_wait + N_blocked * c_burn + lambda_rot * L_rot
```

5. **`LOOP_STEP (</think>)` (Internal Compute Looping):** Adds zero external information (`I_ext = 0`); pays token cost `c_tok` per step to shift posterior `p_t -> p_{t+1}` via latent computation.

Continue holding or looping strictly when `E[Delta_V_next] > c_step + d_wait`. Six exact phase laws govern this decision space (externally checked by 20 Lean 4.36.0 theorems; `.lean` proof sources are external to this pure-Python checkout and not re-checked by `centaur-kit`):

| Phase Law | Exact Closed-Form Condition | Calibrated Reference & Failure Catch |
| :--- | :--- | :--- |
| Zero-Signal Procrastination Kill | If `eta = 0`, `c_ask(1) >= c_ask(0)`, `D_total > 0`, then `delta_hold < 0` strictly. | Killed `60/60` (`100%`) zero-signal cells (`p = 0.000999`). Waiting without arriving signal or cheaper future ask is pure loss. |
| Downstream Fleet-Burn Cutoff `N_hold*` | `N_hold* = (B_hold_gross - lambda_rot * L_rot) / c_burn` | At `eta = 0.65`, `N_hold* = 8.0` blocked agents (`46/81` cells win, `35/81` lose). Also killed immediately in high-lag emergencies (`-5.701`) and low-loss reversible tasks (`-0.435`). |
| Untriggered Rot Cliff `lambda_rot*` | `lambda_rot* = (B_hold_gross - N_blocked * c_burn) / L_rot` | Exact cliff `lambda_rot* = 18.67%`. Untriggered deferral above `18.67%` converts silently into failure-omission harm (`-4.53` at `50%` rot); a hard wake trigger (`lambda_rot = 0`) rescues `+6.64`. |
| Attention-Saturation Top-`K*` (`q/c`) | Defer question `k` iff congestion surcharge `m_k - c_fresh > u_k - v_defer_k`; rank by descending urgency loss `u_k - v_defer_k`. | Across `M = 12` simultaneous questions (`400` batches), mean `K* = 4.025` yields `38.01` vs. Ask-All `5.30`, Hold-All `28.93`, and matched-rate Random-Defer `32.85` (`p = 0.000999`). |
| Zero-Horizon Identity (`T = 0`) | `V_5action(T = 0) == V_3action` identically. | Exact `0.0` drift positive control (Cut-4b). |
| Internal `</think>` vs. External Tap | Stop `</think>` when `g(p_t) <= c_tok`; on closed-book unmemorized facts `g <= 0` forces `t* = 0`. | Closed-book facts (`p_0 = 6.67%`) optimize at `t* = 0` with external lookup winning `+10.26` (`p = 0.000999`). Composable code (`p_0 = 16.67%`) peaks at `t* = 7` (`+2.77`, beating `t = 0` by `+2.72`, `p = 0.000999`). |

### Closed-Form PKE Traffic-Light Sandwich (`evaluate_pke_hold_gate`)

Given only coarse prior intervals `[evpi_lo, evpi_hi]`, `[c_ask_1_lo, c_ask_1_hi]`, `[eta_lo, eta_hi]`, and `[d_total_lo, d_total_hi]`, piecewise-linear geometry guarantees exact global extrema over endpoints and internal kinks `evpi in {c_ask_0, c_ask_1}`:

- **GREEN (`CERTIFIED_HOLD_UNTIL`):** Pessimistic lower bound `LB_hold > 0`. Holding is optimal within the supplied 5-action DP cost model without knowing exact point parameters inside the declared intervals.
- **BLUE (`CERTIFIED_ACT_OR_ASK_NOW`):** Optimistic upper bound `UB_hold < 0`. Immediate 3-action execution is optimal within the supplied 5-action DP cost model inside the declared intervals.
- **ORANGE (`AMBIGUITY_ZONE`):** `LB_hold <= 0 <= UB_hold`. Coarse priors cannot decide; live measurement or foveated probing is mandatory.

Across `400` sampled instances, certified `GREEN`/`BLUE` decisions achieved `100.0%` agreement and `0.00000` regret against both 1-step and 4-step Bellman DP. Certified coverage dropped from `96.5%` at `+/-5%` priors (`3.5%` Orange) and `84.75%` at `+/-15%` (`15.25%` Orange) to `42.0%` at `+/-50%` priors (`58.0%` Orange).

---

## 4. Kink-Aware Foveated Sensitivity Beam and Minimal Viable Question (`MVQ`) Bounds

### Kink-Aware Foveated Sensitivity Beam (`foveate_ambiguity`)

When the PKE gate flashes `ORANGE`, paying to measure every uncertain parameter wastes human attention and compute. Instead, evaluate each uncertain variable `x_i in [lo_i, hi_i]` across its endpoints, midpoint, AND interior piecewise-linear kinks (`c_ask_0`, `c_ask_1`) so non-monotonic tent kinks (when `c_ask_0 < c_ask_1`) never get zero endpoint-only sensitivity. Rank by leverage per unit probe cost `c_i > 0`:

```text
leverage_i = 0.5 * (max_{x in S_i} V(x) - min_{x in S_i} V(x)) / c_i
```

Aim a single narrow probe (one 1-bit MVQ, one Verified Ledger tap, or one targeted check) at `argmax_i leverage_i`, breaking ties by maximum interval width shrinkage across `[lo, mid, hi]`, then re-evaluate whether `ORANGE` collapses into `GREEN` or `BLUE`. Guard peripheral blindspots with Layer-2 Radar (for example, `96`-bit Walsh-Hadamard key truncation left a 32-D nullspace blindspot cured only by switching to full `128`-bit sign fingerprints).

### Information-Theoretic Question Bounds (`mvq_information_bounds`)

1. **Closed-problem noiseless floor:** Let `A*` be the optimal action random variable with distribution `{p_a}`. The hard noiseless minimum expected question count is **decision/action entropy**, not full state entropy:

```text
H(A*) = - sum_a p_a * log2(p_a)   (bits)
```

If no possible answer flips the optimal action (`H(A*) = 0`), the optimal question count is `0`. Stop asking immediately once marginal decision gain satisfies `Delta_V(q) <= c_ask`.

2. **Noisy-channel floor:** Under a binary symmetric misunderstanding error rate `eps in [0, 0.5)`, channel capacity shrinks to `1 - H_2(eps)` where `H_2(eps) = -eps*log2(eps) - (1-eps)*log2(1-eps)`. The expected question floor rises to:

```text
Q_min(eps) = H(A*) / (1 - H_2(eps))
```

3. **Bare 1-bit vs. Parity-Checked Redundancy Crossover Band (`[eps_lo*, eps_hi*]`):** While a bare 1-bit yes/no split aligned to the decision boundary is minimal at `eps = 0`, human or LLM misread noise `eps > 0` incurs error loss `eps * L_misread`. Adding a short witness or parity check raises question cost from `c_bare` to `c_parity` while changing effective error to `eps_par(eps)`. Parity beats bare 1-bit whenever:

```text
c_parity + eps_par(eps) * L_misread < c_bare + eps * L_misread
```

Under independent witness checking (`eps_par = eps^2`), error reduction increases throughout `(0, 0.5)` so parity wins on `(eps_lo*, 0.5)`. Under 3-vote majority redundancy (`eps_par = 3*eps^2 - 2*eps^3`), error reduction `eps - eps_par(eps)` peaks at `eps = 0.211325` and returns to `0` at `eps = 0.50`, creating a bounded intermediate crossover band `eps in (eps_lo*, eps_hi*)` (at extreme noise near `0.50`, 3-vote redundancy loses its advantage and `mvq_information_bounds` returns `BARE_1BIT_MVQ`).

4. **Open-world boundary:** In open-ended environments without a fixed prior distribution over hypotheses, the global shortest question sequence is uncomputable (Kolmogorov complexity). Only empirical upper bounds and model-class lower bounds exist.

---

## 5. Standard-Candle Energy, Accuracy Costing, Quantization Knees, and Safe-KLD

### Standard Candle: `Joules / Verified Net-Correct` (`standard_candle_energy.py`)

Raw `tok/s` ignores both error rate and wasted reasoning length. Integrating wall-to-wall power `P(t)` over strict `+1 / -1 / 0` net-scored tasks (`net_correct = n_correct - n_wrong`, `NetAcc = net_correct / n_total`) yields the exact physical energy cost per verified net-correct decision:

```text
E_candle = (P_avg / tok_per_s) * N_tokens / NetAcc = E_total_joules / (n_correct - n_wrong)
```

- **Net-collapse divergence:** Whenever `n_correct <= n_wrong`, `E_candle -> infinity` (`NET_COLLAPSE_INFINITE_COST`), capturing the reality that confident wrong answers destroy net utility while burning real watt-hours.
- **Thinking-Token Double Tax:** Extended reasoning traces pay a multiplicative penalty — both higher `N_tokens` and lower multi-token speculative draft acceptance (measured empirically dropping from `70.2%` to `47.7%`, and reaching `3.404x` at `2x` tokens if draft acceptance drops to `0%`), inflating effective wall-to-wall energy by `(N_think / N_base) * ((1 + a_base) / (1 + a_think))` for all `a_think >= 0.0`.
- **Physical context & honest scope boundary:** Comparing `J / token` against the room-temperature Landauer limit (`k_B * T * ln(2) = 2.87e-21 J/bit` at `300 K`) and off-chip HBM movement (`~5 pJ/bit`) anchors engineering scale, while hard-coding `calibrated_reference_artifact_not_cosmic_law = true`. Unlike a physical constant, a Standard Candle is valid strictly on blind or procedural, net-scored, wall-to-wall power-integrated workloads.

### Costing Verifiable Accuracy (`accuracy_costing_curve`)

For convex internal scaling cost `C_int(a) = c_0 / (a_asymptote - a)^gamma` facing per-error deployment loss `L_err`, optimal internal accuracy `a*` sits where marginal cost equals marginal error reduction:

```text
dC_int / da (a*) = L_err   ==>   a* = max(0, a_asymptote - (c_0 * gamma / L_err)^(1 / (gamma + 1)))
```

Chasing `100%` accuracy on low-stakes tasks wastes exponential energy. Worse, on unmemorized closed-book facts, pure internal scaling hits a vertical asymptote (`a_asymptote < 1`, infinite `J / +1 pp`). Attaching an external deterministic verifier (`Verified Ledger`, Python interpreter, or Lean typechecker) jumps to a millijoule verification curve with per-use cost `c_audit / N + c_tap`, strictly beating repeated internal verification once fleet reuses exceed the exact amortization threshold:

```text
N* = c_audit / (c_internal_reverify - c_tap)
```

In audited inverse-infohazard sweeps, verified failure-ledger sharing crossed dominance at `N* = 3.1334` searchers (saving `+822.20` cascade loss at `N = 100`), while coordinated `HOLD_UNTIL(patch)` flipped unpatched disclosure harm from `-989.14` to `+188.24` (`+1,177.39` real-options gain).

### Quantization False-Savings Pareto Knee (`detect_quantization_pareto_knee`)

Lowering bit precision reduces `Joules / token` monotonically, but reduces `Joules / Verified Net-Correct` only above the task precision knee `b*(tau)`. Below `b*(tau)` — or under naive static prose-calibrated expert cleaving that wiped code pass rates `4/24 -> 0/24` while full-expert `INT4` preserved `5/24` — collapsing `NetAcc` or rising retry loops reverse energy per verified answer sharply upward (`FALSE_SAVINGS_REVERSAL`).

### Cross-Family `TW4` Safe-KLD Ceiling and Absorbing Markov Cascade (`evaluate_safe_kld_gate`)

Over `n = 88` live paired single-step and 24-token greedy operating points on `Qwen3.5-0.8B` and `Qwen3.5-4B`, live token survival obeys the zero-free-parameter absorbing Markov first-passage cascade over single-step top-1 flip rate `p_err` with `RMSE = 0.04383` (`R^2 = 0.98266`), beating naive non-cascading intuition (`1 - p_err`, `RMSE = 0.39615`) by `9.039x`:

```text
M_absorb(p_err, H) = (1 / H) * sum_{t=1}^{H} (1 - p_err)^t
S_iid(p_err, H)    = (1 - p_err)^H
p_err(KLD)         = 1 - exp(-0.553442 * KLD^0.622910)
```

Across the broader `n = 111` cross-family corpus (`88` live `Qwen3.5-0.8B/4B` + `23` audited `luka0x12/Lyra-326M` Base and Instruct points), rank correlation is Spearman `rho = 0.97081` (`p = 0.000999`), and a conventional `0.10 nat` single-step KLD gate produces an `84.75%` false-green rate (`50/59`) for `< 90%` live 24-token agreement and `71.19%` (`42/59`) for `< 80%`. Preserving `>= 90%` live 24-token parity across all `111` cross-family points requires enforcing the strict ceiling `tau_kld*(>=90%) <= 0.000685 nats` (`146x` stricter than `0.10 nats`; first failure observed at `0.000834 nats`).

---

## 6. Verified Ledger Monotonicity and Audit Hygiene

Tool `verified_ledger_core.py` enforces two operational contracts in SQLite:

1. **Monotonic Commit-or-Keep with Full Audit-Chain Replay:** Retries are proposals, never automatic replacements. A candidate advances the verified head only when `invariants_ok` is true and `metric` improves (or holds); failed or regressed candidates are stored as hash-chained tombstones. `verify_integrity()` re-hashes every CAS blob, validates every link in `audit_chain` from genesis (`"0" * 64`), and replays all `COMMIT`, `HOLD_UNTIL_ENQUEUE`, and `HOLD_UNTIL_RESOLVED` rows to verify that both `heads` and `wake_queue` match the hash-chained history exactly (blocking direct SQLite tombstone-head swaps and out-of-band queue mutations).
2. **Triggered Wake Queues:** `enqueue_hold_trigger()` rejects empty wake conditions (`ValueError`), forcing every deferred item to carry both an explicit external trigger and a `max_rot_deadline_utc` backstop.

Tool `audit_hygiene.py` enforces zero `# pragma: no cover` comments via Python's `tokenize` stream, strict AST + `trace` line coverage (`>= 90.0%`), raw PNG chunk parsing (`tEXt`, `zTXt`, and compressed/uncompressed `iTXt` via `zlib.decompress`) alongside code/Markdown/JSON/log leak scanning, and anti-slop prose checks.

---

## 7. Domain-Agnostic Bad-Loop Circuit Breaker (`circuit_breaker.py`)

Autonomous iterative agents fail in three repeatable ways when left to retry without an external stopping guard:

1. **Repeated State-Hash Cycles (`CYCLE_DETECTED`):** Re-visiting an exact canonical state hash previously attempted indicates an oscillation or dead-end retry loop; halt immediately instead of burning tokens on identical retries.
2. **Stagnation Streaks (`STAGNATION_ESCALATE`):** After `max_stagnant` (default `2`) consecutive attempts with `delta_score <= min_improve` (or failed invariants/truncations), escalate to a stronger verifier or human decision rather than iterating blindly.
3. **Self-Copy Confidence Trap (`SELF_COPY_CONFIDENCE_TRAP`):** In multi-turn text self-refinement without external verification, models copy their own earlier claims and drive reported confidence upward while actual ground-truth accuracy stays flat or falls. Whenever `confidence_delta >= conf_jump_threshold` (`0.15` default) while verified external `delta_score <= 0.0`, trip fail-closed (`HALT_ESCALATE`, exit code `2`) and demand an external check.
4. **Monotonic Commit-or-Keep (`commit_or_keep`):** Never replace a verified prior state with a candidate that fails hard invariants, is truncated/empty, or regresses in verified score (`KEEP_PRIOR`, exit code `2`).
