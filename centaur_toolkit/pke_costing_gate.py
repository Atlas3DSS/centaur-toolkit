#!/usr/bin/env python3
"""Tool 4: Dense Question/Answer/Accuracy/Quantization Costing & Foveated PKE Gate.

Pure Python stdlib engine preserving the complete verified decision-theoretic spine:
  1. Unified 5-action Bellman optimal stopping:
       {ANSWER, ABSTAIN, ASK_NOW, HOLD_UNTIL(trigger), LOOP_STEP (</think>)}
     with zero-signal procrastination kill, downstream blocked-agent cutoff N_hold*,
     untriggered rot cliff lambda_rot*, and T = 0 zero-horizon identity.
  2. Closed-form Prior-Knowledge Epistemic (PKE) interval inference-bound sandwich:
       GREEN  (CERTIFIED_HOLD_UNTIL)
       BLUE   (CERTIFIED_ACT_OR_ASK_NOW)
       ORANGE (AMBIGUITY_ZONE -> triggers Foveated Sensitivity Beam)
  3. Kink-aware Foveated Sensitivity Beam (`foveate_ambiguity`): ranks uncertain
     parameters across endpoints, midpoints, and interior piecewise-linear kinks
     (c_ask_0, c_ask_1) by |dV/dx_i| * delta_x_i / probe_cost_i so non-monotonic
     tent kinks never score zero leverage.
  4. Attention-saturation convex batch scheduler (`schedule_attention_batch`):
     exact urgency-loss Top-K* vs HOLD_UNTIL(fresh) split under convex fatigue.
  5. Question / MVQ Information-Theoretic Bounds (`mvq_information_bounds`):
     noiseless action-entropy floor H(A*), noisy channel floor H(A*)/(1 - H2(eps)),
     exact bare-1-bit vs parity-checked crossover band [eps_lo*, eps_hi*], and
     open-world Kolmogorov boundary.
  6. Accuracy & Quantization Costing (`accuracy_costing_curve`, `detect_quantization_pareto_knee`):
     optimal accuracy condition dC/da = L_err, internal asymptote vs external verification
     amortization N*, and quantization false-savings Pareto knee b*(tau).
"""
from __future__ import annotations

import math
from typing import Any, Sequence


SCHEMA = "centaur-pke-costing-gate-v2"


# =============================================================================
# 1. Exact 5-Action Optimal Stopping & Phase Cliffs
# =============================================================================


def abstention_threshold(reward: float, loss: float) -> float:
    """Exact Bayes-optimal abstention cutoff p* = L / (R + L)."""
    if reward <= 0.0 or loss <= 0.0:
        raise ValueError("reward and loss must be strictly positive")
    return float(loss) / (float(reward) + float(loss))


def evpi_binary(p: float, reward: float, loss: float) -> float:
    """Exact Expected Value of Perfect Information: min(p * R, (1 - p) * L)."""
    p_c = min(1.0, max(0.0, float(p)))
    return min(p_c * float(reward), (1.0 - p_c) * float(loss))


def immediate_three_action_value(
    p: float,
    reward: float,
    loss: float,
    c_ask_now: float,
) -> dict[str, Any]:
    """Exact 3-action immediate value over {ANSWER, ABSTAIN, ASK_NOW}."""
    p_c = min(1.0, max(0.0, float(p)))
    u_ans = p_c * float(reward) - (1.0 - p_c) * float(loss)
    u_abs = 0.0
    u_ask = p_c * float(reward) - float(c_ask_now)
    opts = {"ANSWER": u_ans, "ABSTAIN": u_abs, "ASK_NOW": u_ask}
    best_act = max(opts, key=lambda k: (opts[k], k))
    return {
        "u_answer": round(u_ans, 6),
        "u_abstain": u_abs,
        "u_ask_now": round(u_ask, 6),
        "v_no_info": round(max(u_ans, u_abs), 6),
        "evpi": round(evpi_binary(p_c, reward, loss), 6),
        "p_star_abstain": round(abstention_threshold(reward, loss), 6),
        "best_3act_value": round(opts[best_act], 6),
        "best_3act_action": best_act,
    }


def solve_bellman_5action_dp(
    *,
    p: float,
    reward: float,
    loss: float,
    c_ask_0: float,
    c_ask_future: float,
    eta: float,
    d_wait: float,
    n_blocked: int = 0,
    c_burn: float = 0.0,
    lambda_rot: float = 0.0,
    l_rot: float = 0.0,
    horizon: int = 4,
    allow_loop: bool = False,
    c_tok: float = 0.0,
    loop_p_max: float = 0.0,
    loop_rate: float = 0.0,
    loop_drift_closed_book: float = 0.0,
) -> dict[str, Any]:
    """Exact finite-horizon Bellman DP over all 5 stopping actions."""
    if horizon < 0:
        raise ValueError("horizon must be >= 0")
    p_c = min(1.0, max(0.0, float(p)))
    eta_c = min(1.0, max(0.0, float(eta)))
    lam_c = min(1.0, max(0.0, float(lambda_rot)))
    d_total = float(d_wait) + float(n_blocked) * float(c_burn) + lam_c * float(l_rot)
    zero_signal_blocked = (eta_c == 0.0) and (float(c_ask_future) >= float(c_ask_0)) and (d_total > 0.0)

    def _ask_cost(t: int) -> float:
        return float(c_ask_0) if t == 0 else float(c_ask_future)

    def _next_loop_p(p_cur: float) -> float:
        if loop_rate > 0.0 and loop_p_max > p_cur:
            return min(1.0, p_cur + (loop_p_max - p_cur) * (1.0 - math.exp(-loop_rate)))
        return min(1.0, max(0.0, p_cur + float(loop_drift_closed_book)))

    p_by_k: list[float] = [p_c]
    for _ in range(horizon + 1):
        p_by_k.append(_next_loop_p(p_by_k[-1]))

    memo: dict[tuple[int, int], tuple[float, str]] = {}

    def _dp(t: int, k_loop: int) -> tuple[float, str]:
        key = (t, k_loop)
        if key in memo:
            return memo[key]
        pk = p_by_k[k_loop]
        imm = immediate_three_action_value(pk, reward, loss, _ask_cost(t))
        best_val = float(imm["best_3act_value"])
        best_act = str(imm["best_3act_action"])
        if t < horizon:
            v_next_same, _ = _dp(t + 1, k_loop)
            q_hold = eta_c * (pk * float(reward)) + (1.0 - eta_c) * v_next_same - d_total
            if q_hold > best_val + 1e-12:
                best_val = q_hold
                best_act = "HOLD_UNTIL"
            if allow_loop:
                v_next_loop, _ = _dp(t + 1, k_loop + 1)
                q_loop = v_next_loop - float(c_tok)
                if q_loop > best_val + 1e-12:
                    best_val = q_loop
                    best_act = "LOOP_STEP"
        memo[key] = (best_val, best_act)
        return best_val, best_act

    v_opt, a_opt = _dp(0, 0)
    imm0 = immediate_three_action_value(p_c, reward, loss, c_ask_0)
    ev = float(imm0["evpi"])
    b_imm = float(imm0["best_3act_value"])

    if horizon == 0:
        delta_hold = 0.0
        delta_loop: float | None = 0.0
    else:
        v1_same, _ = _dp(1, 0)
        q_hold_0 = eta_c * (p_c * float(reward)) + (1.0 - eta_c) * v1_same - d_total
        delta_hold = q_hold_0 - b_imm
        if allow_loop:
            v1_loop, _ = _dp(1, 1)
            delta_loop = (v1_loop - float(c_tok)) - b_imm
        else:
            delta_loop = None

    b_hold_gross_1step = (
        eta_c * ev
        + (1.0 - eta_c) * max(0.0, ev - float(c_ask_future))
        - max(0.0, ev - float(c_ask_0))
        - float(d_wait)
    )
    b_pre_burn = b_hold_gross_1step - lam_c * float(l_rot)
    n_hold_star = (b_pre_burn / float(c_burn)) if float(c_burn) > 0.0 else None
    b_pre_rot = b_hold_gross_1step - float(n_blocked) * float(c_burn)
    lambda_rot_star = (b_pre_rot / float(l_rot)) if float(l_rot) > 0.0 else None

    return {
        "schema": SCHEMA,
        "optimal_action": a_opt,
        "optimal_value": round(v_opt, 6),
        "best_3act_action": imm0["best_3act_action"],
        "best_3act_value": round(b_imm, 6),
        "evpi": round(ev, 6),
        "delta_hold_vs_3act": round(delta_hold, 6),
        "delta_loop_vs_3act": round(delta_loop, 6) if delta_loop is not None else None,
        "d_total_per_step": round(d_total, 6),
        "zero_signal_procrastination_blocked": zero_signal_blocked,
        "n_hold_star_1step": round(n_hold_star, 4) if n_hold_star is not None else None,
        "lambda_rot_star_1step": round(lambda_rot_star, 5) if lambda_rot_star is not None else None,
    }


# =============================================================================
# 2. Closed-Form PKE Interval Sandwich (Green / Blue / Orange) & Kink-Aware Beam
# =============================================================================


def _delta_hold_1step(ev: float, eta_v: float, c_ask_0: float, c_ask_1: float, d_total: float) -> float:
    return (eta_v * ev + (1.0 - eta_v) * max(0.0, ev - c_ask_1) - d_total) - max(0.0, ev - c_ask_0)


def evaluate_pke_hold_gate(
    *,
    evpi_lo: float,
    evpi_hi: float,
    c_ask_0: float,
    c_ask_1_lo: float,
    c_ask_1_hi: float,
    eta_lo: float,
    eta_hi: float,
    d_total_lo: float,
    d_total_hi: float,
) -> dict[str, Any]:
    """Exact closed-form PKE traffic-light gate over coarse parameter intervals.

    Evaluates exact global extrema over the 4D interval box including piecewise-linear
    kinks at evpi in {c_ask_0, c_ask_1}:
      - GREEN  (CERTIFIED_HOLD_UNTIL):     LB > 0
      - BLUE   (CERTIFIED_ACT_OR_ASK_NOW): UB < 0
      - ORANGE (AMBIGUITY_ZONE):           LB <= 0 <= UB (foveate_ambiguity required)
    """
    if evpi_lo > evpi_hi or c_ask_1_lo > c_ask_1_hi or eta_lo > eta_hi or d_total_lo > d_total_hi:
        raise ValueError("All lower bounds must be <= corresponding upper bounds")

    cand_lb = [evpi_lo, evpi_hi]
    for kink in (c_ask_0, c_ask_1_hi):
        if evpi_lo < kink < evpi_hi:
            cand_lb.append(kink)
    lb_hold = min(_delta_hold_1step(ev, eta_lo, c_ask_0, c_ask_1_hi, d_total_hi) for ev in cand_lb)

    cand_ub = [evpi_lo, evpi_hi]
    for kink in (c_ask_0, c_ask_1_lo):
        if evpi_lo < kink < evpi_hi:
            cand_ub.append(kink)
    ub_hold = max(_delta_hold_1step(ev, eta_hi, c_ask_0, c_ask_1_lo, d_total_lo) for ev in cand_ub)

    if lb_hold > 0.0:
        zone, decision = "GREEN", "CERTIFIED_HOLD_UNTIL"
    elif ub_hold < 0.0:
        zone, decision = "BLUE", "CERTIFIED_ACT_OR_ASK_NOW"
    else:
        zone, decision = "ORANGE", "AMBIGUITY_ZONE"

    return {
        "schema": SCHEMA,
        "zone": zone,
        "decision": decision,
        "lb_hold": round(lb_hold, 6),
        "ub_hold": round(ub_hold, 6),
        "interval_width": round(ub_hold - lb_hold, 6),
        "is_certified": zone != "ORANGE",
        "needs_foveation": zone == "ORANGE",
    }


def evaluate_pke_loop_gate(
    *,
    g_lo: float,
    g_hi: float,
    c_tok_lo: float,
    c_tok_hi: float,
) -> dict[str, Any]:
    """Exact closed-form PKE gate for internal LOOP_STEP (</think> stop token)."""
    if g_lo > g_hi or c_tok_lo > c_tok_hi:
        raise ValueError("Loop lower bounds must be <= upper bounds")
    lb = g_lo - c_tok_hi
    ub = g_hi - c_tok_lo
    if lb > 0.0:
        zone, decision = "GREEN", "CERTIFIED_LOOP_STEP"
    elif ub < 0.0:
        zone, decision = "BLUE", "CERTIFIED_STOP_THINK"
    else:
        zone, decision = "ORANGE", "AMBIGUITY_ZONE"
    return {
        "schema": SCHEMA,
        "zone": zone,
        "decision": decision,
        "lb_net_loop": round(lb, 6),
        "ub_net_loop": round(ub, 6),
        "is_certified": zone != "ORANGE",
    }


def foveate_ambiguity(
    *,
    evpi_bounds: tuple[float, float],
    c_ask_0: float,
    c_ask_1_bounds: tuple[float, float],
    eta_bounds: tuple[float, float],
    d_total_bounds: tuple[float, float],
    probe_costs: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Kink-aware Foveated Sensitivity Beam for the Orange Ambiguity Zone.

    Evaluates each uncertain parameter across endpoints, midpoint, AND interior
    piecewise-linear kinks ({c_ask_0, c_ask_1}) so non-monotonic tent kinks
    (e.g. c_ask_0 < c_ask_1) never receive zero endpoint-only sensitivity.
    Ranks by leverage_per_cost = 0.5 * (max(V) - min(V)) / probe_cost_i and
    tracks exact interval shrinkage across [lo, mid, hi] pins.
    """
    base = evaluate_pke_hold_gate(
        evpi_lo=evpi_bounds[0],
        evpi_hi=evpi_bounds[1],
        c_ask_0=c_ask_0,
        c_ask_1_lo=c_ask_1_bounds[0],
        c_ask_1_hi=c_ask_1_bounds[1],
        eta_lo=eta_bounds[0],
        eta_hi=eta_bounds[1],
        d_total_lo=d_total_bounds[0],
        d_total_hi=d_total_bounds[1],
    )
    costs = {"evpi": 1.0, "eta": 1.0, "c_ask_1": 1.0, "d_total": 1.0, **(probe_costs or {})}
    boxes = {
        "evpi": (float(evpi_bounds[0]), float(evpi_bounds[1])),
        "eta": (float(eta_bounds[0]), float(eta_bounds[1])),
        "c_ask_1": (float(c_ask_1_bounds[0]), float(c_ask_1_bounds[1])),
        "d_total": (float(d_total_bounds[0]), float(d_total_bounds[1])),
    }
    mids = {k: 0.5 * (b[0] + b[1]) for k, b in boxes.items()}

    def _eval_at(override_key: str, override_val: float) -> float:
        vals = dict(mids)
        vals[override_key] = override_val
        return _delta_hold_1step(vals["evpi"], vals["eta"], c_ask_0, vals["c_ask_1"], vals["d_total"])

    def _gate_with_pin(pin_key: str, pin_val: float) -> dict[str, Any]:
        pinned = dict(boxes)
        pinned[pin_key] = (pin_val, pin_val)
        return evaluate_pke_hold_gate(
            evpi_lo=pinned["evpi"][0],
            evpi_hi=pinned["evpi"][1],
            c_ask_0=c_ask_0,
            c_ask_1_lo=pinned["c_ask_1"][0],
            c_ask_1_hi=pinned["c_ask_1"][1],
            eta_lo=pinned["eta"][0],
            eta_hi=pinned["eta"][1],
            d_total_lo=pinned["d_total"][0],
            d_total_hi=pinned["d_total"][1],
        )

    ranked: list[dict[str, Any]] = []
    for name, (lo, hi) in boxes.items():
        half_w = 0.5 * (hi - lo)
        pcost = float(costs.get(name, 1.0))
        if pcost <= 0.0:
            raise ValueError(f"probe_cost for {name!r} must be strictly positive")

        probe_pts = [lo, mids[name], hi]
        if name == "evpi":
            for kink in (c_ask_0, boxes["c_ask_1"][0], mids["c_ask_1"], boxes["c_ask_1"][1]):
                if lo < kink < hi:
                    probe_pts.append(kink)

        if half_w <= 1e-12:
            swing = 0.0
            sens = 0.0
        else:
            vals = [_eval_at(name, pt) for pt in probe_pts]
            swing = 0.5 * (max(vals) - min(vals))
            sens = swing / half_w
        leverage = swing / pcost

        gate_lo = _gate_with_pin(name, lo)
        gate_mid = _gate_with_pin(name, mids[name])
        gate_hi = _gate_with_pin(name, hi)
        min_post_w = min(gate_lo["interval_width"], gate_mid["interval_width"], gate_hi["interval_width"])
        width_reduction = max(0.0, base["interval_width"] - min_post_w)

        ranked.append(
            {
                "parameter": name,
                "bounds": [round(lo, 6), round(hi, 6)],
                "half_width": round(half_w, 6),
                "abs_dV_dx": round(sens, 6),
                "value_swing_half": round(swing, 6),
                "probe_cost": round(pcost, 6),
                "leverage_per_cost": round(leverage, 6),
                "max_interval_width_reduction": round(width_reduction, 6),
                "post_pin_midpoint_zone": gate_mid["zone"],
                "collapses_ambiguity_at_midpoint": gate_mid["is_certified"],
                "any_pin_certifies": any(g["is_certified"] for g in (gate_lo, gate_mid, gate_hi)),
            }
        )

    ranked.sort(
        key=lambda row: (
            -row["leverage_per_cost"],
            -row["max_interval_width_reduction"],
            row["parameter"],
        )
    )
    top = ranked[0]
    return {
        "schema": SCHEMA,
        "initial_gate": base,
        "recommended_mvq_target": top["parameter"] if base["needs_foveation"] else None,
        "top_leverage_per_cost": top["leverage_per_cost"],
        "post_pin_midpoint_zone": top["post_pin_midpoint_zone"],
        "collapses_ambiguity_at_midpoint": top["collapses_ambiguity_at_midpoint"],
        "ranked_parameters": ranked,
    }


# =============================================================================
# 3. Attention-Saturation Convex Top-K* Batch Scheduler
# =============================================================================


def schedule_attention_batch(
    evpis: Sequence[float],
    delays: Sequence[float],
    *,
    c_fresh: float = 1.2,
    alpha_convex: float = 0.75,
) -> dict[str, Any]:
    """Exact q/c Top-K* Ask-Now vs HOLD_UNTIL(fresh) scheduler under convex fatigue."""
    m = len(evpis)
    if m == 0 or len(delays) != m:
        raise ValueError("evpis and delays must be non-empty and equal length")

    ev_list = [float(x) for x in evpis]
    dl_list = [float(x) for x in delays]
    urg_gains = [ev - max(0.0, ev - c_fresh - dl) for ev, dl in zip(ev_list, dl_list)]
    order = sorted(range(m), key=lambda i: (-urg_gains[i], i))

    def _payoff(ask_set: set[int]) -> float:
        k = len(ask_set)
        c_tot = k * c_fresh + alpha_convex * (k * (k - 1) / 2.0)
        val_ask = sum(ev_list[i] for i in ask_set) - c_tot
        val_def = sum(max(0.0, ev_list[i] - c_fresh - dl_list[i]) for i in range(m) if i not in ask_set)
        return val_ask + val_def

    best_k = 0
    best_val = -math.inf
    for k in range(m + 1):
        val = _payoff(set(order[:k]))
        if val > best_val:
            best_val = val
            best_k = k

    ask_now = order[:best_k]
    hold_fresh = order[best_k:]
    pay_ask_all = _payoff(set(range(m)))
    pay_hold_all = _payoff(set())
    return {
        "schema": SCHEMA,
        "m_questions": m,
        "optimal_k_star": best_k,
        "ask_now_indices": ask_now,
        "hold_until_fresh_indices": hold_fresh,
        "optimal_payoff": round(best_val, 6),
        "ask_all_now_payoff": round(pay_ask_all, 6),
        "hold_all_payoff": round(pay_hold_all, 6),
        "gain_vs_ask_all": round(best_val - pay_ask_all, 6),
        "gain_vs_hold_all": round(best_val - pay_hold_all, 6),
    }


# =============================================================================
# 4. Question / MVQ Information-Theoretic Bounds
# =============================================================================


def binary_entropy_bits(q: float) -> float:
    """Exact binary Shannon entropy H2(q) in bits."""
    if q < 0.0 or q > 1.0:
        raise ValueError("Probability q must lie in [0, 1]")
    if q == 0.0 or q == 1.0:
        return 0.0
    return -(q * math.log2(q) + (1.0 - q) * math.log2(1.0 - q))


def action_entropy_bits(action_probs: Sequence[float]) -> float:
    """Exact Shannon entropy H(A*) in bits over optimal action probabilities."""
    probs = [float(p) for p in action_probs]
    if not probs or any(p < 0.0 for p in probs):
        raise ValueError("action_probs must be non-empty and non-negative")
    total = sum(probs)
    if abs(total - 1.0) > 1e-6:
        raise ValueError("action_probs must sum to 1.0")
    return -sum(p * math.log2(p) for p in probs if p > 0.0)


def mvq_information_bounds(
    *,
    action_probs: Sequence[float],
    channel_noise_eps: float = 0.0,
    c_bare: float = 1.0,
    c_parity: float = 1.35,
    l_misread: float = 10.0,
    parity_error_fn: str = "repetition3",
) -> dict[str, Any]:
    """Minimal Viable Question (MVQ) entropy floor + noisy channel & parity band.

    - Noiseless floor: H(A*) bits (0 if optimal action is already deterministic).
    - Noisy binary symmetric channel capacity: C(eps) = 1 - H2(eps),
      so noisy question floor rises to H(A*) / (1 - H2(eps)).
    - Bare 1-bit vs parity-checked (yes/no + witness) crossover band:
      under repetition-3 majority decoding (3*eps^2 - 2*eps^3), error reduction
      peaks at eps = 0.211325 and vanishes at eps = 0.5, yielding an exact
      intermediate band eps in (eps_lo*, eps_hi*) where parity beats bare 1-bit.
    """
    if not (0.0 <= channel_noise_eps < 0.5):
        raise ValueError("channel_noise_eps must lie in [0.0, 0.5)")
    if l_misread <= 0.0:
        raise ValueError("l_misread must be strictly positive")

    h_action = action_entropy_bits(action_probs)
    h2_eps = binary_entropy_bits(channel_noise_eps)
    capacity = 1.0 - h2_eps
    noisy_floor = h_action / capacity

    def _eps_par(e: float) -> float:
        if parity_error_fn == "witness_quadratic":
            return e * e
        return 3.0 * (e ** 2) - 2.0 * (e ** 3)

    cost_bare = c_bare + channel_noise_eps * l_misread
    cost_parity = c_parity + _eps_par(channel_noise_eps) * l_misread

    crossover_lo: float | None = None
    crossover_hi: float | None = None
    delta_cost = c_parity - c_bare

    def _adv(e: float) -> float:
        return (e - _eps_par(e)) * l_misread - delta_cost

    if delta_cost <= 0.0:
        crossover_lo = 0.0
        crossover_hi = 0.5
    else:
        peak_e = 0.5 * (1.0 - 1.0 / math.sqrt(3.0)) if parity_error_fn != "witness_quadratic" else 0.499999
        if _adv(peak_e) >= 0.0:
            lo, hi = 0.0, peak_e
            for _ in range(60):
                mid = 0.5 * (lo + hi)
                if _adv(mid) >= 0.0:
                    hi = mid
                else:
                    lo = mid
            crossover_lo = round(0.5 * (lo + hi), 6)
            if parity_error_fn == "witness_quadratic":
                crossover_hi = 0.5
            else:
                lo2, hi2 = peak_e, 0.5
                for _ in range(60):
                    mid2 = 0.5 * (lo2 + hi2)
                    if _adv(mid2) >= 0.0:
                        lo2 = mid2
                    else:
                        hi2 = mid2
                crossover_hi = round(0.5 * (lo2 + hi2), 6)

    return {
        "schema": SCHEMA,
        "action_entropy_noiseless_bits": round(h_action, 6),
        "zero_question_regime": h_action <= 1e-12,
        "channel_noise_eps": round(channel_noise_eps, 6),
        "channel_capacity_bits": round(capacity, 6),
        "noisy_question_floor_bits": round(noisy_floor, 6),
        "bare_1bit_expected_cost": round(cost_bare, 6),
        "parity_checked_expected_cost": round(cost_parity, 6),
        "recommended_protocol": "PARITY_CHECKED_WITNESS" if cost_parity < cost_bare else "BARE_1BIT_MVQ",
        "parity_crossover_eps_star": crossover_lo,
        "parity_crossover_band": [crossover_lo, crossover_hi] if crossover_lo is not None else None,
        "open_world_kolmogorov_boundary": "uncomputable_global_minimum_bounds_only",
    }


# =============================================================================
# 5. Accuracy Costing (dC/da = L_err, Asymptote vs Amortization N*) & Quant Knee
# =============================================================================


def accuracy_costing_curve(
    *,
    l_err: float,
    c0_internal: float = 1.0,
    a_asymptote: float = 0.90,
    gamma: float = 1.5,
    c_audit_external: float = 20.0,
    c_tap_external: float = 0.05,
    c_internal_reverify: float = 6.45,
    n_reuses: int = 10,
) -> dict[str, Any]:
    """Exact optimal verifiable accuracy dC/da = L_err & external amortization N*."""
    if l_err <= 0.0 or c0_internal <= 0.0 or not (0.0 < a_asymptote <= 1.0) or gamma <= 0.0:
        raise ValueError("Invalid positive cost/asymptote parameters")
    if n_reuses < 1:
        raise ValueError("n_reuses must be >= 1")

    gap = (c0_internal * gamma / l_err) ** (1.0 / (gamma + 1.0))
    a_star = max(0.0, a_asymptote - gap)
    cost_at_a_star = c0_internal / ((a_asymptote - a_star) ** gamma)
    mc_at_a_star = c0_internal * gamma / ((a_asymptote - a_star) ** (gamma + 1.0))

    denom = c_internal_reverify - c_tap_external
    n_star = (c_audit_external / denom) if denom > 0.0 else None
    ext_amortized = (c_audit_external / n_reuses) + c_tap_external

    return {
        "schema": SCHEMA,
        "l_err": round(l_err, 6),
        "a_asymptote_internal": round(a_asymptote, 6),
        "optimal_internal_accuracy_a_star": round(a_star, 6),
        "internal_cost_at_a_star": round(cost_at_a_star, 6),
        "marginal_cost_dC_da_at_a_star": round(mc_at_a_star, 6),
        "hits_vertical_asymptote_below_100pct": a_asymptote < 1.0,
        "external_amortized_cost_per_use": round(ext_amortized, 6),
        "amortization_threshold_n_star": round(n_star, 4) if n_star is not None else None,
        "external_verification_wins_at_n": (n_star is not None) and (n_reuses > n_star),
    }


def detect_quantization_pareto_knee(
    operating_points: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Detect quantization false-savings Pareto knee b*(tau) in Joules / Net-Correct."""
    if len(operating_points) < 2:
        raise ValueError("Need at least 2 operating points to detect a quantization knee")

    evaluated: list[dict[str, Any]] = []
    for pt in operating_points:
        watts = float(pt["watts"])
        tps = float(pt["tok_per_s"])
        n_tok = float(pt["tokens_per_task"])
        net_acc = float(pt["net_accuracy"])
        if tps <= 0.0 or watts < 0.0 or n_tok <= 0.0:
            raise ValueError("watts >= 0, tok_per_s > 0, tokens_per_task > 0 required")
        j_per_tok = watts / tps
        j_per_task = j_per_tok * n_tok
        j_per_net = (j_per_task / net_acc) if net_acc > 0.0 else math.inf
        evaluated.append(
            {
                "name": str(pt["name"]),
                "bits": float(pt["bits"]),
                "joules_per_token": round(j_per_tok, 6),
                "joules_per_task": round(j_per_task, 6),
                "net_accuracy": round(net_acc, 6),
                "joules_per_net_correct": round(j_per_net, 6) if math.isfinite(j_per_net) else None,
                "collapsed": not math.isfinite(j_per_net),
            }
        )

    ordered = sorted(evaluated, key=lambda r: -r["bits"])
    finite_pts = [r for r in ordered if not r["collapsed"]]
    if not finite_pts:
        return {
            "schema": SCHEMA,
            "knee_point": None,
            "knee_bits_b_star": None,
            "false_savings_reversals": [r["name"] for r in ordered],
            "has_false_savings_reversal": True,
            "operating_points": ordered,
        }

    best = min(finite_pts, key=lambda r: float(r["joules_per_net_correct"]))
    best_j = float(best["joules_per_net_correct"])
    reversals = [
        r["name"]
        for r in ordered
        if r["bits"] < best["bits"] and (r["collapsed"] or float(r["joules_per_net_correct"]) > best_j)
    ]
    return {
        "schema": SCHEMA,
        "knee_point": best["name"],
        "knee_bits_b_star": best["bits"],
        "min_joules_per_net_correct": best_j,
        "false_savings_reversals": reversals,
        "has_false_savings_reversal": len(reversals) > 0,
        "operating_points": ordered,
    }
