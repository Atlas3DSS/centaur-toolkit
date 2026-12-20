#!/usr/bin/env python3
"""Choose when to answer, abstain, ask, wait or run another step.

The finite-horizon Bellman solver compares five actions. The Prior-Knowledge
Epistemic (PKE) gates bound the value of waiting or looping over uncertain
inputs. Sensitivity analysis prioritizes measurements when those bounds
straddle zero.

The remaining functions schedule batches of questions, bound question length
and compare the costs of accuracy, verification and quantization.
"""

from __future__ import annotations

import math
from typing import Any, Sequence

SCHEMA = "centaur-pke-costing-gate-v2"


# =============================================================================
# 1. Exact 5-Action Optimal Stopping & Phase Cliffs
# =============================================================================


def abstention_threshold(reward: float, loss: float) -> float:
    """Find the break-even probability for answering versus abstaining.

    Args:
        reward: Reward for a correct answer.
        loss: Loss for an incorrect answer.

    Returns:
        Probability loss / (reward + loss).

    Raises:
        ValueError: Either payoff magnitude is nonpositive.
    """
    if reward <= 0.0 or loss <= 0.0:
        raise ValueError("reward and loss must be strictly positive")
    return float(loss) / (float(reward) + float(loss))


def evpi_binary(p: float, reward: float, loss: float) -> float:
    """Compute the expected value of perfect information.

    Args:
        p: Prior probability of a correct answer, clipped to [0, 1].
        reward: Reward for a correct answer.
        loss: Loss for an incorrect answer.

    Returns:
        The smaller of p times reward and (1 - p) times loss.
    """
    p_c = min(1.0, max(0.0, float(p)))
    return min(p_c * float(reward), (1.0 - p_c) * float(loss))


def immediate_three_action_value(
    p: float,
    reward: float,
    loss: float,
    c_ask_now: float,
) -> dict[str, Any]:
    """Compare answering, abstaining and asking immediately.

    Args:
        p: Prior probability of a correct answer, clipped to [0, 1].
        reward: Reward for a correct answer.
        loss: Loss for an incorrect answer.
        c_ask_now: Cost of obtaining perfect information now.

    Returns:
        Utilities, best immediate action and value, information value and
        abstention threshold.

    Raises:
        ValueError: Reward or loss is nonpositive.
    """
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
    """Solve the finite-horizon decision problem by backward induction.

    At horizon zero the solver chooses among ANSWER, ABSTAIN and ASK_NOW.
    Earlier steps can also choose HOLD_UNTIL and, if enabled, LOOP_STEP.

    Args:
        p: Prior probability of a correct answer, clipped to [0, 1].
        reward: Reward for a correct answer.
        loss: Loss for an incorrect answer.
        c_ask_0: Cost of asking at step zero.
        c_ask_future: Cost of asking at later steps.
        eta: Chance that a wait supplies perfect information.
        d_wait: Direct cost of one wait.
        n_blocked: Number of agents blocked by a wait.
        c_burn: Cost per blocked agent per step.
        lambda_rot: Probability of information going stale in one step.
        l_rot: Loss if information goes stale.
        horizon: Number of steps available before an immediate action is
            required.
        allow_loop: Include another internal reasoning step as an action.
        c_tok: Cost of one internal step.
        loop_p_max: Target success probability for learning.
        loop_rate: Exponential approach rate toward the target.
        loop_drift_closed_book: Additive probability change when learning is
            inactive.

    Returns:
        Optimal action and value, gains over the immediate choice, delay
        costs and one-step cutoffs for blocked agents and stale information.

    Raises:
        ValueError: The horizon is negative or either payoff is nonpositive.
    """
    if horizon < 0:
        raise ValueError("horizon must be >= 0")
    p_c = min(1.0, max(0.0, float(p)))
    eta_c = min(1.0, max(0.0, float(eta)))
    lam_c = min(1.0, max(0.0, float(lambda_rot)))
    d_total = (
        float(d_wait) + float(n_blocked) * float(c_burn) + lam_c * float(l_rot)
    )
    zero_signal_blocked = (
        (eta_c == 0.0)
        and (float(c_ask_future) >= float(c_ask_0))
        and (d_total > 0.0)
    )

    def _ask_cost(t: int) -> float:
        """Select the cost of asking at a given decision step.

        Args:
            t: Zero-based decision step.

        Returns:
            Initial cost at step zero or future cost otherwise.
        """
        return float(c_ask_0) if t == 0 else float(c_ask_future)

    def _next_loop_p(p_cur: float) -> float:
        """Update the success probability after one reasoning step.

        Args:
            p_cur: Current probability of a correct answer.

        Returns:
            Probability after exponential learning or additive drift.
        """
        if loop_rate > 0.0 and loop_p_max > p_cur:
            return min(
                1.0,
                p_cur + (loop_p_max - p_cur) * (1.0 - math.exp(-loop_rate)),
            )
        return min(1.0, max(0.0, p_cur + float(loop_drift_closed_book)))

    p_by_k: list[float] = [p_c]
    for _ in range(horizon + 1):
        p_by_k.append(_next_loop_p(p_by_k[-1]))

    memo: dict[tuple[int, int], tuple[float, str]] = {}

    def _dp(t: int, k_loop: int) -> tuple[float, str]:
        """Solve and cache the best continuation from one state.

        Args:
            t: Elapsed decision steps.
            k_loop: Internal reasoning steps already taken.

        Returns:
            Optimal remaining value and action at this state.
        """
        key = (t, k_loop)
        if key in memo:
            return memo[key]
        pk = p_by_k[k_loop]
        imm = immediate_three_action_value(pk, reward, loss, _ask_cost(t))
        best_val = float(imm["best_3act_value"])
        best_act = str(imm["best_3act_action"])
        if t < horizon:
            v_next_same, _ = _dp(t + 1, k_loop)
            q_hold = (
                eta_c * (pk * float(reward))
                + (1.0 - eta_c) * v_next_same
                - d_total
            )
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
        q_hold_0 = (
            eta_c * (p_c * float(reward)) + (1.0 - eta_c) * v1_same - d_total
        )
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
    lambda_rot_star = (
        (b_pre_rot / float(l_rot)) if float(l_rot) > 0.0 else None
    )

    return {
        "schema": SCHEMA,
        "optimal_action": a_opt,
        "optimal_value": round(v_opt, 6),
        "best_3act_action": imm0["best_3act_action"],
        "best_3act_value": round(b_imm, 6),
        "evpi": round(ev, 6),
        "delta_hold_vs_3act": round(delta_hold, 6),
        "delta_loop_vs_3act": round(delta_loop, 6)
        if delta_loop is not None
        else None,
        "d_total_per_step": round(d_total, 6),
        "zero_signal_procrastination_blocked": zero_signal_blocked,
        "n_hold_star_1step": round(n_hold_star, 4)
        if n_hold_star is not None
        else None,
        "lambda_rot_star_1step": round(lambda_rot_star, 5)
        if lambda_rot_star is not None
        else None,
    }


# =============================================================================
# 2. PKE interval bounds and sensitivity at interior breakpoints
# =============================================================================


def _delta_hold_1step(
    ev: float, eta_v: float, c_ask_0: float, c_ask_1: float, d_total: float
) -> float:
    """Calculate the benefit of waiting one step over deciding now.

    Args:
        ev: Expected value of perfect information.
        eta_v: Chance of receiving information during the wait.
        c_ask_0: Cost of asking now.
        c_ask_1: Cost of asking after the wait.
        d_total: Total delay cost including blocking and staleness.

    Returns:
        Net gain from waiting relative to the best immediate action.
    """
    return (
        eta_v * ev + (1.0 - eta_v) * max(0.0, ev - c_ask_1) - d_total
    ) - max(0.0, ev - c_ask_0)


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
    """Bound the benefit of waiting across the supplied intervals.

    Check the interval endpoints and interior breakpoints where the value of
    information equals either asking cost.

    Args:
        evpi_lo: Minimum value of perfect information.
        evpi_hi: Maximum value of perfect information.
        c_ask_0: Cost of asking now.
        c_ask_1_lo: Minimum future asking cost.
        c_ask_1_hi: Maximum future asking cost.
        eta_lo: Minimum probability of acquiring information.
        eta_hi: Maximum probability of acquiring information.
        d_total_lo: Minimum total cost of waiting.
        d_total_hi: Maximum total cost of waiting.

    Returns:
        Bounds, width and decision. GREEN favors waiting, BLUE favors
        immediate action and ORANGE includes a tie.

    Raises:
        ValueError: A lower bound exceeds its upper bound.
    """
    if (
        evpi_lo > evpi_hi
        or c_ask_1_lo > c_ask_1_hi
        or eta_lo > eta_hi
        or d_total_lo > d_total_hi
    ):
        raise ValueError(
            "All lower bounds must be <= corresponding upper bounds"
        )

    cand_lb = [evpi_lo, evpi_hi]
    for kink in (c_ask_0, c_ask_1_hi):
        if evpi_lo < kink < evpi_hi:
            cand_lb.append(kink)
    lb_hold = min(
        _delta_hold_1step(ev, eta_lo, c_ask_0, c_ask_1_hi, d_total_hi)
        for ev in cand_lb
    )

    cand_ub = [evpi_lo, evpi_hi]
    for kink in (c_ask_0, c_ask_1_lo):
        if evpi_lo < kink < evpi_hi:
            cand_ub.append(kink)
    ub_hold = max(
        _delta_hold_1step(ev, eta_hi, c_ask_0, c_ask_1_lo, d_total_lo)
        for ev in cand_ub
    )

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
    """Bound the net value of taking another reasoning step.

    Args:
        g_lo: Minimum gross gain.
        g_hi: Maximum gross gain.
        c_tok_lo: Minimum step cost.
        c_tok_hi: Maximum step cost.

    Returns:
        Net bounds and a decision to loop, stop or resolve ambiguity.

    Raises:
        ValueError: A lower bound exceeds its upper bound.
    """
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
    """Rank measurements by their potential to resolve a hold decision.

    Evaluate endpoints, midpoints and interior breakpoints at asking costs
    to capture changes in slope. Rank by half the range of values divided by
    measurement cost. Also measure how fixing each input narrows the
    decision interval.

    Args:
        evpi_bounds: Range of values of perfect information.
        c_ask_0: Current asking cost.
        c_ask_1_bounds: Range of future asking costs.
        eta_bounds: Range of information arrival probabilities.
        d_total_bounds: Range of total waiting costs.
        probe_costs: Measurement cost per parameter, defaulting to one.

    Returns:
        Initial decision, ranked parameters, midpoint decisions and a
        recommended target when the initial decision is ambiguous.

    Raises:
        ValueError: An interval is reversed or a probe cost is nonpositive.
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
    costs = {
        "evpi": 1.0,
        "eta": 1.0,
        "c_ask_1": 1.0,
        "d_total": 1.0,
        **(probe_costs or {}),
    }
    boxes = {
        "evpi": (float(evpi_bounds[0]), float(evpi_bounds[1])),
        "eta": (float(eta_bounds[0]), float(eta_bounds[1])),
        "c_ask_1": (float(c_ask_1_bounds[0]), float(c_ask_1_bounds[1])),
        "d_total": (float(d_total_bounds[0]), float(d_total_bounds[1])),
    }
    mids = {k: 0.5 * (b[0] + b[1]) for k, b in boxes.items()}

    def _eval_at(override_key: str, override_val: float) -> float:
        """Vary one input while holding the others at their midpoints.

        Args:
            override_key: Parameter to vary.
            override_val: Trial value for that parameter.

        Returns:
            Net benefit of waiting one step.
        """
        vals = dict(mids)
        vals[override_key] = override_val
        return _delta_hold_1step(
            vals["evpi"],
            vals["eta"],
            c_ask_0,
            vals["c_ask_1"],
            vals["d_total"],
        )

    def _gate_with_pin(pin_key: str, pin_val: float) -> dict[str, Any]:
        """Recalculate the hold decision with one known input.

        Args:
            pin_key: Parameter to fix.
            pin_val: Value to use for both interval endpoints.

        Returns:
            Gate report for the reduced interval box.
        """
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
            raise ValueError(
                f"probe_cost for {name!r} must be strictly positive"
            )

        probe_pts = [lo, mids[name], hi]
        if name == "evpi":
            for kink in (
                c_ask_0,
                boxes["c_ask_1"][0],
                mids["c_ask_1"],
                boxes["c_ask_1"][1],
            ):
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
        min_post_w = min(
            gate_lo["interval_width"],
            gate_mid["interval_width"],
            gate_hi["interval_width"],
        )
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
                "any_pin_certifies": any(
                    g["is_certified"] for g in (gate_lo, gate_mid, gate_hi)
                ),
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
        "recommended_mvq_target": top["parameter"]
        if base["needs_foveation"]
        else None,
        "top_leverage_per_cost": top["leverage_per_cost"],
        "post_pin_midpoint_zone": top["post_pin_midpoint_zone"],
        "collapses_ambiguity_at_midpoint": top[
            "collapses_ambiguity_at_midpoint"
        ],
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
    """Choose which questions to ask now under a convex fatigue cost.

    Args:
        evpis: Value of perfect information for each question.
        delays: Cost of deferring each question until attention recovers.
        c_fresh: Cost per question with fresh attention.
        alpha_convex: Additional cost per pair of questions in the current
            batch.

    Returns:
        Optimal batch size, question indices, urgency order and payoffs.

    Raises:
        ValueError: The value and delay lists are empty or unequal in size.
    """
    m = len(evpis)
    if m == 0 or len(delays) != m:
        raise ValueError("evpis and delays must be non-empty and equal length")

    ev_list = [float(x) for x in evpis]
    dl_list = [float(x) for x in delays]
    urg_gains = [
        ev - max(0.0, ev - c_fresh - dl) for ev, dl in zip(ev_list, dl_list)
    ]
    order = sorted(range(m), key=lambda i: (-urg_gains[i], i))

    def _payoff(ask_set: set[int]) -> float:
        """Score one proposed batch, including deferral benefits.

        Args:
            ask_set: Indices of the questions to ask immediately.

        Returns:
            Total value after asking, fatigue and deferral costs.
        """
        k = len(ask_set)
        c_tot = k * c_fresh + alpha_convex * (k * (k - 1) / 2.0)
        val_ask = sum(ev_list[i] for i in ask_set) - c_tot
        val_def = sum(
            max(0.0, ev_list[i] - c_fresh - dl_list[i])
            for i in range(m)
            if i not in ask_set
        )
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
    """Calculate the Shannon entropy of a binary outcome.

    Args:
        q: Probability of one outcome.

    Returns:
        Entropy in bits, including zero at both endpoints.

    Raises:
        ValueError: The probability lies outside [0, 1].
    """
    if q < 0.0 or q > 1.0:
        raise ValueError("Probability q must lie in [0, 1]")
    if q == 0.0 or q == 1.0:
        return 0.0
    return -(q * math.log2(q) + (1.0 - q) * math.log2(1.0 - q))


def action_entropy_bits(action_probs: Sequence[float]) -> float:
    """Calculate uncertainty about the optimal action.

    Args:
        action_probs: Probability of each action being optimal.

    Returns:
        Shannon entropy in bits, ignoring zero-probability actions.

    Raises:
        ValueError: The distribution is empty, contains negative
            probabilities or fails to sum to one within 1e-6.
    """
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
    """Estimate question length and the benefit of error checking.

    The noiseless floor H(A*) becomes H(A*) / (1 - H2(eps)) with noise. For
    repetition of three bits, majority error is 3*eps^2 - 2*eps^3. The
    reduction in error peaks at eps = 0.211325 and vanishes at eps = 0.5.

    Args:
        action_probs: Distribution over optimal actions.
        channel_noise_eps: Probability of a bit error on the symmetric
            channel.
        c_bare: Cost of asking for one bit.
        c_parity: Cost of a checked answer.
        l_misread: Loss from misreading the answer.
        parity_error_fn: Use witness_quadratic for squared error probability
            or repetition3 for majority voting.

    Returns:
        Entropy and noisy length bounds, costs and the error probability
        range in which checking pays off.

    Raises:
        ValueError: The distribution is invalid, noise lies outside [0, 0.5)
            or the misreading loss is nonpositive.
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
        """Compute the probability of a wrong checked answer.

        Args:
            e: Raw bit error probability.

        Returns:
            Error probability under the selected checking rule.
        """
        if parity_error_fn == "witness_quadratic":
            return e * e
        return 3.0 * (e**2) - 2.0 * (e**3)

    cost_bare = c_bare + channel_noise_eps * l_misread
    cost_parity = c_parity + _eps_par(channel_noise_eps) * l_misread

    crossover_lo: float | None = None
    crossover_hi: float | None = None
    delta_cost = c_parity - c_bare

    def _adv(e: float) -> float:
        """Calculate savings from checking an answer.

        Args:
            e: Raw bit error probability.

        Returns:
            Expected reduction in misreading loss minus the extra cost.
        """
        return (e - _eps_par(e)) * l_misread - delta_cost

    if delta_cost <= 0.0:
        crossover_lo = 0.0
        crossover_hi = 0.5
    else:
        peak_e = (
            0.5 * (1.0 - 1.0 / math.sqrt(3.0))
            if parity_error_fn != "witness_quadratic"
            else 0.499999
        )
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
        "recommended_protocol": "PARITY_CHECKED_WITNESS"
        if cost_parity < cost_bare
        else "BARE_1BIT_MVQ",
        "parity_crossover_eps_star": crossover_lo,
        "parity_crossover_band": [crossover_lo, crossover_hi]
        if crossover_lo is not None
        else None,
        "open_world_kolmogorov_boundary": (
            "uncomputable_global_minimum_bounds_only"
        ),
    }


# =============================================================================
# 5. Accuracy costs, amortization and the quantization knee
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
    """Balance marginal accuracy cost against the loss from an error.

    Solve dC/da = L_err for the interior optimum and clamp accuracy at zero.

    Args:
        l_err: Loss per error.
        c0_internal: Scale of the internal cost curve.
        a_asymptote: Upper limit of attainable internal accuracy.
        gamma: Exponent on the inverse gap to the accuracy limit.
        c_audit_external: One-time audit cost for an external source.
        c_tap_external: Cost of each external lookup.
        c_internal_reverify: Cost of repeating internal verification.
        n_reuses: Number of uses over which to spread the audit cost.

    Returns:
        Optimal internal accuracy, marginal cost, external cost per use and
        break-even reuse count.

    Raises:
        ValueError: Loss, scale or exponent is nonpositive, the accuracy
            limit is outside (0, 1] or the reuse count is below one.
    """
    if (
        l_err <= 0.0
        or c0_internal <= 0.0
        or not (0.0 < a_asymptote <= 1.0)
        or gamma <= 0.0
    ):
        raise ValueError("Invalid positive cost/asymptote parameters")
    if n_reuses < 1:
        raise ValueError("n_reuses must be >= 1")

    gap = (c0_internal * gamma / l_err) ** (1.0 / (gamma + 1.0))
    a_star = max(0.0, a_asymptote - gap)
    cost_at_a_star = c0_internal / ((a_asymptote - a_star) ** gamma)
    mc_at_a_star = (
        c0_internal * gamma / ((a_asymptote - a_star) ** (gamma + 1.0))
    )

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
        "amortization_threshold_n_star": round(n_star, 4)
        if n_star is not None
        else None,
        "external_verification_wins_at_n": (n_star is not None)
        and (n_reuses > n_star),
    }


def detect_quantization_pareto_knee(
    operating_points: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Find the precision with least energy per net correct answer.

    Args:
        operating_points: Records with name, bits, watts, tok_per_s,
            tokens_per_task and net_accuracy.

    Returns:
        Best finite point, lower precisions with worse efficiency and the
        evaluated points. The knee is None if all points collapse.

    Raises:
        KeyError: A required measurement field is missing.
        ValueError: There are fewer than two points, power is negative, or
            throughput or task length is nonpositive.
    """
    if len(operating_points) < 2:
        raise ValueError(
            "Need at least 2 operating points to detect a quantization knee"
        )

    evaluated: list[dict[str, Any]] = []
    for pt in operating_points:
        watts = float(pt["watts"])
        tps = float(pt["tok_per_s"])
        n_tok = float(pt["tokens_per_task"])
        net_acc = float(pt["net_accuracy"])
        if tps <= 0.0 or watts < 0.0 or n_tok <= 0.0:
            raise ValueError(
                "watts >= 0, tok_per_s > 0, tokens_per_task > 0 required"
            )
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
                "joules_per_net_correct": round(j_per_net, 6)
                if math.isfinite(j_per_net)
                else None,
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
        if r["bits"] < best["bits"]
        and (r["collapsed"] or float(r["joules_per_net_correct"]) > best_j)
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
