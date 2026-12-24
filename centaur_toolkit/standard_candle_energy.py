#!/usr/bin/env python3
"""Measure energy per net correct answer and assess greedy token parity.

Power traces cover the full workload. The energy calculation uses +1/-1/0
scoring and can account for token inflation and changes in draft acceptance.
The KLD thresholds come from 24-token greedy decoding runs.
"""

from __future__ import annotations

import math
from typing import Any, Sequence

SCHEMA = "centaur-standard-candle-v2"

# Physical reference constants (room temperature T = 300 K)
BOLTZMANN_K_J_PER_K = 1.380649e-23
LANDAUER_300K_J_PER_BIT = BOLTZMANN_K_J_PER_K * 300.0 * math.log(2.0)
HBM_ENERGY_J_PER_BIT_REF = (
    5.0e-12  # ~5 pJ/bit nominal off-chip DRAM/HBM movement
)

# Audited cross-family TW4 KLD collapse constants (full 6-decimal upstream fit)
CALIBRATED_KLD_HORIZON = 24
SAFE_KLD_CEILING_90_NATS = 0.000685
SAFE_KLD_CEILING_80_NATS = 0.001066
NAIVE_KLD_GATE_NATS = 0.10
KLD_FLIP_A = 0.553442
KLD_FLIP_BETA = 0.622910
STRETCH_SCALE = 0.047478
STRETCH_BETA = 0.345952


def integrate_energy_joules(
    samples: Sequence[tuple[float, float]],
) -> dict[str, Any]:
    """Integrate a power trace with the trapezoidal rule.

    Args:
        samples: Ordered pairs of time in seconds and power in watts.

    Returns:
        Sample count, elapsed seconds, joules, mean watts and peak watts.

    Raises:
        ValueError: Fewer than two samples, non-finite values, a decreasing
            time or negative power.
    """
    if len(samples) < 2:
        raise ValueError(
            "Power trace requires at least 2 (timestamp_s, watts) samples"
        )
    pts = [(float(t), float(w)) for t, w in samples]
    for t, w in pts:
        if not (math.isfinite(t) and math.isfinite(w)):
            raise ValueError(
                "Power trace timestamps and watt readings must be finite"
            )
    total_j = 0.0
    peak_w = pts[0][1]
    for i in range(1, len(pts)):
        t0, w0 = pts[i - 1]
        t1, w1 = pts[i]
        dt = t1 - t0
        if not math.isfinite(dt) or dt < 0.0:
            raise ValueError(
                "Power trace timestamps must be finite and monotonically "
                "non-decreasing"
            )
        if w0 < 0.0 or w1 < 0.0:
            raise ValueError("Power readings in watts must be non-negative")
        total_j += 0.5 * (w0 + w1) * dt
        peak_w = max(peak_w, w1)
    duration = pts[-1][0] - pts[0][0]
    mean_w = (total_j / duration) if duration > 0.0 else pts[0][1]
    if not (
        math.isfinite(duration)
        and math.isfinite(total_j)
        and math.isfinite(mean_w)
        and math.isfinite(peak_w)
    ):
        raise ValueError("Integrated power trace produced non-finite output")
    return {
        "schema": SCHEMA,
        "n_samples": len(pts),
        "duration_s": round(duration, 6),
        "total_joules": round(total_j, 6),
        "mean_watts": round(mean_w, 4),
        "peak_watts": round(peak_w, 4),
    }


def compute_standard_candle(
    *,
    total_joules: float,
    total_tokens: int,
    n_correct: int,
    n_wrong: int,
    n_abstained: int = 0,
    baseline_tokens: int | None = None,
    baseline_mtp_accept: float | None = None,
    actual_mtp_accept: float | None = None,
) -> dict[str, Any]:
    """Calculate energy per token and per net correct answer.

    Args:
        total_joules: Energy over the whole run in joules.
        total_tokens: Number of tokens processed.
        n_correct: Correct answers worth one point each.
        n_wrong: Incorrect answers costing one point each.
        n_abstained: Abstentions worth zero points.
        baseline_tokens: Reference token count for the optional cost
            multiplier.
        baseline_mtp_accept: Reference draft acceptance rate.
        actual_mtp_accept: Observed draft acceptance rate, including zero.

    Returns:
        Net score, energy ratios, optional cost multiplier and physical
        references. Energy per net correct answer is None for nonpositive
        net counts.

    Raises:
        ValueError: Item or token totals are nonpositive, energy is negative
            or non-finite, or acceptance rates are non-finite.
    """
    total_joules_f = float(total_joules)
    n_total = int(n_correct) + int(n_wrong) + int(n_abstained)
    if (
        not math.isfinite(total_joules_f)
        or n_total <= 0
        or total_tokens <= 0
        or total_joules_f < 0.0
    ):
        raise ValueError(
            "Requires n_total > 0, total_tokens > 0, and finite "
            "total_joules >= 0"
        )
    if baseline_mtp_accept is not None and not math.isfinite(
        float(baseline_mtp_accept)
    ):
        raise ValueError("baseline_mtp_accept must be finite")
    if actual_mtp_accept is not None and not math.isfinite(
        float(actual_mtp_accept)
    ):
        raise ValueError("actual_mtp_accept must be finite")

    net_correct = int(n_correct) - int(n_wrong)
    net_score = net_correct / n_total
    j_per_tok = total_joules_f / float(total_tokens)
    j_per_net = (
        (total_joules_f / float(net_correct)) if net_correct > 0 else None
    )

    # Include both token inflation and the slowdown from draft rejection.
    # Adding one to each rate keeps zero acceptance well defined.
    double_tax_multiplier: float | None = None
    if baseline_tokens is not None and baseline_tokens > 0:
        tok_ratio = float(total_tokens) / float(baseline_tokens)
        if (
            baseline_mtp_accept is not None
            and actual_mtp_accept is not None
            and float(baseline_mtp_accept) >= 0.0
            and float(actual_mtp_accept) >= 0.0
        ):
            mtp_ratio = (1.0 + float(baseline_mtp_accept)) / (
                1.0 + float(actual_mtp_accept)
            )
        else:
            mtp_ratio = 1.0
        double_tax_multiplier = round(tok_ratio * mtp_ratio, 4)

    landauer_ratio_per_tok = j_per_tok / LANDAUER_300K_J_PER_BIT
    hbm_equiv_bits_per_tok = j_per_tok / HBM_ENERGY_J_PER_BIT_REF

    return {
        "schema": SCHEMA,
        "calibrated_reference_artifact_not_cosmic_law": True,
        "valid_scope": (
            "blind_or_procedural_net_scored_wall_to_wall_power_integrated_only"
        ),
        "n_total": n_total,
        "n_correct": int(n_correct),
        "n_wrong": int(n_wrong),
        "n_abstained": int(n_abstained),
        "net_correct": net_correct,
        "net_score": round(net_score, 6),
        "total_joules": round(float(total_joules), 6),
        "total_tokens": int(total_tokens),
        "joules_per_token": round(j_per_tok, 6),
        "joules_per_net_correct": round(j_per_net, 6)
        if j_per_net is not None
        else None,
        "status": "VALID_CANDLE"
        if j_per_net is not None
        else "NET_COLLAPSE_INFINITE_COST",
        "thinking_double_tax_multiplier": double_tax_multiplier,
        "physical_context": {
            "landauer_300k_j_per_bit": LANDAUER_300K_J_PER_BIT,
            "joules_per_token_over_landauer_bit": float(
                f"{landauer_ratio_per_tok:.4e}"
            ),
            "hbm_equiv_gb_moved_per_token": round(
                hbm_equiv_bits_per_tok / (8.0 * 1e9), 6
            ),
        },
    }


def absorbing_markov_cascade(
    p_err: float, horizon: int = 24
) -> dict[str, float]:
    """Estimate token matches when the first error ends agreement.

    Args:
        p_err: Single-step error probability.
        horizon: Number of generated tokens.

    Returns:
        Mean survival across positions, full-sequence survival and the
        single-step match rate.

    Raises:
        ValueError: The probability is non-finite or outside [0, 1], or the
            horizon is below one.
    """
    p_err_f = float(p_err)
    if not math.isfinite(p_err_f) or not (0.0 <= p_err_f <= 1.0) or horizon < 1:
        raise ValueError("p_err must be finite in [0, 1] and horizon >= 1")
    keep = 1.0 - p_err_f
    m_absorb = sum(keep**t for t in range(1, horizon + 1)) / float(horizon)
    s_iid = keep**horizon
    return {
        "horizon": horizon,
        "p_err": round(p_err_f, 6),
        "m_absorb_token_match": round(m_absorb, 6),
        "s_iid_full_seq_survival": round(s_iid, 6),
        "naive_non_cascading_match": round(keep, 6),
    }


def evaluate_safe_kld_gate(
    kld_nats: float,
    *,
    horizon: int = CALIBRATED_KLD_HORIZON,
    p_err_observed: float | None = None,
) -> dict[str, Any]:
    """Compare divergence with the calibrated 24-token 0.000685-nat ceiling.

    Args:
        kld_nats: Single-step Kullback-Leibler divergence in nats.
        horizon: Decoding horizon; must equal CALIBRATED_KLD_HORIZON (24)
            because the fixed ceilings are calibrated strictly at 24 tokens.
        p_err_observed: Measured error probability to use in place of the
            fitted estimate.

    Returns:
        Threshold flags, risk tier, 24-token envelope and cascade estimates.

    Raises:
        ValueError: Divergence is negative or non-finite, horizon does not
            equal the 24-token calibration horizon, or cascade inputs are
            invalid.
    """
    kld_f = float(kld_nats)
    if not math.isfinite(kld_f) or kld_f < 0.0:
        raise ValueError("kld_nats must be finite and non-negative")
    if horizon != CALIBRATED_KLD_HORIZON:
        raise ValueError(
            "Safe-KLD ceiling is calibrated strictly for "
            f"horizon={CALIBRATED_KLD_HORIZON}; got horizon={horizon}. "
            "Use absorbing_markov_cascade() for uncalibrated horizons."
        )
    if p_err_observed is not None and not math.isfinite(float(p_err_observed)):
        raise ValueError("p_err_observed must be finite")
    p_err_est = (
        float(p_err_observed)
        if p_err_observed is not None
        else (1.0 - math.exp(-KLD_FLIP_A * (kld_f**KLD_FLIP_BETA)))
    )
    cascade = absorbing_markov_cascade(p_err_est, horizon=horizon)
    stretched_env = (
        math.exp(-((kld_f / STRETCH_SCALE) ** STRETCH_BETA))
        if kld_f > 0.0
        else 1.0
    )

    if kld_f <= SAFE_KLD_CEILING_90_NATS:
        tier = "SAFE_90PCT_CEILING"
    elif kld_f <= SAFE_KLD_CEILING_80_NATS:
        tier = "BORDERLINE_80_TO_90_ZONE"
    elif kld_f <= NAIVE_KLD_GATE_NATS:
        tier = "FALSE_GREEN_RISK_ZONE"
    else:
        tier = "SEVERE_COLLAPSE_ZONE"

    return {
        "schema": SCHEMA,
        "calibrated_horizon": CALIBRATED_KLD_HORIZON,
        "kld_nats": round(kld_f, 8),
        "safe_ceiling_90_nats": SAFE_KLD_CEILING_90_NATS,
        "safe_ceiling_80_nats": SAFE_KLD_CEILING_80_NATS,
        "passes_strict_90pct_gate": kld_f <= SAFE_KLD_CEILING_90_NATS,
        "passes_naive_0p10_gate": kld_f <= NAIVE_KLD_GATE_NATS,
        "naive_gate_false_green_trap": SAFE_KLD_CEILING_90_NATS
        < kld_f
        <= NAIVE_KLD_GATE_NATS,
        "tier": tier,
        "stretched_exp_envelope_24tok": round(stretched_env, 6),
        "absorbing_cascade": cascade,
    }
