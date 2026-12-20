#!/usr/bin/env python3
"""Test observations for four kinds of unexpected behavior.

TW1 estimates unseen mass. TW2 looks for structure in residuals. TW3 tests
repeatability. TW4 checks agreement between instruments. A quiet report
cannot rule out untested failure modes.
"""

from __future__ import annotations

import importlib.util
import math
import random
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

SCHEMA = "centaur-bubble-edge-radar-v1"
DEFAULT_SEED = 20261203
Z_95 = 1.959963984540054


def _envelope(
    tripwire: str, status: str, fired: bool, payload: dict[str, Any]
) -> dict[str, Any]:
    """Attach standard Radar fields to a tripwire report.

    Args:
        tripwire: Identifier of the check.
        status: Human-readable status code.
        fired: Whether the check raised an alarm.
        payload: Statistics and diagnostic fields for this check.

    Returns:
        Report with the alarm decision and limits on certification.
    """
    return {
        "schema": SCHEMA,
        "tripwire": tripwire,
        "tripwire_status": status,
        "fired": bool(fired),
        "certifies_zero_unknowns": False,
        "absence_of_alarm_is_not_proof_of_completeness": True,
        **payload,
    }


def _wilson_ci(k: int, n: int) -> tuple[float, float]:
    """Compute a 95% Wilson score interval.

    Args:
        k: Number of successes.
        n: Positive number of trials.

    Returns:
        Lower and upper probability bounds clipped to [0, 1].

    Raises:
        ZeroDivisionError: The trial count is zero.
    """
    phat = k / n
    z2 = Z_95 * Z_95
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (
        Z_95 * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    ) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _quantile(vals: list[float], q: float) -> float:
    """Interpolate a sample quantile between adjacent order statistics.

    Args:
        vals: Nonempty sample to sort.
        q: Fractional position between zero and one.

    Returns:
        Interpolated value at the requested position.

    Raises:
        IndexError: The sample is empty.
    """
    s = sorted(vals)
    pos = q * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, lo + 1)
    frac = pos - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def _average_ranks(vals: Sequence[float]) -> list[float]:
    """Assign one-based ranks and average them across ties.

    Args:
        vals: Observations to rank in ascending order.

    Returns:
        Ranks in the original observation order.
    """
    n = len(vals)
    idx = sorted(range(n), key=lambda i: vals[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i + 1
        while j < n and vals[idx[j]] == vals[idx[i]]:
            j += 1
        avg = 0.5 * (i + 1 + j)
        for k in range(i, j):
            ranks[idx[k]] = avg
        i = j
    return ranks


def _pearson_r(xs: Sequence[float], ys: Sequence[float]) -> float:
    """Measure linear association between paired observations.

    Args:
        xs: First sequence of measurements.
        ys: Second sequence in the same order.

    Returns:
        Pearson correlation, or zero for constant, short or unequal samples.
    """
    n = len(xs)
    if n < 2 or n != len(ys):
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((a - mx) * (b - my) for a, b in zip(xs, ys))
    dx = math.sqrt(sum((a - mx) ** 2 for a in xs))
    dy = math.sqrt(sum((b - my) ** 2 for b in ys))
    return num / (dx * dy) if dx > 0.0 and dy > 0.0 else 0.0


def _spearman_rho(xs: Sequence[float], ys: Sequence[float]) -> float:
    """Measure monotonic association using average ranks.

    Args:
        xs: First sequence of measurements.
        ys: Second sequence in the same order.

    Returns:
        Spearman correlation, or zero for constant, short or unequal
        samples.
    """
    if len(xs) < 2 or len(xs) != len(ys):
        return 0.0
    return _pearson_r(_average_ranks(xs), _average_ranks(ys))


def _quantile_bins(vals: Sequence[float], n_bins: int) -> list[int]:
    """Group values by the midpoints of their empirical ranks.

    Args:
        vals: Values to group.
        n_bins: Number of quantile bins.

    Returns:
        Zero-based bin indices in input order, with ties kept together.
    """
    n = len(vals)
    ranks = _average_ranks(vals)
    return [
        min(n_bins - 1, max(0, int(((r - 0.5) / n) * n_bins))) for r in ranks
    ]


def _binned_mi_bits(
    rs: Sequence[float], strata: Sequence[Any], n_bins: int
) -> float:
    """Estimate mutual information between residual bins and groups.

    Args:
        rs: Residuals to bin by quantile.
        strata: Group label for each residual.
        n_bins: Number of residual bins.

    Returns:
        Empirical mutual information in bits.
    """
    n = len(rs)
    rbins = _quantile_bins(rs, n_bins)
    joint = Counter(zip(rbins, strata))
    cx = Counter(rbins)
    cy = Counter(strata)
    mi = 0.0
    for (xb, yb), cxy in joint.items():
        pxy = cxy / n
        mi += pxy * math.log2(pxy / ((cx[xb] / n) * (cy[yb] / n)))
    return max(0.0, mi)


def _kruskal_wallis_h(rs: Sequence[float], strata: Sequence[Any]) -> float:
    """Compare residual ranks across groups with a tie correction.

    Args:
        rs: Residuals to rank.
        strata: Group label for each residual.

    Returns:
        Kruskal-Wallis H statistic, or zero for degenerate groups or ranks.
    """
    n = len(rs)
    ranks = _average_ranks(rs)
    groups: dict[Any, list[float]] = {}
    for rk, st in zip(ranks, strata):
        groups.setdefault(st, []).append(rk)
    if len(groups) < 2:
        return 0.0
    h_raw = (12.0 / (n * (n + 1.0))) * sum(
        (sum(g) ** 2) / len(g) for g in groups.values()
    ) - 3.0 * (n + 1.0)
    ties = Counter(ranks)
    tie_sum = sum(t**3 - t for t in ties.values() if t > 1)
    denom = 1.0 - (tie_sum / (n**3 - n))
    return max(0.0, h_raw / denom) if denom > 1e-12 else 0.0


def _gammaincc(a: float, x: float) -> float:
    """Evaluate the regularized upper incomplete gamma function.

    Args:
        a: Positive shape parameter.
        x: Lower integration limit.

    Returns:
        Upper-tail probability used in the chi-square test.
    """
    if x <= 0.0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1.0:
        ap = a
        term = 1.0 / a
        total = term
        for _ in range(300):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1e-13:
                break
        p_val = total * math.exp(-x + a * math.log(x) - gln)
        return min(1.0, max(0.0, 1.0 - p_val))
    tiny = 1e-30
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / max(abs(b), tiny)
    h = d
    for i in range(1, 300):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-13:
            break
    return min(1.0, max(0.0, math.exp(-x + a * math.log(x) - gln) * h))


def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate the continued fraction for the incomplete beta function.

    Args:
        a: First positive shape parameter.
        b: Second positive shape parameter.
        x: Evaluation point in the unit interval.

    Returns:
        Continued fraction factor used to compute the beta integral.
    """
    tiny = 1e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    d = 1.0 / (tiny if abs(d) < tiny else d)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        for aa in (
            m * (b - m) * x / ((qam + m2) * (a + m2)),
            -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)),
        ):
            d = 1.0 + aa * d
            d = 1.0 / (tiny if abs(d) < tiny else d)
            c = 1.0 + aa / c
            c = tiny if abs(c) < tiny else c
            delta = d * c
            h *= delta
        if abs(delta - 1.0) < 1e-13:
            break
    return h


def _betainc(a: float, b: float, x: float) -> float:
    """Evaluate the regularized incomplete beta function.

    Args:
        a: First positive shape parameter.
        b: Second positive shape parameter.
        x: Evaluation point in the unit interval.

    Returns:
        Cumulative beta probability used by the variance ratio test.
    """
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return min(1.0, max(0.0, bt * _betacf(a, b, x) / a))
    return min(1.0, max(0.0, 1.0 - bt * _betacf(b, a, 1.0 - x) / b))


def tw1_good_turing(
    observations: Sequence[Any],
    *,
    threshold: float = 0.05,
    n_boot: int = 300,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Estimate unseen mass from singleton frequencies for TW1.

    Args:
        observations: Category labels compared by their string
            representations.
        threshold: Fire when the singleton fraction exceeds this value.
        n_boot: Requested bootstrap draws, with a minimum of one.
        seed: Seed for resampling the observations.

    Returns:
        Good-Turing estimate, Wilson and bootstrap intervals, bias-corrected
        Chao1 lower bounds and the alarm decision.

    Raises:
        ValueError: No observations were supplied.
    """
    n = len(observations)
    if n == 0:
        raise ValueError("TW1 requires at least 1 observation")
    tokens = [str(x) for x in observations]
    counts = Counter(tokens)
    s_obs = len(counts)
    n1 = sum(1 for c in counts.values() if c == 1)
    n2 = sum(1 for c in counts.values() if c == 2)
    m0 = n1 / n
    w_lo, w_hi = _wilson_ci(n1, n)
    chao1_unseen = (n1 * (n1 - 1)) / (2.0 * (n2 + 1))

    rng = random.Random(seed)
    boots = [
        sum(1 for c in Counter(rng.choices(tokens, k=n)).values() if c == 1)
        / n
        for _ in range(max(1, n_boot))
    ]
    fired = m0 > threshold
    return _envelope(
        "TW1_GOOD_TURING",
        "OPEN_FRONTIER" if fired else "NO_TRIPWIRE_FIRED",
        fired,
        {
            "n_observations": n,
            "s_observed": s_obs,
            "n1_singletons": n1,
            "n2_doubletons": n2,
            "missing_mass_n1_over_n": round(m0, 5),
            "threshold": threshold,
            "wilson_ci95": [round(w_lo, 5), round(w_hi, 5)],
            "bootstrap_ci95": [
                round(_quantile(boots, 0.025), 5),
                round(_quantile(boots, 0.975), 5),
            ],
            "chao1_unseen_lower_bound": round(chao1_unseen, 2),
            "chao1_total_lower_bound": round(s_obs + chao1_unseen, 2),
        },
    )


def _is_numeric_col(vals: Sequence[Any]) -> bool:
    """Check whether every entry represents a finite number.

    Args:
        vals: Candidate covariate values.

    Returns:
        True if all entries convert to finite floats and none are booleans
        or None.
    """
    for v in vals:
        if v is None or isinstance(v, bool):
            return False
        try:
            fv = float(v)
            if math.isnan(fv) or math.isinf(fv):
                return False
        except (TypeError, ValueError):
            return False
    return True


def tw2_neptune_residuals(
    residuals: Sequence[float],
    covariates: dict[str, Sequence[Any]] | None = None,
    *,
    alpha_fwer: float = 0.01,
    n_perm: int = 500,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Test residual order and covariate effects for TW2.

    Args:
        residuals: Ordered errors to test for remaining structure.
        covariates: Optional numeric or categorical columns aligned with the
            errors.
        alpha_fwer: Family-wise significance level before Bonferroni
            correction.
        n_perm: Requested number of shuffles for each permutation test.
        seed: Seed for shuffling residuals.

    Returns:
        Lag-one, rank and group tests, binned mutual information, corrected
        cutoff and strongest suspect when an alarm fires.

    Raises:
        ValueError: Fewer than eight residuals or a mismatched covariate
            length.
    """
    rs = [float(x) for x in residuals]
    n = len(rs)
    if n < 8:
        raise ValueError("TW2 requires at least 8 residuals")
    aux = covariates or {}
    for key, col in aux.items():
        if len(col) != n:
            raise ValueError(f"Covariate {key!r} length {len(col)} != {n}")

    num_flags = {k: _is_numeric_col(col) for k, col in aux.items()}
    n_tests = 1 + sum(2 if is_num else 1 for is_num in num_flags.values())
    alpha_bonf = alpha_fwer / n_tests
    eff_perm = max(n_perm, int(math.ceil(1.05 / alpha_bonf)))

    rng = random.Random(seed)
    tests: list[dict[str, Any]] = []

    obs_lag1 = _pearson_r(rs[:-1], rs[1:])
    ge_lag1 = 0
    for _ in range(eff_perm):
        sh = list(rs)
        rng.shuffle(sh)
        if abs(_pearson_r(sh[:-1], sh[1:])) >= abs(obs_lag1) - 1e-12:
            ge_lag1 += 1
    p_lag1 = (ge_lag1 + 1) / (eff_perm + 1)
    tests.append(
        {
            "test": "lag1_autocorrelation",
            "covariate": "sequence_order",
            "stat_name": "r_lag1",
            "stat": round(obs_lag1, 5),
            "p_value": round(p_lag1, 6),
            "significant": p_lag1 < alpha_bonf,
        }
    )

    q_bins = min(5, max(2, n // 8))
    for name in sorted(aux.keys()):
        col = aux[name]
        if num_flags[name]:
            zs = [float(x) for x in col]
            obs_rho = _spearman_rho(rs, zs)
            ge_rho = 0
            for _ in range(eff_perm):
                sh = list(rs)
                rng.shuffle(sh)
                if abs(_spearman_rho(sh, zs)) >= abs(obs_rho) - 1e-12:
                    ge_rho += 1
            p_rho = (ge_rho + 1) / (eff_perm + 1)
            tests.append(
                {
                    "test": "spearman_monotonic",
                    "covariate": name,
                    "stat_name": "spearman_rho",
                    "stat": round(obs_rho, 5),
                    "p_value": round(p_rho, 6),
                    "significant": p_rho < alpha_bonf,
                }
            )
            strata: list[Any] = _quantile_bins(zs, q_bins)
        else:
            strata = [str(x) for x in col]

        obs_mi = _binned_mi_bits(rs, strata, q_bins)
        obs_kw = _kruskal_wallis_h(rs, strata)
        ge_kw = 0
        for _ in range(eff_perm):
            sh = list(rs)
            rng.shuffle(sh)
            if _kruskal_wallis_h(sh, strata) >= obs_kw - 1e-12:
                ge_kw += 1
        p_kw = (ge_kw + 1) / (eff_perm + 1)
        tests.append(
            {
                "test": "nonlinear_kruskal_mi",
                "covariate": name,
                "stat_name": "kruskal_H",
                "stat": round(obs_kw, 4),
                "binned_mi_bits": round(obs_mi, 5),
                "p_value": round(p_kw, 6),
                "significant": p_kw < alpha_bonf,
            }
        )

    fired = any(t["significant"] for t in tests)
    best = min(tests, key=lambda t: (t["p_value"], -abs(t["stat"])))
    return _envelope(
        "TW2_NEPTUNE_RESIDUALS",
        "NEPTUNE_RESIDUAL_DETECTED" if fired else "NO_TRIPWIRE_FIRED",
        fired,
        {
            "n_residuals": n,
            "n_covariates": len(aux),
            "n_tests": n_tests,
            "alpha_fwer": alpha_fwer,
            "alpha_bonferroni": round(alpha_bonf, 6),
            "n_permutations": eff_perm,
            "min_p_value": best["p_value"],
            "top_suspect_covariate": best["covariate"] if fired else None,
            "tests": tests,
        },
    )


def tw3_variance_excess(
    replicate_groups: Sequence[Sequence[float]],
    *,
    sigma0: float | None = None,
    baseline_var: float | None = None,
    baseline_df: int | None = None,
    var_ratio_threshold: float = 1.5,
    f_ratio_threshold: float = 2.0,
    alpha: float = 0.01,
) -> dict[str, Any]:
    """Test within-input variability against a reference for TW3.

    Args:
        replicate_groups: Repeated measurements grouped by identical input.
        sigma0: Known standard deviation, with zero requiring exact
            equality.
        baseline_var: Reference variance for an F test without a known
            deviation.
        baseline_df: Degrees of freedom for the reference variance.
        var_ratio_threshold: Minimum variance ratio to exceed in the
            chi-square test.
        f_ratio_threshold: Minimum ratio to exceed in the F test.
        alpha: Upper-tail significance threshold for either statistical
            test.

    Returns:
        Test mode, pooled variation, mode-specific statistics and alarm.

    Raises:
        ValueError: No group has two observations or no valid reference is
            available.
    """
    groups = [[float(v) for v in g] for g in replicate_groups if len(g) >= 2]
    if not groups:
        raise ValueError(
            "TW3 requires at least one replicate group with >=2 observations"
        )

    df1 = sum(len(g) - 1 for g in groups)
    ss_within = 0.0
    bit_mismatches = 0
    for g in groups:
        mu = sum(g) / len(g)
        ss_within += sum((v - mu) ** 2 for v in g)
        bit_mismatches += sum(1 for v in g[1:] if v != g[0])
    pooled_var = ss_within / df1
    pooled_std = math.sqrt(pooled_var)

    if sigma0 is not None and sigma0 == 0.0:
        fired = bit_mismatches > 0
        return _envelope(
            "TW3_VARIANCE_EXCESS",
            "HIDDEN_STATE_SUSPECTED" if fired else "NO_TRIPWIRE_FIRED",
            fired,
            {
                "mode": "bit_parity_determinism",
                "n_groups": len(groups),
                "df1": df1,
                "pooled_var": pooled_var,
                "pooled_std": pooled_std,
                "bit_parity_mismatches": bit_mismatches,
            },
        )

    if sigma0 is not None and sigma0 > 0.0:
        v_ratio = pooled_var / (sigma0 * sigma0)
        chi2_stat = df1 * v_ratio
        p_val = _gammaincc(0.5 * df1, 0.5 * max(0.0, chi2_stat))
        fired = (v_ratio > var_ratio_threshold) and (p_val < alpha)
        return _envelope(
            "TW3_VARIANCE_EXCESS",
            "HIDDEN_STATE_SUSPECTED" if fired else "NO_TRIPWIRE_FIRED",
            fired,
            {
                "mode": "chi2_known_noise_floor",
                "n_groups": len(groups),
                "df1": df1,
                "sigma0": sigma0,
                "pooled_var": round(pooled_var, 8),
                "variance_ratio": round(v_ratio, 4),
                "chi2_stat": round(chi2_stat, 4),
                "p_value": round(p_val, 8),
                "bit_parity_mismatches": bit_mismatches,
            },
        )

    if (
        baseline_var is not None
        and baseline_var > 0.0
        and baseline_df is not None
        and baseline_df > 0
    ):
        f_stat = pooled_var / baseline_var
        x = baseline_df / (baseline_df + df1 * max(0.0, f_stat))
        p_val = (
            1.0 if f_stat <= 0.0 else _betainc(0.5 * baseline_df, 0.5 * df1, x)
        )
        fired = (f_stat > f_ratio_threshold) and (p_val < alpha)
        return _envelope(
            "TW3_VARIANCE_EXCESS",
            "HIDDEN_STATE_SUSPECTED" if fired else "NO_TRIPWIRE_FIRED",
            fired,
            {
                "mode": "f_ratio_baseline",
                "n_groups": len(groups),
                "df1": df1,
                "df2": baseline_df,
                "pooled_var": round(pooled_var, 8),
                "f_ratio": round(f_stat, 4),
                "p_value": round(p_val, 10),
                "bit_parity_mismatches": bit_mismatches,
            },
        )

    raise ValueError(
        "TW3 requires sigma0 >= 0 OR (baseline_var > 0 and baseline_df > 0)"
    )


def cohens_kappa(a: Sequence[int], b: Sequence[int]) -> float | None:
    """Measure agreement beyond chance for paired binary labels.

    Args:
        a: Nonempty binary labels from the first instrument.
        b: Binary labels from the second instrument in matching order.

    Returns:
        Cohen's kappa, or None if expected agreement is effectively one.

    Raises:
        ZeroDivisionError: The first label sequence is empty.
    """
    n = len(a)
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    pa1 = sum(a) / n
    pb1 = sum(b) / n
    pe = pa1 * pb1 + (1.0 - pa1) * (1.0 - pb1)
    if abs(1.0 - pe) < 1e-12:
        return None
    return (po - pe) / (1.0 - pe)


def tw4_instrument_disagreement(
    verdicts_a: Sequence[int | bool],
    verdicts_b: Sequence[int | bool],
    *,
    scores_a: Sequence[float] | None = None,
    scores_b: Sequence[float] | None = None,
    instrument_a_name: str = "proxy_instrument",
    instrument_b_name: str = "downstream_instrument",
    max_disagreement_rate: float = 0.05,
    min_spearman_rho: float = 0.50,
    min_kappa: float = 0.60,
) -> dict[str, Any]:
    """Compare proxy and downstream decisions for TW4.

    For fewer than 20 items any disagreement fires the alarm. The
    false-green rate uses only proxy passes as its denominator.

    Args:
        verdicts_a: Pass indicators from the proxy.
        verdicts_b: Downstream decisions for the same items.
        scores_a: Optional proxy scores for paired comparisons.
        scores_b: Optional downstream scores for paired comparisons.
        instrument_a_name: Label for the proxy.
        instrument_b_name: Label for the downstream instrument.
        max_disagreement_rate: Largest accepted disagreement rate for at
            least 20 items.
        min_spearman_rho: Minimum rank correlation for five or more paired
            scores.
        min_kappa: Minimum acceptable chance-adjusted agreement when
            defined.

    Returns:
        Disagreement and false-green rates, kappa, optional score
        comparisons and alarm reasons.

    Raises:
        ValueError: Verdicts are empty or unequal in length, or paired
            scores do not match the item count.
    """
    n = len(verdicts_a)
    if n == 0 or len(verdicts_b) != n:
        raise ValueError("TW4 requires non-empty equal-length binary verdicts")
    va = [1 if bool(x) else 0 for x in verdicts_a]
    vb = [1 if bool(x) else 0 for x in verdicts_b]

    disagree = sum(1 for x, y in zip(va, vb) if x != y)
    d_rate = disagree / n
    a_pass = sum(va)
    false_green = sum(1 for x, y in zip(va, vb) if x == 1 and y == 0)
    fg_rate = (false_green / a_pass) if a_pass > 0 else 0.0
    kappa = cohens_kappa(va, vb)

    rho: float | None = None
    max_gap: float | None = None
    if scores_a is not None and scores_b is not None:
        if len(scores_a) != n or len(scores_b) != n:
            raise ValueError("Continuous scores must match verdict length")
        sa = [float(x) for x in scores_a]
        sb = [float(x) for x in scores_b]
        if n >= 5:
            rho = _spearman_rho(sa, sb)
        max_gap = max(abs(x - y) for x, y in zip(sa, sb))

    triggers: list[str] = []
    if (n < 20 and disagree > 0) or (d_rate > max_disagreement_rate):
        triggers.append("binary_disagreement_rate")
    if kappa is not None and kappa < min_kappa:
        triggers.append("low_cohens_kappa")
    if rho is not None and rho < min_spearman_rho:
        triggers.append("low_rank_correlation")

    fired = len(triggers) > 0
    return _envelope(
        "TW4_INSTRUMENT_DISAGREEMENT",
        "INSTRUMENT_DISAGREEMENT" if fired else "NO_TRIPWIRE_FIRED",
        fired,
        {
            "instrument_a": instrument_a_name,
            "instrument_b": instrument_b_name,
            "n_items": n,
            "n_disagreements": disagree,
            "binary_disagreement_rate": round(d_rate, 5),
            "instrument_a_pass_count": a_pass,
            "false_green_a_pass_b_fail": false_green,
            "false_green_rate_given_a_pass": round(fg_rate, 5),
            "cohens_kappa": round(kappa, 5) if kappa is not None else None,
            "continuous_spearman_rho": round(rho, 5)
            if rho is not None
            else None,
            "max_score_abs_gap": round(max_gap, 5)
            if max_gap is not None
            else None,
            "triggers_fired": triggers,
        },
    )


def load_authoritative_radar(radar_script_path: Path) -> Any:
    """Import and execute a caller-supplied Radar module.

    Args:
        radar_script_path: Path to the trusted Python implementation.

    Returns:
        Loaded module exposing the external Radar interface.

    Raises:
        FileNotFoundError: The supplied script does not exist.
        RuntimeError: Python cannot create a loader for the script.
    """
    path = radar_script_path.resolve()
    if not path.is_file():
        raise FileNotFoundError(
            f"Authoritative radar script not found: {path}"
        )
    spec = importlib.util.spec_from_file_location(
        "centaur_auth_radar", str(path)
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load radar module from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_radar_selftest(
    *, authoritative_radar_path: Path | None = None
) -> dict[str, Any]:
    """Exercise the four alarms and check their certification flags.

    Args:
        authoritative_radar_path: Optional trusted module whose run_selftest
            replaces the built-in synthetic cases.

    Returns:
        Backend identifier, tripwire statuses and overall self-test result.

    Raises:
        FileNotFoundError: The supplied script does not exist.
        RuntimeError: Python cannot create a loader for the script.
    """
    if authoritative_radar_path is not None:
        mod = load_authoritative_radar(authoritative_radar_path)
        auth_out = mod.run_selftest()
        return {
            "schema": SCHEMA,
            "backend": "authoritative_external_read_only",
            "certifies_zero_unknowns": False,
            "absence_of_alarm_is_not_proof_of_completeness": True,
            "selftest_ok": bool(auth_out["selftest_ok"])
            and (auth_out["certifies_zero_unknowns"] is False),
            "tripwires": auth_out["tripwires"],
        }

    r1 = tw1_good_turing(["a", "b", "c", "d", "e", "f", "g", "h"], n_boot=50)
    xs = [float(i) for i in range(20)]
    r2 = tw2_neptune_residuals([0.5 * x for x in xs], {"x": xs}, n_perm=150)
    r3 = tw3_variance_excess(
        [[0.0, 4.0, 0.0, 4.0], [0.0, 4.0, 0.0, 4.0]], sigma0=0.5
    )
    r4 = tw4_instrument_disagreement(
        [1, 1, 1, 1, 1],
        [1, 0, 0, 1, 0],
        scores_a=[1, 2, 3, 4, 5],
        scores_b=[5, 1, 2, 4, 1],
    )
    ok = all(
        r["fired"] and (r["certifies_zero_unknowns"] is False)
        for r in (r1, r2, r3, r4)
    )
    return {
        "schema": SCHEMA,
        "backend": "standalone_pure_stdlib",
        "certifies_zero_unknowns": False,
        "absence_of_alarm_is_not_proof_of_completeness": True,
        "selftest_ok": ok,
        "tripwires": {
            "tw1": r1["tripwire_status"],
            "tw2": r2["tripwire_status"],
            "tw3": r3["tripwire_status"],
            "tw4": r4["tripwire_status"],
        },
    }
