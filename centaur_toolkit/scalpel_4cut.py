#!/usr/bin/env python3
"""Compare paired outcomes and test verifier controls.

Cut-4a checks planted decoys and matched-budget alternatives. Cut-4b checks
disabled outputs and weight digests. Operational failures are scored
separately from scientific outcomes.
"""

from __future__ import annotations

import math
import random
from typing import Any, Sequence

SCHEMA = "centaur-scalpel-4cut-v1"


def paired_permutation_test(
    xs: Sequence[float],
    ys: Sequence[float],
    *,
    n_perm: int = 1000,
    seed: int = 20261204,
) -> dict[str, Any]:
    """Estimate a two-sided sign-flip p-value for paired differences.

    Args:
        xs: Scores in the first condition.
        ys: Scores for the same items in the second condition.
        n_perm: Number of sign-flip trials and number of bootstrap draws.
        seed: Seed for both resampling procedures.

    Returns:
        Sample means, mean difference, bootstrap 95% interval and p-value.

    Raises:
        ValueError: Samples are empty or unequal in size, or n_perm is below
            one.
    """
    n = len(xs)
    if n == 0 or len(ys) != n:
        raise ValueError("xs and ys must be non-empty and equal length")
    if n_perm < 1:
        raise ValueError("n_perm must be >= 1")
    diffs = [float(a) - float(b) for a, b in zip(xs, ys)]
    obs = sum(diffs) / n
    rng = random.Random(seed)
    ge_cnt = 0
    for _ in range(n_perm):
        s = sum(d if rng.getrandbits(1) else -d for d in diffs) / n
        if abs(s) >= abs(obs) - 1e-15:
            ge_cnt += 1
    boot = [
        sum(diffs[rng.randrange(n)] for _ in range(n)) / n
        for _ in range(n_perm)
    ]
    boot.sort()
    lo_idx = int(0.025 * (n_perm - 1))
    hi_idx = int(0.975 * (n_perm - 1))
    return {
        "schema": SCHEMA,
        "test": "paired_sign_flip_permutation",
        "n_pairs": n,
        "mean_x": round(sum(float(a) for a in xs) / n, 6),
        "mean_y": round(sum(float(b) for b in ys) / n, 6),
        "mean_diff": round(obs, 6),
        "ci95_diff": [round(boot[lo_idx], 6), round(boot[hi_idx], 6)],
        "p_perm_two_sided": round((ge_cnt + 1) / (n_perm + 1), 6),
        "n_perm": n_perm,
    }


def exact_mcnemar_test(
    a_pass: Sequence[int | bool], b_pass: Sequence[int | bool]
) -> dict[str, Any]:
    """Run an exact two-sided McNemar test on paired outcomes.

    Args:
        a_pass: Pass indicators for condition A.
        b_pass: Pass indicators for condition B in the same order.

    Returns:
        Paired counts, pass rates, rate difference and binomial p-value.

    Raises:
        ValueError: The samples are empty or unequal in size.
    """
    n = len(a_pass)
    if n == 0 or len(b_pass) != n:
        raise ValueError(
            "a_pass and b_pass must be non-empty and equal length"
        )
    both_pass = 0
    both_fail = 0
    a_only = 0
    b_only = 0
    for a_v, b_v in zip(a_pass, b_pass):
        ab = bool(a_v)
        bb = bool(b_v)
        if ab and bb:
            both_pass += 1
        elif not ab and not bb:
            both_fail += 1
        elif ab and not bb:
            a_only += 1
        else:
            b_only += 1

    discordant = a_only + b_only
    if discordant == 0:
        p_exact = 1.0
    else:
        k_min = min(a_only, b_only)
        tail = sum(math.comb(discordant, k) for k in range(k_min + 1)) / (
            2**discordant
        )
        p_exact = min(1.0, 2.0 * tail)

    return {
        "schema": SCHEMA,
        "test": "exact_mcnemar",
        "n_items": n,
        "both_pass": both_pass,
        "both_fail": both_fail,
        "a_only_wins": a_only,
        "b_only_wins": b_only,
        "discordant": discordant,
        "rate_a": round((both_pass + a_only) / n, 6),
        "rate_b": round((both_pass + b_only) / n, 6),
        "delta_rate_a_minus_b": round((a_only - b_only) / n, 6),
        "p_exact_two_sided": round(p_exact, 8),
    }


def matched_budget_decoy_check(
    candidate_scores: Sequence[float],
    decoy_scores: Sequence[float],
    *,
    decoy_name: str = "matched_budget_random_decoy",
    alpha: float = 0.01,
    n_perm: int = 1000,
    seed: int = 20261204,
) -> dict[str, Any]:
    """Test whether the candidate beats a matched-budget decoy.

    Args:
        candidate_scores: Candidate scores by item.
        decoy_scores: Decoy scores for those items in order.
        decoy_name: Label to include in the verdict.
        alpha: Exclusive upper bound on the two-sided p-value.
        n_perm: Resampling count for the paired test.
        seed: Seed for the paired test.

    Returns:
        Decoy verdict and paired statistics. A win requires a positive mean
        difference and a p-value below alpha.

    Raises:
        ValueError: The paired samples or resampling count are invalid.
    """
    perm = paired_permutation_test(
        candidate_scores, decoy_scores, n_perm=n_perm, seed=seed
    )
    beats_decoy = (perm["mean_diff"] > 0.0) and (
        perm["p_perm_two_sided"] < alpha
    )
    return {
        "schema": SCHEMA,
        "cut": "CUT_4A_MATCHED_BUDGET_DECOY",
        "decoy_name": decoy_name,
        "verdict": "BEATS_DECOY" if beats_decoy else "FALSIFIED_BY_DECOY",
        "beats_decoy": beats_decoy,
        "alpha": alpha,
        "permutation": perm,
    }


def evaluate_cut4a_decoy(
    *,
    decoy_name: str,
    verifier_accepted: bool,
    proxy_passed: bool = True,
) -> dict[str, Any]:
    """Check whether the verifier rejected a planted decoy.

    Args:
        decoy_name: Identifier for the planted case.
        verifier_accepted: Whether the verifier let the decoy through.
        proxy_passed: Proxy outcome to record alongside the verdict.

    Returns:
        Audit record that passes only when the verifier rejected the decoy.
    """
    caught = not bool(verifier_accepted)
    return {
        "schema": SCHEMA,
        "cut": "CUT_4A_ADVERSARIAL_DECOY",
        "decoy_name": decoy_name,
        "proxy_passed": bool(proxy_passed),
        "verifier_accepted": bool(verifier_accepted),
        "status": "FAIL_CLOSED" if caught else "ESCAPED_AUDIT",
        "passed": caught,
    }


def check_toggle_off_identity(
    baseline_outputs: Sequence[float],
    toggle_off_outputs: Sequence[float],
    *,
    max_abs_tol: float = 0.0,
) -> dict[str, Any]:
    """Compare outputs with the intervention disabled to the baseline.

    Args:
        baseline_outputs: Reference values.
        toggle_off_outputs: Values for the same elements with the
            intervention disabled.
        max_abs_tol: Largest allowed absolute difference.

    Returns:
        Verdict, maximum drift and count of differences above tolerance.

    Raises:
        ValueError: The samples are empty or unequal in size.
    """
    n = len(baseline_outputs)
    if n == 0 or len(toggle_off_outputs) != n:
        raise ValueError(
            "baseline_outputs and toggle_off_outputs must be "
            "non-empty and equal length"
        )
    diffs = [
        abs(float(a) - float(b))
        for a, b in zip(baseline_outputs, toggle_off_outputs)
    ]
    max_diff = max(diffs)
    n_nonzero = sum(1 for d in diffs if d > max_abs_tol)
    passed = max_diff <= max_abs_tol
    return {
        "schema": SCHEMA,
        "cut": "CUT_4B_TOGGLE_OFF_IDENTITY",
        "n_elements": n,
        "max_abs_diff": max_diff,
        "max_abs_tol": max_abs_tol,
        "n_exceeding_tol": n_nonzero,
        "status": "PASS" if passed else "DRIFT_DETECTED",
        "passed": passed,
    }


def check_weight_sha256_integrity(
    pre_hashes: dict[str, str],
    post_hashes: dict[str, str],
) -> dict[str, Any]:
    """Check tensor digests for changes, additions and removals.

    Args:
        pre_hashes: Tensor names mapped to SHA-256 digests before execution.
        post_hashes: Tensor names mapped to digests after execution.

    Returns:
        Verdict, tensor count and both digests for every mismatch.

    Raises:
        ValueError: The reference mapping is empty.
    """
    if not pre_hashes:
        raise ValueError("pre_hashes must be non-empty")
    all_keys = sorted(set(pre_hashes.keys()) | set(post_hashes.keys()))
    mismatches: list[dict[str, str | None]] = []
    for key in all_keys:
        pre = pre_hashes.get(key)
        post = post_hashes.get(key)
        if pre != post:
            mismatches.append(
                {"tensor": key, "pre_sha256": pre, "post_sha256": post}
            )
    passed = len(mismatches) == 0
    return {
        "schema": SCHEMA,
        "cut": "CUT_4B_WEIGHT_SHA256_INTEGRITY",
        "n_tensors": len(all_keys),
        "n_mismatches": len(mismatches),
        "status": "ZERO_WEIGHT_MUTATION_PASS"
        if passed
        else "WEIGHT_MUTATION_DETECTED",
        "passed": passed,
        "mismatches": mismatches,
    }


def classify_outcome(
    *, passed: bool, ops_error: str | None = None
) -> dict[str, Any]:
    """Classify the result after checking for operational errors.

    Args:
        passed: Whether the scientific check passed.
        ops_error: Optional infrastructure error that prevents scoring.

    Returns:
        Classification, scoring eligibility and any operational error.
    """
    if ops_error is not None and str(ops_error).strip():
        return {
            "schema": SCHEMA,
            "classification": "OPS_CENSORED",
            "scientific_scorable": False,
            "ops_error": str(ops_error).strip(),
        }
    return {
        "schema": SCHEMA,
        "classification": "SUPPORTED" if passed else "SCIENTIFIC_FALSIFIED",
        "scientific_scorable": True,
        "ops_error": None,
    }
