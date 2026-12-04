#!/usr/bin/env python3
"""Tool 8: Domain-Agnostic Bad-Loop Circuit Breaker & Self-Copy Confidence Trap Detector.

Pure Python stdlib guard for iterative agent/solver retry loops:
  1. Repeated State-Hash Cycle Detection (`CYCLE_DETECTED`): trips immediately when
     an agent revisits an exact canonical state hash it has already tried.
  2. Stagnation Escalation (`STAGNATION_ESCALATE`): trips after `max_stagnant`
     (default 2) consecutive attempts with `delta_score <= min_improve` or failed
     invariants, preventing unbounded compute burn.
  3. Self-Copy Confidence Trap (`SELF_COPY_CONFIDENCE_TRAP`): trips when reported
     confidence jumps (`confidence_delta >= conf_jump_threshold`) while verified
     external score fails to improve (`delta_score <= 0.0`) — catching multi-turn
     self-reinforcing overconfidence without external evidence.
  4. Monotonic Commit-or-Keep Gate (`commit_or_keep`): retries are proposals, never
     automatic replacements; degraded, truncated, empty, or invariant-failing
     candidates are rejected while preserving the verified prior state.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Sequence


SCHEMA = "centaur-circuit-breaker-v1"


def canonical_state_hash(state: Any) -> str:
    """Deterministic SHA-256 over canonical JSON representation of a step state."""
    raw = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def commit_or_keep(
    best_state: dict[str, Any] | None,
    candidate_state: dict[str, Any],
    *,
    min_improve: float = 0.0,
    strict_improve: bool = False,
) -> dict[str, Any]:
    """Monotonic commit-or-keep gate rejecting degraded, truncated, or invariant-failing retries."""
    if "score" not in candidate_state:
        raise ValueError("candidate_state must include numeric 'score'")

    cand_score = float(candidate_state["score"])
    invariants_ok = bool(candidate_state.get("invariants_ok", True))
    truncated = bool(candidate_state.get("truncated", False))
    empty = bool(candidate_state.get("empty", False))
    cand_hash = str(candidate_state.get("state_hash") or canonical_state_hash(candidate_state))

    prev_score = float(best_state["score"]) if best_state is not None else None
    delta = (cand_score - prev_score) if prev_score is not None else cand_score

    if not invariants_ok:
        return {
            "schema": SCHEMA,
            "decision": "KEEP_PRIOR",
            "committed": False,
            "reason": "HARD_INVARIANT_FAILED",
            "delta_score": round(delta, 6),
            "candidate_hash": cand_hash,
            "active_state": best_state,
        }
    if truncated or empty:
        return {
            "schema": SCHEMA,
            "decision": "KEEP_PRIOR",
            "committed": False,
            "reason": "TRUNCATED_OR_EMPTY_CANDIDATE",
            "delta_score": round(delta, 6),
            "candidate_hash": cand_hash,
            "active_state": best_state,
        }

    if prev_score is not None:
        improved = (delta > min_improve) if strict_improve else (delta >= min_improve)
        if not improved:
            return {
                "schema": SCHEMA,
                "decision": "KEEP_PRIOR",
                "committed": False,
                "reason": "NON_MONOTONIC_REGRESSION",
                "delta_score": round(delta, 6),
                "candidate_hash": cand_hash,
                "active_state": best_state,
            }

    return {
        "schema": SCHEMA,
        "decision": "COMMIT",
        "committed": True,
        "reason": "MONOTONIC_ADVANCE",
        "delta_score": round(delta, 6),
        "candidate_hash": cand_hash,
        "active_state": candidate_state,
    }


def evaluate_loop_trace(
    steps: Sequence[dict[str, Any]],
    *,
    max_stagnant: int = 2,
    min_improve: float = 1e-9,
    conf_jump_threshold: float = 0.15,
) -> dict[str, Any]:
    """Inspect a sequence of iterative attempts and trip on cycles, stagnation, or self-copy traps."""
    if not steps:
        raise ValueError("steps must be non-empty")
    if max_stagnant < 1:
        raise ValueError("max_stagnant must be >= 1")

    seen_hashes: dict[str, int] = {}
    triggered: list[str] = []
    reasons: list[str] = []

    best_idx: int | None = None
    best_score: float | None = None
    prev_score: float | None = None
    prev_conf: float | None = None
    stagnant_streak = 0

    for idx, step in enumerate(steps):
        if "score" not in step:
            raise ValueError(f"Step {idx} missing numeric 'score'")
        score = float(step["score"])
        invariants_ok = bool(step.get("invariants_ok", True))
        truncated = bool(step.get("truncated", False))
        conf = float(step["confidence"]) if step.get("confidence") is not None else None

        if "state_hash" in step and step["state_hash"] is not None:
            shash = str(step["state_hash"])
        elif "state" in step:
            shash = canonical_state_hash(step["state"])
        else:
            shash = canonical_state_hash(step)

        if shash in seen_hashes:
            if "CYCLE_DETECTED" not in triggered:
                triggered.append("CYCLE_DETECTED")
            reasons.append(f"step={idx}:revisited_state_of_step={seen_hashes[shash]}")
        else:
            seen_hashes[shash] = idx

        if idx > 0 and prev_score is not None:
            delta_score = score - prev_score
            if conf is not None and prev_conf is not None:
                conf_delta = conf - prev_conf
                if conf_delta >= conf_jump_threshold and delta_score <= 0.0:
                    if "SELF_COPY_CONFIDENCE_TRAP" not in triggered:
                        triggered.append("SELF_COPY_CONFIDENCE_TRAP")
                    reasons.append(
                        f"step={idx}:conf_delta=+{conf_delta:.4f}:delta_score={delta_score:.4f}"
                    )

            best_ref = best_score if best_score is not None else prev_score
            improved_best = invariants_ok and (not truncated) and ((score - best_ref) > min_improve)
            if improved_best:
                stagnant_streak = 0
            else:
                stagnant_streak += 1
                if stagnant_streak >= max_stagnant:
                    if "STAGNATION_ESCALATE" not in triggered:
                        triggered.append("STAGNATION_ESCALATE")
                    reasons.append(f"step={idx}:stagnant_streak={stagnant_streak}")

        if invariants_ok and not truncated:
            if best_score is None or score > best_score:
                best_score = score
                best_idx = idx

        prev_score = score
        prev_conf = conf

    halted = len(triggered) > 0
    return {
        "schema": SCHEMA,
        "status": "HALT_ESCALATE" if halted else "CONTINUE",
        "halted": halted,
        "n_steps": len(steps),
        "stagnant_streak": stagnant_streak,
        "best_step_index": best_idx,
        "best_score": round(best_score, 6) if best_score is not None else None,
        "triggered_breakers": triggered,
        "reasons": reasons,
        "recommended_action": "ESCALATE_OR_EXTERNAL_VERIFY" if halted else "CONTINUE_ITERATION",
    }
