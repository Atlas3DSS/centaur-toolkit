#!/usr/bin/env python3
"""Run the eight Centaur Toolkit checks from a non-interactive CLI.

The seal, scalpel, radar, pke, ledger, hygiene, energy and breaker commands
print JSON reports. The demo exercises all eight in a temporary workspace.
Gate decisions use exit code 0 for success and 2 for a stop.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any


def _load_json(path_str: str) -> Any:
    """Read a JSON value from a file or standard input.

    Args:
        path_str: UTF-8 input path, or '-' to read standard input.

    Returns:
        Decoded JSON value.

    Raises:
        OSError: The input cannot be read.
        json.JSONDecodeError: The input is invalid JSON.
    """
    if path_str == "-":
        return json.loads(sys.stdin.read())
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def run_all_tools_demo() -> dict[str, Any]:
    """Exercise all eight tools with temporary files and synthetic data.

    Returns:
        Selected results and a demo_passed flag that checks the expected
        successes and rejections.

    Raises:
        OSError: The temporary workspace cannot be created or used.
    """
    with tempfile.TemporaryDirectory(prefix="centaur_demo_") as td:
        from centaur_toolkit import (
            audit_hygiene,
            circuit_breaker,
            pke_costing_gate,
            radar_wrapper,
            scalpel_4cut,
            seal_prereg,
            standard_candle_energy,
        )
        from centaur_toolkit.verified_ledger_core import VerifiedLedger

        root = Path(td)
        proto = root / "protocol.md"
        code = root / "worker.py"
        proto.write_text(
            "# Demo Protocol\nExact sealed threshold.\n", encoding="utf-8"
        )
        code.write_text("def run():\n    return 42\n", encoding="utf-8")

        # 1. Seal & Verify
        seal_path = root / "seal.json"
        seal_prereg.seal_protocol_and_code(
            root_dir=root,
            protocol_file=proto,
            code_files=[code],
            seal_json_path=seal_path,
            utc_timestamp="2026-12-04T00:00:00Z",
        )
        seal_ok = seal_prereg.verify_seal(
            root_dir=root,
            seal_json_path=seal_path,
            result_timestamps_utc={"run_out": "2026-12-04T00:05:00Z"},
        )

        # 2. 4-Cut Scalpel
        decoy = scalpel_4cut.evaluate_cut4a_decoy(
            decoy_name="norm_reflect", verifier_accepted=False
        )
        toggle = scalpel_4cut.check_toggle_off_identity(
            [1.0, 2.0, 3.0], [1.0, 2.0, 3.0]
        )

        # 3. Radar
        rad = radar_wrapper.run_radar_selftest()

        # 4. PKE Gate + Kink-Aware Foveated Beam + MVQ
        fov = pke_costing_gate.foveate_ambiguity(
            evpi_bounds=(0.0, 4.0),
            c_ask_0=2.0,
            c_ask_1_bounds=(6.0, 6.0),
            eta_bounds=(0.5, 0.5),
            d_total_bounds=(0.4, 0.6),
        )
        mvq = pke_costing_gate.mvq_information_bounds(
            action_probs=[0.5, 0.5], channel_noise_eps=0.10
        )

        # 5. Verified Ledger
        with VerifiedLedger(root / "ledger.sqlite") as led:
            c1 = led.commit_or_keep(
                item_key="model_a",
                payload=b"v1",
                metric=0.90,
                invariants_ok=True,
            )
            c2 = led.commit_or_keep(
                item_key="model_a",
                payload=b"bad",
                metric=0.80,
                invariants_ok=True,
            )
            led.enqueue_hold_trigger(
                item_id="q1",
                wake_condition="patch_released",
                max_rot_deadline_utc="2026-12-05T00:00:00Z",
            )
            integ = led.verify_integrity()

        # 6. Audit Hygiene
        hyg = audit_hygiene.scan_workspace_hygiene(root)

        # 7. Standard Candle & Safe-KLD
        e_int = standard_candle_energy.integrate_energy_joules(
            [(0.0, 200.0), (10.0, 200.0)]
        )
        candle = standard_candle_energy.compute_standard_candle(
            total_joules=e_int["total_joules"],
            total_tokens=1000,
            n_correct=80,
            n_wrong=10,
            n_abstained=10,
        )
        kld = standard_candle_energy.evaluate_safe_kld_gate(0.05)

        # 8. Circuit Breaker (Self-Copy Confidence Trap & Stagnation)
        brk = circuit_breaker.evaluate_loop_trace(
            [
                {"state": {"step": 1}, "score": 0.50, "confidence": 0.60},
                {"state": {"step": 2}, "score": 0.50, "confidence": 0.90},
            ]
        )

        all_ok = (
            seal_ok["passed"]
            and decoy["passed"]
            and toggle["passed"]
            and rad["selftest_ok"]
            and (rad["certifies_zero_unknowns"] is False)
            and fov["initial_gate"]["zone"] == "ORANGE"
            and fov["recommended_mvq_target"] == "evpi"
            and fov["post_pin_midpoint_zone"] == "GREEN"
            and c1["committed"]
            and (not c2["committed"])
            and integ["passed"]
            and hyg["passed"]
            and candle["status"] == "VALID_CANDLE"
            and kld["naive_gate_false_green_trap"]
            and brk["halted"]
            and ("SELF_COPY_CONFIDENCE_TRAP" in brk["triggered_breakers"])
        )
        return {
            "demo_passed": all_ok,
            "seal_status": seal_ok["status"],
            "cut4a_status": decoy["status"],
            "cut4b_status": toggle["status"],
            "radar_selftest_ok": rad["selftest_ok"],
            "radar_certifies_zero_unknowns": rad["certifies_zero_unknowns"],
            "pke_foveated_target": fov["recommended_mvq_target"],
            "pke_post_pin_zone": fov["post_pin_midpoint_zone"],
            "mvq_noisy_floor_bits": mvq["noisy_question_floor_bits"],
            "ledger_integrity": integ["status"],
            "hygiene_status": hyg["status"],
            "candle_j_per_net_correct": candle["joules_per_net_correct"],
            "kld_tier_at_0p05": kld["tier"],
            "breaker_status": brk["status"],
            "breaker_triggered": brk["triggered_breakers"],
        }


def build_parser() -> argparse.ArgumentParser:
    """Construct the parser for centaur-kit.

    Returns:
        Argument parser with tool, action and option definitions.
    """
    ap = argparse.ArgumentParser(
        prog="centaur-kit",
        description=(
            "Centaur Toolkit v0.2 — Standalone Falsification, "
            "Verification, Breaker & Costing CLI."
        ),
    )
    sub = ap.add_subparsers(dest="tool", required=True)

    # Tool 1: seal
    p_seal = sub.add_parser(
        "seal", help="Create or verify SHA-256 pre-registration seals"
    )
    p_seal.add_argument("action", choices=("create", "verify"))
    p_seal.add_argument("--root", required=True)
    p_seal.add_argument("--seal-json", required=True)
    p_seal.add_argument("--protocol", default=None)
    p_seal.add_argument("--code", nargs="*", default=[])
    p_seal.add_argument("--results", nargs="*", default=[])

    # Tool 2: scalpel
    p_sc = sub.add_parser("scalpel", help="4-Cut Falsification Scalpel tests")
    p_sc.add_argument("action", choices=("perm", "mcnemar", "cut4a", "cut4b"))
    p_sc.add_argument(
        "--input", required=True, help="JSON file path or '-' for stdin"
    )

    # Tool 3: radar
    p_rad = sub.add_parser("radar", help="Layer-2 Bubble-Edge Radar (TW1-TW4)")
    p_rad.add_argument(
        "action", choices=("tw1", "tw2", "tw3", "tw4", "selftest")
    )
    p_rad.add_argument(
        "--input", default=None, help="JSON file path or '-' for stdin"
    )

    # Tool 4: pke
    p_pke = sub.add_parser(
        "pke", help="5-Action Optimal Stopping, PKE Gate, Foveation & Costing"
    )
    p_pke.add_argument(
        "action",
        choices=(
            "dp",
            "sandwich",
            "foveate",
            "batch",
            "mvq",
            "accuracy",
            "quant-knee",
        ),
    )
    p_pke.add_argument(
        "--input", required=True, help="JSON file path or '-' for stdin"
    )

    # Tool 5: ledger
    p_led = sub.add_parser(
        "ledger",
        help="Verified Ledger SQLite CAS + replayed hash-chained commits",
    )
    p_led.add_argument("action", choices=("commit", "verify", "hold", "poll"))
    p_led.add_argument("--db", required=True)
    p_led.add_argument(
        "--input", default=None, help="JSON file path or '-' for stdin"
    )

    # Tool 6: hygiene
    p_hyg = sub.add_parser(
        "hygiene",
        help=(
            "Leak scanner (text/logs/PNG), pragma scanner, "
            "and anti-slop linter"
        ),
    )
    p_hyg.add_argument("action", choices=("scan", "lint"))
    p_hyg.add_argument("--target", required=True)

    # Tool 7: energy
    p_en = sub.add_parser(
        "energy", help="Standard-Candle Joules / Net-Correct & Safe-KLD gate"
    )
    p_en.add_argument("action", choices=("candle", "safe-kld"))
    p_en.add_argument(
        "--input", required=True, help="JSON file path or '-' for stdin"
    )

    # Tool 8: breaker
    p_brk = sub.add_parser(
        "breaker",
        help="Bad-Loop Circuit Breaker, Self-Copy Trap & Commit-or-Keep",
    )
    p_brk.add_argument("action", choices=("check", "commit-or-keep"))
    p_brk.add_argument(
        "--input", required=True, help="JSON file path or '-' for stdin"
    )

    # End-to-end demo
    sub.add_parser(
        "demo", help="Run zero-mock end-to-end verification across all 8 tools"
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    """Run one command and write its JSON report to standard output.

    Args:
        argv: Command arguments excluding the program name, or None for
            sys.argv.

    Returns:
        Zero on success or two when the selected gate stops the run.

    Raises:
        SystemExit: The parser handles help or invalid arguments.
        OSError: An input or output file cannot be accessed.
        ValueError: JSON or a tool parameter is invalid.
        KeyError: A required input field is missing.
    """
    args = build_parser().parse_args(argv)
    out: dict[str, Any]
    exit_code = 0

    if args.tool == "demo":
        out = run_all_tools_demo()
        exit_code = 0 if out["demo_passed"] else 2
    elif args.tool == "seal":
        from centaur_toolkit import seal_prereg

        root = Path(args.root)
        if args.action == "create":
            out = seal_prereg.seal_protocol_and_code(
                root_dir=root,
                protocol_file=Path(args.protocol),
                code_files=[Path(c) for c in args.code],
                seal_json_path=Path(args.seal_json),
            )
        else:
            out = seal_prereg.verify_seal(
                root_dir=root,
                seal_json_path=Path(args.seal_json),
                result_files=[Path(r) for r in args.results],
            )
            exit_code = 0 if out["passed"] else 2
    elif args.tool == "scalpel":
        from centaur_toolkit import scalpel_4cut

        raw = _load_json(args.input)
        if args.action == "perm":
            out = scalpel_4cut.paired_permutation_test(
                raw["xs"], raw["ys"], n_perm=raw.get("n_perm", 1000)
            )
        elif args.action == "mcnemar":
            out = scalpel_4cut.exact_mcnemar_test(raw["a_pass"], raw["b_pass"])
        elif args.action == "cut4a":
            out = scalpel_4cut.evaluate_cut4a_decoy(
                decoy_name=raw["decoy_name"],
                verifier_accepted=raw["verifier_accepted"],
                proxy_passed=raw.get("proxy_passed", True),
            )
            exit_code = 0 if out["passed"] else 2
        else:
            out = scalpel_4cut.check_toggle_off_identity(
                raw["baseline_outputs"],
                raw["toggle_off_outputs"],
                max_abs_tol=raw.get("max_abs_tol", 0.0),
            )
            exit_code = 0 if out["passed"] else 2
    elif args.tool == "radar":
        from centaur_toolkit import radar_wrapper

        if args.action == "selftest":
            out = radar_wrapper.run_radar_selftest()
            exit_code = 0 if out["selftest_ok"] else 2
        else:
            raw = _load_json(args.input)
            if args.action == "tw1":
                out = radar_wrapper.tw1_good_turing(raw["observations"])
            elif args.action == "tw2":
                out = radar_wrapper.tw2_neptune_residuals(
                    raw["residuals"], raw.get("covariates")
                )
            elif args.action == "tw3":
                out = radar_wrapper.tw3_variance_excess(
                    raw["replicate_groups"],
                    sigma0=raw.get("sigma0"),
                    baseline_var=raw.get("baseline_var"),
                    baseline_df=raw.get("baseline_df"),
                )
            else:
                out = radar_wrapper.tw4_instrument_disagreement(
                    raw["verdicts_a"],
                    raw["verdicts_b"],
                    scores_a=raw.get("scores_a"),
                    scores_b=raw.get("scores_b"),
                )
    elif args.tool == "pke":
        from centaur_toolkit import pke_costing_gate

        raw = _load_json(args.input)
        if args.action == "dp":
            out = pke_costing_gate.solve_bellman_5action_dp(**raw)
        elif args.action == "sandwich":
            out = pke_costing_gate.evaluate_pke_hold_gate(**raw)
            exit_code = 0 if out["is_certified"] else 2
        elif args.action == "foveate":
            out = pke_costing_gate.foveate_ambiguity(
                evpi_bounds=tuple(raw["evpi_bounds"]),
                c_ask_0=raw["c_ask_0"],
                c_ask_1_bounds=tuple(raw["c_ask_1_bounds"]),
                eta_bounds=tuple(raw["eta_bounds"]),
                d_total_bounds=tuple(raw["d_total_bounds"]),
                probe_costs=raw.get("probe_costs"),
            )
            exit_code = 0 if out["initial_gate"]["is_certified"] else 2
        elif args.action == "batch":
            out = pke_costing_gate.schedule_attention_batch(
                raw["evpis"],
                raw["delays"],
                c_fresh=raw.get("c_fresh", 1.2),
                alpha_convex=raw.get("alpha_convex", 0.75),
            )
        elif args.action == "mvq":
            out = pke_costing_gate.mvq_information_bounds(**raw)
        elif args.action == "accuracy":
            out = pke_costing_gate.accuracy_costing_curve(**raw)
        else:
            out = pke_costing_gate.detect_quantization_pareto_knee(
                raw["operating_points"]
            )
    elif args.tool == "ledger":
        from centaur_toolkit.verified_ledger_core import VerifiedLedger

        with VerifiedLedger(Path(args.db)) as led:
            if args.action == "verify":
                out = led.verify_integrity()
                exit_code = 0 if out["passed"] else 2
            elif args.action == "commit":
                raw = _load_json(args.input)
                out = led.commit_or_keep(
                    item_key=raw["item_key"],
                    payload=str(raw["payload"]).encode("utf-8"),
                    metric=float(raw["metric"]),
                    invariants_ok=bool(raw["invariants_ok"]),
                )
                exit_code = 0 if out["committed"] else 2
            elif args.action == "hold":
                raw = _load_json(args.input)
                out = led.enqueue_hold_trigger(
                    item_id=raw["item_id"],
                    wake_condition=raw["wake_condition"],
                    max_rot_deadline_utc=raw["max_rot_deadline_utc"],
                )
            else:
                raw = _load_json(args.input) if args.input else {}
                out = led.poll_wake_queue(
                    fired_triggers=raw.get("fired_triggers"),
                    now_utc=raw.get("now_utc"),
                )
    elif args.tool == "hygiene":
        from centaur_toolkit import audit_hygiene

        target = Path(args.target)
        if args.action == "scan":
            out = audit_hygiene.scan_workspace_hygiene(target)
        else:
            out = audit_hygiene.lint_markdown_prose(target)
        exit_code = 0 if out["passed"] else 2
    elif args.tool == "energy":
        from centaur_toolkit import standard_candle_energy

        raw = _load_json(args.input)
        if args.action == "candle":
            if "power_trace" in raw:
                integ = standard_candle_energy.integrate_energy_joules(
                    raw["power_trace"]
                )
                total_j = integ["total_joules"]
            else:
                total_j = float(raw["total_joules"])
            out = standard_candle_energy.compute_standard_candle(
                total_joules=total_j,
                total_tokens=int(raw["total_tokens"]),
                n_correct=int(raw["n_correct"]),
                n_wrong=int(raw["n_wrong"]),
                n_abstained=int(raw.get("n_abstained", 0)),
                baseline_tokens=raw.get("baseline_tokens"),
                baseline_mtp_accept=raw.get("baseline_mtp_accept"),
                actual_mtp_accept=raw.get("actual_mtp_accept"),
            )
        else:
            out = standard_candle_energy.evaluate_safe_kld_gate(
                float(raw["kld_nats"]),
                horizon=int(raw.get("horizon", 24)),
                p_err_observed=raw.get("p_err_observed"),
            )
            exit_code = 0 if out["passes_strict_90pct_gate"] else 2
    else:  # breaker
        from centaur_toolkit import circuit_breaker

        raw = _load_json(args.input)
        if args.action == "check":
            out = circuit_breaker.evaluate_loop_trace(
                raw["steps"],
                max_stagnant=int(raw.get("max_stagnant", 2)),
                min_improve=float(raw.get("min_improve", 1e-9)),
                conf_jump_threshold=float(
                    raw.get("conf_jump_threshold", 0.15)
                ),
            )
            exit_code = 0 if not out["halted"] else 2
        else:
            out = circuit_breaker.commit_or_keep(
                raw.get("best_state"),
                raw["candidate_state"],
                min_improve=float(raw.get("min_improve", 0.0)),
                strict_improve=bool(raw.get("strict_improve", False)),
            )
            exit_code = 0 if out["committed"] else 2

    print(json.dumps(out, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
