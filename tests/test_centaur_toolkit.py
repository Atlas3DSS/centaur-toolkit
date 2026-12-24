#!/usr/bin/env python3
"""Exercise the eight Centaur Toolkit tools and their CLI.

Tests create temporary files, SQLite ledgers, PNG chunks and synthetic input
sequences. The final checks scan the checkout, lint its documentation and
verify the tool catalog.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

# Allow this test file to run directly from a source checkout.
if str(REPO_ROOT := Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import centaur_toolkit
from centaur_toolkit import (
    audit_hygiene,
    circuit_breaker,
    cli,
    pke_costing_gate,
    radar_wrapper,
    scalpel_4cut,
    seal_prereg,
    standard_candle_energy,
)
from centaur_toolkit.verified_ledger_core import (
    LedgerIntegrityError,
    VerifiedLedger,
)


def _make_png_with_chunks(chunks: list[tuple[bytes, bytes]]) -> bytes:
    """Build a one-pixel RGB image containing test metadata.

    Args:
        chunks: PNG chunk types and payloads to insert before the image
            data.

    Returns:
        Encoded PNG bytes with a checksum for each chunk.
    """

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        """Encode one PNG chunk with its length and checksum.

        Args:
            ctype: Four-byte chunk type.
            data: Raw chunk payload.

        Returns:
            Length, type, payload and CRC in PNG wire order.
        """
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", crc)
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    out = [b"\x89PNG\r\n\x1a\n", _chunk(b"IHDR", ihdr)]
    for ctype, data in chunks:
        out.append(_chunk(ctype, data))
    out.append(_chunk(b"IDAT", idat))
    out.append(_chunk(b"IEND", b""))
    return b"".join(out)


def _locate_authoritative_radar() -> Path | None:
    """Locate the optional external Radar implementation.

    Returns:
        File named by CENTAUR_AUTH_RADAR, or None if unset or missing.
    """
    env_p = os.environ.get("CENTAUR_AUTH_RADAR")
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    return None


class TestTool1SealPrereg(unittest.TestCase):
    """Check protocol locks, chronology and checksum manifests."""

    def test_seal_verify_mutation_chronology_and_sha256sums(self) -> None:
        """Verify seals and detect edited files and backdated results."""
        self.assertEqual(centaur_toolkit.__version__, "0.2.0")
        with tempfile.TemporaryDirectory(prefix="t1_seal_") as td:
            root = Path(td)
            proto = root / "PRE_REG.md"
            worker = root / "worker.py"
            proto.write_text(
                "# Sealed Protocol\nThreshold: 0.01\n", encoding="utf-8"
            )
            worker.write_text("VALUE = 1\n", encoding="utf-8")
            seal_json = root / "seal.json"
            p_sha = root / "PRE_REG.md.sha256"
            c_sha = root / "CODE.sha256"

            doc = seal_prereg.seal_protocol_and_code(
                root_dir=root,
                protocol_file=proto,
                code_files=[worker, worker],
                seal_json_path=seal_json,
                protocol_sha_path=p_sha,
                code_sha_path=c_sha,
                utc_timestamp="2026-12-04T00:00:00Z",
            )
            self.assertEqual(len(doc["code_files"]), 1)
            self.assertTrue(p_sha.is_file() and c_sha.is_file())

            res = root / "out.json"
            res.write_text('{"ok": true}\n', encoding="utf-8")
            ok_rep = seal_prereg.verify_seal(
                root_dir=root,
                seal_json_path=seal_json,
                result_files=[res],
                result_timestamps_utc={"job_done": "2026-12-04T00:02:00Z"},
            )
            self.assertTrue(ok_rep["passed"])

            early_rep = seal_prereg.verify_seal(
                root_dir=root,
                seal_json_path=seal_json,
                result_files=[root / "missing_out.json"],
                result_timestamps_utc={"early": "2026-12-03T23:59:00Z"},
            )
            self.assertFalse(early_rep["passed"])
            self.assertTrue(
                any(
                    "TIMESTAMP_PREDATES_SEAL" in r
                    for r in early_rep["reasons"]
                )
            )
            self.assertTrue(
                any("MISSING_RESULT_FILE" in r for r in early_rep["reasons"])
            )

            os.utime(res, (1700000000, 1700000000))
            old_mtime = seal_prereg.verify_seal(
                root_dir=root, seal_json_path=seal_json, result_files=[res]
            )
            self.assertFalse(old_mtime["passed"])
            self.assertTrue(
                any("RESULT_PREDATES_SEAL" in r for r in old_mtime["reasons"])
            )

            worker.write_text("VALUE = 2\n", encoding="utf-8")
            mut_rep = seal_prereg.verify_seal(
                root_dir=root, seal_json_path=seal_json
            )
            self.assertIn("POST_SEAL_MUTATION:worker.py", mut_rep["reasons"])

            worker.unlink()
            raw_seal = json.loads(seal_json.read_text(encoding="utf-8"))
            raw_seal["manifest_sha256"] = "f" * 64
            seal_json.write_text(json.dumps(raw_seal), encoding="utf-8")
            tamp_rep = seal_prereg.verify_seal(
                root_dir=root, seal_json_path=seal_json
            )
            self.assertIn("MANIFEST_HASH_TAMPERED", tamp_rep["reasons"])
            self.assertIn("MISSING_LOCKED_FILE:worker.py", tamp_rep["reasons"])

            sums = root / "SHA256SUMS.txt"
            rows = seal_prereg.build_sha256sums(root, sums)
            self.assertGreater(len(rows), 0)
            self.assertTrue(
                seal_prereg.verify_sha256sums(root, sums)["passed"]
            )
            proto.write_text("MUTATED\n", encoding="utf-8")
            with sums.open("a", encoding="utf-8") as fh:
                fh.write("badline\n" + "0" * 64 + "  ghost.txt\n")
            bad_sums = seal_prereg.verify_sha256sums(root, sums)
            self.assertFalse(bad_sums["passed"])
            self.assertGreaterEqual(len(bad_sums["failures"]), 3)

            self.assertTrue(seal_prereg.utc_now_iso().endswith("Z"))
            self.assertIsNotNone(
                seal_prereg.parse_utc_iso("2026-12-04T00:00:00")
            )
            with self.assertRaises(FileNotFoundError):
                seal_prereg.seal_protocol_and_code(
                    root_dir=root,
                    protocol_file=root / "nope.md",
                    code_files=[],
                    seal_json_path=seal_json,
                )
            with self.assertRaises(FileNotFoundError):
                seal_prereg.seal_protocol_and_code(
                    root_dir=root,
                    protocol_file=proto,
                    code_files=[root / "nope.py"],
                    seal_json_path=seal_json,
                )


class TestTool2Scalpel4Cut(unittest.TestCase):
    """Check paired tests, verifier controls and failure classification."""

    def test_permutation_mcnemar_decoys_toggle_weights_and_ops_censored(
        self,
    ) -> None:
        """Check paired outcomes, decoys, drift and operational failures."""
        p_sig = scalpel_4cut.paired_permutation_test(
            [10, 11, 12, 10, 11, 12], [1, 2, 1, 2, 1, 2], n_perm=200
        )
        self.assertLess(p_sig["p_perm_two_sided"], 0.05)
        with self.assertRaises(ValueError):
            scalpel_4cut.paired_permutation_test([], [])
        with self.assertRaises(ValueError):
            scalpel_4cut.paired_permutation_test([1.0], [1.0], n_perm=0)

        m_sig = scalpel_4cut.exact_mcnemar_test(
            [1] * 12 + [0, 0], [0] * 12 + [0, 1]
        )
        self.assertLess(m_sig["p_exact_two_sided"], 0.01)
        m_tie = scalpel_4cut.exact_mcnemar_test([1, 0, 1], [1, 0, 1])
        self.assertEqual(m_tie["p_exact_two_sided"], 1.0)
        with self.assertRaises(ValueError):
            scalpel_4cut.exact_mcnemar_test([1], [1, 0])

        mirage = scalpel_4cut.matched_budget_decoy_check(
            [0.0] * 10, [0.0] * 10, n_perm=100
        )
        self.assertEqual(mirage["verdict"], "FALSIFIED_BY_DECOY")
        genuine = scalpel_4cut.matched_budget_decoy_check(
            [5.0] * 12, [1.0] * 12, n_perm=200
        )
        self.assertEqual(genuine["verdict"], "BEATS_DECOY")

        self.assertEqual(
            scalpel_4cut.evaluate_cut4a_decoy(
                decoy_name="r", verifier_accepted=False
            )["status"],
            "FAIL_CLOSED",
        )
        self.assertEqual(
            scalpel_4cut.evaluate_cut4a_decoy(
                decoy_name="r", verifier_accepted=True
            )["status"],
            "ESCAPED_AUDIT",
        )

        self.assertTrue(
            scalpel_4cut.check_toggle_off_identity([1.5, -2.0], [1.5, -2.0])[
                "passed"
            ]
        )
        self.assertFalse(
            scalpel_4cut.check_toggle_off_identity([1.5, -2.0], [1.5, -1.9])[
                "passed"
            ]
        )
        with self.assertRaises(ValueError):
            scalpel_4cut.check_toggle_off_identity([], [])

        self.assertTrue(
            scalpel_4cut.check_weight_sha256_integrity(
                {"w0": "aaa"}, {"w0": "aaa"}
            )["passed"]
        )
        self.assertFalse(
            scalpel_4cut.check_weight_sha256_integrity(
                {"w0": "aaa"}, {"w0": "bbb"}
            )["passed"]
        )
        with self.assertRaises(ValueError):
            scalpel_4cut.check_weight_sha256_integrity({}, {})

        self.assertEqual(
            scalpel_4cut.classify_outcome(passed=False, ops_error="CUDA_OOM")[
                "classification"
            ],
            "OPS_CENSORED",
        )
        self.assertEqual(
            scalpel_4cut.classify_outcome(passed=False)["classification"],
            "SCIENTIFIC_FALSIFIED",
        )
        self.assertEqual(
            scalpel_4cut.classify_outcome(passed=True)["classification"],
            "SUPPORTED",
        )


class TestTool3RadarWrapper(unittest.TestCase):
    """Exercise the four Radar alarms and their input checks."""

    def test_tw1_tw2_tw3_tw4_selftest_and_authoritative_delegation(
        self,
    ) -> None:
        """Test planted anomalies and optional Radar delegation."""
        st = radar_wrapper.run_radar_selftest()
        self.assertTrue(st["selftest_ok"])
        self.assertIs(st["certifies_zero_unknowns"], False)
        self.assertIs(
            st["absence_of_alarm_is_not_proof_of_completeness"], True
        )

        auth = _locate_authoritative_radar()
        if auth is not None:
            st_auth = radar_wrapper.run_radar_selftest(
                authoritative_radar_path=auth
            )
            self.assertTrue(st_auth["selftest_ok"])
            self.assertIs(st_auth["certifies_zero_unknowns"], False)
        with self.assertRaises(FileNotFoundError):
            radar_wrapper.load_authoritative_radar(
                Path("/nonexistent_auth_radar.py")
            )

        self.assertFalse(
            radar_wrapper.tw1_good_turing(["a"] * 20 + ["b"] * 20, n_boot=40)[
                "fired"
            ]
        )
        with self.assertRaises(ValueError):
            radar_wrapper.tw1_good_turing([])

        xs = [float(i) for i in range(16)]
        cats = ["A" if i < 8 else "B" for i in range(16)]
        r2 = radar_wrapper.tw2_neptune_residuals(
            [1.0 if c == "A" else -1.0 for c in cats],
            {"grp": cats, "num": xs},
            n_perm=120,
        )
        self.assertTrue(r2["fired"])
        with self.assertRaises(ValueError):
            radar_wrapper.tw2_neptune_residuals([1.0, 2.0])
        with self.assertRaises(ValueError):
            radar_wrapper.tw2_neptune_residuals(xs, {"bad": [1, 2]})

        self.assertFalse(
            radar_wrapper.tw3_variance_excess([[1.0, 1.0, 1.0]], sigma0=0.0)[
                "fired"
            ]
        )
        self.assertTrue(
            radar_wrapper.tw3_variance_excess([[1.0, 1.0001]], sigma0=0.0)[
                "fired"
            ]
        )
        self.assertFalse(
            radar_wrapper.tw3_variance_excess(
                [[0.0, 0.1, 0.0, 0.1]], sigma0=1.0
            )["fired"]
        )
        self.assertTrue(
            radar_wrapper.tw3_variance_excess(
                [[0.0, 10.0, 0.0, 10.0]], sigma0=0.2
            )["fired"]
        )
        self.assertTrue(
            radar_wrapper.tw3_variance_excess(
                [[0.0, 10.0, 0.0, 10.0], [0.0, 10.0, 0.0, 10.0]],
                baseline_var=0.5,
                baseline_df=20,
            )["fired"]
        )
        self.assertFalse(
            radar_wrapper.tw3_variance_excess(
                [[0.0, 0.01, 0.0, 0.01]], baseline_var=1.0, baseline_df=4
            )["fired"]
        )
        with self.assertRaises(ValueError):
            radar_wrapper.tw3_variance_excess([[1.0]], sigma0=0.0)
        with self.assertRaises(ValueError):
            radar_wrapper.tw3_variance_excess([[1.0, 2.0]])

        r4_fg = radar_wrapper.tw4_instrument_disagreement(
            [1, 1, 1, 1, 1, 1],
            [1, 0, 0, 0, 1, 0],
            scores_a=[1, 2, 3, 4, 5, 6],
            scores_b=[6, 1, 2, 3, 5, 1],
        )
        self.assertTrue(r4_fg["fired"])
        self.assertAlmostEqual(
            r4_fg["false_green_rate_given_a_pass"], 4 / 6, places=4
        )
        self.assertIsNone(
            radar_wrapper.tw4_instrument_disagreement([1, 1, 1], [1, 1, 1])[
                "cohens_kappa"
            ]
        )
        with self.assertRaises(ValueError):
            radar_wrapper.tw4_instrument_disagreement([], [])
        with self.assertRaises(ValueError):
            radar_wrapper.tw4_instrument_disagreement(
                [1, 0], [1, 0], scores_a=[1.0], scores_b=[1.0, 2.0]
            )


class TestTool4PkeCostingGate(unittest.TestCase):
    """Check decision boundaries, information costs and precision tradeoffs."""

    def test_5action_dp_kink_foveation_a2_mvq_band_accuracy_and_quant_knee(
        self,
    ) -> None:
        """Check stopping, probe ranking, parity and precision costs."""
        dp_kill = pke_costing_gate.solve_bellman_5action_dp(
            p=0.5,
            reward=10.0,
            loss=10.0,
            c_ask_0=2.0,
            c_ask_future=2.0,
            eta=0.0,
            d_wait=0.5,
            horizon=3,
        )
        self.assertTrue(dp_kill["zero_signal_procrastination_blocked"])
        self.assertLess(dp_kill["delta_hold_vs_3act"], 0.0)

        dp_t0 = pke_costing_gate.solve_bellman_5action_dp(
            p=0.5,
            reward=10.0,
            loss=10.0,
            c_ask_0=4.0,
            c_ask_future=1.0,
            eta=0.9,
            d_wait=0.2,
            horizon=0,
            allow_loop=True,
        )
        self.assertEqual(dp_t0["optimal_value"], dp_t0["best_3act_value"])

        dp_hold = pke_costing_gate.solve_bellman_5action_dp(
            p=0.5,
            reward=10.0,
            loss=10.0,
            c_ask_0=4.0,
            c_ask_future=2.0,
            eta=0.65,
            d_wait=0.5,
            n_blocked=0,
            c_burn=0.35,
            lambda_rot=0.0,
            l_rot=15.0,
            horizon=1,
        )
        self.assertEqual(dp_hold["optimal_action"], "HOLD_UNTIL")
        self.assertAlmostEqual(dp_hold["n_hold_star_1step"], 8.0, places=3)
        self.assertAlmostEqual(
            dp_hold["lambda_rot_star_1step"], 0.18667, places=4
        )

        dp_loop = pke_costing_gate.solve_bellman_5action_dp(
            p=0.20,
            reward=10.0,
            loss=10.0,
            c_ask_0=9.0,
            c_ask_future=9.0,
            eta=0.0,
            d_wait=1.0,
            horizon=4,
            allow_loop=True,
            c_tok=0.3,
            loop_p_max=0.90,
            loop_rate=0.6,
        )
        self.assertEqual(dp_loop["optimal_action"], "LOOP_STEP")
        with self.assertRaises(ValueError):
            pke_costing_gate.solve_bellman_5action_dp(
                p=0.5,
                reward=10.0,
                loss=10.0,
                c_ask_0=1.0,
                c_ask_future=1.0,
                eta=0.0,
                d_wait=0.0,
                horizon=-1,
            )
        with self.assertRaises(ValueError):
            pke_costing_gate.abstention_threshold(0.0, 1.0)

        # PKE traffic-light sandwich (GREEN, BLUE, ORANGE) + loop sandwich
        self.assertEqual(
            pke_costing_gate.evaluate_pke_hold_gate(
                evpi_lo=4.5,
                evpi_hi=5.5,
                c_ask_0=4.0,
                c_ask_1_lo=1.5,
                c_ask_1_hi=2.0,
                eta_lo=0.5,
                eta_hi=0.7,
                d_total_lo=0.2,
                d_total_hi=0.4,
            )["zone"],
            "GREEN",
        )
        self.assertEqual(
            pke_costing_gate.evaluate_pke_hold_gate(
                evpi_lo=1.0,
                evpi_hi=6.0,
                c_ask_0=2.0,
                c_ask_1_lo=2.5,
                c_ask_1_hi=3.5,
                eta_lo=0.0,
                eta_hi=0.05,
                d_total_lo=3.0,
                d_total_hi=5.0,
            )["zone"],
            "BLUE",
        )
        with self.assertRaises(ValueError):
            pke_costing_gate.evaluate_pke_hold_gate(
                evpi_lo=5.0,
                evpi_hi=4.0,
                c_ask_0=1.0,
                c_ask_1_lo=1.0,
                c_ask_1_hi=1.0,
                eta_lo=0.0,
                eta_hi=0.0,
                d_total_lo=0.0,
                d_total_hi=0.0,
            )

        self.assertEqual(
            pke_costing_gate.evaluate_pke_loop_gate(
                g_lo=0.5, g_hi=0.8, c_tok_lo=0.1, c_tok_hi=0.2
            )["zone"],
            "GREEN",
        )
        self.assertEqual(
            pke_costing_gate.evaluate_pke_loop_gate(
                g_lo=-0.1, g_hi=0.0, c_tok_lo=0.1, c_tok_hi=0.2
            )["zone"],
            "BLUE",
        )
        self.assertEqual(
            pke_costing_gate.evaluate_pke_loop_gate(
                g_lo=0.1, g_hi=0.3, c_tok_lo=0.15, c_tok_hi=0.25
            )["zone"],
            "ORANGE",
        )
        with self.assertRaises(ValueError):
            pke_costing_gate.evaluate_pke_loop_gate(
                g_lo=0.5, g_hi=0.1, c_tok_lo=0.1, c_tok_hi=0.2
            )

        # [A2] Exact non-monotonic tent-kink case (c_ask_0 = 2 < c_ask_1 = 6):
        # EVPI 0 and 4 both give -0.5, but the peak at 2 gives +0.5.
        # Leverage 0.5 beats delay leverage 0.1 and resolves ORANGE to GREEN.
        fov_kink = pke_costing_gate.foveate_ambiguity(
            evpi_bounds=(0.0, 4.0),
            c_ask_0=2.0,
            c_ask_1_bounds=(6.0, 6.0),
            eta_bounds=(0.5, 0.5),
            d_total_bounds=(0.4, 0.6),
        )
        self.assertEqual(fov_kink["initial_gate"]["zone"], "ORANGE")
        self.assertEqual(fov_kink["recommended_mvq_target"], "evpi")
        self.assertAlmostEqual(
            fov_kink["top_leverage_per_cost"], 0.5, places=5
        )
        self.assertTrue(fov_kink["collapses_ambiguity_at_midpoint"])
        self.assertEqual(fov_kink["post_pin_midpoint_zone"], "GREEN")

        fov_cert = pke_costing_gate.foveate_ambiguity(
            evpi_bounds=(5.0, 5.0),
            c_ask_0=4.0,
            c_ask_1_bounds=(2.0, 2.0),
            eta_bounds=(0.6, 0.6),
            d_total_bounds=(0.5, 0.5),
        )
        self.assertIsNone(fov_cert["recommended_mvq_target"])
        with self.assertRaises(ValueError):
            pke_costing_gate.foveate_ambiguity(
                evpi_bounds=(4.0, 5.0),
                c_ask_0=4.0,
                c_ask_1_bounds=(1.0, 2.0),
                eta_bounds=(0.1, 0.9),
                d_total_bounds=(0.5, 1.0),
                probe_costs={"eta": 0.0},
            )

        # Attention-saturation convex batch scheduler
        batch = pke_costing_gate.schedule_attention_batch(
            [6.0, 5.0, 4.0, 3.0, 2.5], [4.0, 3.5, 2.0, 0.5, 0.3]
        )
        self.assertGreater(batch["gain_vs_ask_all"], 0.0)
        self.assertGreater(batch["gain_vs_hold_all"], 0.0)
        with self.assertRaises(ValueError):
            pke_costing_gate.schedule_attention_batch([], [])

        # [A2] Repetition-3 wins only between the two crossover points.
        mvq_zero = pke_costing_gate.mvq_information_bounds(
            action_probs=[1.0, 0.0], channel_noise_eps=0.0
        )
        self.assertTrue(mvq_zero["zero_question_regime"])
        mvq_mid = pke_costing_gate.mvq_information_bounds(
            action_probs=[0.5, 0.5],
            channel_noise_eps=0.12,
            c_bare=1.0,
            c_parity=1.35,
            l_misread=10.0,
        )
        self.assertEqual(
            mvq_mid["recommended_protocol"], "PARITY_CHECKED_WITNESS"
        )
        band = mvq_mid["parity_crossover_band"]
        self.assertIsNotNone(band)
        self.assertLess(band[0], 0.12)
        self.assertLess(0.12, band[1])
        self.assertLess(band[1], 0.45)

        mvq_high_noise = pke_costing_gate.mvq_information_bounds(
            action_probs=[0.5, 0.5],
            channel_noise_eps=0.45,
            c_bare=1.0,
            c_parity=1.35,
            l_misread=10.0,
        )
        self.assertEqual(
            mvq_high_noise["recommended_protocol"], "BARE_1BIT_MVQ"
        )

        mvq_quad = pke_costing_gate.mvq_information_bounds(
            action_probs=[0.25, 0.75],
            channel_noise_eps=0.10,
            c_bare=1.0,
            c_parity=1.20,
            l_misread=10.0,
            parity_error_fn="witness_quadratic",
        )
        self.assertEqual(mvq_quad["parity_crossover_band"][1], 0.5)
        mvq_cheap_par = pke_costing_gate.mvq_information_bounds(
            action_probs=[0.5, 0.5],
            channel_noise_eps=0.05,
            c_bare=1.0,
            c_parity=0.9,
        )
        self.assertEqual(mvq_cheap_par["parity_crossover_band"], [0.0, 0.5])

        with self.assertRaises(ValueError):
            pke_costing_gate.binary_entropy_bits(1.5)
        with self.assertRaises(ValueError):
            pke_costing_gate.action_entropy_bits([0.3, 0.3])
        with self.assertRaises(ValueError):
            pke_costing_gate.mvq_information_bounds(
                action_probs=[0.5, 0.5], channel_noise_eps=0.5
            )
        with self.assertRaises(ValueError):
            pke_costing_gate.mvq_information_bounds(
                action_probs=[0.5, 0.5], l_misread=0.0
            )

        # Accuracy costing + quantization knee
        acc_c = pke_costing_gate.accuracy_costing_curve(
            l_err=20.0,
            a_asymptote=0.90,
            c_audit_external=20.0,
            c_tap_external=0.05,
            c_internal_reverify=6.433,
            n_reuses=10,
        )
        self.assertAlmostEqual(
            acc_c["marginal_cost_dC_da_at_a_star"], 20.0, places=3
        )
        self.assertAlmostEqual(
            acc_c["amortization_threshold_n_star"], 3.1333, places=2
        )
        with self.assertRaises(ValueError):
            pke_costing_gate.accuracy_costing_curve(l_err=-1.0)
        with self.assertRaises(ValueError):
            pke_costing_gate.accuracy_costing_curve(l_err=10.0, n_reuses=0)

        q_knee = pke_costing_gate.detect_quantization_pareto_knee(
            [
                {
                    "name": "FP16",
                    "bits": 16,
                    "watts": 250,
                    "tok_per_s": 50,
                    "tokens_per_task": 200,
                    "net_accuracy": 0.80,
                },
                {
                    "name": "INT4",
                    "bits": 4,
                    "watts": 180,
                    "tok_per_s": 120,
                    "tokens_per_task": 200,
                    "net_accuracy": 0.78,
                },
                {
                    "name": "INT2_BROKEN",
                    "bits": 2,
                    "watts": 150,
                    "tok_per_s": 140,
                    "tokens_per_task": 350,
                    "net_accuracy": 0.15,
                },
            ]
        )
        self.assertEqual(q_knee["knee_point"], "INT4")
        self.assertIn("INT2_BROKEN", q_knee["false_savings_reversals"])
        q_bad = pke_costing_gate.detect_quantization_pareto_knee(
            [
                {
                    "name": "A",
                    "bits": 8,
                    "watts": 100,
                    "tok_per_s": 50,
                    "tokens_per_task": 100,
                    "net_accuracy": -0.1,
                },
                {
                    "name": "B",
                    "bits": 4,
                    "watts": 100,
                    "tok_per_s": 50,
                    "tokens_per_task": 100,
                    "net_accuracy": 0.0,
                },
            ]
        )
        self.assertIsNone(q_bad["knee_point"])
        with self.assertRaises(ValueError):
            pke_costing_gate.detect_quantization_pareto_knee(
                [
                    {
                        "name": "solo",
                        "bits": 4,
                        "watts": 1,
                        "tok_per_s": 1,
                        "tokens_per_task": 1,
                        "net_accuracy": 0.5,
                    }
                ]
            )
        with self.assertRaises(ValueError):
            pke_costing_gate.detect_quantization_pareto_knee(
                [
                    {
                        "name": "A",
                        "bits": 8,
                        "watts": 100,
                        "tok_per_s": 0,
                        "tokens_per_task": 100,
                        "net_accuracy": 0.5,
                    },
                    {
                        "name": "B",
                        "bits": 4,
                        "watts": 100,
                        "tok_per_s": 50,
                        "tokens_per_task": 100,
                        "net_accuracy": 0.5,
                    },
                ]
            )


class TestTool5VerifiedLedgerCoreA1(unittest.TestCase):
    """Test SQLite commit rules and audit replay."""

    def test_monotonic_commits_wake_queue_and_a1_tombstone_swap_detection(
        self,
    ) -> None:
        """Check monotonic commits, wake events and replay after tampering."""
        with tempfile.TemporaryDirectory(prefix="t5_led_") as td:
            db_p = Path(td) / "ledger.sqlite"
            with VerifiedLedger(db_p) as led:
                r1 = led.commit_or_keep(
                    item_key="build_a",
                    payload=b"good_v1",
                    metric=1.0,
                    invariants_ok=True,
                )
                self.assertTrue(r1["committed"])
                self.assertEqual(
                    led.get_blob(r1["proposal_digest"]), b"good_v1"
                )

                r2 = led.commit_or_keep(
                    item_key="build_a",
                    payload=b"tombstone_v0",
                    metric=0.5,
                    invariants_ok=True,
                )
                r3 = led.commit_or_keep(
                    item_key="build_a",
                    payload=b"bad_inv",
                    metric=2.0,
                    invariants_ok=False,
                )
                self.assertFalse(r2["committed"])
                self.assertFalse(r3["committed"])

                with self.assertRaises(ValueError):
                    led.enqueue_hold_trigger(
                        item_id="q0",
                        wake_condition="  ",
                        max_rot_deadline_utc="2026-12-05T00:00:00Z",
                    )
                led.enqueue_hold_trigger(
                    item_id="q1",
                    wake_condition="patch_ready",
                    max_rot_deadline_utc="2026-12-05T00:00:00Z",
                )
                led.enqueue_hold_trigger(
                    item_id="q2",
                    wake_condition="ci_green",
                    max_rot_deadline_utc="2026-12-04T01:00:00Z",
                )
                led.enqueue_hold_trigger(
                    item_id="q3",
                    wake_condition="manual_ok",
                    max_rot_deadline_utc="2026-12-10T00:00:00Z",
                )
                poll = led.poll_wake_queue(
                    fired_triggers={"patch_ready"},
                    now_utc="2026-12-04T02:00:00Z",
                )
                self.assertEqual(
                    [x["item_id"] for x in poll["due_by_trigger"]], ["q1"]
                )
                self.assertEqual(
                    [x["item_id"] for x in poll["rot_deadline_expired"]],
                    ["q2"],
                )
                self.assertEqual(
                    [x["item_id"] for x in poll["still_holding"]], ["q3"]
                )

                led.resolve_wake_item(
                    item_id="q1", resolution="ASKED_AND_RESOLVED"
                )
                with self.assertRaises(KeyError):
                    led.resolve_wake_item(
                        item_id="missing_q", resolution="DONE"
                    )

                self.assertTrue(led.verify_integrity()["passed"])
                with self.assertRaises(LedgerIntegrityError):
                    led.get_blob("a" * 64)

            # [A1] Swap a head with a tombstone and edit the wake queue
            # without recording either change in the audit chain.
            conn = sqlite3.connect(str(db_p))
            with conn:
                conn.execute(
                    "UPDATE heads SET blob_digest = ?, metric = ? "
                    "WHERE item_key = ?",
                    (r2["proposal_digest"], 0.5, "build_a"),
                )
                conn.execute(
                    "UPDATE wake_queue SET wake_condition = "
                    "'tampered_trigger' WHERE item_id = 'q2'"
                )
            conn.close()

            with VerifiedLedger(db_p) as led2:
                integ_a1 = led2.verify_integrity()
                self.assertFalse(integ_a1["passed"])
                self.assertEqual(
                    integ_a1["status"], "FAIL_CLOSED_INTEGRITY_ERROR"
                )
                self.assertIn(
                    "HEAD_AUDIT_MISMATCH:build_a", integ_a1["errors"]
                )
                self.assertIn(
                    "WAKE_QUEUE_AUDIT_MISMATCH:q2", integ_a1["errors"]
                )

            # Also test direct CAS blob corruption + audit_chain tamper
            conn2 = sqlite3.connect(str(db_p))
            with conn2:
                conn2.execute(
                    "UPDATE cas_blobs SET payload = ? WHERE digest = ?",
                    (b"EVIL", r1["proposal_digest"]),
                )
                conn2.execute(
                    "UPDATE audit_chain SET metric = 999.0 WHERE seq = 1"
                )
            conn2.close()
            with VerifiedLedger(db_p) as led3:
                integ_c = led3.verify_integrity()
                self.assertTrue(
                    any("CAS_BLOB_CORRUPT" in e for e in integ_c["errors"])
                )
                self.assertTrue(
                    any(
                        "AUDIT_ENTRY_HASH_TAMPERED" in e
                        for e in integ_c["errors"]
                    )
                )
                with self.assertRaises(LedgerIntegrityError):
                    led3.get_blob(r1["proposal_digest"])


class TestTool6AuditHygieneA3(unittest.TestCase):
    """Test workspace scans and traced line coverage."""

    def test_pragma_compressed_itxt_log_scan_slop_and_strict_coverage(
        self,
    ) -> None:
        """Check exclusions, metadata and log leaks, prose and coverage."""
        with tempfile.TemporaryDirectory(prefix="t6_hyg_") as td:
            root = Path(td)
            fake_ts = "alpha." + "ts." + "net"
            fake_cgnat = ".".join(["100", "64", "9", "42"])
            fake_lan = ".".join(["192", "168", "1", "9"])
            fake_path = "/" + "ho" + "me/alice/proj"
            fake_ticket = "#" + "1999"
            fake_att = "att" + "-1234abcd"
            fake_pragma = "#" + " pragma:" + " no cover"

            clean_py = root / "clean_mod.py"
            clean_py.write_text(
                'MSG = "pragma:" + " no cover"\ndef f(x):\n    return x + 1\n',
                encoding="utf-8",
            )
            dirty_py = root / "dirty_mod.py"
            dirty_py.write_text(
                f"def g():  {fake_pragma}\n    return 0\n", encoding="utf-8"
            )
            self.assertTrue(
                audit_hygiene.scan_pragma_exclusions([clean_py])["passed"]
            )
            self.assertFalse(
                audit_hygiene.scan_pragma_exclusions([dirty_py])["passed"]
            )

            # [A3] Include tEXt, zTXt and both raw and compressed iTXt.
            itxt_raw = (
                b"Note\x00\x00\x00\x00\x00"
                + f"{fake_cgnat} {fake_ticket}".encode("utf-8")
            )
            itxt_comp = b"Secret\x00\x01\x00\x00\x00" + zlib.compress(
                f"{fake_path}/secret.bin".encode("utf-8")
            )
            png_dirty = root / "plot_leak.png"
            png_dirty.write_bytes(
                _make_png_with_chunks(
                    [
                        (b"tEXt", f"Host\x00{fake_ts}".encode("latin-1")),
                        (
                            b"zTXt",
                            b"Lan\x00\x00"
                            + zlib.compress(fake_lan.encode("utf-8")),
                        ),
                        (b"iTXt", itxt_raw),
                        (b"iTXt", itxt_comp),
                    ]
                )
            )
            png_hits = audit_hygiene.scan_png_metadata_leaks(png_dirty)
            rules_hit = {h["rule"] for h in png_hits}
            self.assertIn("tailscale_domain", rules_hit)
            self.assertIn("rfc1918_private_ip", rules_hit)
            self.assertIn("cgnat_tailscale_ip", rules_hit)
            self.assertIn("internal_ticket_id", rules_hit)
            self.assertIn("unix_home_path", rules_hit)

            # Fallback decode on non-standard iTXt + invalid PNG signature
            self.assertEqual(
                audit_hygiene._decode_png_itxt(b"raw_no_nuls"), "raw_no_nuls"
            )
            not_png = root / "not.png"
            not_png.write_bytes(b"NOT_A_PNG")
            with self.assertRaises(ValueError):
                audit_hygiene.scan_png_metadata_leaks(not_png)

            # [A3] .log file leak is scanned by scan_workspace_hygiene
            log_dir = root / "logs_case"
            log_dir.mkdir()
            (log_dir / "runner.log").write_text(
                f"Worker reached {fake_lan}\n", encoding="utf-8"
            )
            ws_log = audit_hygiene.scan_workspace_hygiene(log_dir)
            self.assertFalse(ws_log["passed"])
            self.assertGreater(ws_log["n_leaks"], 0)

            # Markdown anti-slop linter
            bad_md = root / "slop.md"
            wall = " ".join(f"`tok{i}` word" for i in range(75))
            bad_md.write_text(
                f"# Title\nThis is great!\nThis isn't speed — it's magic.\n"
                f"Rock-solid work on {fake_lan} {fake_att}.\n"
                f"```python\n# ignored!\n```\n{wall}\n",
                encoding="utf-8",
            )
            lint_bad = audit_hygiene.lint_markdown_prose(bad_md)
            self.assertFalse(lint_bad["passed"])
            bad_rules = {iss["rule"] for iss in lint_bad["issues"]}
            self.assertIn("exclamation_prose", bad_rules)
            self.assertIn("ai_antithesis", bad_rules)
            self.assertIn("hype_adjective", bad_rules)
            self.assertIn("telemetry_wall", bad_rules)
            self.assertIn("rfc1918_private_ip", bad_rules)
            self.assertIn("receipt_handle", bad_rules)

            # Clutter + .git skipped cleanly
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text(
                f"{fake_path}\n", encoding="utf-8"
            )
            (root / "__pycache__").mkdir()
            (root / "stale.pyc").write_bytes(b"x")
            ws_bad = audit_hygiene.scan_workspace_hygiene(
                root, exclude_filenames=("not.png",)
            )
            self.assertFalse(ws_bad["passed"])
            self.assertGreater(ws_bad["n_clutter"], 0)

            # Strict coverage runner
            mini_test = root / "test_mini.py"
            mini_test.write_text(
                "import unittest, clean_mod\n"
                "class T(unittest.TestCase):\n"
                "    def test_f(self):\n"
                "        self.assertEqual(clean_mod.f(2), 3)\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n",
                encoding="utf-8",
            )
            self.assertTrue(
                audit_hygiene.run_strict_coverage(
                    test_script=mini_test,
                    target_files=[clean_py],
                    threshold=90.0,
                )["passed"]
            )
            self.assertEqual(
                audit_hygiene.run_strict_coverage(
                    test_script=mini_test,
                    target_files=[dirty_py],
                    threshold=90.0,
                )["status"],
                "FAIL_PRAGMA_EXCLUSIONS",
            )
            uncov_py = root / "uncov_mod.py"
            uncov_py.write_text(
                "def a():\n    x = 1\n    y = 2\n    return x + y\n",
                encoding="utf-8",
            )
            self.assertEqual(
                audit_hygiene.run_strict_coverage(
                    test_script=mini_test,
                    target_files=[uncov_py],
                    threshold=90.0,
                )["status"],
                "COVERAGE_BELOW_THRESHOLD",
            )
            fail_test = root / "test_fail.py"
            fail_test.write_text("raise SystemExit(1)\n", encoding="utf-8")
            self.assertEqual(
                audit_hygiene.run_strict_coverage(
                    test_script=fail_test,
                    target_files=[clean_py],
                    threshold=90.0,
                )["status"],
                "FAIL_TESTS_NONZERO",
            )


class TestTool7StandardCandleA4(unittest.TestCase):
    """Test energy accounting and the calibrated divergence gate."""

    def test_energy_zero_mtp_tax_a4_and_6dec_cascade_constants(self) -> None:
        """Check zero draft acceptance and cascade reference values."""
        self.assertEqual(standard_candle_energy.KLD_FLIP_A, 0.553442)
        self.assertEqual(standard_candle_energy.KLD_FLIP_BETA, 0.622910)
        self.assertEqual(standard_candle_energy.STRETCH_SCALE, 0.047478)
        self.assertEqual(standard_candle_energy.STRETCH_BETA, 0.345952)

        tr = standard_candle_energy.integrate_energy_joules(
            [(0.0, 100.0), (2.0, 200.0), (4.0, 200.0)]
        )
        self.assertAlmostEqual(tr["total_joules"], 700.0, places=5)
        with self.assertRaises(ValueError):
            standard_candle_energy.integrate_energy_joules([(0.0, 100.0)])
        with self.assertRaises(ValueError):
            standard_candle_energy.integrate_energy_joules(
                [(2.0, 100.0), (1.0, 100.0)]
            )
        with self.assertRaises(ValueError):
            standard_candle_energy.integrate_energy_joules(
                [(0.0, -5.0), (1.0, 10.0)]
            )

        # [A4] With twice the tokens and acceptance falling from 0.702
        # to zero, the exact cost multiplier is 3.404.
        c_zero_mtp = standard_candle_energy.compute_standard_candle(
            total_joules=700.0,
            total_tokens=2000,
            n_correct=80,
            n_wrong=10,
            n_abstained=10,
            baseline_tokens=1000,
            baseline_mtp_accept=0.702,
            actual_mtp_accept=0.0,
        )
        self.assertTrue(
            c_zero_mtp["calibrated_reference_artifact_not_cosmic_law"]
        )
        self.assertAlmostEqual(
            c_zero_mtp["thinking_double_tax_multiplier"], 3.404, places=4
        )

        c_collapse = standard_candle_energy.compute_standard_candle(
            total_joules=100.0,
            total_tokens=500,
            n_correct=10,
            n_wrong=10,
            baseline_tokens=250,
        )
        self.assertEqual(c_collapse["status"], "NET_COLLAPSE_INFINITE_COST")
        self.assertEqual(c_collapse["thinking_double_tax_multiplier"], 2.0)
        with self.assertRaises(ValueError):
            standard_candle_energy.compute_standard_candle(
                total_joules=10.0, total_tokens=0, n_correct=1, n_wrong=0
            )

        self.assertEqual(
            standard_candle_energy.evaluate_safe_kld_gate(0.0005)["tier"],
            "SAFE_90PCT_CEILING",
        )
        self.assertEqual(
            standard_candle_energy.evaluate_safe_kld_gate(0.0009)["tier"],
            "BORDERLINE_80_TO_90_ZONE",
        )
        self.assertEqual(
            standard_candle_energy.evaluate_safe_kld_gate(0.05)["tier"],
            "FALSE_GREEN_RISK_ZONE",
        )
        self.assertEqual(
            standard_candle_energy.evaluate_safe_kld_gate(
                0.50, p_err_observed=0.30
            )["tier"],
            "SEVERE_COLLAPSE_ZONE",
        )
        with self.assertRaises(ValueError):
            standard_candle_energy.evaluate_safe_kld_gate(-0.01)
        with self.assertRaises(ValueError):
            standard_candle_energy.absorbing_markov_cascade(1.2, horizon=24)

        # Fail-closed finite-value guards (NaN / Inf) and 24-token horizon
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                standard_candle_energy.integrate_energy_joules(
                    [(bad_val, 100.0), (1.0, 100.0)]
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.integrate_energy_joules(
                    [(0.0, 100.0), (1.0, bad_val)]
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.compute_standard_candle(
                    total_joules=bad_val,
                    total_tokens=100,
                    n_correct=10,
                    n_wrong=1,
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.compute_standard_candle(
                    total_joules=100.0,
                    total_tokens=100,
                    n_correct=10,
                    n_wrong=1,
                    baseline_tokens=100,
                    baseline_mtp_accept=bad_val,
                    actual_mtp_accept=0.5,
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.compute_standard_candle(
                    total_joules=100.0,
                    total_tokens=100,
                    n_correct=10,
                    n_wrong=1,
                    baseline_tokens=100,
                    baseline_mtp_accept=0.5,
                    actual_mtp_accept=bad_val,
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.absorbing_markov_cascade(
                    bad_val, horizon=24
                )
            with self.assertRaises(ValueError):
                standard_candle_energy.evaluate_safe_kld_gate(bad_val)
            with self.assertRaises(ValueError):
                standard_candle_energy.evaluate_safe_kld_gate(
                    0.0005, p_err_observed=bad_val
                )
        for bad_horizon in (1, 12, 48):
            with self.assertRaises(ValueError):
                standard_candle_energy.evaluate_safe_kld_gate(
                    0.0005, horizon=bad_horizon
                )


class TestTool8CircuitBreaker(unittest.TestCase):
    """Exercise retry alarms and the commit gate."""

    def test_cycle_stagnation_self_copy_trap_and_commit_or_keep(self) -> None:
        # Healthy improving trace -> CONTINUE
        """Check repeated states, stalled scores and invalid proposals."""
        ok_trace = circuit_breaker.evaluate_loop_trace(
            [
                {"state": {"patch": 1}, "score": 0.40, "confidence": 0.45},
                {"state": {"patch": 2}, "score": 0.65, "confidence": 0.65},
                {"state": {"patch": 3}, "score": 0.80, "confidence": 0.80},
            ]
        )
        self.assertFalse(ok_trace["halted"])
        self.assertEqual(ok_trace["status"], "CONTINUE")
        self.assertEqual(ok_trace["best_step_index"], 2)

        # Cycle detection
        cyc = circuit_breaker.evaluate_loop_trace(
            [
                {"state": {"x": "a"}, "score": 0.5},
                {"state": {"x": "b"}, "score": 0.6},
                {"state": {"x": "a"}, "score": 0.5},
            ]
        )
        self.assertTrue(cyc["halted"])
        self.assertIn("CYCLE_DETECTED", cyc["triggered_breakers"])

        # Stagnation escalation (2 consecutive non-improving steps)
        stag = circuit_breaker.evaluate_loop_trace(
            [
                {"state_hash": "h1", "score": 0.70},
                {"state_hash": "h2", "score": 0.68},
                {"state_hash": "h3", "score": 0.70},
            ],
            max_stagnant=2,
        )
        self.assertTrue(stag["halted"])
        self.assertIn("STAGNATION_ESCALATE", stag["triggered_breakers"])

        # Confidence rises by 0.30 while the external score stays flat.
        trap = circuit_breaker.evaluate_loop_trace(
            [
                {"score": 0.50, "confidence": 0.55},
                {"score": 0.50, "confidence": 0.85},
            ],
            conf_jump_threshold=0.15,
        )
        self.assertTrue(trap["halted"])
        self.assertIn("SELF_COPY_CONFIDENCE_TRAP", trap["triggered_breakers"])

        # Exercise invalid, incomplete and regressing proposals.
        s0 = {"score": 0.80, "invariants_ok": True, "payload": "v1"}
        c_init = circuit_breaker.commit_or_keep(None, s0)
        self.assertTrue(c_init["committed"])
        self.assertEqual(
            circuit_breaker.commit_or_keep(
                s0, {"score": 0.99, "invariants_ok": False}
            )["reason"],
            "HARD_INVARIANT_FAILED",
        )
        self.assertEqual(
            circuit_breaker.commit_or_keep(
                s0, {"score": 0.95, "invariants_ok": True, "truncated": True}
            )["reason"],
            "TRUNCATED_OR_EMPTY_CANDIDATE",
        )
        self.assertEqual(
            circuit_breaker.commit_or_keep(
                s0, {"score": 0.75, "invariants_ok": True}
            )["reason"],
            "NON_MONOTONIC_REGRESSION",
        )
        self.assertTrue(
            circuit_breaker.commit_or_keep(
                s0, {"score": 0.90, "invariants_ok": True}, strict_improve=True
            )["committed"]
        )

        with self.assertRaises(ValueError):
            circuit_breaker.commit_or_keep(None, {})
        with self.assertRaises(ValueError):
            circuit_breaker.evaluate_loop_trace([])
        with self.assertRaises(ValueError):
            circuit_breaker.evaluate_loop_trace(
                [{"score": 0.5}], max_stagnant=0
            )
        with self.assertRaises(ValueError):
            circuit_breaker.evaluate_loop_trace([{"no_score": 1}])


class TestUnifiedCliAndRepoSelfHygiene(unittest.TestCase):
    """Check command dispatch and the repository's own hygiene."""

    def _run_cli(
        self, argv: list[str], stdin_text: str | None = None
    ) -> tuple[int, dict]:
        """Invoke the CLI with captured output and optional standard input.

        Args:
            argv: Command arguments following the executable name.
            stdin_text: Text to supply on standard input during the call.

        Returns:
            Exit code and decoded JSON report.

        Raises:
            json.JSONDecodeError: The command failed to emit valid JSON.
        """
        out_buf = io.StringIO()
        old_stdin = sys.stdin
        try:
            if stdin_text is not None:
                sys.stdin = io.StringIO(stdin_text)
            with contextlib.redirect_stdout(out_buf):
                rc = cli.main(argv)
        finally:
            sys.stdin = old_stdin
        return rc, json.loads(out_buf.getvalue())

    def test_cli_demo_stdin_and_all_eight_subcommands(self) -> None:
        """Run the demo and exercise file and standard input commands."""
        rc_demo, demo = self._run_cli(["demo"])
        self.assertEqual(rc_demo, 0)
        self.assertTrue(demo["demo_passed"])

        # Supply JSON through standard input without a prompt.
        rc_brk_ok, out_brk_ok = self._run_cli(
            ["breaker", "check", "--input", "-"],
            stdin_text=json.dumps(
                {
                    "steps": [
                        {"state": 1, "score": 0.5},
                        {"state": 2, "score": 0.8},
                    ]
                }
            ),
        )
        self.assertEqual(rc_brk_ok, 0)
        self.assertEqual(out_brk_ok["status"], "CONTINUE")

        rc_brk_halt, out_brk_halt = self._run_cli(
            ["breaker", "check", "--input", "-"],
            stdin_text=json.dumps(
                {
                    "steps": [
                        {"score": 0.5, "confidence": 0.5},
                        {"score": 0.5, "confidence": 0.9},
                    ]
                }
            ),
        )
        self.assertEqual(rc_brk_halt, 2)
        self.assertEqual(out_brk_halt["status"], "HALT_ESCALATE")

        rc_ck_keep, _ = self._run_cli(
            ["breaker", "commit-or-keep", "--input", "-"],
            stdin_text=json.dumps(
                {
                    "best_state": {"score": 0.9},
                    "candidate_state": {"score": 0.5, "invariants_ok": True},
                }
            ),
        )
        self.assertEqual(rc_ck_keep, 2)

        with tempfile.TemporaryDirectory(prefix="t_cli_") as td:
            root = Path(td)
            proto = root / "p.md"
            code = root / "c.py"
            proto.write_text(
                "# Clean Doc\nDeclarative sentence.\n", encoding="utf-8"
            )
            code.write_text("X = 1\n", encoding="utf-8")

            rc, _ = self._run_cli(
                [
                    "seal",
                    "create",
                    "--root",
                    str(root),
                    "--protocol",
                    str(proto),
                    "--code",
                    str(code),
                    "--seal-json",
                    str(root / "s.json"),
                ]
            )
            self.assertEqual(rc, 0)
            rc, _ = self._run_cli(
                [
                    "seal",
                    "verify",
                    "--root",
                    str(root),
                    "--seal-json",
                    str(root / "s.json"),
                ]
            )
            self.assertEqual(rc, 0)

            for act, payload in (
                ("perm", {"xs": [5, 6, 7], "ys": [1, 2, 1], "n_perm": 50}),
                ("mcnemar", {"a_pass": [1, 1, 0], "b_pass": [0, 1, 0]}),
                ("cut4a", {"decoy_name": "d1", "verifier_accepted": False}),
                (
                    "cut4b",
                    {
                        "baseline_outputs": [1.0, 2.0],
                        "toggle_off_outputs": [1.0, 2.0],
                    },
                ),
            ):
                rc, _ = self._run_cli(
                    ["scalpel", act, "--input", "-"],
                    stdin_text=json.dumps(payload),
                )
                self.assertEqual(rc, 0)

            rc, _ = self._run_cli(["radar", "selftest"])
            self.assertEqual(rc, 0)
            for act, payload in (
                ("tw1", {"observations": ["a", "a", "b", "b"]}),
                (
                    "tw2",
                    {
                        "residuals": [
                            0.1,
                            -0.1,
                            0.2,
                            -0.2,
                            0.1,
                            -0.1,
                            0.2,
                            -0.2,
                        ],
                        "covariates": {"x": [1, 2, 3, 4, 5, 6, 7, 8]},
                    },
                ),
                (
                    "tw3",
                    {
                        "replicate_groups": [[1.0, 1.0], [2.0, 2.0]],
                        "sigma0": 0.0,
                    },
                ),
                ("tw4", {"verdicts_a": [1, 1, 0], "verdicts_b": [1, 1, 0]}),
            ):
                rc, out = self._run_cli(
                    ["radar", act, "--input", "-"],
                    stdin_text=json.dumps(payload),
                )
                self.assertEqual(rc, 0)
                self.assertIs(out["certifies_zero_unknowns"], False)

            pke_cases = [
                (
                    "dp",
                    {
                        "p": 0.5,
                        "reward": 10,
                        "loss": 10,
                        "c_ask_0": 4,
                        "c_ask_future": 2,
                        "eta": 0.6,
                        "d_wait": 0.5,
                        "horizon": 1,
                    },
                    0,
                ),
                (
                    "sandwich",
                    {
                        "evpi_lo": 4.5,
                        "evpi_hi": 5.5,
                        "c_ask_0": 4.0,
                        "c_ask_1_lo": 1.5,
                        "c_ask_1_hi": 2.0,
                        "eta_lo": 0.5,
                        "eta_hi": 0.7,
                        "d_total_lo": 0.2,
                        "d_total_hi": 0.4,
                    },
                    0,
                ),
                (
                    "foveate",
                    {
                        "evpi_bounds": [0.0, 4.0],
                        "c_ask_0": 2.0,
                        "c_ask_1_bounds": [6.0, 6.0],
                        "eta_bounds": [0.5, 0.5],
                        "d_total_bounds": [0.4, 0.6],
                    },
                    2,
                ),
                (
                    "batch",
                    {"evpis": [6.0, 4.0, 2.0], "delays": [4.0, 1.0, 0.5]},
                    0,
                ),
                (
                    "mvq",
                    {"action_probs": [0.5, 0.5], "channel_noise_eps": 0.1},
                    0,
                ),
                ("accuracy", {"l_err": 15.0, "n_reuses": 8}, 0),
                (
                    "quant-knee",
                    {
                        "operating_points": [
                            {
                                "name": "FP16",
                                "bits": 16,
                                "watts": 200,
                                "tok_per_s": 50,
                                "tokens_per_task": 100,
                                "net_accuracy": 0.8,
                            },
                            {
                                "name": "INT4",
                                "bits": 4,
                                "watts": 150,
                                "tok_per_s": 100,
                                "tokens_per_task": 100,
                                "net_accuracy": 0.78,
                            },
                        ]
                    },
                    0,
                ),
            ]
            for act, payload, exp_rc in pke_cases:
                rc, _ = self._run_cli(
                    ["pke", act, "--input", "-"],
                    stdin_text=json.dumps(payload),
                )
                self.assertEqual(rc, exp_rc)

            db_p = root / "cli.sqlite"
            rc, _ = self._run_cli(
                ["ledger", "commit", "--db", str(db_p), "--input", "-"],
                stdin_text=json.dumps(
                    {
                        "item_key": "k1",
                        "payload": "data",
                        "metric": 1.0,
                        "invariants_ok": True,
                    }
                ),
            )
            self.assertEqual(rc, 0)
            rc, _ = self._run_cli(
                ["ledger", "hold", "--db", str(db_p), "--input", "-"],
                stdin_text=json.dumps(
                    {
                        "item_id": "h1",
                        "wake_condition": "done",
                        "max_rot_deadline_utc": "2026-12-09T00:00:00Z",
                    }
                ),
            )
            self.assertEqual(rc, 0)
            rc, _ = self._run_cli(
                ["ledger", "poll", "--db", str(db_p), "--input", "-"],
                stdin_text=json.dumps(
                    {
                        "fired_triggers": ["done"],
                        "now_utc": "2026-12-04T01:00:00Z",
                    }
                ),
            )
            self.assertEqual(rc, 0)
            rc, out = self._run_cli(["ledger", "verify", "--db", str(db_p)])
            self.assertEqual(rc, 0)
            self.assertTrue(out["passed"])

            rc, _ = self._run_cli(["hygiene", "lint", "--target", str(proto)])
            self.assertEqual(rc, 0)
            rc, _ = self._run_cli(["hygiene", "scan", "--target", str(root)])
            self.assertEqual(rc, 0)

            rc, _ = self._run_cli(
                ["energy", "candle", "--input", "-"],
                stdin_text=json.dumps(
                    {
                        "power_trace": [[0.0, 100.0], [2.0, 100.0]],
                        "total_tokens": 500,
                        "n_correct": 20,
                        "n_wrong": 2,
                    }
                ),
            )
            self.assertEqual(rc, 0)
            e2 = root / "e2.json"
            e2.write_text(
                json.dumps(
                    {
                        "total_joules": 100.0,
                        "total_tokens": 500,
                        "n_correct": 20,
                        "n_wrong": 2,
                    }
                ),
                encoding="utf-8",
            )
            rc, _ = self._run_cli(["energy", "candle", "--input", str(e2)])
            self.assertEqual(rc, 0)
            rc, _ = self._run_cli(
                ["energy", "safe-kld", "--input", "-"],
                stdin_text=json.dumps({"kld_nats": 0.0005}),
            )
            self.assertEqual(rc, 0)
            rc, out = self._run_cli(
                ["energy", "safe-kld", "--input", "-"],
                stdin_text=json.dumps({"kld_nats": 0.05}),
            )
            self.assertEqual(rc, 2)
            self.assertTrue(out["naive_gate_false_green_trap"])

    def test_repo_self_hygiene_docs_and_tools_json_schema(self) -> None:
        """Check repository hygiene, Markdown prose and tool metadata."""
        ws = audit_hygiene.scan_workspace_hygiene(REPO_ROOT)
        self.assertTrue(ws["passed"], f"Repo hygiene failed: {ws}")
        for rel_md in (
            "README.md",
            "AGENTS.md",
            "docs/COSTING_AND_FALSIFICATION_HANDBOOK.md",
        ):
            rep = audit_hygiene.lint_markdown_prose(REPO_ROOT / rel_md)
            self.assertTrue(
                rep["passed"], f"Markdown lint failed on {rel_md}: {rep}"
            )
        tools_cat = json.loads(
            (REPO_ROOT / "TOOLS.json").read_text(encoding="utf-8")
        )
        self.assertIs(tools_cat["interactive_prompts"], False)
        self.assertEqual(tools_cat["external_dependencies"], [])
        self.assertEqual(len(tools_cat["tools"]), 9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
