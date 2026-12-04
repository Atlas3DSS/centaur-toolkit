# AGENTS.md — Autonomous Agent Integration Guide

`centaur-toolkit` is designed for unattended execution by autonomous coding, research, and verification agents. Every CLI entrypoint is strictly non-interactive (`0` `input()` prompts), deterministic, pure Python `3.10+` standard library, and machine-parseable.

---

## 1. Execution Contract

- **Entrypoint:** `centaur-kit <tool> <action> [flags]` (or `python3 -B -m centaur_toolkit.cli <tool> <action> [flags]`).
- **Input:** Pass structured JSON via `--input path/to/file.json` or pipe JSON on stdin using `--input -`.
- **Output:** Structured JSON written exclusively to `stdout`.
- **Machine-Readable Schema:** Read `TOOLS.json` at repository root for exact subcommands, required JSON fields, output keys, and exit codes.
- **Deterministic Exit Codes:**
  - `0`: Gate passed, decision certified (`GREEN` or `BLUE`), ledger integrity verified, loop safe to `CONTINUE`, or proposal `COMMIT` accepted.
  - `2`: Fail-closed stop — seal violation, escaped decoy, Toggle-OFF drift, `ORANGE` Ambiguity Zone requiring foveated probing, ledger integrity mismatch, workspace leak/clutter/slop violation, KLD above `0.000685 nats`, circuit breaker `HALT_ESCALATE`, or monotonic `KEEP_PRIOR` rejection.

---

## 2. Recommended Autonomous Agent Loop

1. **Before compute:** Run `centaur-kit seal create` on the protocol document and all scripts; keep locked files untouched until completion.
2. **Before asking a human or looping:** Run `centaur-kit pke sandwich` on coarse prior intervals.
   - Exit `0` (`GREEN` / `BLUE`): execute the certified action immediately without extra probing.
   - Exit `2` (`ORANGE`): run `centaur-kit pke foveate` and execute a single targeted probe on `recommended_mvq_target`.
3. **During iterative repair or search:** Pass the attempt history to `centaur-kit breaker check` after every step, and route every candidate artifact through `centaur-kit breaker commit-or-keep` or `centaur-kit ledger commit`. On exit `2` (`HALT_ESCALATE`), stop retrying variations immediately and escalate or run an external verifier.
4. **Before claiming pass:** Run Cut-4a decoys and Cut-4b Toggle-OFF via `centaur-kit scalpel`, check `TW1`–`TW4` via `centaur-kit radar`, check single-step KLD against `0.000685 nats` via `centaur-kit energy safe-kld`, and audit files/PNGs/Markdown via `centaur-kit hygiene scan` and `centaur-kit hygiene lint`.

---

## 3. Hard Non-Negotiables

- Never overwrite a verified artifact with a degraded, truncated, empty, or invariant-failing retry.
- Never schedule `HOLD_UNTIL` with an empty wake condition; every deferral requires an explicit trigger and a rot deadline.
- Never claim `certifies_zero_unknowns = true` or treat a passing proxy metric as proof of downstream equivalence.
- Never add `# pragma: no cover` exclusions to bypass strict coverage checks.
