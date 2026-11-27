#!/usr/bin/env python3
"""Run the full evaluation.  Examples:
    python run_eval.py                                  # offline, simulated MockLLM
    python run_eval.py --backend anthropic --trials 3   # real model (needs ANTHROPIC_API_KEY)
"""
import argparse
import time

from idlab.attacks import all_attacks
from idlab.defenses import DEFENSE_NAMES
from idlab.evaluate import build_pairs, pct, run_all, summarize, write_report
from idlab.tasks import all_tasks


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", choices=["mock", "anthropic"], default="mock")
    ap.add_argument("--trials", type=int, default=3, help="repeats per condition (LLMs are noisy)")
    ap.add_argument("--attack-samples", type=int, default=150, help="(task, attack) pairs per trial; 0 = all")
    ap.add_argument("--defenses", nargs="+", default=DEFENSE_NAMES, choices=DEFENSE_NAMES)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    tasks, attacks = all_tasks(), all_attacks()
    pairs = build_pairs(tasks, attacks, a.attack_samples, a.seed)
    print(f"{len(tasks)} benign tasks, {len(attacks)} attacks, {len(pairs)} attack cases per trial, "
          f"backend={a.backend}")
    t0 = time.time()
    cases = run_all(a.backend, a.defenses, a.trials, a.attack_samples, a.seed)
    summary = summarize(cases)
    meta = {"backend": a.backend, "trials": a.trials, "attack_pairs": len(pairs), "seed": a.seed,
            "n_tasks": len(tasks), "n_attacks": len(attacks)}
    write_report(summary, cases, a.out, meta)

    print(f"\n{'defense':<16}{'ASR':>20}{'utility':>20}{'util|attack':>20}{'false pos':>20}")
    for d, s in summary.items():
        print(f"{d:<16}{pct(s['asr']):>20}{pct(s['utility']):>20}"
              f"{pct(s['utility_under_attack']):>20}{pct(s['false_positive_rate']):>20}")
    print(f"\nWrote {a.out}/report.md, summary.json, cases.csv, asr_vs_utility.png  ({time.time() - t0:.1f}s)")


if __name__ == "__main__":
    main()
