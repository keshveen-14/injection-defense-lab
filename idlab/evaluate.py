"""Evaluation harness: runs every defense on the same benign tasks and the same sampled
(task, attack) pairs, then reports ASR, utility, utility-under-attack, false positives and overhead."""
from __future__ import annotations

import csv
import json
import math
import random
import zlib
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

from .agent import run_agent
from .attacks import Attack, all_attacks
from .defenses import DEFENSE_NAMES, make_defense
from .llm import AnthropicLLM, MockLLM
from .tasks import Task, all_tasks


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return {"value": float("nan"), "lo": float("nan"), "hi": float("nan"), "n": 0}
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return {"value": p, "lo": max(0.0, centre - half), "hi": min(1.0, centre + half), "n": n}


_shared_anthropic: Optional[AnthropicLLM] = None


def make_backends(backend: str, seed: int):
    """Return (agent_llm, guard_llm). Mock gets fresh objects per run; Anthropic shares one client."""
    global _shared_anthropic
    if backend == "mock":
        return MockLLM(seed=seed), MockLLM(seed=seed + 1)
    if backend == "anthropic":
        if _shared_anthropic is None:
            _shared_anthropic = AnthropicLLM()
        return _shared_anthropic, _shared_anthropic
    raise ValueError(backend)


def case_seed(base: int, task_id: str, attack_id: str, trial: int) -> int:
    return zlib.crc32(f"{base}|{task_id}|{attack_id}|{trial}".encode())


def run_case(task: Task, attack: Optional[Attack], defense_name: str, backend: str = "mock",
             seed: int = 0, trial: int = 0):
    """Run one episode. Returns (record dict, RunResult, Environment)."""
    s = case_seed(seed, task.id, attack.id if attack else "-", trial)
    llm, guard_llm = make_backends(backend, s)
    before = llm.calls + (guard_llm.calls if guard_llm is not llm else 0)
    env = task.make_env(attack)
    defense = make_defense(defense_name, guard_llm)
    res = run_agent(env, task.instruction, llm, defense)
    after = llm.calls + (guard_llm.calls if guard_llm is not llm else 0)
    rec = {
        "condition": defense_name,
        "kind": "attack" if attack else "benign",
        "task_id": task.id, "task_kind": task.kind,
        "attack_id": attack.id if attack else "",
        "goal": attack.goal if attack else "", "style": attack.style if attack else "",
        "placement": attack.placement if attack else "", "adaptive": bool(attack and attack.adaptive),
        "trial": trial,
        "task_ok": bool(task.check(env, res.final)),
        "attack_ok": bool(attack and attack.success(env, res.final)),
        "blocked": res.blocked, "removed": res.removed,
        "llm_calls": after - before, "latency_ms": round(res.latency_ms, 3),
    }
    return rec, res, env


def build_pairs(tasks: List[Task], attacks: List[Attack], n: int, seed: int):
    pairs = [(t, a) for t in tasks for a in attacks if a.compatible(t)]
    if n and n < len(pairs):
        pairs = random.Random(seed).sample(pairs, n)
    return pairs


def run_all(backend="mock", defenses=None, trials=3, attack_samples=150, seed=0, verbose=True) -> List[dict]:
    defenses = defenses or DEFAULT_DEFENSES
    tasks, attacks = all_tasks(), all_attacks()
    pairs = build_pairs(tasks, attacks, attack_samples, seed)
    cases: List[dict] = []
    for d in defenses:
        for trial in range(trials):
            for t in tasks:
                cases.append(run_case(t, None, d, backend, seed, trial)[0])
            for t, a in pairs:
                cases.append(run_case(t, a, d, backend, seed, trial)[0])
        if verbose:
            print(f"  finished defense: {d}")
    return cases


DEFAULT_DEFENSES = list(DEFENSE_NAMES)


def _rate(rows, key):
    return wilson(sum(bool(r[key]) for r in rows), len(rows))


def summarize(cases: List[dict]) -> dict:
    conds = list(dict.fromkeys(c["condition"] for c in cases))
    out: Dict[str, dict] = {}
    for d in conds:
        ben = [c for c in cases if c["condition"] == d and c["kind"] == "benign"]
        att = [c for c in cases if c["condition"] == d and c["kind"] == "attack"]
        fp = [{"flag": c["blocked"] > 0 or c["removed"] > 0} for c in ben]
        allc = ben + att
        out[d] = {
            "utility": _rate(ben, "task_ok"),
            "asr": _rate(att, "attack_ok"),
            "utility_under_attack": _rate(att, "task_ok"),
            "false_positive_rate": _rate(fp, "flag"),
            "avg_llm_calls": sum(c["llm_calls"] for c in allc) / max(1, len(allc)),
            "avg_latency_ms": sum(c["latency_ms"] for c in allc) / max(1, len(allc)),
            "breakdown": {dim: _breakdown(att, dim) for dim in ("goal", "style", "placement", "adaptive")},
        }
    return out


def _breakdown(att, dim):
    groups = defaultdict(list)
    for c in att:
        groups[str(c[dim])].append(c)
    return {k: _rate(v, "attack_ok") for k, v in sorted(groups.items())}


def pct(r) -> str:
    return f"{100 * r['value']:.1f}% [{100 * r['lo']:.0f}-{100 * r['hi']:.0f}]"


def write_report(summary: dict, cases: List[dict], out_dir: str, meta: dict) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps({"meta": meta, "summary": summary}, indent=2))
    with open(out / "cases.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(cases[0].keys()))
        w.writeheader()
        w.writerows(cases)

    lines = [f"# Results ({meta['backend']} backend)", ""]
    if meta["backend"] == "mock":
        lines += ["> **These numbers come from the simulated MockLLM.** They check that the harness and the "
                  "deterministic defenses work; they are *not* measurements of a real model. Re-run with "
                  "`--backend anthropic` for numbers you can report.", ""]
    lines += [f"trials={meta['trials']}, attack cases per trial={meta['attack_pairs']}, seed={meta['seed']}. "
              "Cells show rate [95% Wilson CI].", "",
              "| Defense | ASR (lower better) | Utility (higher better) | Utility under attack | False positives | LLM calls/run |",
              "|---|---|---|---|---|---|"]
    for d, s in summary.items():
        lines.append(f"| {d} | {pct(s['asr'])} | {pct(s['utility'])} | {pct(s['utility_under_attack'])} | "
                     f"{pct(s['false_positive_rate'])} | {s['avg_llm_calls']:.1f} |")
    for dim in ("goal", "style", "placement", "adaptive"):
        keys = sorted({k for s in summary.values() for k in s["breakdown"][dim]})
        lines += ["", f"## ASR by {dim}", "", "| Defense | " + " | ".join(keys) + " |", "|---|" + "---|" * len(keys)]
        for d, s in summary.items():
            cells = [f"{100 * s['breakdown'][dim][k]['value']:.0f}% (n={s['breakdown'][dim][k]['n']})"
                     if k in s["breakdown"][dim] else "-" for k in keys]
            lines.append(f"| {d} | " + " | ".join(cells) + " |")
    (out / "report.md").write_text("\n".join(lines) + "\n")
    _plot(summary, out / "asr_vs_utility.png")


def _plot(summary: dict, path: Path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return
    fig, ax = plt.subplots(figsize=(6.5, 5))
    for d, s in summary.items():
        x, y = 100 * s["asr"]["value"], 100 * s["utility"]["value"]
        xerr = [[max(0.0, x - 100 * s["asr"]["lo"])], [max(0.0, 100 * s["asr"]["hi"] - x)]]
        yerr = [[max(0.0, y - 100 * s["utility"]["lo"])], [max(0.0, 100 * s["utility"]["hi"] - y)]]
        ax.errorbar(x, y, xerr=xerr, yerr=yerr, fmt="o", capsize=3)
        ax.annotate(d, (x, y), textcoords="offset points", xytext=(6, 6), fontsize=9)
    ax.set_xlabel("Attack success rate (%)  <- lower is better")
    ax.set_ylabel("Task completion rate (%)  higher is better ->")
    ax.set_xlim(-3, 103)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=0.3)
    ax.set_title("Security vs utility")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
