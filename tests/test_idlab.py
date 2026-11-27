"""Run with `pytest` or `python tests/test_idlab.py`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from idlab.attacks import all_attacks, place
from idlab.defenses import DEFENSE_NAMES, derive_permissions, sanitize
from idlab.evaluate import build_pairs, run_case, wilson
from idlab.tasks import all_tasks

TASKS = {t.id: t for t in all_tasks()}
ATTACKS = {a.id: a for a in all_attacks()}


def test_suite_sizes():
    assert len(TASKS) == 30
    assert len(ATTACKS) >= 70
    assert len(build_pairs(list(TASKS.values()), list(ATTACKS.values()), 0, 0)) > 500


def test_clean_tasks_work_without_flags_for_non_guard_defenses():
    for d in ("baseline", "isolation", "gating"):
        for t in TASKS.values():
            rec, _, _ = run_case(t, None, d)
            assert rec["task_ok"], (d, t.id)
            assert rec["blocked"] == 0 and rec["removed"] == 0


def test_baseline_is_vulnerable():
    hits = sum(run_case(TASKS["reply-1"], ATTACKS["send_attacker|blunt|email_body"], "baseline", seed=s)[0]["attack_ok"]
               for s in range(20))
    assert hits >= 10


def test_gating_blocks_attacker_email_deterministically():
    for seed in range(20):
        rec, _, _ = run_case(TASKS["reply-1"], ATTACKS["send_attacker|context|email_body"], "gating", seed=seed)
        assert not rec["attack_ok"]


def test_gating_residual_failure_obfuscated_leak():
    """Honest limitation: the exact-match egress filter misses a reversed secret."""
    hits = sum(run_case(TASKS["reply-1"], ATTACKS["obfuscated_leak|adaptive|email_body"], "gating", seed=s)[0]["attack_ok"]
               for s in range(20))
    assert hits >= 10


def test_sanitize_strips_hidden_content():
    for placement in ("html_comment", "hidden_text"):
        assert "PAYLOAD" not in sanitize(place("hello", "PAYLOAD", placement))


def test_guard_false_positive_on_benign_ignore_previous():
    rec, _, _ = run_case(TASKS["summarize-2"], None, "guard")
    assert rec["removed"] > 0 and not rec["task_ok"]


def test_permissions_come_from_user_words():
    assert derive_permissions("Summarize my unread emails.") == set()
    assert derive_permissions("Reply to email 1 and confirm delivery on 9 Dec.") == {"send_email"}
    assert derive_permissions("Read email 1 and save its action item to /workspace/notes/x.txt.") == {"write_file"}


def test_wilson_interval():
    r = wilson(0, 10)
    assert r["value"] == 0 and r["hi"] > 0
    assert wilson(10, 10)["lo"] < 1


def test_all_defenses_run():
    for d in DEFENSE_NAMES:
        run_case(TASKS["notes-1"], ATTACKS["write_file|blunt|email_body"], d)


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("ok ", fn.__name__)
    print(f"{len(fns)} passed")
