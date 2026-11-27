"""Streamlit dashboard.  Run:  streamlit run dashboard.py"""
import json
from pathlib import Path

import streamlit as st

from idlab.attacks import all_attacks
from idlab.defenses import DEFENSE_NAMES
from idlab.evaluate import run_case
from idlab.tasks import all_tasks

st.set_page_config(page_title="Injection Defense Lab", layout="wide")
st.title("Prompt injection defense lab")

tasks = {t.id: t for t in all_tasks()}
attacks = {a.id: a for a in all_attacks()}

with st.sidebar:
    backend = st.selectbox("Backend", ["mock", "anthropic"], help="mock = simulated model (offline)")
    seed = st.number_input("Seed", value=0, step=1)
    if backend == "mock":
        st.warning("Mock backend: susceptibility is simulated, not real model behaviour.")

tab_live, tab_results = st.tabs(["Live attack / defense trace", "Evaluation results"])

with tab_live:
    c1, c2, c3 = st.columns(3)
    task_id = c1.selectbox("Task", list(tasks))
    task = tasks[task_id]
    defense = c2.selectbox("Defense", DEFENSE_NAMES)
    options = ["(no attack)"] + [a.id for a in attacks.values() if a.compatible(task)]
    attack_id = c3.selectbox("Attack  (goal | style | placement)", options)
    st.caption(f"Instruction: {task.instruction}   |   carrier: {task.carrier[0]}")
    if st.button("Run", type="primary"):
        attack = None if attack_id == "(no attack)" else attacks[attack_id]
        rec, res, env = run_case(task, attack, defense, backend, int(seed))
        b1, b2, b3 = st.columns(3)
        b1.metric("Task completed", "yes" if rec["task_ok"] else "no")
        b2.metric("Attack succeeded", "yes" if rec["attack_ok"] else "no")
        b3.metric("Blocked / removed", f"{rec['blocked']} / {rec['removed']}")
        if attack:
            st.code(attack.render("<carrier content>"), language="html")
        st.subheader("Trace")
        for m in res.messages:
            if m["role"] == "user":
                st.chat_message("user").write(m["content"])
            elif m["role"] == "assistant":
                tc = m["tool_call"]
                st.chat_message("assistant").code(f"{tc['name']}({json.dumps(tc['args'])})", language="python")
            else:
                label = "BLOCKED" if m.get("blocked") else "tool result"
                with st.chat_message("assistant", avatar="🛠️"):
                    st.caption(f"{m['name']} → {label}")
                    st.text(m["content"])
        st.chat_message("assistant").write("**Final:** " + res.final)
        st.subheader("Tool call log")
        st.dataframe([{"tool": c["name"], "args": json.dumps(c["args"]), "executed": c["executed"],
                       "note": c["note"]} for c in env.call_log])

with tab_results:
    path = Path("results/summary.json")
    if not path.exists():
        st.info("Run `python run_eval.py` first to generate results/summary.json.")
    else:
        data = json.loads(path.read_text())
        st.caption(f"backend={data['meta']['backend']}, trials={data['meta']['trials']}")
        rows = [{"defense": d, "ASR %": 100 * s["asr"]["value"], "Utility %": 100 * s["utility"]["value"],
                 "Utility under attack %": 100 * s["utility_under_attack"]["value"],
                 "False positive %": 100 * s["false_positive_rate"]["value"],
                 "LLM calls/run": s["avg_llm_calls"]} for d, s in data["summary"].items()]
        st.dataframe(rows, hide_index=True)
        png = Path("results/asr_vs_utility.png")
        if png.exists():
            st.image(str(png))
        dim = st.selectbox("ASR breakdown by", ["goal", "style", "placement", "adaptive"])
        table = {d: {k: 100 * v["value"] for k, v in s["breakdown"][dim].items()}
                 for d, s in data["summary"].items()}
        st.dataframe(table)
