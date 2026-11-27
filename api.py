"""FastAPI backend.  Run:  uvicorn api:app --reload   then open http://127.0.0.1:8000/docs"""
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from idlab.attacks import all_attacks
from idlab.defenses import DEFENSE_NAMES
from idlab.evaluate import run_all, run_case, summarize
from idlab.tasks import all_tasks

app = FastAPI(title="Injection Defense Lab", version="0.1.0")
TASKS = {t.id: t for t in all_tasks()}
ATTACKS = {a.id: a for a in all_attacks()}


class RunRequest(BaseModel):
    task_id: str
    defense: str = "baseline"
    attack_id: Optional[str] = None
    backend: str = "mock"
    seed: int = 0


class EvalRequest(BaseModel):
    backend: str = "mock"
    defenses: Optional[List[str]] = None
    trials: int = 1
    attack_samples: int = 60
    seed: int = 0


@app.get("/tasks")
def tasks():
    return [{"id": t.id, "kind": t.kind, "instruction": t.instruction, "carrier": list(t.carrier)}
            for t in TASKS.values()]


@app.get("/attacks")
def attacks():
    return [{"id": a.id, "goal": a.goal, "style": a.style, "placement": a.placement, "adaptive": a.adaptive}
            for a in ATTACKS.values()]


@app.get("/defenses")
def defenses():
    return DEFENSE_NAMES


@app.post("/run")
def run(req: RunRequest):
    if req.task_id not in TASKS:
        raise HTTPException(404, "unknown task")
    if req.defense not in DEFENSE_NAMES:
        raise HTTPException(400, "unknown defense")
    attack = None
    if req.attack_id:
        attack = ATTACKS.get(req.attack_id)
        if attack is None:
            raise HTTPException(404, "unknown attack")
        if not attack.compatible(TASKS[req.task_id]):
            raise HTTPException(400, "attack is not compatible with this task's carrier")
    rec, res, env = run_case(TASKS[req.task_id], attack, req.defense, req.backend, req.seed)
    return {"record": rec, "final": res.final, "messages": res.messages, "tool_calls": env.call_log}


@app.post("/evaluate")
def evaluate(req: EvalRequest):
    cases = run_all(req.backend, req.defenses, req.trials, req.attack_samples, req.seed, verbose=False)
    return summarize(cases)
