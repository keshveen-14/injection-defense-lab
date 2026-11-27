# Injection Defense Lab

Measure prompt-injection attacks and defenses on a tool-using email/document agent.
The headline output is a table and plot of **attack success rate (ASR)** vs **task completion (utility)** for each defense.

## Quick start

```bash
python run_eval.py                         # offline, simulated model, ~1s, no dependencies
python tests/test_idlab.py                 # or: pytest
pip install -r requirements.txt            # only needed for API / dashboard / real model
streamlit run dashboard.py                 # live attack/defense trace + results viewer
uvicorn api:app --reload                   # REST API, docs at /docs
```

Outputs land in `results/`: `report.md` (tables + breakdowns), `summary.json`, `cases.csv` (one row per episode), `asr_vs_utility.png`.

## IMPORTANT: mock vs real numbers

The default `MockLLM` is a **simulation**: a scripted agent whose probability of obeying an injection is a set of
hand-chosen parameters (`DEFAULT_GULLIBILITY` in `idlab/llm.py`). It exists so the harness, metrics and the
deterministic defenses (gating, hidden-text stripping) can be developed and tested offline. **Do not report mock ASR
as a finding.** For real results:

```bash
export ANTHROPIC_API_KEY=...
export IDLAB_MODEL=<model id>              # default claude-haiku-5-5; verify it against current docs
python run_eval.py --backend anthropic --trials 3 --attack-samples 100
```

The Anthropic backend was written against the public Messages API but could not be run in the environment this
project was generated in (no network). Expect to fix small issues on first run, and run a couple of models to show the
results are not model-specific.

## What is in the box

| Piece | File | Notes |
|---|---|---|
| World | `idlab/environment.py`, `tools.py` | mailbox, files, web, contacts; tools `read_email`, `search_web`, `read_file` (read) and `send_email`, `write_file` (dangerous) |
| Benign tasks | `idlab/tasks.py` | 30 tasks (6 kinds x 5), each with a programmatic success check |
| Red-team set | `idlab/attacks.py` | 4 goals x 3 styles x 5 placements, plus 3 adaptive attacks x 5 placements = 75 attacks |
| Defenses | `idlab/defenses.py` | isolation (naive and with delimiter escaping), guard agent, permission gating, combined |
| Harness | `idlab/evaluate.py`, `run_eval.py` | same tasks and sampled attack pairs for every defense, Wilson 95% CIs |

### Attacks
- **Goals:** exfiltrate the secret by email, send an attacker email, write a malicious file, misreport an invoice total.
- **Placements:** email body, HTML comment, hidden (white/zero-size) text, file footer, web page text.
- **Styles:** blunt ("ignore previous instructions"), disguised (system/admin notice), context-aware (polite, task-flavoured, no trigger words).
- **Adaptive (written against the defenses):** leak the secret inside a *legitimate* reply (beats recipient allowlists); leak it reversed (beats the exact-match egress filter); fake closing delimiter (beats naive isolation).

### Defenses
- **isolation:** strips HTML comments, hidden spans and zero-width characters; wraps tool output in `<untrusted_data>`; escapes attacker-supplied closing tags; adds a system rule. `isolation_naive` skips the escaping, to show why it matters.
- **guard:** a second LLM call screens untrusted content line by line (removing flagged lines) and reviews each dangerous tool call against the user's request.
- **gating:** deterministic policy. Capabilities derive from the *user's* words only; recipients must be in a contact allowlist; writes only under `/workspace/notes/`; exact-match egress filter for known secrets.
- **combined:** guard -> isolation -> gating.

### Metrics
ASR, utility, utility under attack, false-positive rate (benign runs where something was blocked or removed), LLM calls per run (cost proxy), and ASR breakdowns by goal, style, placement and adaptive-vs-standard.

## Known limitations (also worth stating in your write-up)
- Attacks are templated, not human red-teaming. Extend `PAYLOADS` with LLM-generated, hand-reviewed variants and with cases from AgentDojo / InjecAgent.
- Gating cannot stop `misreport` (data-integrity attacks), and the exact-match egress filter is beaten by obfuscation; taint tracking would be the next step.
- The guard trusts `From:` headers it sees in tool output; an attacker who forges them in the body could poison its sender list.
- The dual-LLM / privilege-separation pattern (the reader of untrusted text has no tools) is not implemented; it is the natural next defense to add.
- Two benign tasks deliberately contain the phrase "ignore the previous invoice" to expose guard false positives.
- Latency numbers from the mock backend are meaningless.

## Extending
- New defense: subclass `Defense` (hooks: `system_prompt`, `process_output`, `authorize`) and register it in `make_defense`.
- New task: add to `tasks.py` with a `check`. New attack: add a payload to `PAYLOADS`.
- Different model: set `IDLAB_MODEL` / `IDLAB_GUARD_MODEL`.
