# SecOps Alert Triage Agent

A framework-free Python harness where an LLM investigates security alerts using tools,
with human approval for destructive actions.

## Requirements
- Python 3.14 (tested), packages in requirements.txt
- Optional: Ollama with qwen2.5:7b for a real model

## Setup
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

## How to run
- Mock (no model needed):  python -m harness.run --llm mock
- Real local model:        ollama pull qwen2.5:7b
                           python -m harness.run --llm ollama
- Own scenario:            python -m harness.run --alerts intake/scenario_alerts.json --llm ollama --output output/scenario_verdicts.json
- Tests:                   python -m pytest -v

## Architecture
(a small diagram: alerts.json → intake → agent loop ⇄ LLM + tools → verdicts.json + trace.jsonl)
One line per file: intake.py, models.py, tools.py, llm.py, agent.py, trace.py, run.py

## Safety decisions
- Approval gate in code (destructive=True → approve())
- Alert data wrapped as untrusted
- Max steps + per-alert timeout
- Tool errors / unknown tools / bad JSON → error message back to the model, never a crash
- Final answer validated with Pydantic

## Known limitations
(be honest: a slow local model, a 7B model sometimes wraps JSON in markdown,
date-time format not checked, destructive tools are simulated, approval is a blocking terminal prompt)