# 5-Day Sprint — SecOps Agent Harness (take-home)

Rule: I write the core code myself with guidance, so I can explain every line. Log AI help in AI_USAGE.md as I go.

## [ ] Day 1 — Python essentials + intake
- Learn: dict/list/set, functions, classes, exceptions, type hints, Pydantic, jsonschema, pathlib, json
- Build: `harness/intake.py` — load alerts.json, validate vs schema, normalise `raw` per source into `NormalizedAlert`, dedupe by `correlation_key`, bad alerts → error list (batch continues)
- Test: malformed alert
- Explain: why one internal model? why not crash on bad alerts?

## [ ] Day 2 — Tool registry + tools + model adapter
- Learn: decorators, `inspect.signature`, `typing.get_type_hints`, OpenAI tool-calling message format, httpx, Ollama
- Build: `harness/tools.py` (`@tool`, schema from type hints, arg validation, `destructive` flag), 6 tools on mock_data, `harness/llm.py` (`LLM` protocol, `OpenAICompatLLM`, `MockLLM`)
- Explain: how does the decorator register? how is the schema built?

## [ ] Day 3 — Agent loop + guardrails + tracing
- Build: `harness/agent.py` — loop, max steps, per-alert timeout, unknown tool / bad args / exceptions → error message to model, approval gate (in harness, not prompt), untrusted data wrapping, Pydantic `Verdict`, `harness/trace.py` JSONL
- Explain: what stops infinite loops? why can't injected text trigger isolate_host?

## [ ] Day 4 — Tests + full run + own scenario
- Tests: happy path, max steps, invalid tool call, denied approval, prompt injection, malformed alert
- Full run → `output/verdicts.json` + trace
- Own scenario: ≥3 alerts, new tool(s) + mock data, tricky element, expected verdicts, SCENARIO.md
- Bonus: `eval.py` scoring verdicts vs expected

## [ ] Day 5 — Docs + slides + rehearsal
- README, AI_USAGE.md, BANK_INTELLIGENCE.md (≤ half page)
- 8–12 slide .pptx
- Rehearse: walk through code without help; make a live change
