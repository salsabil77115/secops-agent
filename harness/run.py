"""Command-line entry point: run the agent on a whole alert batch.

Examples (from the project root):
  python -m harness.run --llm mock
  python -m harness.run --llm ollama --auto-deny --output output/verdicts.json
  python -m harness.run --alerts intake/scenario_alerts.json --llm ollama --output output/scenario_verdicts.json
"""
import argparse
import json
from pathlib import Path
from harness.agent import run_agent
from harness.intake import ALERTS_FILE, ROOT, run_intake
from harness.llm import MockLLM, OpenAICompatLLM
from harness.trace import Tracer
from harness.agent import deny_all, run_agent

OUTPUT_FILE = ROOT / "output" / "verdicts.json"

def mock_llm_for(alert) -> MockLLM:
    """Fake AI for a demo run: check one piece of evidence, then a cautious verdict."""
    script = []
    if alert.ip:
        script.append({"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {
                "name": "lookup_ip_reputation", "arguments": json.dumps({"ip": alert.ip})}}]})
    elif alert.user:
        script.append({"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {
                "name": "get_user_login_history", "arguments": json.dumps({"user": alert.user})}}]})
    script.append({"role": "assistant", "content": json.dumps({
        "alert_id": alert.alert_id, "verdict": "suspicious", "confidence": "low",
        "summary": "Mock run (no real model): needs human review.",
        "evidence": ["mock mode"], "recommended_actions": ["Review manually"]})})
    return MockLLM(script)

def ask_human(name: str, args: dict) -> bool:
    """The approval gate for a real run: a person types y to allow a destructive tool."""
    answer = input(f"\n WARNING The agent wants to run {name} with {args}. Approve? [y/N] ")
    return answer.strip().lower() == "y"            # anything else (including Enter) = deny


def main():

    parser = argparse.ArgumentParser(description="Run the SecOps agent on all alerts.")
    parser.add_argument("--llm", choices=["mock", "ollama"], default="mock")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--alerts", default=str(ALERTS_FILE))
    parser.add_argument("--output", default=str(OUTPUT_FILE))
    parser.add_argument("--auto-deny", action="store_true",
                        help="Deny all destructive actions without asking (for unattended runs).")
    args = parser.parse_args()
    output_file = Path(args.output)

    alerts, errors, duplicates = run_intake(Path(args.alerts))

    tracer = Tracer(output_file.with_suffix(".trace.jsonl"))
    results = []
    approver = deny_all if args.auto_deny else ask_human
    for alert in alerts:
        # A fresh LLM per alert: each investigation starts with an empty conversation.
        if args.llm == "mock":
            llm = mock_llm_for(alert)
        else:
            llm = OpenAICompatLLM(model=args.model)
        print(f"Investigating {alert.alert_id}...")
        results.append(run_agent(alert, llm, approve=approver, tracer=tracer, timeout_s=900))
    output = {
        "results": results,
        "intake_errors": errors,
        "duplicates": duplicates,
    }
    output_file.write_text(json.dumps(output, indent=2))
    print(f"\nDone: {len(results)} investigated, {len(errors)} intake errors, "
          f"{len(duplicates)} duplicates -> {output_file}")


if __name__ == "__main__":
    main()
