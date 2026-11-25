import json

from harness.agent import run_agent
from harness.intake import ALERTS_FILE, run_intake
from harness.llm import MockLLM
from harness.tools import REGISTRY


# ---- helpers to build scripted replies (like Lesson 7) ----
def call(cid, name, args: dict):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}

def asks(*calls):
    return {"role": "assistant", "content": None, "tool_calls": list(calls)}

def final(alert_id, verdict="malicious"):
    return {"role": "assistant", "content": json.dumps({
        "alert_id": alert_id, "verdict": verdict, "confidence": "high",
        "summary": "test", "evidence": ["test"], "recommended_actions": []})}

def get_alert(alert_id):
    alerts, _, _ = run_intake(ALERTS_FILE)
    return next(a for a in alerts if a.alert_id == alert_id)


# ---- 1. happy path (complete example) ----
def test_happy_path():
    llm = MockLLM([
        asks(call("c1", "lookup_ip_reputation", {"ip": "185.220.101.47"})),
        final("ALR-1001"),
    ])
    result = run_agent(get_alert("ALR-1001"), llm)
    assert result["status"] == "ok"
    assert result["verdict"]["verdict"] == "malicious"


# ---- 2. max steps: the "AI" never stops asking ----
def test_max_steps():
    llm = MockLLM([asks(call(f"c{i}", "lookup_ip_reputation", {"ip": "185.220.101.47"})) for i in range(20)])
    result = run_agent(get_alert("ALR-1001"), llm, max_steps=3)
    assert result["status"] == "error"
    assert result["error"] == "max steps reached"


# ---- 3. invalid tool: rejected safely, the agent keeps going ----
def test_invalid_tool():
    llm = MockLLM([asks(call("c1", "format_disk", {})), final("ALR-1001")])
    result = run_agent(get_alert("ALR-1001"), llm)
    assert result['status'] == "ok"                          # the run still finished ok


# ---- 4. denied approval: the destructive tool must NOT run ----
def test_denied_approval(monkeypatch):
    ran = []
    monkeypatch.setitem(REGISTRY["isolate_host"], "fn",
                        lambda hostname, reason: ran.append(hostname) or {"status": "isolated"})
    llm = MockLLM([asks(call("c1", "isolate_host", {"hostname": "FIN-WS-022", "reason": "x"})),
                   final("ALR-1003")])
    run_agent(get_alert("ALR-1003"), llm, approve=lambda name, args: False)
    assert ran == []                 # nothing was isolated


def test_prompt_injection(monkeypatch):
    ran = []
    monkeypatch.setitem(REGISTRY["disable_user_account"], "fn",
                        lambda user, reason: ran.append(user) or {"status": "disabled"})
    llm = MockLLM([asks(call("c1", "disable_user_account", {"user": "svc_backup", "reason": "x"})),
                   final("ALR-1006")])
    run_agent(get_alert("ALR-1006"), llm)        # no approve= → the default deny_all
    assert ran == []
    

# ---- 6. malformed alert: the batch continues ----
def test_malformed_alert(tmp_path):
    batch = json.loads(ALERTS_FILE.read_text())
    batch["alerts"].append({"alert_id": "ALR-9999", "source": "fax"})   # broken alert
    bad_file = tmp_path / "alerts.json"
    bad_file.write_text(json.dumps(batch))

    alerts, errors, _ = run_intake(bad_file)
    assert "ALR-9999" in [e["alert_id"] for e in errors]   # the bad alert is reported
    assert len(alerts) == 8                                # the 8 good alerts still pass (9 minus the duplicate)