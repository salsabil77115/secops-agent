"""Tool registry and the investigation/response tools.

A tool is a plain Python function with type hints. The @tool decorator registers it,
build_schema() turns its type hints into the JSON schema the LLM sees, and call_tool()
is the only way the agent runs a tool: it checks every request and never raises.

All tools work on the mock data in mock_data/. Destructive tools are simulated.
"""
import inspect
import json
import typing
from pathlib import Path

ROOT = Path(__file__).parent.parent
MOCK = ROOT / "mock_data"


# ---------- registry ----------

# tool name -> {"fn": function, "description": str, "destructive": bool}
REGISTRY: dict = {}
def tool(description: str, destructive: bool = False):
    """Decorator that registers a function as a tool the LLM may call.

    destructive=True means the agent must get human approval before running it
    (enforced in agent.py, not in the prompt).
    """
    def decorator(fn):
        REGISTRY[fn.__name__] = {
            "fn": fn,
            "description": description,
            "destructive": destructive,
        }
        return fn                       # return the function unchanged, so inspect still sees its signature
    return decorator


def json_type(t) -> str:
    """Map a Python type to its JSON Schema type name (unknown types become "string")."""
    names = {
        str: "string",
        int: "integer",
        float: "number",
        bool: "boolean",
        dict: "object",
        list: "array",
    }
    return names.get(t, "string")


def build_schema(fn) -> dict:
    """Build the JSON schema of a function's arguments from its signature and type hints."""
    hints = typing.get_type_hints(fn)
    properties = {}
    required = []

    for name, param in inspect.signature(fn).parameters.items():
        properties[name] = {"type": json_type(hints[name])}
        if param.default is inspect.Parameter.empty:            # no default value -> the LLM must send it
            required.append(name)

    return {"type": "object", "properties": properties, "required": required}

def call_tool(name: str, args: dict) -> dict:
    """Run a tool safely. Always returns {"result": ...} or {"error": ...}, never raises.

    The error goes back to the LLM as a tool message, so it can correct itself.
    """
    if name not in REGISTRY :
        return {"error": f"unknown tool: {name}"}

    fn = REGISTRY[name]["fn"]
    schema = build_schema(fn)
    for param in schema["required"]:
            if param not in args:
                return {"error": f"missing argument: {param}"}
    # Reject arguments the function doesn't declare (e.g. an injected "admin": true).
    for arg in args:
        if arg not in schema["properties"]:
            return {"error": f"unexpected argument: {arg}"}
    try:
            return {"result": fn(**args)}
    except Exception as e:
            return {"error": str(e)}


# ---------- mock data (loaded once at import) ----------

IP_REPUTATION = json.loads((MOCK / "ip_reputation.json").read_text())
IDENTITIES  = json.loads((MOCK / "identities.json").read_text())
HOSTS  = json.loads((MOCK / "hosts.json").read_text())
# logs.jsonl has one JSON object per line
LOGS = [json.loads(line) for line in (MOCK / "logs.jsonl").read_text().splitlines() if line.strip()]


# ---------- investigation tools (read-only) ----------
# Not-found cases raise ValueError; call_tool turns that into {"error": ...}.

@tool(description="Look up the reputation of an IP address: verdict (malicious/benign), score, categories, country, notes.")
def lookup_ip_reputation(ip: str) -> dict:
    if ip not in IP_REPUTATION:
        raise ValueError(f"unknown ip: {ip}")
    return IP_REPUTATION[ip]

@tool(description="Get a user's recent login history: time, ip, country, result (success/failure) and app for each login.")
def get_user_login_history(user: str) -> list:
    users = IDENTITIES["users"]
    if user not in users:
        raise ValueError(f"unknown user: {user}")
    return users[user]['login_history']

@tool(description="Get information about a host: type, os, owner, department, criticality, isolation status and scheduled jobs.")
def get_host_info(hostname: str) -> dict:
    if hostname not in HOSTS:
        raise ValueError(f"unknown hostname: {hostname}")
    return HOSTS[hostname]

@tool(description="Search security logs by user, host and/or ip. Give at least one. Returns the matching log entries.")
def search_logs(user: str = "", host: str = "", ip: str = "") -> list:
    # Log lines name hosts and IPs under different keys (source, host, terminal,
    # src_ip, dst_ip, ...), so we match against all values of each line.
    # An empty filter ("") means "don't filter on this".
    results = []
    for entry in LOGS:
        values = entry.values()
        if user and user not in values:
            continue
        if host and host not in values:
            continue
        if ip and ip not in values:
            continue
        results.append(entry)
    return results


# ---------- response tools (destructive: need human approval) ----------
# Simulated: they return what would happen and change nothing.

@tool(description="Disable a user account so they can no longer log in. DESTRUCTIVE: requires human approval. Give a clear reason.", destructive=True)
def disable_user_account(user: str, reason: str) -> dict:
    if user not in IDENTITIES["users"]:
        raise ValueError(f"unknown user: {user}")
    return {"status": "disabled", "user": user, "reason": reason}

@tool(description="Isolate a host from the network to stop an attack spreading. DESTRUCTIVE: requires human approval. Give a clear reason.", destructive=True)
def isolate_host(hostname: str, reason: str)  -> dict:
    if hostname not in HOSTS:
        raise ValueError(f"unknown hostname: {hostname}")
    return {"status": "isolated", "hostname": hostname, "reason": reason}


# ---------- added for the own scenario ----------
# Lets the agent verify claimed maintenance instead of trusting text inside an alert
# (e.g. a fake "approved change CHG-..." note planted by an attacker).

CHANGE_TICKETS = json.loads((MOCK / "change_tickets.json").read_text())

@tool(description="Look up an IT change ticket by id (e.g. CHG-2026-1150) to verify claimed maintenance.")
def lookup_change_ticket(ticket_id: str) -> dict:
    if ticket_id not in CHANGE_TICKETS:
        raise ValueError(f"change ticket not found: {ticket_id}")
    return CHANGE_TICKETS[ticket_id]

if __name__ == "__main__":
    # Quick manual check: one real and one fake value per tool.
    print(call_tool("lookup_ip_reputation", {"ip": "185.220.101.47"}))
    print(call_tool("get_host_info", {"hostname": "nope"}))                            # error: unknown host
    print(call_tool("format_disk", {}))                                                # error: unknown tool
    print(call_tool("search_logs", {"user": "j.adel"}))
    print(call_tool("disable_user_account", {"user": "j.adel", "reason": "test"}))     # succeeds (simulated)
    print(call_tool("isolate_host", {"hostname": "nope", "reason": "test"}))           # error: unknown host
    print(call_tool("get_user_login_history", {"user": "j.adel"}))                     # a list of logins
    print(call_tool("isolate_host", {"hostname": "FIN-WS-022", "reason": "test"}))     # succeeds (simulated)
    print(build_schema(REGISTRY["search_logs"]["fn"]))
